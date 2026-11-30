// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
// ESP32-S3-DevKitC-1 N16R8 firmware entry point.
//
// M0 was a bring-up probe (chip/flash/PSRAM/console). M1 added the U2FHID transport: in the
// esp32-s3-usbhid env this firmware is a USB HID FIDO device that answers INIT, PING, SYNC
// and errors. M2 checked that transport on the board itself. M3 puts the U2F command layer
// behind MSG: U2F_VERSION, REGISTER and AUTHENTICATE on P-256, with the device keys and the
// signature counter in NVS (src/keystore.h). M4 adds the CTAP2 layer behind CTAPHID_CBOR
// (src/ctap2.h) and, with it, the capability bit in INIT that is the difference between a key a
// browser enumerates and a key a browser refuses (the project journal).
//
// Console is UART0 (GPIO43/44 -> the CP2102 on the board's "COM/UART" connector) in both
// envs: with ARDUINO_USB_CDC_ON_BOOT=0 the Serial object stays on UART0 whatever
// ARDUINO_USB_MODE says, so the native USB port can be the FIDO interface without taking
// the console away. That was a wrong first guess, corrected in the project journal.

#include <Arduino.h>
#include <string.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "counter.h"
#include "ctap2.h"
#include "device_keys.h"
#include "device_secret.h"
#include "keystore.h"
#include "u2f_backend_esp32.h"
#include "u2f_commands.h"
#include "u2f_transport.h"
#include "keys.h"
#include "pin.h"
#include "presence.h"

static const char* flashModeName(uint8_t mode) {
  // flash_mode_t from the core's esp_flash types; printed as a number too, so
  // a wrong mapping here is visible instead of silently misleading.
  switch (mode) {
    case 0:
      return "QIO";
    case 1:
      return "QOUT";
    case 2:
      return "DIO";
    case 3:
      return "DOUT";
    case 4:
      return "QIO_QOUT";
    case 5:
      return "DIO_QOUT";
    default:
      return "?";
  }
}

static const char* serialBackend() {
  // Same branch chain as cores/esp32/HardwareSerial.h:438-452, so the line
  // below says which physical console this build actually talks to.
#if !ARDUINO_USB_CDC_ON_BOOT
  return "UART0 (GPIO43/44)";
#elif ARDUINO_USB_MODE
  return "HWCDC / USB-Serial-JTAG";
#else
  return "TinyUSB CDC (native USB)";
#endif
}

// Literal rather than Serial.print(ARDUINO_USB_MODE): a number folded into a
// call leaves no trace in the image, so two envs built from one source would
// be indistinguishable by inspecting the .bin (that is what happened first).
#if ARDUINO_USB_MODE
#define USB_STACK_NAME "HW-CDC/JTAG"
#else
#define USB_STACK_NAME "TinyUSB-OTG"
#endif

#if !ARDUINO_USB_MODE
// Which user-presence source this build installs. It is a compile-time choice because it is a
// property of the wiring, not of the running firmware.
//
//   U2F_PRESENCE_GPIO=<pin>  presence sensor on that pin. Read active-high by default, which is
//                            what the TTP223-B outputs: measured on this bench 2026-11-17 —
//                            idle level 0, touch level 1,
//                            a short touch is a 54-227 ms high pulse and holding a finger holds the
//                            level for as long as it is held (2.66 s and 3.40 s observed). Getting
//                            this polarity backwards is
//                            not a harmless bug - with the sense inverted the idle level reads as
//                            "user present" and the gate never refuses anything.
//   U2F_PRESENCE_ACTIVE_LOW  with the pin above: a plain mechanical button from the pin to GND,
//                            pressed = presence, so the pin is pulled up and read the other way.
//   U2F_PRESENCE_ALWAYS      the gate is satisfied with no input at all. This is a bench switch for
//                            driving REGISTER/AUTHENTICATE from a browser before the sensor exists,
//                            and it removes exactly the property the gate exists for. It is
//                            deliberately not set in platformio.ini - pass it through
//                            PLATFORMIO_BUILD_FLAGS for one build - and the boot banner says it out
//                            loud so an image is never mistaken for the real thing.
//
// With none of these, no source is installed: the device enumerates, answers INIT/PING/VERSION, and
// refuses REGISTER and AUTHENTICATE with SW_CONDITIONS_NOT_SATISFIED. That is the honest state of a
// key that cannot tell whether anyone is touching it.
#if defined(U2F_PRESENCE_GPIO)
#if defined(U2F_PRESENCE_ACTIVE_LOW)
static bool presenceFromGpio() { return digitalRead(U2F_PRESENCE_GPIO) == LOW; }
#else
static bool presenceFromGpio() { return digitalRead(U2F_PRESENCE_GPIO) == HIGH; }
#endif
#elif defined(U2F_PRESENCE_ALWAYS)
static bool presenceAlways() { return true; }
#endif

static const char* presenceModeName() {
#if defined(U2F_PRESENCE_GPIO) && defined(U2F_PRESENCE_ACTIVE_LOW)
  return "button to GND, active LOW on GPIO";
#elif defined(U2F_PRESENCE_GPIO)
  return "touch sensor, active HIGH on GPIO";
#elif defined(U2F_PRESENCE_ALWAYS)
  return "ALWAYS TRUE - no real user presence!";
#else
  return "none - REGISTER/AUTHENTICATE will refuse";
#endif
}
#endif  // !ARDUINO_USB_MODE

#ifdef U2F_CRED_PROBE
#ifndef U2F_CRED_PROBE_USER_LEN
#define U2F_CRED_PROBE_USER_LEN 64
#endif

// Bench-only: how many resident-credential records this NVS partition actually takes, written until
// one is refused. GetInfo cannot report remainingDiscoverableCredentials (0x14) off arithmetic - NVS
// spends a header on every entry and keeps room to garbage-collect into, so the ceiling is a
// measurement rather than a division.
//
// One pass per boot, on purpose: erasing hands entries to NVS's garbage collector, not back to the
// partition, so a second pass in the same boot would measure the fragmentation the first left behind
// instead of the flash. The record length is a build flag; the worst case (a 64-byte user handle) is
// the length 0x14 has to be conservative about.
static void probeCredentialCapacity() {
  u2f::keystore::Credential cred{};
  memset(cred.cred_id, 0xa5, sizeof(cred.cred_id));
  memset(cred.user_id, 0x75, sizeof(cred.user_id));
  cred.user_id_len = U2F_CRED_PROBE_USER_LEN;
  // A level the encoder accepts: it refuses anything outside the three §12.1 values, and a probe
  // record carrying zero would report a partition that takes no records at all.
  cred.cred_protect = u2f::keystore::kCredProtectOptional;
  // Deliberately longer than the 32 bytes §6.8.7 stores, so the probe's own record carries a
  // truncated identifier and the round trip at the end proves the tail survives flash, not merely
  // the encoder.
  static const char kProbeRpId[] = "myfidousingwebsite.hostingprovider.net";
  cred.rp_id_len = static_cast<uint8_t>(u2f::keystore::truncate_rp_id(
      cred.rp_id, reinterpret_cast<const uint8_t*>(kProbeRpId), strlen(kProbeRpId)));

  // 0x14 is "how many MORE fit", so the number has to be measured next to the records that are
  // already there rather than on a cleared partition. Occupied slots are skipped, not overwritten:
  // overwriting one neither consumes space nor measures anything, and it would destroy the bench's
  // own credentials on the way.
  u2f::keystore::Credential live{};
  uint8_t used = 0;
  for (uint8_t slot = 0; slot < u2f::keystore::kCredentialSlots; ++slot) {
    if (u2f::keystore::load_credential(slot, &live)) ++used;
  }

  bool wrote[u2f::keystore::kCredentialSlots] = {false};
  uint8_t added = 0;
  for (uint8_t slot = 0; slot < u2f::keystore::kCredentialSlots; ++slot) {
    if (u2f::keystore::load_credential(slot, &live)) continue;
    if (!u2f::keystore::store_credential(slot, cred)) break;
    wrote[slot] = true;
    ++added;
  }
  // The length comes from the encoder, not from arithmetic written here: this printout carried a
  // hand-made formula once and went stale by the 4 bytes `created` added in 6.3, which is how a
  // wrong number reached a report.
  uint8_t blob[u2f::keystore::kCredentialRecordMaxBytes];
  Serial.print(F("cred probe: user_id_len="));
  Serial.print(cred.user_id_len);
  Serial.print(F(" record_bytes="));
  Serial.print(u2f::keystore::encode_credential(cred, blob, sizeof(blob)));
  Serial.print(F(" rp_id_len="));
  Serial.print(cred.rp_id_len);
  Serial.print(F(" already_used="));
  Serial.print(used);
  Serial.print(F(" more_stored="));
  Serial.print(added);
  Serial.print(F(" total="));
  Serial.print(used + added);
  Serial.print(F(" of "));
  Serial.println(u2f::keystore::kCredentialSlots);

  // The number 6.2 needs is not only how many records fit but whether the signature counter can
  // still be committed next to them: it is written on every assertion, and a store with no room left
  // for it stops the token while its records look fine.
  Serial.print(F("cred probe: counter next at full = "));
  Serial.println(u2f::counter::next());

  uint8_t erased = 0;
  for (uint8_t slot = 0; slot < u2f::keystore::kCredentialSlots; ++slot) {
    if (wrote[slot] && u2f::keystore::erase_credential(slot)) ++erased;
  }
  Serial.print(F("cred probe: erased="));
  Serial.print(erased);
  Serial.print(F(" counter next after erase = "));
  Serial.println(u2f::counter::next());

  // Last, so it cannot perturb the count above: writing and erasing a record before the fill would
  // change the fragmentation that the fill measures. This asks the one question the host tests cannot
  // - the host's keystore keeps the struct and never the bytes - namely whether the record survives
  // real flash with both of its optional tails, the rp.id after the truncation §6.8.7 allows and the
  // §12.1 policy byte after that.
  bool round_trip = false;
  for (uint8_t slot = 0; slot < u2f::keystore::kCredentialSlots; ++slot) {
    if (u2f::keystore::load_credential(slot, &live)) continue;
    if (!u2f::keystore::store_credential(slot, cred)) break;
    u2f::keystore::Credential back{};
    round_trip = u2f::keystore::load_credential(slot, &back) &&
                 memcmp(back.rp_id_hash, cred.rp_id_hash, 32) == 0 &&
                 memcmp(back.cred_id, cred.cred_id, u2f::keystore::kCredentialIdLen) == 0 &&
                 back.created == cred.created && back.user_id_len == cred.user_id_len &&
                 memcmp(back.user_id, cred.user_id, cred.user_id_len) == 0 &&
                 back.rp_id_len == cred.rp_id_len &&
                 memcmp(back.rp_id, cred.rp_id, cred.rp_id_len) == 0 &&
                 back.cred_protect == cred.cred_protect;
    u2f::keystore::erase_credential(slot);
    break;
  }
  Serial.print(F("cred probe: record round trip = "));
  Serial.println(round_trip ? F("ok") : F("FAILED"));
}
#endif  // U2F_CRED_PROBE

#ifdef U2F_EFUSE_PROBE
#include <esp_efuse.h>
#include <esp_efuse_table.h>
#include <esp_secure_boot.h>

// Bench-only: the digest-revoke bits, read from the running application.
//
// The plan said these three stay unburned on purpose, and the cable cannot check that any more: with
// Secure Boot on, the ROM refuses eFuse reads in Secure Download Mode. It is worth checking because
// the decision may already have been taken away - ESP-IDF, security/secure-boot-v2.rst, Key
// Revocation: "the bootloader will intentionally revoke the unused digest slots while enabling
// secure boot, even if the above config is enabled. Because keeping the unused key slots unrevoked
// would be a security hazard."
static void probeEfuseSecureBoot() {
  Serial.print(F("efuse probe: secure boot = "));
  Serial.println(esp_secure_boot_enabled() ? F("on") : F("off"));
  const struct {
    const char* name;
    const esp_efuse_desc_t** field;
  } fields[] = {
      {"SECURE_BOOT_KEY_REVOKE0", ESP_EFUSE_SECURE_BOOT_KEY_REVOKE0},
      {"SECURE_BOOT_KEY_REVOKE1", ESP_EFUSE_SECURE_BOOT_KEY_REVOKE1},
      {"SECURE_BOOT_KEY_REVOKE2", ESP_EFUSE_SECURE_BOOT_KEY_REVOKE2},
  };
  for (const auto& f : fields) {
    Serial.print(F("efuse probe: "));
    Serial.print(f.name);
    Serial.print(F(" = "));
    Serial.println(esp_efuse_read_field_bit(f.field) ? 1 : 0);
  }
}
#endif  // U2F_EFUSE_PROBE

#ifdef U2F_NVS_PROBE
#include <esp_partition.h>
#include <nvs.h>
#include <stdlib.h>

#ifndef U2F_NVS_PROBE_CHURNS
#define U2F_NVS_PROBE_CHURNS 600
#endif

// Bench-only: what rewriting a PIN-sized record leaves in flash.
//
// pinh is a MAC under the chip key since 2026-11-20, and migrateLegacyRecord() turns a 16-byte bare
// hash into a 17-byte one. If those 16 bytes stay in the partition as page garbage, anyone with a
// hardware reader still gets the guessable form of the PIN, and whether they do decides if the
// migration has to force a compaction. Nothing in the tree answers it - framework-arduinoespressif32
// ships no nvs/src/*.cpp - and the cable cannot answer it either: with Secure Boot on, the ROM
// refuses read_flash (0xe) and flash_id (0xa) in Secure Download Mode (measured 2026-11-20). So the
// reader is the firmware itself, reading the partition through the partition API.
//
// Three patterns with distinct tags and distinct fillers, so a hit cannot be another pattern's tail,
// counted over the raw partition before the rewrite, after it, and after enough churn to make NVS
// give up a sector and compact.
constexpr char kProbeNamespace[] = "nvprobe";
constexpr char kProbeKey[] = "rec";
constexpr char kProbeChurnKey[] = "churn";

void fillProbePattern(uint8_t* out, size_t len, uint8_t tag, uint8_t filler) {
  out[0] = tag;
  out[1] = static_cast<uint8_t>(tag ^ 0x5A);
  out[2] = static_cast<uint8_t>(tag + 0x11);
  out[3] = static_cast<uint8_t>(tag ^ 0x0F);
  for (size_t i = 4; i < len; ++i) out[i] = filler;
}

size_t countProbePattern(const uint8_t* buf, size_t len, const uint8_t* pat, size_t pat_len) {
  size_t hits = 0;
  for (size_t i = 0; i + pat_len <= len; ++i) {
    if (buf[i] == pat[0] && memcmp(buf + i, pat, pat_len) == 0) ++hits;
  }
  return hits;
}

void printProbeCounts(const char* stage, const uint8_t* buf, size_t len, const uint8_t* old_pat,
                      const uint8_t* new_pat) {
  Serial.print(F("nvs probe "));
  Serial.print(stage);
  Serial.print(F(": old="));
  Serial.print(countProbePattern(buf, len, old_pat, 16));
  Serial.print(F(" new="));
  Serial.println(countProbePattern(buf, len, new_pat, 17));
}

static void probeNvsOverwrite() {
  const esp_partition_t* part =
      esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS, nullptr);
  if (part == nullptr) {
    Serial.println(F("nvs probe: no nvs partition"));
    return;
  }
  uint8_t* buf = static_cast<uint8_t*>(malloc(part->size));
  if (buf == nullptr) {
    Serial.println(F("nvs probe: no heap for the partition"));
    return;
  }
  nvs_handle_t handle;
  const esp_err_t opened = nvs_open(kProbeNamespace, NVS_READWRITE, &handle);
  if (opened != ESP_OK) {
    Serial.print(F("nvs probe: open failed "));
    Serial.println(opened);
    free(buf);
    return;
  }

  uint8_t old_pat[16];
  uint8_t new_pat[17];
  uint8_t churn_pat[16];
  fillProbePattern(old_pat, sizeof(old_pat), 0xC0, 0x5A);
  fillProbePattern(new_pat, sizeof(new_pat), 0xA7, 0x3B);
  fillProbePattern(churn_pat, sizeof(churn_pat), 0x9E, 0x77);

  Serial.print(F("nvs probe: partition "));
  Serial.print(part->label);
  Serial.print(F(" @0x"));
  Serial.print(part->address, HEX);
  Serial.print(F(" size "));
  Serial.println(part->size);

  // A record left by an earlier pass would be counted as a hit, so the run starts from an empty key
  // and says what the partition looked like at that point.
  nvs_erase_key(handle, kProbeKey);
  nvs_commit(handle);
  if (esp_partition_read(part, 0, buf, part->size) != ESP_OK) {
    Serial.println(F("nvs probe: partition read failed"));
    nvs_close(handle);
    free(buf);
    return;
  }
  printProbeCounts("start", buf, part->size, old_pat, new_pat);

  nvs_set_blob(handle, kProbeKey, old_pat, sizeof(old_pat));
  nvs_commit(handle);
  esp_partition_read(part, 0, buf, part->size);
  printProbeCounts("16B written", buf, part->size, old_pat, new_pat);

  // The migration's own shape: the same key, one byte longer.
  nvs_set_blob(handle, kProbeKey, new_pat, sizeof(new_pat));
  nvs_commit(handle);
  esp_partition_read(part, 0, buf, part->size);
  printProbeCounts("rewritten 17B", buf, part->size, old_pat, new_pat);

  // Compaction is not a call an application makes, it is what NVS does when a sector runs out of
  // pages, so it is provoked by writing the same key over and over: every write abandons the previous
  // value in place.
  size_t churned = 0;
  for (int i = 0; i < U2F_NVS_PROBE_CHURNS; ++i) {
    if (nvs_set_blob(handle, kProbeChurnKey, churn_pat, sizeof(churn_pat)) != ESP_OK) break;
    ++churned;
    if ((i & 31) == 31) nvs_commit(handle);
  }
  nvs_commit(handle);
  esp_partition_read(part, 0, buf, part->size);
  Serial.print(F("nvs probe after churn "));
  Serial.print(churned);
  Serial.print(F(": old="));
  Serial.print(countProbePattern(buf, part->size, old_pat, 16));
  Serial.print(F(" new="));
  Serial.println(countProbePattern(buf, part->size, new_pat, 17));

  // The last step asks the question the seam exists to answer, and asks it of the seam itself rather
  // than of nvs_erase_all() behind its back: after authenticatorReset, is the partition physically
  // clean? The probe's own handle has to go first - nvs_flash_erase() de-initialises the partition
  // under any handle still open.
  nvs_close(handle);
  const bool scrubbed = u2f::keystore::erase_all();
  esp_partition_read(part, 0, buf, part->size);
  printProbeCounts("after erase_all", buf, part->size, old_pat, new_pat);
  Serial.print(F("nvs probe: partition physically clean = "));
  Serial.println(scrubbed && countProbePattern(buf, part->size, old_pat, 16) == 0 &&
                         countProbePattern(buf, part->size, new_pat, 17) == 0
                     ? F("ok")
                     : F("FAILED"));

  // The seam re-initialises the partition, and do_reset keeps serving commands in the same boot it
  // erased in, so "usable again" has to be true here and now - not only after the next reboot.
  uint8_t epoch[16];
  for (size_t i = 0; i < sizeof(epoch); ++i) epoch[i] = static_cast<uint8_t>(0x30 + i);
  uint8_t read_back[16];
  memset(read_back, 0, sizeof(read_back));
  const bool usable = u2f::keystore::store_epoch(epoch) && u2f::keystore::load_epoch(read_back) &&
                      memcmp(epoch, read_back, sizeof(epoch)) == 0;
  Serial.print(F("nvs probe: store usable in the same boot = "));
  Serial.println(usable ? F("ok") : F("FAILED"));

  // End where a factory reset ends: physically empty, so the next boot derives its own epoch instead
  // of one this probe wrote.
  Serial.print(F("nvs probe: final erase = "));
  Serial.println(u2f::keystore::erase_all() ? F("ok") : F("FAILED"));
  free(buf);
}
#endif  // U2F_NVS_PROBE

void setup() {
  Serial.begin(115200);
  delay(200);

  Serial.println(F("security_key-esp M4 CTAP2 GetInfo + U2F REGISTER/AUTHENTICATE"));
  Serial.print(F("chip = "));
  Serial.print(ESP.getChipModel());
  Serial.print(F(" rev "));
  Serial.println(ESP.getChipRevision());

  // Not a guess about platformio.ini: this is what reached the compiler, which
  // is the part a board JSON can silently override.
  Serial.print(F("USB stack = "));
  Serial.print(F(USB_STACK_NAME));
  Serial.print(F(", CDC_ON_BOOT = "));
  Serial.print(ARDUINO_USB_CDC_ON_BOOT);
  Serial.print(F(", Serial = "));
  Serial.println(serialBackend());

#if !ARDUINO_USB_MODE
  // micro-ecc has no default RNG on an embedded target and returns 0 rather than inventing one, so
  // this has to run before anything can generate a key or sign with one.
  u2f::keys::init();

  // A store written before the device keys moved to eFuse carries records that no longer unwrap, and
  // the old key pair is what marks it as such. Emptied here rather than in a command handler: at this
  // point in boot neither the PIN nor the counter has been read into RAM, so the wipe cannot leave a
  // module believing something the flash no longer holds (the project journal).
  if (!u2f::device_keys::migrateLegacyStore()) {
    Serial.println(F("legacy store present and NOT erased - its credentials cannot be read"));
  }

  // The PIN record moved out of the clear the same way the key pair did: it used to be
  // LEFT(SHA-256(pin), 16), which anyone reading the partition can guess at all day, and it is now a
  // MAC under the chip key. Needs neither the PIN nor a touch, so it happens here rather than the
  // next time the owner changes the PIN - which, for a PIN nobody changes, would be never.
  // After the store migration above on purpose: if that one emptied the store, there is nothing here
  // to re-key.
  if (!u2f::pin::migrateLegacyRecord()) {
    Serial.println(F("legacy PIN record present and NOT re-keyed - the PIN reads as unset"));
  }

  // Whether this chip can produce the device secret at all. Printed because it is the one piece of
  // state that cannot be read back over USB afterwards: a board whose key block was never burned
  // answers every REGISTER with a refusal that looks exactly like a bug, and the line is also how
  // the burn gets confirmed - it flips to "ready" on the next boot, with no ceremony and no touch.
  uint8_t secret_probe[u2f::device_secret::kLen];
  Serial.print(F("device secret = "));
  Serial.println(u2f::device_secret::load(secret_probe) ? F("ready") : F("NO KEY BLOCK"));
  memset(secret_probe, 0, sizeof(secret_probe));

#ifdef U2F_DEVICE_SECRET_PROBE
  // Asked before the one irreversible step of this stage, because a reflash cannot undo that step:
  // whether the ROM HMAC entry point works in this environment at all. On an unburned board the
  // answer is the return code and nothing else - the block is zero and its purpose is USER, so the
  // digest is neither secret nor usable, and load() above still (correctly) refuses.
  //
  // The digest itself is deliberately not printed. Before the burn it would be noise; after it, eight
  // bytes of the value every device key is derived from, in a console log, for no information that
  // rc and twice_same do not already give.
  int secret_rc = 0;
  const bool secret_stable = u2f::device_secret::probe(&secret_rc, secret_probe);
  Serial.print(F("hmac probe: purpose="));
  Serial.print(u2f::device_secret::probe_purpose());
  Serial.print(F(" rc="));
  Serial.print(secret_rc);
  Serial.print(F(" twice_same="));
  Serial.println(secret_stable ? F("yes") : F("no"));
  memset(secret_probe, 0, sizeof(secret_probe));
#endif

  // §6.5.5.1: "At power-up, the authenticator calls initialize for each pinUvAuthProtocol that it
  // supports" - a fresh key agreement key and a fresh pinUvAuthToken, both marked unused. After
  // keys::init() for the same reason as everything else here: it needs the RNG that call installs.
  // A failure means no ClientPIN exchange can complete this boot, which is why the answer is a
  // dead protocol rather than a half-initialised one.
  u2f::pin::initialize();

  // Installed before the USB device comes up: once enumerated, a host may send MSG at any moment,
  // and a window in which the answer would still be ERR_INVALID_CMD is indistinguishable from a
  // broken key the first time it happens. Same for CTAPHID_CBOR, which additionally decides the
  // capability bit INIT reports - so installing it late would also change what the host was told
  // about the device mid-enumeration.
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);

#if defined(U2F_PRESENCE_GPIO)
#if defined(U2F_PRESENCE_ACTIVE_LOW)
  pinMode(U2F_PRESENCE_GPIO, INPUT_PULLUP);
#else
  // No pull: the TTP223 drives its output push-pull, so the idle level is a real 0 and the internal
  // pull-up would only fight it. Measured on this sensor module 2026-11-10: the idle pin sits at 0
  // with no spurious edges over 7 s of polling.
  pinMode(U2F_PRESENCE_GPIO, INPUT);
#endif
  u2f::presence::set_source(&presenceFromGpio);
#elif defined(U2F_PRESENCE_ALWAYS)
  u2f::presence::set_source(&presenceAlways);
#endif
  Serial.print(F("presence source = "));
  Serial.print(presenceModeName());
#if defined(U2F_PRESENCE_GPIO)
  Serial.print(U2F_PRESENCE_GPIO);
#endif
  Serial.println();

  if (u2fBackendBegin()) {
    Serial.println(F("FIDO HID interface up (usage page 0xF1D0)"));
  } else {
    // Without a USB device there is nothing to answer on, so say it once instead of
    // letting the heartbeat imply a working key.
    Serial.println(F("USB DEVICE START FAILED - no HID interface"));
  }
  Serial.print(F("WINK advertised = "));
  Serial.println(u2f::transport::kSupportsWink ? F("yes") : F("no (no led driven yet)"));
  // The byte a host reads in U2FHID_INIT_RESP and forms its whole opinion of the key from, printed
  // both ways because it gets compared against a captured trace. 0x04 is CAPABILITY_CBOR; anything
  // without it means a browser will refuse the device in milliseconds and never say why
  // (the project journal).
  Serial.print(F("INIT caps = "));
  Serial.print(u2f::transport::advertised_caps());
  Serial.print(F(" (0x"));
  Serial.print(u2f::transport::advertised_caps(), HEX);
  Serial.println(F(")"));
#endif

  Serial.print(F("flash = "));
  Serial.print(ESP.getFlashChipSize() / (1024 * 1024));
  Serial.print(F(" MB @ "));
  Serial.print(ESP.getFlashChipSpeed() / 1000000);
  Serial.print(F(" MHz, mode "));
  Serial.print(ESP.getFlashChipMode());
  Serial.print(F(" ("));
  Serial.print(flashModeName(ESP.getFlashChipMode()));
  Serial.println(F(")"));

  Serial.print(F("psram found = "));
  Serial.println(psramFound() ? F("yes") : F("NO - qio_opi mismatch?"));
  Serial.print(F("psram size = "));
  Serial.print(ESP.getPsramSize() / (1024 * 1024));
  Serial.println(F(" MB"));

  Serial.print(F("sdk = "));
  Serial.println(ESP.getSdkVersion());

#ifdef U2F_CRED_PROBE
  // After the USB interface is up and the boot banner is out, so the numbers land in the same log a
  // bench run is read from. Nothing here talks to the host, so no finger is needed.
  probeCredentialCapacity();
#endif

#ifdef U2F_EFUSE_PROBE
  probeEfuseSecureBoot();
#endif

#ifdef U2F_NVS_PROBE
  // Same reason for the place: console only, no host, no touch.
  probeNvsOverwrite();
#endif
}

void loop() {
#if !ARDUINO_USB_MODE
  // Poll the HID endpoint and run the transport timers. This has to happen on every
  // iteration rather than once a second: a U2F host sends a multi-packet message one report
  // per millisecond, so a slow poll would time the message out on the host's side. The
  // heartbeat below is therefore time-gated instead of delay()-gated.
  u2f::transport::service();
#endif

#if defined(U2F_PRESENCE_GPIO) && defined(U2F_DEBUG)
  // Every change of the presence pin, printed as it happens. This is the wiring check that needs no
  // coordination with the bench: sampling the pin once per heartbeat would miss nearly every touch,
  // because a short touch of the TTP223 is a 74-110 ms pulse (measured on the same module,
  // 2026-11-10) while the beat below runs every 5000 ms. Watching for the change
  // instead costs one digitalRead per loop() iteration and catches all of them, held or brief.
  static int last_presence_lvl = -1;
  const int presence_lvl = digitalRead(U2F_PRESENCE_GPIO);
  if (presence_lvl != last_presence_lvl) {
    if (last_presence_lvl < 0) {
      Serial.print(F("presence first read "));
    } else {
      Serial.print(last_presence_lvl);
      Serial.print(F(" -> "));
    }
    Serial.print(presence_lvl);
    Serial.print(F(" at ms="));
    Serial.println(millis());
    last_presence_lvl = presence_lvl;
  }
#endif

  static uint32_t last_beat_ms = 0;
  if (millis() - last_beat_ms >= 5000) {
    last_beat_ms = millis();
    Serial.print(F("beat free heap = "));
    Serial.print(ESP.getFreeHeap());
    Serial.print(F(" B, free psram = "));
    Serial.print(ESP.getFreePsram());
    Serial.print(F(" B, loop stack min free = "));
    // High-water mark of the task that runs setup()/loop(), i.e. the task the whole command layer
    // and the ECDSA ladder execute on, in bytes never used since the task started. A signature
    // overflowing the stack is what took a USB core down once, on a smaller target; this is the one
    // number that says whether the same thing is close here, and it is cheap enough to keep in
    // every build rather than only in a debug one.
    Serial.print(uxTaskGetStackHighWaterMark(NULL));
    Serial.print(F(" B"));
#if defined(U2F_PRESENCE_GPIO) && defined(U2F_DEBUG)
    // The idle level, once per beat. Touches are logged as they happen above; this line is here
    // because "the pin is 0 while nobody is touching it" is the half of the check that a touch
    // cannot show, and because a stuck-high pin is exactly the failure that would leave the gate
    // permanently satisfied.
    Serial.print(F(", presence lvl="));
    Serial.print(digitalRead(U2F_PRESENCE_GPIO));
#endif
    Serial.println();
  }

#if ARDUINO_USB_MODE
  // No USB device to poll in this env; give the idle task some CPU rather than spinning
  // loop() as fast as it can run.
  delay(10);
#endif
}
