// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "keystore.h"

#include <string.h>

#include "esp_err.h"
#include "nvs.h"
#include "nvs_flash.h"

// Board side of the keystore seam. nvs_flash_init() belongs to the Arduino core in app_main and is
// not called here, with one deliberate exception: erase_all() re-initialises the partition after
// physically erasing it, which is the only way that seam has of removing bytes rather than
// unlinking them (see the comment on it).

namespace u2f {
namespace keystore {
namespace {

// NVS caps a namespace at 15 characters and a key at 15 as well.
constexpr char kNamespace[] = "u2fkey";
constexpr char kKeyWrap[] = "wrap";
constexpr char kKeyMac[] = "mac";
constexpr char kKeyCounter[] = "ctr";
constexpr char kKeyPinHash[] = "pinh";
constexpr char kKeyPinRetries[] = "pinr";
constexpr char kKeyEpoch[] = "epch";
constexpr size_t kKeyLen = 16;
constexpr size_t kEpochLen = 16;

// "c00" .. "c63". Three characters, far inside the 15-character key limit, and the leading letter
// keeps them from colliding with the four-letter names above.
void credential_key(uint8_t slot, char out[5]) {
  out[0] = 'c';
  out[1] = static_cast<char>('0' + (slot / 10));
  out[2] = static_cast<char>('0' + (slot % 10));
  out[3] = '\0';
}

}  // namespace

bool legacy_pair_present() {
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READONLY, &handle) != ESP_OK) return false;

  // Length only - the value is not needed, and copying a key that is about to be erased into a
  // stack buffer to discover it exists is the kind of detail that gets repeated.
  size_t wrap_len = 0;
  size_t mac_len = 0;
  const esp_err_t read_wrap = nvs_get_blob(handle, kKeyWrap, nullptr, &wrap_len);
  const esp_err_t read_mac = nvs_get_blob(handle, kKeyMac, nullptr, &mac_len);
  nvs_close(handle);

  // Both halves, at their length. A store holding one without the other is a half-written pair from
  // the old store_keys() rollback path, and it is not "a store older than the scheme" - it is a
  // broken store, which the erase below is also the right answer for. That answer is reached from
  // the other side though: such a store cannot mint anything either, so nothing here depends on
  // catching it.
  return read_wrap == ESP_OK && read_mac == ESP_OK && wrap_len == kKeyLen && mac_len == kKeyLen;
}

bool load_epoch(uint8_t epoch[16]) {
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READONLY, &handle) != ESP_OK) return false;
  size_t len = kEpochLen;
  const esp_err_t err = nvs_get_blob(handle, kKeyEpoch, epoch, &len);
  nvs_close(handle);
  return err == ESP_OK && len == kEpochLen;
}

bool store_epoch(const uint8_t epoch[16]) {
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READWRITE, &handle) != ESP_OK) return false;
  esp_err_t err = nvs_set_blob(handle, kKeyEpoch, epoch, kEpochLen);
  // The commit is not ceremony. An epoch that lives only in NVS's RAM page means a replug leaves the
  // device deriving keys it can no longer reproduce, and every handle minted since boot stops
  // unwrapping - the same failure store_keys() used to guard against from the other side.
  if (err == ESP_OK) err = nvs_commit(handle);
  nvs_close(handle);
  return err == ESP_OK;
}

bool load_counter(uint32_t* out) {
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READONLY, &handle) != ESP_OK) return false;
  const esp_err_t err = nvs_get_u32(handle, kKeyCounter, out);
  nvs_close(handle);
  return err == ESP_OK;
}

bool store_counter(uint32_t value) {
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READWRITE, &handle) != ESP_OK) return false;
  esp_err_t err = nvs_set_u32(handle, kKeyCounter, value);
  // The counter is the one value here whose loss is a security problem rather than an annoyance -
  // see src/counter.h - so it is committed on every increment, not batched.
  if (err == ESP_OK) err = nvs_commit(handle);
  nvs_close(handle);
  return err == ESP_OK;
}

bool load_pin(uint8_t* value, uint8_t* len, uint8_t* retries) {
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READONLY, &handle) != ESP_OK) return false;

  size_t stored_len = kPinRecordMaxLen;
  uint8_t stored_retries = 0;
  const esp_err_t read_hash = nvs_get_blob(handle, kKeyPinHash, value, &stored_len);
  const esp_err_t read_retries = nvs_get_u8(handle, kKeyPinRetries, &stored_retries);
  nvs_close(handle);

  // Both halves or neither, for the reason in src/keystore.h: a hash with no counter would let a PIN
  // be verified with a retry budget of whatever the caller happened to leave in the out-parameter.
  if (read_hash != ESP_OK || read_retries != ESP_OK) return false;
  if (stored_len == 0 || stored_len > kPinRecordMaxLen) return false;
  *len = static_cast<uint8_t>(stored_len);
  *retries = stored_retries;
  return true;
}

bool store_pin(const uint8_t* value, uint8_t len, uint8_t retries) {
  if (value == nullptr || len == 0 || len > kPinRecordMaxLen) return false;
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READWRITE, &handle) != ESP_OK) return false;
  esp_err_t err = nvs_set_blob(handle, kKeyPinHash, value, len);
  if (err == ESP_OK) err = nvs_set_u8(handle, kKeyPinRetries, retries);
  if (err == ESP_OK) err = nvs_commit(handle);
  if (err != ESP_OK) {
    // A stored hash whose retry counter did not make it would be a PIN with an undefined retry
    // budget, so the half-write is undone rather than left for the next boot to interpret. Open and
    // committed for the reason spelled out in store_keys above.
    nvs_erase_key(handle, kKeyPinHash);
    nvs_erase_key(handle, kKeyPinRetries);
    nvs_commit(handle);
  }
  nvs_close(handle);
  return err == ESP_OK;
}

bool store_credential(uint8_t slot, const Credential& cred) {
  if (slot >= kCredentialSlots) return false;

  // The layout itself lives in src/keystore_record.cpp, which the host tests compile too; this
  // function's job is NVS only. A 0 here means the record as given does not fit the format, which is
  // a caller bug rather than a full partition, and is refused the same way either way.
  uint8_t blob[kCredentialRecordMaxBytes];
  const size_t len = encode_credential(cred, blob, sizeof(blob));
  if (len == 0) return false;

  char key[5];
  credential_key(slot, key);
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READWRITE, &handle) != ESP_OK) return false;
  esp_err_t err = nvs_set_blob(handle, key, blob, len);
  // Committed here rather than batched, and for a different reason than the counter: a discoverable
  // credential is one the client was told exists but holds no handle for, so a reboot that lost the
  // write leaves nothing on the host to retry with.
  if (err == ESP_OK) err = nvs_commit(handle);
  nvs_close(handle);
  return err == ESP_OK;
}

bool load_credential(uint8_t slot, Credential* out) {
  if (slot >= kCredentialSlots || out == nullptr) return false;

  char key[5];
  credential_key(slot, key);
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READONLY, &handle) != ESP_OK) return false;
  uint8_t blob[kCredentialRecordMaxBytes];
  size_t len = sizeof(blob);
  const esp_err_t err = nvs_get_blob(handle, key, blob, &len);
  nvs_close(handle);
  if (err != ESP_OK) return false;
  return decode_credential(blob, len, out);
}

bool erase_credential(uint8_t slot) {
  if (slot >= kCredentialSlots) return false;
  char key[5];
  credential_key(slot, key);
  nvs_handle_t handle;
  if (nvs_open(kNamespace, NVS_READWRITE, &handle) != ESP_OK) return false;
  // An empty slot answers ESP_ERR_NVS_NOT_FOUND, which is what makes this return false for "there
  // was nothing to delete" - the distinction authenticatorReset and credential management both want.
  esp_err_t err = nvs_erase_key(handle, key);
  if (err == ESP_OK) err = nvs_commit(handle);
  nvs_close(handle);
  return err == ESP_OK;
}

bool erase_all() {
  // Physical, not nvs_erase_all(). A logical erase unlinks items and leaves their bytes where they
  // are, and the bench probe in src/main.cpp (U2F_NVS_PROBE, the project journal) measured exactly that:
  // overwriting a 16-byte record with a 17-byte one, 5000 further writes to the same namespace and
  // nvs_erase_all itself all left the abandoned value findable in the partition. What is abandoned
  // here is not only a PIN hash - before the device keys moved to eFuse, wrap and mac were stored in
  // this namespace in the clear, together with the records wrapped under them, and
  // device_keys::migrateLegacyStore() calls this function for the one job of getting rid of them.
  //
  // The whole "nvs" partition goes, not just kNamespace, and on this build that is the same set of
  // bytes: this file holds the only nvs_open() call in the image, and the core does nothing with NVS
  // in app_main but initialise it - physically erasing that same partition itself when the initialise
  // fails (cores/esp32/esp32-hal-misc.c:336-343), so the erase-then-init sequence below is the core's
  // own pattern rather than a new one.
  //
  // nvs_flash_erase() de-initialises the partition, so no handle may be open across it; every seam
  // function above opens and closes its own, and do_reset runs between commands. If either call
  // fails, the store is reported as not erased, which is what do_reset needs in order to leave the
  // device exactly as it was instead of announcing an empty key it did not achieve.
  if (nvs_flash_erase() != ESP_OK) return false;
  return nvs_flash_init() == ESP_OK;
}

}  // namespace keystore
}  // namespace u2f
