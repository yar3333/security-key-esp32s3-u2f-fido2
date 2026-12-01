// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "ctap2.h"

#include <string.h>

#include <Arduino.h>  // millis(), for the §6.3 window; Serial, for log_ctap_option below
#include "uECC.h"

#include "../doc/attestation/attestation_blob.h"
#include "cbor.h"
#include "counter.h"
#include "credrandom.h"
#include "der.h"
#include "device_keys.h"
#include "entropy.h"
#include "hmac.h"
#include "keyhandle.h"
#include "keystore.h"
#include "keys.h"
#include "pin.h"
#include "presence.h"
#include "sha256.h"
#include "u2f_transport.h"

// As in src/u2f_transport.cpp: off unless the build says otherwise. The debug image is what a bench
// measurement is taken with, and a release image must not pull Serial into this file because of it.
#ifndef U2F_DEBUG
#define U2F_DEBUG 0
#endif

// A resident record's credential id IS the wrapped key handle, and the two headers define the size
// apart from each other because keystore.h stays free of the crypto headers. If keyhandle::kSize
// ever moves, every record already written to NVS stops matching, so this is a build failure rather
// than a board that silently cannot find its own credentials.
static_assert(u2f::keystore::kCredentialIdLen == u2f::keyhandle::kSize,
              "resident credential id and keyhandle::kSize have to be one number");

namespace u2f {
namespace ctap2 {

const uint8_t kAaguid[16] = {0x6f, 0x98, 0x43, 0x3e, 0x7b, 0x31, 0xc6, 0xea,
                             0xe8, 0xaa, 0x77, 0x39, 0xbc, 0x06, 0xb8, 0x67};

namespace {

// Response scratch. Static for the transport's reason: this runs inside a USB transaction, where
// allocating is the wrong tool. Sized at the CTAP2 default message size (§8) so the buffer is never
// the reason a later command's answer does not fit; GetInfo itself uses about 120 bytes of it.
uint8_t tx_buf[1024];

#if U2F_DEBUG
// What the platform asked for, in the platform's own words, before this device has decided anything.
// The only way to measure the question the spec text leaves open: which names the browser puts in
// options, and whether "uv" is among them at all. The page does not see this - its choice is handled
// lower down, in the platform - while §6.1 separates "uv absent" from "uv equals false", so the
// difference is real and it is on the wire.
void log_ctap_option(const char* cmd, const uint8_t* name, uint16_t len, bool value) {
  Serial.print(F("ctap2 "));
  Serial.print(cmd);
  Serial.print(F(" option "));
  Serial.write(name, len);
  Serial.print(F("="));
  Serial.println(value ? F("true") : F("false"));
}
#endif

// Credential scratch, one static per working buffer rather than a shared arena: the phases are
// sequential, but on this board there is RAM enough for the readable version, and the same reasoning
// is already written down in src/u2f_commands.cpp. The private key is a separate object rather than
// a local because it has to be zeroed on every exit path, and that is one place easier to get right
// than one memset per branch.
uint8_t g_priv[32];
uint8_t g_pub[64];  // X||Y as uECC produces it; the 0x04 prefix is added where the wire wants one
uint8_t g_handle[keyhandle::kSize];
uint8_t g_handle_scratch[keyhandle::kScratchBytes];
uint8_t g_sign_scratch[keys::kScratchBytes];
uint8_t g_raw_sig[64];
uint8_t g_der[der::kMaxSigLen];
uint8_t g_rp_id_hash[32];
uint8_t g_hash[32];

void wipe_priv() { memset(g_priv, 0, sizeof(g_priv)); }

void reply_status(uint32_t cid, uint8_t status) {
#if U2F_DEBUG
  // The outcome of a command is printed here rather than at each point of refusal: reply_status is a
  // single function, so the log carries the answer of every CTAP command - including one that ended
  // before it reached option parsing. Without this, the 2026-11-18 run could not tell "the device
  // answered with an error" from "there was no command at all".
  Serial.print(F("ctap2 -> 0x"));
  Serial.println(status, HEX);
#endif
  tx_buf[0] = status;
  transport::send(cid, u2fhid::kCmdCbor, tx_buf, 1);
}

// Whether a PIN record exists. Two places ask, and for the same reason: GetInfo's clientPin option ID
// means exactly this (§6.4: true = capable and PIN set, false = capable and not set yet, absent = not
// capable), and §6.1's makeCredUvNotRqd step keys its PUAT_REQUIRED rule off the authenticator being
// "protected by some form of user verification", which §3 spells out as clientPin present and true
// together with pinUvAuthToken present and true.
bool pin_is_set() {
  pin::Stored st;
  return pin::load(&st);
}

// How many worst-case resident records this NVS partition takes. Measured rather than divided out
// of the partition size: NVS spends a header on every entry and keeps pages free to garbage-collect
// into, so arithmetic on 20 KB answers a different question.
//
// 2026-11-18, with the U2F_CRED_PROBE image: the board held 4 records and took exactly 44 more of
// 230 bytes (a 64-byte user handle plus a 32-byte relying party id, both at their ceilings) before
// refusing - 48 in total. Earlier the same day, before the record grew the 33 bytes that rp.id costs
// worst-case, the same probe reported 3 + 51 = 54; the ceiling moved with the record size, which is
// the point of measuring it instead of dividing the partition by something. The ceiling is on
// records, not on free bytes, which is what makes "capacity minus what is stored" the right shape for
// 0x14 rather than a guess that happens to be low.
constexpr uint8_t kResidentRecordCapacity = 48;

// How many resident records the store holds. One scan of every slot, so 64 NVS reads at the ~1.8 ms
// the probe measured - call it 120 ms on a full store.
//
// Computed rather than kept as a count in RAM because a count is a second copy of the truth about the
// store, the thing this file has turned down twice already for the same reason.
uint8_t used_resident_credentials() {
  uint8_t used = 0;
  keystore::Credential rec{};
  for (uint8_t slot = 0; slot < keystore::kCredentialSlots; ++slot) {
    if (keystore::load_credential(slot, &rec)) ++used;
  }
  return used;
}

// §6.4 key 0x14 remainingDiscoverableCredentials: the estimated number of ADDITIONAL discoverable
// credentials that will fit. The spec wants the estimate made as if every future credential had
// maximally-sized fields and as if none of them overwrote an existing record - both of which the
// constant above already assumes, since it was measured with 64-byte handles and with the occupied
// slots skipped rather than reused.
uint8_t remaining_resident_credentials() {
  const uint8_t used = used_resident_credentials();
  return used >= kResidentRecordCapacity ? 0 : static_cast<uint8_t>(kResidentRecordCapacity - used);
}

// §6.4 authenticatorGetInfo.
//
// Map keys are written in ascending numeric order, which for single-byte unsigned keys is exactly
// the canonical order §8 requires, so no sorting step is needed and none is pretending to be.
void reply_get_info(uint32_t cid) {
  cbor::Writer w(tx_buf + 1, static_cast<uint16_t>(sizeof(tx_buf) - 1));

  // Eleven members: 0x01 versions, 0x02 extensions, 0x03 aaguid, 0x04 options, 0x05 maxMsgSize,
  // 0x06 pinUvAuthProtocols, 0x07 maxCredentialCountInList, 0x08 maxCredentialIdLength,
  // 0x09 transports, 0x0D minPINLength, 0x14 remainingDiscoverableCredentials.
  w.begin_map(11);

  // 0x01 versions. "FIDO_2_0" is a claim about what this build answers, not decoration: a client
  // that sees it sends credential commands. Since M4b it is true - MakeCredential and GetAssertion
  // are implemented below - and if either is ever built back out, this string has to go with it,
  // because a client that believes it and gets CTAP1_ERR_INVALID_COMMAND is worse off than one that
  // was never told. "U2F_V2" stays because the U2F path over CTAPHID_MSG is still there and still
  // what a legacy client reaches.
  w.unsigned_int(0x01);
  w.begin_array(2);
  w.text_string("FIDO_2_0");
  w.text_string("U2F_V2");

  // 0x02 extensions. §12.1's and §12.5's feature-detection claim, and like "FIDO_2_0" above it is a
  // promise about what this build answers rather than a wish: MakeCredential reads credProtect, the
  // record persists it, and §6.2 steps 7.4 and 7.5 enforce it; MakeCredential reads hmac-secret and
  // GetAssertion hands the secret back. An empty array was the honest answer until the enforcement
  // landed; keeping it now would hide a working extension from every client that looks here before it
  // sends one.
  //
  // The order is the one canonical CBOR would use for two 11-character keys - "credProtect" before
  // "hmac-secret" - which is also the order the same pair takes inside an authData map.
  w.unsigned_int(0x02);
  w.begin_array(2);
  w.text_string("credProtect");
  w.text_string("hmac-secret");

  // 0x03 aaguid.
  w.unsigned_int(0x03);
  w.byte_string(kAaguid, sizeof(kAaguid));

  // 0x04 options. Text keys in canonical order - shorter first, then byte-wise: "rk", "up", "plat",
  // "credMgmt", "clientPin", "pinUvAuthToken".
  //
  // rk=true since 2026-11-18: MakeCredential stores a discoverable credential when the option asks,
  // so this is a promise the command keeps rather than a capability nobody implements. It is also
  // what §6.1 step 5.4 reads before accepting rk=true - while GetInfo said false, the same request
  // was refused with UNSUPPORTED_OPTION, and the two halves had to change together. up=true is the
  // touch sensor. plat=false because there is no platform-attached authenticator here.
  //
  // credMgmt=true is §6.8.1's feature detection for authenticatorCredentialManagement, and it is
  // load-bearing in both directions: without it a 2.1 platform never sends 0x0A, and §6.5.5.7.2
  // refuses to grant the cm permission that authorizes it. So this line and the 0x09 grant below are
  // one change, not two - which is also why the command could not land before the record learned the
  // relying party's name, since enumerateRPsBegin has nothing else to answer with.
  //
  // clientPin is a state, not a constant. §6.4: present and true means "capable of accepting a PIN
  // from the client and PIN has been set", present and false means capable but not yet set, absent
  // means not capable. So this reports whether a PIN record exists, and a board fresh from the flash
  // advertises false until setPIN runs.
  //
  // pinUvAuthToken=true is what makes getPinUvAuthTokenUsingPinWithPermissions (0x09) mandatory -
  // §6.5.5.7.2: "This subCommand MUST be implemented if the authenticator includes both clientPin and
  // pinUvAuthToken Option IDs set to true" - and that subcommand is implemented. alwaysUv stays
  // absent, which is the honest answer and also the load-bearing one: the project journal records that the
  // blanket "no pinUvAuthParam and uv false or absent -> CTAP2_ERR_PUAT_REQUIRED" rule is nested
  // inside alwaysUv, so not advertising it is a policy choice with a consequence, not an oversight.
  w.unsigned_int(0x04);
  w.begin_map(6);
  w.text_string("rk");
  w.boolean(true);
  w.text_string("up");
  w.boolean(true);
  w.text_string("plat");
  w.boolean(false);
  w.text_string("credMgmt");
  w.boolean(true);
  w.text_string("clientPin");
  w.boolean(pin_is_set());
  w.text_string("pinUvAuthToken");
  w.boolean(true);

  // 0x05 maxMsgSize: what the transport will actually reassemble, which is also the §8 default
  // floor. A client is allowed to send nothing larger, so this number is a promise, not a wish.
  w.unsigned_int(0x05);
  w.unsigned_int(transport::kRxMax);

  // 0x06 pinUvAuthProtocols: "List of supported PIN/UV auth protocols in order of decreasing
  // authenticator preference. MUST NOT contain duplicate values nor be empty if present." Both are
  // implemented now, so both are advertised - and the order is a real preference rather than a
  // listing: a client takes the first entry it speaks, and this one is asked to prefer the protocol
  // whose MAC is the whole HMAC over the one that truncates it to 16 bytes. Nothing on this device
  // behaves differently between the two, which is what makes the choice free; the host test pins the
  // order down so that changing it has to be a decision and not a reordering.
  w.unsigned_int(0x06);
  w.begin_array(2);
  w.unsigned_int(pin::kProtocol2);
  w.unsigned_int(pin::kProtocol);

  // 0x07 maxCredentialCountInList: the count this build actually enforces on allowList/excludeList,
  // refused there with CTAP2_ERR_LIMIT_EXCEEDED. Advertised for the same reason maxMsgSize is - a
  // client that has to guess a limit either sends too much and collects an error it cannot explain,
  // or splits a list that would have been fine.
  //
  // The key number comes from the spec table, not from the next free slot: 0x07 is
  // maxCredentialCountInList and 0x0A is algorithms. The first draft of this block used 0x0A, which
  // a client reads as an array of PublicKeyCredentialParameters and gets an integer instead.
  w.unsigned_int(0x07);
  w.unsigned_int(kMaxCredentialCountInList);

  // 0x08 maxCredentialIdLength: the wrapped key handle is fixed-size, so this is exact rather than
  // an upper bound a client has to probe for.
  w.unsigned_int(0x08);
  w.unsigned_int(keyhandle::kSize);

  // 0x09 transports.
  w.unsigned_int(0x09);
  w.begin_array(1);
  w.text_string("usb");

  // 0x0D minPINLength. §6.4: "it MUST be present if the authenticator supports
  // authenticatorClientPIN" - which this one does, so the member is a requirement and GetInfo had
  // been missing it since the PIN went in. Found 2026-11-18 while reading the same table for
  // resident-key capacity, where 0x0D turns out to be minPINLength and not, as an earlier note in
  // this project assumed, a count of storable credentials (that is 0x14
  // remainingDiscoverableCredentials, and it is optional).
  //
  // The value is the constant setPIN and changePIN enforce further down, so the advertised floor is
  // the enforced one rather than a number picked for the response. It is constant because the
  // setMinPINLength subcommand is not implemented: nothing can move this value on a device with no
  // display and no configuration channel.
  w.unsigned_int(0x0D);
  w.unsigned_int(pin::kMinPinCodePoints);

  // 0x14 remainingDiscoverableCredentials. Optional in §6.4, and present here because the number
  // was measured rather than assumed - and because the spec gives it a job: at zero, "platforms
  // SHOULD create non-discoverable credentials if possible", which is the client backing off before
  // the token has to answer KEY_STORE_FULL rather than after.
  w.unsigned_int(0x14);
  w.unsigned_int(remaining_resident_credentials());

  if (!w.ok()) {
    // Nothing went on the wire yet, so the only honest answer is that the device failed. A
    // truncated GetInfo would be read as a malformed CBOR stream by the client.
    reply_status(cid, kErrOther);
    return;
  }

  tx_buf[0] = kOk;
  transport::send(cid, u2fhid::kCmdCbor, tx_buf, static_cast<uint16_t>(1 + w.size()));
}

// ---------------------------------------------------------------------------
// The credential commands
// ---------------------------------------------------------------------------

// WebAuthn §6.1 flags. Bit 0 is UP, bit 2 is UV, bit 6 is AT ("attested credential data included").
// The RFU bits and BE/BS stay zero: this is a roaming key whose credentials never leave the chip, so
// they are neither backup-eligible nor backed up, and §6.1 requires the RFU bits to be zero rather
// than merely permitting it.
constexpr uint8_t kFlagUp = 0x01;
constexpr uint8_t kFlagUv = 0x04;
constexpr uint8_t kFlagAt = 0x40;
// WebAuthn L3 §6.1: "EX" - extension data is appended after the last field of authData. Set only
// together with that data, because a client that sees the bit and finds nothing after the COSE key
// has to stop parsing the whole structure.
constexpr uint8_t kFlagEx = 0x80;

// COSE_Key labels and the ES256 algorithm id, the way WebAuthn §8.6 reads them back out of
// attestedCredentialData. The negative labels are why cbor::Writer grew a signed_int(): -7 encodes
// as 0x26, and a writer that could only emit major type 0 could not produce a credential public key
// at all.
constexpr int32_t kCoseKty = 1;
constexpr int32_t kCoseAlg = 3;
constexpr int32_t kCoseCrv = -1;
constexpr int32_t kCoseX = -2;
constexpr int32_t kCoseY = -3;
constexpr uint32_t kKtyEc2 = 2;
constexpr uint32_t kCrvP256 = 1;
constexpr int32_t kAlgEs256 = -7;

// rpIdHash. CTAP2 sends the RP id as a string in both credential commands - §6.1 rp (0x02).id and
// §6.2 rpId (0x01) - and hashing it is the device's job.
void hash_rp_id_into(const uint8_t* rp_id, uint16_t len, uint8_t out[32]) {
  Sha256Ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, rp_id, len);
  sha256_final(&ctx, out);
}

void hash_rp_id(const uint8_t* rp_id, uint16_t len) { hash_rp_id_into(rp_id, len, g_rp_id_hash); }

// Same hook the U2F layer installs: keep-alives at the spec's cadence, and notice a CANCEL.
bool keepalive_pump() { return transport::pump_active_transaction(u2fhid::kKeepaliveUpNeeded); }

// A gate that did not grant presence is two different answers, and the host needs them apart: the
// transaction was cancelled (§11.2.9.1.5, "the ... request that is being cancelled SHALL be
// responded to with CTAP2_ERR_KEEPALIVE_CANCEL") or nobody touched the pad in time. Read
// presence::diagnostics immediately after wait() returns, before anything else can overwrite it.
uint8_t presence_refused() {
  return presence::diagnostics.cancelled ? kErrKeepaliveCancel : kErrUserActionTimeout;
}

// A failed CBOR read is one of two answers, and the client is the one that has to act on it:
// CTAP2_ERR_CBOR_UNEXPECTED_TYPE when the slot held a different type, CTAP2_ERR_INVALID_CBOR when
// the bytes were not the canonical encoding at all - a non-minimal head, a key out of order, a
// container whose items do not add up.
uint8_t reader_error(const cbor::Reader& r) {
  return r.type_error() ? kErrCborUnexpectedType : kErrInvalidCbor;
}

// The COSE_Key for the key in g_pub, in canonical key order: major type 0 labels first (1, 3),
// then major type 1 (-1, -2, -3 as 0x20, 0x21, 0x22). That is the order the §8.6 verifier walks and
// the order the WebAuthn spec's own worked example encodes, and it is not the order a naive
// "sort by absolute value" would produce.
bool write_cose_key(cbor::Writer* w) {
  return w->begin_map(5) && w->signed_int(kCoseKty) && w->unsigned_int(kKtyEc2) &&
         w->signed_int(kCoseAlg) && w->signed_int(kAlgEs256) && w->signed_int(kCoseCrv) &&
         w->unsigned_int(kCrvP256) && w->signed_int(kCoseX) && w->byte_string(g_pub, 32) &&
         w->signed_int(kCoseY) && w->byte_string(g_pub + 32, 32);
}

// §6.5.7 overrides four functions of the protocol and changes three lengths along with them: the
// shared secret (32 -> 64), every MAC (16 -> 32), and every ciphertext (a random IV in front). So the
// command layer has to carry one number to every cryptographic call it makes, and this is the single
// dispatch that does it.
//
// One place rather than `if (proto == 2)` at each call site, because the pairs must not drift: a
// verify() that knows about protocol two beside a decrypt() that does not is a wrong-MAC failure with
// nothing to show for it at either end.
//
// It sits up here, above both users - the credential commands' pinUvAuthParam check and
// authenticatorClientPIN - because both route through it and neither should have to know where the
// other one is.
namespace pinwire {

uint16_t macLen(uint8_t protocol) {
  return protocol == pin::kProtocol2 ? pin::kMac2Len : pin::kMacLen;
}

bool decapsulate(uint8_t protocol, const uint8_t peer[pin::kPubLen],
                 uint8_t secret[pin::kSecret2Len]) {
  return protocol == pin::kProtocol2 ? pin::decapsulate2(peer, secret) : pin::decapsulate(peer, secret);
}

// A pinAuth, keyed with the shared secret - the authenticatorClientPIN subcommands. The length is
// checked here rather than at the call sites because it is part of what the protocol selects, and a
// caller that compared lengths itself could compare the wrong protocol's.
bool verifyAuth(uint8_t protocol, const uint8_t secret[pin::kSecret2Len], const uint8_t* msg,
                uint16_t msg_len, const uint8_t* mac, uint16_t mac_len) {
  if (mac_len != macLen(protocol)) return false;
  return protocol == pin::kProtocol2
             ? pin::verify2(secret, pin::kSecret2Len, msg, msg_len, mac)
             : pin::verify(secret, pin::kSecretLen, msg, msg_len, mac);
}

// A pinUvAuthParam, keyed with the token rather than the shared secret: the credential commands and
// authenticatorCredentialManagement. Same length rule, different key, and §6.5.6's rule that a token
// never put into use authenticates nothing comes along with pin::verify either way.
bool verifyTokenAuth(uint8_t protocol, const uint8_t* token, uint8_t token_len, const uint8_t* msg,
                     uint16_t msg_len, const uint8_t* mac, uint16_t mac_len) {
  if (mac_len != macLen(protocol)) return false;
  return protocol == pin::kProtocol2 ? pin::verify2(token, token_len, msg, msg_len, mac)
                                     : pin::verify(token, token_len, msg, msg_len, mac);
}

// One ciphertext field of a request (newPinEnc, pinHashEnc). Protocol two puts an IV in front of it,
// so the plaintext is shorter than what arrived and the caller has to be told which length it got -
// "is this a padded PIN" is a question about the plaintext.
//
// The bound is checked here rather than at the call sites for the same reason the MAC length is: the
// amount of output a given input produces is itself protocol-dependent, and a caller that sized its
// buffer against the ciphertext would overflow by an IV on one protocol and refuse a legal message on
// the other.
bool decryptField(uint8_t protocol, const uint8_t secret[pin::kSecret2Len], const uint8_t* in,
                  uint16_t in_len, uint8_t* out, uint16_t out_cap, uint16_t* plain_len) {
  const uint16_t overhead = (protocol == pin::kProtocol2) ? pin::kIvLen : 0;
  if (in_len <= overhead) return false;
  const uint16_t plain = static_cast<uint16_t>(in_len - overhead);
  if (plain > out_cap) return false;
  if (protocol == pin::kProtocol2) {
    if (!pin::decrypt2(secret, in, out, in_len)) return false;
  } else if (!pin::decrypt(secret, in, out, in_len)) {
    return false;
  }
  *plain_len = plain;
  return true;
}

// One ciphertext field of a response (pinTokenEnc, the hmac-secret output): encrypt and report how
// many bytes were written, or 0. The length is the caller's because what goes in differs - a token on
// one side, one or two HMAC outputs on the other - while the IV in front of it is not.
//
// `out` must not overlap `in`. Protocol two writes the IV into the head of `out` and then the
// ciphertext behind it, so an in-place call at the same base address would have block i-1's
// ciphertext land on block i's plaintext before it is read.
uint16_t encryptField(uint8_t protocol, const uint8_t secret[pin::kSecret2Len], const uint8_t* in,
                      uint8_t* out, uint16_t n) {
  if (protocol == pin::kProtocol2) {
    return pin::encrypt2(secret, in, out, n) ? static_cast<uint16_t>(n + pin::kIvLen) : 0;
  }
  return pin::encrypt(secret, in, out, n) ? n : 0;
}

}  // namespace pinwire

// The pinUvAuth parameters of a credential command, as the parameter loop collects them. `param`
// points into the received message, which every use below does while that buffer is still live.
struct PinUvParams {
  const uint8_t* param = nullptr;
  uint16_t param_len = 0;
  uint32_t protocol = 0;
  bool protocol_present = false;
  bool present() const { return param != nullptr; }
};

// §6.1 step 3 and §6.2 step 3, worded identically and both run before the rest of the request is
// judged - which is why this is not folded into the verification below: a request with an unusable
// protocol version is refused before the authenticator spends a MAC on it.
uint8_t pin_uv_protocol_error(const PinUvParams& p) {
  if (!p.present()) return kOk;
  if (!p.protocol_present) return kErrMissingParameter;
  if (p.protocol != pin::kProtocol && p.protocol != pin::kProtocol2) {
    return kErrInvalidParameter;  // CTAP1_ERR_INVALID_PARAMETER
  }
  return kOk;
}

// §6.1 step 11 / §6.2 step 6, the checks a presented pinUvAuthParam has to survive.
//
// The two commands list the same checks in a different order - MakeCredential tests the permission
// before the verified flag, GetAssertion after it - and every failure is the same status byte, so
// one function serves both. The order below is MakeCredential's; it only decides which
// CTAP2_ERR_PIN_AUTH_INVALID a request that fails twice reports.
//
// On kOk the caller sets the "uv" bit: §6.1 "If userVerifiedFlagValue is true then set the 'uv' bit
// to true in the response", §6.2 "If the verification returns success, set the 'uv' bit to true in
// the response".
uint8_t check_pin_uv_auth_param(const PinUvParams& p, const uint8_t client_data_hash[32],
                                const uint8_t rp_id_hash[32], uint8_t permission) {
  // The MAC is over clientDataHash alone - §6.1: "Result of calling authenticate(pinUvAuthToken,
  // clientDataHash)" - and pin::verify carries §6.5.6's rule that a token never put into use
  // authenticates nothing, so a platform that guessed the token bytes without a getPinToken fails
  // here rather than at the permission check below.
  //
  // The length travels with the protocol: 16 bytes for one (§6.5.6: "signature is 16 bytes and is
  // equal to the first 16 bytes of the result"), the whole HMAC for two. It is checked inside the
  // dispatch because `param` points into the client's buffer, and one shorter than the MAC this
  // request's protocol expects must not be read as though it were one.
  if (!pinwire::verifyTokenAuth(static_cast<uint8_t>(p.protocol), pin::token(), pin::kTokenLen,
                                client_data_hash, 32, p.param, p.param_len)) {
    return kErrPinAuthInvalid;
  }

  // "Verify that the pinUvAuthToken has the mc permission" / "... the ga permission".
  if ((pin::tokenPermissions() & permission) == 0) return kErrPinAuthInvalid;

  // §6.5.2.1: the permissions RP ID is null until the first operation binds it, and from then on the
  // token is only good for that relying party.
  if (pin::hasPermissionsRpId()) {
    if (memcmp(pin::permissionsRpId(), rp_id_hash, 32) != 0) return kErrPinAuthInvalid;
  }

  if (!pin::userVerified()) return kErrPinAuthInvalid;

  // "If the pinUvAuthToken does not have a permissions RP ID associated: Associate the request's
  // rp.id parameter value with the pinUvAuthToken as its permissions RP ID." After the checks, so a
  // request that was refused for another reason cannot be the one that decides who the token
  // belongs to. bindPermissionsRpId() binds once and ignores later calls.
  pin::bindPermissionsRpId(rp_id_hash);
  return kOk;
}

// §6.1 step 17: keep the credential the token is about to hand out, so that a later GetAssertion
// with an empty allowList can be answered from the token's own storage.
//
// The slot is found by asking every one of them. Records are addressed by slot rather than by id
// (src/keystore.h explains why), so "which slot is free" and "does this rp.id + account id already
// have one" have the same answer only if somebody looks - and step 17.2 wants the second question
// asked first, because re-registering the same account overwrites rather than eats another slot.
//
// Cost, measured on the board 2026-11-18 while probing capacity: one NVS open-read-close is about
// 2-3 ms there, so a full scan of kCredentialSlots is a fifth of a second at worst. That is inside
// the second this command already spends on the key pair and the attestation signature, and the
// alternative - a RAM map of used slots - would be a second copy of the truth able to disagree with
// the records it claims to index.
uint8_t store_resident_credential(const uint8_t* rp_id_hash, const uint8_t* rp_id,
                                  uint16_t rp_id_len, const uint8_t* user_id,
                                  uint16_t user_id_len, const uint8_t* cred_id,
                                  uint8_t cred_protect) {
  // WebAuthn 5.1 caps user.id at 64 bytes, which is the length the record was sized for. The status
  // registry has no code for "a parameter is too long", so this answers with the one the command
  // already uses for an oversized parameter, which is clientDataHash not being 32 bytes.
  if (user_id_len > keystore::kMaxUserIdLen) return kErrInvalidParameter;

  keystore::Credential cred{};
  memcpy(cred.rp_id_hash, rp_id_hash, 32);
  memcpy(cred.cred_id, cred_id, keystore::kCredentialIdLen);
  memcpy(cred.user_id, user_id, user_id_len);
  cred.user_id_len = static_cast<uint8_t>(user_id_len);
  // The identifier goes in as §6.8.7 allows it to be stored - truncated to 32 bytes by the spec's own
  // procedure - because the only reader of this field is credential management's RP listing, and
  // nothing here ever compares it: every ownership question is answered with rp_id_hash two lines
  // above, which is what that section forbids truncating.
  cred.rp_id_len = static_cast<uint8_t>(keystore::truncate_rp_id(cred.rp_id, rp_id, rp_id_len));
  // §12.1: the level the client asked for, or 1 when it asked for nothing. Written out rather than
  // left at zero, because zero is not one of the three levels and encode_credential() refuses to
  // store it - so a caller that forgets this line fails on the host instead of quietly writing a
  // record that will not decode.
  cred.cred_protect = cred_protect;

  uint8_t free_slot = keystore::kCredentialSlots;
  int8_t same_account_slot = -1;
  uint32_t newest = 0;
  keystore::Credential found{};
  for (uint8_t slot = 0; slot < keystore::kCredentialSlots; ++slot) {
    if (!keystore::load_credential(slot, &found)) {
      if (free_slot == keystore::kCredentialSlots) free_slot = slot;
      continue;
    }
    if (found.created > newest) newest = found.created;
    // Both halves have to match for this to be the same account: rp.id alone would let one RP
    // overwrite another RP's credential, and the account id alone would do it across RPs that happen
    // to share a user handle.
    if (same_account_slot < 0 && memcmp(found.rp_id_hash, rp_id_hash, 32) == 0 &&
        found.user_id_len == cred.user_id_len &&
        memcmp(found.user_id, cred.user_id, cred.user_id_len) == 0) {
      same_account_slot = static_cast<int8_t>(slot);
    }
  }

  // One past the newest record in the store, which is what makes this credential the first one
  // §6.2 step 12.2.1 reaches for. The loop remembers the match instead of returning at it for this
  // reason: the newest value has to come from the whole store, not from the part above the match.
  cred.created = newest + 1;

  if (same_account_slot >= 0) {
    return keystore::store_credential(static_cast<uint8_t>(same_account_slot), cred) ? kOk
                                                                                     : kErrKeyStoreFull;
  }

  // §6.1 step 17.4: no room for the new credential. Either every slot was taken or NVS refused the
  // write - the storage said no either way, and the client gets the one code the spec offers for it.
  if (free_slot == keystore::kCredentialSlots) return kErrKeyStoreFull;
  return keystore::store_credential(free_slot, cred) ? kOk : kErrKeyStoreFull;
}

// One entry of §6.2 step 7's "applicable credentials list": which slot, how old the record is, and
// what protects it. The policy rides along because the scan that found the record already read it,
// and the filter two steps down would otherwise pay an NVS round trip per candidate.
struct ResidentMatch {
  uint8_t slot;
  uint32_t created;
  uint8_t cred_protect;
};

// The applicable credentials list for a relying party - every resident record bound to rp_id_hash,
// most recently created first, which is the order §6.2 step 12.2.1 asks for.
//
// `matches` has to hold kCredentialSlots entries, which is all this can ever return; no length is
// passed because nothing smaller could overflow and a parameter that cannot be violated only invites
// a caller to get it wrong.
//
// Slot numbers rather than records: the list outlives this call by up to 30 seconds and is read one
// entry at a time in a different command, while the records would be 8 KB of RAM on a build that
// reports 60 KB total. Re-reading a slot costs one NVS read per assertion, and keeps the store the
// only copy of what this token holds.
//
// Sorted while scanning, from parallel values rather than by re-loading entries: the scan is the
// expensive part - every slot is an NVS open-read-close, measured at 2-3 ms on the board - and a
// second read per comparison would turn a fifth of a second into tens of them. Ties in `created`
// keep slot order, which is all step 12.2.1 leaves open once two records are equally recent.
uint8_t collect_resident_credentials(const uint8_t* rp_id_hash, ResidentMatch* matches) {
  uint8_t count = 0;
  keystore::Credential rec{};
  for (uint8_t slot = 0; slot < keystore::kCredentialSlots; ++slot) {
    if (!keystore::load_credential(slot, &rec)) continue;
    if (memcmp(rec.rp_id_hash, rp_id_hash, 32) != 0) continue;
    uint8_t at = count;
    while (at > 0 && matches[at - 1].created < rec.created) {
      matches[at] = matches[at - 1];
      --at;
    }
    matches[at].slot = slot;
    matches[at].created = rec.created;
    matches[at].cred_protect = rec.cred_protect;
    ++count;
  }
  return count;
}

// §6.2 steps 7.4 and 7.5, applied to the list the scan located: a credential protected at
// userVerificationRequired never answers without user verification, and one protected at
// userVerificationOptionalWithCredentialIDList answers without it only when the client named the
// credential in an allowList. This list is the no-allowList case, so both rules drop the same records
// here - kept as two conditions because that is how the spec states them, and a future caller that
// has a list needs the difference.
//
// Filtering happens before the touch, with step 7, because step 7 ends with "if the applicable
// credentials list is empty, return CTAP2_ERR_NO_CREDENTIALS". That is the whole point of the order:
// a protected credential has to be indistinguishable from no credential at all, so an outsider cannot
// tell "there is one here, and it needs a PIN" from "nothing for this rp.id". Answering after the
// presence gate would leak exactly that.
uint8_t filter_by_credential_protection(uint8_t count, ResidentMatch* matches, bool uv_verified) {
  if (uv_verified) return count;
  uint8_t kept = 0;
  for (uint8_t i = 0; i < count; ++i) {
    if (matches[i].cred_protect == keystore::kCredProtectOptional) {
      matches[kept++] = matches[i];
    }
  }
  return kept;
}

// The resident record whose credential id is `cred_id`, if the store holds one.
//
// Only the user entity is wanted here: an allowList assertion already has its key from unwrapping
// the handle the client named, and §6.2's response makes user.id mandatory for a discoverable
// credential however the request happened to name it - "For discoverable credentials on FIDO
// devices, at least user id is mandatory", with no branch for the allowList case. A server-side
// credential has no record and so no user member, which the same paragraph allows.
//
// Costs a full scan on the one path that matched, so it runs after the presence test rather than
// with the list-building above; the up=false pre-flight of the project journal pays for it, and that is
// the cheaper thing to accept than a second index to keep in step with the records.
bool find_resident_record(const uint8_t* cred_id, uint16_t cred_id_len,
                          keystore::Credential* out) {
  if (cred_id_len != keystore::kCredentialIdLen) {
    memset(out, 0, sizeof(*out));
    return false;
  }
  for (uint8_t slot = 0; slot < keystore::kCredentialSlots; ++slot) {
    if (!keystore::load_credential(slot, out)) continue;
    if (memcmp(out->cred_id, cred_id, keystore::kCredentialIdLen) == 0) return true;
  }
  memset(out, 0, sizeof(*out));
  return false;
}

// §6.2 step 12.2.2: what one GetAssertion leaves behind for authenticatorGetNextAssertion, and the
// only reason that command can sign anything. RAM only, so a replug drops it - the same outcome as
// the 30-second timer below, arrived at sooner.
//
// The flags are remembered rather than recomputed because §6.3 step 5 speaks of "the original
// authenticatorGetAssertion call": the user proved presence once, for the whole account-selection
// ceremony, and no further touch is asked for or granted per credential. That is also exactly what
// bounds the risk of a stateful command - whoever sends 0x08 inside the window gets signatures for
// that relying party's credentials over the clientDataHash captured in the original request, and for
// no other RP's, because the rpIdHash is both remembered and re-checked by the unwrap.
struct PendingAssertions {
  bool active;
  uint8_t rp_id_hash[32];
  uint8_t client_data_hash[32];
  uint8_t slots[keystore::kCredentialSlots];
  uint8_t count;       // numberOfCredentials: always more than one, or there is no state at all
  uint8_t next_index;  // credentialCounter: zero-based index of the credential to return next
  uint8_t flags;
  uint32_t expires_ms;
};
PendingAssertions g_pending;

// §6.3 step 3: "If timer since the last call to authenticatorGetAssertion /
// authenticatorGetNextAssertion is greater than 30 seconds, discard the current
// authenticatorGetAssertion state and return CTAP2_ERR_NOT_ALLOWED." Mandatory here - the stateful-
// commands section makes it optional, and §6.3 says out loud that it supersedes that except over
// NFC, which this device is not.
constexpr uint32_t kNextAssertionWindowMs = 30000;

// §6.1 authenticatorMakeCredential, in the fido-u2f attestation format, and since 2026-11-18 both
// discoverable and non-discoverable credentials.
//
// Why fido-u2f rather than "packed": this device already has an attestation key and certificate
// (doc/attestation/), and WebAuthn §8.6 defines a format whose signature base is
//
//   0x00 || rpIdHash || clientDataHash || credentialId || publicKeyU2F
//
// which is byte for byte what U2F REGISTER already signs (Raw Message Formats 4.3, with the
// application parameter being SHA-256(rp.id) and the challenge being clientDataHash). So the
// credential minted here is the same stateless 96-byte wrapped handle U2F REGISTER mints, and a
// credential created over CTAP2 can be used over U2F and the other way round. Inventing a second
// attestation identity for a home-built token would buy nothing and double what has to be kept.
//
// What is refused, and that is the part worth reading before changing:
//   * uv - no built-in user verification method exists, and §6.1 step 4 names
//     CTAP2_ERR_INVALID_OPTION for exactly that case rather than pretending presence is enough. One
//     exception, and it is the spec's rather than ours: a presented pinUvAuthParam takes precedence
//     over the option ("If the pinUvAuthParam is present, let the 'uv' option be treated as being
//     present with the value false"), so a platform that verified the user with a PIN is not refused
//     for also setting the bit.
//   * uv=false, once a PIN exists - CTAP2_ERR_PUAT_REQUIRED, not the 0x2B/0x2C above and not a
//     silent pass. See the makeCredUvNotRqd block below; before any PIN exists the request is still
//     served, because then this authenticator genuinely is not protected by user verification.
//   * up=false - a credential is the long-lived half of the protocol, and this token's policy is
//     that a human asks for one. GetAssertion is more permissive, and the reason is its own comment.
//
// pinUvAuthParam is accepted since 2026-11-17: check_pin_uv_auth_param() verifies the MAC over
// clientDataHash, the mc permission, the permissions RP ID and the verified flag, and a pass sets the
// uv bit in authData. What it does not buy is a free touch - see the presence block below.
void do_make_credential(uint32_t cid, const uint8_t* payload, uint16_t len) {
  cbor::Reader r(payload, len);
  uint16_t entries = 0;
  if (!r.begin_map(&entries)) {
    reply_status(cid, kErrInvalidCbor);
    return;
  }

  const uint8_t* client_data_hash = nullptr;
  const uint8_t* rp_id = nullptr;
  uint16_t rp_id_len = 0;
  const uint8_t* user_id = nullptr;
  uint16_t user_id_len = 0;
  bool alg_offered = false;
  bool rp_hashed = false;
  bool rk_requested = false;
  bool uv_requested = false;
  bool uv_declined = false;
  bool up_declined = false;
  bool excluded = false;
  // §12.1 as the client asked for it. `cred_protect_requested` is what decides whether the answer
  // echoes the extension: §12.1's "MUST NOT return an unsolicited credProtect extension output"
  // makes the request's shape, not the stored value, the trigger.
  uint8_t cred_protect = keystore::kCredProtectOptional;
  bool cred_protect_requested = false;
  // §12.5's create() input is a boolean, and the same "only answer when asked" rule as credProtect
  // applies to it. There is no value to remember here: the secret is derived from the credential ID
  // whenever it is needed (src/credrandom.h), so this flag is the whole of the registration's state.
  bool hmac_secret_requested = false;
  PinUvParams pin_uv;
  uint8_t err = kOk;

  // Parameters are read in the order they arrive, which canonical CBOR pins to ascending - so rp
  // (0x02) is always known before excludeList (0x05) is looked at, and the exclude check can hash
  // the RP id as soon as it has it.
  for (uint16_t i = 0; i < entries && err == kOk && r.ok(); i++) {
    uint32_t key = 0;
    if (!r.unsigned_int(&key)) {
      err = reader_error(r);
      break;
    }
    switch (key) {
      case 0x01: {  // clientDataHash
        const uint8_t* b = nullptr;
        uint16_t n = 0;
        if (!r.byte_string(&b, &n)) {
          err = reader_error(r);
        } else if (n != 32) {
          err = kErrInvalidParameter;  // SHA-256 is 32 bytes; anything else is not a hash
        } else {
          client_data_hash = b;
        }
        break;
      }

      case 0x02: {  // rp
        uint16_t e = 0;
        if (!r.begin_map(&e)) {
          err = reader_error(r);
          break;
        }
        for (uint16_t j = 0; j < e && err == kOk; j++) {
          const uint8_t* name = nullptr;
          uint16_t name_len = 0;
          if (!r.text(&name, &name_len)) {
            err = reader_error(r);
            break;
          }
          if (name_len == 2 && memcmp(name, "id", 2) == 0) {
            if (!r.text(&rp_id, &rp_id_len)) err = reader_error(r);
          } else if (!r.skip()) {  // "name", and "icon" which WebAuthn says MUST NOT cause an error
            err = kErrInvalidCbor;
          }
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        if (err == kOk && rp_id_len > 0) {
          hash_rp_id(rp_id, rp_id_len);
          rp_hashed = true;
        }
        break;
      }

      case 0x03: {  // user
        uint16_t e = 0;
        if (!r.begin_map(&e)) {
          err = reader_error(r);
          break;
        }
        for (uint16_t j = 0; j < e && err == kOk; j++) {
          const uint8_t* name = nullptr;
          uint16_t name_len = 0;
          if (!r.text(&name, &name_len)) {
            err = reader_error(r);
            break;
          }
          // Only "id" is looked at. A non-discoverable credential keeps no user record at all, which
          // is why GetAssertion does not answer with a user either; rk=true keeps the id and nothing
          // else of the user parameter, for the reason in src/keystore.h.
          if (name_len == 2 && memcmp(name, "id", 2) == 0) {
            const uint8_t* id = nullptr;
            uint16_t id_len = 0;
            if (!r.byte_string(&id, &id_len)) {
              err = reader_error(r);
            } else {
              user_id = id;
              user_id_len = id_len;
            }
          } else if (!r.skip()) {
            err = kErrInvalidCbor;
          }
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        break;
      }

      case 0x04: {  // pubKeyCredParams
        uint16_t count = 0;
        if (!r.begin_array(&count)) {
          err = reader_error(r);
          break;
        }
        for (uint16_t j = 0; j < count && err == kOk; j++) {
          uint16_t e = 0;
          if (!r.begin_map(&e)) {
            err = reader_error(r);
            break;
          }
          for (uint16_t k = 0; k < e && err == kOk; k++) {
            const uint8_t* name = nullptr;
            uint16_t name_len = 0;
            if (!r.text(&name, &name_len)) {
              err = reader_error(r);
              break;
            }
            if (name_len == 3 && memcmp(name, "alg", 3) == 0) {
              int32_t alg = 0;
              if (!r.signed_int(&alg)) {
                err = reader_error(r);
              } else if (alg == kAlgEs256) {
                alg_offered = true;
              }
            } else if (!r.skip()) {  // "type": "public-key"
              err = kErrInvalidCbor;
            }
          }
          if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        break;
      }

      case 0x05: {  // excludeList
        uint16_t count = 0;
        if (!r.begin_array(&count)) {
          err = reader_error(r);
          break;
        }
        // §6.1 step 2: a list longer than the advertised maximum is refused with
        // CTAP2_ERR_LIMIT_EXCEEDED. Checked before any unwrap so an over-long list costs nothing.
        if (count > kMaxCredentialCountInList) {
          err = kErrLimitExceeded;
          break;
        }
        keyhandle::Keys keys;
        if (!device_keys::ensure(&keys)) {
          err = kErrOther;
        } else if (!rp_hashed) {
          // Cannot scope the check without an RP id, and a credential is scoped for its whole life.
          err = kErrMissingParameter;
        }
        for (uint16_t j = 0; j < count && err == kOk; j++) {
          uint16_t e = 0;
          if (!r.begin_map(&e)) {
            err = reader_error(r);
            break;
          }
          for (uint16_t k = 0; k < e && err == kOk; k++) {
            const uint8_t* name = nullptr;
            uint16_t name_len = 0;
            if (!r.text(&name, &name_len)) {
              err = reader_error(r);
              break;
            }
            if (name_len == 2 && memcmp(name, "id", 2) == 0) {
              const uint8_t* id = nullptr;
              uint16_t id_len = 0;
              if (!r.byte_string(&id, &id_len)) {
                err = reader_error(r);
                break;
              }
              // "Valid credential found in the exclude list" - the handle authenticating under this
              // RP's hash is exactly that, and unwrap() is the only test a stateless token has. The
              // answer is not returned here: §6.1 checks the pinUvAuthParam (step 11) before it acts
              // on the exclude list (step 12), so a caller holding no valid MAC must not be told that
              // a handle is ours. The flag is set and parsing runs to the end of the list.
              if (!excluded && id_len == keyhandle::kSize &&
                  keyhandle::unwrap(keys, id, static_cast<uint8_t>(id_len), g_rp_id_hash, g_priv,
                                    g_handle_scratch)) {
                excluded = true;
              }
              wipe_priv();
            } else if (!r.skip()) {
              err = kErrInvalidCbor;
            }
          }
          if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        break;
      }

      case 0x06: {  // extensions
        // §6.1: an extension this authenticator does not have is ignored, so anything with a key it
        // does not recognise is skipped whole. credProtect is the one it does have, and the value is
        // the mapped integer rather than the WebAuthn string - §12.1's "Authenticator extension
        // input" puts that mapping on the platform, before the request is sent.
        uint16_t e = 0;
        if (!r.begin_map(&e)) {
          err = reader_error(r);
          break;
        }
        for (uint16_t j = 0; j < e && err == kOk; j++) {
          const uint8_t* name = nullptr;
          uint16_t name_len = 0;
          if (!r.text(&name, &name_len)) {
            err = reader_error(r);
            break;
          }
          if (name_len == 11 && memcmp(name, "credProtect", 11) == 0) {
            uint32_t level = 0;
            if (!r.unsigned_int(&level)) {
              err = reader_error(r);
            } else if (level < keystore::kCredProtectOptional ||
                       level > keystore::kCredProtectRequired) {
              // Not skipped: an extension this authenticator has, carrying a value it has no rule
              // for, is a request it cannot serve. Skipping would mint an unprotected credential for
              // a client that asked to be protected, which is the one outcome §12.1 rules out.
              err = kErrInvalidParameter;
            } else {
              cred_protect = static_cast<uint8_t>(level);
              cred_protect_requested = true;
#if U2F_DEBUG
              // The only way to tell "the platform sent the extension" from "the page sent it and the
              // platform did not understand the form": at the WebAuthn level your own submission is
              // not visible - this was already measured for uv (the project journal).
              Serial.print(F("ctap2 mc credProtect "));
              Serial.println(level);
#endif
            }
          } else if (name_len == 11 && memcmp(name, "hmac-secret", 11) == 0) {
            // §12.5's authenticator extension input for create() is a CBOR true. A false is neither
            // an error nor a request - the client processing says "If set to false, do not process
            // this extension" - so the flag simply stays down. Anything that is not a boolean is a
            // value this extension has no rule for, which is the same call credProtect makes above:
            // refuse rather than serve something the client did not ask for.
            bool on = false;
            if (!r.boolean(&on)) {
              err = reader_error(r);
            } else {
              hmac_secret_requested = on;
#if U2F_DEBUG
              // Same reason as the credProtect line: whether the platform forwarded this shape at
              // all is invisible to the page, and this prints before the presence gate.
              Serial.print(F("ctap2 mc hmac-secret "));
              Serial.println(on ? 1 : 0);
#endif
            }
          } else if (!r.skip()) {
            err = kErrInvalidCbor;
          }
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        break;
      }

      case 0x07: {  // options
        uint16_t e = 0;
        if (!r.begin_map(&e)) {
          err = reader_error(r);
          break;
        }
        for (uint16_t j = 0; j < e && err == kOk; j++) {
          const uint8_t* name = nullptr;
          uint16_t name_len = 0;
          bool value = false;
          if (!r.text(&name, &name_len) || !r.boolean(&value)) {
            err = reader_error(r);
            break;
          }
#if U2F_DEBUG
          log_ctap_option("mc", name, name_len, value);
#endif
          if (name_len == 2) {
            if (memcmp(name, "rk", 2) == 0) rk_requested = value;
            else if (memcmp(name, "up", 2) == 0) up_declined = !value;
            else if (memcmp(name, "uv", 2) == 0) {
              uv_requested = value;
              // Kept apart from uv_requested on purpose. §6.1's makeCredUvNotRqd step asks for the
              // option being "set to false", while the alwaysUv step next to it writes "false or
              // absent" when it means both - so present-and-false and absent are two different
              // requests as far as the spec is concerned, and only one of them is an error here.
              uv_declined = !value;
            }
          }
          // §6.1 step 4: "Treat any option keys that are not understood as absent."
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        break;
      }

      case 0x08: {  // pinUvAuthParam
        const uint8_t* b = nullptr;
        uint16_t n = 0;
        if (!r.byte_string(&b, &n)) {
          err = reader_error(r);
        } else {
          pin_uv.param = b;
          pin_uv.param_len = n;
        }
        break;
      }

      case 0x09: {  // pinUvAuthProtocol
        uint32_t v = 0;
        if (!r.unsigned_int(&v)) {
          err = reader_error(r);
        } else {
          pin_uv.protocol = v;
          pin_uv.protocol_present = true;
        }
        break;
      }

      default:  // enterpriseAttestation, pinUvAuthParams, and anything from a later spec version
        if (!r.skip()) err = kErrInvalidCbor;
        break;
    }
  }

  if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
  // Trailing bytes after the parameter map mean the client sent something other than the command we
  // parsed, and answering as though it had not would be guessing.
  if (err == kOk && !r.at_end()) err = kErrInvalidCbor;
  if (err != kOk) {
    reply_status(cid, err);
    return;
  }

  if (!client_data_hash || !rp_hashed || !user_id) {
    reply_status(cid, kErrMissingParameter);
    return;
  }
  const uint8_t proto_err = pin_uv_protocol_error(pin_uv);
  if (proto_err != kOk) {
    reply_status(cid, proto_err);
    return;
  }
  if (!alg_offered) {
    reply_status(cid, kErrUnsupportedAlgorithm);
    return;
  }
  if (uv_requested && !pin_uv.present()) {
    reply_status(cid, kErrInvalidOption);
    return;
  }
  // rk is served rather than refused since 2026-11-18, and the refusal sat here: §6.1 step 5.4 asks
  // for CTAP2_ERR_UNSUPPORTED_OPTION when the option ID is absent from GetInfo, which is the claim
  // GetInfo used to make with rk=false. Both changed together, because a device that stores resident
  // credentials while answering 0x2B is worse off than one that does neither.
  //
  // "up" present and false is refused with CTAP2_ERR_INVALID_OPTION, not UNSUPPORTED_OPTION: §6.1
  // step 4 names the former for this case, and the difference is not cosmetic - UNSUPPORTED_OPTION
  // claims "I have no such option", while up is one of the options GetInfo advertises (up: true), so
  // what is being refused is the requested value. Measured as 0x2B on 2026-11-17 and corrected on
  // 2026-11-18.
  if (up_declined) {
    reply_status(cid, kErrInvalidOption);
    return;
  }

  // §6.1's makeCredUvNotRqd step, "Else" branch — we do not advertise makeCredUvNotRqd, and the
  // branch is chosen when it is "present with the value false or absent". It refuses a request that
  // explicitly asked for no user verification, on an authenticator that is protected by some form of
  // it, with CTAP2_ERR_PUAT_REQUIRED rather than serving the credential on a touch. Both halves are
  // state here: the protection is clientPin true (a PIN exists) and pinUvAuthToken true (a constant
  // in GetInfo since 2026-11-17), and the option has to be present and false. An absent uv is not
  // covered — that is what makes an ordinary browser registration keep working while a client that
  // asked to skip verification does not, and it is why this is not folded into the uv test above.
  if (uv_declined && !pin_uv.present() && pin_is_set()) {
    reply_status(cid, kErrPuatRequired);
    return;
  }

  // §12.1 for a credential that is not discoverable. Levels 1 and 2 need nothing here: the spec's own
  // note says they have the same authenticator behaviour for such a credential, because the relying
  // party always supplies an allowList. Level 3 does not - "discovery and usage of the credential MUST
  // be preceded by some form of user verification" is a property that has to outlive this request, and
  // there is nowhere to put it: the handle is IV || ciphertext || MAC with a random IV, so there is no
  // spare byte that old handles would not already be carrying by accident (the project journal).
  //
  // Refused rather than downgraded. §8.2's own table has no "extension unsupported" code - the
  // extension range 0xE0..0xEF belongs to extensions that define their errors, and credProtect does
  // not - so this answers with the code for a parameter the command cannot serve. The alternative,
  // creating the credential and reporting level 1, would leave a relying party holding a key it
  // believes needs a PIN, which is the exact state this extension exists to prevent.
  if (cred_protect_requested && cred_protect == keystore::kCredProtectRequired && !rk_requested) {
    reply_status(cid, kErrInvalidParameter);
    return;
  }

  // §6.1 step 11, before the exclude list is acted on and before anybody is asked to touch
  // anything: a request whose MAC does not check out costs the user nothing.
  bool uv_verified = false;
  if (pin_uv.present()) {
    const uint8_t pin_err =
        check_pin_uv_auth_param(pin_uv, client_data_hash, g_rp_id_hash, pin::kPermMc);
    if (pin_err != kOk) {
      reply_status(cid, pin_err);
      return;
    }
    uv_verified = true;
  }

  if (excluded) {
    // §6.1 step 12: with a pinUvAuthParam the answer is still CTAP2_ERR_CREDENTIAL_EXCLUDED, but only
    // after the authenticator waited - "Regardless of whether user presence is obtained or the
    // authenticator times out, terminate this procedure and return CTAP2_ERR_CREDENTIAL_EXCLUDED", so
    // that a registered RP is not told about an existing credential behind the user's back. The
    // result is ignored on purpose; getUserPresentFlagValue() is false here by construction (the user
    // present time limit is zero, see pin.h), which is what makes the wait unconditional in this
    // branch rather than conditional on a cached-presence check.
    if (pin_uv.present()) presence::wait(presence::kTimeoutMs, &keepalive_pump);
    reply_status(cid, kErrCredentialExcluded);
    return;
  }

  // Presence before any key material exists, for the same reason the U2F path does it: a request
  // nobody confirmed must leave nothing behind, in RAM or in storage.
  //
  // A valid pinUvAuthParam does not skip this. §6.1 step 13 asks for getUserPresentFlagValue()
  // and only waives the touch when it is true, and this device sets the user present time limit to
  // zero, so it never is: the PIN proves who the user is (the uv bit above), the pad proves that they
  // are here for this one operation. What the parameter does change is the answer when the touch does
  // not come - §6.1 step 13 names CTAP2_ERR_OPERATION_DENIED for a PIN-authenticated operation
  // that was declined, where the branch below keeps the CTAP2_ERR_USER_ACTION_TIMEOUT this firmware
  // has answered since M4b and the bench measured (the project journal).
  if (pin_uv.present()) {
    if (!presence::wait(presence::kTimeoutMs, &keepalive_pump)) {
      reply_status(cid, presence::diagnostics.cancelled ? kErrKeepaliveCancel : kErrOperationDenied);
      return;
    }
  } else if (!presence::wait(presence::kTimeoutMs, &keepalive_pump)) {
    reply_status(cid, presence_refused());
    return;
  }
  // §6.1 step 13: the operation consumed the token, so the same MAC cannot mint a second
  // credential. No-op when no token is in use.
  pin::clearTokenAfterPresenceTest();

  keyhandle::Keys keys;
  if (!device_keys::ensure(&keys)) {
    reply_status(cid, kErrOther);
    return;
  }
  if (uECC_make_key(g_pub, g_priv, uECC_secp256r1()) != 1) {
    wipe_priv();
    reply_status(cid, kErrOther);
    return;
  }
  if (entropy::fill(g_handle, keyhandle::kIvLen) != 1) {
    wipe_priv();
    reply_status(cid, kErrOther);
    return;
  }
  if (!keyhandle::wrap(keys, g_priv, g_rp_id_hash, g_handle, g_handle, g_handle_scratch)) {
    wipe_priv();
    reply_status(cid, kErrOther);
    return;
  }
  wipe_priv();  // from here the private key exists only inside the wrapped handle

  // §6.1 step 17, and its place is the spec's: after the key pair exists (step 16) and before the
  // attestation is made (step 19). A discoverable credential is one the client is told about but
  // holds no handle for, so the answer must not go out unless the write did - a credential the token
  // never stored is one the user cannot authenticate with again and cannot list to delete.
  if (rk_requested) {
    const uint8_t store_err = store_resident_credential(g_rp_id_hash, rp_id, rp_id_len, user_id,
                                                        user_id_len, g_handle, cred_protect);
    if (store_err != kOk) {
      reply_status(cid, store_err);
      return;
    }
  }

  // authData (WebAuthn §6.1): rpIdHash || flags || signCount || attestedCredentialData, the last of
  // which is AAGUID || credentialIdLength(2, BE) || credentialId || COSE public key. 228 bytes for
  // this layout with no extensions.
  //
  // 272, not the 256 this used to be. Each extension entry costs 14 bytes (an 11- or 12-character
  // text key with its header, plus its one-byte value) and the map header is shared, so both
  // extensions together are 228 + 1 + 13 + 14 = 256 - exactly the old buffer, with no room for the
  // COSE key ever gaining a byte. The CBOR writer bounds-checks, so the old size would not have
  // corrupted anything; it would have failed a two-extension registration with 0x7F for reasons no
  // one would think to look for here. 16 bytes of stack is the cheaper place to carry that.
  uint8_t authdata[272];
  uint16_t n = 0;
  memcpy(authdata + n, g_rp_id_hash, 32);
  n += 32;
  // 0x41 without a PIN, 0x45 with one: the uv bit is set only when check_pin_uv_auth_param() above
  // accepted a pinUvAuthParam, which is the whole difference between "someone talked to the key" and
  // "someone who knows the PIN talked to the key". 0xC1/0xC5 when the request carried credProtect -
  // the EX bit belongs to the extension map appended after the COSE key, not to the policy value, and
  // it is one bit for the whole map: hmac-secret sets the same one credProtect sets.
  const uint8_t mc_flags =
      static_cast<uint8_t>(kFlagUp | kFlagAt | (uv_verified ? kFlagUv : 0) |
                           ((cred_protect_requested || hmac_secret_requested) ? kFlagEx : 0));
#if U2F_DEBUG
  // The flags byte the device put into authData. The page sees not this but whatever the platform
  // decided to hand over, so a "0x41 here / 0x45 in the browser" gap is measurable only here.
  Serial.print(F("ctap2 mc flags 0x"));
  Serial.println(mc_flags, HEX);
#endif
  authdata[n++] = mc_flags;
  // signCount is zero here. U2F registration has no counter, this token keeps no per-credential
  // state to count in, and the spec's own fido-u2f example sends 00000000. The counter relying
  // parties watch lives in GetAssertion.
  memset(authdata + n, 0, 4);
  n += 4;
  memcpy(authdata + n, kAaguid, sizeof(kAaguid));
  n += sizeof(kAaguid);
  authdata[n++] = static_cast<uint8_t>(keyhandle::kSize >> 8);
  authdata[n++] = static_cast<uint8_t>(keyhandle::kSize & 0xFF);
  memcpy(authdata + n, g_handle, keyhandle::kSize);
  n += keyhandle::kSize;

  cbor::Writer cose(authdata + n, static_cast<uint16_t>(sizeof(authdata) - n));
  if (!write_cose_key(&cose) || !cose.ok()) {
    reply_status(cid, kErrOther);
    return;
  }
  n = static_cast<uint16_t>(n + cose.size());

  // §12.1's and §12.5's authenticator extension output, in one map and only for the extensions the
  // request carried - "The authenticator MUST NOT return an unsolicited credProtect extension
  // output", and §12.5 says the same by omission for its own. credProtect carries the level that was
  // set rather than the one that was asked for, which is the rule that lets an authenticator answer a
  // level 2 request with 3; here the two are one number by construction, because a request this build
  // cannot keep is refused above instead of being watered down.
  //
  // hmac-secret answers `true`. §12.5's alternative is explicit - `false` when the authenticator did
  // not succeed in generating CredRandomWithUV/WithoutUV and associating them - but with derivation
  // there is nothing to succeed at: src/credrandom.h refuses only an empty credential ID, and this
  // one is always keyhandle::kSize bytes. So `false` is unreachable here by construction rather than
  // by omission, and no scratch is spent proving a call that cannot fail; the derivation's own
  // correctness is what test/host/credrandom_test.cpp is for.
  //
  // Canonical CBOR order puts "credProtect" before "hmac-secret": same length, and 0x63 < 0x68.
  const uint8_t ext_count = static_cast<uint8_t>((cred_protect_requested ? 1 : 0) +
                                                 (hmac_secret_requested ? 1 : 0));
  if (ext_count) {
    cbor::Writer ext(authdata + n, static_cast<uint16_t>(sizeof(authdata) - n));
    ext.begin_map(ext_count);
    if (cred_protect_requested) {
      ext.text_string("credProtect");
      ext.unsigned_int(cred_protect);
    }
    if (hmac_secret_requested) {
      ext.text_string("hmac-secret");
      ext.boolean(true);
    }
    if (!ext.ok()) {
      reply_status(cid, kErrOther);
      return;
    }
    n = static_cast<uint16_t>(n + ext.size());
  }

  // The fido-u2f signature base, §8.6: 0x00 || rpIdHash || clientDataHash || credentialId ||
  // publicKeyU2F, where publicKeyU2F is 0x04 || x || y. Signed by the attestation key, not the new
  // credential key - that is what makes x5c below mean anything.
  const uint8_t kZero = 0x00;
  const uint8_t kUncompressed = 0x04;
  Sha256Ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, &kZero, 1);
  sha256_update(&ctx, g_rp_id_hash, 32);
  sha256_update(&ctx, client_data_hash, 32);
  sha256_update(&ctx, g_handle, keyhandle::kSize);
  sha256_update(&ctx, &kUncompressed, 1);
  sha256_update(&ctx, g_pub, 64);
  sha256_final(&ctx, g_hash);

  if (!keys::sign_deterministic(kPriv, g_hash, g_raw_sig, g_sign_scratch)) {
    reply_status(cid, kErrOther);
    return;
  }
  const uint8_t der_len =
      der::encode_signature(g_raw_sig, g_der, static_cast<uint8_t>(sizeof(g_der)));
  if (der_len == 0) {
    reply_status(cid, kErrOther);
    return;
  }

  cbor::Writer w(tx_buf + 1, static_cast<uint16_t>(sizeof(tx_buf) - 1));
  w.begin_map(3);
  w.unsigned_int(0x01);  // fmt
  w.text_string("fido-u2f");
  w.unsigned_int(0x02);  // authData
  w.byte_string(authdata, n);
  w.unsigned_int(0x03);  // attStmt
  w.begin_map(2);
  w.text_string("sig");  // "sig" before "x5c": same length, and 's' < 'x'
  w.byte_string(g_der, der_len);
  w.text_string("x5c");
  w.begin_array(1);
  w.byte_string(kCert, kCertLen);
  if (!w.ok()) {
    reply_status(cid, kErrOther);
    return;
  }

  tx_buf[0] = kOk;
  transport::send(cid, u2fhid::kCmdCbor, tx_buf, static_cast<uint16_t>(1 + w.size()));
}

// §6.2 step 13 and §6.3 step 6: bump the signature counter, build authData, sign
// authData || clientDataHash and answer.
//
// Shared because §6.3 says the continuation returns "the same structure as returned by the
// authenticatorGetAssertion method" with numberOfCredentials left out, and two copies of this block
// would be two places to keep the counter rule and the flag bits in step with each other.
//
// The private key is expected in g_priv and wiped here on every path, the failures included.
// `number_of_credentials` is the §6.2 0x05 member and zero means leave it out, which is what §6.3
// asks for and also what an allowList request gets ("Delete the numberOfCredentials member").
// `user_id` likewise: null means no 0x04 member at all.
//
// `ext`/`ext_len` are the authenticator extension map to append after the counter, or null for none.
// They arrive already encoded because the map depends on the credential and on the uv bit, both of
// which belong to the caller and not to this shared tail; §6.3's continuation has no extension to
// add and passes zero.
bool reply_assertion(uint32_t cid, const uint8_t* rp_id_hash, const uint8_t* cred_id,
                     uint16_t cred_id_len, const uint8_t* client_data_hash, uint8_t flags,
                     const uint8_t* user_id, uint8_t user_id_len, uint8_t number_of_credentials,
                     const uint8_t* ext, uint16_t ext_len) {
  const uint32_t counter_value = counter::next();
  if (counter_value == 0) {
    // Same rule as U2F AUTHENTICATE: signing with a counter that could not be persisted risks
    // repeating a value a relying party has already accepted.
    wipe_priv();
    reply_status(cid, kErrOther);
    return false;
  }

  // authData without attested credential data - §6.1: "For assertion signatures, the AT flag MUST
  // NOT be set and the attestedCredentialData MUST NOT be included." The room past byte 37 is the
  // extension map, which WebAuthn L3 puts after the counter and inside what the signature covers:
  // the largest one this build emits is hmac-secret's 95 bytes - two 32-byte HMAC outputs with
  // PIN protocol two's IV in front of them, plus the map and text key around them.
  uint8_t authdata[37 + 95];
  uint16_t authdata_len = 37;
  memcpy(authdata, rp_id_hash, 32);
#if U2F_DEBUG
  Serial.print(F("ctap2 ga flags 0x"));
  Serial.println(flags, HEX);
#endif
  authdata[32] = flags;
  authdata[33] = static_cast<uint8_t>(counter_value >> 24);
  authdata[34] = static_cast<uint8_t>(counter_value >> 16);
  authdata[35] = static_cast<uint8_t>(counter_value >> 8);
  authdata[36] = static_cast<uint8_t>(counter_value);
  if (ext != nullptr && ext_len > 0) {
    if (ext_len > sizeof(authdata) - 37) {
      wipe_priv();
      reply_status(cid, kErrOther);
      return false;
    }
    memcpy(authdata + 37, ext, ext_len);
    authdata_len = static_cast<uint16_t>(37 + ext_len);
  }

  // The assertion signature base: authData || clientDataHash.
  Sha256Ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, authdata, authdata_len);
  sha256_update(&ctx, client_data_hash, 32);
  sha256_final(&ctx, g_hash);

  const bool signed_ok = keys::sign_deterministic(g_priv, g_hash, g_raw_sig, g_sign_scratch);
  wipe_priv();
  if (!signed_ok) {
    reply_status(cid, kErrOther);
    return false;
  }
  const uint8_t der_len =
      der::encode_signature(g_raw_sig, g_der, static_cast<uint8_t>(sizeof(g_der)));
  if (der_len == 0) {
    reply_status(cid, kErrOther);
    return false;
  }

  // Keys in ascending order, which is the canonical order §8 requires of a map this size. user (0x04)
  // carries only id: name, displayName and icon are not stored at all (src/keystore.h), and §6.2
  // forbids returning them without user verification - so the one field this build is allowed to
  // send for a discoverable credential is also the only one it can.
  cbor::Writer w(tx_buf + 1, static_cast<uint16_t>(sizeof(tx_buf) - 1));
  w.begin_map(3 + (user_id ? 1 : 0) + (number_of_credentials ? 1 : 0));
  w.unsigned_int(0x01);  // credential
  w.begin_map(2);
  w.text_string("id");  // "id" before "type": shorter first
  w.byte_string(cred_id, cred_id_len);
  w.text_string("type");
  w.text_string("public-key");
  w.unsigned_int(0x02);  // authData
  w.byte_string(authdata, authdata_len);
  w.unsigned_int(0x03);  // signature
  w.byte_string(g_der, der_len);
  if (user_id) {
    w.unsigned_int(0x04);
    w.begin_map(1);
    w.text_string("id");
    w.byte_string(user_id, user_id_len);
  }
  if (number_of_credentials) {
    w.unsigned_int(0x05);
    w.unsigned_int(number_of_credentials);
  }
  if (!w.ok()) {
    reply_status(cid, kErrOther);
    return false;
  }

  tx_buf[0] = kOk;
  transport::send(cid, u2fhid::kCmdCbor, tx_buf, static_cast<uint16_t>(1 + w.size()));
  return true;
}

// §6.2 authenticatorGetAssertion, for a credential the client names in allowList or - with no
// allowList - for every resident credential this token holds for the relying party.
//
// The credential is found rather than looked up: unwrap() authenticates the wrapped handle and
// checks the RP id hash inside it, so "this handle is ours and was minted for this RP" and "here is
// the private key" are the same operation. A handle from another relying party fails to unwrap,
// which is what makes the allowList safe to accept from a client that could guess one.
//
// up=false is honoured here, and that is a deliberate difference from MakeCredential. §6.2 step 8
// only asks for evidence of user interaction when "up" is true or absent, and the pre-flight a
// platform does before creating a credential - walking excludeList to find out which credentials
// already live on this token - is sent with up=false precisely so it does not prompt. Refusing it
// would break a flow every browser runs. What it gives away is bounded: the assertion is bound to
// the client's own clientDataHash and to the RP id inside the handle, so it is worth nothing without
// a live ceremony for that hash, and the counter still moves.
//
// pinUvAuthParam (0x06) and pinUvAuthProtocol (0x07) are accepted since 2026-11-17, checked by
// check_pin_uv_auth_param() and reflected in the uv bit. Worth stating exactly what that does and
// does not close, because the project journal note says "PIN/UV closes this" and it half-does: a token
// makes the assertion provably PIN-backed and single-use, but up=false still skips the touch, because
// §6.2 gates the presence block on the "up" option and not on the token. Advertising clientPin does
// not close the rest either: read off the spec's own nesting on 2026-11-17, §6.2 only answers
// CTAP2_ERR_PUAT_REQUIRED from inside a UV attempt the platform asked for ("uv" present and true), and
// the blanket "no pinUvAuthParam and uv false or absent" rule of §6.1 sits inside "If the alwaysUv
// option ID is present and true", which this authenticator does not implement. Closing up=false is an
// alwaysUv / built-in-UV policy decision, not a clientPin one.
//
// hmac-secret scratch (§12.5), declared here rather than beside the PIN scratch below because
// authenticatorGetAssertion is its only user and it has to exist before this one. Static for the same
// reason the PIN scratch is: it lives inside one USB transaction. `g_hs_peer` is the platform's key
// agreement point, `g_hs_secret` the shared secret derived from it, `g_hs_salts` the decrypted
// salt1 || salt2 (32 or 64 bytes), `g_hs_out` the two HMAC outputs before they are re-encrypted,
// `g_hs_enc` those same bytes on their way back out, and `g_hs_ext` the whole extension entry as it
// goes into authData - a1, an 11-character text key and a byte string of up to 64 bytes, or up to 80
// under PIN protocol two with its IV in front, so 1 + 12 + 2 + 80 = 95 with room to spare.
//
// g_hs_out and g_hs_enc are separate buffers, and not only because the sizes differ. Protocol two's
// encrypt() writes the IV at the head of the output and the ciphertext behind it, so encrypting in
// place would put output block i-1's ciphertext on top of block i's plaintext before it is read: the
// answer would come back wrong with nothing anywhere saying so.
//
// g_hs_secret is its own buffer rather than g_pin_secret, though §12.5's encrypt/decrypt/
// authenticate are the PIN protocol's operations under different names and the two are never live at
// the same moment. Sharing the buffer would save 64 bytes and cost the reader the ability to tell
// "the PIN protocol put this here" from "the extension did", and wipe_pin_secret() would become a
// function that clears something it never wrote.
uint8_t g_hs_peer[pin::kPubLen];
uint8_t g_hs_secret[pin::kSecret2Len];
uint8_t g_hs_salts[2 * pin::kSecretLen];
uint8_t g_hs_out[2 * pin::kSecretLen];
uint8_t g_hs_enc[2 * pin::kSecretLen + pin::kIvLen];
uint8_t g_hs_ext[96];
uint8_t g_hs_credrandom[pin::kSecretLen];
uint8_t g_hs_scratch[credrandom::kScratchBytes];

void wipe_hs() {
  memset(g_hs_secret, 0, sizeof(g_hs_secret));
  memset(g_hs_salts, 0, sizeof(g_hs_salts));
  memset(g_hs_out, 0, sizeof(g_hs_out));
  memset(g_hs_enc, 0, sizeof(g_hs_enc));
  memset(g_hs_credrandom, 0, sizeof(g_hs_credrandom));
}

// Defined further down, next to the ClientPIN code that also uses it.
bool read_key_agreement(cbor::Reader* r, uint8_t out[pin::kPubLen]);

void do_get_assertion(uint32_t cid, const uint8_t* payload, uint16_t len) {
  cbor::Reader r(payload, len);
  uint16_t entries = 0;
  if (!r.begin_map(&entries)) {
    reply_status(cid, kErrInvalidCbor);
    return;
  }

  const uint8_t* rp_id = nullptr;
  uint16_t rp_id_len = 0;
  const uint8_t* client_data_hash = nullptr;
  const uint8_t* found_id = nullptr;
  uint16_t found_id_len = 0;
  bool has_allow_list = false;
  bool found = false;
  bool uv_requested = false;
  bool up_declined = false;
  // §12.5's get() input, as parsed out of the extensions map below. The salt pointers look into the
  // request buffer, which stays alive for the whole command - the same arrangement pin_uv.param
  // relies on.
  bool hmac_secret_requested = false;
  const uint8_t* hs_salt_enc = nullptr;
  uint16_t hs_salt_enc_len = 0;
  const uint8_t* hs_salt_auth = nullptr;
  uint16_t hs_salt_auth_len = 0;
  uint32_t hs_protocol = 0;
  bool hs_protocol_present = false;
  PinUvParams pin_uv;
  uint8_t err = kOk;

  for (uint16_t i = 0; i < entries && err == kOk && r.ok(); i++) {
    uint32_t key = 0;
    if (!r.unsigned_int(&key)) {
      err = reader_error(r);
      break;
    }
    switch (key) {
      case 0x01:  // rpId, a string - the hash is ours to compute
        if (!r.text(&rp_id, &rp_id_len)) err = reader_error(r);
        break;

      case 0x02: {  // clientDataHash
        const uint8_t* b = nullptr;
        uint16_t n = 0;
        if (!r.byte_string(&b, &n)) {
          err = reader_error(r);
        } else if (n != 32) {
          err = kErrInvalidParameter;
        } else {
          client_data_hash = b;
        }
        break;
      }

      case 0x03: {  // allowList
        uint16_t count = 0;
        if (!r.begin_array(&count)) {
          err = reader_error(r);
          break;
        }
        // §6.2 step 2, the same limit GetInfo 0x07 advertises.
        if (count > kMaxCredentialCountInList) {
          err = kErrLimitExceeded;
          break;
        }
        // Step 7.1 counts an allowList as present only when it is also non-empty, and step 7.2 takes
        // the empty one to mean "whatever accounts this token holds". So `[]` has to fall through to
        // the resident search rather than become a list of nothing, which would answer
        // NO_CREDENTIALS at the one client that asked for the store.
        has_allow_list = count > 0;
        keyhandle::Keys keys;
        if (!rp_id) {
          // rpId (0x01) sorts before allowList (0x03), so canonical input always has it by now.
          err = kErrMissingParameter;
        } else if (!device_keys::ensure(&keys)) {
          err = kErrOther;
        } else {
          hash_rp_id(rp_id, rp_id_len);
        }
        for (uint16_t j = 0; j < count && err == kOk; j++) {
          uint16_t e = 0;
          if (!r.begin_map(&e)) {
            err = reader_error(r);
            break;
          }
          for (uint16_t k = 0; k < e && err == kOk; k++) {
            const uint8_t* name = nullptr;
            uint16_t name_len = 0;
            if (!r.text(&name, &name_len)) {
              err = reader_error(r);
              break;
            }
            if (name_len == 2 && memcmp(name, "id", 2) == 0) {
              const uint8_t* id = nullptr;
              uint16_t id_len = 0;
              if (!r.byte_string(&id, &id_len)) {
                err = reader_error(r);
                break;
              }
              // The first match wins, as §6.2 step 12 says ("Select any credential from the
              // applicable credentials list"). Parsing continues to the end of the list either way,
              // so the whole message is still validated.
              if (!found && id_len == keyhandle::kSize &&
                  keyhandle::unwrap(keys, id, static_cast<uint8_t>(id_len), g_rp_id_hash, g_priv,
                                    g_handle_scratch)) {
                found = true;
                found_id = id;
                found_id_len = id_len;
              } else {
                wipe_priv();
              }
            } else if (!r.skip()) {
              err = kErrInvalidCbor;
            }
          }
          if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        break;
      }

      case 0x04: {  // extensions
        // Only hmac-secret, and only as §12.5's "Authenticator extension input" for get() defines
        // it: a nested map whose keys are the integers keyAgreement(1), saltEnc(2), saltAuth(3) and
        // the optional pinUvAuthProtocol(4). Anything else in this map is an extension this
        // authenticator does not have and is skipped whole, per §6.2.
        uint16_t e = 0;
        if (!r.begin_map(&e)) {
          err = reader_error(r);
          break;
        }
        for (uint16_t j = 0; j < e && err == kOk; j++) {
          const uint8_t* name = nullptr;
          uint16_t name_len = 0;
          if (!r.text(&name, &name_len)) {
            err = reader_error(r);
            break;
          }
          if (name_len != 11 || memcmp(name, "hmac-secret", 11) != 0) {
            if (!r.skip()) err = kErrInvalidCbor;
            continue;
          }
          uint16_t m = 0;
          if (!r.begin_map(&m)) {
            err = reader_error(r);
            break;
          }
          bool have_key = false;
          for (uint16_t k = 0; k < m && err == kOk; k++) {
            uint32_t key = 0;
            if (!r.unsigned_int(&key)) {
              err = reader_error(r);
              break;
            }
            switch (key) {
              case 0x01:  // keyAgreement
                // The COSE_Key is parsed here into X||Y rather than kept as bytes: read_key_agreement
                // is the one place that knows which members §6.5.5 allows, and a key agreement point
                // this device cannot use should stop the request at its door.
                if (!read_key_agreement(&r, g_hs_peer)) {
                  err = reader_error(r);
                } else {
                  have_key = true;
                }
                break;
              case 0x02:  // saltEnc
                if (!r.byte_string(&hs_salt_enc, &hs_salt_enc_len)) err = reader_error(r);
                break;
              case 0x03:  // saltAuth
                if (!r.byte_string(&hs_salt_auth, &hs_salt_auth_len)) err = reader_error(r);
                break;
              case 0x04:  // pinUvAuthProtocol
                if (!r.unsigned_int(&hs_protocol)) {
                  err = reader_error(r);
                } else {
                  hs_protocol_present = true;
                }
                break;
              default:
                if (!r.skip()) err = kErrInvalidCbor;
                break;
            }
          }
          if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
          if (err == kOk) {
            // salt1 is required and salt2 optional, so all three of the key material members have to
            // be here; §12.5 has no version of this extension where a salt arrives unencrypted or
            // unauthenticated.
            if (!have_key || hs_salt_enc == nullptr || hs_salt_auth == nullptr) {
              err = kErrMissingParameter;
            } else {
              hmac_secret_requested = true;
            }
          }
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        break;
      }

      case 0x05: {  // options
        uint16_t e = 0;
        if (!r.begin_map(&e)) {
          err = reader_error(r);
          break;
        }
        for (uint16_t j = 0; j < e && err == kOk; j++) {
          const uint8_t* name = nullptr;
          uint16_t name_len = 0;
          bool value = false;
          if (!r.text(&name, &name_len) || !r.boolean(&value)) {
            err = reader_error(r);
            break;
          }
#if U2F_DEBUG
          log_ctap_option("ga", name, name_len, value);
#endif
          if (name_len == 2) {
            if (memcmp(name, "up", 2) == 0) up_declined = !value;
            else if (memcmp(name, "uv", 2) == 0) uv_requested = value;
          }
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        break;
      }

      case 0x06: {  // pinUvAuthParam
        const uint8_t* b = nullptr;
        uint16_t n = 0;
        if (!r.byte_string(&b, &n)) {
          err = reader_error(r);
        } else {
          pin_uv.param = b;
          pin_uv.param_len = n;
        }
        break;
      }

      case 0x07: {  // pinUvAuthProtocol
        uint32_t v = 0;
        if (!r.unsigned_int(&v)) {
          err = reader_error(r);
        } else {
          pin_uv.protocol = v;
          pin_uv.protocol_present = true;
        }
        break;
      }

      default:
        if (!r.skip()) err = kErrInvalidCbor;
        break;
    }
  }

  if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
  if (err == kOk && !r.at_end()) err = kErrInvalidCbor;
  if (err != kOk) {
    wipe_priv();
    reply_status(cid, err);
    return;
  }

  if (!rp_id || rp_id_len == 0 || !client_data_hash) {
    wipe_priv();
    reply_status(cid, kErrMissingParameter);
    return;
  }
  // Hashed here rather than only inside the allowList branch, because the pinUvAuthParam check below
  // needs SHA-256(rpId) and §6.2 runs it before the credential search. Idempotent, so the call in
  // case 0x03 above is unaffected.
  hash_rp_id(rp_id, rp_id_len);
  const uint8_t proto_err = pin_uv_protocol_error(pin_uv);
  if (proto_err != kOk) {
    wipe_priv();
    reply_status(cid, proto_err);
    return;
  }
  if (uv_requested && !pin_uv.present()) {
    wipe_priv();
    reply_status(cid, kErrInvalidOption);
    return;
  }

  // §6.2 step 6, ahead of CTAP2_ERR_NO_CREDENTIALS (step 7): a caller that cannot produce a valid
  // MAC is not told whether any credential matched, because "no" and "you are not allowed to ask" have
  // to stay different answers.
  bool uv_verified = false;
  if (pin_uv.present()) {
    const uint8_t pin_err =
        check_pin_uv_auth_param(pin_uv, client_data_hash, g_rp_id_hash, pin::kPermGa);
    if (pin_err != kOk) {
      wipe_priv();
      reply_status(cid, pin_err);
      return;
    }
    uv_verified = true;
  }

  // A new GetAssertion retires whatever the previous one left for authenticatorGetNextAssertion,
  // including one that goes on to fail below: the safe direction is for an older ceremony's
  // parameters to stop being signable the moment a newer request arrives.
  g_pending.active = false;

  // §12.5's checks that need nothing but the request, done before the credential is looked for and
  // long before anybody is asked to touch anything - the same reasoning as §6.2 step 6 above, that a
  // caller who cannot produce a valid MAC should cost the user nothing.
  //
  // What is deliberately NOT here yet is the CredRandom: which of the two it is depends on the uv
  // bit this response will carry, and that is not settled until the credential is chosen.
  //
  // hs_salt_plain_len and hs_proto live out here because the extension output is built at the end of
  // the command, after the credential is chosen, and both of them decide what that one byte string
  // looks like.
  uint16_t hs_salt_plain_len = 0;
  uint8_t hs_proto = pin::kProtocol;
  if (hmac_secret_requested) {
    // "If up is set to false, authenticator returns CTAP2_ERR_UNSUPPORTED_OPTION." A secret is not
    // something this token hands out to a request that asked not to be confirmed.
    if (up_declined) {
      reply_status(cid, kErrUnsupportedOption);
      return;
    }
    // §12.5: absent means one when the authenticator supports one - it does - and otherwise the value
    // is "as selected when getting the shared secret". Anything off the two this device has is the
    // answer the spec names, and it is the same byte as a failed MAC: a platform that picked a
    // protocol this token does not speak cannot act on more detail either.
    //
    // Compared as received, before narrowing to the byte the dispatch takes: 258 truncated is 2, and
    // a number that merely shares a low byte with a supported protocol must not be admitted by the
    // cast.
    if (hs_protocol_present && hs_protocol != pin::kProtocol && hs_protocol != pin::kProtocol2) {
      reply_status(cid, kErrPinAuthInvalid);
      return;
    }
    hs_proto = hs_protocol_present ? static_cast<uint8_t>(hs_protocol) : pin::kProtocol;
    // encrypt() and decrypt() take whole AES blocks, and §12.5 restricts the plaintext to one salt
    // (32) or two (64), so a ciphertext of any other length cannot be what the extension means.
    // Protocol two's IV travels in front of that ciphertext, so the same two plaintexts arrive as 48
    // and 80 and the check has to know which protocol it is sizing for.
    const uint16_t hs_iv = (hs_proto == pin::kProtocol2) ? pin::kIvLen : 0;
    if (hs_salt_enc_len != pin::kSecretLen + hs_iv &&
        hs_salt_enc_len != 2 * pin::kSecretLen + hs_iv) {
      reply_status(cid, kErrInvalidParameter);
      return;
    }
    if (!pinwire::decapsulate(hs_proto, g_hs_peer, g_hs_secret)) {
      reply_status(cid, kErrPinAuthInvalid);
      return;
    }
    // verify(sharedSecret, saltEnc, saltAuth) - the MAC is over the ciphertext, not the salts, so
    // this is checked first and a failure here means the platform does not hold the shared secret.
    // Its length belongs to the protocol and is checked inside the dispatch, which is also what makes
    // a short saltAuth safe to hand over: `hs_salt_auth` points into the received buffer.
    if (!pinwire::verifyAuth(hs_proto, g_hs_secret, hs_salt_enc, hs_salt_enc_len, hs_salt_auth,
                             hs_salt_auth_len)) {
      wipe_hs();
      reply_status(cid, kErrPinAuthInvalid);
      return;
    }
    // §12.5 names INVALID_PARAMETER for a decryption that fails as well as for a result that is not
    // 32 or 64 bytes, and decryptField's bound is what keeps the second one from being written first.
    if (!pinwire::decryptField(hs_proto, g_hs_secret, hs_salt_enc, hs_salt_enc_len, g_hs_salts,
                               static_cast<uint16_t>(sizeof(g_hs_salts)), &hs_salt_plain_len)) {
      wipe_hs();
      reply_status(cid, kErrInvalidParameter);
      return;
    }
  }

  // §6.2 step 7: "If the applicable credentials list is empty, return CTAP2_ERR_NO_CREDENTIALS" -
  // which is also the answer when the list was full of handles that are not ours, because from here
  // those two cases are indistinguishable and keeping them that way is the point. With no allowList
  // the applicable list is every resident credential bound to this rp.id, and it has to be built
  // here rather than after the touch, because step 7 precedes step 9.
  keystore::Credential selected{};
  bool have_resident_record = false;
  ResidentMatch matches[keystore::kCredentialSlots];
  uint8_t match_count = 0;
  if (has_allow_list) {
    if (!found) {
      wipe_priv();
      reply_status(cid, kErrNoCredentials);
      return;
    }
    // Step 7.4 reaches a named credential as well: being listed in an allowList buys a pass for level
    // 2 - step 7.5 asks for the list's *absence*, so it cannot fire on this branch - and buys nothing
    // against level 3. The record is read here rather than at step 12 for the same reason the filter
    // below sits above the touch, and read once, because that lookup is a scan of every slot and step
    // 12 needs the same record.
    have_resident_record = find_resident_record(found_id, found_id_len, &selected);
    if (have_resident_record && !uv_verified &&
        selected.cred_protect == keystore::kCredProtectRequired) {
      wipe_priv();
      reply_status(cid, kErrNoCredentials);
      return;
    }
  } else {
    match_count = collect_resident_credentials(g_rp_id_hash, matches);
    match_count = filter_by_credential_protection(match_count, matches, uv_verified);
    if (match_count == 0) {
      wipe_priv();
      reply_status(cid, kErrNoCredentials);
      return;
    }
  }

  // §6.2 step 8, and the whole block is skipped when the client asked for up=false - the excludeList
  // pre-flight of the project journal. A pinUvAuthParam does not change that: the spec gates this block on
  // the "up" option, not on the token. What the token does change is the answer when the touch does
  // not come, and it consumes the token when it does.
  if (!up_declined) {
    if (!presence::wait(presence::kTimeoutMs, &keepalive_pump)) {
      wipe_priv();
      uint8_t why = presence_refused();
      if (pin_uv.present() && why == kErrUserActionTimeout) why = kErrOperationDenied;
      reply_status(cid, why);
      return;
    }
    // §6.2 step 8: clearUserPresentFlag(), clearUserVerifiedFlag() and
    // clearPinUvAuthTokenPermissionsExceptLbw(). One credential per getPinToken, so a captured MAC
    // cannot sign a second assertion.
    pin::clearTokenAfterPresenceTest();
  }

  // §6.2 steps 11 and 12: the credential to sign with, and the user entity that travels with it.
  // `selected` and `have_resident_record` came from step 7, where the policy had to be read anyway.
  const uint8_t* cred_id = found_id;
  uint16_t cred_id_len = found_id_len;
  const uint8_t* user_id = nullptr;
  uint8_t user_id_len = 0;
  if (has_allow_list) {
    // The handle was authorised by the unwrap during parsing. The store is consulted only for the
    // user entity, and a server-side credential has no record, so it gets no user member - which is
    // what §6.2's "server-side credentials behave the same as U2F credentials" paragraph allows.
    if (have_resident_record) {
      user_id = selected.user_id;
      user_id_len = selected.user_id_len;
    }
  } else {
    // Step 12.2.1 ordered the list newest first, so index 0 is the one this response carries.
    // Unwrapping the stored handle is the same authorization the allowList path uses: making a
    // credential discoverable added a lookup, not a second way to sign (src/keystore.h).
    if (!keystore::load_credential(matches[0].slot, &selected)) {
      wipe_priv();
      reply_status(cid, kErrOther);
      return;
    }
    keyhandle::Keys keys;
    if (!device_keys::ensure(&keys) ||
        !keyhandle::unwrap(keys, selected.cred_id, keystore::kCredentialIdLen, g_rp_id_hash, g_priv,
                           g_handle_scratch)) {
      // The record is ours by rpIdHash but its MAC does not check out, which means the device keys
      // changed underneath it. INVALID_CREDENTIAL is the answer §6.2 gives for a handle this
      // authenticator cannot use.
      wipe_priv();
      reply_status(cid, kErrInvalidCredential);
      return;
    }
    cred_id = selected.cred_id;
    cred_id_len = keystore::kCredentialIdLen;
    user_id = selected.user_id;
    user_id_len = selected.user_id_len;
  }

  const uint8_t ga_flags =
      up_declined ? 0x00 : static_cast<uint8_t>(kFlagUp | (uv_verified ? kFlagUv : 0));

  // Step 12.2.2: this token has no display, so more than one credential for the RP means the client
  // is expected to page through the rest with authenticatorGetNextAssertion. credentialCounter starts
  // at 1 because index 0 is the credential this response already carries, and the timer starts here
  // because that is where step 12.2.2.3 puts it.
  if (match_count > 1) {
    g_pending.active = true;
    memcpy(g_pending.rp_id_hash, g_rp_id_hash, 32);
    memcpy(g_pending.client_data_hash, client_data_hash, 32);
    // Slots only, and only from the filtered list: authenticatorGetNextAssertion walks this array and
    // never re-applies steps 7.4/7.5, because the ceremony's applicable list was settled when it was
    // built - re-filtering per page would let one credential's policy depend on which page asked.
    for (uint8_t i = 0; i < match_count; ++i) g_pending.slots[i] = matches[i].slot;
    g_pending.count = match_count;
    g_pending.next_index = 1;
    g_pending.flags = ga_flags;
    g_pending.expires_ms = millis() + kNextAssertionWindowMs;
  }

  // userSelected (0x06) is never set: §6.2 reserves it for a credential the user picked on the
  // authenticator's own display, and forbids it outright whenever numberOfCredentials is above one.
  //
  // The extension output is built last, because it is the only part of this response that needs both
  // the chosen credential (whose id is what the CredRandom is derived from) and the uv bit the
  // response will carry (§12.5: "If uv bit is set to 1 in the response, let CredRandom be
  // CredRandomWithUV").
  uint16_t hs_ext_len = 0;
  if (hmac_secret_requested) {
    const bool with_uv = (ga_flags & kFlagUv) != 0;
    keyhandle::Keys hs_keys;
    uint8_t* salt2 = hs_salt_plain_len == pin::kSecretLen ? nullptr : g_hs_salts + pin::kSecretLen;
    uint16_t hs_reply_len = 0;
    if (device_keys::ensure(&hs_keys) &&
        credrandom::derive(hs_keys, cred_id, cred_id_len, with_uv, g_hs_credrandom, g_hs_scratch) &&
        hmac::compute(g_hs_credrandom, credrandom::kLen, g_hs_salts, pin::kSecretLen, g_hs_out,
                      g_hs_scratch) &&
        (salt2 == nullptr ||
         hmac::compute(g_hs_credrandom, credrandom::kLen, salt2, pin::kSecretLen,
                       g_hs_out + pin::kSecretLen, g_hs_scratch))) {
      // Into g_hs_enc rather than back over g_hs_out - see the buffer comment: protocol two's IV
      // would land on the plaintext it is encrypting.
      hs_reply_len =
          pinwire::encryptField(hs_proto, g_hs_secret, g_hs_out, g_hs_enc, hs_salt_plain_len);
    }
    if (hs_reply_len != 0) {
      cbor::Writer ext(g_hs_ext, static_cast<uint16_t>(sizeof(g_hs_ext)));
      ext.begin_map(1);
      ext.text_string("hmac-secret");
      ext.byte_string(g_hs_enc, hs_reply_len);
      if (ext.ok()) hs_ext_len = ext.size();
    }
    // No `else`: §12.5 says outright that an authenticator which cannot find the CredRandom "ignores
    // this extension and does not add any response from this extension". The assertion the user
    // waited for is not thrown away because one derived value could not be produced - and nothing
    // here can fail for a credential this command just unwrapped, which is why the host test drives
    // the success path and not this one.
    wipe_hs();
  }

  // EX is set here and not in ga_flags above, because g_pending.flags feeds GetNextAssertion and that
  // command emits no extension output: a flag claiming extension data in a response that carries none
  // would send a client looking for bytes that are not there. WebAuthn L3 §6.1 ties the bit to the
  // data, so it goes on with the data.
  reply_assertion(cid, g_rp_id_hash, cred_id, cred_id_len, client_data_hash,
                  static_cast<uint8_t>(ga_flags | (hs_ext_len ? kFlagEx : 0)), user_id, user_id_len,
                  match_count > 1 ? match_count : 0, g_hs_ext, hs_ext_len);
}

// §6.3 authenticatorGetNextAssertion: the continuation of a GetAssertion that found more than one
// credential for the relying party. It takes no arguments, so everything it signs comes from
// g_pending - which is why that state carries the rpIdHash and clientDataHash rather than trusting
// globals another command may have overwritten in the meantime.
void do_get_next_assertion(uint32_t cid) {
  // Steps 1 and 2, both NOT_ALLOWED rather than NO_CREDENTIALS: the client is not asking whether
  // this token holds credentials, it is asking for the next page of a request this authenticator is
  // no longer in the middle of. §8.2's own gloss on 0x30 is "continuation command ... not allowed".
  if (!g_pending.active || g_pending.next_index >= g_pending.count) {
    reply_status(cid, kErrNotAllowed);
    return;
  }

  // Step 3. Measured from the last call rather than from the GetAssertion, and reset by step 7 on
  // every page, so a client that keeps paging is never cut off in the middle of a list.
  if ((int32_t)(millis() - g_pending.expires_ms) >= 0) {
    g_pending.active = false;
    reply_status(cid, kErrNotAllowed);
    return;
  }

  keystore::Credential cred{};
  keyhandle::Keys keys;
  if (!keystore::load_credential(g_pending.slots[g_pending.next_index], &cred) ||
      !device_keys::ensure(&keys) ||
      !keyhandle::unwrap(keys, cred.cred_id, keystore::kCredentialIdLen, g_pending.rp_id_hash,
                         g_priv, g_handle_scratch)) {
    // Every entry in that list came out of this store seconds ago, so failing here means a record
    // vanished or the device keys changed under all of them. Neither gets better by trying again, and
    // the rest of the list cannot be trusted to sign, so the state goes with it.
    g_pending.active = false;
    wipe_priv();
    reply_status(cid, kErrInvalidCredential);
    return;
  }

  // No presence test, and that is the spec rather than an oversight: §6.3 has none, because the user
  // proved presence once for the whole account-selection ceremony. The 30-second window is what
  // limits how long the token keeps signing on the strength of that one touch.
  //
  // No extension output either, and that is a named gap rather than an accident. Serving
  // hmac-secret on page two would mean keeping the platform's shared secret and its salts alive in
  // g_pending for the whole 30-second window, past the command that asked for them; the first
  // assertion of a multi-credential ceremony carries the secret and the rest carry none.
  if (!reply_assertion(cid, g_pending.rp_id_hash, cred.cred_id, keystore::kCredentialIdLen,
                       g_pending.client_data_hash, g_pending.flags, cred.user_id, cred.user_id_len,
                       0, nullptr, 0)) {
    return;
  }
  g_pending.expires_ms = millis() + kNextAssertionWindowMs;  // step 7
  g_pending.next_index += 1;                                 // step 8
}

// §6.5.5 authenticatorClientPIN. Subcommand numbers from that section's table.
enum ClientPinSub : uint8_t {
  kSubGetPinRetries = 0x01,
  kSubGetKeyAgreement = 0x02,
  kSubSetPin = 0x03,
  kSubChangePin = 0x04,
  kSubGetPinToken = 0x05,
  // §6.5.5.7.2. Mandatory to implement once GetInfo says both clientPin and pinUvAuthToken are true,
  // which it has since 2026-11-17 — so this is not an optional extra any more.
  kSubGetPinUvAuthTokenUsingPinWithPermissions = 0x09,
};

// The `alg` member of a key agreement COSE_Key. §6.5.6 fixes it at -25 and says out loud "although
// this is not the algorithm actually used" - the protocol derives its own AES key from the shared
// point - so the value is a label the platform checks, not a cipher this device runs.
constexpr int32_t kAlgKeyAgreement = -25;

// PIN scratch. Same reasoning as the credential scratch above: this runs inside a USB transaction,
// so the buffers are static and sized for the largest thing the protocol can ask for - a 64-byte
// padded PIN, and the MAC message of changePIN (newPinEnc || pinHashEnc), which protocol two makes
// 16 bytes longer at each half because every ciphertext carries its IV.
uint8_t g_pin_secret[pin::kSecret2Len];
uint8_t g_pin_peer[pin::kPubLen];
uint8_t g_pin_plain[pin::kPaddedPinLen];
uint8_t g_pin_mac_msg[pin::kPaddedPinLen + pin::kPinHashLen + 2 * pin::kIvLen];

void wipe_pin_secret() {
  memset(g_pin_secret, 0, sizeof(g_pin_secret));
  memset(g_pin_plain, 0, sizeof(g_pin_plain));
  memset(g_pin_mac_msg, 0, sizeof(g_pin_mac_msg));
}

// The keyAgreement parameter, parsed into X||Y. §6.5.5: "This COSE_Key-encoded public key MUST
// contain the optional "alg" parameter and MUST NOT contain any other optional parameters", and
// §6.5.6 lists the members as kty=2, alg=-25, crv=1, x, y. Unknown members are refused rather than
// skipped: a member this code does not know is a peer that believes in a variant this code does not
// implement, and silently agreeing with it is how two halves end up with different shared secrets.
//
// False means either "the bytes were not CBOR" (the reader has already failed and says which kind)
// or "the CBOR described a key this protocol does not use"; the caller answers those differently.
bool read_key_agreement(cbor::Reader* r, uint8_t out[pin::kPubLen]) {
  uint16_t e = 0;
  if (!r->begin_map(&e)) return false;
  bool kty = false;
  bool alg = false;
  bool crv = false;
  bool x = false;
  bool y = false;
  for (uint16_t i = 0; i < e; i++) {
    int32_t key = 0;
    if (!r->signed_int(&key)) return false;
    switch (key) {
      case kCoseKty: {
        uint32_t v = 0;
        if (!r->unsigned_int(&v) || v != kKtyEc2) return false;
        kty = true;
        break;
      }
      case kCoseAlg: {
        int32_t v = 0;
        if (!r->signed_int(&v) || v != kAlgKeyAgreement) return false;
        alg = true;
        break;
      }
      case kCoseCrv: {
        uint32_t v = 0;
        if (!r->unsigned_int(&v) || v != kCrvP256) return false;
        crv = true;
        break;
      }
      case kCoseX: {
        const uint8_t* b = nullptr;
        uint16_t n = 0;
        if (!r->byte_string(&b, &n) || n != 32) return false;
        memcpy(out, b, 32);
        x = true;
        break;
      }
      case kCoseY: {
        const uint8_t* b = nullptr;
        uint16_t n = 0;
        if (!r->byte_string(&b, &n) || n != 32) return false;
        memcpy(out + 32, b, 32);
        y = true;
        break;
      }
      default:
        return false;
    }
  }
  if (!r->end_container()) return false;
  return kty && alg && crv && x && y;
}

// The authenticator's key agreement key as a COSE_Key, for the getKeyAgreement answer. Written in
// the same key order as write_cose_key() above, for the same reason (§8 canonical order).
bool write_key_agreement(cbor::Writer* w) {
  uint8_t pub[pin::kPubLen];
  if (!pin::publicPoint(pub)) return false;
  return w->begin_map(5) && w->signed_int(kCoseKty) && w->unsigned_int(kKtyEc2) &&
         w->signed_int(kCoseAlg) && w->signed_int(kAlgKeyAgreement) && w->signed_int(kCoseCrv) &&
         w->unsigned_int(kCrvP256) && w->signed_int(kCoseX) && w->byte_string(pub, 32) &&
         w->signed_int(kCoseY) && w->byte_string(pub + 32, 32);
}

// UTF-8 code points in a byte string, counted as "bytes that are not continuation bytes". §6.5.5.5
// states the minimum PIN length in code points while the wire carries UTF-8, and this counts the
// former out of the latter exactly for well-formed input. Not a validator: a malformed sequence is
// counted as its bytes are, which can only ever over-count, and over-counting accepts a PIN this
// device would then store - so the caller treats the count as a floor, never as proof of encoding.
uint16_t utf8_code_points(const uint8_t* s, uint16_t n) {
  uint16_t cp = 0;
  for (uint16_t i = 0; i < n; i++) {
    if ((s[i] & 0xC0) != 0x80) cp++;
  }
  return cp;
}

// Drops the right-hand 0x00 padding §6.5.5.5 adds, returning the length of what is left.
uint16_t strip_pin_padding(uint8_t* padded, uint16_t n) {
  while (n > 0 && padded[n - 1] == 0x00) n--;
  return n;
}

// One answer for the "the PIN did not match" branch of changePIN and getPinToken, in the order
// §6.5.5.6 gives it: the stored counter first, because running it out is fixed only by an
// authenticator reset; then the RAM streak, which a power cycle does fix; then the plain "try
// again". The caller has already called pin::noteMismatch().
uint8_t pin_mismatch_status(uint8_t retries_left) {
  if (retries_left == 0) return kErrPinBlocked;
  if (pin::authBlocked()) return kErrPinAuthBlocked;
  return kErrPinInvalid;
}

// §6.5.5 authenticatorClientPIN: the subcommands this device answers - getPINRetries,
// getKeyAgreement, setPIN, changePIN, getPinToken and getPinUvAuthTokenUsingPinWithPermissions
// (0x09, since 2026-11-17 and mandatory the moment GetInfo started advertising clientPin together
// with pinUvAuthToken - §6.5.5.7.2).
//
// What is deliberately not here: getPinUvAuthTokenUsingUvWithPermissions (0x06) and getUVRetries
// (0x07). Both are about built-in user verification, which this board has no method for - no
// biometric sensor and no display - and the ClientPin section gives no dedicated status byte for
// "subcommand not supported", so they answer CTAP1_ERR_INVALID_PARAMETER, which is what §6.6 tells
// an authenticator to return for a subcommand value it does not support. Advertising them would mean
// claiming a UV method in GetInfo, and the honest GetInfo answer is that there is none. 0x09 is not
// the same case: it asks for the PIN, not for a built-in method.
//
// No presence gate on any of them, and that is the spec rather than a shortcut: the user action
// in these flows is typing the PIN, and §6.5.5.7.1 asks for a consent prompt only "if the
// authenticator has a display". This one has none, so there is nothing to confirm and no
// KEEPALIVE to pump.
void do_client_pin(uint32_t cid, const uint8_t* payload, uint16_t len) {
  cbor::Reader r(payload, len);
  uint16_t entries = 0;
  if (!r.begin_map(&entries)) {
    reply_status(cid, kErrInvalidCbor);
    return;
  }

  bool has_protocol = false;
  uint32_t protocol = 0;
  bool has_sub = false;
  uint32_t sub = 0;
  bool has_key = false;
  const uint8_t* param = nullptr;  // pinUvAuthParam
  uint16_t param_len = 0;
  const uint8_t* new_pin_enc = nullptr;
  uint16_t new_pin_enc_len = 0;
  const uint8_t* pin_hash_enc = nullptr;
  uint16_t pin_hash_enc_len = 0;
  bool has_permissions = false;
  uint32_t permissions = 0;
  bool has_rp_id = false;
  const uint8_t* rp_id = nullptr;
  uint16_t rp_id_len = 0;
  uint8_t err = kOk;

  for (uint16_t i = 0; i < entries && err == kOk && r.ok(); i++) {
    uint32_t key = 0;
    if (!r.unsigned_int(&key)) {
      err = reader_error(r);
      break;
    }
    switch (key) {
      case 0x01:  // pinUvAuthProtocol
        if (!r.unsigned_int(&protocol)) {
          err = reader_error(r);
        } else {
          has_protocol = true;
        }
        break;

      case 0x02:  // subCommand
        if (!r.unsigned_int(&sub)) {
          err = reader_error(r);
        } else {
          has_sub = true;
        }
        break;

      case 0x03:  // keyAgreement
        if (!read_key_agreement(&r, g_pin_peer)) {
          err = r.ok() ? static_cast<uint8_t>(kErrInvalidParameter) : reader_error(r);
        } else {
          has_key = true;
        }
        break;

      case 0x04:  // pinUvAuthParam
        if (!r.byte_string(&param, &param_len)) err = reader_error(r);
        break;

      case 0x05:  // newPinEnc
        if (!r.byte_string(&new_pin_enc, &new_pin_enc_len)) err = reader_error(r);
        break;

      case 0x06:  // pinHashEnc
        if (!r.byte_string(&pin_hash_enc, &pin_hash_enc_len)) err = reader_error(r);
        break;

      case 0x09: {  // permissions
        uint32_t perms = 0;
        if (!r.unsigned_int(&perms)) {
          err = reader_error(r);
        } else if (perms == 0) {
          // §6.5.5: "If present, MUST NOT be 0."
          err = kErrInvalidParameter;
        } else {
          has_permissions = true;
          permissions = perms;
        }
        break;
      }

      case 0x0A: {  // rpId
        const uint8_t* rp = nullptr;
        uint16_t rp_len = 0;
        if (!r.text(&rp, &rp_len)) {
          err = reader_error(r);
        } else {
          has_rp_id = true;
          rp_id = rp;
          rp_id_len = rp_len;
        }
        break;
      }

      default:
        if (!r.skip()) err = kErrInvalidCbor;
        break;
    }
  }

  if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
  if (err == kOk && !r.at_end()) err = kErrInvalidCbor;
  if (err != kOk) {
    reply_status(cid, err);
    return;
  }

  if (!has_sub) {
    reply_status(cid, kErrMissingParameter);
    return;
  }

  // Every subcommand that does anything cryptographic selects a protocol first, and §6.5.5.4 names
  // both answers: absent mandatory parameters are CTAP2_ERR_MISSING_PARAMETER, an unsupported
  // protocol is CTAP1_ERR_INVALID_PARAMETER. getPINRetries is the exception - §6.5.5.2 has the
  // platform send subCommand and nothing else, so refusing it for lack of a protocol would break a
  // client that is only asking how many attempts are left.
  const bool needs_protocol = (sub != kSubGetPinRetries);
  if (needs_protocol && !has_protocol) {
    reply_status(cid, kErrMissingParameter);
    return;
  }
  // Protocol two is answered here since 2026-11-19, and it is still not advertised: GetInfo 0x06
  // says [1], so a client only reaches this by asking for a protocol it was not offered. That is a
  // complete exchange in itself - getKeyAgreement, getPinToken, setPIN and changePIN all route
  // through pinwire now - but the credential commands still refuse protocol two, so a token handed
  // out over it cannot sign anything yet. Advertising waits until the whole ladder is walkable, for
  // the reason this file has named twice already: a half-kept promise is worse than an absent one.
  if (has_protocol && protocol != pin::kProtocol && protocol != pin::kProtocol2) {
    reply_status(cid, kErrInvalidParameter);
    return;
  }
  // The one number every cryptographic call below routes on. Absent is only reachable from
  // getPINRetries, which does no crypto, so the default value is never observed.
  const uint8_t pin_proto = has_protocol ? static_cast<uint8_t>(protocol) : pin::kProtocol;

  switch (sub) {
    case kSubGetPinRetries: {
      // No PIN set is not "zero retries": the counter has its maximum until a PIN exists to run
      // down, and answering 0 here would tell a client the key is locked when it is brand new.
      pin::Stored st;
      st.retries = pin::kMaxRetries;
      if (!pin::load(&st)) st.retries = pin::kMaxRetries;

      // powerCycleState belongs in this answer and only in this answer (§6.5.5's table note), and it
      // is not a substitute for the PIN_AUTH_BLOCKED status - which is why the same condition is
      // returned as an error by the three subcommands that need the PIN.
      cbor::Writer w(tx_buf + 1, static_cast<uint16_t>(sizeof(tx_buf) - 1));
      if (!w.begin_map(2) || !w.unsigned_int(0x03) || !w.unsigned_int(st.retries) ||
          !w.unsigned_int(0x04) || !w.boolean(pin::authBlocked()) || !w.ok()) {
        reply_status(cid, kErrOther);
        return;
      }
      tx_buf[0] = kOk;
      transport::send(cid, u2fhid::kCmdCbor, tx_buf, static_cast<uint16_t>(1 + w.size()));
      return;
    }

    case kSubGetKeyAgreement: {
      cbor::Writer w(tx_buf + 1, static_cast<uint16_t>(sizeof(tx_buf) - 1));
      // The answer is a response map with one member, {0x01: keyAgreement} - the COSE_Key on its
      // own would be a bare map with no key, which is what the first draft of this line did and what
      // the host test below refuses to parse.
      if (!w.begin_map(1) || !w.unsigned_int(0x01) || !write_key_agreement(&w) || !w.ok()) {
        // write_key_agreement fails when initialize() never produced a key, which is a broken
        // device rather than a bad request.
        reply_status(cid, kErrOther);
        return;
      }
      tx_buf[0] = kOk;
      transport::send(cid, u2fhid::kCmdCbor, tx_buf, static_cast<uint16_t>(1 + w.size()));
      return;
    }

    case kSubSetPin: {
      if (!has_key || !new_pin_enc || !param) {
        reply_status(cid, kErrMissingParameter);
        return;
      }
      pin::Stored st;
      if (pin::load(&st)) {
        // §6.5.5.5, verbatim: "If a PIN has already been set, authenticator returns
        // CTAP2_ERR_PIN_AUTH_INVALID error." Setting a second PIN is changePIN's job.
        reply_status(cid, kErrPinAuthInvalid);
        return;
      }
      if (!pinwire::decapsulate(pin_proto, g_pin_peer, g_pin_secret)) {
        reply_status(cid, kErrInvalidParameter);
        return;
      }
      if (!pinwire::verifyAuth(pin_proto, g_pin_secret, new_pin_enc, new_pin_enc_len, param,
                               param_len)) {
        wipe_pin_secret();
        reply_status(cid, kErrPinAuthInvalid);
        return;
      }
      uint16_t pin_plain_len = 0;
      if (!pinwire::decryptField(pin_proto, g_pin_secret, new_pin_enc, new_pin_enc_len, g_pin_plain,
                                 static_cast<uint16_t>(sizeof(g_pin_plain)), &pin_plain_len)) {
        wipe_pin_secret();
        reply_status(cid, kErrPinAuthInvalid);
        return;
      }
      if (pin_plain_len != pin::kPaddedPinLen) {
        wipe_pin_secret();
        reply_status(cid, kErrInvalidParameter);
        return;
      }
      const uint16_t pin_len = strip_pin_padding(g_pin_plain, pin_plain_len);
      if (utf8_code_points(g_pin_plain, pin_len) < pin::kMinPinCodePoints) {
        wipe_pin_secret();
        reply_status(cid, kErrPinPolicyViolation);
        return;
      }
      uint8_t fresh_hash[pin::kPinHashLen];
      pin::hashPin(g_pin_plain, pin_len, fresh_hash);
      const bool keyed = pin::setPinHash(&st, fresh_hash);
      memset(fresh_hash, 0, sizeof(fresh_hash));
      if (!keyed) {
        // No chip key, so no keyed record, and an unkeyed one is not an option (src/pin.h).
        wipe_pin_secret();
        reply_status(cid, kErrOther);
        return;
      }
      st.retries = pin::kMaxRetries;
      wipe_pin_secret();
      if (!pin::store(st)) {
        reply_status(cid, kErrOther);
        return;
      }
      pin::clearMismatches();
      reply_status(cid, kOk);
      return;
    }

    case kSubChangePin:
    case kSubGetPinToken:
    case kSubGetPinUvAuthTokenUsingPinWithPermissions: {
      const bool changing = (sub == kSubChangePin);
      const bool scoped = (sub == kSubGetPinUvAuthTokenUsingPinWithPermissions);
      if (!has_key || !pin_hash_enc || (changing && (!new_pin_enc || !param)) ||
          (scoped && !has_permissions)) {
        // §6.5.5.7.2 step 1: "If the authenticator does not receive mandatory parameters for this
        // command, it returns CTAP2_ERR_MISSING_PARAMETER", and that section lists permissions as
        // mandatory. rpId is not one of them - the same list says "Required for some permissions,
        // optional for others", and mc and ga are among the optional ones.
        reply_status(cid, kErrMissingParameter);
        return;
      }
      if (!scoped && (has_permissions || has_rp_id)) {
        // §6.5.5.7.1 refuses both outright in getPinToken - they belong to the ...WithPermissions
        // subcommands. changePIN is not named there, and refusing them anyway is the same reasoning
        // one step on: this command grants the default mc|ga and binds no permissions RP ID, so
        // accepting the parameters would let a client believe it had scoped the token. Silent
        // acceptance is the one answer that is worse than an error here.
        reply_status(cid, kErrInvalidParameter);
        return;
      }
      if (scoped && (permissions & (pin::kPermBe | pin::kPermLbw | pin::kPermAcfg)) != 0) {
        // §6.5.5.7.2: every defined permission is tied to a GetInfo option ID, and for be, lbw and
        // acfg the tied statement - "bioEnroll is absent", "largeBlobs is false or absent",
        // "authnrCfg is false or absent" - is true of this build, so the answer is
        // CTAP2_ERR_UNAUTHORIZED_PERMISSION. mc and ga are tied to noMcGaPermissionsWithClientPin
        // being present and true, which it is not, so they pass. cm was in this mask until 2026-11-18,
        // when credMgmt went into GetInfo and authenticatorCredentialManagement became the command the
        // bit authorizes; the same step's condition for it is now false. Bits outside those six are
        // undefined and the same step says to ignore them, which is why this is a mask of the three
        // refused bits rather than a whitelist of the three that pass.
        reply_status(cid, kErrUnauthorizedPermission);
        return;
      }

      pin::Stored st;
      if (!pin::load(&st)) {
        // Nothing to change and nothing to prove knowledge of. §8.2 has the code for exactly this.
        reply_status(cid, kErrPinNotSet);
        return;
      }
      if (st.retries == 0) {
        reply_status(cid, kErrPinBlocked);
        return;
      }
      if (pin::authBlocked()) {
        reply_status(cid, kErrPinAuthBlocked);
        return;
      }
      if (!pinwire::decapsulate(pin_proto, g_pin_peer, g_pin_secret)) {
        reply_status(cid, kErrInvalidParameter);
        return;
      }

      if (changing) {
        // authenticate(sharedSecret, newPinEnc || pinHashEnc) - that order, and it differs from
        // setPIN, which MACs newPinEnc alone. Swapping the two is the quiet failure this whole
        // exchange is documented against.
        //
        // The two bounds are on the plaintexts, and protocol two's ciphertexts are an IV longer each,
        // which is why the allowance moves with the protocol instead of being written twice.
        const uint16_t iv = (pin_proto == pin::kProtocol2) ? pin::kIvLen : 0;
        if (new_pin_enc_len > pin::kPaddedPinLen + iv || pin_hash_enc_len > pin::kPinHashLen + iv ||
            new_pin_enc_len + pin_hash_enc_len > sizeof(g_pin_mac_msg)) {
          wipe_pin_secret();
          reply_status(cid, kErrInvalidParameter);
          return;
        }
        memcpy(g_pin_mac_msg, new_pin_enc, new_pin_enc_len);
        memcpy(g_pin_mac_msg + new_pin_enc_len, pin_hash_enc, pin_hash_enc_len);
        if (!pinwire::verifyAuth(pin_proto, g_pin_secret, g_pin_mac_msg,
                                 static_cast<uint16_t>(new_pin_enc_len + pin_hash_enc_len), param,
                                 param_len)) {
          wipe_pin_secret();
          reply_status(cid, kErrPinAuthInvalid);
          return;
        }
      }

      // From here the attempt counts, right or wrong: §6.5.5.6 and §6.5.5.7.1 both put the
      // decrement before the comparison, so a client that MACs correctly but guesses the PIN wrong
      // still spends an attempt.
      st.retries--;
      if (!pin::store(st)) {
        wipe_pin_secret();
        reply_status(cid, kErrOther);
        return;
      }

      bool matched = false;
      uint16_t hash_plain_len = 0;
      if (pinwire::decryptField(pin_proto, g_pin_secret, pin_hash_enc, pin_hash_enc_len, g_pin_plain,
                                static_cast<uint16_t>(sizeof(g_pin_plain)), &hash_plain_len) &&
          hash_plain_len == pin::kPinHashLen) {
        matched = pin::pinHashMatches(st, g_pin_plain);
      }
      if (!matched) {
        wipe_pin_secret();
        // §6.5.5.6/§6.5.5.7.1: "Calls regenerate for the selected pinUvAuthProtocol", so the next
        // attempt must start from a fresh getKeyAgreement rather than re-deriving this secret.
        pin::regenerate();
        pin::noteMismatch();
        reply_status(cid, pin_mismatch_status(st.retries));
        return;
      }
      pin::clearMismatches();

      if (changing) {
        uint16_t new_plain_len = 0;
        if (!pinwire::decryptField(pin_proto, g_pin_secret, new_pin_enc, new_pin_enc_len,
                                   g_pin_plain, static_cast<uint16_t>(sizeof(g_pin_plain)),
                                   &new_plain_len)) {
          wipe_pin_secret();
          reply_status(cid, kErrPinAuthInvalid);
          return;
        }
        if (new_plain_len != pin::kPaddedPinLen) {
          wipe_pin_secret();
          reply_status(cid, kErrInvalidParameter);
          return;
        }
        const uint16_t new_len = strip_pin_padding(g_pin_plain, new_plain_len);
        if (utf8_code_points(g_pin_plain, new_len) < pin::kMinPinCodePoints) {
          wipe_pin_secret();
          reply_status(cid, kErrPinPolicyViolation);
          return;
        }
        uint8_t new_hash[pin::kPinHashLen];
        pin::hashPin(g_pin_plain, new_len, new_hash);
        const bool keyed = pin::setPinHash(&st, new_hash);
        memset(new_hash, 0, sizeof(new_hash));
        if (!keyed) {
          wipe_pin_secret();
          reply_status(cid, kErrOther);
          return;
        }
      }
      st.retries = pin::kMaxRetries;

      if (!changing) {
        // §6.5.5.7.1: a brand new token, marked in use, and handed out encrypted with the shared
        // secret. The in-use mark is what lets pin::verify accept that token later - a token that
        // was never handed out authenticates nothing even if a platform somehow knows its bytes.
        //
        // This is the one place the secret is still needed after the PIN checked, so the reply is
        // built before it is wiped.
        pin::resetToken();
        // getPinToken gets the default mc|ga; the ...WithPermissions subcommand gets exactly what it
        // asked for, and the mask is what drops the undefined bits the step above agreed to ignore.
        // cm is in that mask since 2026-11-18 and only ever reaches it from 0x09 - the default grant
        // stays mc|ga, because §6.5.5.7.1 hands a getPinToken the two credential permissions and no
        // more, and a token that could manage credentials without being asked for it would make the
        // whole permission table decorative.
        pin::grantPermissions(scoped ? static_cast<uint8_t>(permissions &
                                                            (pin::kPermMc | pin::kPermGa | pin::kPermCm))
                                     : static_cast<uint8_t>(pin::kPermMc | pin::kPermGa));
        pin::beginTokenUse();
        if (scoped && has_rp_id) {
          // §6.5.5.7.2: "If the rpId parameter is present, associate the permissions RP ID with the
          // pinUvAuthToken." After beginTokenUse(), because bindPermissionsRpId() only writes a token
          // that is already in use. Hashed into a local buffer rather than the credential commands'
          // g_rp_id_hash: this is a different command, and sharing that scratch would let a ClientPIN
          // request decide what a later credential command compares against.
          uint8_t perms_rp_hash[32];
          hash_rp_id_into(rp_id, rp_id_len, perms_rp_hash);
          pin::bindPermissionsRpId(perms_rp_hash);
        }
        uint8_t enc[pin::kTokenLen + pin::kIvLen];
        const uint16_t enc_len =
            pinwire::encryptField(pin_proto, g_pin_secret, pin::token(), enc, pin::kTokenLen);
        wipe_pin_secret();
        if (enc_len == 0 || !pin::store(st)) {
          reply_status(cid, kErrOther);
          return;
        }
        cbor::Writer w(tx_buf + 1, static_cast<uint16_t>(sizeof(tx_buf) - 1));
        if (!w.begin_map(1) || !w.unsigned_int(0x02) || !w.byte_string(enc, enc_len) || !w.ok()) {
          reply_status(cid, kErrOther);
          return;
        }
        tx_buf[0] = kOk;
        transport::send(cid, u2fhid::kCmdCbor, tx_buf, static_cast<uint16_t>(1 + w.size()));
        return;
      }

      wipe_pin_secret();
      if (!pin::store(st)) {
        reply_status(cid, kErrOther);
        return;
      }
      // §6.5.5.6: a changed PIN invalidates every token this authenticator handed out, for all
      // protocols. There is only one protocol here, and resetToken() is its resetPinUvAuthToken().
      pin::resetToken();
      reply_status(cid, kOk);
      return;
    }

    default:
      reply_status(cid, kErrInvalidParameter);
      return;
  }
}

// ---------------------------------------------------------------------------
// §6.8 authenticatorCredentialManagement (0x0A)
// ---------------------------------------------------------------------------
//
// Six subcommands behind one command byte, and the only command here that is not about one relying
// party: enumerateRPsBegin answers with every account name on the token and deleteCredential removes
// one. That is why it is authorized by the cm permission rather than mc or ga, and why the two
// subcommands that sweep the whole store refuse a token already bound to some RP's hash - a token
// scoped to one site must not be a way to read the others.
//
// No subcommand asks for a presence test, and that is the spec rather than a shortcut: the
// authorization is the PIN-derived token, and §6.8 lists every subcommand's checks without ever
// mentioning user presence. It is also what makes this the one part of step 6 that can be driven end
// to end from a script with no finger on the pad.
//
// Not implemented: updateUserInformation (0x07). It rewrites `name` and `displayName`, and this build
// stores neither (src/keystore.h), so there is nothing for it to change; §8.2 gives one code for
// "invalid or not implemented", which is what 0x07 and every number off the list answer.

constexpr uint8_t kSubCmGetCredsMetadata = 0x01;
constexpr uint8_t kSubCmEnumerateRPsBegin = 0x02;
constexpr uint8_t kSubCmEnumerateRPsGetNext = 0x03;
constexpr uint8_t kSubCmEnumerateCredentialsBegin = 0x04;
constexpr uint8_t kSubCmEnumerateCredentialsGetNext = 0x05;
constexpr uint8_t kSubCmDeleteCredential = 0x06;

// §6.5.4's accommodation for stateful commands: the authenticator MAY assume each stateful command is
// preceded by the same command or by its initializer with no more than 30 seconds between, and MAY
// answer NOT_ALLOWED otherwise. The same number as kNextAssertionWindowMs for the same reason, and
// deliberately a second constant: two states whose windows should not move together just because one
// edit reused a name.
constexpr uint32_t kCredMgmtWindowMs = 30000;

// What one enumeration leaves behind for its GetNext subcommand. Slots rather than records, for the
// reason spelled out in PendingAssertions - the list outlives the command that built it, and 64
// records would be more RAM than this build reports using in total.
//
// rp_hashes is only filled while listing RPs, and only because "one entry per relying party" cannot
// be decided without comparing each record's hash against the ones already chosen: re-loading the
// chosen records for every comparison would turn one scan of 64 NVS reads into several thousand.
struct PendingCredMgmt {
  bool active;
  bool listing_rps;
  uint8_t rp_id_hash[32];  // the relying party whose credentials are being listed
  uint8_t rp_hashes[keystore::kCredentialSlots][32];
  uint8_t slots[keystore::kCredentialSlots];
  // Which of those slots has an rp.id to show. Seen on the bench on 2026-11-18: the records already
  // on the key were written before that field existed, and taking the name from the lowest slot of a
  // relying party answered enumerateRPsBegin with no rp member at all - for example.com, whose newest
  // record does carry the name. One byte per entry, and it is what keeps a key upgraded under an
  // existing store from going permanently nameless.
  uint8_t named[keystore::kCredentialSlots];
  uint8_t count;
  uint8_t next_index;
  uint32_t expires_ms;
  uint32_t token_generation;
};
PendingCredMgmt g_cm;

// subCommand || subCommandParams exactly as they arrived. Filled and consumed before any reply is
// built; see the call to pin::verify for why the message has to be copied at all.
uint8_t g_cm_mac_msg[transport::kRxMax];

// The distinct relying parties in the store, in slot order, each remembered by one of its records.
// A relying party with six accounts is one entry here, which is as much as §6.8.3 asks: it wants one
// line per RP and says nothing about which of the accounts supplies the name.
//
// The slot chosen is the first one that has a name, falling back to the first one that exists. Every
// record of one relying party carries the same rp.id, so the only thing a later record can still add
// is having one at all - and it has to be allowed to, or a store holding four records written before
// 2026-11-18 plus one written after would answer enumerateRPsBegin without the name the newer record
// has, which is what the bench measured today.
uint8_t collect_resident_rps(uint8_t (*hashes)[32], uint8_t* slots, uint8_t* named) {
  uint8_t count = 0;
  keystore::Credential rec{};
  for (uint8_t slot = 0; slot < keystore::kCredentialSlots; ++slot) {
    if (!keystore::load_credential(slot, &rec)) continue;
    uint8_t seen = keystore::kCredentialSlots;
    for (uint8_t i = 0; i < count; ++i) {
      if (memcmp(hashes[i], rec.rp_id_hash, 32) == 0) {
        seen = i;
        break;
      }
    }
    if (seen != keystore::kCredentialSlots) {
      if (named[seen] == 0 && rec.rp_id_len != 0) {
        named[seen] = 1;
        slots[seen] = slot;
      }
      continue;
    }
    memcpy(hashes[count], rec.rp_id_hash, 32);
    slots[count] = slot;
    named[count] = rec.rp_id_len != 0 ? 1 : 0;
    ++count;
  }
  return count;
}

// Reads a PublicKeyCredentialDescriptor and hands back the bytes of its `id` member. credentialID is
// that structure rather than a byte string - §6.8's parameter table says so, and platforms send the
// {"id": ..., "type": "public-key"} map WebAuthn defines - so reading it with byte_string() at the
// top level would refuse every real request. `id` is the only member this device has an opinion
// about; the rest are consumed and dropped, which is what keeps the reader aligned for the members
// that follow.
bool read_credential_descriptor(cbor::Reader* r, const uint8_t** id, uint16_t* id_len) {
  uint16_t entries = 0;
  if (!r->begin_map(&entries)) return false;
  for (uint16_t i = 0; i < entries && r->ok(); ++i) {
    const uint8_t* key = nullptr;
    uint16_t key_len = 0;
    if (!r->text(&key, &key_len)) return false;
    if (key_len == 2 && memcmp(key, "id", 2) == 0) {
      if (!r->byte_string(id, id_len)) return false;
    } else if (!r->skip()) {
      return false;
    }
  }
  return r->end_container();
}

// rp (0x03) and rpIDHash (0x04), plus totalRPs (0x05) on the subcommand that opens the list.
//
// The rp entity carries only `id`, and only when the record has one: records written before 2026-11-18
// stored the hash and nothing else, and an entity with an empty id would be a name that is not one.
// §6.8.3 asks for the id with SHOULD, which is what leaves this honest rather than non-compliant -
// and the hash beside it is always the full truth, which is the half a client acts on.
void reply_cm_rp(uint32_t cid, uint8_t slot, uint8_t total_rps, bool with_total) {
  keystore::Credential rec{};
  if (!keystore::load_credential(slot, &rec)) {
    // The slot was read seconds ago, in the scan that built this list. Losing a record between
    // building a list and paging through it is not something a client can be given a status for.
    reply_status(cid, kErrOther);
    return;
  }

  cbor::Writer w(tx_buf + 1, static_cast<uint16_t>(sizeof(tx_buf) - 1));
  bool built = w.begin_map(1 + (rec.rp_id_len == 0 ? 0 : 1) + (with_total ? 1 : 0));
  if (built && rec.rp_id_len != 0) {
    built = w.unsigned_int(0x03) && w.begin_map(1) && w.text_string("id") &&
            w.text(rec.rp_id, rec.rp_id_len);
  }
  if (built) built = w.unsigned_int(0x04) && w.byte_string(rec.rp_id_hash, 32);
  if (built && with_total) built = w.unsigned_int(0x05) && w.unsigned_int(total_rps);
  if (!built || !w.ok()) {
    reply_status(cid, kErrOther);
    return;
  }
  tx_buf[0] = kOk;
  transport::send(cid, u2fhid::kCmdCbor, tx_buf, static_cast<uint16_t>(1 + w.size()));
}

// user (0x06), credentialID (0x07), publicKey (0x08), credProtect (0x0A), plus totalCredentials
// (0x09) on the subcommand that opens the list.
//
// credProtect is here because the record has a policy to report: §6.8.4 lists it in both
// enumerateCredentialsBegin and enumerateCredentialsGetNextCredential without a qualifier, while
// largeBlobKey (0x0B) - which still has nothing to say, large blobs not being implemented - is the
// one written "the contents, if any". Omitting it was right until 2026-11-18 and wrong after the
// policy started being stored and enforced by §6.2 steps 7.4 and 7.5: a management UI reading this
// response has no other way to tell a level-3 credential from a level-1 one, and §6.1.3 notes that a
// credential created at level 2 or 3 is not discoverable at all unless the assertion carries a valid
// pinUvAuthParam or the uv option.
//
// The public key is not stored: the record holds the same wrapped handle the client was given, so
// this unwraps it and derives the point, which is the one authorization GetAssertion already performs
// on the same bytes. A record whose MAC does not check out is reported the same way there.
void reply_cm_credential(uint32_t cid, uint8_t slot, uint8_t total_credentials, bool with_total) {
  keystore::Credential rec{};
  keyhandle::Keys keys;
  if (!keystore::load_credential(slot, &rec)) {
    reply_status(cid, kErrOther);
    return;
  }
  if (!device_keys::ensure(&keys) ||
      !keyhandle::unwrap(keys, rec.cred_id, keystore::kCredentialIdLen, rec.rp_id_hash, g_priv,
                         g_handle_scratch) ||
      uECC_compute_public_key(g_priv, g_pub, uECC_secp256r1()) != 1) {
    wipe_priv();
    reply_status(cid, kErrInvalidCredential);
    return;
  }
  wipe_priv();

  cbor::Writer w(tx_buf + 1, static_cast<uint16_t>(sizeof(tx_buf) - 1));
  bool built = w.begin_map(with_total ? 5 : 4);
  if (built) {
    built = w.unsigned_int(0x06) && w.begin_map(rec.user_id_len == 0 ? 0 : 1) &&
            (rec.user_id_len == 0 ||
             (w.text_string("id") && w.byte_string(rec.user_id, rec.user_id_len)));
  }
  if (built) {
    built = w.unsigned_int(0x07) && w.begin_map(2) && w.text_string("id") &&
            w.byte_string(rec.cred_id, keystore::kCredentialIdLen) && w.text_string("type") &&
            w.text_string("public-key");
  }
  if (built) built = w.unsigned_int(0x08) && write_cose_key(&w);
  if (built && with_total) built = w.unsigned_int(0x09) && w.unsigned_int(total_credentials);
  if (built) built = w.unsigned_int(0x0A) && w.unsigned_int(rec.cred_protect);
  if (!built || !w.ok()) {
    reply_status(cid, kErrOther);
    return;
  }
  tx_buf[0] = kOk;
  transport::send(cid, u2fhid::kCmdCbor, tx_buf, static_cast<uint16_t>(1 + w.size()));
}

// True when a GetNext subcommand may continue the enumeration it belongs to. Replies and returns
// false when it may not, because the three reasons are the same three answers for both lists.
//
// The generation check is §6.5.4's MUST: "If the pinUvAuthToken that authenticated the state
// initializing command expires, the authenticator MUST discard the state." A PIN change or a fresh
// getPinToken replaces the token, and from that moment the state is a list of someone else's
// credentials with nobody left who authorized reading them.
bool cm_state_usable(uint32_t cid, bool want_rps) {
  if (!g_cm.active || g_cm.listing_rps != want_rps) {
    reply_status(cid, kErrNotAllowed);
    return false;
  }
  if (g_cm.token_generation != pin::tokenGeneration()) {
    g_cm.active = false;
    reply_status(cid, kErrNotAllowed);
    return false;
  }
  if ((int32_t)(millis() - g_cm.expires_ms) >= 0) {
    g_cm.active = false;
    reply_status(cid, kErrNotAllowed);
    return false;
  }
  return true;
}

// §6.8 authenticatorCredentialManagement.
//
// The order below is the order every subcommand's procedure lists, and it is worth keeping in that
// order because the answers differ: no pinUvAuthParam is PUAT_REQUIRED, a parameter the subcommand
// cannot work without is MISSING_PARAMETER, an unusable protocol is CTAP1_ERR_INVALID_PARAMETER, a
// MAC that does not check is PIN_AUTH_INVALID - and a client that gets the wrong one of those is a
// client that will debug the wrong half of its own code.
//
// The two GetNext subcommands are the exception §6.5.4 makes for stateful commands: §6.8.3 and §6.8.4
// describe them as carrying subCommand and nothing else, because they continue a request this
// authenticator authorized a moment ago. So a pinUvAuthParam there is verified when present and not
// demanded when absent, and what bounds the continuation is the window and the token generation in
// cm_state_usable().
void do_credential_management(uint32_t cid, const uint8_t* payload, uint16_t len) {
  cbor::Reader r(payload, len);
  uint16_t entries = 0;
  if (!r.begin_map(&entries)) {
    reply_status(cid, kErrInvalidCbor);
    return;
  }

  bool has_sub = false;
  uint32_t sub = 0;
  uint16_t sub_start = 0;
  uint16_t sub_end = 0;
  bool has_params = false;
  uint16_t params_start = 0;
  uint16_t params_end = 0;
  bool has_protocol = false;
  uint32_t protocol = 0;
  const uint8_t* param = nullptr;
  uint16_t param_len = 0;

  // subCommandParams, as far as this command reads them.
  const uint8_t* req_rp_id_hash = nullptr;
  uint16_t req_rp_id_hash_len = 0;
  const uint8_t* req_cred_id = nullptr;
  uint16_t req_cred_id_len = 0;
  uint8_t err = kOk;

  for (uint16_t i = 0; i < entries && err == kOk && r.ok(); ++i) {
    uint32_t key = 0;
    if (!r.unsigned_int(&key)) {
      err = reader_error(r);
      break;
    }
    switch (key) {
      case 0x01:  // subCommand
        sub_start = r.cursor();
        if (!r.unsigned_int(&sub)) {
          err = reader_error(r);
          break;
        }
        sub_end = r.cursor();
        has_sub = true;
        break;

      case 0x02: {  // subCommandParams
        params_start = r.cursor();
        uint16_t sub_entries = 0;
        if (!r.begin_map(&sub_entries)) {
          err = reader_error(r);
          break;
        }
        for (uint16_t j = 0; j < sub_entries && err == kOk && r.ok(); ++j) {
          uint32_t sub_key = 0;
          if (!r.unsigned_int(&sub_key)) {
            err = reader_error(r);
            break;
          }
          switch (sub_key) {
            case 0x01:  // rpIDHash
              if (!r.byte_string(&req_rp_id_hash, &req_rp_id_hash_len)) err = reader_error(r);
              break;
            case 0x02:  // credentialID
              if (!read_credential_descriptor(&r, &req_cred_id, &req_cred_id_len)) {
                err = r.ok() ? static_cast<uint8_t>(kErrInvalidParameter) : reader_error(r);
              }
              break;
            default:  // user (0x03) belongs to updateUserInformation, which is refused below.
              if (!r.skip()) err = kErrInvalidCbor;
              break;
          }
        }
        if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
        if (err == kOk) {
          params_end = r.cursor();
          has_params = true;
        }
        break;
      }

      case 0x03:  // pinUvAuthProtocol
        if (!r.unsigned_int(&protocol)) {
          err = reader_error(r);
          break;
        }
        has_protocol = true;
        break;

      case 0x04:  // pinUvAuthParam
        if (!r.byte_string(&param, &param_len)) err = reader_error(r);
        break;

      default:
        if (!r.skip()) err = kErrInvalidCbor;
        break;
    }
  }

  if (err == kOk && !r.end_container()) err = kErrInvalidCbor;
  if (err == kOk && !r.at_end()) err = kErrInvalidCbor;
  if (err != kOk) {
    reply_status(cid, err);
    return;
  }

  if (!has_sub) {
    reply_status(cid, kErrMissingParameter);
    return;
  }
  if (sub < kSubCmGetCredsMetadata || sub > kSubCmDeleteCredential) {
    reply_status(cid, kErrInvalidSubcommand);
    return;
  }

  const bool stateful =
      (sub == kSubCmEnumerateRPsGetNext || sub == kSubCmEnumerateCredentialsGetNext);
  const bool authenticated = (param != nullptr);
  if (!authenticated && !stateful) {
    reply_status(cid, kErrPuatRequired);
    return;
  }

  // The parameters each subcommand cannot do without. deleteCredential is the one the spec's own
  // bullet lists by only one name - credentialId - so rpIDHash is accepted and honoured when a
  // platform sends it and not demanded when it does not; the record's own hash answers the RP
  // question either way, below.
  if (sub == kSubCmEnumerateCredentialsBegin && req_rp_id_hash == nullptr) {
    reply_status(cid, kErrMissingParameter);
    return;
  }
  if (sub == kSubCmDeleteCredential && req_cred_id == nullptr) {
    reply_status(cid, kErrMissingParameter);
    return;
  }
  if (req_rp_id_hash != nullptr && req_rp_id_hash_len != 32) {
    reply_status(cid, kErrInvalidParameter);
    return;
  }

  if (authenticated) {
    if (!has_protocol) {
      reply_status(cid, kErrMissingParameter);
      return;
    }
    if (protocol != pin::kProtocol && protocol != pin::kProtocol2) {
      reply_status(cid, kErrInvalidParameter);
      return;
    }

    // The MAC is over subCommand || subCommandParams - "contents", in §6.8's wording - and those two
    // are not one run of bytes in the request: the single key byte of member 0x02 sits between them.
    // Hence the copy. Re-encoding instead would have to reproduce members this handler never looked
    // at, and a MAC over anything other than the sender's own bytes answers PIN_AUTH_INVALID with
    // nothing on the wire to say why.
    //
    // g_cm_mac_msg is kRxMax wide - as large as a payload can be - so the two copies below cannot
    // overrun it, which is what makes it safe to let the dispatch check the MAC length instead of
    // doing it here first: the answer is the same byte either way, and the length belongs to the
    // protocol rather than to this handler.
    uint16_t msg_len = 0;
    memcpy(g_cm_mac_msg + msg_len, payload + sub_start, sub_end - sub_start);
    msg_len = static_cast<uint16_t>(msg_len + (sub_end - sub_start));
    if (has_params) {
      memcpy(g_cm_mac_msg + msg_len, payload + params_start, params_end - params_start);
      msg_len = static_cast<uint16_t>(msg_len + (params_end - params_start));
    }
    if (!pinwire::verifyTokenAuth(static_cast<uint8_t>(protocol), pin::token(), pin::kTokenLen,
                                  g_cm_mac_msg, msg_len, param, param_len)) {
      reply_status(cid, kErrPinAuthInvalid);
      return;
    }
    if ((pin::tokenPermissions() & pin::kPermCm) == 0) {
      reply_status(cid, kErrPinAuthInvalid);
      return;
    }

    // The permissions RP ID. §6.8.2 and §6.8.3 want the token to have none at all, because these two
    // sweep every account on the key; §6.8.4 accepts none or a match against the RP being enumerated.
    // Nothing here binds it - unlike the credential commands, this command leaves the token usable for
    // the next subcommand, which is the only way a platform can walk a list with one authorization.
    if (pin::hasPermissionsRpId()) {
      const uint8_t* against = nullptr;
      if (sub == kSubCmGetCredsMetadata || sub == kSubCmEnumerateRPsBegin) {
        reply_status(cid, kErrPinAuthInvalid);
        return;
      }
      if (sub == kSubCmEnumerateCredentialsBegin) against = req_rp_id_hash;
      if (sub == kSubCmEnumerateCredentialsGetNext) against = g_cm.rp_id_hash;
      if (against != nullptr && memcmp(pin::permissionsRpId(), against, 32) != 0) {
        reply_status(cid, kErrPinAuthInvalid);
        return;
      }
      // deleteCredential compares against the RP of the credential, which is the record's own hash
      // and is checked where the record is found, below.
    }
  }

  switch (sub) {
    case kSubCmGetCredsMetadata: {
      // The two halves of the same estimate GetInfo reports as 0x14, asked for by name: how much of
      // the store is used and how much the worst case says is left.
      cbor::Writer w(tx_buf + 1, static_cast<uint16_t>(sizeof(tx_buf) - 1));
      if (!w.begin_map(2) || !w.unsigned_int(0x01) || !w.unsigned_int(used_resident_credentials()) ||
          !w.unsigned_int(0x02) || !w.unsigned_int(remaining_resident_credentials()) || !w.ok()) {
        reply_status(cid, kErrOther);
        return;
      }
      tx_buf[0] = kOk;
      transport::send(cid, u2fhid::kCmdCbor, tx_buf, static_cast<uint16_t>(1 + w.size()));
      return;
    }

    case kSubCmEnumerateRPsBegin: {
      g_cm.count = collect_resident_rps(g_cm.rp_hashes, g_cm.slots, g_cm.named);
      if (g_cm.count == 0) {
        reply_status(cid, kErrNoCredentials);
        return;
      }
      g_cm.active = true;
      g_cm.listing_rps = true;
      g_cm.next_index = 1;
      g_cm.expires_ms = millis() + kCredMgmtWindowMs;
      g_cm.token_generation = pin::tokenGeneration();
      reply_cm_rp(cid, g_cm.slots[0], g_cm.count, true);
      return;
    }

    case kSubCmEnumerateRPsGetNext: {
      if (!cm_state_usable(cid, true)) return;
      if (g_cm.next_index >= g_cm.count) {
        // Past the end of a list the client was told the length of. NO_CREDENTIALS rather than
        // NOT_ALLOWED because the enumeration is still the right thing to be doing - this is "there
        // is nothing further", which is what that code means everywhere else in §6.8. The state
        // goes, because there is nothing left in it to page through.
        g_cm.active = false;
        reply_status(cid, kErrNoCredentials);
        return;
      }
      reply_cm_rp(cid, g_cm.slots[g_cm.next_index], g_cm.count, false);
      g_cm.next_index++;
      g_cm.expires_ms = millis() + kCredMgmtWindowMs;
      return;
    }

    case kSubCmEnumerateCredentialsBegin: {
      ResidentMatch matches[keystore::kCredentialSlots];
      const uint8_t count = collect_resident_credentials(req_rp_id_hash, matches);
      if (count == 0) {
        reply_status(cid, kErrNoCredentials);
        return;
      }
      g_cm.active = true;
      g_cm.listing_rps = false;
      memcpy(g_cm.rp_id_hash, req_rp_id_hash, 32);
      for (uint8_t i = 0; i < count; ++i) g_cm.slots[i] = matches[i].slot;
      g_cm.count = count;
      g_cm.next_index = 1;
      g_cm.expires_ms = millis() + kCredMgmtWindowMs;
      g_cm.token_generation = pin::tokenGeneration();
      reply_cm_credential(cid, g_cm.slots[0], count, true);
      return;
    }

    case kSubCmEnumerateCredentialsGetNext: {
      if (!cm_state_usable(cid, false)) return;
      if (g_cm.next_index >= g_cm.count) {
        g_cm.active = false;
        reply_status(cid, kErrNoCredentials);
        return;
      }
      reply_cm_credential(cid, g_cm.slots[g_cm.next_index], g_cm.count, false);
      g_cm.next_index++;
      g_cm.expires_ms = millis() + kCredMgmtWindowMs;
      return;
    }

    case kSubCmDeleteCredential: {
      uint8_t victim_slot = keystore::kCredentialSlots;
      keystore::Credential rec{};
      for (uint8_t slot = 0; slot < keystore::kCredentialSlots; ++slot) {
        if (!keystore::load_credential(slot, &rec)) continue;
        if (req_cred_id_len != keystore::kCredentialIdLen ||
            memcmp(rec.cred_id, req_cred_id, keystore::kCredentialIdLen) != 0) {
          continue;
        }
        // A platform that named the RP as well gets it honoured: the same credential id under another
        // relying party is not the credential this request means.
        if (req_rp_id_hash != nullptr && memcmp(rec.rp_id_hash, req_rp_id_hash, 32) != 0) continue;
        victim_slot = slot;
        break;
      }
      if (victim_slot == keystore::kCredentialSlots) {
        reply_status(cid, kErrNoCredentials);
        return;
      }
      // §6.8.5 scopes a token to "the RP ID of the credential", which is the record's own hash and
      // could not be checked before the record was found. After the search and before the erase, so a
      // scoped token never deletes anything it was refused on.
      if (authenticated && pin::hasPermissionsRpId() &&
          memcmp(pin::permissionsRpId(), rec.rp_id_hash, 32) != 0) {
        reply_status(cid, kErrPinAuthInvalid);
        return;
      }
      if (!keystore::erase_credential(victim_slot)) {
        reply_status(cid, kErrOther);
        return;
      }
      // Any enumeration in progress was built from the store this just changed, and its slots would
      // now point at records that are not what they were. §6.5.4 lets an authenticator refuse a
      // continuation it no longer trusts, which is cheaper and more honest than patching the list.
      g_cm.active = false;
      reply_status(cid, kOk);
      return;
    }
  }
}

// §6.6: "In case of authenticators with no display, request MUST have come to the authenticator
// within 10 seconds of powering up of the authenticator." This device has no display, so the window
// applies. It is the part of the rule that a touch does not cover: a pad is easy to brush by
// accident, and a wipe is not something to undo.
//
// Measured against millis(), which starts at zero on both sides of the backend seam, so the host
// suite tests the same constant the board runs with. The one way to reopen the window without
// powering up is millis() wrapping around after 49.7 days of continuous uptime; the touch gate still
// applies to whatever arrives then, and a bench token is replugged on a scale of hours. Recorded
// rather than engineered around.
constexpr uint32_t kResetWindowMs = 10000;

void do_reset(uint32_t cid) {
  if (millis() >= kResetWindowMs) {
    // Ahead of the presence gate, which §6.6 does not order: making someone confirm a request the
    // device means to refuse teaches them to touch without reading. The spec names this answer for
    // exactly this case - "If the request comes after 10 seconds of powering up, the authenticator
    // returns CTAP2_ERR_NOT_ALLOWED".
    reply_status(cid, kErrNotAllowed);
    return;
  }

  // "In order to prevent an accidental triggering of this mechanism, evidence of user interaction is
  // required" (§6.6) - and nothing else. No PIN, no pinUvAuthToken: that is what makes this the
  // documented way out of CTAP2_ERR_PIN_BLOCKED, since §6.5.2.2 disables ClientPIN once retries run
  // out "until the authenticator is reset". The gate is therefore the whole authorization here, which
  // is why the window above is not decoration.
  if (!presence::wait(presence::kTimeoutMs, &keepalive_pump)) {
    reply_status(cid, presence_refused());
    return;
  }

  // Storage first, RAM after: nothing in RAM is dropped until the store is provably empty, so a
  // failed erase leaves the device exactly as it was instead of half-reset and running on cached keys
  // it can no longer reload.
  if (!keystore::erase_all()) {
    reply_status(cid, kErrOther);
    return;
  }

  // Both modules keep what they read in RAM after the first command (src/device_keys.cpp,
  // src/counter.cpp), so the erase alone would leave a "factory default" device minting handles under
  // the old wrap key and signing from the old counter position.
  device_keys::forget();
  counter::forget();

  // The two stateful commands of this build. Each holds a slot list it assembled before the wipe, and
  // a continuation that kept signing from it would make "invalidates all generated credentials" a
  // claim about the store rather than about the device.
  g_pending.active = false;
  g_cm.active = false;

  // Power-up state for the PIN protocol: a fresh key agreement key, a fresh unused token, the
  // permissions and their RP binding dropped, and the three-mismatch streak cleared - the last of
  // those being the CTAP2_ERR_PIN_AUTH_BLOCKED that §6.5.5.6 says a power cycle cures, and this is one.
  if (!pin::initialize()) {
    // The store is already gone, so this is not "nothing happened" - it is a reset whose PIN protocol
    // has no key until the next boot. 0x7F rather than 0x00, because the client must not be told it
    // holds a factory-default device while one of its modules failed to get there.
    reply_status(cid, kErrOther);
    return;
  }
  reply_status(cid, kOk);
}

}  // namespace

void handle_cbor(uint32_t cid, const uint8_t* payload, uint16_t len) {
  if (len < 1) {
    // §11.2.9.1.2: the first byte is the CTAP command. With none there is nothing to dispatch on,
    // and BCNT 0 is a length problem rather than a command problem.
    reply_status(cid, kErrInvalidLength);
    return;
  }

#if U2F_DEBUG
  // One line per CTAP command, before any parsing: "did it reach the device" has to stay separate
  // from "what did the device answer".
  Serial.print(F("ctap2 cmd 0x"));
  Serial.print(payload[0], HEX);
  Serial.print(F(" len="));
  Serial.println(len);
#endif

  switch (payload[0]) {
    case kMakeCredential:
      do_make_credential(cid, payload + 1, static_cast<uint16_t>(len - 1));
      return;

    case kGetAssertion:
      do_get_assertion(cid, payload + 1, static_cast<uint16_t>(len - 1));
      return;

    case kGetNextAssertion:
      // "It takes no arguments" (§6.3), so bytes after the command code are a client that read a
      // different spec. Refused rather than ignored, as with GetInfo above.
      if (len != 1) {
        reply_status(cid, kErrInvalidParameter);
        return;
      }
      do_get_next_assertion(cid);
      return;

    case kGetInfo:
      if (len != 1) {
        // GetInfo takes no parameters. Refusing extra bytes rather than ignoring them keeps a
        // client that believes this device has options from being told it worked.
        reply_status(cid, kErrInvalidParameter);
        return;
      }
      reply_get_info(cid);
      return;

    case kClientPin:
      do_client_pin(cid, payload + 1, static_cast<uint16_t>(len - 1));
      return;

    case kReset:
      // §6.6 takes no parameters, and §11.2.9.1.2 leaves the bytes after the command code to the
      // command. Refused for the GetInfo reason: extra bytes mean a client that believes this command
      // has an option, and silence about that is worse than 0x02 - here it would be silence about a
      // wipe.
      if (len != 1) {
        reply_status(cid, kErrInvalidParameter);
        return;
      }
      do_reset(cid);
      return;

    case kCredentialManagement:
      do_credential_management(cid, payload + 1, static_cast<uint16_t>(len - 1));
      return;

    default:
      // §8.1: "If an authenticator receives a command code it does not implement, it MUST return
      // CTAP1_ERR_INVALID_COMMAND."
      reply_status(cid, kErrInvalidCommand);
      return;
  }
}

}  // namespace ctap2
}  // namespace u2f
