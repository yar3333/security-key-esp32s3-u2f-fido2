// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "pin.h"

#include <string.h>

#include "aes256.h"
#include "device_keys.h"
#include "entropy.h"
#include "hkdf.h"
#include "hmac.h"
#include "keystore.h"
#include "sha256.h"
#include "uECC.h"

namespace u2f {
namespace pin {
namespace {

// The state that does not outlive a power cycle. Both halves of it are supposed to: the key
// agreement key because §6.5.5.4 says a new sharedSecret is generated for every transaction and the
// authenticator "does not have to keep a list" of them, the mismatch streak because the recovery from
// CTAP2_ERR_PIN_AUTH_BLOCKED is a power cycle.
uint8_t g_priv[kPrivLen];
uint8_t g_pub[kPubLen];
bool g_have_key = false;

uint8_t g_token[kTokenLen];
bool g_token_valid = false;
bool g_token_in_use = false;
bool g_token_verified = false;
uint8_t g_perms = 0;
bool g_have_perms_rp = false;
uint8_t g_perms_rp[32];
// Bumped every time a token is replaced, so a caller can tell "still the token I was handed" from
// "a different token that happens to be 16 bytes". See tokenGeneration().
uint32_t g_token_generation = 0;

uint8_t g_mismatches = 0;

// One HMAC working buffer for the whole module. The CTAP command path runs strictly one crypto
// operation at a time, so this is not reentered; it is a static rather than a local because
// sizeof(Sha256Ctx) + 64 is more than the call sites in src/ctap2.cpp want to put on their frames.
uint8_t g_hmac_scratch[hmac::kScratchBytes];

// The PIN record's secret half: LEFT(HMAC-SHA-256(device_keys::pinHashKey(), pin_hash), 16).
// Truncating an HMAC to 16 bytes is the same move authenticate() makes for pinAuth, and it keeps the
// record the width it has always had.
bool macPinHash(const uint8_t key[16], const uint8_t in[kPinHashLen], uint8_t out[kPinHashLen]) {
  uint8_t full[32];
  if (!hmac::compute(key, 16, in, kPinHashLen, full, g_hmac_scratch)) return false;
  memcpy(out, full, kPinHashLen);
  memset(full, 0, sizeof(full));
  return true;
}

// Comparison that does not stop at the first difference. Here the secret being compared is derived
// from a PIN, which is the one secret in this firmware a caller gets many guesses at - kMaxRetries of
// them - so the branch that returns early is exactly the leak worth not having.
bool equal_ct(const uint8_t* a, const uint8_t* b, uint8_t n) {
  uint8_t diff = 0;
  for (uint8_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  return diff == 0;
}

// The ECDH half of both protocols: validate the peer's point, multiply, hand back the raw x.
//
// §6.5.6's ecdh(): "produce a P-256 point, Y. If unsuccessful, or if the resulting point is not on
// the curve, return error". The library does not do that for us: uECC_shared_secret (uECC.c:1035)
// only returns !EccPoint_isZero(...) and then multiplies whatever bytes it was given, so an
// off-curve point - the classic invalid-curve input, since a point off the curve lives on a curve
// whose order may factor smoothly - reaches the scalar multiplication. Measured 2026-11-17, which is
// why this call is here and not assumed. uECC_valid_public_key is the validating entry point.
//
// One copy of this rather than one per protocol, because the check is the security-relevant part and
// the two protocols differ only in what they do with the result.
bool shared_point(const uint8_t peer_pub[kPubLen], uint8_t out_z[kSecretLen]) {
  if (!uECC_valid_public_key(peer_pub, uECC_secp256r1())) return false;
  return uECC_shared_secret(peer_pub, g_priv, out_z, uECC_secp256r1()) != 0;
}

}  // namespace

bool initialize() {
  // Start from nothing, whatever an earlier call left behind: §6.5.2.1 gives every pinUvAuthToken
  // state variable an initial value, and resetToken() is what applies them.
  resetToken();
  // §6.5.5.6: the three-mismatch streak is the condition a power cycle clears ("PIN_AUTH_BLOCKED,
  // indicating that power cycling is needed"), and this is the power-up entry point, so the streak
  // starts here too. Leaving it set would make the block outlive the reboot that is supposed to
  // end it, since the counter lives in RAM and RAM is exactly what a power cycle resets.
  g_mismatches = 0;
  if (!regenerate()) return false;
  // The token is generated after the key, so a failed regenerate leaves no token to hand out.
  resetToken();
  return g_token_valid;
}

bool regenerate() {
  // uECC_make_key needs the RNG installed - keys::init() does that at boot, and without it micro-ecc
  // returns 0 rather than inventing bytes, which is why this can fail and says so.
  if (!uECC_make_key(g_pub, g_priv, uECC_secp256r1())) {
    g_have_key = false;
    memset(g_priv, 0, sizeof(g_priv));
    memset(g_pub, 0, sizeof(g_pub));
    return false;
  }
  g_have_key = true;
  return true;
}

void resetToken() {
  // First thing, and before the early return below: whatever was handed out is dead from here on,
  // whether or not the replacement is generated.
  ++g_token_generation;
  g_token_valid = false;
  g_token_in_use = false;
  g_token_verified = false;
  g_perms = 0;
  g_have_perms_rp = false;
  memset(g_perms_rp, 0, sizeof(g_perms_rp));
  if (entropy::fill(g_token, kTokenLen) != 1) {
    memset(g_token, 0, sizeof(g_token));
    return;
  }
  g_token_valid = true;
}

uint32_t tokenGeneration() { return g_token_generation; }

const uint8_t* token() { return g_token; }

bool tokenInUse() { return g_token_in_use; }

void beginTokenUse() {
  // §6.5.3.2: userVerified := true, in use := true. See the header for why there is no
  // userPresent half of this - the user present time limit is zero on this device.
  g_token_in_use = g_token_valid;
  g_token_verified = g_token_in_use;
}

bool userVerified() { return g_token_in_use && g_token_verified; }

void grantPermissions(uint8_t permissions) {
  // Only while a token exists, and only from a fresh state: resetToken() cleared the previous
  // holder's grant, and a token that has already been used must not accumulate permissions.
  if (!g_token_valid || g_token_in_use) return;
  g_perms = permissions;
}

uint8_t tokenPermissions() { return g_token_in_use ? g_perms : 0; }

bool hasPermissionsRpId() { return g_token_in_use && g_have_perms_rp; }

const uint8_t* permissionsRpId() { return g_perms_rp; }

void bindPermissionsRpId(const uint8_t hash[32]) {
  if (!g_token_in_use || g_have_perms_rp) return;
  memcpy(g_perms_rp, hash, 32);
  g_have_perms_rp = true;
}

void clearTokenAfterPresenceTest() {
  // §6.5.3.2, and the same words in all three of the spec's functions: "If the pinUvAuthToken is in
  // use then ..., otherwise do nothing".
  if (!g_token_in_use) return;
  g_token_verified = false;  // clearUserVerifiedFlag()
  // clearUserPresentFlag() has nothing to do: presence is never cached, because the user present time
  // limit is zero (see beginTokenUse).
  // clearPinUvAuthTokenPermissionsExceptLbw(): lbw is not a permission this device can ever grant, so
  // "except lbw" is "all of them".
  g_perms = 0;
}

bool publicPoint(uint8_t out[kPubLen]) {
  if (!g_have_key) return false;
  memcpy(out, g_pub, kPubLen);
  return true;
}

bool decapsulate(const uint8_t peer_pub[kPubLen], uint8_t out_secret[kSecretLen]) {
  if (!g_have_key) return false;

  uint8_t z[kSecretLen];
  if (!shared_point(peer_pub, z)) {
    memset(out_secret, 0, kSecretLen);
    return false;
  }

  // kdf(Z) = SHA-256(Z). Z is already the big-endian x-coordinate (see the header note), so no
  // reordering happens between the curve and the hash.
  Sha256Ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, z, kSecretLen);
  sha256_final(&ctx, out_secret);
  memset(z, 0, sizeof(z));
  return true;
}

void kdf2(const uint8_t z[kSecretLen], uint8_t out_secret[kSecret2Len]) {
  // §6.5.7's kdf, transcribed: two invocations, each with salt = 32 zero bytes and L = 32, the
  // context strings verbatim. A typo in either string is invisible in every other way - the output is
  // 64 plausible bytes either way - so the host test pins the whole result against vectors computed
  // from the RFC 5869 equations by a program that never ran this code.
  static const uint8_t kSalt[hkdf::kHashLen] = {0};
  static const char kHmacInfo[] = "CTAP2 HMAC key";
  static const char kAesInfo[] = "CTAP2 AES key";
  uint8_t scratch[hkdf::kScratchBytes];
  const bool ok =
      hkdf::derive(kSalt, sizeof(kSalt), z, kSecretLen,
                   reinterpret_cast<const uint8_t*>(kHmacInfo), sizeof(kHmacInfo) - 1, out_secret,
                   hkdf::kHashLen, scratch) &&
      hkdf::derive(kSalt, sizeof(kSalt), z, kSecretLen,
                   reinterpret_cast<const uint8_t*>(kAesInfo), sizeof(kAesInfo) - 1,
                   out_secret + hkdf::kHashLen, hkdf::kHashLen, scratch);
  memset(scratch, 0, sizeof(scratch));
  if (!ok) memset(out_secret, 0, kSecret2Len);
}

bool decapsulate2(const uint8_t peer_pub[kPubLen], uint8_t out_secret[kSecret2Len]) {
  if (!g_have_key) return false;

  uint8_t z[kSecretLen];
  if (!shared_point(peer_pub, z)) {
    memset(out_secret, 0, kSecret2Len);
    return false;
  }
  kdf2(z, out_secret);
  memset(z, 0, sizeof(z));
  return true;
}

bool encrypt(const uint8_t key[kSecretLen], const uint8_t* in, uint8_t* out, uint16_t n) {
  aes256::Ctx ctx;
  aes256::init(&ctx, key);
  uint8_t iv[aes256::kBlockSize] = {0};  // §6.5.6: "an all-zero IV", for every call.
  return aes256::cbc_encrypt(&ctx, iv, in, out, n);
}

bool decrypt(const uint8_t key[kSecretLen], const uint8_t* in, uint8_t* out, uint16_t n) {
  aes256::Ctx ctx;
  aes256::init(&ctx, key);
  uint8_t iv[aes256::kBlockSize] = {0};
  return aes256::cbc_decrypt(&ctx, iv, in, out, n);
}

bool encrypt2(const uint8_t secret[kSecret2Len], const uint8_t* in, uint8_t* out, uint16_t n) {
  // Checked before anything is written: the message is iv || ct, so a caller that gets false back
  // should still find its buffer as it left it rather than half a random IV.
  if (n == 0 || (n % aes256::kBlockSize) != 0) return false;

  // "Discard the first 32 bytes of key. (This selects the AES-key portion of the shared secret.)"
  aes256::Ctx ctx;
  aes256::init(&ctx, secret + hkdf::kHashLen);

  // "Let iv be a 16-byte, random bytestring" and "Return iv || ct". Filled into a local first so a
  // failed RNG leaves `out` untouched rather than half an IV and no ciphertext.
  uint8_t iv[aes256::kBlockSize];
  if (entropy::fill(iv, sizeof(iv)) != 1) {
    memset(iv, 0, sizeof(iv));
    return false;
  }
  memcpy(out, iv, sizeof(iv));
  return aes256::cbc_encrypt(&ctx, iv, in, out + sizeof(iv), n);
}

bool decrypt2(const uint8_t secret[kSecret2Len], const uint8_t* in, uint8_t* out, uint16_t n) {
  // §6.5.7's own bound, "less than 16 bytes in length, return an error", read together with the split
  // it describes: the first 16 bytes are the IV, so 16 is not a message, it is an IV and nothing.
  // Anything that is not a whole number of blocks past that is refused by cbc_decrypt.
  if (n <= kIvLen) return false;
  aes256::Ctx ctx;
  aes256::init(&ctx, secret + hkdf::kHashLen);
  uint8_t iv[aes256::kBlockSize];
  memcpy(iv, in, sizeof(iv));
  return aes256::cbc_decrypt(&ctx, iv, in + sizeof(iv), out, n - sizeof(iv));
}

void authenticate(const uint8_t* key, uint8_t key_len, const uint8_t* msg, uint16_t msg_len,
                  uint8_t out[kMacLen]) {
  uint8_t full[32];
  if (!hmac::compute(key, key_len, msg, msg_len, full, g_hmac_scratch)) {
    // The only way this fails is a key longer than the 64-byte HMAC block, and both keys this
    // protocol uses (32-byte shared secret, 16-byte token) fit. A zeroed MAC cannot match anything,
    // so a caller that forgot to check gets a rejection rather than a surprise.
    memset(out, 0, kMacLen);
    return;
  }
  // "Return the first 16 bytes of the result of computing HMAC-SHA-256" - truncation is the spec,
  // not an optimisation, and a platform computes the same 16.
  memcpy(out, full, kMacLen);
  memset(full, 0, sizeof(full));
}

bool verify(const uint8_t* key, uint8_t key_len, const uint8_t* msg, uint16_t msg_len,
            const uint8_t mac[kMacLen]) {
  // §6.5.6, the one non-comparison in verify: a pinUvAuthToken that was never put into use cannot
  // authenticate anything, whatever its bytes are.
  //
  // g_token_valid is deliberately not part of this test. If the RNG failed, resetToken() leaves
  // g_token as all zero, and a guard that only fires for a *valid* token would then compare MACs
  // under a key the attacker knows - which is the one case where this rule earns its keep. Refusing
  // on the bytes alone covers both: no token, or a token nobody handed out.
  if (key_len == kTokenLen && equal_ct(key, g_token, kTokenLen) && !g_token_in_use) {
    return false;
  }
  uint8_t want[kMacLen];
  authenticate(key, key_len, msg, msg_len, want);
  const bool ok = equal_ct(want, mac, kMacLen);
  memset(want, 0, sizeof(want));
  return ok;
}

void authenticate2(const uint8_t* key, uint8_t key_len, const uint8_t* msg, uint16_t msg_len,
                   uint8_t out[kMac2Len]) {
  // "If key is longer than 32 bytes, discard the excess. (This selects the HMAC-key portion of the
  // shared secret.)" Skipping this is not a crash and not an error - it is a MAC over 64 bytes where
  // every platform computes one over the first 32, so the two sides simply never agree.
  if (key_len > kMac2Len) key_len = kMac2Len;
  if (!hmac::compute(key, key_len, msg, msg_len, out, g_hmac_scratch)) {
    // Same shape as authenticate(): only a key over the 64-byte HMAC block can fail here, and the
    // clamp above makes that impossible. Zeroed output cannot match anything.
    memset(out, 0, kMac2Len);
  }
}

bool verify2(const uint8_t* key, uint8_t key_len, const uint8_t* msg, uint16_t msg_len,
             const uint8_t mac[kMac2Len]) {
  // The rule §6.5.7 keeps from §6.5.6, with the same reasoning as verify(): a token that was never
  // handed out authenticates nothing, and the check is on the bytes rather than on g_token_valid so
  // that an RNG failure leaving a zeroed token cannot turn into a MAC comparison under a known key.
  //
  // kTokenLen is 16 while §6.5.7 wants a 32-byte token for this protocol. That is the open decision
  // in the project journal and it lands with the step that hands a token out over protocol two; until then
  // nothing calls this with a token as key.
  if (key_len == kTokenLen && equal_ct(key, g_token, kTokenLen) && !g_token_in_use) {
    return false;
  }
  uint8_t want[kMac2Len];
  authenticate2(key, key_len, msg, msg_len, want);
  const bool ok = equal_ct(want, mac, kMac2Len);
  memset(want, 0, sizeof(want));
  return ok;
}

void hashPin(const uint8_t* pin_bytes, uint16_t len, uint8_t out[kPinHashLen]) {
  uint8_t full[32];
  Sha256Ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, pin_bytes, len);
  sha256_final(&ctx, full);
  // "Authenticator stores LEFT(SHA-256(newPin), 16) internally as CurrentStoredPIN" (§6.5.5.5).
  memcpy(out, full, kPinHashLen);
  memset(full, 0, sizeof(full));
}

bool load(Stored* out) {
  // Its own pair of keystore keys rather than a field of the device-key record: "no PIN set" has to
  // be distinguishable from "keys present, no PIN", because setPIN is refused once a PIN exists while
  // changePIN and getPinToken are refused while none does.
  uint8_t rec[keystore::kPinRecordMaxLen];
  uint8_t len = 0;
  if (!keystore::load_pin(rec, &len, &out->retries)) return false;
  if (len != kRecordKeyedLen || rec[0] != kRecordKeyed) {
    // Either the pre-2026-11-20 record, which migrateLegacyRecord() re-keys during setup(), or
    // something this firmware did not write. Both answer "no PIN" from here; the boot line the
    // migration prints is what tells the two apart.
    return false;
  }
  memcpy(out->pin_mac, rec + 1, kPinHashLen);
  return true;
}

bool store(const Stored& in) {
  uint8_t rec[kRecordKeyedLen];
  rec[0] = kRecordKeyed;
  memcpy(rec + 1, in.pin_mac, kPinHashLen);
  return keystore::store_pin(rec, sizeof(rec), in.retries);
}

bool setPinHash(Stored* io, const uint8_t pin_hash[kPinHashLen]) {
  uint8_t key[16];
  if (!device_keys::pinHashKey(key)) return false;
  const bool ok = macPinHash(key, pin_hash, io->pin_mac);
  memset(key, 0, sizeof(key));
  return ok;
}

bool pinHashMatches(const Stored& st, const uint8_t candidate[kPinHashLen]) {
  uint8_t key[16];
  if (!device_keys::pinHashKey(key)) return false;
  uint8_t want[kPinHashLen];
  const bool ok = macPinHash(key, candidate, want) && equal_ct(want, st.pin_mac, kPinHashLen);
  memset(key, 0, sizeof(key));
  memset(want, 0, sizeof(want));
  return ok;
}

bool migrateLegacyRecord() {
  uint8_t rec[keystore::kPinRecordMaxLen];
  uint8_t len = 0;
  uint8_t retries = 0;
  if (!keystore::load_pin(rec, &len, &retries)) return true;  // no PIN, so nothing to re-key
  if (len != kPinHashLen) return true;  // already keyed, or not a record this migration owns

  uint8_t key[16];
  if (!device_keys::pinHashKey(key)) return false;

  uint8_t out_rec[kRecordKeyedLen];
  out_rec[0] = kRecordKeyed;
  const bool mac_ok = macPinHash(key, rec, out_rec + 1);
  const bool wrote = mac_ok && keystore::store_pin(out_rec, sizeof(out_rec), retries);

  memset(rec, 0, sizeof(rec));
  memset(out_rec, 0, sizeof(out_rec));
  memset(key, 0, sizeof(key));
  return wrote;
}

bool authBlocked() { return g_mismatches >= kBlockAfterMismatches; }

void noteMismatch() {
  if (g_mismatches < kBlockAfterMismatches) g_mismatches++;
}

void clearMismatches() { g_mismatches = 0; }

}  // namespace pin
}  // namespace u2f
