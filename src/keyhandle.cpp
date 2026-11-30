#include "keyhandle.h"

#include <string.h>

#include "sha256.h"

namespace u2f {
namespace keyhandle {
namespace {

constexpr uint8_t kPlainLen = 64;  // priv(32) || app_hash(32)
constexpr uint8_t kCtOff = kIvLen;
constexpr uint8_t kMacOff = kIvLen + kPlainLen;
// Both aes128 and hmac export a kBlockSize, and they mean different things (16 bytes of cipher block
// vs 64 bytes of HMAC key block), so the cipher's is named locally.
constexpr uint8_t kBlk = aes128::kBlockSize;

// Arena layout, chosen so that the 64-byte HMAC key pad lands exactly on the 64-byte plaintext
// staging block: the plaintext is already encrypted (and wiped) by the time the MAC is computed, so
// those bytes are free. See kScratchBytes in the header.
constexpr uint16_t kHmacOff = aes128::kRoundKeyBytes;
constexpr uint16_t kPlainOff = kHmacOff + sizeof(Sha256Ctx);

static_assert(kPlainOff + 64 == kScratchBytes, "arena layout must fill kScratchBytes exactly");

aes128::Ctx* ctx_of(uint8_t* scratch) { return reinterpret_cast<aes128::Ctx*>(scratch); }
uint8_t* plain_of(uint8_t* scratch) { return scratch + kPlainOff; }
uint8_t* hmac_scratch_of(uint8_t* scratch) { return scratch + kHmacOff; }

// Comparison that does not stop at the first difference. For a MAC this matters little (the
// attacker is physically local and could time the whole operation anyway), but a comparison in an
// authentication path should not be the one place that leaks.
bool equal_ct(const uint8_t* a, const uint8_t* b, uint8_t n) {
  uint8_t diff = 0;
  for (uint8_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  return diff == 0;
}

// CBC over the 64-byte plaintext. Kept here rather than in aes128.cpp because CBC is policy (what
// this project does with blocks), while the cipher is a primitive.
void cbc_encrypt(aes128::Ctx* ctx, const uint8_t iv[kIvLen], const uint8_t in[kPlainLen],
                 uint8_t out[kPlainLen]) {
  uint8_t prev[kIvLen];
  uint8_t tmp[kBlk];
  memcpy(prev, iv, kIvLen);
  for (uint8_t off = 0; off < kPlainLen; off += kBlk) {
    for (uint8_t i = 0; i < kBlk; ++i) tmp[i] = static_cast<uint8_t>(in[off + i] ^ prev[i]);
    aes128::encrypt_block(ctx, tmp, out + off);
    memcpy(prev, out + off, kBlk);
  }
}

void cbc_decrypt(aes128::Ctx* ctx, const uint8_t iv[kIvLen], const uint8_t in[kPlainLen],
                 uint8_t out[kPlainLen]) {
  uint8_t prev[kIvLen];
  uint8_t tmp[kBlk];
  memcpy(prev, iv, kIvLen);
  for (uint8_t off = 0; off < kPlainLen; off += kBlk) {
    aes128::decrypt_block(ctx, in + off, tmp);
    for (uint8_t i = 0; i < kBlk; ++i) {
      out[off + i] = static_cast<uint8_t>(tmp[i] ^ prev[i]);
    }
    memcpy(prev, in + off, kBlk);
  }
}

}  // namespace

bool wrap(const Keys& keys, const uint8_t priv[32], const uint8_t app_hash[32],
          const uint8_t iv[kIvLen], uint8_t out[kSize], uint8_t* scratch) {
  uint8_t* plain = plain_of(scratch);
  memcpy(plain, priv, 32);
  memcpy(plain + 32, app_hash, 32);

  aes128::init(ctx_of(scratch), keys.wrap);
  // `iv` is allowed to point at `out` (the caller keeps one buffer for both), and memcpy with
  // identical pointers is not something to rely on.
  if (iv != out) {
    memcpy(out, iv, kIvLen);
  }
  cbc_encrypt(ctx_of(scratch), iv, plain, out + kCtOff);

  // Encrypt-then-MAC: authenticate IV and ciphertext, exactly the bytes the handle carries. The
  // plaintext staging block is dead now, and HMAC's key pad is deliberately mapped onto it.
  uint8_t mac[32];
  if (!hmac::compute(keys.mac, sizeof(keys.mac), out, kMacOff, mac, hmac_scratch_of(scratch))) {
    return false;
  }
  memcpy(out + kMacOff, mac, kMacLen);

  // The plaintext is a private key; leaving it in the arena would keep it in RAM for the rest of the
  // boot, which is a worse habit than a memset.
  memset(plain, 0, kPlainLen);
  return true;
}

bool unwrap(const Keys& keys, const uint8_t* handle, uint8_t handle_len,
            const uint8_t app_hash[32], uint8_t priv_out[32], uint8_t* scratch) {
  if (handle_len != kSize) {
    return false;
  }

  // Authentication before anything else: nothing below this point may run on unauthenticated bytes.
  uint8_t mac[32];
  if (!hmac::compute(keys.mac, sizeof(keys.mac), handle, kMacOff, mac, hmac_scratch_of(scratch))) {
    return false;
  }
  if (!equal_ct(mac, handle + kMacOff, kMacLen)) {
    return false;
  }

  uint8_t* plain = plain_of(scratch);
  aes128::init(ctx_of(scratch), keys.wrap);
  cbc_decrypt(ctx_of(scratch), handle, handle + kCtOff, plain);

  // The application hash is the whole reason a handle cannot be reused across relying parties.
  const bool app_ok = equal_ct(plain + 32, app_hash, 32);
  if (app_ok) {
    memcpy(priv_out, plain, 32);
  }
  memset(plain, 0, kPlainLen);
  return app_ok;
}

}  // namespace keyhandle
}  // namespace u2f
