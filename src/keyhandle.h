#pragma once

#include <stdint.h>

#include "aes128.h"
#include "hmac.h"

namespace u2f {
namespace keyhandle {

// Stateless key handle: AES-128-CBC over (private key || application hash), authenticated with
// HMAC-SHA256 truncated to 16 bytes.
//
// Why this shape: U2F expects a token to hold no per-credential state. The handle carries the private
// key back to the token, encrypted under a device key that never leaves the EEPROM, and binding the
// application hash inside it means a handle minted for one relying party cannot be replayed at
// another - the unwrap fails instead of producing a signature that would not verify.
//
// Layout (96 bytes):
//   [0..15]   IV, supplied by the caller and stored as-is
//   [16..79]  ciphertext of priv(32) || app_hash(32)
//   [80..95]  HMAC-SHA256(mac key, bytes 0..79) truncated to 16
//
// Encrypt-then-MAC, and the MAC is checked before anything is decrypted: a handle that fails
// authentication never reaches the cipher.
constexpr uint8_t kSize = 96;
constexpr uint8_t kIvLen = 16;
constexpr uint8_t kMacLen = 16;

// Device keys, separated from storage so the crypto can be tested on a host.
struct Keys {
  uint8_t wrap[16];
  uint8_t mac[16];
};

// Working memory: the expanded AES key schedule plus the 64-byte plaintext staging block. The
// staging block is reused as HMAC's key pad afterwards - the plaintext is already encrypted by then -
// so the two do not add up. Passed in rather than held statically to share one arena with the
// signature phase, which never runs at the same time (see src/u2f_commands.cpp).
constexpr uint16_t kScratchBytes =
    aes128::kRoundKeyBytes + 64 + hmac::kScratchBytes - hmac::kBlockSize;

// `iv` is a parameter rather than generated here: randomness policy belongs with the caller that
// owns the entropy source, and a fixed IV in tests makes failures reproducible. `iv` may point into
// `out` (the first kIvLen bytes), which is what lets the caller keep one buffer for both.
bool wrap(const Keys& keys, const uint8_t priv[32], const uint8_t app_hash[32],
          const uint8_t iv[kIvLen], uint8_t out[kSize], uint8_t* scratch);

// Returns false on any deviation: wrong length, failed MAC, or an application hash that does not
// match the one inside. Callers must answer SW_WRONG_DATA in that case, not retry.
bool unwrap(const Keys& keys, const uint8_t* handle, uint8_t handle_len,
            const uint8_t app_hash[32], uint8_t priv_out[32], uint8_t* scratch);

}  // namespace keyhandle
}  // namespace u2f
