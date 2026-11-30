#pragma once

#include <stdint.h>

namespace u2f {
namespace aes128 {

// AES-128 (FIPS-197), one block at a time, both directions.
//
// Needed for the key handle: a REGISTER response must not carry the private key in the clear, so the
// handle is the private key (and the application hash) encrypted with a device key that never leaves
// the token. AUTHENTICATE later decrypts the handle instead of storing anything per credential.
//
// Scope and its honest limits: this is a table-driven implementation, which on a machine with data
// caches leaks through cache timing, and nothing here has been measured against that. The threat
// model is a USB key its owner holds in their hand, so the risk is accepted rather than ignored -
// do not lift this file into code that must resist a timing attacker with local code execution.
//
// Round keys are expanded once into a caller-owned context (176 B). That is deliberately not held
// on the stack: the crypto path on this board already runs with ~130 B of stack headroom, so a
// 176-byte frame would be the difference between a signature and a dead USB stack (the project journal).

constexpr uint8_t kBlockSize = 16;
constexpr uint8_t kKeySize = 16;
constexpr uint8_t kRounds = 10;
constexpr uint8_t kRoundKeyBytes = kBlockSize * (kRounds + 1);

struct Ctx {
  uint8_t rk[kRoundKeyBytes];
};

void init(Ctx* ctx, const uint8_t key[kKeySize]);
void encrypt_block(const Ctx* ctx, const uint8_t in[kBlockSize], uint8_t out[kBlockSize]);
void decrypt_block(const Ctx* ctx, const uint8_t in[kBlockSize], uint8_t out[kBlockSize]);

}  // namespace aes128
}  // namespace u2f
