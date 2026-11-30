#pragma once

#include <stdint.h>

#include "sha256.h"

namespace u2f {
namespace hmac {

// HMAC-SHA256 (RFC 2104) over the project's own SHA-256.
//
// Used to authenticate the key handle: the handle is AES-encrypted, and without a MAC a tampered
// handle would decrypt to garbage that we would then happily sign with. That is not a forgery by
// itself (the relying party holds the public key and the signature would not verify), but it turns
// the token into an oracle for signing with keys nobody chose. Encrypt-then-MAC removes that.
//
// Keys longer than the 64-byte block are rejected rather than supported: the only key here is the
// 16-byte device MAC key, and an untested branch in an authentication path is worse than a
// documented limit.
constexpr uint8_t kBlockSize = 64;

// Working memory this needs: one streaming SHA-256 state plus the padded key block. Passed in rather
// than held statically because the crypto phases on this board run strictly one after another and
// share one arena - see src/u2f_commands.cpp. The buffer must be at least this many bytes and
// suitably aligned for uint32_t access (any uint8_t array in .bss is).
constexpr uint16_t kScratchBytes = sizeof(Sha256Ctx) + kBlockSize;

// Returns false when the key does not fit the block, in which case `out` is left untouched.
bool compute(const uint8_t* key, uint8_t key_len, const uint8_t* data, uint16_t len,
             uint8_t out[32], uint8_t* scratch);

}  // namespace hmac
}  // namespace u2f
