// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

#include "hmac.h"

namespace u2f {
namespace hkdf {

// HKDF-SHA-256 (RFC 5869) over the project's own HMAC-SHA-256.
//
// Why this exists at all is decided in the project journal, not here: the extension that needs a derived
// key material has to get it from somewhere, and "somewhere" is the one place a home-grown key
// schedule goes wrong quietly. RFC 5869 is short enough that the honest options were "implement it
// exactly" or "don't", so this is exactly it, and nothing more of it than the two steps use.
//
// What is deliberately NOT here:
//   - a salt longer than 64 bytes. The salt is HMAC's key, and hmac::compute refuses a key longer
//     than its block instead of hashing it down the way RFC 2104 §5 would allow; extract() passes
//     that refusal on rather than working around it. RFC 5869's own test case 2 uses an 80-byte salt
//     and is therefore out of reach here by design - test/host/hkdf_test.cpp checks that it is
//     refused, not that it is silently truncated. IKM is HMAC's *data* and carries no such limit.
//   - an `info` longer than kMaxInfoBytes. expand() assembles T(n-1) || info || n into one buffer
//     because hmac::compute takes one buffer, and a fixed buffer is what keeps the caller's scratch
//     a compile-time constant. The consumers here use short domain tags ("ECDH" in PIN protocol two,
//     a label in the extension work), so the limit is not what decides anything; the error is.
//
// No side-channel claim beyond hmac.h's: this inherits a table-driven SHA-256.

constexpr uint8_t kHashLen = 32;
constexpr uint16_t kMaxOutputBytes = 255 * kHashLen;  // RFC 5869 §2.3: L <= 255 * HashLen
constexpr uint16_t kMaxInfoBytes = 32;

// Working memory: the input being assembled (T(n-1) || info || n), the block just produced, and one
// hmac::compute call's own scratch. Passed in rather than static for the reason every other crypto
// buffer here is: the phases run one after another and share one arena (src/u2f_commands.cpp).
//
// The first region is padded up to a multiple of 8 before the others start. hmac::compute casts its
// scratch to Sha256Ctx*, which needs 8-byte alignment, and 32 + 32 + 1 is 65 - a scratch pointer
// that was fine on entry would be one byte past an aligned boundary by the time hmac saw it. On the
// host that is a UBSan report; on Xtensa it is a load/store alignment exception. Measured, not
// theorised: the first version of this file had the unpadded 65 and UBSan said so.
constexpr uint16_t kInputBytes = ((kHashLen + kMaxInfoBytes + 1 + 7) / 8) * 8;
constexpr uint16_t kScratchBytes = kInputBytes + kHashLen + hmac::kScratchBytes;

// `scratch` itself must be 8-byte aligned at the top, for the same reason (hmac casts it straight to
// Sha256Ctx*). A `uint8_t scratch[hkdf::kScratchBytes]` array is; a slice handed over from another
// arena has to be cut on a multiple of 8.

// PRK = HMAC-Hash(salt, IKM). `salt` may be NULL, which RFC 5869 §2.2 defines as a string of HashLen
// zeros; passing zeros explicitly is NOT the same thing as passing NULL only because both end up the
// same value - keep the NULL form where the caller means "no salt was agreed".
bool extract(const uint8_t* salt, uint16_t salt_len, const uint8_t* ikm, uint16_t ikm_len,
             uint8_t out_prk[kHashLen], uint8_t* scratch);

// OKM = the first `out_len` bytes of T(1) || T(2) || ..., where T(n) = HMAC-Hash(PRK, T(n-1) || info
// || n) and T(0) is empty. `info` may be NULL (the empty context string). `out_len` must be between
// 1 and kMaxOutputBytes; anything else returns false and writes nothing.
//
// `prk` is not zeroed on the way out. It is the caller's buffer, and the callers here keep it inside
// a scope that ends before the command reply is built.
bool expand(const uint8_t prk[kHashLen], const uint8_t* info, uint16_t info_len, uint8_t* out,
            uint16_t out_len, uint8_t* scratch);

// The one-call form, RFC 5869 §2.6. Kept as a wrapper rather than open-coded at the call sites
// because the scratch accounting is the fiddly part and it should be wrong in at most one place.
bool derive(const uint8_t* salt, uint16_t salt_len, const uint8_t* ikm, uint16_t ikm_len,
            const uint8_t* info, uint16_t info_len, uint8_t* out, uint16_t out_len,
            uint8_t* scratch);

}  // namespace hkdf
}  // namespace u2f
