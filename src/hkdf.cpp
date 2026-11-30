// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "hkdf.h"

#include <string.h>

namespace u2f {
namespace hkdf {

bool extract(const uint8_t* salt, uint16_t salt_len, const uint8_t* ikm, uint16_t ikm_len,
             uint8_t out_prk[kHashLen], uint8_t* scratch) {
  if (ikm == nullptr || ikm_len == 0) {
    return false;
  }
  // The salt is HMAC's KEY, and hmac::compute refuses a key longer than its block. Checked here
  // rather than left to that call because `salt_len` is a uint16_t and hmac takes a uint8_t: without
  // this line a 256-byte salt would arrive as a zero-length one, which is a wrong key rather than an
  // error. RFC 5869's own test case 2 uses an 80-byte salt, so this is a reachable input.
  if (salt_len > hmac::kBlockSize) {
    return false;
  }

  // RFC 5869 §2.2: "If salt is not provided, set salt to a string of HashLen zeros." Built rather
  // than static so no .bss appears for a value that lives for one call.
  uint8_t zeros[kHashLen];
  if (salt == nullptr) {
    memset(zeros, 0, sizeof(zeros));
    salt = zeros;
    salt_len = kHashLen;
  }

  return hmac::compute(salt, static_cast<uint8_t>(salt_len), ikm, ikm_len, out_prk, scratch);
}

bool expand(const uint8_t prk[kHashLen], const uint8_t* info, uint16_t info_len, uint8_t* out,
            uint16_t out_len, uint8_t* scratch) {
  if (out == nullptr || out_len == 0 || out_len > kMaxOutputBytes) {
    return false;
  }
  if (info_len > kMaxInfoBytes) {
    return false;
  }
  if (info == nullptr) {
    info = reinterpret_cast<const uint8_t*>("");
    info_len = 0;
  }

  // Scratch: the input being assembled, the block just produced, and hmac's own working memory.
  //
  // `block` and `input` are different buffers on purpose. Writing the HMAC output over the input
  // would work today - hmac::compute reads its data only during the inner hash and writes `out` once
  // at the end - but that is a fact about hmac.cpp, not a promise, and the failure mode if it ever
  // changes is a wrong key rather than an error.
  uint8_t* input = scratch;
  uint8_t* block = scratch + kInputBytes;
  uint8_t* hmac_scratch = block + kHashLen;

  // T(0) is the empty string, so the first iteration hashes info || 0x01. `prev_len` carries that
  // instead of a special case outside the loop, because the loop is the part that has to be right.
  uint16_t prev_len = 0;
  for (uint8_t n = 1; out_len > 0; ++n) {
    // The first 32 bytes of `input` already hold T(n-1) from the previous iteration; for n == 1 they
    // are unwritten and prev_len is zero, so nothing reads them.
    memcpy(input + prev_len, info, info_len);
    input[prev_len + info_len] = n;

    if (!hmac::compute(prk, kHashLen, input, static_cast<uint16_t>(prev_len + info_len + 1), block,
                       hmac_scratch)) {
      return false;
    }

    const uint16_t take = out_len < kHashLen ? out_len : kHashLen;
    memcpy(out, block, take);
    out += take;
    out_len = static_cast<uint16_t>(out_len - take);

    // The next iteration's input starts with this block. Copying beats aliasing here for the same
    // reason the two buffers above are separate.
    memcpy(input, block, kHashLen);
    prev_len = kHashLen;
  }

  return true;
}

bool derive(const uint8_t* salt, uint16_t salt_len, const uint8_t* ikm, uint16_t ikm_len,
            const uint8_t* info, uint16_t info_len, uint8_t* out, uint16_t out_len,
            uint8_t* scratch) {
  uint8_t prk[kHashLen];
  if (!extract(salt, salt_len, ikm, ikm_len, prk, scratch)) {
    return false;
  }
  return expand(prk, info, info_len, out, out_len, scratch);
}

}  // namespace hkdf
}  // namespace u2f
