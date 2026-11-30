// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "aes256.h"

#include "aes_block.h"

namespace u2f {
namespace aes256 {

using namespace aes;  // NOLINT: the block primitives are this file's whole vocabulary

void init(Ctx* ctx, const uint8_t key[kKeySize]) {
  uint8_t* rk = ctx->rk;
  for (uint8_t i = 0; i < kKeySize; ++i) rk[i] = key[i];

  // Same word-at-a-time schedule as AES-128 with two differences, both from FIPS-197 §5.2: the key
  // is eight words long, so the stride is w-8, and a word at w % 8 == 4 - which never occurs in
  // AES-128 - gets SubWord without RotWord and without Rcon. Missing that branch does not look
  // wrong in the first round; it shows up as a cipher that agrees with nothing, which is exactly
  // what the FIPS-197 C.3 vector in test/host/aes_test.cpp is for.
  for (uint8_t w = kKeySize / 4; w < 4 * (kRounds + 1); ++w) {
    uint8_t t[4];
    for (uint8_t i = 0; i < 4; ++i) t[i] = rk[4 * (w - 1) + i];
    if ((w % (kKeySize / 4)) == 0) {
      const uint8_t t0 = t[0];
      t[0] = static_cast<uint8_t>(kSbox[t[1]] ^ kRcon[(w / (kKeySize / 4)) - 1]);
      t[1] = kSbox[t[2]];
      t[2] = kSbox[t[3]];
      t[3] = kSbox[t0];
    } else if ((w % (kKeySize / 4)) == 4) {
      for (uint8_t i = 0; i < 4; ++i) t[i] = kSbox[t[i]];
    }
    for (uint8_t i = 0; i < 4; ++i) {
      rk[4 * w + i] = static_cast<uint8_t>(rk[4 * (w - kKeySize / 4) + i] ^ t[i]);
    }
  }
}

void encrypt_block(const Ctx* ctx, const uint8_t in[kBlockSize], uint8_t out[kBlockSize]) {
  uint8_t s[kBlockSize];
  for (uint8_t i = 0; i < kBlockSize; ++i) s[i] = in[i];

  add_round_key(s, ctx->rk);
  for (uint8_t round = 1; round < kRounds; ++round) {
    sub_bytes(s);
    shift_rows(s);
    mix_columns(s);
    add_round_key(s, ctx->rk + kBlockSize * round);
  }
  sub_bytes(s);
  shift_rows(s);
  add_round_key(s, ctx->rk + kBlockSize * kRounds);

  for (uint8_t i = 0; i < kBlockSize; ++i) out[i] = s[i];
}

void decrypt_block(const Ctx* ctx, const uint8_t in[kBlockSize], uint8_t out[kBlockSize]) {
  uint8_t s[kBlockSize];
  for (uint8_t i = 0; i < kBlockSize; ++i) s[i] = in[i];

  add_round_key(s, ctx->rk + kBlockSize * kRounds);
  for (uint8_t round = kRounds - 1; round > 0; --round) {
    inv_shift_rows(s);
    inv_sub_bytes(s);
    add_round_key(s, ctx->rk + kBlockSize * round);
    inv_mix_columns(s);
  }
  inv_shift_rows(s);
  inv_sub_bytes(s);
  add_round_key(s, ctx->rk);

  for (uint8_t i = 0; i < kBlockSize; ++i) out[i] = s[i];
}

bool cbc_encrypt(const Ctx* ctx, uint8_t iv[kBlockSize], const uint8_t* in, uint8_t* out, size_t n) {
  if (n == 0 || (n % kBlockSize) != 0) return false;
  for (size_t off = 0; off < n; off += kBlockSize) {
    uint8_t x[kBlockSize];
    for (uint8_t i = 0; i < kBlockSize; ++i) x[i] = static_cast<uint8_t>(in[off + i] ^ iv[i]);
    encrypt_block(ctx, x, out + off);
    // The chain runs on ciphertext, and out may alias in, so this copies from the block just
    // written rather than from the input.
    for (uint8_t i = 0; i < kBlockSize; ++i) iv[i] = out[off + i];
  }
  return true;
}

bool cbc_decrypt(const Ctx* ctx, uint8_t iv[kBlockSize], const uint8_t* in, uint8_t* out, size_t n) {
  if (n == 0 || (n % kBlockSize) != 0) return false;
  for (size_t off = 0; off < n; off += kBlockSize) {
    // Saved before out is written, because out may alias in.
    uint8_t c[kBlockSize];
    for (uint8_t i = 0; i < kBlockSize; ++i) c[i] = in[off + i];
    decrypt_block(ctx, c, out + off);
    for (uint8_t i = 0; i < kBlockSize; ++i) out[off + i] = static_cast<uint8_t>(out[off + i] ^ iv[i]);
    for (uint8_t i = 0; i < kBlockSize; ++i) iv[i] = c[i];
  }
  return true;
}

}  // namespace aes256
}  // namespace u2f
