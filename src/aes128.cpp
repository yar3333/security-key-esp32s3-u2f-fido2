#include "aes128.h"

#include "aes_block.h"

namespace u2f {
namespace aes128 {

using namespace aes;  // NOLINT: the block primitives are this file's whole vocabulary

void init(Ctx* ctx, const uint8_t key[kKeySize]) {
  uint8_t* rk = ctx->rk;
  for (uint8_t i = 0; i < kKeySize; ++i) rk[i] = key[i];

  // The schedule grows one 4-byte word at a time. Words in the first four come straight from the key;
  // every fourth word gets a RotWord + SubWord + Rcon transform of the previous one.
  for (uint8_t w = 4; w < 4 * (kRounds + 1); ++w) {
    uint8_t t[4];
    for (uint8_t i = 0; i < 4; ++i) t[i] = rk[4 * (w - 1) + i];
    if ((w & 3) == 0) {
      const uint8_t t0 = t[0];
      t[0] = static_cast<uint8_t>(kSbox[t[1]] ^ kRcon[(w >> 2) - 1]);
      t[1] = kSbox[t[2]];
      t[2] = kSbox[t[3]];
      t[3] = kSbox[t0];
    }
    for (uint8_t i = 0; i < 4; ++i) {
      rk[4 * w + i] = static_cast<uint8_t>(rk[4 * (w - 4) + i] ^ t[i]);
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

}  // namespace aes128
}  // namespace u2f
