// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

namespace u2f {

// The parts of AES (FIPS-197) that do not depend on the key size: the two 256-byte tables and the
// five block transformations. Both src/aes128.* (the key handle) and src/aes256.* (PIN/UV Auth
// Protocol One, which mandates AES-256-CBC - see doc/spec/ctap21-pin-protocol.md §3) are built out
// of these, so the S-box exists once and is audited once.
//
// The state is kept in the wire order of the block, s[r + 4c], which makes SubBytes a plain
// byte-wise map and only ShiftRows/MixColumns need index arithmetic.
namespace aes {

extern const uint8_t kSbox[256];
extern const uint8_t kInvSbox[256];

// Rcon is needed up to index 6 by AES-256's schedule (words 8, 16, ... 56) and up to index 9 by
// AES-128's, so the ten entries FIPS-197 lists cover both.
extern const uint8_t kRcon[10];

// Multiply by x in GF(2^8); the 0x1b reduction is the AES polynomial.
inline uint8_t xtime(uint8_t b) {
  return static_cast<uint8_t>((b << 1) ^ ((b & 0x80) ? 0x1b : 0x00));
}

uint8_t mul(uint8_t a, uint8_t b);

inline void add_round_key(uint8_t* s, const uint8_t* rk) {
  for (uint8_t i = 0; i < 16; ++i) s[i] ^= rk[i];
}

inline void sub_bytes(uint8_t* s) {
  for (uint8_t i = 0; i < 16; ++i) s[i] = kSbox[s[i]];
}

inline void inv_sub_bytes(uint8_t* s) {
  for (uint8_t i = 0; i < 16; ++i) s[i] = kInvSbox[s[i]];
}

// Row r rotates left by r: s'[r + 4c] = s[r + 4((c + r) & 3)].
void shift_rows(uint8_t* s);
void inv_shift_rows(uint8_t* s);
void mix_columns(uint8_t* s);
void inv_mix_columns(uint8_t* s);

}  // namespace aes
}  // namespace u2f
