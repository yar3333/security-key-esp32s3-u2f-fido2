// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace u2f {
namespace aes256 {

// AES-256 (FIPS-197, Nk = 8, Nr = 14) in ECB blocks and in CBC mode.
//
// This exists because PIN/UV Auth Protocol One (CTAP 2.1 §6.5.6, quoted in
// doc/spec/ctap21-pin-protocol.md §3) says:
//
//   Return the AES-256-CBC encryption of demPlaintext using an all-zero IV. (No padding is performed
//   as the size of demPlaintext is required to be a multiple of the AES block length.)
//
// and the key it encrypts with is the 32-byte sharedSecret, i.e. SHA-256 of the ECDH x-coordinate.
// AES-128 cannot stand in for it: the protocol's `encrypt`/`decrypt` are what a platform implements
// too, so a shorter key here means every exchange with a real client fails.
//
// Deliberately a separate module rather than a parameterised aes128: the key handle's cipher is
// already running on hardware and its context size is baked into its callers, and the two schedules
// differ by more than a constant (AES-256 substitutes the middle word too). The tables and the block
// transformations are shared - see aes_block.h - so nothing is duplicated except the schedule.
//
// Same honest limit as aes128.h: table-driven, so cache-timing-visible on a machine with data
// caches. On this board the threat model is still a USB key its owner holds.

constexpr uint8_t kBlockSize = 16;
constexpr uint8_t kKeySize = 32;
constexpr uint8_t kRounds = 14;
constexpr uint8_t kRoundKeyBytes = kBlockSize * (kRounds + 1);

struct Ctx {
  uint8_t rk[kRoundKeyBytes];
};

void init(Ctx* ctx, const uint8_t key[kKeySize]);
void encrypt_block(const Ctx* ctx, const uint8_t in[kBlockSize], uint8_t out[kBlockSize]);
void decrypt_block(const Ctx* ctx, const uint8_t in[kBlockSize], uint8_t out[kBlockSize]);

// CBC over a whole buffer. `n` MUST be a non-zero multiple of kBlockSize - the protocol requires it
// of both directions (§6.5.4: "The plaintext is restricted to being a multiple of the AES block size
// (16 bytes) in length"), and §6.5.6 makes a non-multiple ciphertext an error rather than something
// to truncate - so both return false and touch nothing when it is not.
//
// `iv` is read as the initial vector and left holding the last ciphertext block, which is what makes
// a multi-call stream work. PIN protocol one always passes sixteen zero bytes; that is the spec's
// choice, not an oversight, so the parameter is here to say so out loud rather than to be used.
bool cbc_encrypt(const Ctx* ctx, uint8_t iv[kBlockSize], const uint8_t* in, uint8_t* out, size_t n);
bool cbc_decrypt(const Ctx* ctx, uint8_t iv[kBlockSize], const uint8_t* in, uint8_t* out, size_t n);

}  // namespace aes256
}  // namespace u2f
