/*
 * SPDX-License-Identifier: MIT
 * SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
 *
 * Known-answer tests for src/aes128.cpp and src/aes256.cpp against FIPS-197 and NIST SP 800-38A.
 *
 * AES-128 is called once per credential (wrapping the key handle); AES-256 is what PIN/UV Auth
 * Protocol One mandates for every PIN exchange (doc/spec/ctap21-pin-protocol.md §3). A wrong cipher
 * is worse than a slow one in both cases: AES-128 silently produces handles that cannot be unwrapped,
 * and AES-256 produces a pinHashEnc that a real platform will reject for reasons neither side can
 * see. So both are checked against published vectors on the host before anything reaches the board.
 *
 * Every expected value below was double-checked against an independent implementation (the
 * `cryptography` package in WSL, i.e. OpenSSL) before being written here. That is not ceremony: the
 * first draft of the AES-256 section carried 24-byte keys, which selects AES-192, and the values
 * copied from memory were the AES-192 ones. Both would have failed loudly, which is the point.
 *
 *   g++ -O1 -std=gnu++17 -Isrc test/host/aes_test.cpp src/aes128.cpp src/aes256.cpp \
 *       src/aes_block.cpp -o /tmp/aes_test && /tmp/aes_test
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "aes128.h"
#include "aes256.h"

static int failures = 0;
static int checks = 0;

static void hex_to(const char* hex, uint8_t* out, uint8_t n) {
  for (uint8_t i = 0; i < n; ++i) {
    unsigned v = 0;
    sscanf(hex + 2 * i, "%2x", &v);
    out[i] = static_cast<uint8_t>(v);
  }
}

static void expect(const char* name, const uint8_t* got, const uint8_t* want, uint8_t n) {
  ++checks;
  if (memcmp(got, want, n) == 0) return;
  ++failures;
  printf("%s: FAIL\n  got  ", name);
  for (uint8_t i = 0; i < n; ++i) printf("%02x", got[i]);
  printf("\n  want ");
  for (uint8_t i = 0; i < n; ++i) printf("%02x", want[i]);
  printf("\n");
}

static void expect_true(const char* name, bool got) {
  ++checks;
  if (got) return;
  ++failures;
  printf("%s: FAIL (expected true)\n", name);
}

/* Encrypt, compare, then decrypt the ciphertext and require the original block back. The round trip
 * is not a formality: it is the only check that the inverse cipher and the reverse key order agree,
 * and unwrapping a key handle depends on exactly that. */
static void vector128(const char* name, const char* key_hex, const char* pt_hex,
                      const char* ct_hex) {
  uint8_t key[16], pt[16], want[16], ct[16], back[16];
  hex_to(key_hex, key, 16);
  hex_to(pt_hex, pt, 16);
  hex_to(ct_hex, want, 16);

  u2f::aes128::Ctx ctx;
  u2f::aes128::init(&ctx, key);
  u2f::aes128::encrypt_block(&ctx, pt, ct);
  expect(name, ct, want, 16);

  u2f::aes128::decrypt_block(&ctx, ct, back);
  expect(name, back, pt, 16);
}

static void vector256(const char* name, const char* key_hex, const char* pt_hex,
                      const char* ct_hex) {
  uint8_t key[32], pt[16], want[16], ct[16], back[16];
  hex_to(key_hex, key, 32);
  hex_to(pt_hex, pt, 16);
  hex_to(ct_hex, want, 16);

  u2f::aes256::Ctx ctx;
  u2f::aes256::init(&ctx, key);
  u2f::aes256::encrypt_block(&ctx, pt, ct);
  expect(name, ct, want, 16);

  u2f::aes256::decrypt_block(&ctx, ct, back);
  expect(name, back, pt, 16);
}

int main(void) {
  // ---------------------------------------------------------------------
  // AES-128: the key handle's cipher.
  // ---------------------------------------------------------------------

  /* FIPS-197 Appendix C.1 - the reference vector for AES-128. */
  vector128("aes128 FIPS-197 C.1", "000102030405060708090a0b0c0d0e0f",
            "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a");

  /* All-zero key and block: catches an S-box or Rcon table shifted by one entry, which the mixed
   * pattern above can mask. */
  vector128("aes128 zero key/block", "00000000000000000000000000000000",
            "00000000000000000000000000000000", "66e94bd4ef8a2c3b884cfa59ca342b2e");

  /* NIST SP 800-38A F.1.1, first block: a second independent source for the same cipher. */
  vector128("aes128 SP800-38A F.1.1", "2b7e151628aed2a6abf7158809cf4f3c",
            "6bc1bee22e409f96e93d7e117393172a", "3ad77bb40d7a3660a89ecaf32466ef97");

  /* All-ones. Not from a publication - produced by an independent implementation, which is also how
   * the three published ones above were double-checked. An earlier sibling of this file carried a
   * guessed value here; it was wrong, and the check below exists so a guess cannot survive. */
  vector128("aes128 all ones", "ffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffff", "bcbf217cb280cf30b2517052193ab979");

  // ---------------------------------------------------------------------
  // AES-256: PIN/UV Auth Protocol One.
  // ---------------------------------------------------------------------

  /* FIPS-197 Appendix C.3. The key is 32 bytes - 000102...17 would be AES-192 and gives
   * dda97ca4864cdfe06eaf70a0ec0d7191 instead, which is how the first draft of this section was
   * caught. */
  vector256("aes256 FIPS-197 C.3", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089");

  /* Zero key and block again, for the same table-shift reason as above, and because AES-256's
   * schedule reaches Rcon[6] - an off-by-one in the w % 8 == 0 branch shows up here first. */
  vector256("aes256 zero key/block", "0000000000000000000000000000000000000000000000000000000000000000",
            "00000000000000000000000000000000", "dc95c078a2408989ad48a21492842087");

  /* The w % 8 == 4 branch (SubWord without RotWord and without Rcon) is the one thing AES-256's
   * schedule does that AES-128's never does, so it gets a vector of its own beyond the two above.
   * Independent-implementation value, not a publication. */
  vector256("aes256 all ones", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffff", "d5f93d6d3311cb309f23621b02fbd5e2");

  // ---------------------------------------------------------------------
  // AES-256-CBC: the mode the PIN protocol actually uses.
  // ---------------------------------------------------------------------

  {
    /* SP 800-38A F.2.1, all four blocks, with the publication's non-zero IV. Four blocks is the
     * point: it exercises the chain across blocks, which a single-block test cannot. */
    static const char* kKey = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
    static const char* kIv = "000102030405060708090a0b0c0d0e0f";
    static const char* kPt = "6bc1bee22e409f96e93d7e117393172a"
                             "ae2d8a571e03ac9c9eb76fac45af8e51"
                             "6e46db29037e139e21728a36915bd0ab"
                             "24d91de35ad22fdf8228298dfc9cc436";
    static const char* kCt = "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
                             "9cfc4e967edb808d679f777bc6702c7d"
                             "d2659f8e3bb6c00e9b38d7c09c327f87"
                             "ca46a5a1e0acac895a8ecda394dbc0f2";
    uint8_t key[32], iv[16], iv_start[16], pt[64], want[64], ct[64], back[64];
    hex_to(kKey, key, 32);
    hex_to(kIv, iv, 16);
    hex_to(kIv, iv_start, 16);
    hex_to(kPt, pt, 64);
    hex_to(kCt, want, 64);

    u2f::aes256::Ctx ctx;
    u2f::aes256::init(&ctx, key);
    expect_true("cbc_encrypt accepts a whole number of blocks",
                u2f::aes256::cbc_encrypt(&ctx, iv, pt, ct, 64));
    expect("aes256 CBC SP800-38A F.2.1", ct, want, 64);
    /* The IV has to come out holding the last ciphertext block, or a caller streaming a second
     * buffer would restart the chain. */
    uint8_t want_iv[16];
    hex_to("ca46a5a1e0acac895a8ecda394dbc0f2", want_iv, 16);
    expect("the IV advanced to the last ciphertext block", iv, want_iv, 16);

    memcpy(iv, iv_start, 16);
    expect_true("cbc_decrypt accepts a whole number of blocks",
                u2f::aes256::cbc_decrypt(&ctx, iv, ct, back, 64));
    expect("aes256 CBC round trip", back, pt, 64);

    /* In place: the PIN flows encrypt a caller's buffer in full and the host tests reuse one array,
     * so aliasing has to be defined rather than accidental. */
    memcpy(iv, iv_start, 16);
    uint8_t inplace[64];
    memcpy(inplace, pt, 64);
    expect_true("cbc_encrypt works in place",
                u2f::aes256::cbc_encrypt(&ctx, iv, inplace, inplace, 64));
    expect("aes256 CBC in place matches the vector", inplace, want, 64);
    memcpy(iv, iv_start, 16);
    expect_true("cbc_decrypt works in place",
                u2f::aes256::cbc_decrypt(&ctx, iv, inplace, inplace, 64));
    expect("aes256 CBC in place round trip", inplace, pt, 64);
  }

  {
    /* The shape PIN protocol one really sends: an all-zero IV and one block (pinHashEnc is
     * LEFT(SHA-256(PIN), 16)). Independent-implementation value. */
    uint8_t key[32], iv[16] = {0}, pt[16], ct[16], want[16], back[16];
    hex_to("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", key, 32);
    hex_to("00112233445566778899aabbccddeeff", pt, 16);
    hex_to("d83414223d20a0c928b136c884d07ea2", want, 16);

    u2f::aes256::Ctx ctx;
    u2f::aes256::init(&ctx, key);
    expect_true("zero-IV single-block encrypt", u2f::aes256::cbc_encrypt(&ctx, iv, pt, ct, 16));
    expect("aes256 CBC zero IV, one block", ct, want, 16);
    memset(iv, 0, 16);
    expect_true("zero-IV single-block decrypt", u2f::aes256::cbc_decrypt(&ctx, iv, ct, back, 16));
    expect("aes256 CBC zero IV round trip", back, pt, 16);
  }

  {
    /* §6.5.6 makes a ciphertext whose length is not a multiple of the block an error, and §6.5.4
     * restricts the plaintext the same way. Refusing is the requirement; the sizes below are the
     * ones a buggy caller would produce. */
    uint8_t key[32] = {0}, iv[16] = {0}, buf[33] = {0}, out[33] = {0};
    u2f::aes256::Ctx ctx;
    u2f::aes256::init(&ctx, key);
    ++checks;
    if (u2f::aes256::cbc_encrypt(&ctx, iv, buf, out, 33)) {
      ++failures;
      printf("cbc_encrypt accepted a 33-byte buffer\n");
    }
    ++checks;
    if (u2f::aes256::cbc_decrypt(&ctx, iv, buf, out, 33)) {
      ++failures;
      printf("cbc_decrypt accepted a 33-byte buffer\n");
    }
    ++checks;
    if (u2f::aes256::cbc_encrypt(&ctx, iv, buf, out, 0)) {
      ++failures;
      printf("cbc_encrypt accepted a zero-length buffer\n");
    }
  }

  printf("%d/%d AES checks ok\n", checks - failures, checks);
  return failures == 0 ? 0 : 1;
}
