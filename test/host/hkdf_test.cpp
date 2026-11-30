/*
 * SPDX-License-Identifier: MIT
 * SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
 *
 * Known-answer tests for src/hkdf.cpp against RFC 5869 Appendix A.
 *
 * HKDF is the primitive the next two rungs of this project lean on: PIN/UV Auth Protocol Two derives
 * its session key with it, and the secret-derivation question in the project journal is a question about
 * what to feed it. A wrong expand is not a crash - it is two parties computing different keys and
 * each blaming the other, which is the failure mode this suite exists to remove before the board.
 *
 * Which vectors are here and which are not, deliberately:
 *   - A.1 and A.3 (the SHA-256 cases) run in full.
 *   - A.2 does NOT, and cannot: its salt is 80 bytes, and hmac::compute refuses a key longer than
 *     its 64-byte block rather than hashing it down. That limit is documented in hkdf.h, so this
 *     file checks the refusal with the RFC's own 80-byte salt instead of quietly dropping the case.
 *   - A.4 through A.7 are SHA-1 vectors; this project has no SHA-1 and no caller for one.
 *
 * Expected values were copied out of the downloaded RFC text (rfc-editor.org/rfc/rfc5869.txt) and
 * then re-derived with an independent implementation - Python's stdlib hmac/hashlib, HKDF written
 * from the RFC's own equations - which agreed with the RFC on all three. The cross-check is not
 * ceremony: the value this file's author remembered for A.2's PRK was wrong in its second half.
 *
 *   g++ -O1 -std=gnu++17 -Isrc test/host/hkdf_test.cpp src/hkdf.cpp src/hmac.cpp src/sha256.cpp \
 *       -o /tmp/hkdf_test && /tmp/hkdf_test
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "hkdf.h"

static int failures = 0;
static int checks = 0;

static void hex_to(const char* hex, uint8_t* out, uint8_t n) {
  for (uint8_t i = 0; i < n; ++i) {
    unsigned v = 0;
    sscanf(hex + 2 * i, "%2x", &v);
    out[i] = static_cast<uint8_t>(v);
  }
}

static void expect(const char* name, const uint8_t* got, const uint8_t* want, size_t n) {
  ++checks;
  if (memcmp(got, want, n) == 0) return;
  ++failures;
  printf("%s: FAIL\n  got  ", name);
  for (size_t i = 0; i < n; ++i) printf("%02x", got[i]);
  printf("\n  want ");
  for (size_t i = 0; i < n; ++i) printf("%02x", want[i]);
  printf("\n");
}

static void expect_true(const char* name, bool got) {
  ++checks;
  if (got) return;
  ++failures;
  printf("%s: FAIL (expected true)\n", name);
}

static void expect_false(const char* name, bool got) {
  ++checks;
  if (!got) return;
  ++failures;
  printf("%s: FAIL (expected false)\n", name);
}

int main(void) {
  uint8_t scratch[u2f::hkdf::kScratchBytes];

  // -------------------------------------------------------------------
  // A.1 - basic test case with SHA-256. L = 42, so the output crosses the block boundary and the
  // tail comes from T(2), which is where an off-by-one in the loop or in the counter byte shows up.
  // -------------------------------------------------------------------
  {
    uint8_t ikm[22], salt[13], info[10], prk[32], want_prk[32], okm[42], want_okm[42];
    hex_to("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ikm, sizeof(ikm));
    hex_to("000102030405060708090a0b0c", salt, sizeof(salt));
    hex_to("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info));
    hex_to("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", want_prk, 32);
    hex_to("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
           "34007208d5b887185865", want_okm, 42);

    expect_true("A.1 extract", u2f::hkdf::extract(salt, sizeof(salt), ikm, sizeof(ikm), prk,
                                                  scratch));
    expect("A.1 PRK", prk, want_prk, 32);

    expect_true("A.1 expand", u2f::hkdf::expand(prk, info, sizeof(info), okm, 42, scratch));
    expect("A.1 OKM", okm, want_okm, 42);

    // The one-call form must not be a second implementation that can drift from the two steps.
    uint8_t via_derive[42];
    expect_true("A.1 derive", u2f::hkdf::derive(salt, sizeof(salt), ikm, sizeof(ikm), info,
                                                sizeof(info), via_derive, 42, scratch));
    expect("A.1 derive agrees with extract then expand", via_derive, want_okm, 42);

    // §2.3: OKM is the FIRST L octets of T. Asking for less must prefix the longer answer, not
    // re-derive something else.
    uint8_t first16[16];
    expect_true("A.1 expand 16", u2f::hkdf::expand(prk, info, sizeof(info), first16, 16, scratch));
    expect("A.1 a shorter L is a prefix, not a new key", first16, want_okm, 16);
  }

  // -------------------------------------------------------------------
  // A.3 - SHA-256 with zero-length salt and info. Two things ride on this case: the empty-info loop
  // (T(n) = HMAC(PRK, T(n-1) || n), no bytes between), and the §2.2 default. HMAC pads its key with
  // zeros to the block, so an absent salt and a salt of HashLen zeros are the same key - which is
  // why the RFC can define the default that way, and why both spellings must agree here.
  // -------------------------------------------------------------------
  {
    uint8_t ikm[22], prk[32], prk_default[32], want_prk[32], okm[42], want_okm[42];
    hex_to("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", ikm, sizeof(ikm));
    hex_to("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04", want_prk, 32);
    hex_to("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
           "9d201395faa4b61a96c8", want_okm, 42);

    uint8_t no_bytes = 0;
    expect_true("A.3 extract with a zero-length salt",
                u2f::hkdf::extract(&no_bytes, 0, ikm, sizeof(ikm), prk, scratch));
    expect("A.3 PRK", prk, want_prk, 32);

    expect_true("A.3 extract with the salt omitted",
                u2f::hkdf::extract(nullptr, 0, ikm, sizeof(ikm), prk_default, scratch));
    expect("A.3 omitting the salt is HashLen zeros (§2.2)", prk_default, want_prk, 32);

    expect_true("A.3 expand with empty info", u2f::hkdf::expand(prk, nullptr, 0, okm, 42, scratch));
    expect("A.3 OKM", okm, want_okm, 42);
  }

  // -------------------------------------------------------------------
  // A.2 - the case this implementation refuses, checked as a refusal.
  //
  // Its salt is 80 bytes. hkdf::extract passes hmac's own limit on rather than working around it,
  // and the limit is real: without the check in extract(), a uint16_t salt length would be narrowed
  // to uint8_t on the way into hmac::compute, so a 256-byte salt would arrive as no salt at all and
  // produce a PRK that looks fine. Both halves are asserted.
  // -------------------------------------------------------------------
  {
    uint8_t ikm[80], salt[80], info[80], prk[32], okm[82];
    memset(prk, 0, sizeof(prk));
    for (uint8_t i = 0; i < 80; ++i) {
      ikm[i] = i;
      salt[i] = static_cast<uint8_t>(96 + i);
      info[i] = static_cast<uint8_t>(176 + i);
    }

    expect_false("A.2 an 80-byte salt is refused, not truncated",
                 u2f::hkdf::extract(salt, sizeof(salt), ikm, sizeof(ikm), prk, scratch));
    expect_false("A.2 an 80-byte info is refused, not truncated",
                 u2f::hkdf::expand(prk, info, sizeof(info), okm, 82, scratch));

    // The narrowing case specifically: 256 is zero in a uint8_t, and must still be an error.
    expect_false("A.2 a 256-byte salt is an error, not an empty one",
                 u2f::hkdf::extract(salt, 256, ikm, sizeof(ikm), prk, scratch));
  }

  // -------------------------------------------------------------------
  // Boundary behaviour of the two length limits, so that a future change to either constant has to
  // pass through a test that says which one moved.
  // -------------------------------------------------------------------
  {
    uint8_t prk[32];
    memset(prk, 0x42, sizeof(prk));
    uint8_t info[u2f::hkdf::kMaxInfoBytes];
    memset(info, 0x5a, sizeof(info));
    uint8_t out[u2f::hkdf::kHashLen];

    expect_true("expand takes info of exactly kMaxInfoBytes",
                u2f::hkdf::expand(prk, info, sizeof(info), out, sizeof(out), scratch));
    expect_false("expand refuses one byte more",
                 u2f::hkdf::expand(prk, info, sizeof(info) + 1, out, sizeof(out), scratch));

    expect_false("expand refuses L = 0", u2f::hkdf::expand(prk, nullptr, 0, out, 0, scratch));
    expect_false("expand refuses L above the RFC's 255 * HashLen",
                 u2f::hkdf::expand(prk, nullptr, 0, out, u2f::hkdf::kMaxOutputBytes + 1, scratch));
    expect_false("extract refuses an empty IKM",
                 u2f::hkdf::extract(nullptr, 0, nullptr, 0, prk, scratch));
  }

  printf("hkdf_test: %d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
