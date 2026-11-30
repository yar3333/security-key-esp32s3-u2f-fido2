/*
 * SPDX-License-Identifier: MIT
 * SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
 *
 * Tests for src/credrandom.cpp - the per-credential secret CTAP 2.1 §12.5 hands out.
 *
 * There is no published test vector for this, and there cannot be: the construction is this device's
 * (root = HKDF over the device MAC key, then HMAC over a UV tag and the credential ID), so what is
 * worth checking is not "does it match someone else's answer" but the properties §12.5 and §12.4's
 * derivation rule actually depend on. Each check below is one of those properties, and the comment
 * says which claim it protects.
 *
 * The expected values are computed here by re-running the construction with the primitives called
 * out by hand - hkdf then hmac - rather than by copying the implementation. That catches a changed
 * tag, a swapped argument order or a wrong domain string, which are the ways this file breaks
 * quietly: every one of them produces a plausible 32 bytes and a credential that can never be
 * authenticated with again.
 *
 *   g++ -O1 -std=gnu++17 -Isrc test/host/credrandom_test.cpp src/credrandom.cpp src/hkdf.cpp \
 *       src/hmac.cpp src/sha256.cpp -o /tmp/credrandom_test && /tmp/credrandom_test
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "credrandom.h"
#include "hkdf.h"
#include "hmac.h"
#include "keyhandle.h"

static int failures = 0;
static int checks = 0;

static void expect_eq(const char* name, const uint8_t* a, const uint8_t* b, size_t n) {
  ++checks;
  if (memcmp(a, b, n) == 0) return;
  ++failures;
  printf("%s: FAIL\n  got  ", name);
  for (size_t i = 0; i < n; ++i) printf("%02x", a[i]);
  printf("\n  want ");
  for (size_t i = 0; i < n; ++i) printf("%02x", b[i]);
  printf("\n");
}

static void expect_ne(const char* name, const uint8_t* a, const uint8_t* b, size_t n) {
  ++checks;
  if (memcmp(a, b, n) != 0) return;
  ++failures;
  printf("%s: FAIL (the two buffers are equal, and must not be)\n", name);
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

// The construction spelled out with its primitives, so the test is not the implementation wearing a
// different hat.
static void reference(const u2f::keyhandle::Keys& keys, const uint8_t* cred_id, uint16_t len,
                      bool with_uv, uint8_t out[32], uint8_t* scratch) {
  uint8_t root[32];
  const char info[] = "hmac-secret";
  if (!u2f::hkdf::derive(nullptr, 0, keys.mac, sizeof(keys.mac),
                         reinterpret_cast<const uint8_t*>(info), sizeof(info) - 1, root, 32,
                         scratch)) {
    printf("reference derivation failed\n");
    ++failures;
    return;
  }
  const char* tag = with_uv ? "uv" : "nuv";
  const size_t tag_len = strlen(tag);
  uint8_t input[104];
  memcpy(input, tag, tag_len);
  memcpy(input + tag_len, cred_id, len);
  u2f::hmac::compute(root, 32, input, static_cast<uint16_t>(tag_len + len), out, scratch);
  memset(root, 0, sizeof(root));
}

int main(void) {
  uint8_t scratch[u2f::credrandom::kScratchBytes];
  uint8_t scratch2[u2f::credrandom::kScratchBytes];

  u2f::keyhandle::Keys keys;
  for (uint8_t i = 0; i < 16; ++i) {
    keys.wrap[i] = static_cast<uint8_t>(i);
    keys.mac[i] = static_cast<uint8_t>(0x40 + i);
  }

  uint8_t cred_id[u2f::keyhandle::kSize];
  for (uint8_t i = 0; i < u2f::keyhandle::kSize; ++i) cred_id[i] = static_cast<uint8_t>(i * 7 + 1);

  // `uv` and `nuv0` are the two baselines for the credential under test, and they are kept apart on
  // purpose. The first draft of this file reused one buffer for both and then compared a without-UV
  // derivation against the with-UV value, which failed two checks for a reason that had nothing to
  // do with the code - the shape of bug that makes a red suite look like a broken implementation.
  uint8_t uv[32], nuv0[32], got[32], want[32];

  // -------------------------------------------------------------------
  // The construction is what it says: HKDF over the MAC key, then HMAC over tag || credential ID.
  // -------------------------------------------------------------------
  {
    expect_true("derive with UV", u2f::credrandom::derive(keys, cred_id, sizeof(cred_id), true, uv,
                                                          scratch));
    reference(keys, cred_id, sizeof(cred_id), true, want, scratch2);
    expect_eq("with UV is HMAC(root, \"uv\" || credId)", uv, want, 32);

    expect_true("derive without UV", u2f::credrandom::derive(keys, cred_id, sizeof(cred_id), false,
                                                             nuv0, scratch));
    reference(keys, cred_id, sizeof(cred_id), false, want, scratch2);
    expect_eq("without UV is HMAC(root, \"nuv\" || credId)", nuv0, want, 32);
  }

  // -------------------------------------------------------------------
  // §12.5's two values must be two values. They come from one root, so this is the check that the
  // domain tags do their job; if they ever matched, CredRandomWithoutUV would be the secret handed
  // out to every caller that did not verify the user.
  // -------------------------------------------------------------------
  expect_ne("the UV states differ for one credential", uv, nuv0, 32);

  // -------------------------------------------------------------------
  // Scoped to the credential: a different credential ID must not reach the same secret, and the same
  // ID must reach it again. The second half is what makes derivation usable at all - GetAssertion
  // recomputes this on every call, and a derivation that drifted would be an extension that works
  // once.
  // -------------------------------------------------------------------
  {
    uint8_t other[u2f::keyhandle::kSize];
    memcpy(other, cred_id, sizeof(other));
    other[sizeof(other) - 1] ^= 0x01;
    expect_true("derive for a second credential",
                u2f::credrandom::derive(keys, other, sizeof(other), false, got, scratch));
    expect_ne("two credentials do not share a secret", nuv0, got, 32);

    expect_true("derive again for the first credential",
                u2f::credrandom::derive(keys, cred_id, sizeof(cred_id), false, got, scratch));
    expect_eq("and the same credential gets the same secret back", got, nuv0, 32);
  }

  // -------------------------------------------------------------------
  // Scoped to the device. Two boards have two MAC keys, and after authenticatorReset() the keys are
  // redrawn - which is §6.6's "invalidates all generated credentials" reaching the extension for
  // free. A one-bit change of key must not be a one-bit change of secret.
  // -------------------------------------------------------------------
  {
    u2f::keyhandle::Keys rotated = keys;
    rotated.mac[0] ^= 0x01;
    expect_true("derive under a rotated device key",
                u2f::credrandom::derive(rotated, cred_id, sizeof(cred_id), false, got, scratch));
    expect_ne("a rotated device key changes the secret", nuv0, got, 32);

    u2f::keyhandle::Keys wrap_only = keys;
    wrap_only.wrap[0] ^= 0x01;
    expect_true("derive with the wrap key changed only",
                u2f::credrandom::derive(wrap_only, cred_id, sizeof(cred_id), false, got, scratch));
    expect_eq("and the secret follows the MAC key alone", nuv0, got, 32);
  }

  // -------------------------------------------------------------------
  // §12.4's rule for a derived value, applied here: "the same value MUST NOT be plausibly derivable
  // via other means". The other means this device has is the handle's own MAC - same key, similar
  // input - so the root step must be what separates them. Both UV states are checked: the with-UV
  // one happened to differ from the raw MAC anyway in the first draft, which would have hidden a
  // collision on the without-UV side, and that is the one that matters.
  // -------------------------------------------------------------------
  {
    uint8_t plain[32];
    uint8_t hmac_scratch[u2f::hmac::kScratchBytes];
    expect_true("HMAC under the raw MAC key computes",
                u2f::hmac::compute(keys.mac, sizeof(keys.mac), cred_id, sizeof(cred_id), plain,
                                   hmac_scratch));
    expect_ne("the without-UV CredRandom is not that MAC", nuv0, plain, 32);
    expect_ne("and neither is the with-UV one", uv, plain, 32);
  }

  // -------------------------------------------------------------------
  // Refusals. §12.5 lets an authenticator that cannot find a CredRandom drop the extension, so a
  // false here is a defined outcome rather than a crash - but it must be a refusal and not a
  // zero-filled answer, which a caller could mistake for a real secret.
  // -------------------------------------------------------------------
  {
    uint8_t untouched[32];
    memset(untouched, 0xa5, sizeof(untouched));
    uint8_t out[32];
    memcpy(out, untouched, sizeof(out));
    expect_false("an empty credential ID is refused",
                 u2f::credrandom::derive(keys, cred_id, 0, false, out, scratch));
    expect_eq("and the output buffer was not written", out, untouched, 32);

    expect_false("a null credential ID is refused",
                 u2f::credrandom::derive(keys, nullptr, 32, false, out, scratch));

    // The buffer arithmetic in the header is a claim about the longest ID this accepts; one byte
    // past it must be an error rather than a heap-shaped surprise.
    uint8_t too_long[u2f::credrandom::kMaxCredIdBytes + 1];
    memset(too_long, 0x33, sizeof(too_long));
    expect_false("one byte past kMaxCredIdBytes is refused",
                 u2f::credrandom::derive(keys, too_long, sizeof(too_long), false, out, scratch));
    expect_eq("and again nothing was written", out, untouched, 32);
  }

  printf("credrandom_test: %d checks, %d failures\n", checks, failures);
  return failures ? 1 : 0;
}
