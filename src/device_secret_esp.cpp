// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "device_secret.h"

#include <string.h>

#include "esp32s3/rom/efuse.h"
#include "esp32s3/rom/hmac.h"

namespace u2f {
namespace device_secret {
namespace {

// Which block, and what it has to be marked as before it is used.
//
// BLOCK_KEY0 is the first of the six key blocks espefuse reports as free on the bench board
// (the project journal, the eFuse read of 2026-11-19: KEY_PURPOSE_0..5 all USER, all six blocks zero).
// HMAC_UP is the one purpose whose calculation returns its result *to software* - the downstream
// purposes feed a hardware module and leave the value unreachable, which would be useless here
// because the whole point is to hand a key to AES and HMAC in src/keyhandle.cpp.
constexpr ets_efuse_block_t kBlock = ETS_EFUSE_BLOCK_KEY0;
constexpr ets_efuse_purpose_t kPurpose = ETS_EFUSE_KEY_PURPOSE_HMAC_UP;

// Domain string. It is not a secret and not a password - it is what keeps this derivation from being
// the same 32 bytes as any other HMAC the same chip's key block ever produces, including one added by
// a later milestone. Changing it changes every key handle on the board, so it carries a version.
constexpr char kDomain[] = "security_key-esp/device-secret/v1";

}  // namespace

bool load(uint8_t out[kLen]) {
  // Copy the physical fuses into the read registers first. The ROM bootloader does this at reset, so
  // in the normal path this is a no-op; it is here because the purpose check below reads those
  // registers, and a check against stale ones is a check that passed for the wrong reason.
  if (ets_efuse_read() != 0) {
    memset(out, 0, kLen);
    return false;
  }

  // The refusal this header promises. An unburned block reads as USER with zero data, and the HMAC
  // peripheral would happily compute over zeros - a valid-looking result, identical on every board
  // that was never burned. Checking the purpose rather than the data is what catches that: the burn
  // sets data and purpose together, so a block that is not marked HMAC_UP is a block this firmware
  // must not use no matter what is in it.
  if (ets_efuse_get_key_purpose(kBlock) != kPurpose) {
    memset(out, 0, kLen);
    return false;
  }

  ets_hmac_enable();
  const int rc = ets_hmac_calculate_message(kBlock, kDomain, sizeof(kDomain) - 1, out);
  ets_hmac_disable();

  if (rc != 0) {
    memset(out, 0, kLen);
    return false;
  }
  return true;
}

#ifdef U2F_DEVICE_SECRET_PROBE
bool probe(int* rc_out, uint8_t digest_out[kLen]) {
  if (ets_efuse_read() != 0) {
    if (rc_out) *rc_out = -1;
    memset(digest_out, 0, kLen);
    return false;
  }

  // Twice, deliberately. A single 0 would only prove the entry point returned; the same digest from
  // two calls proves the peripheral actually keyed a calculation rather than handing back whatever
  // was left in the result registers.
  ets_hmac_enable();
  const int first = ets_hmac_calculate_message(kBlock, kDomain, sizeof(kDomain) - 1, digest_out);
  uint8_t again[kLen];
  const int second = ets_hmac_calculate_message(kBlock, kDomain, sizeof(kDomain) - 1, again);
  ets_hmac_disable();

  if (rc_out) *rc_out = first;
  const bool stable = (first == 0) && (second == 0) && (memcmp(digest_out, again, kLen) == 0);
  if (!stable) memset(digest_out, 0, kLen);
  return stable;
}

int probe_purpose() { return static_cast<int>(ets_efuse_get_key_purpose(kBlock)); }
#endif  // U2F_DEVICE_SECRET_PROBE

}  // namespace device_secret
}  // namespace u2f
