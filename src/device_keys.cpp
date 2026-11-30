// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "device_keys.h"

#include <string.h>

#include "device_secret.h"
#include "entropy.h"
#include "hkdf.h"
#include "keystore.h"

namespace u2f {
namespace device_keys {
namespace {

// Cached after the first successful derivation. The alternative - deriving on every command - is not
// a flash read any more, but it is still an HMAC peripheral transaction per REGISTER, and the keys
// sit in RAM for the duration of either command regardless.
keyhandle::Keys g_keys;
bool g_loaded = false;

static_assert(sizeof(keyhandle::Keys) == 32,
              "device_keys fills the struct as one 32-byte blob; a layout change must not be silent");

// Domain tags, one per half: each key is tied to what it is for, so a later use of the same device
// secret under a different label cannot produce a key that is also this one. Both are inside
// hkdf::kMaxInfoBytes, and changing either changes every key handle on the board, so they carry the
// version the domain string in device_secret_esp.cpp carries.
constexpr char kWrapInfo[] = "security_key-esp/wrap/v1";
constexpr char kMacInfo[] = "security_key-esp/mac/v1";
constexpr char kPinHashInfo[] = "security_key-esp/pinh/v1";

// Cached with the pair, from the same pass: the PIN record is checked on every getPinToken, and a
// second derivation path would be a second place that has to know about the epoch.
uint8_t g_pin_key[16];
bool g_pin_key_loaded = false;

// The device secret is the HMAC's input, the epoch is its salt - RFC 5869's own split between "the
// key material" and "a value that binds the output to a context, and can be changed".
//
// Which one is which is the whole design in one line. The secret cannot be read off the flash and
// cannot be changed at all; the epoch is a plain NVS record that authenticatorReset erases. Drop the
// salt and a reset would leave every wrapped U2F handle valid after the promise that it invalidated
// them - §6.6 - because the thing that made them valid is burned into silicon and survives.
bool deriveHalf(const uint8_t secret[device_secret::kLen], const uint8_t epoch[16],
                const char* info, uint8_t out[16]) {
  uint8_t scratch[hkdf::kScratchBytes];
  return hkdf::derive(epoch, 16, secret, device_secret::kLen,
                      reinterpret_cast<const uint8_t*>(info),
                      static_cast<uint16_t>(strlen(info)), out, 16, scratch);
}

}  // namespace

bool ensure(keyhandle::Keys* out) {
  if (g_loaded) {
    *out = g_keys;
    return true;
  }

  // The chip first, the store second: a board with nothing to derive from must not leave an epoch
  // behind, or it would look like a device that had run a REGISTER and lost its key.
  uint8_t secret[device_secret::kLen];
  if (!device_secret::load(secret)) return false;

  uint8_t epoch[16];
  if (!keystore::load_epoch(epoch)) {
    if (entropy::fill(epoch, sizeof(epoch)) != 1) {
      memset(secret, 0, sizeof(secret));
      return false;
    }
    if (!keystore::store_epoch(epoch)) {
      memset(secret, 0, sizeof(secret));
      memset(epoch, 0, sizeof(epoch));
      return false;
    }
  }

  const bool ok = deriveHalf(secret, epoch, kWrapInfo, g_keys.wrap) &&
                  deriveHalf(secret, epoch, kMacInfo, g_keys.mac) &&
                  deriveHalf(secret, epoch, kPinHashInfo, g_pin_key);
  memset(secret, 0, sizeof(secret));
  memset(epoch, 0, sizeof(epoch));
  if (!ok) {
    memset(&g_keys, 0, sizeof(g_keys));
    memset(g_pin_key, 0, sizeof(g_pin_key));
    return false;
  }

  g_loaded = true;
  g_pin_key_loaded = true;
  *out = g_keys;
  return true;
}

bool pinHashKey(uint8_t out[16]) {
  if (!g_pin_key_loaded) {
    keyhandle::Keys pair;
    if (!ensure(&pair)) return false;
  }
  memcpy(out, g_pin_key, sizeof(g_pin_key));
  return true;
}

bool migrateLegacyStore() {
  if (!keystore::legacy_pair_present()) return true;
  return keystore::erase_all();
}

void forget() {
  g_loaded = false;
  g_pin_key_loaded = false;
  memset(&g_keys, 0, sizeof(g_keys));
  memset(g_pin_key, 0, sizeof(g_pin_key));
}

}  // namespace device_keys
}  // namespace u2f
