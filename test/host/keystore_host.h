// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

// Test controls over the RAM-backed side of src/keystore.h (keystore_host.cpp).
//
// The production interface has no reset or fault hook, and adding one to it for the tests would
// mean the shipping firmware carries a way to wipe the device keys. So the controls live here, on
// the host implementation, and the code under test cannot see them.
namespace fake_keystore {

// Back to "nothing stored", i.e. a freshly flashed board.
void reset();

// Makes the next store_keys()/store_counter() call return false, once. Used to drive the paths
// where the device cannot persist - a counter that would roll back must refuse to sign, and that
// branch is otherwise unreachable in a test.
void failNextStore(bool fail);

// How many store calls have been made, so a test can say "nothing was written" instead of
// inferring it from the absence of a crash.
uint32_t storeCalls();

// Stands up a store as it was before 2026-11-19: a device-key pair sitting in the store next to the
// records it protects. Nothing in the firmware can create that state any more, so this is the only
// way to reach the migration branch in device_keys::ensure(). It is staging, not a write, and does
// not move storeCalls().
void plantLegacyPair();

// Stands up the PIN record as it was before 2026-11-20: the bare LEFT(SHA-256(pin), 16), sixteen
// bytes long, which is the length pin::migrateLegacyRecord() has to recognise and re-key. Staging
// again, so it does not move storeCalls().
void plantLegacyPinRecord(const uint8_t pin_hash[16], uint8_t retries);

}  // namespace fake_keystore
