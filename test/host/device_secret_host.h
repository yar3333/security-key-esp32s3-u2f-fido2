// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

// Test controls over the RAM-backed side of src/device_secret.h (device_secret_host.cpp).
//
// Same reason fake_keystore exists: the production interface must not carry a switch that turns the
// device key off, so the switch lives on the host implementation where the firmware cannot see it.
namespace fake_secret {

// Back to the default: a board whose key block was burned.
void reset();

// Models the unburned board - load() answers false from here on, until this is set back to false.
// This is the only way to reach the branch where the device has no key material at all, which is the
// branch that has to refuse REGISTER instead of deriving something from nothing.
void setUnavailable(bool unavailable);

// How many times load() has been called. The board's side is not free - it walks the eFuse read
// registers and the HMAC peripheral - so the caller is expected to cache, and a counter is how a
// test says "it cached" rather than noticing a slow test.
uint32_t calls();

}  // namespace fake_secret
