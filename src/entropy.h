// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

namespace u2f {
namespace entropy {

// Source for uECC_set_rng(): signature-compatible with uECC_RNG_Function so it can be handed to
// micro-ecc directly. Returns 1 on success; micro-ecc aborts key generation on anything else.
//
// Carried over from the ATmega32u4 build of this key, with the diagnostics left behind.
// There the source was the noise of a floating ADC pin: it could genuinely be dead, and a dead
// source looks exactly like a slow signature, so the header counted calls and failures. Here the
// bytes come from the SoC's hardware RNG (esp_random()), which exposes no failure to count - it is
// either wired up or the build does not run at all - so two always-zero counters would be a
// statistic about nothing.
int fill(uint8_t* dest, unsigned size);

}  // namespace entropy
}  // namespace u2f
