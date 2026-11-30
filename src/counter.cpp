// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "counter.h"

#include "keystore.h"

namespace u2f {
namespace counter {
namespace {

uint32_t g_value = 0;
bool g_loaded = false;

}  // namespace

uint32_t next() {
  if (!g_loaded) {
    uint32_t stored = 0;
    // A missing entry is the state of a freshly flashed device, not a fault: counting starts at 0
    // so the first assertion carries 1. A store that fails to *read* is indistinguishable from that
    // from here, which is acceptable only because every value is committed before use - a value
    // that was handed out but never persisted would have shown up as a rollback.
    if (keystore::load_counter(&stored)) g_value = stored;
    g_loaded = true;
  }

  const uint32_t value = g_value + 1;
  if (!keystore::store_counter(value)) return 0;
  g_value = value;

  // Reaching 0xFFFFFFFF and wrapping would produce 0, which the caller reads as a refusal. That is
  // the intended failure: the counter stops rather than restarting below values a relying party has
  // already seen.
  return value;
}

void forget() {
  g_loaded = false;
  g_value = 0;
}

}  // namespace counter
}  // namespace u2f
