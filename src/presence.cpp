// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "presence.h"

#include <Arduino.h>  // millis(), delay()

namespace u2f {
namespace presence {
namespace {

Source g_source = nullptr;

}  // namespace

Diagnostics diagnostics;

void set_source(Source source) { g_source = source; }

Source source() { return g_source; }

bool wait(uint16_t timeout_ms, AbortHook abort) {
  diagnostics = Diagnostics{};

  Source src = g_source;
  if (src == nullptr) return false;

  const uint32_t started_ms = millis();
  bool in_streak = false;
  uint32_t streak_started_ms = 0;

  for (;;) {
    if (millis() - started_ms >= timeout_ms) return false;
    diagnostics.iterations++;

    // Before the next read of the pad, not after: the hook is what carries KEEPALIVE to the host
    // and picks up its CANCEL, so checking it last would delay both by one more poll interval and
    // would let a cancelled wait keep the pad busy until the timeout.
    if (abort != nullptr && abort()) {
      diagnostics.cancelled = true;
      return false;
    }

    if (src()) {
      diagnostics.high_samples++;
      if (!in_streak) {
        in_streak = true;
        streak_started_ms = millis();
      } else if (millis() - streak_started_ms >= detail::kStableMs) {
        diagnostics.touched = true;
        return true;
      }
    } else {
      in_streak = false;
    }

    // On the board this yields to the USB task, which is what lets the host's next report arrive
    // while the gate is waiting; in the host tests it is what advances the virtual clock, so a
    // timeout is reachable at all.
    delay(detail::kPollMs);
  }
}

}  // namespace presence
}  // namespace u2f
