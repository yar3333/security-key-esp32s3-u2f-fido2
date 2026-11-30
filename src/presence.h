// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

namespace u2f {
namespace presence {

// User presence gate for REGISTER and AUTHENTICATE.
//
// This is a security boundary, not a convenience: a U2F key must not sign anything unless a human
// asked for it. Callers treat false as "refuse" and answer SW_CONDITIONS_NOT_SATISFIED.
//
// The module owns the polling rule only. Where the level comes from is the platform's business:
// the pin is a build choice (-DU2F_PRESENCE_GPIO; the bench runs it on 10 with a TTP223-B fed from
// 3V3, polarity measured here on 2026-11-17 rather than assumed - idle 0, touch 1, so the default
// active-high reading is the one this pad needs), and the observation arrives through a function
// pointer installed by src/main.cpp. That keeps the rule testable on a host and keeps "there is no
// way to observe a human" a state the firmware can be in honestly, instead of a #ifdef that quietly
// defaults to yes.

// Reports whether presence is being asserted *right now*. Level, not edge: the caller polls, and an
// edge flag set while micro-ecc is busy for seconds is missed exactly when presence is being waited
// for.
typedef bool (*Source)();

// Installed by src/main.cpp. With no source installed wait() returns false immediately - it does
// not burn the timeout polling nothing.
void set_source(Source source);
Source source();

namespace detail {
// Long enough to reject a glitch, short enough that a normal short press registers. Measured on
// this board's pad (2026-11-17): a short touch is a 54-227 ms high pulse, so even the shortest one
// observed clears 40 ms with 14 ms to spare.
constexpr uint16_t kStableMs = 40;
// Polling interval. delay() yields to the USB task, so finer polling costs nothing but wakeups.
constexpr uint16_t kPollMs = 10;
}  // namespace detail

// Generous default: the spec lets the token take its time and the host is blocked waiting for the
// response anyway (one transaction at a time). Kept under the transport's channel idle timeout.
constexpr uint16_t kDefaultTimeoutMs = 10000;

// How long a command waits at this gate before refusing. One definition for both callers - the U2F
// layer and the CTAP2 credential commands - because the two must refuse at the same moment, and a
// second copy of the macro would drift the first time one of them is retuned.
//
// Overridable at compile time for one reason: the host suite builds with
// U2F_PRESENCE_TIMEOUT_MS=1000, because a refused gate otherwise waits out the whole 10 s and in
// the second build's 3 s channel idle window that would expire the channel between two unrelated
// cases. Nothing branches on the value, and the shipping build gets 10000.
#ifndef U2F_PRESENCE_TIMEOUT_MS
#define U2F_PRESENCE_TIMEOUT_MS 10000
#endif
constexpr uint16_t kTimeoutMs = U2F_PRESENCE_TIMEOUT_MS;

// Optional per-iteration hook, called from the poll loop while the gate is still waiting. It
// returns true to give the wait up.
//
// This exists because the wait blocks for up to kDefaultTimeoutMs and the host is not willing to
// sit there silently: CTAP 2.1 §11.2.9.1.7 wants CTAPHID_KEEPALIVE at least every 100 ms, and
// §11.2.9.1.5 wants a CTAPHID_CANCEL from the host to stop the wait. Both are transport concerns,
// so the command layer passes transport::pump_active_transaction() in and this module stays a leaf
// that knows nothing about USB.
typedef bool (*AbortHook)();

// Blocks until the source has read true continuously for detail::kStableMs, the timeout expires,
// or `abort` returns true. Returns false on timeout and on cancel, and false immediately when no
// source is installed.
bool wait(uint16_t timeout_ms = kDefaultTimeoutMs, AbortHook abort = nullptr);

// What the last wait() actually observed. "The button was never read" and "the button was read but
// not held long enough" look identical from the host side and these two counters separate them.
struct Diagnostics {
  uint16_t iterations;    // passes of the poll loop
  uint16_t high_samples;  // how many of those read presence
  bool touched;           // false after a full timeout means the gate refused
  bool cancelled;         // the host sent CTAPHID_CANCEL, which is not the same refusal
};

// Written by wait(); read it immediately after the call returns.
extern Diagnostics diagnostics;

}  // namespace presence
}  // namespace u2f
