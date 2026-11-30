// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

// Stand-in for the Arduino core header, just enough for the ported U2FHID sources to
// compile on a host CPU (test/host/run_host_tests.sh puts this directory first on the
// include path). It exists because there is no ESP32-S3 board yet: the transport's framing,
// channel table and timeouts can be run against a scripted USB peer here, which is the only
// way to find out whether the ported logic actually behaves before hardware exists.
//
// This file is never part of a firmware build - src/ does not include it, and PlatformIO
// compiles src/ only.

#include <stdint.h>

// Virtual clock: implemented in fake_backend.cpp and advanced by the tests, so timeouts can
// be exercised in microseconds of wall time and with exact boundaries (500 ms exactly, not
// "slept about long enough").
uint32_t millis();
uint32_t micros();
void delay(uint32_t ms);

// The Arduino flash-string helper. On the ESP32 flash is mapped, so F() is already a plain
// expression there; here it is the identity.
#define F(x) (x)
