// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdbool.h>

// Registers the FIDO U2F HID interface and starts the TinyUSB device stack, which is what
// src/u2f_backend_esp32.cpp implements the platform seam (include/u2f_backend.h) on top of.
//
// Returns false if the USB device stack could not start, so the caller can say so out loud
// instead of running a key that has no bus. Nothing else in the firmware needs to know about
// USB: after this call the transport just reads and writes 64-byte reports.
//
// The caller guards the call with #if !ARDUINO_USB_MODE - with the hardware
// CDC/USB-Serial-JTAG stack selected there is no TinyUSB device to talk to (see
// src/u2f_backend_esp32.cpp and the project journal).
bool u2fBackendBegin();
