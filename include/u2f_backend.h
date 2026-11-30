// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

// The one platform seam of the U2FHID transport. Everything above this header is about
// bytes: framing, channels, timeouts, APDU lengths. Everything below it is a board.
//
// On ESP32-S3 it is implemented by src/u2f_backend_esp32.cpp (TinyUSB HID via the core's
// USBHID). test/host/ implements it with a scripted queue, which is what lets the transport,
// the APDU layer and the CTAP2 commands be tested on a host CPU at all.
namespace u2f {
namespace backend {

// Copies the oldest waiting OUT report (64 bytes) into `report`.
// Returns the number of bytes copied, or 0 when nothing is waiting. A short report is
// reported as its real length so the transport can drop it as non-conforming; a
// zero-length report is reported as 0, which the transport reads as "nothing waiting" -
// a known blind spot, documented where the frame is consumed in service_incoming().
int readFrame(uint8_t* report);

// Hands one whole 64-byte IN report to the USB stack. Returns false if it could not be
// delivered (no bus, endpoint not ready, timeout).
bool writeFrame(const uint8_t* report);

// Physical indicator for U2FHID_WINK - the LED, not the timing. The transport owns the
// blink pattern and calls this to move the lamp.
//
// On this board the only led is the WS2812 on GPIO48 (per the DevKitC-1 schematic, not
// yet measured - there is no board). Driving it needs RMT/NeoPixel, which is why this is a
// no-op for now and why kSupportsWink is false: advertising WINK while nothing blinks
// would be a half-promise. Flipping kSupportsWink to true requires implementing this
// against real hardware first.
void winkLed(bool on);

}  // namespace backend
}  // namespace u2f
