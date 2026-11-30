// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "../../src/device_secret.h"

#include <string.h>

namespace {

// A fixed secret, so every key handle in the host suite is reproducible. This is a test fixture and
// not a key: it is in the repository, and nothing on a real board is derived from it.
constexpr uint8_t kTestSecret[u2f::device_secret::kLen] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};

bool g_unavailable = false;
uint32_t g_calls = 0;

}  // namespace

namespace fake_secret {

void reset() {
  g_unavailable = false;
  g_calls = 0;
}

void setUnavailable(bool unavailable) { g_unavailable = unavailable; }

uint32_t calls() { return g_calls; }

}  // namespace fake_secret

namespace u2f {
namespace device_secret {

bool load(uint8_t out[kLen]) {
  g_calls++;
  if (g_unavailable) return false;
  memcpy(out, kTestSecret, kLen);
  return true;
}

}  // namespace device_secret
}  // namespace u2f
