// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "entropy.h"

// Two implementations behind one interface, chosen by the platform rather than by a test seam:
// on the board the bytes have to come from the SoC, and on a host there is no SoC to ask.
#if defined(ARDUINO_ARCH_ESP32)

#include "esp_random.h"  // esp_random(), IDF >= 5 moved it out of esp_system.h

namespace u2f {
namespace entropy {

int fill(uint8_t* dest, unsigned size) {
  // esp_random() hands out 32 bits per call from the hardware RNG. The tail is taken from a whole
  // word and truncated rather than from a partial read, because the API has no shorter form.
  unsigned written = 0;
  while (written < size) {
    const uint32_t word = esp_random();
    for (unsigned b = 0; b < sizeof(word) && written < size; ++b) {
      dest[written++] = static_cast<uint8_t>(word >> (8 * b));
    }
  }
  return 1;
}

}  // namespace entropy
}  // namespace u2f

#else  // host build of the crypto layers (test/host/run_host_tests.sh)

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

namespace u2f {
namespace entropy {

int fill(uint8_t* dest, unsigned size) {
  const int fd = open("/dev/urandom", O_RDONLY);
  if (fd < 0) return 0;
  unsigned written = 0;
  while (written < size) {
    const ssize_t n = read(fd, dest + written, size - written);
    if (n <= 0) {
      close(fd);
      // Nothing usable came back: fail rather than hand micro-ecc a partially filled buffer,
      // which is the same rule the board follows - a failed generation beats a weak key.
      memset(dest, 0, size);
      return 0;
    }
    written += static_cast<unsigned>(n);
  }
  close(fd);
  return 1;
}

}  // namespace entropy
}  // namespace u2f

#endif
