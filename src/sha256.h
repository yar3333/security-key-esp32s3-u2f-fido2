#pragma once

#include <stdint.h>

namespace u2f {

// SHA-256 (FIPS 180-4) with a streaming interface. Streaming is not a convenience here: the
// registration blob that gets signed is ~2.2 KB, it is generated in chunks straight into
// 64-byte HID reports, and RAM has no room for a second copy of it - so the hash has to run over
// the same bytes as they leave, which means init/update/final and nothing else.
struct Sha256Ctx {
  uint32_t state[8];
  uint64_t bitlen;
  uint8_t block[64];
  uint8_t buflen;  // bytes staged in block; always < 64 until the next update
};

void sha256_init(Sha256Ctx* ctx);
void sha256_update(Sha256Ctx* ctx, const uint8_t* data, uint16_t len);

// Writes 32 bytes and leaves the context unusable; re-init to reuse it.
void sha256_final(Sha256Ctx* ctx, uint8_t out[32]);

}  // namespace u2f
