#include "hmac.h"

#include <string.h>

namespace u2f {
namespace hmac {

bool compute(const uint8_t* key, uint8_t key_len, const uint8_t* data, uint16_t len,
             uint8_t out[32], uint8_t* scratch) {
  if (key_len > kBlockSize) {
    return false;
  }

  Sha256Ctx* ctx = reinterpret_cast<Sha256Ctx*>(scratch);
  uint8_t* pad = scratch + sizeof(Sha256Ctx);

  // Key block: the key then zeros, the form RFC 2104 pads to.
  memset(pad, 0, kBlockSize);
  memcpy(pad, key, key_len);

  // Inner: H((K xor ipad) || data)
  uint8_t inner[32];
  for (uint8_t i = 0; i < kBlockSize; ++i) pad[i] ^= 0x36;
  sha256_init(ctx);
  sha256_update(ctx, pad, kBlockSize);
  sha256_update(ctx, data, len);
  sha256_final(ctx, inner);

  // Outer: H((K xor opad) || inner). The pad block still holds K xor ipad, so xor with ipad to get
  // K back and then with opad - one buffer instead of keeping a second copy of the key.
  for (uint8_t i = 0; i < kBlockSize; ++i) pad[i] ^= 0x36 ^ 0x5c;
  sha256_init(ctx);
  sha256_update(ctx, pad, kBlockSize);
  sha256_update(ctx, inner, sizeof(inner));
  sha256_final(ctx, out);

  return true;
}

}  // namespace hmac
}  // namespace u2f
