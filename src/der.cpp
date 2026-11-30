#include "der.h"

#include <string.h>

namespace u2f {
namespace der {
namespace {

// Writes one INTEGER for the 32-byte big-endian value at `value`, returning its encoded length or 0
// if there was no room. DER wants the minimal form: strip leading zero bytes, then re-add a single
// zero byte when the top bit of the first remaining byte is set, because a DER INTEGER is signed and
// would otherwise read as a negative number.
uint8_t encode_integer(const uint8_t value[32], uint8_t* out, uint8_t cap) {
  uint8_t skip = 0;
  while (skip < 31 && value[skip] == 0) {
    ++skip;
  }
  const uint8_t significant = static_cast<uint8_t>(32 - skip);
  const bool pad = (value[skip] & 0x80) != 0;
  const uint8_t len = static_cast<uint8_t>(significant + (pad ? 1 : 0));

  if (static_cast<uint16_t>(cap) < static_cast<uint16_t>(len) + 2) {
    return 0;
  }

  out[0] = 0x02;  // INTEGER
  out[1] = len;
  uint8_t pos = 2;
  if (pad) {
    out[pos++] = 0x00;
  }
  memcpy(out + pos, value + skip, significant);
  return static_cast<uint8_t>(pos + significant);
}

}  // namespace

uint8_t encode_signature(const uint8_t raw[64], uint8_t* out, uint8_t cap) {
  if (cap < 2) {
    return 0;
  }
  // A zero r or s is not a usable signature; refusing here is better than emitting something a
  // relying party will reject for a reason it cannot name.
  bool r_zero = true;
  bool s_zero = true;
  for (uint8_t i = 0; i < 32; ++i) {
    if (raw[i] != 0) r_zero = false;
    if (raw[32 + i] != 0) s_zero = false;
  }
  if (r_zero || s_zero) {
    return 0;
  }

  const uint8_t r_len = encode_integer(raw, out + 2, static_cast<uint8_t>(cap - 2));
  if (r_len == 0) {
    return 0;
  }
  const uint8_t s_len = encode_integer(raw + 32, out + 2 + r_len,
                                       static_cast<uint8_t>(cap - 2 - r_len));
  if (s_len == 0) {
    return 0;
  }

  const uint8_t content = static_cast<uint8_t>(r_len + s_len);
  out[0] = 0x30;  // SEQUENCE
  out[1] = content;
  return static_cast<uint8_t>(content + 2);
}

}  // namespace der
}  // namespace u2f
