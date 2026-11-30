// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "cbor.h"

#include <string.h>

namespace u2f {
namespace cbor {

bool Writer::put(uint8_t b) {
  if (!ok_) return false;
  if (len_ >= cap_) {
    ok_ = false;
    return false;
  }
  buf_[len_++] = b;
  return true;
}

// The "as short as possible" rule of CTAP2 §8, applied to the head of any item: the argument goes
// inline when it fits in 5 bits, otherwise in the smallest of one, two or four following bytes.
// Encoding 300 as a four-byte argument would be valid CBOR but not canonical, and §8 says a
// decoder SHOULD reject that - so there is no way to ask for a wider head here.
bool Writer::head(uint8_t major, uint32_t argument) {
  if (argument < 24u) return put(uint8_t((major << 5) | argument));
  if (argument <= 0xFFu) {
    if (!put(uint8_t((major << 5) | 24u))) return false;
    return put(uint8_t(argument));
  }
  if (argument <= 0xFFFFu) {
    if (!put(uint8_t((major << 5) | 25u))) return false;
    if (!put(uint8_t(argument >> 8))) return false;
    return put(uint8_t(argument));
  }
  if (!put(uint8_t((major << 5) | 26u))) return false;
  if (!put(uint8_t(argument >> 24))) return false;
  if (!put(uint8_t(argument >> 16))) return false;
  if (!put(uint8_t(argument >> 8))) return false;
  return put(uint8_t(argument));
}

bool Writer::unsigned_int(uint32_t v) { return head(0, v); }

bool Writer::signed_int(int32_t v) {
  // -1 - n is the value major type 1 with argument n stands for, so the argument for v is
  // -1 - v. INT32_MIN would overflow that in 32 bits, and CTAP2 has no use for it.
  if (v >= 0) return head(0, static_cast<uint32_t>(v));
  if (v == INT32_MIN) {
    ok_ = false;
    return false;
  }
  return head(1, static_cast<uint32_t>(-1 - static_cast<int64_t>(v)));
}

bool Writer::boolean(bool v) { return put(v ? 0xF5u : 0xF4u); }

bool Writer::byte_string(const uint8_t* data, uint16_t len) {
  if (!head(2, len)) return false;
  for (uint16_t i = 0; i < len; i++) {
    if (!put(data[i])) return false;
  }
  return true;
}

bool Writer::text(const uint8_t* utf8, uint16_t len) {
  if (!head(3, len)) return false;
  for (uint16_t i = 0; i < len; i++) {
    if (!put(utf8[i])) return false;
  }
  return true;
}

bool Writer::text_string(const char* ascii) {
  return text(reinterpret_cast<const uint8_t*>(ascii),
              static_cast<uint16_t>(strlen(ascii)));
}

bool Writer::begin_array(uint16_t count) { return head(4, count); }

bool Writer::begin_map(uint16_t count) { return head(5, count); }

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

uint8_t Reader::peek_major() const {
  if (!ok_ || at_ >= len_) return kMajorNone;
  return static_cast<uint8_t>(buf_[at_] >> 5);
}

// One item head, with §8's "as small as possible" applied to the argument: an argument that would
// fit inline cannot use an extension byte, and a 64-bit argument does not occur in CTAP2 at all.
// Indefinite lengths (info 31) are the one form §8 forbids outright.
bool Reader::read_head(uint8_t* major, uint64_t* arg) {
  if (!ok_) return false;
  if (at_ >= len_) {
    fail();
    return false;
  }
  const uint8_t b = buf_[at_++];
  *major = static_cast<uint8_t>(b >> 5);
  const uint8_t info = static_cast<uint8_t>(b & 0x1Fu);
  if (info == 31u) {
    fail();
    return false;
  }
  if (info < 24u) {
    *arg = info;
    return true;
  }
  uint8_t extra;
  if (info == 24u) extra = 1;
  else if (info == 25u) extra = 2;
  else if (info == 26u) extra = 4;
  else {
    fail();
    return false;
  }
  if (static_cast<uint32_t>(at_) + extra > len_) {
    fail();
    return false;
  }
  uint64_t v = 0;
  for (uint8_t i = 0; i < extra; i++) v = (v << 8) | buf_[at_ + i];
  const uint64_t floor = (extra == 1u) ? 24u : (extra == 2u) ? 256u : 65536u;
  if (v < floor) {
    fail();
    return false;
  }
  at_ = static_cast<uint16_t>(at_ + extra);
  *arg = v;
  return true;
}

// Called once per completed item, with the offset its head started at. Two rules live here, and
// both are the reason the offset is needed rather than just the cursor.
bool Reader::account(uint16_t start) {
  if (!ok_) return false;
  if (depth_ == 0) return true;  // the top-level item is not inside a container
  Level& lv = levels_[depth_ - 1];
  if (lv.remaining == 0) {
    // More items than the container's head promised: the structure does not match itself.
    fail();
    return false;
  }
  if (lv.is_map && (lv.seen % 2) == 0) {
    // This item sits in a key position. §8's ordering is a byte-wise compare of the canonical
    // encoding, and equality is the duplicate key that §8 forbids outright - hence a strict
    // compare, not a >=.
    const uint16_t key_len = static_cast<uint16_t>(at_ - start);
    const uint8_t* key = buf_ + start;
    if (lv.seen != 0) {
      const uint16_t n = key_len < lv.prev_key_len ? key_len : lv.prev_key_len;
      const int cmp = memcmp(lv.prev_key, key, n);
      if (cmp > 0 || (cmp == 0 && lv.prev_key_len >= key_len)) {
        fail();
        return false;
      }
    }
    lv.prev_key = key;
    lv.prev_key_len = key_len;
  }
  lv.remaining--;
  lv.seen++;
  return true;
}

bool Reader::take_bytes(uint16_t start, uint64_t len) {
  if (static_cast<uint32_t>(at_) + len > len_) {
    fail();
    return false;
  }
  at_ = static_cast<uint16_t>(at_ + len);
  return account(start);
}

bool Reader::push_level(bool is_map, uint64_t count) {
  if (!ok_) return false;
  if (depth_ >= kMaxDepth || count > 0xFFFFu) {
    fail();
    return false;
  }
  Level& lv = levels_[depth_++];
  lv.is_map = is_map;
  // A map head counts key/value *pairs*, an array head counts items, and everything below this
  // counts items. So a map's budget is twice its declared count - getting that wrong makes a
  // four-entry parameter map run out after its second entry, which is the kind of bug that reads as
  // "the client sent something odd" and is really the decoder stopping early.
  lv.remaining = is_map ? static_cast<uint32_t>(count) * 2u : static_cast<uint32_t>(count);
  lv.seen = 0;
  lv.prev_key = nullptr;
  lv.prev_key_len = 0;
  return true;
}

bool Reader::unsigned_int(uint32_t* v) {
  const uint16_t start = at_;
  uint8_t major = 0;
  uint64_t arg = 0;
  if (!read_head(&major, &arg)) return false;
  if (major != kMajorUint) {
    type_error_ = true;
    fail();
    return false;
  }
  if (arg > 0xFFFFFFFFull) {
    fail();
    return false;
  }
  *v = static_cast<uint32_t>(arg);
  return account(start);
}

bool Reader::signed_int(int32_t* v) {
  const uint16_t start = at_;
  uint8_t major = 0;
  uint64_t arg = 0;
  if (!read_head(&major, &arg)) return false;
  if (major != kMajorUint && major != kMajorNegInt) {
    type_error_ = true;
    fail();
    return false;
  }
  if (arg > 0x7FFFFFFFull) {
    fail();
    return false;
  }
  *v = (major == kMajorUint) ? static_cast<int32_t>(arg)
                             : static_cast<int32_t>(-1 - static_cast<int64_t>(arg));
  return account(start);
}

bool Reader::boolean(bool* v) {
  const uint16_t start = at_;
  uint8_t major = 0;
  uint64_t arg = 0;
  if (!read_head(&major, &arg)) return false;
  if (major != 7 || (arg != 20u && arg != 21u)) {
    type_error_ = true;
    fail();
    return false;
  }
  *v = (arg == 21u);
  return account(start);
}

bool Reader::byte_string(const uint8_t** data, uint16_t* out_len) {
  const uint16_t start = at_;
  uint8_t major = 0;
  uint64_t arg = 0;
  if (!read_head(&major, &arg)) return false;
  if (major != kMajorBytes) {
    type_error_ = true;
    fail();
    return false;
  }
  if (arg > 0xFFFFu) {
    fail();
    return false;
  }
  *data = buf_ + at_;
  *out_len = static_cast<uint16_t>(arg);
  return take_bytes(start, arg);
}

bool Reader::text(const uint8_t** data, uint16_t* out_len) {
  const uint16_t start = at_;
  uint8_t major = 0;
  uint64_t arg = 0;
  if (!read_head(&major, &arg)) return false;
  if (major != kMajorText) {
    type_error_ = true;
    fail();
    return false;
  }
  if (arg > 0xFFFFu) {
    fail();
    return false;
  }
  *data = buf_ + at_;
  *out_len = static_cast<uint16_t>(arg);
  return take_bytes(start, arg);
}

bool Reader::begin_array(uint16_t* count) {
  const uint16_t start = at_;
  uint8_t major = 0;
  uint64_t arg = 0;
  if (!read_head(&major, &arg)) return false;
  if (major != kMajorArray) {
    type_error_ = true;
    fail();
    return false;
  }
  if (!account(start) || !push_level(false, arg)) return false;
  *count = static_cast<uint16_t>(arg);
  return true;
}

bool Reader::begin_map(uint16_t* count) {
  const uint16_t start = at_;
  uint8_t major = 0;
  uint64_t arg = 0;
  if (!read_head(&major, &arg)) return false;
  if (major != kMajorMap) {
    type_error_ = true;
    fail();
    return false;
  }
  if (!account(start) || !push_level(true, arg)) return false;
  *count = static_cast<uint16_t>(arg);
  return true;
}

bool Reader::end_container() {
  if (!ok_ || depth_ == 0 || levels_[depth_ - 1].remaining != 0) {
    fail();
    return false;
  }
  depth_--;
  return true;
}

bool Reader::skip() {
  if (!ok_) return false;
  const uint16_t start = at_;
  uint8_t major = 0;
  uint64_t arg = 0;
  if (!read_head(&major, &arg)) return false;
  switch (major) {
    case kMajorUint:
    case kMajorNegInt:
      return account(start);

    case kMajorBytes:
    case kMajorText:
      return take_bytes(start, arg);

    case kMajorArray:
    case kMajorMap: {
      if (!account(start) || !push_level(major == kMajorMap, arg)) return false;
      // On the item budget, not on the head's number: for a map that number is pairs.
      // Recursion, bounded by push_level refusing the fifth level - which is the same bound §8 puts
      // on the message, so a peer cannot use depth to get past it.
      while (levels_[depth_ - 1].remaining > 0) {
        if (!skip()) return false;
      }
      return end_container();
    }

    case 7:
      // Only false and true. Null, undefined and the float heads have no meaning anywhere in a
      // CTAP2 command parameter, and parsing them would mean deciding what to do with a value the
      // protocol cannot define.
      if (arg != 20u && arg != 21u) {
        fail();
        return false;
      }
      return account(start);

    default:
      // Major type 6: §8, "Tags as defined in Section 2.4 in [RFC8949] MUST NOT be present."
      fail();
      return false;
  }
}

}  // namespace cbor
}  // namespace u2f
