// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

// The CTAP2 canonical CBOR encoding form, both directions: Writer builds the responses this device
// sends, Reader takes apart the requests it receives.
//
// CTAP 2.1 §8: "All encoders MUST serialize CBOR in the CTAP2 canonical CBOR encoding form without
// duplicate map keys." The rules that constrain this file, quoted from that section:
//
//   * integers and the lengths of major types 2-5 MUST be encoded as small as possible
//     (0..23 inline, 24..255 in one following byte, 256..65535 in two, 65536..4294967295 in four);
//   * indefinite-length items MUST be made definite;
//   * map keys MUST be sorted lowest value to highest, where a shorter key sorts before a longer
//     one and equal-length keys sort byte-wise.
//
// The sorting rule is not enforced here: begin_map() takes the entry count up front (CBOR needs
// the count before the first entry) and the caller writes the keys in order. Every map this
// firmware emits is a handful of small integer keys or short text keys, so ordering is visible at
// the call site, and test/host/u2f_host_test.cpp reads the response positionally - it asks for
// "rk" first and "plat" last by name, so a swapped pair fails there rather than reaching a host.
// test/usb/u2f_transport_test.py checks the same rule independently, against the encoded key bytes.
//
// No allocation and no exceptions: the writer is handed a buffer and length, and once it has run
// out of room it stays failed and returns false from every later call, so a caller can build a
// whole structure and check ok() once at the end. That is deliberate - a CTAP2 response is built
// inside a USB transaction, where a partial answer is worse than no answer.
namespace u2f {
namespace cbor {

class Writer {
 public:
  Writer(uint8_t* buf, uint16_t cap) : buf_(buf), cap_(cap) {}

  // False once anything has failed, including a write that would have passed the end of the
  // buffer. Checked by the caller after building the whole message.
  bool ok() const { return ok_; }

  // Bytes written so far.
  uint16_t size() const { return len_; }

  // Major type 0. CTAP2 has no negative integers in the messages this firmware sends, so there is
  // deliberately no signed variant to keep in sync.
  bool unsigned_int(uint32_t v);

  // Major types 0 and 1 together. Needed for COSE key maps, whose labels are the negative integers
  // -1, -2 and -3 (x and y coordinates and the curve) and whose algorithm label is -7 for ES256.
  // §8 encodes a negative value -1 - n as major type 1 with argument n, so -7 is 0x26.
  bool signed_int(int32_t v);

  // Major type 7 simple values 20 and 21.
  bool boolean(bool v);

  // Major type 2.
  bool byte_string(const uint8_t* data, uint16_t len);

  // Major type 3, from a NUL-terminated ASCII literal. CTAP2 text strings are UTF-8 and every
  // string this firmware sends (version names, option IDs, transport names) is ASCII, so the byte
  // length is the text length and no encoder is needed.
  bool text_string(const char* ascii);

  // Major type 3, from a pointer and a length. Needed because not every string this device sends
  // starts life as a literal: a relying party identifier comes back out of a stored record with a
  // length, may be truncated mid-identifier by §6.8.7, and carries a three-byte U+2026 that no C
  // string would survive being compared against.
  bool text(const uint8_t* utf8, uint16_t len);

  // Major type 4: an array of exactly `count` items, which must all be written afterwards.
  bool begin_array(uint16_t count);

  // Major type 5: a map of exactly `count` key/value pairs, keys in canonical order (see above).
  bool begin_map(uint16_t count);

 private:
  bool head(uint8_t major, uint32_t argument);
  bool put(uint8_t b);

  uint8_t* buf_;
  uint16_t cap_;
  uint16_t len_ = 0;
  bool ok_ = true;
};

// Reader for the same encoding, on the receiving side of CTAPHID_CBOR.
//
// This is what makes authenticatorMakeCredential and authenticatorGetAssertion possible: their
// parameters are a CBOR map, and unlike GetInfo there is nothing fixed about what arrives.
//
// It is strict in exactly the ways §8 asks a decoder to be, because the input comes from a host that
// is not trusted:
//
//   * heads no wider than the value needs, definite lengths only, tags rejected ("Tags ... MUST NOT
//     be present"), and only false/true out of major type 7 - CTAP2 has no floats, null or
//     undefined in a command parameter, and accepting them would mean parsing them;
//   * map keys must ascend. §8's order is "shorter key first, then byte-wise among equal lengths",
//     which the spec note spells out as "equivalent to a lexicographical comparison of the canonical
//     encoding of keys for major types 0-3 and 7". So the comparison here is over the ENCODED key
//     bytes - the length sits in the head byte, which is what makes shorter-first fall out of a
//     plain byte compare. Comparing decoded values would be wrong: it puts "plat" before "rk".
//   * nesting is bounded at four levels, the §8 maximum, and a container's declared item count is
//     enforced, so a caller cannot read past what the sender promised.
//
// No allocation and no copying: strings come back as pointers into the caller's buffer, which the
// transport keeps alive for the whole command. Like Writer it fails closed - the first problem sets
// ok() false and every later call fails, so a parser can read the structure it expects and check
// once at the end.
//
// Reading is positional: begin_map()/begin_array() say how many items follow, and every item must be
// consumed - by a typed read or by skip() - before end_container(). Items inside a map alternate
// key, value, key, value, which is how the ordering rule knows which items are keys.
class Reader {
 public:
  Reader(const uint8_t* buf, uint16_t len) : buf_(buf), len_(len) {}

  bool ok() const { return ok_; }

  // True when everything was consumed and nothing failed. A command handler that leaves trailing
  // bytes has accepted a message the client did not send.
  bool at_end() const { return ok_ && at_ == len_; }

  // True when the last failure was "the item at the cursor is not the type this slot holds", as
  // opposed to "the bytes are not the canonical encoding". CTAP2 has a status byte for each -
  // CTAP2_ERR_CBOR_UNEXPECTED_TYPE and CTAP2_ERR_INVALID_CBOR - and a handler cannot tell them
  // apart afterwards unless the reader records which one it hit.
  bool type_error() const { return type_error_; }

  // Major type of the item at the cursor, without consuming it. 0xFF if already failed or out of
  // input, so callers can compare against a kMajor* constant without checking ok() first.
  uint8_t peek_major() const;

  // Byte offset of the cursor inside the buffer, i.e. where the next item starts. Two of these
  // around a read give the exact encoding of one parameter, which is what authenticatorCredential-
  // Management needs: §6.8 defines its pinUvAuthParam as a MAC over "subCommand || subCommandParams"
  // - the bytes, not the values. Re-encoding after parsing is not equivalent, because reproducing
  // the sender's bytes would mean remembering every member the handler did not care about, and a
  // MAC over anything else fails as CTAP2_ERR_PIN_AUTH_INVALID with nothing to show for it.
  uint16_t cursor() const { return at_; }

  // Scalars. Each fails if the item at the cursor is not of that type.
  bool unsigned_int(uint32_t* v);
  bool signed_int(int32_t* v);  // accepts major types 0 and 1
  bool boolean(bool* v);

  // Major type 2 and 3. `text` hands back the UTF-8 bytes without decoding them: every string this
  // firmware compares against (RP ids, option IDs, "public-key") is compared as bytes anyway, and
  // a codepoint decoder would be 100 bytes of table nobody needs here. A text string is NOT
  // accepted where a byte string is expected or the other way round - §8 keeps those types apart and
  // so does the protocol (user.id is a byte string, rp.id is a string).
  bool byte_string(const uint8_t** data, uint16_t* len);
  bool text(const uint8_t** data, uint16_t* len);

  // Containers. begin_map() turns on the key-ordering rule for the level it opens; end_container()
  // leaves it and requires the declared item count to have been used up.
  bool begin_array(uint16_t* count);
  bool begin_map(uint16_t* count);
  bool end_container();

  // One item of any type, nested containers included. Used for parameters this firmware does not
  // implement but must tolerate: WebAuthn says an authenticator "MUST NOT error if the icon member
  // is present", and CTAP2 says unsupported extension keys are ignored rather than refused.
  bool skip();

  // Major types, for peek_major(). Only the ones that can appear in a CTAP2 message.
  enum Major : uint8_t {
    kMajorUint = 0,
    kMajorNegInt = 1,
    kMajorBytes = 2,
    kMajorText = 3,
    kMajorArray = 4,
    kMajorMap = 5,
    kMajorNone = 0xFF,
  };

 private:
  // §8: "the depth of nested CBOR structures used by all message encodings is limited to at most
  // four (4) levels of any combination of CBOR maps and/or CBOR arrays".
  static constexpr uint8_t kMaxDepth = 4;

  struct Level {
    bool is_map;
    uint32_t remaining;    // items still promised; twice a map's declared count, see push_level()
    uint16_t seen;         // items consumed, so seen % 2 == 0 means the next one is a key
    const uint8_t* prev_key;
    uint16_t prev_key_len;
  };

  bool read_head(uint8_t* major, uint64_t* arg);
  bool take_bytes(uint16_t start, uint64_t len);
  bool push_level(bool is_map, uint64_t count);
  // Accounts for one completed item at the current level: enforces the declared count and, for a
  // key position inside a map, the canonical ordering.
  bool account(uint16_t start);

  void fail() { ok_ = false; }

  const uint8_t* buf_;
  uint16_t len_;
  uint16_t at_ = 0;
  uint8_t depth_ = 0;
  bool ok_ = true;
  bool type_error_ = false;
  Level levels_[kMaxDepth];
};

}  // namespace cbor
}  // namespace u2f
