// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

// APDU framing for the U2F messages that ride inside U2FHID_MSG: parsing the request header
// and the ISO 7816-4 length encodings, the status words U2F gives a special meaning, and the
// data + SW1 SW2 response framing.
//
// Transcribed from FIDO U2F Raw Message Formats v1.2 sections 3.1-3.3 (framing, LC/LE,
// status codes) rather than written from memory, including two things that are easy to get
// wrong from recollection: LC is *omitted* when Nc is 0 (not encoded as a zero byte), and the
// short Le value 0 means 256, not 0.
namespace u2f {
namespace apdu {

// Status words with a defined meaning in U2F (Raw Message Formats 3.3). Only these are
// handled by a U2F client; anything else reaches it as a generic error.
enum Sw : uint16_t {
  kSwNoError = 0x9000,
  kSwConditionsNotSatisfied = 0x6985,
  kSwWrongData = 0x6A80,
  kSwWrongLength = 0x6700,
  kSwInsNotSupported = 0x6D00,
  kSwClaNotSupported = 0x6E00,
};

// Instruction bytes (Raw Message Formats 3.1.1).
constexpr uint8_t kInsRegister = 0x01;
constexpr uint8_t kInsAuthenticate = 0x02;
constexpr uint8_t kInsVersion = 0x03;

// U2F only ever defines class 0x00; anything else is SW_CLA_NOT_SUPPORTED.
constexpr uint8_t kClaU2f = 0x00;

// Response payload of U2F_VERSION: the ASCII string 'U2F_V2' with no NUL terminator (6.1).
constexpr uint8_t kVersionLen = 6;

struct Request {
  uint8_t cla;
  uint8_t ins;
  uint8_t p1;
  uint8_t p2;
  // Command data, empty when there is none. Points into the caller's buffer - the transport
  // owns that buffer and keeps it alive for the whole handler call.
  const uint8_t* data;
  uint16_t len;
  // Expected response length. le_present is false when the host sent no Le at all, which
  // the spec allows for commands that are not expected to return data (3.1.2). The value is
  // already decoded: a short Le of 0 became 256 and an extended Le of 0x0000 became 65536,
  // so 65536 needs the wider type.
  bool le_present;
  uint32_t le;
};

// Parses one request APDU. Returns false with *sw set when the framing itself is broken
// (truncated header, data shorter than LC claims, trailing bytes that fit neither length
// encoding) - the caller replies with that SW rather than looking at the command.
//
// Accepts the legacy U2F_VERSION encoding too (section 9): 00 03 00 00 00 00 00 00 00, which
// is a present LC of 0x0000 followed by an extended Le. The spec keeps that form alive on
// purpose because clients are allowed to keep sending it over HID, and the rules below
// accept it without a special case: LC is read as present whenever more than three bytes
// follow the header.
bool parse(const uint8_t* buf, uint16_t len, Request* out, uint16_t* sw);

// Sends a response message: `len` bytes of `data` (may be null when len is 0) followed by
// SW1 SW2 big-endian. This is the whole response framing - the transport adds the U2FHID
// packet headers.
bool respond(uint32_t cid, const uint8_t* data, uint16_t len, uint16_t sw);

// A response carrying nothing but a status word, which is every error reply.
inline bool respond(uint32_t cid, uint16_t sw) { return respond(cid, nullptr, 0, sw); }

}  // namespace apdu
}  // namespace u2f
