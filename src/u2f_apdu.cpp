// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "u2f_apdu.h"

#include <string.h>

#include "u2f_hid_protocol.h"
#include "u2f_transport.h"

// The parsing rules and the response framing come from FIDO U2F Raw Message Formats v1.2
// sections 3.1-3.3, transcribed rather than written from memory.
namespace u2f {
namespace apdu {
namespace {

// Response body = data + SW1 SW2, handed to the transport through a TxSource so the SW is
// appended while the message is being framed instead of copied after the data. A REGISTER
// response is ~2.2 KB and its producer already fills 64-byte reports in chunks; a copy into
// a contiguous buffer would need that much RAM twice over. That reasoning is about message
// size rather than about the MCU, so it survives the port even though this board has plenty
// of RAM for a copy.
struct ResponseSource {
  const uint8_t* data;
  uint16_t len;
  uint16_t sw;
};

uint16_t read_response(void* ctx, uint16_t offset, uint8_t* dst, uint16_t want) {
  ResponseSource* r = static_cast<ResponseSource*>(ctx);
  const uint16_t total = r->len + 2;
  uint16_t n = total - offset;
  if (n > want) n = want;

  // How much of this chunk is data: everything from `offset` up to the end of the data part.
  uint16_t from_data = 0;
  if (offset < r->len) {
    from_data = r->len - offset;
    if (from_data > n) from_data = n;
  }

  if (from_data) memcpy(dst, r->data + offset, from_data);

  // Whatever is left of the chunk is the status word. SW1 lives at message offset `len` and
  // SW2 at `len + 1`, and a 64-byte report boundary can fall between them, so each byte of
  // the word is picked by its own message offset instead of assuming a chunk holds both.
  for (uint16_t i = from_data; i < n; ++i) {
    const uint16_t message_offset = offset + i;
    dst[i] = (message_offset == r->len) ? static_cast<uint8_t>(r->sw >> 8)
                                        : static_cast<uint8_t>(r->sw & 0xFF);
  }
  return n;
}

}  // namespace

bool parse(const uint8_t* buf, uint16_t len, Request* out, uint16_t* sw) {
  out->data = nullptr;
  out->len = 0;
  out->le = 0;
  out->le_present = false;

  if (len < 4) {
    *sw = kSwWrongLength;
    return false;
  }
  out->cla = buf[0];
  out->ins = buf[1];
  out->p1 = buf[2];
  out->p2 = buf[3];

  const uint16_t rest = len - 4;
  if (rest == 0) return true;  // no LC, no Le

  if (buf[4] != 0) {
    // Short LC. The byte cannot be a Le because Le only follows LC (or a zero first byte),
    // so a non-zero first byte after the header is always a length.
    const uint16_t lc = buf[4];
    if (rest < 1 + lc) {
      *sw = kSwWrongLength;  // data shorter than LC claims
      return false;
    }
    out->data = buf + 5;
    out->len = lc;
    const uint16_t after = rest - 1 - lc;
    if (after == 0) return true;
    if (after == 1) {
      out->le_present = true;
      out->le = buf[5 + lc] == 0 ? 256 : buf[5 + lc];  // 3.1.2: a short Le of 0 means 256
      return true;
    }
    *sw = kSwWrongLength;  // neither length encoding puts anything after a single Le byte
    return false;
  }

  // First length byte is 0x00: either a short Le meaning 256, or the 0x00 that introduces
  // extended lengths.
  if (rest == 1) {
    out->le_present = true;
    out->le = 256;
    return true;
  }
  if (rest == 2) {
    *sw = kSwWrongLength;  // extended forms need three bytes
    return false;
  }
  if (rest == 3) {
    // LC absent (the spec omits LC entirely when Nc is 0) and Le is the extended pair.
    out->le_present = true;
    const uint16_t le16 = (static_cast<uint16_t>(buf[5]) << 8) | buf[6];
    out->le = le16 == 0 ? 65536 : le16;
    return true;
  }

  // More than three bytes after the header: LC is present and extended. This is also how the
  // legacy U2F_VERSION form (section 9) is accepted - it sends LC as 0x0000 followed by an
  // extended Le, so LC is read here as 0 and the two remaining bytes land in Le below.
  const uint16_t lc = (static_cast<uint16_t>(buf[5]) << 8) | buf[6];
  if (rest < 3 + lc) {
    *sw = kSwWrongLength;
    return false;
  }
  out->data = buf + 7;
  out->len = lc;
  const uint16_t after = rest - 3 - lc;
  if (after == 0) return true;
  if (after == 2) {
    out->le_present = true;
    const uint16_t le16 = (static_cast<uint16_t>(buf[7 + lc]) << 8) | buf[8 + lc];
    out->le = le16 == 0 ? 65536 : le16;
    return true;
  }
  *sw = kSwWrongLength;
  return false;
}

bool respond(uint32_t cid, const uint8_t* data, uint16_t len, uint16_t sw) {
  const ResponseSource src = {data, len, sw};
  const transport::TxSource tx = {read_response, (void*)&src, static_cast<uint16_t>(len + 2)};
  return transport::sendFrom(cid, u2fhid::kCmdMsg, tx);
}

}  // namespace apdu
}  // namespace u2f
