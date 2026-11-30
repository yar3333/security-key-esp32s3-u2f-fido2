// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

#include "u2f_hid_protocol.h"

// U2FHID transport: init/continuation framing, the channel table, and the transport-level
// commands (INIT, PING, WINK). APDU-bearing MSG is handed to a callback filled in by M3.
//
// The framing and the arbitration rules follow FIDO U2F HID 1.2 byte for byte, and the one
// vendor choice in this file is the platform seam: the transport talks to
// include/u2f_backend.h and knows nothing about USB.
//
// No dynamic memory in the transport itself: the channel table and the frame buffers are static.
// That is a choice, not a limit - the ESP32-S3 has 320 KB - because a handler that allocates is a
// handler whose worst case you find out under load, on a board you cannot step through.
namespace u2f {
namespace transport {

// Longest message the device will reassemble, in bytes.
//
// This is a spec floor, not a choice. CTAP 2.1 §8: "By default, authenticators MUST support
// messages of at least 1024 bytes", and clients "MUST NOT send messages larger than 1024 bytes
// unless the authenticator's maxMsgSize indicates support for the larger message size" - so 1024 is
// the smallest number this device may be, and authenticatorGetInfo advertises exactly it.
//
// An earlier revision of this firmware used 396, derived from the largest legitimate U2F request
// (AUTHENTICATE with a maximal key handle: 5 + 1 + 64 + 64 + 1 + 255 + 2 = 392). That reasoning is
// still true for CTAP1 and still false for CTAP2, whose MakeCredential request runs past it. With
// 320 KB of internal RAM the extra 628 bytes of reassembly buffer cost nothing measurable.
//
// Anything longer is refused with ERR_INVALID_LEN rather than truncated, and CTAP2 §8 offers
// CTAP2_ERR_REQUEST_TOO_LARGE (0x39) for a command that fits the transport but not the device.
// Public because the APDU layer has to size its request handling against it, because
// authenticatorGetInfo reports it as maxMsgSize, and because test/host/ pins the boundary from
// outside the transport.
constexpr uint16_t kRxMax = 1024;

// Called from loop(). Reads one OUT frame if one is waiting, runs the timeouts, and sends
// whatever response the frame or a timeout requires.
void service();

// WINK is advertised in INIT's capability flags only if this is true. It is false on this
// board because the only led is the WS2812 on GPIO48 and it is not driven yet (see
// backend::winkLed) - so WINK answers ERR_INVALID_CMD and caps stay 0, rather than
// promising a blink that cannot happen. It is a known gap, not a guarantee this firmware makes.
constexpr bool kSupportsWink = false;

// U2FHID_MSG handler, installed by the APDU layer (M3). Until it is installed, MSG answers
// ERR_INVALID_CMD, which is what the spec wants from a device that does not implement the
// command.
using MsgHandler = void (*)(uint32_t cid, const uint8_t* payload, uint16_t len);
void setMsgHandler(MsgHandler handler);

// CTAPHID_CBOR handler, installed by the CTAP2 layer (M4). The payload is a CTAP command byte
// followed by CBOR; the handler answers with a CTAP status byte followed by CBOR.
//
// The CBOR capability bit in INIT's response is derived from whether a handler is installed, so a
// build without CTAP2 cannot claim it: the device would otherwise tell a host to use a command that
// answers ERR_INVALID_CMD.
using CborHandler = void (*)(uint32_t cid, const uint8_t* payload, uint16_t len);
void setCborHandler(CborHandler handler);

// The capability byte INIT will report, computed the same way INIT computes it. Exposed so the
// boot banner can print what a host will read instead of what the author expects - the whole M3
// browser failure was a capability byte nobody could see (the project journal).
uint8_t advertised_caps();

// How often pump_active_transaction() repeats CTAPHID_KEEPALIVE while a command is running.
// CTAP 2.1 §11.2.9.1.7: "It SHOULD be sent at least every 100ms and whenever the status changes."
constexpr uint16_t kKeepalivePeriodMs = 100;

// Called repeatedly by a command handler that is about to block - which today means the
// user-presence gate. It does two things the host is waiting for and returns whether the host has
// given up:
//
//   * sends CTAPHID_KEEPALIVE on the running channel at kKeepalivePeriodMs, first one immediately.
//     Without these a 10 s presence wait looks like a dead device: the spec's only way to say
//     "still waiting for a finger" is this command, and a browser stops waiting long before our own
//     timeout. This is why the U2F path calls it too - §11.2.9.1.7 is written for CTAPHID_MSG, and
//     the previous build waited in silence.
//   * drains the endpoint, so CTAPHID_CANCEL on this channel is noticed. While a command runs,
//     every other frame is answered ERR_CHANNEL_BUSY (§11.2.5.1) rather than dispatched, which is
//     also what keeps this reentrant call from starting a second transaction inside the first.
//
// Returns true when the host cancelled, which the caller turns into CTAP2_ERR_KEEPALIVE_CANCEL.
// Does nothing and returns false when no transaction is active.
bool pump_active_transaction(uint8_t keepalive_status);

// Sends one U2FHID response message (framing included) on an existing channel. Split out
// because the APDU layer needs to answer on a channel too. Returns false if the device
// could not push a frame.
bool send(uint32_t cid, uint8_t cmd, const uint8_t* payload, uint16_t len);

// Sends the same message from a producer instead of a RAM buffer: a REGISTER response is ~2.2 KB
// and is generated in chunks straight into 64-byte reports, so assembling it first would copy it
// through RAM twice for no gain.
struct TxSource {
  // Copies up to `want` bytes of the message starting at `offset` into `dst` and returns
  // how many were written.
  uint16_t (*read)(void* ctx, uint16_t offset, uint8_t* dst, uint16_t want);
  void* ctx;
  uint16_t total;
};

bool sendFrom(uint32_t cid, uint8_t cmd, const TxSource& src);

// Transport-level error reply on a channel (CMD = U2FHID_ERROR, BCNT = 1, one error byte).
void sendError(uint32_t cid, uint8_t code);

}  // namespace transport
}  // namespace u2f
