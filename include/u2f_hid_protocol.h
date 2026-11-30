// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

// FIDO U2F HID framing constants, transcribed from the specification's own u2f_hid.h
// (google/u2f-ref-code, u2f-tests/HID/u2f_hid.h) rather than re-derived, so the byte
// offsets and the error numbering cannot drift from what test hosts expect. That file is
// BSD-3-Clause (Copyright 2014 Google Inc.); the attribution is in NOTICE.

namespace u2fhid {

constexpr uint8_t kReportSize = 64;

// An init frame carries cmd/bcnth/bcntl after the cid and leaves 57 bytes for payload;
// a continuation frame carries only seq and leaves 59.
constexpr uint16_t kInitPayload = kReportSize - 7;
constexpr uint16_t kContPayload = kReportSize - 5;

// Longest message the spec allows: 57 + 128 * 59.
constexpr uint16_t kMaxSpecMessage = 7609;

constexpr uint32_t kCidBroadcast = 0xFFFFFFFFu;
// Channel id 0 is reserved by the spec and must never be handed out.
constexpr uint32_t kCidReserved = 0;

constexpr uint8_t kTypeMask = 0x80;
constexpr uint8_t kTypeInit = 0x80;

// Command bytes already have the TYPE_INIT bit set - that is how the spec defines them.
constexpr uint8_t kCmdPing = 0x80 | 0x01;
constexpr uint8_t kCmdMsg = 0x80 | 0x03;
constexpr uint8_t kCmdLock = 0x80 | 0x04;
constexpr uint8_t kCmdInit = 0x80 | 0x06;
constexpr uint8_t kCmdWink = 0x80 | 0x08;
// CTAP 2.1 §11.2.9.1.2: carries a CTAP command byte followed by CBOR, and the reply carries a
// CTAP status byte followed by CBOR. This is the door CTAP2 comes through; it is a transport
// command, so the byte is still formed the U2FHID way.
constexpr uint8_t kCmdCbor = 0x80 | 0x10;
// §11.2.9.1.5: cancels the request in flight on this channel. Transaction semantics do not apply
// to it and the device must never answer it, which is why it is not routed like a command.
constexpr uint8_t kCmdCancel = 0x80 | 0x11;
constexpr uint8_t kCmdSync = 0x80 | 0x3C;
// §11.2.9.1.7: a status ping sent while a command is still being processed. It does not end the
// transaction, so a host waiting on a slow command is kept alive by these and nothing else.
constexpr uint8_t kCmdKeepalive = 0x80 | 0x3B;
constexpr uint8_t kCmdError = 0x80 | 0x3F;

// §11.2.9.1.7, the one-byte payload of KEEPALIVE.
enum KeepaliveStatus : uint8_t {
  kKeepaliveProcessing = 1,
  kKeepaliveUpNeeded = 2,
};


enum Error : uint8_t {
  kErrNone = 0,
  kErrInvalidCmd = 1,
  kErrInvalidPar = 2,
  kErrInvalidLen = 3,
  kErrInvalidSeq = 4,
  kErrMsgTimeout = 5,
  kErrChannelBusy = 6,
  kErrLockRequired = 10,
  kErrInvalidCid = 11,
  kErrOther = 127,
};

constexpr uint8_t kInitNonceSize = 8;
// nonce(8) + cid(4) + interface version(1) + major(1) + minor(1) + build(1) + caps(1)
constexpr uint8_t kInitRespSize = 17;
constexpr uint8_t kInterfaceVersion = 2;  // U2FHID_IF_VERSION

// Capability flags of U2FHID_INIT_RESP (the 17th byte).
//
// The two lists this is assembled from do not agree, and the difference is worth writing down
// because guessing here costs a whole milestone: FIDO U2F HID 1.2 (and with it the u2f_hid.h this
// file is transcribed from) defines only WINK and LOCK. CTAP 2.1 §11.2.9.1.3 redefines the byte as
// WINK 0x01, CBOR 0x04, NMSG 0x08 and says "Unused values are reserved for future use and MUST be
// set to zero by device vendors" - so 0x02 is not LOCK any more, and a CTAP2 device that sets it is
// setting a reserved bit.
//
// Not 0x80 either. 0x80 is TYPE_INIT, a property of the command byte in a packet header; it has
// nothing to do with capabilities. That confusion is recorded in the project journal, where it cost a
// wrong conclusion about what Windows was looking for.
constexpr uint8_t kCapWink = 0x01;
constexpr uint8_t kCapLock = 0x02;  // U2F HID 1.2 only; reserved in CTAP 2.1, so never advertise it
constexpr uint8_t kCapCbor = 0x04;  // CTAP 2.1: the device implements CTAPHID_CBOR
constexpr uint8_t kCapNmsg = 0x08;  // set means CTAPHID_MSG is NOT implemented

inline uint32_t read_be32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

inline void write_be32(uint8_t* p, uint32_t v) {
  p[0] = uint8_t(v >> 24);
  p[1] = uint8_t(v >> 16);
  p[2] = uint8_t(v >> 8);
  p[3] = uint8_t(v);
}

}  // namespace u2fhid
