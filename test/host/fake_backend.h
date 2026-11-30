// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

#include <vector>

#include "u2f_hid_protocol.h"

// Scripted stand-in for src/u2f_backend_esp32.cpp: the tests push OUT reports (what the
// host would send) and read back IN reports (what the device sent). Everything the
// transport does beyond this seam - framing, channels, timeouts, APDU lengths - is the real
// ported code, compiled from src/.
namespace fake {

// Virtual clock. millis() advances in whole milliseconds because that is the unit the
// transport's timeouts are written in.
void tickMs(uint32_t ms);
void setTimeMs(uint32_t ms);
uint32_t nowMs();

// Queues one OUT report as if the host had sent it. A short report is allowed - the
// transport is supposed to drop non-conforming ones - and is reported to readFrame() with
// its real length, the way the ESP backend does.
void pushOut(const uint8_t* report, uint16_t len);
void pushOut(const std::vector<uint8_t>& report);

// IN reports the device produced, oldest first.
size_t inCount();
const uint8_t* inReport(size_t index);  // 64 bytes, or nullptr when index is out of range
void clearIn();

// U2FHID_WINK indicator calls, so a test can prove the blink machinery is or is not driven.
size_t winkLedCalls();
bool winkLedLast();
void clearWink();

// Drops everything: used between tests.
void reset();

}  // namespace fake

// Framing helpers for the tests: build the reports a real U2F host would send.
namespace frame {

// One init report announcing a `len`-byte message. The report carries at most 57 of those
// bytes, so calling this with len > 57 is how a test announces a message it has not finished
// sending yet - the frame is what a host mid-transaction looks like. The announced length is
// what the device reads from BCNT, so this distinction is the whole point of the parameter
// and not an accident of it.
std::vector<uint8_t> init(uint32_t cid, uint8_t cmd, const uint8_t* payload, uint16_t len);

// The whole message as the sequence of reports carrying it: one init plus continuations.
std::vector<std::vector<uint8_t>> message(uint32_t cid, uint8_t cmd, const uint8_t* payload,
                                          uint16_t len);

// A continuation report, with the sequence number given rather than derived - the tests that
// check ERR_INVALID_SEQ need to send the wrong one on purpose.
std::vector<uint8_t> cont(uint32_t cid, uint8_t seq, const uint8_t* payload, uint16_t len);

// An INIT payload: the 8-byte nonce.
std::vector<uint8_t> nonce(uint8_t seed);

}  // namespace frame

// Decodes a run of IN reports into the message they carry.
namespace host {

struct Reply {
  uint32_t cid;
  uint8_t cmd;
  std::vector<uint8_t> payload;
};

// Reads `count` IN reports starting at `first` as one message. Returns false, with the
// reason in `why`, when the reports do not form a well-formed message - which is itself a
// failure a test should report rather than compare garbage against.
bool decodeReply(size_t first, size_t count, Reply* out, const char** why);

}  // namespace host
