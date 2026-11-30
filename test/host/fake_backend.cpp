// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "fake_backend.h"

#include <string.h>

#include <deque>

#include "Arduino.h"
#include "u2f_backend.h"

// The fake side of the platform seam (include/u2f_backend.h) plus the Arduino clock shim
// (test/host/Arduino.h). Keeping them in one file is deliberate: the clock and the report
// queues are the same fiction - a test advances time and pushes reports, and nothing else in
// the build has any notion of either.

namespace {

uint32_t clock_ms = 1000;  // non-zero so a test cannot mistake "never advanced" for t=0

std::deque<std::vector<uint8_t>> out_pending;  // host -> device
std::vector<std::vector<uint8_t>> in_sent;     // device -> host

size_t wink_calls = 0;
bool wink_last = false;

}  // namespace

namespace fake {

void tickMs(uint32_t ms) { clock_ms += ms; }
void setTimeMs(uint32_t ms) { clock_ms = ms; }
uint32_t nowMs() { return clock_ms; }

void pushOut(const uint8_t* report, uint16_t len) {
  out_pending.emplace_back(report, report + len);
}

void pushOut(const std::vector<uint8_t>& report) { out_pending.push_back(report); }

size_t inCount() { return in_sent.size(); }

const uint8_t* inReport(size_t index) {
  if (index >= in_sent.size()) return nullptr;
  return in_sent[index].data();
}

void clearIn() { in_sent.clear(); }

size_t winkLedCalls() { return wink_calls; }
bool winkLedLast() { return wink_last; }
void clearWink() {
  wink_calls = 0;
  wink_last = false;
}

void reset() {
  out_pending.clear();
  in_sent.clear();
  wink_calls = 0;
  wink_last = false;
}

}  // namespace fake

// The Arduino clock the ported sources call. micros() is derived from the same counter
// because the transport only uses it to seed the channel-id generator (see next_cid() in
// u2f_transport.cpp), where "different across runs" is the whole requirement.
uint32_t millis() { return clock_ms; }
uint32_t micros() { return clock_ms * 1000u; }
void delay(uint32_t ms) { clock_ms += ms; }

namespace u2f {
namespace backend {

int readFrame(uint8_t* report) {
  if (out_pending.empty()) return 0;
  const std::vector<uint8_t> front = out_pending.front();
  out_pending.pop_front();
  // A short report keeps its short length so the transport's non-conforming-report path is
  // the one being tested. A zero-length report is not reachable through pushOut():
  // readFrame() has no way to distinguish it from "nothing waiting", which is the documented
  // blind spot in include/u2f_backend.h rather than something to test here.
  memcpy(report, front.data(), front.size());
  return static_cast<int>(front.size());
}

bool writeFrame(const uint8_t* report) {
  in_sent.emplace_back(report, report + u2fhid::kReportSize);
  return true;
}

void winkLed(bool on) {
  wink_calls++;
  wink_last = on;
}

}  // namespace backend
}  // namespace u2f

namespace frame {

std::vector<uint8_t> init(uint32_t cid, uint8_t cmd, const uint8_t* payload, uint16_t len) {
  std::vector<uint8_t> report(u2fhid::kReportSize, 0);
  u2fhid::write_be32(report.data(), cid);
  report[4] = cmd;
  report[5] = uint8_t(len >> 8);
  report[6] = uint8_t(len);
  const uint16_t n = len > u2fhid::kInitPayload ? u2fhid::kInitPayload : len;
  if (n) memcpy(report.data() + 7, payload, n);
  return report;
}

std::vector<uint8_t> cont(uint32_t cid, uint8_t seq, const uint8_t* payload, uint16_t len) {
  std::vector<uint8_t> report(u2fhid::kReportSize, 0);
  u2fhid::write_be32(report.data(), cid);
  report[4] = seq;
  const uint16_t n = len > u2fhid::kContPayload ? u2fhid::kContPayload : len;
  if (n) memcpy(report.data() + 5, payload, n);
  return report;
}

std::vector<std::vector<uint8_t>> message(uint32_t cid, uint8_t cmd, const uint8_t* payload,
                                          uint16_t len) {
  std::vector<std::vector<uint8_t>> reports;
  const uint16_t first = len > u2fhid::kInitPayload ? u2fhid::kInitPayload : len;
  reports.push_back(init(cid, cmd, payload, len));
  uint16_t offset = first;
  uint8_t seq = 0;
  while (offset < len) {
    const uint16_t rest = len - offset;
    const uint16_t n = rest > u2fhid::kContPayload ? u2fhid::kContPayload : rest;
    reports.push_back(cont(cid, seq, payload + offset, n));
    offset += n;
    seq++;
  }
  return reports;
}

std::vector<uint8_t> nonce(uint8_t seed) {
  std::vector<uint8_t> n(u2fhid::kInitNonceSize);
  for (size_t i = 0; i < n.size(); ++i) n[i] = uint8_t(seed + i);
  return n;
}

}  // namespace frame

namespace host {

bool decodeReply(size_t first, size_t count, Reply* out, const char** why) {
  *why = nullptr;
  out->payload.clear();
  const uint8_t* report = fake::inReport(first);
  if (report == nullptr) {
    *why = "no such IN report";
    return false;
  }
  out->cid = u2fhid::read_be32(report);
  if (!(report[4] & u2fhid::kTypeInit)) {
    *why = "first IN report is not an init frame";
    return false;
  }
  out->cmd = report[4];
  const uint16_t total = (uint16_t(report[5]) << 8) | report[6];
  const uint16_t first_n = total > u2fhid::kInitPayload ? u2fhid::kInitPayload : total;
  out->payload.insert(out->payload.end(), report + 7, report + 7 + first_n);

  size_t seq = 0;
  for (size_t i = 1; i < count; ++i) {
    report = fake::inReport(first + i);
    if (report == nullptr) {
      *why = "IN report missing";
      return false;
    }
    if (u2fhid::read_be32(report) != out->cid) {
      *why = "continuation carries a different cid";
      return false;
    }
    if (report[4] & u2fhid::kTypeInit) {
      *why = "expected a continuation frame";
      return false;
    }
    if (report[4] != seq) {
      *why = "continuation sequence out of order";
      return false;
    }
    seq++;
    const uint16_t rest = total - uint16_t(out->payload.size());
    const uint16_t n = rest > u2fhid::kContPayload ? u2fhid::kContPayload : rest;
    out->payload.insert(out->payload.end(), report + 5, report + 5 + n);
  }
  if (out->payload.size() != total) {
    *why = "message shorter than its BCNT";
    return false;
  }
  return true;
}

}  // namespace host
