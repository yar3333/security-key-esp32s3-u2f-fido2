// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
// Host tests for the ported U2FHID transport, the APDU layer and the U2F command layer.
//
// Why this exists: everything that is not about USB - packet framing, the channel table, the
// timeouts, the ISO 7816-4 length encodings, the key-handle wrapping, the ECDSA signatures - is
// platform-independent and runs here for real on a host CPU against a scripted peer. A board can
// confirm the same behaviour (test/usb/ does that over HID), but only after a flash and only one
// case at a time; this suite runs the whole thing, including the branches a host has no way to
// reach, in under a second. The code under test is the same src/ that gets flashed; the two
// platform seams are implemented differently here - include/u2f_backend.h in
// test/host/fake_backend.cpp, src/keystore.h in test/host/keystore_host.cpp.
//
// What this does NOT cover: TinyUSB itself, enumeration, the report descriptor actually
// reaching the host, the WS2812, and anything about real bus timing. Those need hardware.
//
// The tests run in one ordered sequence over one transport instance on purpose: the channel
// table is static state inside the transport with no reset entry point, and several cases
// below (exhaustion, expiry, clock wrap) are properties of that shared table.
//
// Build and run: test/host/run_host_tests.sh

#include <stdio.h>
#include <string.h>

#include <vector>

#include "../../doc/attestation/attestation_blob.h"

#include "Arduino.h"
#include "cbor.h"
#include "ctap2.h"
#include "credrandom.h"
#include "device_keys.h"
#include "device_secret_host.h"
#include "fake_backend.h"
#include "keyhandle.h"
#include "keystore.h"
#include "keystore_host.h"
#include "hkdf.h"
#include "hmac.h"
#include "pin.h"
#include "presence.h"
#include "sha256.h"
#include "u2f_apdu.h"
#include "u2f_commands.h"
#include "u2f_hid_protocol.h"
#include "u2f_transport.h"
#include "uECC.h"

// The transport keeps this macro private to u2f_transport.cpp, so the test reads the same
// default the shipping build gets - unless run_host_tests.sh overrides it, which it does for
// a second build of this same file. The two builds then assert different expiry points, and
// that difference is what proves the override reaches the transport instead of being ignored.
#ifndef U2F_CHANNEL_IDLE_MS
#define U2F_CHANNEL_IDLE_MS 60000
#endif
static constexpr uint32_t kIdleMs = U2F_CHANNEL_IDLE_MS;

// Private to u2f_transport.cpp; 500 ms is what that file documents for the partial-message
// deadline, so a tick of 501 is "just past" it.
static constexpr uint32_t kRxTimeoutTickMs = 501;

static int checks = 0;
static int failures = 0;
static const char* current_case = "unset";

#define CHECK(cond, what)                            \
  do {                                               \
    checks++;                                        \
    if (!(cond)) {                                   \
      failures++;                                    \
      printf("FAIL  [%s] %s  (%s:%d)\n", current_case, (what), __FILE__, __LINE__); \
    }                                                \
  } while (0)

#define CHECK_EQ(actual, expected, what)                                          \
  do {                                                                            \
    checks++;                                                                     \
    const long long a_ = (long long)(actual);                                     \
    const long long e_ = (long long)(expected);                                   \
    if (a_ != e_) {                                                               \
      failures++;                                                                 \
      printf("FAIL  [%s] %s: got %lld, want %lld  (%s:%d)\n", current_case,       \
             (what), a_, e_, __FILE__, __LINE__);                                 \
    }                                                                             \
  } while (0)

static void begin(const char* name) { current_case = name; }

// Delivers one report the way a host would: the transport takes one report per service()
// call, so every report is followed by exactly one call.
static void deliver(const std::vector<uint8_t>& report) {
  fake::pushOut(report);
  u2f::transport::service();
}

static void deliverAll(const std::vector<std::vector<uint8_t>>& reports) {
  for (const auto& r : reports) deliver(r);
}

// The capability byte of the most recent INIT answered by openChannel(), so a test can assert what
// a host was told about this build without re-deriving it. 0xFF means no INIT has been answered
// yet, which no test can mistake for a real capability value.
static uint8_t g_last_init_caps = 0xFF;

// Decodes everything the device sent from `first` onwards as one message.
static bool replyFrom(size_t first, host::Reply* out) {
  const char* why = nullptr;
  checks++;
  if (!host::decodeReply(first, fake::inCount() - first, out, &why)) {
    failures++;
    printf("FAIL  [%s] malformed reply: %s\n", current_case, why ? why : "?");
    return false;
  }
  return true;
}

// Broadcast INIT, returning the channel id it was given. The reply's shape is checked here
// because almost every later test rides on it.
static uint32_t openChannel(uint8_t seed) {
  const size_t before = fake::inCount();
  const std::vector<uint8_t> n = frame::nonce(seed);
  deliver(frame::init(u2fhid::kCidBroadcast, u2fhid::kCmdInit, n.data(), uint16_t(n.size())));
  CHECK_EQ(fake::inCount() - before, 1u, "INIT answered in one report");
  host::Reply r;
  if (!replyFrom(before, &r)) return 0;
  CHECK_EQ(r.cid, u2fhid::kCidBroadcast, "INIT on broadcast answers on broadcast cid");
  CHECK_EQ(r.cmd, u2fhid::kCmdInit, "INIT reply carries CMD_INIT");
  CHECK_EQ(r.payload.size(), size_t(u2fhid::kInitRespSize), "INIT reply is 17 bytes");
  if (r.payload.size() != u2fhid::kInitRespSize) return 0;
  // Layout: nonce(8) cid(4) interface(1) major(1) minor(1) build(1) caps(1).
  CHECK(memcmp(r.payload.data(), n.data(), u2fhid::kInitNonceSize) == 0,
        "INIT reply echoes the nonce");
  const uint32_t cid = u2fhid::read_be32(r.payload.data() + 8);
  CHECK(cid != u2fhid::kCidReserved && cid != u2fhid::kCidBroadcast,
        "allocated cid is neither 0 nor broadcast");
  CHECK_EQ(r.payload[12], u2fhid::kInterfaceVersion, "interface version is 2");
  // WINK is not advertised on this board: kSupportsWink is false until the WS2812 on GPIO48
  // is driven for real (include/u2f_backend.h), and a device must not advertise a command it
  // cannot show.
  if constexpr (u2f::transport::kSupportsWink) {
    CHECK_EQ(r.payload[16] & u2fhid::kCapWink, u2fhid::kCapWink, "WINK cap advertised");
  } else {
    CHECK_EQ(r.payload[16] & u2fhid::kCapWink, 0, "WINK cap not advertised");
  }
  CHECK_EQ(r.payload[16] & u2fhid::kCapLock, 0, "no capability the spec leaves reserved");
  g_last_init_caps = r.payload[16];
  return cid;
}

static void checkEcho(size_t before, uint32_t cid, uint8_t cmd,
                      const std::vector<uint8_t>& payload) {
  host::Reply r;
  if (!replyFrom(before, &r)) return;
  CHECK_EQ(r.cid, cid, "reply cid");
  CHECK_EQ(r.cmd, cmd, "reply cmd");
  CHECK_EQ(r.payload.size(), payload.size(), "reply length matches request");
  if (r.payload.size() == payload.size()) {
    CHECK(memcmp(r.payload.data(), payload.data(), payload.size()) == 0,
          "reply payload matches request");
  }
}

// Error code of the single reply sent since `before`, or -1 when the shape is wrong.
static int errorOf(size_t before, uint32_t expected_cid, const char* what) {
  host::Reply r;
  if (!replyFrom(before, &r)) return -1;
  CHECK_EQ(r.cid, expected_cid, what);
  CHECK_EQ(r.cmd, u2fhid::kCmdError, "reply is an error frame");
  CHECK_EQ(r.payload.size(), 1u, "error payload is one byte");
  if (r.cmd != u2fhid::kCmdError || r.payload.size() != 1) return -1;
  return r.payload[0];
}

// Starts a message and stops after the init frame, leaving the transaction open. The init
// frame announces the whole length in BCNT but carries only its first 57 bytes, which is
// exactly what a host that has stalled mid-message looks like to the device.
static std::vector<uint8_t> startMessage(uint32_t cid, const std::vector<uint8_t>& body) {
  return frame::init(cid, u2fhid::kCmdPing, body.data(), uint16_t(body.size()));
}

// Sends the remaining continuation reports of a message that was started with an init frame
// carrying kInitPayload bytes, so a test that left a transaction open ends in a known state.
static void finishMessage(uint32_t cid, const std::vector<uint8_t>& body) {
  uint16_t offset = u2fhid::kInitPayload;
  uint8_t seq = 0;
  while (offset < body.size()) {
    const uint16_t rest = uint16_t(body.size()) - offset;
    const uint16_t n = rest > u2fhid::kContPayload ? u2fhid::kContPayload : rest;
    deliver(frame::cont(cid, seq++, body.data() + offset, n));
    offset += n;
  }
}

// ---------------------------------------------------------------------------
// INIT and channels
// ---------------------------------------------------------------------------

static uint32_t g_cid = 0;  // the channel most later tests use

static void test_init() {
  begin("INIT");
  fake::reset();
  g_cid = openChannel(0x10);
  CHECK(g_cid != 0, "channel allocated");
  // Order matters here and this is the reason it is stated: no CTAP2 handler is installed until
  // test_ctap2_get_info(), so this is the only point where "the device does not claim CBOR it
  // cannot serve" is observable. The reverse half - the bit present once the handler is in - is
  // asserted there.
  CHECK_EQ(g_last_init_caps & u2fhid::kCapCbor, 0, "no CBOR cap while CTAPHID_CBOR is unimplemented");

  // The same nonce again means a host that lost our reply, so it must get the same channel
  // back instead of a second one (spec 4.1.2 idempotence).
  const size_t before = fake::inCount();
  const std::vector<uint8_t> n = frame::nonce(0x10);
  deliver(frame::init(u2fhid::kCidBroadcast, u2fhid::kCmdInit, n.data(), uint16_t(n.size())));
  host::Reply r;
  if (replyFrom(before, &r) && r.payload.size() == u2fhid::kInitRespSize) {
    CHECK_EQ(u2fhid::read_be32(r.payload.data() + 8), g_cid, "repeated INIT returns same cid");
  }
  CHECK_EQ(fake::inCount() - before, 1u, "repeated INIT answered once");

  // INIT with the wrong payload length is a length error, not a channel allocation.
  const size_t before_bad = fake::inCount();
  const std::vector<uint8_t> short_nonce(7, 0xA5);
  deliver(frame::init(u2fhid::kCidBroadcast, u2fhid::kCmdInit, short_nonce.data(),
                      uint16_t(short_nonce.size())));
  CHECK_EQ(errorOf(before_bad, u2fhid::kCidBroadcast, "bad INIT answered on broadcast"),
           u2fhid::Error::kErrInvalidLen, "bad INIT length is ERR_INVALID_LEN");

  // INIT on an established channel is a channel sync: same channel back, no new allocation.
  const size_t before_sync = fake::inCount();
  const std::vector<uint8_t> n2 = frame::nonce(0x20);
  deliver(frame::init(g_cid, u2fhid::kCmdInit, n2.data(), uint16_t(n2.size())));
  host::Reply synced;
  if (replyFrom(before_sync, &synced) && synced.payload.size() == u2fhid::kInitRespSize) {
    CHECK_EQ(synced.cid, g_cid, "channel INIT answers on that cid");
    CHECK_EQ(u2fhid::read_be32(synced.payload.data() + 8), g_cid,
             "channel INIT keeps the channel instead of allocating");
    CHECK(memcmp(synced.payload.data(), n2.data(), u2fhid::kInitNonceSize) == 0,
          "channel INIT echoes the new nonce");
  }
}

static void test_broadcast_and_unknown_cid() {
  begin("broadcast and unknown cid");
  fake::reset();

  // Only INIT may use the broadcast channel, and the error has to come back on broadcast
  // because there is no other cid to answer on.
  const size_t before = fake::inCount();
  const std::vector<uint8_t> ping = {1, 2, 3};
  deliver(frame::init(u2fhid::kCidBroadcast, u2fhid::kCmdPing, ping.data(),
                      uint16_t(ping.size())));
  CHECK_EQ(errorOf(before, u2fhid::kCidBroadcast, "non-INIT on broadcast"),
           u2fhid::Error::kErrInvalidCid, "non-INIT on broadcast is ERR_INVALID_CID");

  // A command on a cid the device never handed out (or no longer recognises) gets
  // ERR_INVALID_CID, which is what tells a client to run INIT again.
  const size_t before_unknown = fake::inCount();
  deliver(frame::init(0xDEADBEEF, u2fhid::kCmdPing, ping.data(), uint16_t(ping.size())));
  CHECK_EQ(errorOf(before_unknown, 0xDEADBEEF, "unknown cid answered on that cid"),
           u2fhid::Error::kErrInvalidCid, "unknown cid is ERR_INVALID_CID");

  // A continuation packet with no init packet before it is dropped silently (spec 2.5.4):
  // answering would confuse a host that is only cleaning up after an aborted message.
  const size_t before_stray = fake::inCount();
  const std::vector<uint8_t> body(20, 0x5A);
  deliver(frame::cont(g_cid, 0, body.data(), uint16_t(body.size())));
  CHECK_EQ(fake::inCount() - before_stray, 0u, "stray continuation is ignored, no reply");

  // A report shorter than a U2FHID header is not a packet at all and must not be answered -
  // answering would also invent a cid to answer on.
  const size_t before_short = fake::inCount();
  deliver(std::vector<uint8_t>(6, 0x00));
  CHECK_EQ(fake::inCount() - before_short, 0u, "short report dropped without reply");
}

// ---------------------------------------------------------------------------
// PING, framing in both directions
// ---------------------------------------------------------------------------

static void test_ping_framing() {
  begin("PING framing");
  fake::reset();
  std::vector<uint8_t> small(10);
  for (size_t i = 0; i < small.size(); ++i) small[i] = uint8_t(0xF0 + i);

  // Fits in one init frame.
  size_t before = fake::inCount();
  deliverAll(frame::message(g_cid, u2fhid::kCmdPing, small.data(), uint16_t(small.size())));
  CHECK_EQ(fake::inCount() - before, 1u, "short PING echoed in one report");
  checkEcho(before, g_cid, u2fhid::kCmdPing, small);

  // Exactly the init-frame payload size: 57 bytes in, one report back.
  fake::clearIn();
  before = fake::inCount();
  std::vector<uint8_t> exact(u2fhid::kInitPayload);
  for (size_t i = 0; i < exact.size(); ++i) exact[i] = uint8_t(i);
  deliverAll(frame::message(g_cid, u2fhid::kCmdPing, exact.data(), uint16_t(exact.size())));
  CHECK_EQ(fake::inCount() - before, 1u, "57-byte PING needs no continuation");
  checkEcho(before, g_cid, u2fhid::kCmdPing, exact);

  // Needs continuations in both directions: 200 bytes = 1 init + 3 continuations.
  fake::clearIn();
  before = fake::inCount();
  std::vector<uint8_t> big(200);
  for (size_t i = 0; i < big.size(); ++i) big[i] = uint8_t(i * 7 + 1);
  deliverAll(frame::message(g_cid, u2fhid::kCmdPing, big.data(), uint16_t(big.size())));
  CHECK_EQ(fake::inCount() - before, 4u, "200-byte PING echoes in four reports");
  checkEcho(before, g_cid, u2fhid::kCmdPing, big);

  // The largest message the transport admits. kRxMax is 1024 - the CTAP 2.1 §8 floor, "By default,
  // authenticators MUST support messages of at least 1024 bytes" - and the boundary is what this
  // pins down: changing the cap has to show up here as a changed number, not pass silently. The
  // report count is derived from kRxMax rather than written out, because the arithmetic (57 bytes
  // in the init frame, 59 in each continuation) is the thing being asserted, and a literal "7"
  // would have been a second place to remember the number when M4 raised it from 396.
  fake::clearIn();
  before = fake::inCount();
  std::vector<uint8_t> maxed(u2f::transport::kRxMax);
  for (size_t i = 0; i < maxed.size(); ++i) maxed[i] = uint8_t(i * 3);
  const size_t maxed_reports =
      1 + (size_t(u2f::transport::kRxMax - u2fhid::kInitPayload) + u2fhid::kContPayload - 1) /
              u2fhid::kContPayload;
  deliverAll(frame::message(g_cid, u2fhid::kCmdPing, maxed.data(), uint16_t(maxed.size())));
  CHECK_EQ(fake::inCount() - before, maxed_reports, "kRxMax-byte PING echoes in that many reports");
  checkEcho(before, g_cid, u2fhid::kCmdPing, maxed);
  if (fake::inCount() > before) {
    const uint8_t* last = fake::inReport(fake::inCount() - 1);
    CHECK_EQ(last[4], maxed_reports - 2, "last continuation sequence number");
  }

  // One byte over the cap is refused with ERR_INVALID_LEN, not truncated or buffered past
  // the end of the reassembly buffer.
  fake::clearIn();
  before = fake::inCount();
  std::vector<uint8_t> over(u2f::transport::kRxMax + 1, 0x11);
  deliver(frame::init(g_cid, u2fhid::kCmdPing, over.data(),
                      uint16_t(u2f::transport::kRxMax + 1)));
  CHECK_EQ(errorOf(before, g_cid, "oversize answered on the sending cid"),
           u2fhid::Error::kErrInvalidLen, "oversize message is ERR_INVALID_LEN");
  CHECK_EQ(fake::inCount() - before, 1u, "oversize message produces exactly one reply");

  // A refused message must not leave a transaction open, so the channel still works after.
  fake::clearIn();
  before = fake::inCount();
  deliverAll(frame::message(g_cid, u2fhid::kCmdPing, small.data(), uint16_t(small.size())));
  CHECK_EQ(fake::inCount() - before, 1u, "channel usable after an oversize message");
}

// ---------------------------------------------------------------------------
// Sequence errors, busy channel, SYNC
// ---------------------------------------------------------------------------

static void test_sequence_and_busy() {
  begin("sequence and busy");
  fake::reset();
  std::vector<uint8_t> body(120, 0x33);

  // A continuation with the wrong sequence number ends the transaction (spec 2.5.4).
  size_t before = fake::inCount();
  deliver(startMessage(g_cid, body));
  CHECK_EQ(fake::inCount() - before, 0u, "partial message produces no reply");
  deliver(frame::cont(g_cid, 1, body.data() + u2fhid::kInitPayload, u2fhid::kContPayload));
  CHECK_EQ(errorOf(before, g_cid, "sequence error answered on the offending cid"),
           u2fhid::Error::kErrInvalidSeq, "out-of-order continuation is ERR_INVALID_SEQ");
  CHECK_EQ(fake::inCount() - before, 1u, "sequence error is the only reply");

  // An init frame where a continuation was due is also a sequence error, and the partial
  // message goes with it.
  fake::clearIn();
  before = fake::inCount();
  deliver(startMessage(g_cid, body));
  const std::vector<uint8_t> small = {1, 2, 3, 4};
  deliver(frame::init(g_cid, u2fhid::kCmdPing, small.data(), uint16_t(small.size())));
  CHECK_EQ(errorOf(before, g_cid, "init during continuation answered"),
           u2fhid::Error::kErrInvalidSeq,
           "init where a continuation was due is ERR_INVALID_SEQ");

  // While one channel has a transaction open, another channel gets ERR_CHANNEL_BUSY: a U2F
  // transaction is atomic and locks the device (spec 2.5.1).
  fake::clearIn();
  const uint32_t other = openChannel(0x30);
  CHECK(other != 0 && other != g_cid, "second channel allocated for the busy test");
  fake::clearIn();
  before = fake::inCount();
  deliver(startMessage(g_cid, body));
  const std::vector<uint8_t> other_body = {9, 9};
  deliver(frame::init(other, u2fhid::kCmdPing, other_body.data(),
                      uint16_t(other_body.size())));
  CHECK_EQ(errorOf(before, other, "busy error answered on the second channel's cid"),
           u2fhid::Error::kErrChannelBusy, "second channel while busy is ERR_CHANNEL_BUSY");

  // A SYNC on a cid that is not the active one does not abort anything: the device is locked,
  // so it too comes back as busy (spec 2.5.3 lets a SYNC on the *active* channel abort).
  fake::clearIn();
  before = fake::inCount();
  const std::vector<uint8_t> sync_payload = {0x0C, 0x0C};
  deliver(frame::init(0x12345678, u2fhid::kCmdSync, sync_payload.data(),
                      uint16_t(sync_payload.size())));
  CHECK_EQ(fake::inCount() - before, 1u, "SYNC while busy answered once");

  // The busy replies left the first transaction open, so finishing it now works - which is
  // what a host that retries the stalled packets sees.
  fake::clearIn();
  before = fake::inCount();
  finishMessage(g_cid, body);
  CHECK_EQ(fake::inCount() - before, 3u, "120-byte message completes as 3 reports");
  checkEcho(before, g_cid, u2fhid::kCmdPing, body);
}

static void test_sync_abort() {
  begin("SYNC abort");
  fake::reset();
  std::vector<uint8_t> body(150, 0x77);

  // Spec 2.5.3: a SYNC carrying the active channel's id aborts that transaction and flushes
  // what was buffered; the SYNC itself is echoed.
  size_t before = fake::inCount();
  deliver(startMessage(g_cid, body));
  const std::vector<uint8_t> sync_payload = {0x0C, 0x0C};
  deliver(frame::init(g_cid, u2fhid::kCmdSync, sync_payload.data(),
                      uint16_t(sync_payload.size())));
  host::Reply r;
  if (replyFrom(before, &r)) {
    CHECK_EQ(r.cmd, u2fhid::kCmdSync, "SYNC echoed");
    CHECK_EQ(r.cid, g_cid, "SYNC echo on the aborted channel");
    CHECK(r.payload == sync_payload, "SYNC payload echoed");
  }
  CHECK_EQ(fake::inCount() - before, 1u, "aborted message sends nothing");

  // The flushed buffer is really gone: the aborted message's continuations are orphans now
  // and must be ignored, and the channel must still be usable.
  fake::clearIn();
  before = fake::inCount();
  deliver(frame::cont(g_cid, 0, body.data(), u2fhid::kContPayload));
  CHECK_EQ(fake::inCount() - before, 0u, "continuations of an aborted message ignored");
  const std::vector<uint8_t> small = {1, 2, 3, 4};
  deliverAll(frame::message(g_cid, u2fhid::kCmdPing, small.data(), uint16_t(small.size())));
  CHECK_EQ(fake::inCount() - before, 1u, "channel usable after a SYNC abort");
}

static void test_rx_timeout() {
  begin("partial-message timeout");
  fake::reset();
  std::vector<uint8_t> body(120, 0x42);

  // A message that stalls mid-way must be backed out within the timeout window (spec 2.5.2)
  // and the channel told, rather than holding the device locked forever.
  size_t before = fake::inCount();
  deliver(startMessage(g_cid, body));
  CHECK_EQ(fake::inCount() - before, 0u, "partial message silent so far");

  // Just inside the window nothing fires. This is the half of the boundary a sleep-based test
  // on real hardware cannot pin down.
  fake::tickMs(kRxTimeoutTickMs - 2);
  u2f::transport::service();
  CHECK_EQ(fake::inCount() - before, 0u, "no timeout before the deadline");

  fake::tickMs(2);
  u2f::transport::service();
  CHECK_EQ(errorOf(before, g_cid, "timeout answered on the stalled channel"),
           u2fhid::Error::kErrMsgTimeout, "stalled message is ERR_MSG_TIMEOUT");
  CHECK_EQ(fake::inCount() - before, 1u, "timeout reported once");

  // A continuation restarts the deadline, so a slow but live host is not timed out.
  fake::clearIn();
  before = fake::inCount();
  deliver(startMessage(g_cid, body));
  fake::tickMs(400);
  deliver(frame::cont(g_cid, 0, body.data() + u2fhid::kInitPayload, u2fhid::kContPayload));
  fake::tickMs(400);
  u2f::transport::service();
  CHECK_EQ(fake::inCount() - before, 0u, "continuation restarts the deadline");
  fake::tickMs(2000);
  u2f::transport::service();
  CHECK_EQ(fake::inCount() - before, 1u, "stalled again after the restart, timed out");
  fake::clearIn();
}

// ---------------------------------------------------------------------------
// WINK, MSG before a backend exists
// ---------------------------------------------------------------------------

static void test_wink() {
  begin("WINK");
  fake::reset();
  fake::clearWink();
  // Its own channel: the tests before this one advance the clock by seconds, which is not
  // nothing in the build that overrides the idle window down to 3000 ms.
  const uint32_t cid = openChannel(0x31);
  CHECK(cid != 0, "channel for WINK");

  // On this board WINK is neither advertised nor accepted, because nothing blinks
  // (kSupportsWink in include/u2f_transport.h). The answer for a command that is not
  // implemented is ERR_INVALID_CMD, and no led may be driven.
  const size_t before = fake::inCount();
  deliver(frame::init(cid, u2fhid::kCmdWink, nullptr, 0));
  if constexpr (u2f::transport::kSupportsWink) {
    host::Reply r;
    if (replyFrom(before, &r)) CHECK_EQ(r.cmd, u2fhid::kCmdWink, "WINK accepted");
    fake::tickMs(2000);  // let the blink pattern run out
    u2f::transport::service();
    CHECK(fake::winkLedCalls() > 0, "WINK drove the led");
    CHECK_EQ(fake::winkLedLast(), false, "WINK leaves the led off");
  } else {
    CHECK_EQ(errorOf(before, cid, "WINK answered on the cid"), u2fhid::Error::kErrInvalidCmd,
             "WINK is ERR_INVALID_CMD while no led is driven");
    CHECK_EQ(fake::winkLedCalls(), 0u, "no led activity while WINK is unsupported");
  }

  // An unknown command byte on a live channel is ERR_INVALID_CMD too.
  fake::clearIn();
  const size_t before_unknown = fake::inCount();
  deliver(frame::init(cid, 0x80 | 0x7F, nullptr, 0));
  CHECK_EQ(errorOf(before_unknown, cid, "unknown cmd answered"),
           u2fhid::Error::kErrInvalidCmd, "unknown cmd is ERR_INVALID_CMD");
}

static void test_msg_without_backend() {
  begin("MSG before M3");
  fake::reset();
  const uint32_t cid = openChannel(0x32);
  CHECK(cid != 0, "channel for MSG");

  // Until the U2F backend is installed (M3), MSG is a command this device does not implement,
  // which the spec wants reported rather than ignored.
  const size_t before = fake::inCount();
  const std::vector<uint8_t> apdu = {0x00, 0x03, 0x00, 0x00, 0x00};
  deliverAll(frame::message(cid, u2fhid::kCmdMsg, apdu.data(), uint16_t(apdu.size())));
  CHECK_EQ(errorOf(before, cid, "MSG without a backend answered"),
           u2fhid::Error::kErrInvalidCmd, "MSG without a backend is ERR_INVALID_CMD");
}

// ---------------------------------------------------------------------------
// Channel lifetime
// ---------------------------------------------------------------------------

static void test_channel_lifetime() {
  begin("channel lifetime");
  fake::reset();
  const std::vector<uint8_t> ping = {5};

  // Expire whatever earlier tests allocated, so the table starts empty here. (The whole
  // suite shares one transport for that reason - see the note at the top of the file.)
  fake::tickMs(kIdleMs + 10);

  uint32_t cids[8] = {0};
  for (int i = 0; i < 8; ++i) cids[i] = openChannel(uint8_t(0x40 + i));
  bool all_valid = true;
  for (int i = 0; i < 8; ++i) {
    if (cids[i] == 0) all_valid = false;
    for (int j = 0; j < i; ++j)
      if (cids[i] == cids[j]) all_valid = false;
  }
  CHECK(all_valid, "eight distinct channels allocated");
  CHECK_EQ(fake::inCount(), 8u, "eight INIT replies");

  // A ninth channel while every slot is live: the U2F HID error list has no "no channel
  // available" code (that exists only in CTAP), so ERR_OTHER is the honest answer.
  fake::clearIn();
  const size_t before_full = fake::inCount();
  const std::vector<uint8_t> n = frame::nonce(0x7E);
  deliver(frame::init(u2fhid::kCidBroadcast, u2fhid::kCmdInit, n.data(), uint16_t(n.size())));
  CHECK_EQ(errorOf(before_full, u2fhid::kCidBroadcast, "ninth INIT answered on broadcast"),
           u2fhid::Error::kErrOther, "no free channel is ERR_OTHER");

  // Serving a channel keeps it alive, so an active client never loses its channel under it.
  fake::clearIn();
  const size_t before_touch = fake::inCount();
  fake::tickMs(kIdleMs - 2000);
  deliverAll(frame::message(cids[0], u2fhid::kCmdPing, ping.data(), uint16_t(ping.size())));
  CHECK_EQ(fake::inCount() - before_touch, 1u, "active channel still served near the limit");

  // Once everything idles out, those cids are gone (ERR_INVALID_CID) and INIT allocates
  // again. Without the expiry the table would stay jammed forever: U2F HID has no command
  // that releases a channel.
  fake::clearIn();
  fake::tickMs(kIdleMs + 1);
  const size_t before_dead = fake::inCount();
  deliverAll(frame::message(cids[0], u2fhid::kCmdPing, ping.data(), uint16_t(ping.size())));
  CHECK_EQ(errorOf(before_dead, cids[0], "idle channel answered with an error"),
           u2fhid::Error::kErrInvalidCid, "idle channel is ERR_INVALID_CID");

  fake::clearIn();
  const size_t after_expiry = fake::inCount();
  const std::vector<uint8_t> n2 = frame::nonce(0x7F);
  deliver(frame::init(u2fhid::kCidBroadcast, u2fhid::kCmdInit, n2.data(), uint16_t(n2.size())));
  host::Reply revived;
  if (replyFrom(after_expiry, &revived) && revived.payload.size() == u2fhid::kInitRespSize) {
    CHECK_EQ(revived.cmd, u2fhid::kCmdInit, "INIT allocates again once channels idled out");
    CHECK(u2fhid::read_be32(revived.payload.data() + 8) != 0, "channel reallocated");
  }

#if U2F_CHANNEL_IDLE_MS == 3000
  // This binary is the one built with the override from run_host_tests.sh. These two checks
  // are what proves the transport reads the override: on the default build the same 3001 ms
  // must leave a channel alive, and here it must not.
  fake::clearIn();
  const uint32_t quick = openChannel(0x11);
  fake::clearIn();
  fake::tickMs(2999);
  const size_t alive_before = fake::inCount();
  deliverAll(frame::message(quick, u2fhid::kCmdPing, ping.data(), uint16_t(ping.size())));
  CHECK_EQ(fake::inCount() - alive_before, 1u, "override: alive just under 3000 ms");
  fake::clearIn();
  // That ping was a served command, so it restarted the idle window - the expiry has to be
  // measured from it, not from the channel's creation.
  fake::tickMs(kIdleMs + 2);
  const size_t dead_before = fake::inCount();
  deliverAll(frame::message(quick, u2fhid::kCmdPing, ping.data(), uint16_t(ping.size())));
  CHECK_EQ(errorOf(dead_before, quick, "override: expired channel"),
           u2fhid::Error::kErrInvalidCid, "override: dead just over 3000 ms");
  fake::clearIn();
#else
  // Default build: 3001 ms of idleness is not expiry - that is the number the shipping
  // firmware uses, and the value the override build contradicts on purpose.
  fake::clearIn();
  const uint32_t slow = openChannel(0x12);
  fake::clearIn();
  fake::tickMs(3001);
  const size_t alive_before = fake::inCount();
  deliverAll(frame::message(slow, u2fhid::kCmdPing, ping.data(), uint16_t(ping.size())));
  CHECK_EQ(fake::inCount() - alive_before, 1u, "default: 3001 ms of idle is not expiry");
  fake::clearIn();
#endif
}

static void test_clock_wrap() {
  begin("clock wrap");
  fake::reset();

  // Every timeout in the transport compares time as (int32_t)(now - then), which is what
  // keeps them working when millis() rolls over from 0xFFFFFFFF to 0. Testing it means
  // getting the virtual clock to the rollover, and that has to be done from an empty channel
  // table: setting the clock far forward in one step is a discontinuity, and a discontinuity
  // bigger than 2^31 ms makes (int32_t)(now - last_ms) come out small and positive, so every
  // stale channel looks freshly used and INIT finds no free slot. That is not something a
  // real millis() can do - it only ever counts upward through the rollover - but it is why
  // this test runs before anything has allocated a channel, and why the clock is only
  // *advanced* from here on.
  fake::setTimeMs(0xFFFFFFF0u);
  const uint32_t cid = openChannel(0x60);
  CHECK(cid != 0, "INIT works just before the rollover");

  const size_t before = fake::inCount();
  const std::vector<uint8_t> ping = {7, 7, 7};
  deliverAll(frame::message(cid, u2fhid::kCmdPing, ping.data(), uint16_t(ping.size())));
  CHECK_EQ(fake::inCount() - before, 1u, "channel still alive just before the rollover");

  // Stall a message whose deadline is on the other side of the rollover, then walk the clock
  // across it by counting, the way the hardware does.
  fake::clearIn();
  const size_t before_stall = fake::inCount();
  std::vector<uint8_t> body(120, 0x01);
  deliver(startMessage(cid, body));
  fake::tickMs(200);  // the counter itself wraps here
  u2f::transport::service();
  CHECK_EQ(fake::inCount() - before_stall, 0u, "no timeout before the wrapped deadline");
  fake::tickMs(500);
  u2f::transport::service();
  CHECK_EQ(errorOf(before_stall, cid, "timeout after the wrap"), u2fhid::Error::kErrMsgTimeout,
           "timeout fires across the rollover");

  // The channel itself survives the rollover too - it was stamped just before it and served
  // after it, which is the ordinary case for a key left plugged in for 50 days.
  const size_t after_wrap = fake::inCount();
  deliverAll(frame::message(cid, u2fhid::kCmdPing, ping.data(), uint16_t(ping.size())));
  CHECK_EQ(fake::inCount() - after_wrap, 1u, "channel alive after the rollover");
  fake::clearIn();
}

// ---------------------------------------------------------------------------
// APDU layer
// ---------------------------------------------------------------------------

namespace {
std::vector<uint8_t> g_seen_data;
u2f::apdu::Request g_req;
bool g_parsed = false;
uint16_t g_parse_sw = 0;
uint16_t g_payload_len = 0;
}  // namespace

// Stands in for the M3 backend: records what the transport handed over and answers through
// the APDU layer's response framing, which is part of what is under test.
static void testBackend(uint32_t cid, const uint8_t* payload, uint16_t len) {
  g_payload_len = len;
  g_parse_sw = 0;
  g_parsed = u2f::apdu::parse(payload, len, &g_req, &g_parse_sw);
  g_seen_data.assign(g_req.data, g_req.data + (g_parsed ? g_req.len : 0));
  if (!g_parsed) {
    u2f::apdu::respond(cid, g_parse_sw);
    return;
  }
  if (g_req.ins == u2f::apdu::kInsVersion) {
    static const uint8_t kVersion[u2f::apdu::kVersionLen] = {'U', '2', 'F', '_', 'V', '2'};
    u2f::apdu::respond(cid, kVersion, u2f::apdu::kVersionLen, u2f::apdu::kSwNoError);
  } else {
    u2f::apdu::respond(cid, u2f::apdu::kSwInsNotSupported);
  }
}

// Index of the first IN report from `from` that is not a CTAPHID_KEEPALIVE for `cid`.
//
// A command that waits on the presence gate now answers with KEEPALIVE reports before its real
// reply (§11.2.9.1.7, and the reason M4 added them), and a KEEPALIVE "does not constitute a
// response and does therefore not end an ongoing transaction" - so anything asking "what did the
// device answer" has to step over them. They are always one report each (BCNT 1) and always ahead
// of the reply, never inside it, which is what makes skipping a prefix correct.
static size_t skipKeepalive(size_t from, uint32_t cid) {
  size_t i = from;
  while (i < fake::inCount()) {
    const uint8_t* rep = fake::inReport(i);
    if (u2fhid::read_be32(rep) != cid || rep[4] != u2fhid::kCmdKeepalive) break;
    i++;
  }
  return i;
}

// Sends one request APDU as a U2FHID_MSG and returns the reply payload (data + SW1 SW2).
static std::vector<uint8_t> sendApdu(uint32_t cid, const std::vector<uint8_t>& apdu) {
  fake::clearIn();
  const size_t before = fake::inCount();
  deliverAll(frame::message(cid, u2fhid::kCmdMsg, apdu.data(), uint16_t(apdu.size())));
  host::Reply r;
  if (!replyFrom(skipKeepalive(before, cid), &r)) return {};
  return r.payload;
}

static bool isSw(const std::vector<uint8_t>& reply, uint16_t sw) {
  return reply.size() == 2 && reply[0] == uint8_t(sw >> 8) && reply[1] == uint8_t(sw & 0xFF);
}

static void test_apdu_parse() {
  begin("APDU parse");
  fake::reset();
  u2f::transport::setMsgHandler(testBackend);

  // A fresh channel: the lifetime test above deliberately expired the earlier ones.
  const uint32_t cid = openChannel(0x70);
  CHECK(cid != 0, "channel for APDU tests");

  // U2F_VERSION in the legacy HID form (Raw Message Formats section 9): 00 03 00 00 followed
  // by 00 00 00 00 000 - an LC of 0x0000 plus an extended Le. Clients are allowed to keep
  // sending it, and the general rules accept it without a special case.
  std::vector<uint8_t> reply =
      sendApdu(cid, {0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
  CHECK(g_parsed, "legacy U2F_VERSION parses");
  CHECK_EQ(g_req.cla, u2f::apdu::kClaU2f, "class");
  CHECK_EQ(g_req.ins, u2f::apdu::kInsVersion, "instruction");
  CHECK_EQ(g_req.len, 0u, "no command data");
  CHECK(g_req.le_present, "legacy form carries an Le");
  CHECK_EQ(g_req.le, 65536u, "an extended Le of 0x0000 means 65536");
  CHECK(reply.size() == u2f::apdu::kVersionLen + 2 &&
            memcmp(reply.data(), "U2F_V2", u2f::apdu::kVersionLen) == 0 &&
            reply[u2f::apdu::kVersionLen] == 0x90 && reply[u2f::apdu::kVersionLen + 1] == 0x00,
        "U2F_VERSION answers 'U2F_V2' + SW 9000");

  // Header only: no LC, no Le (3.1.2 allows a missing Le for commands not expected to return
  // data, and this has neither).
  sendApdu(cid, {0x00, 0x03, 0x00, 0x00});
  CHECK(g_parsed, "header-only APDU parses");
  CHECK(!g_req.le_present, "no Le when nothing follows the header");
  CHECK_EQ(g_req.len, 0u, "no data");

  // Short LC followed by a short Le of 0x00, which means 256 and not 0 - easy to get wrong,
  // which is why it is spelled out here.
  sendApdu(cid, {0x00, 0x02, 0x03, 0x04, 0x05, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x00});
  CHECK(g_parsed, "short LC + short Le parses");
  CHECK_EQ(g_req.len, 5u, "short LC read as the data length");
  CHECK(g_seen_data == std::vector<uint8_t>({0xA1, 0xA2, 0xA3, 0xA4, 0xA5}), "data bytes");
  CHECK(g_req.le_present, "Le present");
  CHECK_EQ(g_req.le, 256u, "short Le of 0 means 256");

  // Short LC with no Le at all.
  sendApdu(cid, {0x00, 0x02, 0x00, 0x01, 0x02, 0xBB, 0xCC});
  CHECK(g_parsed, "short LC without Le parses");
  CHECK_EQ(g_req.len, 2u, "two data bytes");
  CHECK(!g_req.le_present, "no Le");

  // Extended LC with data, plus an extended Le.
  sendApdu(cid, {0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x03, 0x0D, 0x0E, 0x0F, 0x00, 0x00});
  CHECK(g_parsed, "extended LC parses");
  CHECK_EQ(g_req.len, 3u, "extended LC read as the data length");
  CHECK(g_seen_data == std::vector<uint8_t>({0x0D, 0x0E, 0x0F}), "extended data bytes");
  CHECK_EQ(g_req.le, 65536u, "extended Le 0x0000 means 65536");

  // No data, extended LC of zero, extended Le with a real value.
  sendApdu(cid, {0x00, 0x02, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01, 0x00});
  CHECK(g_parsed, "zero extended LC with extended Le parses");
  CHECK_EQ(g_req.len, 0u, "no data");
  CHECK_EQ(g_req.le, 256u, "extended Le 0x0100");

  // A lone 0x00 after the header is a short Le meaning 256, not an extended length.
  sendApdu(cid, {0x00, 0x02, 0x00, 0x00, 0x00});
  CHECK(g_parsed, "lone zero byte is a short Le");
  CHECK(g_req.le_present, "Le flagged present");
  CHECK_EQ(g_req.le, 256u, "lone zero Le means 256");

  // Broken framing gets a status word instead of being treated as a command.
  reply = sendApdu(cid, {0x00, 0x01, 0x00});
  CHECK(!g_parsed, "truncated header refused");
  CHECK_EQ(g_parse_sw, u2f::apdu::kSwWrongLength, "truncated header is SW_WRONG_LENGTH");
  CHECK(isSw(reply, u2f::apdu::kSwWrongLength), "SW_WRONG_LENGTH reaches the host");

  sendApdu(cid, {0x00, 0x01, 0x00, 0x00, 0x05, 0xA1, 0xA2});
  CHECK(!g_parsed, "data shorter than LC refused");
  CHECK_EQ(g_parse_sw, u2f::apdu::kSwWrongLength, "short data is SW_WRONG_LENGTH");

  sendApdu(cid, {0x00, 0x01, 0x00, 0x00, 0x00, 0x00});
  CHECK(!g_parsed, "two trailing bytes behind a 0x00 first byte refused");
  CHECK_EQ(g_parse_sw, u2f::apdu::kSwWrongLength, "two bytes after 0x00 is SW_WRONG_LENGTH");

  sendApdu(cid, {0x00, 0x02, 0x00, 0x00, 0x01, 0xAB, 0x00, 0xCD});
  CHECK(!g_parsed, "bytes after a single Le byte refused");
  CHECK_EQ(g_parse_sw, u2f::apdu::kSwWrongLength, "trailing bytes after a short Le");

  // An unknown instruction still parses as an APDU; the reply carries nothing but the word.
  reply = sendApdu(cid, {0x00, 0x7F, 0x00, 0x00});
  CHECK(g_parsed, "unknown ins still parses as an APDU");
  CHECK(isSw(reply, u2f::apdu::kSwInsNotSupported), "SW_INS_NOT_SUPPORTED with no data");

  CHECK_EQ(g_payload_len, 4u, "handler saw the payload length");
}

static void test_apdu_response_framing() {
  begin("APDU response framing");
  fake::reset();
  const uint32_t cid = openChannel(0x80);
  CHECK(cid != 0, "channel for response framing");

  // The response producer appends SW1 SW2 while the message is being framed, so a report
  // boundary can fall between the two bytes of the status word. 56 bytes of data makes the
  // init report end exactly on SW1 and leaves SW2 for the continuation - the case that would
  // silently corrupt a REGISTER response if the pair were always written together.
  std::vector<uint8_t> data(56);
  for (size_t i = 0; i < data.size(); ++i) data[i] = uint8_t(i + 1);

  fake::clearIn();
  size_t before = fake::inCount();
  CHECK(u2f::apdu::respond(cid, data.data(), uint16_t(data.size()),
                           u2f::apdu::kSwConditionsNotSatisfied),
        "56-byte response sent");
  CHECK_EQ(fake::inCount() - before, 2u, "58-byte response spans two reports");
  host::Reply r;
  if (replyFrom(before, &r)) {
    CHECK_EQ(r.cmd, u2fhid::kCmdMsg, "APDU response rides on CMD_MSG");
    CHECK_EQ(r.payload.size(), 58u, "data + SW1 SW2");
    // The split this is about: the init report ends on SW1 (byte 63 of the report, the 57th
    // payload byte) and the continuation carries SW2 alone. Written as a pair in one place
    // either byte would land in the wrong report and the host would read a wrong status.
    CHECK_EQ(fake::inReport(before)[7 + 56], 0x69, "SW1 last byte of the init report");
    CHECK_EQ(fake::inReport(before + 1)[5], 0x85, "SW2 alone in the continuation");
    CHECK_EQ(fake::inReport(before + 1)[4], 0u, "that continuation is sequence 0");
    CHECK_EQ(r.payload[56], 0x69, "SW1 in the reassembled message");
    CHECK_EQ(r.payload[57], 0x85, "SW2 in the reassembled message");
    CHECK(memcmp(r.payload.data(), data.data(), data.size()) == 0, "data intact");
  }

  // A status word only: two bytes in one init report.
  fake::clearIn();
  before = fake::inCount();
  u2f::apdu::respond(cid, u2f::apdu::kSwNoError);
  CHECK_EQ(fake::inCount() - before, 1u, "SW-only response in one report");
  if (replyFrom(before, &r)) {
    CHECK(r.payload == std::vector<uint8_t>({0x90, 0x00}), "SW 9000 framed big-endian");
  }

  // A payload that fills an init report exactly, so the status word starts a fresh report as
  // a pair instead of being split.
  fake::clearIn();
  before = fake::inCount();
  std::vector<uint8_t> exact(u2fhid::kInitPayload, 0x5C);
  u2f::apdu::respond(cid, exact.data(), uint16_t(exact.size()), u2f::apdu::kSwNoError);
  CHECK_EQ(fake::inCount() - before, 2u, "57-byte payload needs a continuation for the SW");
  if (replyFrom(before, &r)) {
    CHECK_EQ(r.payload.size(), 59u, "57 data bytes + SW");
    const uint8_t* second = fake::inReport(before + 1);
    CHECK_EQ(second[5], 0x90, "SW1 at the start of the continuation");
    CHECK_EQ(second[6], 0x00, "SW2 next to it");
  }
}

static void test_send_pacing() {
  begin("send framing");
  fake::reset();
  const uint32_t cid = openChannel(0x90);
  CHECK(cid != 0, "channel for send framing");

  // sendFrom() pushes every frame of one message in a single call (the APDU layer relies on
  // it for multi-kilobyte REGISTER responses), while the receive side is deliberately one
  // report per service() call. Pinning the send shape here makes any later change of pacing
  // a visible change of behaviour rather than a silent one.
  std::vector<uint8_t> payload(140, 0x2B);
  fake::clearIn();
  const size_t before = fake::inCount();
  u2f::transport::send(cid, u2fhid::kCmdPing, payload.data(), uint16_t(payload.size()));
  CHECK_EQ(fake::inCount() - before, 3u, "140-byte message is 3 reports");
  const uint8_t* first = fake::inReport(before);
  CHECK_EQ(first[5], 0u, "BCNT high byte");
  CHECK_EQ(first[6], 140u, "BCNT low byte");
  CHECK_EQ(fake::inReport(before + 1)[4], 0u, "first continuation seq 0");
  CHECK_EQ(fake::inReport(before + 2)[4], 1u, "second continuation seq 1");
  fake::clearIn();
}

// ---------------------------------------------------------------------------
// U2F command layer: REGISTER and AUTHENTICATE
// ---------------------------------------------------------------------------
//
// These run the real handler (src/u2f_commands.cpp) end to end: an APDU arrives as U2FHID_MSG, the
// device makes a P-256 key, wraps it into a key handle, signs the registration with the built-in
// test attestation key, and the test verifies that signature with micro-ecc. Verification is the
// point - it is the only way to know the hash inputs are in the order and width the spec gives them
// rather than the order the implementation assumed, since both produce a well-formed signature.
//
// The two cases share state deliberately: AUTHENTICATE is exercised against the credential
// REGISTER produced, the way a relying party uses a token.
//
// Both builds of this suite compile the command layer with U2F_PRESENCE_TIMEOUT_MS=1000 (see
// run_host_tests.sh). A refused gate burns the whole presence timeout of virtual clock, and the
// shipping 10 s is longer than the 3 s channel idle window of the second build - the transport
// would correctly drop the channel between two cases and the failures would be about the test
// harness rather than about the device.

namespace {

bool g_presence_asserted = false;

bool fakePresenceSource() { return g_presence_asserted; }

// The credential REGISTER handed out, reused by the AUTHENTICATE cases.
std::vector<uint8_t> g_handle;
uint8_t g_pub[65] = {0};
bool g_registered = false;

// The two protocol parameters, filled with different ranges so that swapping challenge and
// application - the one transposition here that would still yield a valid-looking signature -
// fails the verification instead of passing unnoticed.
std::vector<uint8_t> challengeParam() {
  std::vector<uint8_t> v(32);
  for (size_t i = 0; i < v.size(); ++i) v[i] = static_cast<uint8_t>(0xC0 + i);
  return v;
}

std::vector<uint8_t> appParam() {
  std::vector<uint8_t> v(32);
  for (size_t i = 0; i < v.size(); ++i) v[i] = static_cast<uint8_t>(0xA0 + i);
  return v;
}

// One request APDU with a short LC, which is what every U2F request under 256 bytes uses.
std::vector<uint8_t> requestApdu(uint8_t ins, uint8_t p1, uint8_t p2,
                                 const std::vector<uint8_t>& data) {
  std::vector<uint8_t> a;
  a.push_back(0x00);
  a.push_back(ins);
  a.push_back(p1);
  a.push_back(p2);
  a.push_back(static_cast<uint8_t>(data.size()));
  a.insert(a.end(), data.begin(), data.end());
  return a;
}

// challenge(32) || application(32) || keyHandleLength(2, BE) || keyHandle (Raw Message
// Formats 5.1). `declared_len` is separate from handle.size() because a request whose two
// disagree is one of the cases under test.
std::vector<uint8_t> authenticateData(const std::vector<uint8_t>& app,
                                      const std::vector<uint8_t>& handle, uint16_t declared_len) {
  std::vector<uint8_t> d = challengeParam();
  d.insert(d.end(), app.begin(), app.end());
  d.push_back(static_cast<uint8_t>(declared_len >> 8));
  d.push_back(static_cast<uint8_t>(declared_len & 0xFF));
  d.insert(d.end(), handle.begin(), handle.end());
  return d;
}

// Minimal reader for ECDSA-Sig-Value, written independently of src/der.cpp: the response has to
// become r||s again for uECC_verify, and reading it back with the code that wrote it would prove
// nothing about the encoding.
bool derToRawSignature(const uint8_t* der, uint16_t len, uint8_t raw[64]) {
  memset(raw, 0, 64);
  if (len < 8 || der[0] != 0x30) return false;
  if (uint16_t(der[1]) + 2 != len) return false;  // no long-form length below 128 bytes
  uint16_t at = 2;
  for (int component = 0; component < 2; ++component) {
    if (at + 2 > len || der[at] != 0x02) return false;
    const uint16_t int_len = der[at + 1];
    if (int_len == 0 || int_len > 33 || at + 2 + int_len > len) return false;
    const uint8_t* body = der + at + 2;
    const uint16_t skip = (body[0] == 0x00) ? 1 : 0;  // the sign byte
    const uint16_t value_len = int_len - skip;
    if (value_len > 32) return false;
    memcpy(raw + component * 32 + (32 - value_len), body + skip, value_len);
    at += 2 + int_len;
  }
  return at == len;
}

// The counter field of an AUTHENTICATE response, or 0 when the reply is not a signed response
// (a status word alone is two bytes).
uint32_t authCounter(const std::vector<uint8_t>& reply) {
  if (reply.size() < 7u) return 0;
  return (uint32_t(reply[1]) << 24) | (uint32_t(reply[2]) << 16) | (uint32_t(reply[3]) << 8) |
         uint32_t(reply[4]);
}

}  // namespace

static void test_u2f_register() {
  begin("U2F REGISTER");
  fake::reset();
  fake_keystore::reset();
  g_presence_asserted = false;
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);

  const uint32_t cid = openChannel(0xA0);
  CHECK(cid != 0, "channel for REGISTER");

  // U2F_VERSION through the real command layer; the APDU cases above answered it from a stub.
  std::vector<uint8_t> reply =
      sendApdu(cid, {0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
  CHECK_EQ(reply.size(), size_t(u2f::apdu::kVersionLen) + 2u, "U2F_VERSION is data + SW");
  if (reply.size() == size_t(u2f::apdu::kVersionLen) + 2u) {
    CHECK(memcmp(reply.data(), "U2F_V2", u2f::apdu::kVersionLen) == 0, "version string U2F_V2");
    CHECK_EQ(reply[6], 0x90, "SW1 of U2F_VERSION");
    CHECK_EQ(reply[7], 0x00, "SW2 of U2F_VERSION");
  }

  reply = sendApdu(cid, {0x01, 0x03, 0x00, 0x00});
  CHECK(isSw(reply, u2f::apdu::kSwClaNotSupported), "class other than 0x00 refused");
  reply = sendApdu(cid, {0x00, 0x7F, 0x00, 0x00});
  CHECK(isSw(reply, u2f::apdu::kSwInsNotSupported), "instruction outside 01..03 refused");

  const std::vector<uint8_t> app = appParam();
  std::vector<uint8_t> data = challengeParam();
  data.insert(data.end(), app.begin(), app.end());

  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsRegister, 0x03, 0x00,
                                    std::vector<uint8_t>(63, 0x11)));
  CHECK(isSw(reply, u2f::apdu::kSwWrongLength), "REGISTER with 63 data bytes refused");

  // The gate comes before the key material, so an unattended request has to leave nothing behind
  // - not even the device's own wrap/mac pair, which is what the store call count shows.
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsRegister, 0x03, 0x00, data));
  CHECK(isSw(reply, u2f::apdu::kSwConditionsNotSatisfied), "REGISTER without presence refused");
  CHECK_EQ(fake_keystore::storeCalls(), 0u, "unattended REGISTER wrote nothing to storage");

  // P1 0x03 is the spec value and 0x00 is accepted because Windows 11 sends it (captured on the
  // wire, 2026-11-10); both are checked below. Anything else, and any P2, is refused before the
  // gate - the answer is about the request, not about the user.
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsRegister, 0x01, 0x00, data));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "unknown REGISTER P1 refused");
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsRegister, 0x03, 0x01, data));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "non-zero REGISTER P2 refused");

  g_presence_asserted = true;
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsRegister, 0x03, 0x00, data));

  // 0x05 || pub(65) || handleLen(1) || handle(96) || cert(kCertLen) || DER || SW(2), so the fixed
  // part is 163 + kCertLen + 2 and the length is that plus DER. DER is a range because a DER INTEGER
  // is minimal: encode_integer() drops leading zero bytes, so an r or s whose first byte happens to
  // be 0x00 encodes one byte shorter. 64..72 is the structural window; the old 70..72 was the common
  // case and not the only one - see the note in test_u2f_authenticate() below, where the same window
  // failed on luck.
  //
  // The certificate length and the DER offset come from kCertLen rather than the 498 bytes the bench
  // image happens to carry: doc/attestation/generate.sh writes a certificate whose DER length depends
  // on a random serial number, so a checkout that generated its own key would otherwise be misaligned
  // by a byte and fail for a reason that has nothing to do with the firmware.
  constexpr size_t kDerOffset = 163u + kCertLen;
  constexpr size_t kFixedBytes = kDerOffset + 2u;
  CHECK(reply.size() >= kFixedBytes + 64u && reply.size() <= kFixedBytes + 72u,
        "REGISTER response length");
  // Counted over the KEEPALIVE reports the presence wait sent, which are not part of the response:
  // the point of the count is the response's own framing, and a keepalive must not read as a
  // change to it.
  size_t response_reports = 0;
  for (size_t i = 0; i < fake::inCount(); i++) {
    if (fake::inReport(i)[4] != u2fhid::kCmdKeepalive) response_reports++;
  }
  CHECK_EQ(response_reports, 13u, "REGISTER response spans 13 reports");
  if (reply.size() < kFixedBytes + 64u || reply.size() > kFixedBytes + 72u) return;

  const uint16_t der_len = static_cast<uint16_t>(reply.size()) - kFixedBytes;
  CHECK_EQ(reply[0], 0x05, "reserved byte of a registration response is 0x05");
  CHECK_EQ(reply[1], 0x04, "user public key is an uncompressed point");
  CHECK_EQ(reply[66], u2f::keyhandle::kSize, "key handle length byte");
  CHECK(memcmp(reply.data() + 163, kCert, kCertLen) == 0,
        "attestation certificate is the one built into the image");
  CHECK_EQ(reply[kDerOffset], 0x30, "signature starts a DER SEQUENCE");
  CHECK_EQ(reply[reply.size() - 2], 0x90, "SW1 of a successful REGISTER");
  CHECK_EQ(reply[reply.size() - 1], 0x00, "SW2 of a successful REGISTER");

  g_handle.assign(reply.begin() + 67, reply.begin() + 67 + u2f::keyhandle::kSize);
  memcpy(g_pub, reply.data() + 1, sizeof(g_pub));

  uint8_t raw[64];
  CHECK(derToRawSignature(reply.data() + kDerOffset, der_len, raw), "registration DER decodes");
  CHECK(!(raw[0] == 0 && raw[32] == 0), "decoded registration signature is not all zero");

  // 4.2 "Registration Signature": 0x00 || application || challenge || keyHandle || userPublicKey.
  const uint8_t kZero = 0x00;
  u2f::Sha256Ctx ctx;
  u2f::sha256_init(&ctx);
  u2f::sha256_update(&ctx, &kZero, 1);
  u2f::sha256_update(&ctx, app.data(), 32);
  u2f::sha256_update(&ctx, challengeParam().data(), 32);
  u2f::sha256_update(&ctx, g_handle.data(), g_handle.size());
  u2f::sha256_update(&ctx, g_pub, sizeof(g_pub));
  uint8_t hash[32];
  u2f::sha256_final(&ctx, hash);
  CHECK_EQ(uECC_verify(kPub, hash, 32, raw, uECC_secp256r1()), 1,
           "registration signature verifies against the attestation key");
  g_registered = true;

  // A second registration for the same application must produce a different credential, not a
  // replay of the first: different key, different IV, therefore a different handle. This one
  // becomes the credential the AUTHENTICATE cases use, so both halves of it are taken together -
  // a handle from one credential and a public key from another would fail verification for a
  // reason that has nothing to do with the device.
  const std::vector<uint8_t> first_handle = g_handle;
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsRegister, 0x00, 0x00, data));
  CHECK(reply.size() >= 727u && reply.size() <= 735u, "P1=0x00 REGISTER also accepted");
  if (reply.size() >= 727u && reply.size() <= 735u) {
    g_handle.assign(reply.begin() + 67, reply.begin() + 67 + u2f::keyhandle::kSize);
    memcpy(g_pub, reply.data() + 1, sizeof(g_pub));
    CHECK(g_handle != first_handle, "two REGISTERs do not produce the same handle");
  }
}

static void test_u2f_authenticate() {
  begin("U2F AUTHENTICATE");
  fake::reset();
  const uint32_t cid = openChannel(0xB0);
  CHECK(cid != 0, "channel for AUTHENTICATE");
  if (!g_registered) {
    // Without a credential there is nothing to assert with; say so rather than reporting a suite
    // of failures that are all one upstream failure.
    CHECK(false, "AUTHENTICATE needs the credential REGISTER produced above");
    return;
  }
  const std::vector<uint8_t> app = appParam();
  g_presence_asserted = true;

  std::vector<uint8_t> reply = sendApdu(
      cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, authenticateData(app, g_handle, 96)));

  // 5.2: userPresence(1) || counter(4) || DER || SW(2), so 7 fixed bytes plus a DER that is 64..72
  // rather than a fixed 70..72 - see the note above the REGISTER length check. On 2026-11-17 that
  // window failed once in 32 runs of the same binary (in the cross-protocol case at the end of
  // test_ctap2_get_assertion) for no reason but luck: a DER INTEGER is minimal, so an r or s starting
  // with 0x00 encodes one byte shorter, and a 76-byte answer is a perfectly good assertion. The
  // length check is structural now; the DER decode and the signature verify are what judge it.
  CHECK(reply.size() >= 71u && reply.size() <= 79u, "AUTHENTICATE response length");
  if (reply.size() < 71u || reply.size() > 79u) return;
  CHECK_EQ(reply[0], 0x01, "user presence byte set");
  CHECK_EQ(reply[reply.size() - 2], 0x90, "SW1 of a successful AUTHENTICATE");
  CHECK_EQ(reply[reply.size() - 1], 0x00, "SW2 of a successful AUTHENTICATE");

  const uint32_t first = authCounter(reply);
  CHECK_EQ(first, 1u, "first signature on a device with an empty store carries counter 1");

  uint8_t raw[64];
  const uint16_t der_len = static_cast<uint16_t>(reply.size()) - 7u;
  CHECK(derToRawSignature(reply.data() + 5, der_len, raw), "assertion DER decodes");

  // 5.2 "Assertion Signature": application || userPresence || counter || challenge, signed by the
  // credential key that REGISTER handed out - not by the attestation key.
  const uint8_t presence_byte = 0x01;
  u2f::Sha256Ctx ctx;
  u2f::sha256_init(&ctx);
  u2f::sha256_update(&ctx, app.data(), 32);
  u2f::sha256_update(&ctx, &presence_byte, 1);
  u2f::sha256_update(&ctx, reply.data() + 1, 4);
  u2f::sha256_update(&ctx, challengeParam().data(), 32);
  uint8_t hash[32];
  u2f::sha256_final(&ctx, hash);
  CHECK_EQ(uECC_verify(g_pub + 1, hash, 32, raw, uECC_secp256r1()), 1,
           "assertion signature verifies against the registered public key");

  // Monotonic counter: every signature advances it, and the relying party's clone detection
  // depends on nothing else.
  reply = sendApdu(cid,
                   requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, authenticateData(app, g_handle, 96)));
  CHECK_EQ(authCounter(reply), first + 1, "second signature increments the counter");
  const uint32_t second = authCounter(reply);

  // A refused signature must not consume a counter value, or an attacker who can make the device
  // refuse can burn the range.
  g_presence_asserted = false;
  reply = sendApdu(cid,
                   requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, authenticateData(app, g_handle, 96)));
  CHECK(isSw(reply, u2f::apdu::kSwConditionsNotSatisfied), "AUTHENTICATE without presence refused");
  g_presence_asserted = true;
  reply = sendApdu(cid,
                   requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, authenticateData(app, g_handle, 96)));
  CHECK_EQ(authCounter(reply), second + 1, "a refused signature consumed no counter");
  const uint32_t third = authCounter(reply);

  // A handle minted for another application must not sign for this one - the application hash is
  // inside the wrapped blob for exactly this.
  std::vector<uint8_t> other_app(32, 0x5A);
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00,
                                    authenticateData(other_app, g_handle, 96)));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "handle refused for a different application");

  // Same for a handle that was tampered with: the MAC is checked before anything is decrypted.
  std::vector<uint8_t> tampered = g_handle;
  tampered[tampered.size() - 1] ^= 0x01;
  reply = sendApdu(cid,
                   requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, authenticateData(app, tampered, 96)));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "tampered handle refused");

  // Check-only (P1 0x07): the client is asking whether this token knows the handle, before it
  // prompts anyone. The answer clients act on is 0x6985 for "yes, it would need a touch" - and
  // 0x6A80 when the handle is not ours, which is the distinction the whole query is for.
  g_presence_asserted = false;  // check-only must not wait for a touch that never comes
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x07, 0x00,
                                    authenticateData(app, g_handle, 96)));
  CHECK(isSw(reply, u2f::apdu::kSwConditionsNotSatisfied), "check-only on our handle says 6985");
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x07, 0x00,
                                    authenticateData(other_app, g_handle, 96)));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "check-only on a foreign handle says 6A80");
  g_presence_asserted = true;
  reply = sendApdu(cid,
                   requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, authenticateData(app, g_handle, 96)));
  CHECK_EQ(authCounter(reply), third + 1, "check-only consumed no counter");
  const uint32_t fourth = authCounter(reply);

  // Malformed requests.
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00,
                                    authenticateData(app, g_handle, 95)));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "declared handle length below the real one refused");
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00,
                                    authenticateData(app, g_handle, 0)));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "zero-length handle refused");
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00,
                                    authenticateData(app, g_handle, 300)));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "handle length above 255 refused");
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x08, 0x00,
                                    authenticateData(app, g_handle, 96)));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "P1 0x08 not implemented");
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x01,
                                    authenticateData(app, g_handle, 96)));
  CHECK(isSw(reply, u2f::apdu::kSwWrongData), "non-zero AUTHENTICATE P2 refused");

  std::vector<uint8_t> short_frame = challengeParam();
  short_frame.insert(short_frame.end(), app.begin(), app.end());  // 64 bytes, no length or handle
  reply = sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, short_frame));
  CHECK(isSw(reply, u2f::apdu::kSwWrongLength), "AUTHENTICATE shorter than 66 bytes refused");

  // The one branch that cannot be reached by a well-behaved store: the counter could not be
  // persisted, so signing would risk a value below one a relying party has already seen.
  fake_keystore::failNextStore(true);
  reply = sendApdu(cid,
                   requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, authenticateData(app, g_handle, 96)));
  CHECK(isSw(reply, u2f::apdu::kSwConditionsNotSatisfied),
        "AUTHENTICATE refuses when the counter cannot be stored");
  reply = sendApdu(cid,
                   requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, authenticateData(app, g_handle, 96)));
  CHECK_EQ(authCounter(reply), fourth + 1, "the refused counter value was not skipped or reused");
}

// ---------------------------------------------------------------------------
// CTAP2: the canonical CBOR writer, CTAPHID_CBOR, authenticatorGetInfo
// ---------------------------------------------------------------------------

namespace {

// A second CBOR implementation, this one a reader, written here for the same reason the DER reader
// above is: decoding a response with the code that encoded it proves nothing about the bytes that
// would go on the wire. It is deliberately strict in the ways CTAP 2.1 §8 asks a decoder to be -
// argument heads no wider than the value needs, definite lengths only - so a writer that padded a
// head fails here instead of round-tripping with its own mistake.
struct CborReader {
  const uint8_t* p = nullptr;
  size_t n = 0;
  size_t at = 0;
  bool bad = false;

  bool need(size_t k) {
    if (at + k > n) {
      bad = true;
      return false;
    }
    return true;
  }

  bool head(unsigned want_major, uint64_t* arg) {
    if (bad || !need(1)) return false;
    const unsigned major = uint8_t(p[at] >> 5);
    const unsigned info = p[at] & 0x1Fu;
    at++;
    if (major != want_major || info == 31u) {  // 31 = indefinite length, forbidden by §8
      bad = true;
      return false;
    }
    if (info < 24u) {
      *arg = info;
      return true;
    }
    size_t extra = 0;
    if (info == 24u) extra = 1;
    else if (info == 25u) extra = 2;
    else if (info == 26u) extra = 4;
    else {
      bad = true;  // 27 and up do not occur in CTAP2
      return false;
    }
    if (!need(extra)) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < extra; i++) v = (v << 8) | p[at + i];
    // "Integers MUST be encoded as small as possible": 30 in one byte is canonical, 0x18 0x1E is
    // not, and accepting the second would let a non-canonical writer pass.
    const uint64_t smallest = (extra == 1) ? 24u : (extra == 2) ? 256u : 65536u;
    if (v < smallest) {
      bad = true;
      return false;
    }
    at += extra;
    *arg = v;
    return true;
  }

  bool unsignedInt(uint64_t* v) { return head(0, v); }

  bool stringOf(unsigned major, const uint8_t** out, size_t* len) {
    uint64_t l = 0;
    if (!head(major, &l) || !need(size_t(l))) return false;
    *out = p + at;
    *len = size_t(l);
    at += size_t(l);
    return true;
  }

  bool textIs(const char* s) {
    const uint8_t* b = nullptr;
    size_t l = 0;
    if (!stringOf(3, &b, &l)) return false;
    const size_t want = strlen(s);
    return l == want && memcmp(b, s, want) == 0;
  }

  bool boolean(bool* out) {
    if (bad || !need(1)) return false;
    if (p[at] == 0xF4u) *out = false;
    else if (p[at] == 0xF5u) *out = true;
    else {
      bad = true;
      return false;
    }
    at++;
    return true;
  }

  bool done() const { return !bad && at == n; }

  // Steps over one data item of any type. A reader that wants one member of a map needs this: the
  // entries before it have to be passed without knowing their shapes. Indefinite lengths are refused
  // rather than walked, because §8 forbids them on the wire.
  bool skipValue(unsigned depth = 0) {
    if (bad || depth > 4u) {  // CTAP2 replies nest at most map-in-map; deeper is a malformed reply
      bad = true;
      return false;
    }
    if (!need(1)) return false;
    const unsigned major = uint8_t(p[at] >> 5);
    const unsigned info = p[at] & 0x1Fu;
    if (major == 7u) {  // simple values and floats: no length follows, only the float's own bytes
      size_t extra = 0;
      if (info == 25u) extra = 2;
      else if (info == 26u) extra = 4;
      else if (info == 27u) extra = 8;
      else if (info >= 28u) {
        bad = true;  // 28-30 are reserved and 31 is the break code
        return false;
      }
      at++;
      if (!need(extra)) return false;
      at += extra;
      return true;
    }
    uint64_t arg = 0;
    if (!head(major, &arg)) return false;
    if (major <= 1u) return true;  // integer: the head above already consumed the whole item
    if (major == 2u || major == 3u) {
      if (!need(size_t(arg))) return false;
      at += size_t(arg);
      return true;
    }
    // The arg means something different per major type and each reading is a different distance: an
    // integer's arg is the value itself, so the head above already consumed the item; a byte/text
    // string's is a length in bytes; an array's is a count of items; and a map's is a count of
    // key/value pairs, so it holds twice as many items to step over. Misreading any of them lands
    // the reader in the middle of the next value rather than failing, which is what makes this worth
    // spelling out.
    const uint64_t items = (major == 5u) ? arg * 2u : arg;
    for (uint64_t i = 0; i < items; i++)
      if (!skipValue(depth + 1)) return false;
    return true;
  }
};

// Sends one CTAPHID_CBOR message and returns its payload (status byte first). Unlike sendApdu this
// cannot assume a single reply: KEEPALIVE reports may precede it, which is what the tests below are
// about, so the CBOR cases here are the ones where nothing is waiting on the gate.
std::vector<uint8_t> sendCbor(uint32_t cid, const std::vector<uint8_t>& body) {
  const size_t before = fake::inCount();
  deliverAll(frame::message(cid, u2fhid::kCmdCbor, body.data(), uint16_t(body.size())));
  host::Reply r;
  if (!replyFrom(skipKeepalive(before, cid), &r)) return {};
  CHECK_EQ(r.cmd, u2fhid::kCmdCbor, "the answer comes back as CTAPHID_CBOR");
  return r.payload;
}

}  // namespace

static void test_cbor_writer() {
  begin("CBOR writer");

  // The width boundaries of §8's "as small as possible" rule, one case per transition.
  struct {
    uint32_t v;
    const char* want;
    size_t n;
  } ints[] = {
      {0, "\x00", 1},
      {23, "\x17", 1},
      {24, "\x18\x18", 2},
      {255, "\x18\xFF", 2},
      {256, "\x19\x01\x00", 3},
      {65535, "\x19\xFF\xFF", 3},
      {65536, "\x1A\x00\x01\x00\x00", 5},
      {0xFFFFFFFFu, "\x1A\xFF\xFF\xFF\xFF", 5},
  };
  uint8_t buf[32];
  for (const auto& c : ints) {
    memset(buf, 0, sizeof(buf));
    u2f::cbor::Writer w(buf, sizeof(buf));
    CHECK(w.unsigned_int(c.v), "writer accepted an integer");
    CHECK_EQ(w.size(), c.n, "integer encoded at its canonical length");
    CHECK(memcmp(buf, c.want, c.n) == 0, "integer bytes are canonical CBOR");
  }

  {
    u2f::cbor::Writer w(buf, sizeof(buf));
    w.begin_map(3);
    w.text_string("rk");
    w.boolean(false);
    w.text_string("up");
    w.boolean(true);
    w.text_string("plat");
    w.boolean(false);
    const uint8_t want[] = {0xA3, 0x62, 'r', 'k', 0xF4,   0x62, 'u', 'p',
                            0xF5, 0x64, 'p', 'l', 'a', 't', 0xF4};
    CHECK(w.ok(), "map built");
    CHECK_EQ(w.size(), sizeof(want), "map length");
    CHECK(memcmp(buf, want, sizeof(want)) == 0, "map bytes match canonical CBOR");
  }
  {
    u2f::cbor::Writer w(buf, sizeof(buf));
    w.begin_array(2);
    w.text_string("FIDO_2_0");
    w.text_string("U2F_V2");
    const uint8_t want[] = {0x82, 0x68, 'F', 'I', 'D', 'O', '_', '2', '_', '0',
                            0x66, 'U',  '2', 'F', '_', 'V', '2'};
    CHECK(w.ok() && w.size() == sizeof(want) && memcmp(buf, want, sizeof(want)) == 0,
          "array of two text strings");
  }
  {
    u2f::cbor::Writer w(buf, sizeof(buf));
    w.begin_array(0);
    CHECK(w.ok() && w.size() == 1u && buf[0] == 0x80, "the empty array is 0x80");
  }
  {
    uint8_t blob[24];
    memset(blob, 0xAB, sizeof(blob));
    u2f::cbor::Writer w(buf, sizeof(buf));
    w.byte_string(blob, 16);
    CHECK(w.ok() && w.size() == 17u && buf[0] == 0x50, "a 16-byte string is 0x50 plus sixteen");
    u2f::cbor::Writer w2(buf, sizeof(buf));
    w2.byte_string(blob, 24);
    CHECK(w2.ok() && w2.size() == 26u && buf[0] == 0x58 && buf[1] == 0x18,
          "a 24-byte string needs the one-byte length head");
  }
  {
    // Out of room is a hard failure, not a truncation: ok() stays false so a caller that checks it
    // once at the end cannot send half a message. ASan covers the other half - writing past the
    // buffer would stop the suite here rather than corrupt the next test.
    uint8_t tiny[2] = {0};
    u2f::cbor::Writer w(tiny, sizeof(tiny));
    CHECK(!w.unsigned_int(65536), "a five-byte integer does not fit in two bytes");
    CHECK(!w.ok(), "the writer stays failed after overflowing");
    CHECK(!w.text_string("usb"), "a later call does not resurrect it");
    CHECK(!w.begin_map(1), "nor does a head");
  }
}

// Reads the clientPin boolean out of a GetInfo reply by finding the encoded text key and looking at
// the byte after it: -1 when the key is not there, 0 false, 1 true. CborReader has had skipValue
// since the 0x14 case below needed it, and a walk would be the tidier shape; this one stays a byte
// hunt because clientPin is nested in the options sub-map and the hunt is three lines, and because
// the structure around it is already checked entry by entry in the case that calls it.
static int replyClientPin(const std::vector<uint8_t>& body) {
  static const uint8_t kKey[] = {0x69, 'c', 'l', 'i', 'e', 'n', 't', 'P', 'i', 'n'};
  for (size_t i = 0; i + sizeof(kKey) < body.size(); i++) {
    if (memcmp(body.data() + i, kKey, sizeof(kKey)) == 0) {
      const uint8_t v = body[i + sizeof(kKey)];
      if (v == 0xF5u) return 1;
      if (v == 0xF4u) return 0;
      return -1;
    }
  }
  return -1;
}

// Reads one integer member out of a GetInfo reply by walking the map and stepping over the entries
// in front of it; -1 when the member is absent or is not an integer. GetInfo's members are keyed by
// integer, not by name, so this is the only way to find one that does not hard-code where in the map
// it sits - which matters for 0x14 in particular, because its whole point is that its value changes
// between two replies while the token is in use.
static long replyUintMember(const std::vector<uint8_t>& body, uint64_t want_key) {
  if (body.size() < 2 || body[0] != u2f::ctap2::kOk) return -1;
  CborReader r{body.data() + 1, body.size() - 1};
  uint64_t entries = 0;
  if (!r.head(5, &entries)) return -1;
  for (uint64_t i = 0; !r.bad && i < entries; i++) {
    uint64_t key = 0;
    if (!r.unsignedInt(&key)) return -1;
    if (key == want_key) {
      uint64_t v = 0;
      return r.unsignedInt(&v) ? static_cast<long>(v) : -1;
    }
    if (!r.skipValue()) return -1;
  }
  return -1;
}

// The resident-credential seam on its own, before any CTAP command drives it: what a slot does when
// it is empty, when it is overwritten, and when the write fails. The overwrite case is protocol, not
// convenience - §6.1 step 17.2 says a credential for an rp.id and account id that already exists is
// overwritten - and the failed-write case is what lets the command layer answer
// CTAP2_ERR_KEY_STORE_FULL without keeping anything to undo.
static void test_keystore_credentials() {
  begin("keystore: resident credential slots");
  fake_keystore::reset();

  u2f::keystore::Credential rec;
  memset(&rec, 0, sizeof(rec));
  memset(rec.rp_id_hash, 0xAB, sizeof(rec.rp_id_hash));
  for (uint8_t i = 0; i < u2f::keystore::kCredentialIdLen; i++) {
    rec.cred_id[i] = static_cast<uint8_t>(i);
  }
  rec.user_id_len = 5;
  memcpy(rec.user_id, "alice", 5);
  // Not zero: encode_credential refuses a policy outside the three §12.1 levels, and a record built
  // by hand has to carry one of them the way a record built by the firmware does.
  rec.cred_protect = u2f::keystore::kCredProtectOptional;

  u2f::keystore::Credential back;
  memset(&back, 0, sizeof(back));
  CHECK(!u2f::keystore::load_credential(0, &back), "a fresh slot holds nothing");
  CHECK(!u2f::keystore::erase_credential(0), "and there is nothing to erase out of it");

  CHECK(u2f::keystore::store_credential(3, rec), "store into slot 3");
  CHECK(u2f::keystore::load_credential(3, &back), "slot 3 reads back");
  CHECK(memcmp(back.rp_id_hash, rec.rp_id_hash, 32) == 0, "the rpIdHash round-trips");
  CHECK(memcmp(back.cred_id, rec.cred_id, u2f::keystore::kCredentialIdLen) == 0,
        "so does the credential id, which is the wrapped handle itself");
  CHECK_EQ(back.user_id_len, 5u, "the user handle length round-trips");
  CHECK(memcmp(back.user_id, "alice", 5) == 0, "and the user handle");
  CHECK(!u2f::keystore::load_credential(4, &back),
        "the neighbouring slot is still empty - one record per key, not one shared blob");

  u2f::keystore::Credential other = rec;
  memset(other.rp_id_hash, 0xCD, sizeof(other.rp_id_hash));
  memcpy(other.user_id, "bob__", 5);
  CHECK(u2f::keystore::store_credential(3, other), "storing the same slot again is allowed");
  CHECK(u2f::keystore::load_credential(3, &back), "and it reads back");
  CHECK(memcmp(back.rp_id_hash, other.rp_id_hash, 32) == 0, "with the new rpIdHash");
  CHECK(memcmp(back.user_id, "bob__", 5) == 0, "and the new user handle in place of the old");

  CHECK(u2f::keystore::erase_credential(3), "erase says it deleted something");
  CHECK(!u2f::keystore::load_credential(3, &back), "and the slot is empty afterwards");
  CHECK(!u2f::keystore::erase_credential(3),
        "erasing it again says there was nothing - the distinction authenticatorReset needs");

  CHECK(!u2f::keystore::store_credential(u2f::keystore::kCredentialSlots, rec),
        "a slot past the end is refused, not wrapped round to slot 0");
  CHECK(!u2f::keystore::load_credential(u2f::keystore::kCredentialSlots, &back),
        "the read side refuses it the same way");

  u2f::keystore::Credential too_long = rec;
  too_long.user_id_len = u2f::keystore::kMaxUserIdLen + 1;
  CHECK(!u2f::keystore::store_credential(0, too_long),
        "a user handle longer than the record holds is refused rather than truncated");

  CHECK(u2f::keystore::store_credential(7, rec), "a slot to fail on, holding alice");
  fake_keystore::failNextStore(true);
  CHECK(!u2f::keystore::store_credential(7, other), "the armed fault reaches store_credential");
  CHECK(u2f::keystore::load_credential(7, &back), "and the previous record survives it");
  CHECK(memcmp(back.user_id, "alice", 5) == 0, "whole, not half-written");

  fake_keystore::reset();
}

// The resident record's byte layout, which src/keystore_nvs.cpp no longer owns: src/keystore_record.cpp
// compiles into both the firmware and this binary, so the format can be checked against the spec's
// own worked examples instead of only against a flash chip. What this still cannot check is NVS -
// the U2F_CRED_PROBE image writes one record for real and prints "record round trip" to the console.
static void test_keystore_record() {
  begin("keystore: the resident-record byte layout");

  u2f::keystore::Credential src{};
  memset(src.rp_id_hash, 0xAB, sizeof(src.rp_id_hash));
  for (uint8_t i = 0; i < u2f::keystore::kCredentialIdLen; i++) {
    src.cred_id[i] = static_cast<uint8_t>(i);
  }
  src.created = 0x01020304;
  src.user_id_len = 5;
  memcpy(src.user_id, "alice", 5);
  src.rp_id_len = 11;
  memcpy(src.rp_id, "example.com", 11);
  src.cred_protect = u2f::keystore::kCredProtectOptional;

  uint8_t blob[u2f::keystore::kCredentialRecordMaxBytes];
  const size_t len = u2f::keystore::encode_credential(src, blob, sizeof(blob));
  // 32 + 96 + 4 + 1 fixed, then the user handle and its byte, then the identifier and its byte, then
  // the §12.1 policy.
  CHECK_EQ(len, u2f::keystore::kCredFixedLen + 5u + 1u + 11u + 1u,
           "the encoded length is what fits");
  constexpr size_t kSeqAt = 32 + u2f::keystore::kCredentialIdLen;
  CHECK(blob[0] == 0xAB && blob[31] == 0xAB, "the rpIdHash comes first, whole");
  CHECK(blob[kSeqAt] == 0x01 && blob[kSeqAt + 1] == 0x02 && blob[kSeqAt + 2] == 0x03 &&
            blob[kSeqAt + 3] == 0x04,
        "and the creation sequence is big-endian, so a hex dump ranks records left to right");
  CHECK_EQ(blob[kSeqAt + 4], 5u, "then the user handle length");
  CHECK_EQ(blob[u2f::keystore::kCredFixedLen + 5], 11u, "then the identifier length");
  CHECK_EQ(blob[len - 1], u2f::keystore::kCredProtectOptional,
           "and the protection level last, where a record can grow into it");

  u2f::keystore::Credential back{};
  CHECK(u2f::keystore::decode_credential(blob, len, &back), "the record decodes");
  CHECK(memcmp(&back, &src, sizeof(back)) == 0,
        "and every field comes back byte-identical, including rp_id and cred_protect");

  // The compatibility claim, stated as bytes rather than as a promise: the first kCredFixedLen + N
  // bytes of a new record are exactly the whole old record, so decoding a blob of that length is
  // what a board flashed before this change does on every read. If this ever fails, the credentials
  // already on a bench stop being readable and the ceiling measurement below is moot.
  u2f::keystore::Credential old_format{};
  CHECK(u2f::keystore::decode_credential(blob, u2f::keystore::kCredFixedLen + 5, &old_format),
        "a blob without the rp.id tail still decodes - the format before 2026-11-18");
  CHECK_EQ(old_format.rp_id_len, 0u, "with no identifier rather than an empty one");
  CHECK_EQ(old_format.cred_protect, u2f::keystore::kCredProtectOptional,
           "and level 1 rather than zero, because 1 is §12.1's default and the level the credential "
           "was actually created at");
  CHECK(old_format.user_id_len == 5 && memcmp(old_format.user_id, "alice", 5) == 0 &&
            old_format.created == src.created &&
            memcmp(old_format.cred_id, src.cred_id, u2f::keystore::kCredentialIdLen) == 0,
        "and every field the older format did have");

  // The middle format, which is what every record written between the rp.id change and this one
  // looks like on a board that gets flashed with the new firmware: rp.id present, policy absent, so
  // the read has to stop after the identifier and still supply the default.
  u2f::keystore::Credential mid_format{};
  CHECK(u2f::keystore::decode_credential(blob, len - 1, &mid_format),
        "a blob that ends with the rp.id still decodes - the format before §12.1");
  CHECK_EQ(mid_format.rp_id_len, 11u, "with the identifier it does hold");
  CHECK(mid_format.rp_id_len == 11 && memcmp(mid_format.rp_id, "example.com", 11) == 0,
        "read whole, not one byte short of it");
  CHECK_EQ(mid_format.cred_protect, u2f::keystore::kCredProtectOptional,
           "and the default level, not the first byte past the end");

  CHECK(!u2f::keystore::decode_credential(blob, u2f::keystore::kCredFixedLen - 1, &back),
        "a blob shorter than the fixed part is not a record");
  CHECK(!u2f::keystore::decode_credential(blob, len + 1, &back),
        "nor is a record with a stray byte after it");
  uint8_t broken[u2f::keystore::kCredentialRecordMaxBytes];
  memcpy(broken, blob, len);
  broken[kSeqAt + 4] = u2f::keystore::kMaxUserIdLen + 1;
  CHECK(!u2f::keystore::decode_credential(broken, len, &back),
        "a user handle length past what the record holds is refused, not clamped");

  // A policy byte outside the three levels is refused rather than read as some fourth behaviour. Zero
  // matters most: it is what a struct that was never initialised holds, and treating it as a level
  // would make a credential unusable by a bug in a caller rather than by the caller's own choice.
  memcpy(broken, blob, len);
  broken[len - 1] = 0x00;
  CHECK(!u2f::keystore::decode_credential(broken, len, &back),
        "a policy byte of zero is not one of the three §12.1 levels");
  broken[len - 1] = u2f::keystore::kCredProtectRequired + 1;
  CHECK(!u2f::keystore::decode_credential(broken, len, &back),
        "nor is the value one past the last level");

  uint8_t tight[2] = {0, 0};
  CHECK_EQ(u2f::keystore::encode_credential(src, tight, sizeof(tight)), size_t(0),
           "encode says 0 rather than writing past a buffer that cannot hold the record");
  u2f::keystore::Credential too_long_user = src;
  too_long_user.user_id_len = u2f::keystore::kMaxUserIdLen + 1;
  CHECK_EQ(u2f::keystore::encode_credential(too_long_user, blob, sizeof(blob)), size_t(0),
           "and refuses a user handle the struct has no room for");
  u2f::keystore::Credential too_long_rp = src;
  too_long_rp.rp_id_len = u2f::keystore::kMaxRpIdLen + 1;
  CHECK_EQ(u2f::keystore::encode_credential(too_long_rp, blob, sizeof(blob)), size_t(0),
           "or an identifier longer than §6.8.7 allows to be stored");
  u2f::keystore::Credential no_policy = src;
  no_policy.cred_protect = 0;
  CHECK_EQ(u2f::keystore::encode_credential(no_policy, blob, sizeof(blob)), size_t(0),
           "or a level the reader would refuse to load back - the bug costs the call, not the "
           "credential");
  u2f::keystore::Credential policy_four = src;
  policy_four.cred_protect = u2f::keystore::kCredProtectRequired + 1;
  CHECK_EQ(u2f::keystore::encode_credential(policy_four, blob, sizeof(blob)), size_t(0),
           "and the same one past the top");

  // §6.8.7's five worked examples, verbatim. The procedure is quoted in src/keystore_record.cpp
  // rather than reinvented, and these are the reason: two of the five look like bugs and are not.
  auto truncated_is = [](const char* in, const char* want) {
    uint8_t out[u2f::keystore::kMaxRpIdLen];
    const size_t n =
        u2f::keystore::truncate_rp_id(out, reinterpret_cast<const uint8_t*>(in), strlen(in));
    return n == strlen(want) && memcmp(out, want, n) == 0;
  };
  CHECK(truncated_is("example.com", "example.com"), "§6.8.7: no truncation applied");
  CHECK(truncated_is("mygreatsite.hostingprovider.info", "mygreatsite.hostingprovider.info"),
        "and none on a string of exactly 32 bytes");
  CHECK(truncated_is("myfidousingwebsite.hostingprovider.net",
                     "\xe2\x80\xa6" "ngwebsite.hostingprovider.net"),
        "truncation applied on the left, with U+2026 as the sentinel");
  CHECK(truncated_is("otherprotocol://myfidousingwebsite.hostingprovider.net",
                     "otherprotocol:\xe2\x80\xa6" "ingprovider.net"),
        "protocol strings are preserved if possible");
  CHECK(truncated_is("veryexcessivelylargeprotocolname://example.com",
                     "veryexcessivelylargeprotocolname"),
        "and a protocol string may consume the entire space, leaving no room for the sentinel");
}

// The device keys as they are since 2026-11-19: derived from the chip through src/device_secret.h and
// stored nowhere. Two properties matter enough to be asserted rather than assumed - that a board with
// nothing to derive from refuses instead of inventing, and that a store left over from the version
// that kept the pair in NVS is emptied before it can mislead anyone.
static void test_device_keys() {
  begin("device keys: derived from the chip, and refused when the chip has nothing");
  fake_keystore::reset();
  fake_secret::reset();
  u2f::device_keys::forget();

  u2f::keyhandle::Keys keys{};
  CHECK(u2f::device_keys::ensure(&keys), "a board whose key block is burned produces keys");
  CHECK(memcmp(keys.wrap, keys.mac, sizeof(keys.wrap)) != 0,
        "and the two halves differ - each is tied to what it is for, not sliced off one stream");

  u2f::keyhandle::Keys again{};
  CHECK(u2f::device_keys::ensure(&again), "the second call succeeds");
  CHECK(memcmp(&keys, &again, sizeof(keys)) == 0,
        "and from the cache, so a handle minted before a replug still unwraps after it");
  CHECK_EQ(fake_secret::calls(), 1u, "with the chip asked once, not once per command");
  uint8_t epoch[16];
  CHECK(u2f::keystore::load_epoch(epoch),
        "and the store holds the epoch the keys were salted with - not the keys, which are nowhere");
  CHECK(!u2f::keystore::legacy_pair_present(), "and no device-key record, which is what moved");

  // The property the first version of this seam got wrong, and the reason the epoch exists at all.
  // The chip's contribution survives everything, so if it were the only input, emptying the store
  // would change nothing and §6.6's "invalidates all generated credentials, including those created
  // over CTAP1/U2F" would be a lie about exactly the credentials that have no record to delete.
  u2f::device_keys::forget();
  CHECK(u2f::keystore::erase_all(), "the store is emptied, which is what authenticatorReset does");
  u2f::keyhandle::Keys after_reset{};
  CHECK(u2f::device_keys::ensure(&after_reset), "keys derive again afterwards");
  CHECK(memcmp(&keys, &after_reset, sizeof(keys)) != 0,
        "and they are different keys, so a handle minted before the reset is no one's credential");

  // The unburned board - the branch the seam exists to get right. An empty eFuse block is a perfectly
  // good HMAC key as far as the peripheral is concerned, and every unburned board would then share
  // one wrap key: a handle minted on this device would unwrap on the next one.
  u2f::device_keys::forget();
  fake_keystore::reset();
  fake_secret::setUnavailable(true);
  u2f::keyhandle::Keys none{};
  CHECK(!u2f::device_keys::ensure(&none), "a board with no key block refuses rather than derives");
  uint8_t leftover[16];
  CHECK(!u2f::keystore::load_epoch(leftover),
        "and leaves no epoch behind: a device that cannot derive must not look like one that has "
        "already minted credentials");
  fake_secret::reset();
  u2f::device_keys::forget();
  CHECK(u2f::device_keys::ensure(&keys), "and the same board works as soon as it has one");

  // --- migration of a store written before any of this ---
  fake_keystore::reset();
  u2f::device_keys::forget();
  CHECK(u2f::device_keys::migrateLegacyStore(), "a current store needs no migration");
  CHECK_EQ(fake_keystore::storeCalls(), 0u, "and finding that out wrote nothing");

  fake_keystore::plantLegacyPair();
  const uint8_t pin_hash[16] = {9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9};
  CHECK(u2f::keystore::store_counter(9), "a legacy store carries a counter too");
  CHECK(u2f::keystore::store_pin(pin_hash, sizeof(pin_hash), 5), "and a PIN");
  CHECK(u2f::device_keys::migrateLegacyStore(), "the legacy store is emptied");
  CHECK(!u2f::keystore::legacy_pair_present(), "the marker of the old format is gone");
  uint32_t left_counter = 0;
  uint8_t left_hash[16];
  uint8_t left_len = 0;
  uint8_t left_retries = 0;
  CHECK(!u2f::keystore::load_counter(&left_counter),
        "with everything else that was in it - the records could not be read anyway, and a PIN left "
        "in front of an empty credential store would only confuse the next owner");
  CHECK(!u2f::keystore::load_pin(left_hash, &left_len, &left_retries), "including the PIN");
  CHECK(u2f::device_keys::migrateLegacyStore(),
        "and running it a second time is a no-op, not a second wipe");

  fake_keystore::reset();
  fake_secret::reset();
  u2f::device_keys::forget();
}

static void test_ctap2_get_info() {
  begin("CTAP2 authenticatorGetInfo");
  fake::reset();
  // clientPin is a state, so this case has to know the state it starts from: no PIN record. The
  // matching half below writes one and asks again; both halves reset afterwards, because
  // test_pin_protocol relies on nothing before it having written a PIN.
  fake_keystore::reset();
  // Expire the channels the earlier cases allocated. The table has eight slots and no reset entry
  // point, so by this point in the sequence most of them are still live in the 60 s build and a new
  // INIT would be refused with ERR_OTHER - which would look like a CTAP2 bug and be a full table.
  // Expiry is the mechanism the device really has (kChannelIdleMs), so the test uses that rather
  // than asking the transport for a back door.
  fake::tickMs(kIdleMs + 1);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);

  const uint32_t cid = openChannel(0xC0);
  CHECK(cid != 0, "channel for GetInfo");
  // The whole reason M4 exists: with caps 0x00 the Windows FIDO driver reads the device as
  // U2F-only and refuses a CTAP2 request before asking anyone to touch anything (the project journal).
  CHECK_EQ(g_last_init_caps & u2fhid::kCapCbor, u2fhid::kCapCbor,
           "INIT advertises CAPABILITY_CBOR once a handler is installed");
  CHECK_EQ(g_last_init_caps & u2fhid::kCapLock, 0, "and still no reserved bit");

  std::vector<uint8_t> body = sendCbor(cid, {u2f::ctap2::kGetInfo});
  CHECK(!body.empty(), "GetInfo answered");
  if (body.empty()) return;
  CHECK_EQ(body[0], u2f::ctap2::kOk, "status byte is CTAP2_OK");
  if (body[0] != u2f::ctap2::kOk) return;

  CborReader r{body.data() + 1, body.size() - 1};
  uint64_t entries = 0;
  CHECK(r.head(5, &entries) && entries == 11u, "the body is an 11-entry CBOR map");
  uint64_t prev_key = 0;
  bool first_key = true;
  for (uint64_t i = 0; !r.bad && i < entries; i++) {
    uint64_t key = 0;
    if (!r.unsignedInt(&key)) break;
    CHECK(first_key || key > prev_key, "map keys ascend, as the canonical form requires");
    first_key = false;
    prev_key = key;
    switch (key) {
      case 0x01: {  // versions
        uint64_t count = 0;
        CHECK(r.head(4, &count) && count == 2u, "versions is an array of two");
        CHECK(r.textIs("FIDO_2_0"), "versions offers FIDO_2_0");
        CHECK(r.textIs("U2F_V2"), "versions keeps U2F_V2");
        break;
      }
      case 0x02: {  // extensions
        uint64_t count = 99;
        CHECK(r.head(4, &count) && count == 2u, "two extensions, present as an array");
        CHECK(r.textIs("credProtect"),
              "credProtect - §12.1's feature detection, and the level it advertises is the one the "
              "record stores and §6.2 steps 7.4/7.5 enforce");
        CHECK(r.textIs("hmac-secret"),
              "hmac-secret - §12.5's, listed only now that GetAssertion serves it as well as "
              "MakeCredential accepting it");
        break;
      }
      case 0x03: {  // aaguid
        const uint8_t* b = nullptr;
        size_t l = 0;
        CHECK(r.stringOf(2, &b, &l), "aaguid is a byte string");
        CHECK_EQ(l, 16u, "aaguid is 16 bytes");
        CHECK(l == 16u && memcmp(b, u2f::ctap2::kAaguid, 16) == 0, "aaguid is the claimed one");
        break;
      }
      case 0x04: {  // options
        uint64_t count = 0;
        CHECK(r.head(5, &count) && count == 6u, "options is a 6-entry map");
        bool v = true;
        CHECK(r.textIs("rk"), "rk comes first: two bytes, shorter than the rest");
        CHECK(r.boolean(&v) && v,
              "rk is true - MakeCredential stores a resident credential when asked (2026-11-18), "
              "and §6.1 step 5.4 reads this bit before it accepts rk=true at all");
        CHECK(r.textIs("up"), "then up");
        CHECK(r.boolean(&v) && v, "up is true - the touch sensor is the gate");
        CHECK(r.textIs("plat"), "then plat, four bytes");
        CHECK(r.boolean(&v) && !v, "plat is false - a roaming key");
        CHECK(r.textIs("credMgmt"), "then credMgmt, eight bytes - shorter than clientPin, so it "
                                    "sorts between them and not after both");
        CHECK(r.boolean(&v) && v,
              "credMgmt is true, which is §6.8.1's feature detection for 0x0A and the condition "
              "§6.5.5.7.2 checks before granting the cm permission - the two are one promise");
        CHECK(r.textIs("clientPin"), "then clientPin, nine bytes");
        CHECK(r.boolean(&v) && !v,
              "clientPin is false here: fake_keystore::reset() above left no PIN, and §6.4 makes "
              "this option mean \"PIN has been set\", not \"PIN is possible\"");
        CHECK(r.textIs("pinUvAuthToken"), "then pinUvAuthToken, the longest key");
        CHECK(r.boolean(&v) && v,
              "pinUvAuthToken is true - getPinUvAuthTokenUsingPinWithPermissions (0x09) is "
              "implemented, which is what §6.5.5.7.2 requires of this pairing");
        break;
      }
      case 0x05: {  // maxMsgSize
        uint64_t v = 0;
        CHECK(r.unsignedInt(&v), "maxMsgSize is an integer");
        CHECK_EQ(v, u2f::transport::kRxMax, "maxMsgSize is the transport's real reassembly cap");
        CHECK(v >= 1024u, "and at least the §8 default of 1024");
        break;
      }
      case 0x06: {  // pinUvAuthProtocols
        uint64_t count = 0;
        CHECK(r.head(4, &count) && count == 2u, "pinUvAuthProtocols lists both protocols");
        uint64_t first = 0;
        uint64_t second = 0;
        CHECK(r.unsignedInt(&first) && r.unsignedInt(&second), "and both entries are integers");
        CHECK_EQ(first, u2f::pin::kProtocol2,
                 "first is protocol two - §6.4 orders the list by decreasing preference, and this "
                 "device prefers the pinAuth that is the whole HMAC");
        CHECK_EQ(second, u2f::pin::kProtocol, "second is protocol one, still supported");
        CHECK(first != second, "and §6.4's \"MUST NOT contain duplicate values\" holds");
        break;
      }
      case 0x07: {  // maxCredentialCountInList
        uint64_t v = 0;
        CHECK(r.unsignedInt(&v), "maxCredentialCountInList is an integer");
        CHECK_EQ(v, u2f::ctap2::kMaxCredentialCountInList,
                 "and it is the same count allowList/excludeList enforce");
        break;
      }
      case 0x08: {  // maxCredentialIdLength
        uint64_t v = 0;
        CHECK(r.unsignedInt(&v), "maxCredentialIdLength is an integer");
        CHECK_EQ(v, u2f::keyhandle::kSize, "it is the wrapped key handle's length");
        break;
      }
      case 0x09: {  // transports
        uint64_t count = 0;
        CHECK(r.head(4, &count) && count == 1u, "one transport");
        CHECK(r.textIs("usb"), "which is usb");
        break;
      }
      case 0x0D: {  // minPINLength
        uint64_t v = 0;
        CHECK(r.unsignedInt(&v), "minPINLength is an integer");
        CHECK_EQ(v, u2f::pin::kMinPinCodePoints,
                 "and it is the floor setPIN/changePIN enforce, not a number chosen for the reply");
        CHECK(v >= 4u, "§6.4: the pre-configured minimum is at least 4 Unicode code points");
        // §6.4 also says this member MUST be absent when the clientPin option ID is absent. It is
        // never absent here - clientPin is one of the six options above, true or false - so
        // "present" is the only side of that rule this device can be on, and the option map above is
        // where it is kept honest.
        break;
      }
      case 0x14: {  // remainingDiscoverableCredentials
        uint64_t v = 999;
        CHECK(r.unsignedInt(&v), "remainingDiscoverableCredentials is an integer");
        // 48 is the board's measurement, not this test's arithmetic: on 2026-11-18 a worst-case-sized
        // record (64-byte user handle plus a 32-byte relying party id) filled the NVS partition to 48
        // records counting the ones already there. The
        // store is empty here, so the whole ceiling is still available. The number is spelled out
        // rather than shared as a constant on purpose: if the partition, the record format or the slot
        // count changes, this check is meant to fail and make the number be measured again.
        CHECK_EQ(v, 48u, "and it is the measured ceiling while the store is empty");
        break;
      }
      default:
        CHECK(false, "GetInfo returned a key this test does not know - update it deliberately");
        r.bad = true;
        break;
    }
  }
  CHECK(r.done(), "the response was consumed exactly - no trailing bytes on the wire");

  // Commands and shapes this device does not implement, and the answer §8.1 requires for them.
  body = sendCbor(cid, {0x05});
  CHECK_EQ(body.size(), 1u, "an unimplemented CTAP command answers a status byte alone");
  CHECK(!body.empty() && body[0] == u2f::ctap2::kErrInvalidCommand,
        "which is CTAP1_ERR_INVALID_COMMAND, not silence and not an invented code");

  body = sendCbor(cid, {u2f::ctap2::kGetInfo, 0x00});
  CHECK(!body.empty() && body[0] == u2f::ctap2::kErrInvalidParameter,
        "GetInfo with parameters is refused rather than quietly ignored");

  body = sendCbor(cid, {});
  CHECK(!body.empty() && body[0] == u2f::ctap2::kErrInvalidLength,
        "a CBOR message with no command byte is a length problem");

  // The channel still works afterwards: every refusal above has to leave the transaction closed.
  body = sendCbor(cid, {u2f::ctap2::kGetInfo});
  CHECK(!body.empty() && body[0] == u2f::ctap2::kOk, "channel usable after the refusals");

  // The other half of clientPin. §6.4 makes it mean "capable of accepting a PIN and PIN has been
  // set", so writing a record has to flip it; a constant true here would tell a platform to start a
  // getPinToken exchange that can only answer PIN_NOT_SET. Stored directly rather than over the
  // wire, because the setPIN exchange is the ClientPIN case's job and all this needs is a record.
  u2f::pin::Stored pin_record;
  memset(pin_record.pin_mac, 0x5A, sizeof(pin_record.pin_mac));
  pin_record.retries = u2f::pin::kMaxRetries;
  CHECK(u2f::pin::store(pin_record), "a PIN record can be written");
  body = sendCbor(cid, {u2f::ctap2::kGetInfo});
  CHECK(!body.empty() && body[0] == u2f::ctap2::kOk, "GetInfo after the PIN is set");
  CHECK_EQ(replyClientPin(body), 1, "clientPin is true once a PIN exists");

  // Back to no PIN, which is also what test_pin_protocol expects to find when it starts.
  fake_keystore::reset();
  body = sendCbor(cid, {u2f::ctap2::kGetInfo});
  CHECK_EQ(replyClientPin(body), 0, "and false again once the record is gone");

  // 0x14 is the one GetInfo member that moves while the token is in use, and what moves is the
  // remainder, not the ceiling: §6.4 asks for "the estimated number of ADDITIONAL discoverable
  // credentials that can be stored". So one record has to take one off the answer, and a store past
  // the ceiling has to say zero rather than the wrapped round number that capacity - used would be
  // once the slot count is larger than the partition's ceiling.
  u2f::keystore::Credential rec;
  memset(&rec, 0, sizeof(rec));
  memset(rec.rp_id_hash, 0x14, sizeof(rec.rp_id_hash));
  memset(rec.cred_id, 0x2c, sizeof(rec.cred_id));
  rec.user_id_len = 1;
  rec.cred_protect = u2f::keystore::kCredProtectOptional;
  body = sendCbor(cid, {u2f::ctap2::kGetInfo});
  CHECK_EQ(replyUintMember(body, 0x14), 48, "an empty store offers the whole ceiling");
  CHECK(u2f::keystore::store_credential(0, rec), "one resident record");
  body = sendCbor(cid, {u2f::ctap2::kGetInfo});
  CHECK_EQ(replyUintMember(body, 0x14), 47, "takes exactly one off it");
  bool filled = true;
  for (uint8_t slot = 1; slot < 48 && filled; slot++) {
    rec.user_id[0] = static_cast<uint8_t>(slot);
    filled = u2f::keystore::store_credential(slot, rec);
  }
  CHECK(filled, "the store can be filled up to the ceiling");
  body = sendCbor(cid, {u2f::ctap2::kGetInfo});
  CHECK_EQ(replyUintMember(body, 0x14), 0, "and a full store says zero");

  // The clamp on its own. There are more slots than the partition has room for records in, so a
  // bench store can legitimately hold more records than the ceiling and the answer must stay at zero
  // instead of wrapping round to a number a platform would believe.
  bool overfilled = true;
  for (uint8_t slot = 48; slot < u2f::keystore::kCredentialSlots && overfilled; slot++) {
    rec.user_id[0] = static_cast<uint8_t>(slot);
    overfilled = u2f::keystore::store_credential(slot, rec);
  }
  CHECK(overfilled, "slots past the ceiling still take records");
  body = sendCbor(cid, {u2f::ctap2::kGetInfo});
  CHECK_EQ(replyUintMember(body, 0x14), 0, "and the answer stays zero past it");

  // test_pin_protocol follows and expects an empty store, as the note above says.
  fake_keystore::reset();
}

static void test_keepalive_and_cancel() {
  begin("CTAPHID KEEPALIVE and CANCEL");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);  // same reason as in test_ctap2_get_info: this case needs two channels
  g_presence_asserted = false;
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);

  const uint32_t cid = openChannel(0xE0);
  CHECK(cid != 0, "channel for the keepalive cases");

  // Counts the IN reports a wait produced, by command byte. The final APDU answer and the
  // KEEPALIVEs share the channel, so this cannot go through replyFrom, which reads one message.
  auto scan = [](size_t first, uint32_t want_cid) {
    struct Counts {
      int keepalive_up;
      int other;
      int msg_replies;
    } c{0, 0, 0};
    for (size_t i = first; i < fake::inCount(); i++) {
      const uint8_t* rep = fake::inReport(i);
      if (u2fhid::read_be32(rep) != want_cid) {
        c.other++;
        continue;
      }
      if (rep[4] == u2fhid::kCmdKeepalive) {
        checks++;
        if (rep[6] != 1 || rep[7] != u2fhid::kKeepaliveUpNeeded) {
          failures++;
          printf("FAIL  [%s] KEEPALIVE payload is one byte, UPNEEDED  (%s:%d)\n", current_case,
                 __FILE__, __LINE__);
        } else {
          c.keepalive_up++;
        }
      } else if (rep[4] == u2fhid::kCmdMsg) {
        c.msg_replies++;
      } else {
        c.other++;
      }
    }
    return c;
  };

  std::vector<uint8_t> data = challengeParam();
  const std::vector<uint8_t> app = appParam();
  data.insert(data.end(), app.begin(), app.end());
  const std::vector<uint8_t> apdu =
      requestApdu(u2f::apdu::kInsRegister, 0x03, 0x00, data);

  // Nobody touches the pad, so the gate waits out U2F_PRESENCE_TIMEOUT_MS. §11.2.9.1.7 wants a
  // status byte at least every 100 ms through that wait; before M4 the device said nothing at all
  // and a host could not tell "waiting for a finger" from "stopped answering".
  size_t before = fake::inCount();
  const uint32_t started = fake::nowMs();
  deliverAll(frame::message(cid, u2fhid::kCmdMsg, apdu.data(), uint16_t(apdu.size())));
  const uint32_t waited_ms = fake::nowMs() - started;
  auto refused = scan(before, cid);
  CHECK(refused.keepalive_up >= 5, "an unattended wait sent KEEPALIVE/UPNEEDED repeatedly");
  CHECK_EQ(refused.msg_replies, 1, "the wait still ended with exactly one APDU response");
  CHECK_EQ(refused.other, 0, "and nothing else on the channel");
  CHECK(waited_ms >= 1000u, "the refused REGISTER still waited out the gate");

  // Now the same request with a CANCEL queued: the pump inside the gate has to notice it and stop
  // waiting, instead of holding the device for the full timeout.
  //
  // The order of the two queued reports is the whole test. The continuation that completes the
  // request has to be queued first, because the transport reads one report per service() call:
  // queueing the CANCEL first would have it consumed before the command was ever dispatched, where
  // there is no transaction to cancel and the spec says to ignore it.
  fake::clearIn();
  before = fake::inCount();
  const std::vector<std::vector<uint8_t>> frames =
      frame::message(cid, u2fhid::kCmdMsg, apdu.data(), uint16_t(apdu.size()));
  for (size_t i = 0; i + 1 < frames.size(); i++) deliver(frames[i]);
  fake::pushOut(frames.back());
  fake::pushOut(frame::init(cid, u2fhid::kCmdCancel, nullptr, 0));
  const uint32_t cancelled_at = fake::nowMs();
  u2f::transport::service();
  const uint32_t cancelled_ms = fake::nowMs() - cancelled_at;
  auto cancelled = scan(before, cid);
  CHECK(cancelled_ms < 200u, "CANCEL ended the presence wait early");
  CHECK_EQ(cancelled.keepalive_up, 1, "the first pump sent one KEEPALIVE before the cancel landed");
  CHECK_EQ(cancelled.msg_replies, 1, "the cancelled request still got its APDU answer");
  CHECK_EQ(cancelled.other, 0, "CANCEL itself is never answered (§11.2.9.1.5)");

  // A CANCEL with no transaction in flight is ignored - not answered, not even with an error.
  fake::clearIn();
  deliver(frame::init(cid, u2fhid::kCmdCancel, nullptr, 0));
  CHECK_EQ(fake::inCount(), 0u, "CANCEL outside a transaction produces no report at all");

  // While a command runs, a second channel is refused rather than served: the pump reads frames
  // from inside the handler, and without that guard it would dispatch a second transaction on top
  // of the one that owns the reassembly buffer.
  fake::clearIn();
  const uint32_t other = openChannel(0xE1);
  fake::clearIn();
  before = fake::inCount();
  const std::vector<std::vector<uint8_t>> busy_frames =
      frame::message(cid, u2fhid::kCmdMsg, apdu.data(), uint16_t(apdu.size()));
  for (size_t i = 0; i + 1 < busy_frames.size(); i++) deliver(busy_frames[i]);
  fake::pushOut(busy_frames.back());
  fake::pushOut(frame::init(other, u2fhid::kCmdPing, nullptr, 0));
  u2f::transport::service();
  bool saw_busy = false;
  for (size_t i = before; i < fake::inCount(); i++) {
    const uint8_t* rep = fake::inReport(i);
    if (u2fhid::read_be32(rep) == other && rep[4] == u2fhid::kCmdError && rep[7] == 6) {
      saw_busy = true;
    }
  }
  CHECK(saw_busy, "a second channel during a command gets ERR_CHANNEL_BUSY");
}

// ---------------------------------------------------------------------------
// CTAP2: the canonical CBOR reader, MakeCredential, GetAssertion
// ---------------------------------------------------------------------------

namespace {

// Builds the CBOR requests the firmware has to parse. Deliberately not u2f::cbor::Writer: a test
// that encodes a request with the same code that decodes it shows the two agree with each other and
// says nothing about what a real client puts on the wire. These emit the canonical form by hand and
// nothing else, so a firmware reader that quietly accepted a wider head would be caught by the
// reader's own unit cases below rather than by agreement here.
struct Req {
  std::vector<uint8_t> b;

  void head(unsigned major, uint32_t v) {
    if (v < 24u) {
      b.push_back(uint8_t((major << 5) | v));
    } else if (v <= 0xFFu) {
      b.push_back(uint8_t((major << 5) | 24u));
      b.push_back(uint8_t(v));
    } else if (v <= 0xFFFFu) {
      b.push_back(uint8_t((major << 5) | 25u));
      b.push_back(uint8_t(v >> 8));
      b.push_back(uint8_t(v));
    } else {
      b.push_back(uint8_t((major << 5) | 26u));
      b.push_back(uint8_t(v >> 24));
      b.push_back(uint8_t(v >> 16));
      b.push_back(uint8_t(v >> 8));
      b.push_back(uint8_t(v));
    }
  }
  void key(uint32_t v) { head(0, v); }
  void neg(int32_t v) { head(1, static_cast<uint32_t>(-1 - static_cast<int64_t>(v))); }
  void boolean(bool v) { b.push_back(v ? 0xF5u : 0xF4u); }
  void bytes(const uint8_t* p, size_t n) {
    head(2, static_cast<uint32_t>(n));
    b.insert(b.end(), p, p + n);
  }
  void text(const char* s) {
    const size_t n = strlen(s);
    head(3, static_cast<uint32_t>(n));
    b.insert(b.end(), s, s + n);
  }
  void array(size_t n) { head(4, static_cast<uint32_t>(n)); }
  void map(size_t n) { head(5, static_cast<uint32_t>(n)); }
  void raw(const std::vector<uint8_t>& v) { b.insert(b.end(), v.begin(), v.end()); }
};

// The relying party every CTAP2 case here uses, and its hash taken from the CTAP 2.1 worked
// examples rather than from the sha256 implementation under test: if the two disagreed, the
// rpIdHash check below would fail on a value a real client also computes.
const char kRpId[] = "example.com";
const uint8_t kRpIdHash[32] = {
    0xa3, 0x79, 0xa6, 0xf6, 0xee, 0xaf, 0xb9, 0xa5, 0x5e, 0x37, 0x8c,
    0x11, 0x80, 0x34, 0xe2, 0x75, 0x1e, 0x68, 0x2f, 0xab, 0x9f, 0x2d,
    0x30, 0xab, 0x13, 0xd2, 0x12, 0x55, 0x86, 0xce, 0x19, 0x47};

// Offsets inside the authData this firmware produces for a registration:
// rpIdHash(32) || flags(1) || signCount(4) || aaguid(16) || credIdLen(2) || credId(96) || COSE(77).
constexpr size_t kAdFlags = 32;
constexpr size_t kAdCounter = 33;
constexpr size_t kAdAaguid = 37;
constexpr size_t kAdCidLen = 53;
constexpr size_t kAdCid = 55;
constexpr size_t kAdCose = 151;
constexpr size_t kAdLen = 228;

// The credential the MakeCredential case mints, kept for the GetAssertion cases the way the U2F
// cases keep theirs: the assertion test has to use a credential id it did not invent.
std::vector<uint8_t> g_ctap2_cred_id;
uint8_t g_ctap2_cred_pub[65];  // 0x04 || x || y, as the COSE key carried it

std::vector<uint8_t> prependCommand(uint8_t cmd, const std::vector<uint8_t>& body) {
  std::vector<uint8_t> msg;
  msg.push_back(cmd);
  msg.insert(msg.end(), body.begin(), body.end());
  return msg;
}

// The two optional pinUvAuth parameters of a credential command, as the builders below append them.
// `param` null omits both; `protocol` below zero omits pinUvAuthProtocol alone, which §6.1 step 3
// and §6.2 step 3 call out as its own answer.
struct PinParams {
  const uint8_t* param = nullptr;
  size_t len = 0;
  int protocol = 1;
};

// A canonical authenticatorMakeCredential body for kRpId. `alg` goes into pubKeyCredParams;
// exclude_id adds an excludeList entry of that length; options is a pre-built map appended as
// parameter 0x07. Keys stay ascending, which is what makes the whole thing canonical.
//
// exclude_count makes the excludeList longer than one, and the real id always lands in the LAST
// entry: that way one helper serves both "a list over the advertised limit" and "a list exactly at
// the limit, with the handle still inside", which is what turns the limit into an off-by-one test.
//
// uid and rp replace the default account handle and relying party for the resident-credential
// cases, where "the same rp.id and account ID" is the whole question and has to be variable.
std::vector<uint8_t> makeCredBody(int32_t alg, const uint8_t* exclude_id, size_t exclude_len,
                                  const std::vector<uint8_t>& options, size_t exclude_count = 1,
                                  const PinParams& pin = PinParams(),
                                  const uint8_t* uid = nullptr, size_t uid_len = 0,
                                  const char* rp = nullptr,
                                  const std::vector<uint8_t>& extensions = {}) {
  const std::vector<uint8_t> cdh = challengeParam();
  static const uint8_t kUid[3] = {0x01, 0x02, 0x03};
  Req w;
  size_t entries = 4;
  if (exclude_id) entries++;
  if (!extensions.empty()) entries++;
  if (!options.empty()) entries++;
  if (pin.param) entries += 1 + (pin.protocol >= 0 ? 1 : 0);
  w.map(entries);
  w.key(0x01);
  w.bytes(cdh.data(), cdh.size());
  w.key(0x02);
  w.map(1);
  w.text("id");
  w.text(rp ? rp : kRpId);
  w.key(0x03);
  w.map(1);
  w.text("id");
  w.bytes(uid ? uid : kUid, uid ? uid_len : sizeof(kUid));
  w.key(0x04);
  w.array(1);
  w.map(2);
  w.text("alg");
  w.neg(alg);
  w.text("type");
  w.text("public-key");
  if (exclude_id) {
    w.key(0x05);
    w.array(exclude_count);
    for (size_t j = 0; j < exclude_count; j++) {
      w.map(2);
      w.text("id");
      if (j + 1 == exclude_count) {
        w.bytes(exclude_id, exclude_len);
      } else {
        // Distinct one-byte ids: enough to be well-formed, and short enough that the count rather
        // than the message size is what the limit is testing.
        const uint8_t filler = uint8_t(0x10 + j);
        w.bytes(&filler, 1);
      }
      w.text("type");
      w.text("public-key");
    }
  }
  if (!extensions.empty()) {
    w.key(0x06);
    w.raw(extensions);
  }
  if (!options.empty()) {
    w.key(0x07);
    w.raw(options);
  }
  if (pin.param) {
    w.key(0x08);
    w.bytes(pin.param, pin.len);
    if (pin.protocol >= 0) {
      w.key(0x09);
      w.head(0, static_cast<uint32_t>(pin.protocol));
    }
  }
  return w.b;
}

std::vector<uint8_t> optionsMap(const char* name, bool value) {
  Req w;
  w.map(1);
  w.text(name);
  w.boolean(value);
  return w.b;
}

// A canonical authenticatorGetAssertion body. A null allowList_id omits the parameter, which is
// what asks for a resident credential; allow_count 0 with a non-null id sends an empty list, which
// §6.2 step 7.1 says means the same thing. `rp` replaces the relying party for the cases where
// another rp.id has to be told from this one.
std::vector<uint8_t> getAssertionBody(const uint8_t* allowList_id, size_t id_len,
                                      const std::vector<uint8_t>& options,
                                      size_t allow_count = 1, const PinParams& pin = PinParams(),
                                      const char* rp = nullptr,
                                      const std::vector<uint8_t>& extensions = {}) {
  const std::vector<uint8_t> cdh = challengeParam();
  Req w;
  size_t entries = 2;
  if (allowList_id) entries++;
  if (!extensions.empty()) entries++;
  if (!options.empty()) entries++;
  if (pin.param) entries += 1 + (pin.protocol >= 0 ? 1 : 0);
  w.map(entries);
  w.key(0x01);
  w.text(rp ? rp : kRpId);
  w.key(0x02);
  w.bytes(cdh.data(), cdh.size());
  if (allowList_id) {
    w.key(0x03);
    w.array(allow_count);
    for (size_t j = 0; j < allow_count; j++) {
      w.map(2);
      w.text("id");
      if (j + 1 == allow_count) {
        w.bytes(allowList_id, id_len);
      } else {
        const uint8_t filler = uint8_t(0x20 + j);
        w.bytes(&filler, 1);
      }
      w.text("type");
      w.text("public-key");
    }
  }
  // 0x04 sits between the allowList and the options, which is the order §8's canonical map wants.
  if (!extensions.empty()) {
    w.key(0x04);
    w.raw(extensions);
  }
  if (!options.empty()) {
    w.key(0x05);
    w.raw(options);
  }
  if (pin.param) {
    w.key(0x06);
    w.bytes(pin.param, pin.len);
    if (pin.protocol >= 0) {
      w.key(0x07);
      w.head(0, static_cast<uint32_t>(pin.protocol));
    }
  }
  return w.b;
}

uint8_t cborStatus(const std::vector<uint8_t>& reply) {
  return reply.empty() ? 0xFFu : reply[0];
}

}  // namespace

static void test_cbor_reader() {
  begin("CBOR reader");

  uint32_t u = 0;
  {
    const uint8_t v[] = {0x17};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(r.unsigned_int(&u) && u == 23u, "23 in the head byte reads");
  }
  {
    const uint8_t v[] = {0x18, 0x17};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(!r.unsigned_int(&u), "23 in an extra byte is not canonical and is refused");
  }
  {
    const uint8_t v[] = {0x18, 0x18};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(r.unsigned_int(&u) && u == 24u, "24 needs the extra byte and reads");
  }
  {
    const uint8_t v[] = {0x19, 0x00, 0x17};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(!r.unsigned_int(&u), "23 in two extra bytes is refused");
  }
  {
    const uint8_t v[] = {0x1A, 0x00, 0x01, 0x00, 0x00};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(r.unsigned_int(&u) && u == 65536u, "65536 in four bytes reads");
  }
  {
    const uint8_t v[] = {0x1B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(!r.unsigned_int(&u), "a 64-bit argument does not occur in CTAP2 and is refused");
  }
  {
    const uint8_t v[] = {0x9F, 0x01, 0xFF};
    u2f::cbor::Reader r(v, sizeof(v));
    uint16_t n = 0;
    CHECK(!r.begin_array(&n), "indefinite length is refused");
  }
  {
    const uint8_t v[] = {0xC0, 0x74, 0x41};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(!r.skip(), "a tag is refused, as 8 forbids them outright");
  }
  {
    const uint8_t v[] = {0xF6};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(!r.skip(), "null is refused - CTAP2 has no null command parameter");
  }
  {
    const uint8_t v[] = {0xF9, 0x3C, 0x00};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(!r.skip(), "a float is refused");
  }
  {
    const uint8_t v[] = {0xF5};
    u2f::cbor::Reader r(v, sizeof(v));
    bool b = false;
    CHECK(r.boolean(&b) && b && r.at_end(), "true reads");
  }

  // Map key ordering, the rule that a decoded-value comparison gets wrong.
  {
    const uint8_t v[] = {0xA2, 0x01, 0x02, 0x02, 0x03};
    u2f::cbor::Reader r(v, sizeof(v));
    uint16_t n = 0;
    uint32_t k = 0;
    CHECK(r.begin_map(&n) && n == 2u, "two-entry map header");
    CHECK(r.unsigned_int(&k) && k == 1u, "first key 1");
    CHECK(r.unsigned_int(&u), "first value");
    CHECK(r.unsigned_int(&k) && k == 2u, "second key 2");
    CHECK(r.unsigned_int(&u), "second value");
    CHECK(r.end_container() && r.at_end(), "ascending integer keys accepted");
  }
  {
    const uint8_t v[] = {0xA2, 0x02, 0x03, 0x01, 0x02};
    u2f::cbor::Reader r(v, sizeof(v));
    uint16_t n = 0;
    uint32_t k = 0;
    CHECK(r.begin_map(&n), "header of a descending map reads");
    CHECK(r.unsigned_int(&k) && k == 2u, "first key 2");
    CHECK(r.unsigned_int(&u), "value");
    CHECK(!r.unsigned_int(&k), "a key below the previous one is refused");
  }
  {
    const uint8_t v[] = {0xA2, 0x01, 0x02, 0x01, 0x03};
    u2f::cbor::Reader r(v, sizeof(v));
    uint16_t n = 0;
    uint32_t k = 0;
    r.begin_map(&n);
    r.unsigned_int(&k);
    r.unsigned_int(&u);
    CHECK(!r.unsigned_int(&k), "a duplicate key is refused");
  }
  {
    // {"rk":false,"up":true,"plat":false} - the map GetInfo sends. "plat" sorts last even though
    // 'p' is below 'r', because 8 orders by length first.
    const uint8_t v[] = {0xA3, 0x62, 'r', 'k', 0xF4, 0x62, 'u', 'p',
                         0xF5, 0x64, 'p', 'l', 'a', 't', 0xF4};
    u2f::cbor::Reader r(v, sizeof(v));
    uint16_t n = 0;
    const uint8_t* s = nullptr;
    uint16_t sl = 0;
    bool b = false;
    CHECK(r.begin_map(&n) && n == 3u, "options map header");
    CHECK(r.text(&s, &sl), "key rk");
    CHECK(r.boolean(&b) && !b, "rk false");
    CHECK(r.text(&s, &sl), "key up");
    CHECK(r.boolean(&b) && b, "up true");
    CHECK(r.text(&s, &sl), "key plat");
    CHECK(r.boolean(&b) && !b, "plat false");
    CHECK(r.end_container() && r.at_end(), "shorter-first text keys accepted");
  }
  {
    // The same map in plain byte-wise order, which is what a reader comparing decoded values would
    // accept and 8 forbids.
    const uint8_t v[] = {0xA3, 0x64, 'p', 'l', 'a', 't', 0xF4, 0x62, 'r', 'k',
                         0xF4, 0x62, 'u', 'p', 0xF5};
    u2f::cbor::Reader r(v, sizeof(v));
    uint16_t n = 0;
    const uint8_t* s = nullptr;
    uint16_t sl = 0;
    bool b = false;
    r.begin_map(&n);
    r.text(&s, &sl);
    r.boolean(&b);
    CHECK(!r.text(&s, &sl), "byte-wise text key order is refused");
  }

  // Nesting, bounded at the four levels 8 allows.
  {
    const uint8_t v[] = {0x81, 0x81, 0x81, 0x01};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(r.skip() && r.at_end(), "three nested arrays skip whole");
  }
  {
    const uint8_t v[] = {0x81, 0x81, 0x81, 0x81, 0x01};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(r.skip() && r.at_end(), "four levels is the maximum and is accepted");
  }
  {
    const uint8_t v[] = {0x81, 0x81, 0x81, 0x81, 0x81, 0x01};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(!r.skip(), "five levels exceed the 8 maximum of four");
  }
  {
    const uint8_t v[] = {0x82, 0x01, 0xA1, 0x61, 'a', 0x82, 0x02, 0x03};
    u2f::cbor::Reader r(v, sizeof(v));
    uint16_t n = 0;
    CHECK(r.begin_array(&n) && n == 2u, "outer array header");
    CHECK(r.unsigned_int(&u), "first element");
    CHECK(r.skip() && r.end_container() && r.at_end(),
          "skip() takes a nested map with an array inside it, whole");
  }

  // Structure that does not match itself.
  {
    const uint8_t v[] = {0x82, 0x01, 0x02, 0x03};
    u2f::cbor::Reader r(v, sizeof(v));
    uint16_t n = 0;
    r.begin_array(&n);
    CHECK(r.unsigned_int(&u), "first of two");
    CHECK(r.unsigned_int(&u), "second of two");
    CHECK(!r.unsigned_int(&u), "a third item past the declared count is refused");
  }
  {
    // A map head counts pairs, not items: map(1) holds two items, and a decoder that read it as one
    // stops in the middle of the first entry.
    const uint8_t v[] = {0xA1, 0x01, 0x02};
    u2f::cbor::Reader r(v, sizeof(v));
    uint16_t n = 0;
    CHECK(r.begin_map(&n) && n == 1u, "one-entry map header");
    CHECK(r.unsigned_int(&u), "its key");
    CHECK(r.unsigned_int(&u), "and its value, both inside the one declared entry");
    CHECK(r.end_container() && r.at_end(), "map(1) is two items, not one");
  }
  {
    const uint8_t v[] = {0x58, 0x10, 0x01};
    u2f::cbor::Reader r(v, sizeof(v));
    const uint8_t* s = nullptr;
    uint16_t sl = 0;
    CHECK(!r.byte_string(&s, &sl), "a byte string longer than the message is refused");
  }
  {
    const uint8_t v[] = {0x61, 0x41};
    u2f::cbor::Reader r(v, sizeof(v));
    const uint8_t* s = nullptr;
    uint16_t sl = 0;
    CHECK(!r.byte_string(&s, &sl), "a text string is not a byte string");
  }
  {
    const uint8_t v[] = {0x41, 0x41};
    u2f::cbor::Reader r(v, sizeof(v));
    const uint8_t* s = nullptr;
    uint16_t sl = 0;
    CHECK(!r.text(&s, &sl), "a byte string is not a text string");
  }
  {
    const uint8_t v[] = {0x01, 0x02};
    u2f::cbor::Reader r(v, sizeof(v));
    CHECK(r.unsigned_int(&u), "first item");
    CHECK(!r.at_end(), "trailing bytes are visible to at_end()");
  }
  {
    const uint8_t v[] = {0x26};
    u2f::cbor::Reader r(v, sizeof(v));
    int32_t s = 0;
    CHECK(r.signed_int(&s) && s == -7, "ES256's -7 reads back as a negative");
  }
  {
    const uint8_t v[] = {0x01};
    u2f::cbor::Reader r(v, sizeof(v));
    int32_t s = 0;
    CHECK(r.signed_int(&s) && s == 1, "signed_int accepts a non-negative too");
  }
}

static void test_ctap2_make_credential() {
  begin("CTAP2 authenticatorMakeCredential");
  fake::reset();
  fake_keystore::reset();
  // The channel table has eight slots and no reset entry point; expiring it is the mechanism the
  // device really has. See the same note in test_ctap2_get_info().
  fake::tickMs(kIdleMs + 1);
  g_presence_asserted = false;
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);

  const uint32_t cid = openChannel(0xC1);
  CHECK(cid != 0, "channel for MakeCredential");

  // The refusals first: none of them may reach the presence gate, because each is a statement about
  // the request rather than about the user.
  std::vector<uint8_t> reply =
      sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, makeCredBody(-257, nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrUnsupportedAlgorithm,
           "an algorithm list without ES256 is refused");

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, optionsMap("rk", true))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrUserActionTimeout,
           "rk=true is not refused with UNSUPPORTED_OPTION any more, and it does not skip the gate: "
           "with nobody at the pad it times out like any other registration");

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, optionsMap("uv", true))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidOption,
           "uv=true is refused, which is what 6.1 step 4 names for a device with no UV method");

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, optionsMap("up", false))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidOption,
           "up=false is refused with INVALID_OPTION - 6.1 step 4 names it for the value, and up is "
           "an option this device advertises");

  {
    // The same request with clientDataHash left out: parameter 0x01 is Required.
    Req w;
    w.map(3);
    w.key(0x02);
    w.map(1);
    w.text("id");
    w.text(kRpId);
    w.key(0x03);
    w.map(1);
    w.text("id");
    w.bytes(reinterpret_cast<const uint8_t*>("\x01\x02\x03"), 3);
    w.key(0x04);
    w.array(1);
    w.map(2);
    w.text("alg");
    w.neg(-7);
    w.text("type");
    w.text("public-key");
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, w.b));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrMissingParameter,
             "a request with no clientDataHash is refused as missing, not as malformed");
  }
  {
    // Non-canonical input: two parameter keys in descending order. Which two is the whole point -
    // they have to be keys whose values parse in either slot. Swapping 0x01 and 0x02 instead puts
    // the clientDataHash byte string under the rp key, and the device stops there on the type
    // mismatch (the case below), never reaching the ordering rule. extensions (0x06) and options
    // (0x07) are both maps and both empty here, so the only thing wrong with this message is the
    // order of its keys.
    const std::vector<uint8_t> cdh = challengeParam();
    static const uint8_t kDescUid[3] = {0x01, 0x02, 0x03};
    Req w;
    w.map(6);
    w.key(0x01);
    w.bytes(cdh.data(), cdh.size());
    w.key(0x02);
    w.map(1);
    w.text("id");
    w.text(kRpId);
    w.key(0x03);
    w.map(1);
    w.text("id");
    w.bytes(kDescUid, sizeof(kDescUid));
    w.key(0x04);
    w.array(1);
    w.map(2);
    w.text("alg");
    w.neg(-7);
    w.text("type");
    w.text("public-key");
    const size_t first_key = w.b.size();
    w.key(0x06);
    w.map(0);
    const size_t second_key = w.b.size();
    w.key(0x07);
    w.map(0);
    CHECK_EQ(w.b[first_key], 0x06u, "the extensions key sits at first_key");
    CHECK_EQ(w.b[second_key], 0x07u, "the options key sits at second_key");
    w.b[first_key] = 0x07;
    w.b[second_key] = 0x06;
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, w.b));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidCbor,
             "descending parameter keys are refused as non-canonical");
  }
  {
    // The other status byte, for the other kind of broken message. Swapping the first two keys of
    // the ordinary body puts a byte string where the rp map belongs, and §8 keeps those types
    // apart, so the honest answer is CTAP2_ERR_CBOR_UNEXPECTED_TYPE. The case above only means
    // anything because the two codes are distinguishable - which is what Reader::type_error()
    // exists to record. Offsets are fixed because the body is built here: 0xA4, key, 0x58 0x20,
    // 32 bytes of clientDataHash, then the next key - so the keys sit at 1 and 36.
    const std::vector<uint8_t> good = makeCredBody(-7, nullptr, 0, {});
    std::vector<uint8_t> bad = good;
    CHECK_EQ(bad.size() > 36u, true, "the request is long enough to swap keys in");
    CHECK_EQ(bad[1], 0x01u, "the first parameter key is 0x01 before the swap");
    CHECK_EQ(bad[36], 0x02u, "the second is 0x02");
    bad[1] = 0x02;
    bad[36] = 0x01;
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, bad));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrCborUnexpectedType,
             "a byte string where the rp map belongs is refused as an unexpected type");
  }

  // A well-formed request with nobody at the pad: the gate refuses, and nothing was stored.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, makeCredBody(-7, nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrUserActionTimeout,
           "MakeCredential with no touch gives CTAP2_ERR_USER_ACTION_TIMEOUT");

  // Now with a touch.
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, makeCredBody(-7, nullptr, 0, {})));
  CHECK(!reply.empty(), "MakeCredential answered");
  if (reply.empty() || reply[0] != u2f::ctap2::kOk) {
    g_presence_asserted = false;
    return;
  }
  CHECK_EQ(reply[0], u2f::ctap2::kOk, "status is CTAP2_OK");

  CborReader r{reply.data() + 1, reply.size() - 1};
  uint64_t entries = 0;
  CHECK(r.head(5, &entries) && entries == 3u, "response is a 3-entry map");
  uint64_t key = 0;
  CHECK(r.unsignedInt(&key) && key == 0x01u, "fmt first");
  CHECK(r.textIs("fido-u2f"), "fmt is fido-u2f");
  CHECK(r.unsignedInt(&key) && key == 0x02u, "then authData");
  const uint8_t* ad = nullptr;
  size_t ad_len = 0;
  CHECK(r.stringOf(2, &ad, &ad_len), "authData is a byte string");
  CHECK_EQ(ad_len, kAdLen, "authData is 228 bytes for this layout");
  if (ad_len != kAdLen) {
    g_presence_asserted = false;
    return;
  }
  CHECK(memcmp(ad, kRpIdHash, 32) == 0, "authData rpIdHash is SHA-256 of the rp id string");
  CHECK_EQ(ad[kAdFlags], 0x41u, "flags are UP|AT");
  CHECK_EQ(ad[kAdCounter], 0u, "signCount is zero for a registration");
  CHECK(memcmp(ad + kAdAaguid, u2f::ctap2::kAaguid, 16) == 0, "the AAGUID in authData is GetInfo's");
  CHECK_EQ((size_t(ad[kAdCidLen]) << 8) | ad[kAdCidLen + 1], size_t(u2f::keyhandle::kSize),
           "credentialIdLength is the wrapped handle's length");
  g_ctap2_cred_id.assign(ad + kAdCid, ad + kAdCid + u2f::keyhandle::kSize);

  // The COSE public key, byte for byte. Canonical order here is 1, 3, -1, -2, -3 - major type 0
  // labels before major type 1 - and this is the encoding WebAuthn 8.6 walks to rebuild the key.
  static const uint8_t kCoseHead[10] = {0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20};
  CHECK(memcmp(ad + kAdCose, kCoseHead, sizeof(kCoseHead)) == 0,
        "COSE_Key header is the canonical kty/alg/crv/x prefix");
  CHECK_EQ(ad[kAdCose + 4], 0x26u, "alg is -7, which is 0x26 in canonical CBOR");
  g_ctap2_cred_pub[0] = 0x04;
  memcpy(g_ctap2_cred_pub + 1, ad + kAdCose + 10, 32);
  CHECK_EQ(ad[kAdCose + 42], 0x22u, "then the y label -3");
  CHECK_EQ(ad[kAdCose + 43], 0x58u, "y is 32 bytes");
  memcpy(g_ctap2_cred_pub + 33, ad + kAdCose + 45, 32);
  CHECK_EQ(kAdCose + 77u, kAdLen, "the COSE key is 77 bytes and ends the authData exactly");

  CHECK(r.unsignedInt(&key) && key == 0x03u, "then attStmt");
  CHECK(r.head(5, &entries) && entries == 2u, "attStmt is a 2-entry map");
  CHECK(r.textIs("sig"), "sig comes before x5c");
  const uint8_t* sig = nullptr;
  size_t sig_len = 0;
  CHECK(r.stringOf(2, &sig, &sig_len), "sig is a byte string");
  CHECK(r.textIs("x5c"), "then x5c");
  CHECK(r.head(4, &entries) && entries == 1u, "x5c is a one-element array");
  const uint8_t* cert = nullptr;
  size_t cert_len = 0;
  CHECK(r.stringOf(2, &cert, &cert_len), "x5c carries a certificate");
  CHECK_EQ(cert_len, size_t(kCertLen), "which is the attestation certificate in the build");
  CHECK(cert_len == size_t(kCertLen) && memcmp(cert, kCert, kCertLen) == 0,
        "and it is byte-identical to it");
  CHECK(r.done(), "the response was consumed exactly");

  // The fido-u2f signature, verified over the base the verifier rebuilds itself:
  // 0x00 || rpIdHash || clientDataHash || credentialId || publicKeyU2F.
  uint8_t raw[64];
  CHECK(derToRawSignature(sig, uint16_t(sig_len), raw), "the attestation DER decodes");
  const std::vector<uint8_t> cdh = challengeParam();
  u2f::Sha256Ctx ctx;
  u2f::sha256_init(&ctx);
  const uint8_t kZero = 0x00;
  u2f::sha256_update(&ctx, &kZero, 1);
  u2f::sha256_update(&ctx, kRpIdHash, 32);
  u2f::sha256_update(&ctx, cdh.data(), 32);
  u2f::sha256_update(&ctx, g_ctap2_cred_id.data(), uint16_t(g_ctap2_cred_id.size()));
  u2f::sha256_update(&ctx, g_ctap2_cred_pub, sizeof(g_ctap2_cred_pub));
  uint8_t hash[32];
  u2f::sha256_final(&ctx, hash);
  CHECK_EQ(uECC_verify(kPub, hash, 32, raw, uECC_secp256r1()), 1,
           "the fido-u2f signature verifies against the attestation key");

  // excludeList holding the credential just minted: the handle authenticates under this RP's hash,
  // which is exactly "valid credential found in the exclude list".
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, g_ctap2_cred_id.data(),
                                                    g_ctap2_cred_id.size(), {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrCredentialExcluded,
           "a credential already minted for this RP is refused by excludeList");

  // maxCredentialCountInList is a promise GetInfo makes, so it is tested at both sides of the
  // boundary rather than only where it fires: one entry over the limit must be refused, and exactly
  // at the limit the list must still be walked and the real handle still found. The second half is
  // what would catch an off-by-one that a "returns LIMIT_EXCEEDED" test happily passes.
  reply = sendCbor(cid, prependCommand(
                            u2f::ctap2::kMakeCredential,
                            makeCredBody(-7, g_ctap2_cred_id.data(), g_ctap2_cred_id.size(), {},
                                         size_t(u2f::ctap2::kMaxCredentialCountInList) + 1)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrLimitExceeded,
           "an excludeList over maxCredentialCountInList is refused with LIMIT_EXCEEDED");

  reply = sendCbor(cid, prependCommand(
                            u2f::ctap2::kMakeCredential,
                            makeCredBody(-7, g_ctap2_cred_id.data(), g_ctap2_cred_id.size(), {},
                                         size_t(u2f::ctap2::kMaxCredentialCountInList))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrCredentialExcluded,
           "exactly maxCredentialCountInList entries are accepted, and the handle in the last one"
           " is still found");

  // The same handle under a different RP id is not the same credential, so it must not be
  // excluded - the scope lives inside the wrapped handle, and this is the case that proves it.
  {
    const std::vector<uint8_t> cdh2 = challengeParam();
    Req w;
    w.map(2);
    w.key(0x01);
    w.bytes(cdh2.data(), cdh2.size());
    w.key(0x02);
    w.map(1);
    w.text("id");
    w.text("other.example");
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, w.b));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrMissingParameter,
             "a foreign RP does not trigger the excludeList - it fails on the missing parameters");
  }

  g_presence_asserted = false;
}

// The credential id out of a successful MakeCredential response, or empty. The resident cases need
// it because the stored record has to carry exactly the handle the client was given - that identity
// is what lets the allowList path and the resident path share one unwrapping code.
std::vector<uint8_t> credIdFromReply(const std::vector<uint8_t>& reply) {
  if (reply.size() < 2u || reply[0] != u2f::ctap2::kOk) return {};
  CborReader r{reply.data() + 1, reply.size() - 1};
  uint64_t entries = 0;
  if (!r.head(5, &entries) || entries != 3u) return {};
  uint64_t key = 0;
  if (!r.unsignedInt(&key) || key != 0x01u) return {};
  if (!r.textIs("fido-u2f")) return {};
  if (!r.unsignedInt(&key) || key != 0x02u) return {};
  const uint8_t* ad = nullptr;
  size_t ad_len = 0;
  if (!r.stringOf(2, &ad, &ad_len) || ad_len < kAdCid + u2f::keyhandle::kSize) return {};
  return std::vector<uint8_t>(ad + kAdCid, ad + kAdCid + u2f::keyhandle::kSize);
}

// {"credProtect": <level>} as §12.1's "Authenticator extension input" defines it: the integer the
// platform mapped the WebAuthn string to, not the string. `level` goes out raw on purpose, so a case
// can put 0 or 4 where the three levels belong and see what the authenticator makes of it.
std::vector<uint8_t> credProtectMap(uint32_t level) {
  Req w;
  w.map(1);
  w.text("credProtect");
  w.head(0, level);
  return w.b;
}

// {"hmac-secret": <value>} as §12.5's create() input: a CBOR boolean. `true` and `false` go through
// the encoder rather than a literal byte so the case that sends something else (an integer, where a
// boolean belongs) is expressible at all.
std::vector<uint8_t> hmacSecretMap(bool on) {
  Req w;
  w.map(1);
  w.text("hmac-secret");
  w.boolean(on);
  return w.b;
}


// authData of a MakeCredential reply, whole rather than the credential id cut out of it. The
// extension echo lands after the COSE key, which is where every other helper here stops reading, so
// for these cases the length and the tail are the measurement.
std::vector<uint8_t> authDataFromReply(const std::vector<uint8_t>& reply) {
  if (reply.size() < 2u || reply[0] != u2f::ctap2::kOk) return {};
  CborReader r{reply.data() + 1, reply.size() - 1};
  uint64_t entries = 0;
  if (!r.head(5, &entries) || entries != 3u) return {};
  uint64_t key = 0;
  if (!r.unsignedInt(&key) || key != 0x01u) return {};
  if (!r.textIs("fido-u2f")) return {};
  if (!r.unsignedInt(&key) || key != 0x02u) return {};
  const uint8_t* ad = nullptr;
  size_t ad_len = 0;
  if (!r.stringOf(2, &ad, &ad_len)) return {};
  return std::vector<uint8_t>(ad, ad + ad_len);
}

// authData of a GetAssertion reply, which is not the map above: no fmt, no attestation statement,
// and the credential the client named opens it instead. §6.1 keeps attested credential data out of
// an assertion, so what follows rpIdHash || flags || counter is not an AAGUID but the extension map,
// and its length is the whole measurement of whether one was emitted.
std::vector<uint8_t> authDataFromAssertion(const std::vector<uint8_t>& reply) {
  if (reply.size() < 2u || reply[0] != u2f::ctap2::kOk) return {};
  CborReader r{reply.data() + 1, reply.size() - 1};
  uint64_t entries = 0;
  if (!r.head(5, &entries) || entries < 3u) return {};
  uint64_t key = 0;
  if (!r.unsignedInt(&key) || key != 0x01u) return {};
  if (!r.skipValue()) return {};  // credential
  if (!r.unsignedInt(&key) || key != 0x02u) return {};
  const uint8_t* ad = nullptr;
  size_t ad_len = 0;
  if (!r.stringOf(2, &ad, &ad_len)) return {};
  return std::vector<uint8_t>(ad, ad + ad_len);
}

// The §12.1 level of the stored record for one account id, or 0 when the store holds none. The
// request cases need this because the echo and the policy are two separate promises: a build could
// answer 3 and write 1, and only the record tells those two failures apart.
uint8_t storedProtection(const uint8_t* uid, size_t uid_len) {
  for (uint8_t slot = 0; slot < u2f::keystore::kCredentialSlots; ++slot) {
    u2f::keystore::Credential rec{};
    if (!u2f::keystore::load_credential(slot, &rec)) continue;
    if (rec.user_id_len == uid_len && memcmp(rec.user_id, uid, uid_len) == 0) return rec.cred_protect;
  }
  return 0;
}

// How many slots the fake store holds. The resident cases count as well as look inside, because
// "it worked" and "it worked and took a fresh slot every time" look identical to a client right up
// until the store is full.
size_t usedCredentialSlots() {
  size_t used = 0;
  u2f::keystore::Credential rec{};
  for (uint8_t slot = 0; slot < u2f::keystore::kCredentialSlots; ++slot) {
    if (u2f::keystore::load_credential(slot, &rec)) used++;
  }
  return used;
}

// §6.1 step 17: rk=true has to leave a record behind, and it has to be the record the token would
// find again. Everything here is about the write - answering GetAssertion from it is step 6.3.
static void test_ctap2_resident_credentials() {
  begin("CTAP2 resident credentials (rk=true)");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  g_presence_asserted = true;
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);

  const uint32_t cid = openChannel(0xC6);
  CHECK(cid != 0, "channel for the resident-credential cases");

  const std::vector<uint8_t> rk = optionsMap("rk", true);
  const uint8_t kUidA[3] = {0x01, 0x02, 0x03};
  const uint8_t kUidB[3] = {0x09, 0x08, 0x07};
  const uint8_t kUidC[3] = {0x11, 0x12, 0x13};

  std::vector<uint8_t> reply =
      sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                   makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), kUidA,
                                                sizeof(kUidA))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "rk=true registers");
  const std::vector<uint8_t> first_id = credIdFromReply(reply);
  CHECK_EQ(first_id.size(), size_t(u2f::keyhandle::kSize), "and the response carries a credential id");

  u2f::keystore::Credential rec{};
  CHECK(u2f::keystore::load_credential(0, &rec), "the record landed in the first free slot");
  CHECK(memcmp(rec.rp_id_hash, kRpIdHash, 32) == 0, "the record's rpIdHash is SHA-256 of the rp id");
  CHECK_EQ(size_t(rec.user_id_len), sizeof(kUidA), "the record kept the user handle's length");
  CHECK(memcmp(rec.user_id, kUidA, sizeof(kUidA)) == 0, "and the handle itself");
  CHECK(first_id.size() == size_t(u2f::keyhandle::kSize) &&
            memcmp(rec.cred_id, first_id.data(), u2f::keyhandle::kSize) == 0,
        "the record's credential id is the handle the client was given, which is what lets the "
        "allowList path and the resident path go through one unwrapping code");
  // The rp.id is here for credential management, which has to answer enumerateRPsBegin with a name
  // and only ever sees this record afterwards. It has to be written by the command that creates the
  // record - a blob from before this field exists decodes with rp_id_len 0 (test_keystore_record),
  // so nothing else can put it there later.
  CHECK_EQ(size_t(rec.rp_id_len), strlen(kRpId),
           "the record carries the relying party's id next to its hash");
  CHECK(memcmp(rec.rp_id, kRpId, rec.rp_id_len) == 0, "and the id is the one the client sent");
  CHECK_EQ(usedCredentialSlots(), size_t(1), "and exactly one record exists");

  // §6.1 step 17.2: the same rp.id and account id overwrites rather than eats another slot. Without
  // that, a client re-registering one account could fill the store with records for one user.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), kUidA,
                                                    sizeof(kUidA))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "re-registering the same account succeeds");
  const std::vector<uint8_t> again_id = credIdFromReply(reply);
  CHECK(again_id != first_id, "and it is a new credential, not the old one handed back");
  CHECK(u2f::keystore::load_credential(0, &rec), "still one record, in the same slot");
  CHECK(again_id.size() == size_t(u2f::keyhandle::kSize) &&
            memcmp(rec.cred_id, again_id.data(), u2f::keyhandle::kSize) == 0,
        "the slot holds the new credential id");
  CHECK_EQ(usedCredentialSlots(), size_t(1), "the overwrite took no second slot");

  // A different account under the same rp.id is a different credential: step 17.2 matches on both
  // halves, so this one arrives beside the first instead of replacing it.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), kUidB,
                                                    sizeof(kUidB))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a second account registers");
  CHECK_EQ(usedCredentialSlots(), size_t(2), "in a slot of its own");
  u2f::keystore::Credential second{};
  CHECK(u2f::keystore::load_credential(1, &second), "the second record sits in slot 1");
  CHECK(second.user_id_len == sizeof(kUidB) && memcmp(second.user_id, kUidB, sizeof(kUidB)) == 0,
        "with the second account's handle");
  CHECK(u2f::keystore::load_credential(0, &rec) &&
            again_id.size() == size_t(u2f::keyhandle::kSize) &&
            memcmp(rec.cred_id, again_id.data(), u2f::keyhandle::kSize) == 0,
        "and the first account's record is untouched");

  // The other half of the same rule: the same account id under another rp.id is not the same
  // credential, and overwriting that would let one relying party delete another's.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), kUidA,
                                                    sizeof(kUidA), "other.example")));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "the same account id under another rp.id registers");
  u2f::keystore::Credential foreign{};
  CHECK(u2f::keystore::load_credential(2, &foreign), "as a third record of its own");
  CHECK(memcmp(foreign.rp_id_hash, kRpIdHash, 32) != 0,
        "whose rpIdHash is not example.com's - the match is per rp.id plus account, not per account");

  // rk=false is the path that existed before this one, and it has to stay storage-free: a token
  // quietly storing every registration runs out of room for the credentials that asked to be
  // resident, and the client is never told either way.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, makeCredBody(-7, nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a registration without rk still works");
  CHECK_EQ(usedCredentialSlots(), size_t(3), "and stored nothing");

  {
    // The record is sized for WebAuthn's 64-byte cap on user.id, so exactly the cap has to fit.
    uint8_t max_uid[u2f::keystore::kMaxUserIdLen];
    memset(max_uid, 0x5a, sizeof(max_uid));
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                         makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), max_uid,
                                                      sizeof(max_uid))));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a user handle of exactly kMaxUserIdLen registers");
    u2f::keystore::Credential big{};
    CHECK(u2f::keystore::load_credential(3, &big) &&
              big.user_id_len == u2f::keystore::kMaxUserIdLen,
          "and the whole handle is in the record");
  }
  {
    uint8_t long_uid[u2f::keystore::kMaxUserIdLen + 1];
    memset(long_uid, 0xa5, sizeof(long_uid));
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                         makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), long_uid,
                                                      sizeof(long_uid))));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidParameter,
             "one byte past the cap is refused, not truncated into the record");
    CHECK_EQ(usedCredentialSlots(), size_t(4), "and nothing was written for it");
  }

  // §6.1 step 17.4: the storage saying no is CTAP2_ERR_KEY_STORE_FULL. Minting the credential
  // anyway would hand the client a key the token cannot find again or list in order to delete.
  fake_keystore::failNextStore(true);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), kUidC,
                                                    sizeof(kUidC))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrKeyStoreFull,
           "a refused store answers KEY_STORE_FULL");
  CHECK_EQ(usedCredentialSlots(), size_t(4), "and the four records that were there are still there");

  // The overwrite path fails the same way, and there the older record is the one at risk: a failed
  // rewrite that still reported success would leave the account pointing at a credential the token
  // never wrote.
  fake_keystore::failNextStore(true);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), kUidA,
                                                    sizeof(kUidA))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrKeyStoreFull, "a failed overwrite answers the same");
  CHECK(u2f::keystore::load_credential(0, &rec) &&
            again_id.size() == size_t(u2f::keyhandle::kSize) &&
            memcmp(rec.cred_id, again_id.data(), u2f::keyhandle::kSize) == 0,
        "and the account keeps the credential it had before the attempt");

  fake_keystore::reset();
  g_presence_asserted = false;
}

static void test_ctap2_get_assertion() {
  begin("CTAP2 authenticatorGetAssertion");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  g_presence_asserted = false;
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);

  const uint32_t cid = openChannel(0xC2);
  CHECK(cid != 0, "channel for GetAssertion");
  if (g_ctap2_cred_id.empty()) {
    CHECK(false, "the MakeCredential case did not leave a credential to assert with");
    return;
  }

  // Refusals that must not reach the gate.
  std::vector<uint8_t> reply = sendCbor(
      cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNoCredentials,
           "no allowList searches the resident store, and this case's store is empty - which is the"
           " same answer a full one would give for an rp.id holding nothing");

  static const uint8_t kForeign[u2f::keyhandle::kSize] = {0x5A};
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(kForeign, sizeof(kForeign), {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNoCredentials,
           "a handle that is not ours gives the same answer as no credentials at all");

  // The advertised limit applies to allowList too, and again it is refused before the gate: with no
  // touch arranged, a 0x15 answer can only have come from the count check.
  reply = sendCbor(cid, prependCommand(
                            u2f::ctap2::kGetAssertion,
                            getAssertionBody(g_ctap2_cred_id.data(), g_ctap2_cred_id.size(), {},
                                             size_t(u2f::ctap2::kMaxCredentialCountInList) + 1)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrLimitExceeded,
           "an allowList over maxCredentialCountInList is refused with LIMIT_EXCEEDED");

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(g_ctap2_cred_id.data(),
                                                        g_ctap2_cred_id.size(), {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrUserActionTimeout,
           "GetAssertion with no touch gives CTAP2_ERR_USER_ACTION_TIMEOUT");

  // up=false is honoured without a touch - the excludeList pre-flight every browser runs. The UP
  // bit has to come back clear, because nothing was present.
  reply = sendCbor(cid, prependCommand(
                            u2f::ctap2::kGetAssertion,
                            getAssertionBody(g_ctap2_cred_id.data(), g_ctap2_cred_id.size(),
                                             optionsMap("up", false))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "up=false asserts without a touch");
  if (reply.empty() || reply[0] != u2f::ctap2::kOk) return;
  {
    CborReader r{reply.data() + 1, reply.size() - 1};
    uint64_t entries = 0;
    CHECK(r.head(5, &entries) && entries == 3u, "response is a 3-entry map");
    uint64_t key = 0;
    CHECK(r.unsignedInt(&key) && key == 0x01u, "credential first");
    CHECK(r.head(5, &entries) && entries == 2u, "credential is a 2-entry map");
    CHECK(r.textIs("id"), "id before type");
    const uint8_t* id = nullptr;
    size_t id_len = 0;
    CHECK(r.stringOf(2, &id, &id_len), "credential id is a byte string");
    CHECK(id_len == g_ctap2_cred_id.size() &&
              memcmp(id, g_ctap2_cred_id.data(), id_len) == 0,
          "and it is the credential that was asked for");
    CHECK(r.textIs("type"), "then type");
    CHECK(r.textIs("public-key"), "which is public-key");
    CHECK(r.unsignedInt(&key) && key == 0x02u, "then authData");
    const uint8_t* ad = nullptr;
    size_t ad_len = 0;
    CHECK(r.stringOf(2, &ad, &ad_len), "authData is a byte string");
    CHECK_EQ(ad_len, 37u, "assertion authData is 37 bytes, no attested credential data");
    CHECK_EQ(ad[32], 0x00u, "with UP clear, because up=false skipped the gate");
    CHECK(r.unsignedInt(&key) && key == 0x03u, "then signature");
    const uint8_t* sig = nullptr;
    size_t sig_len = 0;
    CHECK(r.stringOf(2, &sig, &sig_len), "signature is a byte string");
    CHECK(r.done(), "the response was consumed exactly, with no user member");
  }

  // And with a touch: the signature has to verify against the credential public key that
  // MakeCredential returned, over authData || clientDataHash.
  g_presence_asserted = true;

  // At the limit exactly, the list is walked and the handle in the last entry is still found.
  reply = sendCbor(cid, prependCommand(
                            u2f::ctap2::kGetAssertion,
                            getAssertionBody(g_ctap2_cred_id.data(), g_ctap2_cred_id.size(), {},
                                             size_t(u2f::ctap2::kMaxCredentialCountInList))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "exactly maxCredentialCountInList entries are accepted, so the limit is not off by one");

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(g_ctap2_cred_id.data(),
                                                        g_ctap2_cred_id.size(), {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "GetAssertion with a touch signs");
  if (reply.empty() || reply[0] != u2f::ctap2::kOk) {
    g_presence_asserted = false;
    return;
  }
  {
    CborReader r{reply.data() + 1, reply.size() - 1};
    uint64_t entries = 0;
    r.head(5, &entries);
    uint64_t key = 0;
    r.unsignedInt(&key);
    r.head(5, &entries);
    r.textIs("id");
    const uint8_t* id = nullptr;
    size_t id_len = 0;
    r.stringOf(2, &id, &id_len);
    r.textIs("type");
    r.textIs("public-key");
    r.unsignedInt(&key);
    const uint8_t* ad = nullptr;
    size_t ad_len = 0;
    CHECK(r.stringOf(2, &ad, &ad_len), "authData");
    CHECK_EQ(ad_len, 37u, "37 bytes");
    CHECK_EQ(ad[32], 0x01u, "UP set, because the pad was held");
    CHECK(memcmp(ad, kRpIdHash, 32) == 0, "rpIdHash again from the rp id string");
    r.unsignedInt(&key);
    const uint8_t* sig = nullptr;
    size_t sig_len = 0;
    CHECK(r.stringOf(2, &sig, &sig_len), "signature");
    CHECK(r.done(), "consumed exactly");

    uint8_t raw[64];
    CHECK(derToRawSignature(sig, uint16_t(sig_len), raw), "the assertion DER decodes");
    const std::vector<uint8_t> cdh = challengeParam();
    u2f::Sha256Ctx ctx;
    u2f::sha256_init(&ctx);
    u2f::sha256_update(&ctx, ad, uint16_t(ad_len));
    u2f::sha256_update(&ctx, cdh.data(), 32);
    uint8_t hash[32];
    u2f::sha256_final(&ctx, hash);
    // uECC_verify takes the affine coordinates, not the SEC1 point: the 0x04 that the COSE key
    // carried is the uncompressed-format marker, and the U2F cases above drop it the same way.
    CHECK_EQ(uECC_verify(g_ctap2_cred_pub + 1, hash, 32, raw, uECC_secp256r1()), 1,
             "the assertion verifies against the credential public key from MakeCredential");

    // The counter has to move between two assertions, or the whole point of it is lost.
    const uint32_t first =
        (uint32_t(ad[33]) << 24) | (uint32_t(ad[34]) << 16) | (uint32_t(ad[35]) << 8) | ad[36];
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                         getAssertionBody(g_ctap2_cred_id.data(),
                                                          g_ctap2_cred_id.size(), {})));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a second assertion signs too");
    CborReader r2{reply.data() + 1, reply.size() - 1};
    uint64_t e2 = 0;
    uint64_t k2 = 0;
    const uint8_t* ad2 = nullptr;
    size_t ad2_len = 0;
    r2.head(5, &e2);
    r2.unsignedInt(&k2);
    r2.head(5, &e2);
    r2.textIs("id");
    const uint8_t* skip_id = nullptr;
    size_t skip_id_len = 0;
    r2.stringOf(2, &skip_id, &skip_id_len);
    r2.textIs("type");
    r2.textIs("public-key");
    r2.unsignedInt(&k2);
    r2.stringOf(2, &ad2, &ad2_len);
    const uint32_t second =
        (uint32_t(ad2[33]) << 24) | (uint32_t(ad2[34]) << 16) | (uint32_t(ad2[35]) << 8) | ad2[36];
    CHECK(second > first, "the assertion counter grew between the two assertions");
  }

  // The credential a CTAP2 registration minted is the same wrapped handle U2F uses, so the legacy
  // path must be able to sign with it. This is the claim in do_make_credential()'s comment, tested
  // rather than asserted.
  g_presence_asserted = true;
  const std::vector<uint8_t> u2f_app(kRpIdHash, kRpIdHash + 32);
  const std::vector<uint8_t> data =
      authenticateData(u2f_app, g_ctap2_cred_id, uint16_t(g_ctap2_cred_id.size()));
  std::vector<uint8_t> u2f_reply =
      sendApdu(cid, requestApdu(u2f::apdu::kInsAuthenticate, 0x03, 0x00, data));
  // Not isSw(), which is for responses with no data: a successful AUTHENTICATE answers with
  // presence(1) || counter(4) || DER || SW(2), and the DER window is the structural one explained
  // above - it used to be 77..79, and that is what made this case fail once every few dozen runs.
  CHECK(u2f_reply.size() >= 71u && u2f_reply.size() <= 79u,
        "U2F AUTHENTICATE signs with a credential that CTAP2 created");
  if (u2f_reply.size() >= 71u && u2f_reply.size() <= 79u) {
    CHECK_EQ(u2f_reply[u2f_reply.size() - 2], 0x90u, "SW1 of that AUTHENTICATE");
    CHECK_EQ(u2f_reply[u2f_reply.size() - 1], 0x00u, "SW2 of that AUTHENTICATE");
    uint8_t raw[64];
    CHECK(derToRawSignature(u2f_reply.data() + 5, uint16_t(u2f_reply.size()) - 7u, raw),
          "its DER decodes");
    // Raw Message Formats 5.2: application || userPresence || counter || challenge. The application
    // parameter here is the same 32 bytes CTAP2 hashed the rp id down to, which is what makes the
    // handle unwrap on both paths.
    const uint8_t presence_byte = 0x01;
    u2f::Sha256Ctx ctx;
    u2f::sha256_init(&ctx);
    u2f::sha256_update(&ctx, u2f_app.data(), 32);
    u2f::sha256_update(&ctx, &presence_byte, 1);
    u2f::sha256_update(&ctx, u2f_reply.data() + 1, 4);
    u2f::sha256_update(&ctx, challengeParam().data(), 32);
    uint8_t hash[32];
    u2f::sha256_final(&ctx, hash);
    CHECK_EQ(uECC_verify(g_ctap2_cred_pub + 1, hash, 32, raw, uECC_secp256r1()), 1,
             "and it verifies against the credential key CTAP2 handed out, not the attestation key");
  }

  g_presence_asserted = false;
}

// The parts of a GetAssertion response the resident cases compare: which credential signed, the
// user entity that came with it, and numberOfCredentials. Absent members stay absent rather than
// empty - "no user member" and "a user member holding nothing" are different answers to §6.2, and a
// member this parser does not know leaves `parsed` false instead of being skipped, so a response
// that grew a fourth entry cannot pass as one that merely lacks a fifth.
struct AssertionReply {
  bool parsed = false;
  std::vector<uint8_t> cred_id;
  std::vector<uint8_t> user_id;
  bool has_user = false;
  bool has_number = false;
  uint64_t number = 0;
  std::vector<uint8_t> authdata;
};

AssertionReply parseAssertion(const std::vector<uint8_t>& reply) {
  AssertionReply out;
  if (reply.size() < 2u || reply[0] != u2f::ctap2::kOk) return out;
  CborReader r{reply.data() + 1, reply.size() - 1};
  uint64_t entries = 0;
  if (!r.head(5, &entries)) return out;
  for (uint64_t i = 0; i < entries; i++) {
    uint64_t key = 0;
    if (!r.unsignedInt(&key)) return out;
    const uint8_t* bytes = nullptr;
    size_t len = 0;
    if (key == 0x01u) {  // credential
      uint64_t e = 0;
      if (!r.head(5, &e)) return out;
      for (uint64_t j = 0; j < e; j++) {
        if (!r.stringOf(3, &bytes, &len)) return out;
        const bool is_id = len == 2u && memcmp(bytes, "id", 2) == 0;
        // id is a byte string, type a text string - reading either as the other is how this parser
        // first failed, and the major type is the only thing that tells them apart here.
        if (!r.stringOf(is_id ? 2 : 3, &bytes, &len)) return out;
        if (is_id) out.cred_id.assign(bytes, bytes + len);
      }
    } else if (key == 0x02u) {  // authData
      if (!r.stringOf(2, &bytes, &len)) return out;
      out.authdata.assign(bytes, bytes + len);
    } else if (key == 0x03u) {  // signature
      if (!r.stringOf(2, &bytes, &len)) return out;
    } else if (key == 0x04u) {  // user
      out.has_user = true;
      uint64_t e = 0;
      if (!r.head(5, &e)) return out;
      for (uint64_t j = 0; j < e; j++) {
        if (!r.stringOf(3, &bytes, &len)) return out;
        const bool is_id = len == 2u && memcmp(bytes, "id", 2) == 0;
        if (!r.stringOf(is_id ? 2 : 3, &bytes, &len)) return out;
        if (is_id) out.user_id.assign(bytes, bytes + len);
      }
    } else if (key == 0x05u) {  // numberOfCredentials
      out.has_number = true;
      if (!r.unsignedInt(&out.number)) return out;
    } else {
      return out;
    }
  }
  out.parsed = r.done();
  return out;
}

// The signCount field of an assertion's authData. Named apart from the authCounter() above, which
// reads the U2F AUTHENTICATE response instead - the two would otherwise be one call apart.
uint32_t assertionCounter(const std::vector<uint8_t>& ad) {
  if (ad.size() < 37u) return 0;
  return (uint32_t(ad[33]) << 24) | (uint32_t(ad[34]) << 16) | (uint32_t(ad[35]) << 8) | ad[36];
}

// §6.2 step 7.2 and 12, and §6.3: answering a GetAssertion that names no credential out of the
// token's own store, and paging through the accounts it found.
static void test_ctap2_resident_assertions() {
  begin("CTAP2 resident GetAssertion and GetNextAssertion");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  g_presence_asserted = true;
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);

  uint32_t cid = openChannel(0xC8);
  CHECK(cid != 0, "channel for the resident-assertion cases");

  // Crossing a gap longer than the channel idle timeout kills the channel, so the cases below that
  // wait out the §6.3 timer re-run INIT first the way any host would after an expiry. That the
  // continuation still works afterwards is part of what they are checking: the remembered
  // GetAssertion parameters belong to the authenticator, not to the channel that made the request.
  auto waitAndReopen = [&cid](uint32_t ms, uint8_t seed) {
    fake::tickMs(ms);
    cid = openChannel(seed);
  };

  const std::vector<uint8_t> rk = optionsMap("rk", true);
  const uint8_t kUidA[3] = {0x01, 0x02, 0x03};
  const uint8_t kUidB[3] = {0x09, 0x08, 0x07};
  const uint8_t kUidC[3] = {0x11, 0x12, 0x13};
  const std::vector<uint8_t> uid_a(kUidA, kUidA + sizeof(kUidA));
  const std::vector<uint8_t> uid_b(kUidB, kUidB + sizeof(kUidB));

  std::vector<uint8_t> reply;
  AssertionReply a;

  // §6.3 step 1, asked while the store is still empty so the answer can only have come from the
  // remembered state and not from a credential search.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetNextAssertion, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed,
           "GetNextAssertion with no remembered GetAssertion gives NOT_ALLOWED");
  reply = sendCbor(cid,
                   prependCommand(u2f::ctap2::kGetNextAssertion, {0xa1, 0x01, 0x02}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidParameter,
           "the command takes no arguments, so a body is refused rather than quietly ignored");

  // One account: the response carries the stored handle and says nothing about paging, because
  // §6.2 asks for numberOfCredentials only when more than one credential was found.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), kUidA,
                                                    sizeof(kUidA))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "one resident credential to assert with");
  const std::vector<uint8_t> id_a = credIdFromReply(reply);

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "GetAssertion with no allowList answers from the resident store");
  a = parseAssertion(reply);
  CHECK(a.parsed, "the response parses");
  CHECK(a.cred_id == id_a, "with the credential that was registered");
  CHECK(a.has_user && a.user_id == uid_a,
        "and the user handle the record carries - §6.2: for discoverable credentials at least user "
        "id is mandatory");
  CHECK(!a.has_number, "no numberOfCredentials for one credential");
  CHECK_EQ(a.authdata.size(), size_t(37), "assertion authData, no attested credential data");
  // Short-circuited rather than indexed: a response that failed to parse has to report that and go
  // on with the case, not take the whole suite down with it.
  CHECK(a.authdata.size() == 37u && a.authdata[32] == 0x01u, "UP set by the touch");
  CHECK(a.authdata.size() == 37u && memcmp(a.authdata.data(), kRpIdHash, 32) == 0,
        "bound to the rp id that was asked for");
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetNextAssertion, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed,
           "one credential arms nothing: step 12.2.2 is the more-than-one branch");

  // §6.2 step 7.1 counts an allowList as present only when it is non-empty, so `[]` is the same
  // request as omitting it - the shape a client uses when it wants the token's own accounts.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(kUidA, 0, {}, 0)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "an empty allowList asks for the store too");

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(nullptr, 0, {}, 1, PinParams(),
                                                        "other.example")));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNoCredentials,
           "another rp.id gets NO_CREDENTIALS although records exist for one");

  // Two accounts under the same rp.id.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), kUidB,
                                                    sizeof(kUidB))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a second account registers under the same rp.id");
  const std::vector<uint8_t> id_b = credIdFromReply(reply);

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "two accounts, one GetAssertion");
  a = parseAssertion(reply);
  CHECK(a.parsed && a.has_number && a.number == 2u,
        "numberOfCredentials is 2, which is what tells the client to page");
  CHECK(a.cred_id == id_b, "the most recently created credential answers first (step 12.2.1)");
  CHECK(a.has_user && a.user_id == uid_b, "with that account's handle");
  const uint32_t first_counter = assertionCounter(a.authdata);

  // The continuation. The pad is deliberately left alone here: §6.3 asks for no presence test,
  // because the user gave presence once for the whole account-selection ceremony.
  g_presence_asserted = false;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetNextAssertion, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "GetNextAssertion signs with no second touch, which is what the 30-second window pays for");
  const AssertionReply next = parseAssertion(reply);
  CHECK(next.parsed, "the continuation response parses");
  CHECK(next.cred_id == id_a, "for the next credential in the list");
  CHECK(next.has_user && next.user_id == uid_a, "with that account's handle");
  CHECK(!next.has_number, "and numberOfCredentials omitted, as §6.3 requires");
  CHECK(next.authdata.size() == 37u && next.authdata[32] == 0x01u,
        "the UP bit carried over from the original GetAssertion");
  CHECK(assertionCounter(next.authdata) > first_counter, "and the signature counter moved again");

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetNextAssertion, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed,
           "past the end of the list, NOT_ALLOWED (step 2)");

  // The window runs from the last call, not from the GetAssertion: three accounts paged twice at 20
  // seconds each is 40 seconds of elapsed time and still inside it, because step 7 resets it.
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), kUidC,
                                                    sizeof(kUidC))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a third account registers");
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  a = parseAssertion(reply);
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "three accounts, one GetAssertion");
  CHECK(a.parsed && a.has_number && a.number == 3u, "numberOfCredentials is 3");
  waitAndReopen(20000, 0xC9);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetNextAssertion, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "20 seconds later the second account still signs");
  waitAndReopen(20000, 0xCA);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetNextAssertion, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "and 20 seconds after that the third still does");

  // §6.3 step 3, including that exceeding it discards the state rather than parking it.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  a = parseAssertion(reply);
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a fresh GetAssertion arms the list again");
  CHECK(a.parsed && a.has_number && a.number == 3u, "armed for three");
  waitAndReopen(30001, 0xCB);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetNextAssertion, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed, "30 seconds and 1 ms later, NOT_ALLOWED");
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetNextAssertion, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed,
           "and the state is discarded, not parked: the next call is refused too");

  // A GetAssertion that names a credential replaces the remembered list - and a discoverable
  // credential named in an allowList still comes back with its user handle, because §6.2 makes that
  // mandatory for the credential's kind and not for the request's.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "armed once more");
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(id_a.data(), id_a.size(), {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "an allowList naming a resident credential signs");
  const AssertionReply named = parseAssertion(reply);
  CHECK(named.parsed && named.cred_id == id_a, "for the credential that was named");
  CHECK(named.has_user && named.user_id == uid_a,
        "with the user handle, which the server-side credential above has no member for");
  CHECK(!named.has_number, "and no numberOfCredentials: step 11.2 deletes it");
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetNextAssertion, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed,
           "and the older ceremony's list is gone: a new GetAssertion replaced it");

  fake_keystore::reset();
  g_presence_asserted = false;
}

// ---------------------------------------------------------------------------
// PIN/UV Auth Protocol One, the cryptographic half (src/pin.*). The command layer over it is
// separate, so this tests math and state, not CBOR.
// ---------------------------------------------------------------------------

static void hexTo(const char* hex, uint8_t* out, size_t n) {
  for (size_t i = 0; i < n; i++) {
    unsigned v = 0;
    sscanf(hex + 2 * i, "%2x", &v);
    out[i] = static_cast<uint8_t>(v);
  }
}

static void test_pin_protocol() {
  begin("PIN protocol One");

  // The byte order the whole protocol rests on, pinned by a pair cross-checked against an
  // independent implementation rather than asserted from a README: micro-ecc's raw bytes are the
  // big-endian coordinates, so this private key must give exactly this point. If a future micro-ecc
  // changes the convention, everything below starts failing here, with one message that names the
  // cause - instead of as a wrong pinAuth somewhere a bench cannot see.
  {
    uint8_t priv[32], want_x[32], want_y[32], pub[64];
    hexTo("e1dad3ccc5beb7b0a9a29b948d867f78716a635c554e474039322b241d160f08", priv, 32);
    hexTo("278c653322ea4246dbaae524ccd58c39f8e63a0114aa73ee93fff1bacba71f33", want_x, 32);
    hexTo("27d5e2db91feb873cb6d99ceb2f3ebd74615d4faf81f056c4064fe89c1bfd476", want_y, 32);
    CHECK_EQ(uECC_compute_public_key(priv, pub, uECC_secp256r1()), 1, "the library derives a point");
    CHECK(memcmp(pub, want_x, 32) == 0, "micro-ecc writes X as big-endian bytes");
    CHECK(memcmp(pub + 32, want_y, 32) == 0, "and Y as big-endian bytes");
  }

  CHECK(u2f::pin::initialize(), "initialize() makes a key agreement key and a token");

  // A literal, not the constant: every other use of the token length in this suite - including the
  // getPinToken reply check - compares against u2f::pin::kTokenLen, the same number the firmware
  // encrypts with, so a change to it would pass unnoticed. It is protocol-visible: §6.5.6 allows 16
  // or 32, §6.5.7 requires 32, and the project journal chose one value for both.
  CHECK_EQ(u2f::pin::kTokenLen, 32, "the token is 32 bytes, for both protocols");
  uint8_t our_pub[64];
  CHECK(u2f::pin::publicPoint(our_pub), "publicPoint answers after initialize()");
  CHECK_EQ(uECC_valid_public_key(our_pub, uECC_secp256r1()), 1,
           "the key agreement point is on P-256");

  // §6.5.6's verify(): a pinUvAuthToken that has not been put into use authenticates nothing, even
  // given its own correct MAC. getPinToken sets the state; nothing else may skip past it.
  const uint8_t msg[] = {'a', 'b'};
  uint8_t mac[u2f::pin::kMacLen];
  CHECK(!u2f::pin::tokenInUse(), "a fresh token is not in use");
  u2f::pin::authenticate(u2f::pin::token(), u2f::pin::kTokenLen, msg, sizeof(msg), mac);
  CHECK(!u2f::pin::verify(u2f::pin::token(), u2f::pin::kTokenLen, msg, sizeof(msg), mac),
        "verify refuses the token while it is not in use, MAC and all");
  u2f::pin::beginTokenUse();
  CHECK(u2f::pin::tokenInUse(), "beginTokenUse() puts it in use");
  CHECK(u2f::pin::userVerified(), "and records the verification §6.5.3.2 says it records");
  CHECK(u2f::pin::verify(u2f::pin::token(), u2f::pin::kTokenLen, msg, sizeof(msg), mac),
        "the same MAC verifies once it is in use");
  mac[0] ^= 0x01;
  CHECK(!u2f::pin::verify(u2f::pin::token(), u2f::pin::kTokenLen, msg, sizeof(msg), mac),
        "one flipped bit in the MAC is not a match");

  // The other half of the token state the credential commands read before they set the uv bit: the
  // permission grant (§6.5.5.7) and the permissions RP ID (§6.5.2.1).
  {
    const uint8_t rp_hash[32] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef};
    CHECK_EQ(u2f::pin::tokenPermissions(), 0,
             "beginTokenUse() grants nothing - only getPinToken's grantPermissions() does");
    u2f::pin::grantPermissions(u2f::pin::kPermMc | u2f::pin::kPermGa);
    CHECK_EQ(u2f::pin::tokenPermissions(), 0,
             "and a grant is refused once a token is in use, so it cannot accumulate");

    u2f::pin::resetToken();
    u2f::pin::grantPermissions(u2f::pin::kPermMc | u2f::pin::kPermGa);
    u2f::pin::beginTokenUse();
    CHECK_EQ(u2f::pin::tokenPermissions(),
             static_cast<uint8_t>(u2f::pin::kPermMc | u2f::pin::kPermGa),
             "granted before use, it survives into use");
    CHECK(!u2f::pin::hasPermissionsRpId(), "the permissions RP ID starts unbound");
    u2f::pin::bindPermissionsRpId(rp_hash);
    CHECK(u2f::pin::hasPermissionsRpId(), "the first operation binds it");
    CHECK(memcmp(u2f::pin::permissionsRpId(), rp_hash, sizeof(rp_hash)) == 0,
          "to the RP hash it was handed");

    // §6.1 step 13 / §6.2 step 8, and §6.5.5.7's "the pinUvAuthToken becomes permission-less
    // and cannot be used for future operations".
    u2f::pin::clearTokenAfterPresenceTest();
    CHECK_EQ(u2f::pin::tokenPermissions(), 0, "a presence-testing operation strips the permissions");
    CHECK(!u2f::pin::userVerified(), "and the cached verification with them");
    CHECK(u2f::pin::hasPermissionsRpId(),
          "but keeps the RP binding: only stopUsingPinUvAuthToken() resets the state (§6.5.3.2)");
  }

  // authenticate() is HMAC-SHA-256 truncated to 16, checked against the untruncated value so a
  // change of hash, of key or of which half is taken cannot pass unnoticed.
  {
    uint8_t secret[32];
    for (size_t i = 0; i < sizeof(secret); i++) secret[i] = static_cast<uint8_t>(i);
    uint8_t full[32];
    uint8_t scratch[u2f::hmac::kScratchBytes];
    CHECK(u2f::hmac::compute(secret, sizeof(secret), msg, sizeof(msg), full, scratch),
          "HMAC-SHA-256 of the same inputs computes");
    u2f::pin::authenticate(secret, sizeof(secret), msg, sizeof(msg), mac);
    CHECK(memcmp(mac, full, u2f::pin::kMacLen) == 0, "pinAuth is the FIRST 16 bytes of HMAC-SHA-256");
    CHECK(memcmp(mac, full + 16, u2f::pin::kMacLen) != 0, "and not the last 16");
  }

  // ECDH both ways: our decapsulate against a peer's public key must equal what the peer derives
  // from our public key, after the SHA-256 that §6.5.6's kdf() puts on top of the x-coordinate.
  {
    uint8_t peer_pub[64], peer_priv[32];
    CHECK_EQ(uECC_make_key(peer_pub, peer_priv, uECC_secp256r1()), 1, "a peer key pair for the test");
    uint8_t shared[32];
    CHECK(u2f::pin::decapsulate(peer_pub, shared), "decapsulate accepts a valid peer point");

    uint8_t z[32], want[32];
    CHECK_EQ(uECC_shared_secret(our_pub, peer_priv, z, uECC_secp256r1()), 1,
             "the peer side derives a secret too");
    u2f::Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, z, sizeof(z));
    sha256_final(&ctx, want);
    CHECK(memcmp(shared, want, sizeof(want)) == 0,
          "both sides land on sharedSecret = SHA-256(x of the shared point)");

    uint8_t junk[64], out[32];
    memset(junk, 0x01, sizeof(junk));
    CHECK(!u2f::pin::decapsulate(junk, out), "a point that is not on the curve is refused, not used");
  }

  // encrypt/decrypt: AES-256-CBC with an all-zero IV, whole blocks only. 64 bytes because that is
  // the padded-PIN size the protocol sends.
  {
    uint8_t secret[32];
    for (size_t i = 0; i < sizeof(secret); i++) secret[i] = static_cast<uint8_t>(0xC0 + i);
    uint8_t pt[64], ct[64], ct2[64], back[64];
    for (size_t i = 0; i < sizeof(pt); i++) pt[i] = static_cast<uint8_t>(i * 3);

    CHECK(u2f::pin::encrypt(secret, pt, ct, sizeof(pt)), "64 bytes encrypt (the newPinEnc size)");
    CHECK(memcmp(ct, pt, sizeof(pt)) != 0, "and the ciphertext is not the plaintext");
    CHECK(u2f::pin::decrypt(secret, ct, back, sizeof(back)), "64 bytes decrypt");
    CHECK(memcmp(back, pt, sizeof(pt)) == 0, "the round trip returns the padded PIN");

    CHECK(u2f::pin::encrypt(secret, pt, ct2, sizeof(ct2)) && memcmp(ct, ct2, sizeof(ct)) == 0,
          "the IV really is all-zero: the same key and plaintext give the same ciphertext");

    CHECK(!u2f::pin::encrypt(secret, pt, ct, 63), "a length that is not a whole number of blocks fails");
    CHECK(!u2f::pin::decrypt(secret, ct, back, 17), "in both directions (§6.5.6 makes it an error)");
  }

  {
    const uint8_t pin[] = {'1', '2', '3', '4'};
    uint8_t full[32], got[16];
    u2f::Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, pin, sizeof(pin));
    sha256_final(&ctx, full);
    u2f::pin::hashPin(pin, sizeof(pin), got);
    CHECK(memcmp(got, full, 16) == 0, "hashPin is LEFT(SHA-256(pin), 16)");
    CHECK(memcmp(got, full + 16, 16) != 0, "not the other half");
  }

  // The stored record. No fake_keystore::reset() here: nothing before this point writes a PIN
  // record, so "absent" is the real state rather than one the test arranged.
  {
    u2f::pin::Stored loaded;
    CHECK(!u2f::pin::load(&loaded), "with no PIN set, load() says absent rather than returning zeros");
    u2f::pin::Stored st;
    memset(st.pin_mac, 0xAB, sizeof(st.pin_mac));
    st.retries = 5;
    CHECK(u2f::pin::store(st), "store() takes the record");
    u2f::pin::Stored back;
    CHECK(u2f::pin::load(&back), "load() finds it");
    CHECK(memcmp(back.pin_mac, st.pin_mac, sizeof(st.pin_mac)) == 0 && back.retries == 5,
          "the keyed half and the retries both come back");
    fake_keystore::failNextStore(true);
    CHECK(!u2f::pin::store(st), "a write that fails is reported as a failure");
    fake_keystore::failNextStore(false);
  }

  // What the partition actually holds after a PIN is set. The whole point of the keyed form is that
  // these bytes are not a function of the PIN alone, so what a reader gets is neither the hash nor
  // anything they can test a guess against without this chip (the project journal).
  {
    fake_keystore::reset();
    const uint8_t pin[] = {'1', '2', '3', '4'};
    uint8_t hash[16];
    u2f::pin::hashPin(pin, sizeof(pin), hash);

    u2f::pin::Stored st{};
    CHECK(u2f::pin::setPinHash(&st, hash), "a fresh PIN hash can be keyed");
    st.retries = u2f::pin::kMaxRetries;
    CHECK(u2f::pin::store(st), "and the record writes");

    uint8_t stored[u2f::keystore::kPinRecordMaxLen];
    uint8_t stored_len = 0;
    uint8_t stored_retries = 0;
    CHECK(u2f::keystore::load_pin(stored, &stored_len, &stored_retries),
          "and there is a record in the store");
    CHECK_EQ(stored_len, u2f::pin::kRecordKeyedLen, "of the current length");
    CHECK_EQ(stored[0], u2f::pin::kRecordKeyed, "with the current version byte");
    CHECK(memcmp(stored + 1, hash, sizeof(hash)) != 0,
          "and the PIN hash is not the half that is stored - which is the hole this closes");
    CHECK_EQ(stored_retries, u2f::pin::kMaxRetries, "and the retry budget came with it");

    const uint8_t wrong[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    CHECK(u2f::pin::pinHashMatches(st, hash), "the right PIN matches");
    CHECK(!u2f::pin::pinHashMatches(st, wrong), "and a different one does not");
  }

  // A record written before 2026-11-20: the bare LEFT(SHA-256(pin), 16), sixteen bytes, no header.
  // The migration has to recognise it, re-key it without being told the PIN, keep the retries, and
  // then have nothing left to do.
  {
    fake_keystore::reset();
    const uint8_t legacy_hash[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                     0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00};
    fake_keystore::plantLegacyPinRecord(legacy_hash, 3);

    u2f::pin::Stored loaded;
    CHECK(!u2f::pin::load(&loaded),
          "a legacy record does not read as a current one, so it cannot be silently trusted");
    CHECK(u2f::pin::migrateLegacyRecord(), "the migration runs, PIN-less");

    u2f::pin::Stored back;
    CHECK(u2f::pin::load(&back), "and the PIN is there afterwards");
    CHECK_EQ(back.retries, 3, "with the retries it had, not a fresh budget");
    CHECK(u2f::pin::pinHashMatches(back, legacy_hash),
          "and it is still the same PIN: the hash the old record held still matches it");

    uint8_t stored[u2f::keystore::kPinRecordMaxLen];
    uint8_t stored_len = 0;
    uint8_t stored_retries = 0;
    CHECK(u2f::keystore::load_pin(stored, &stored_len, &stored_retries), "the record is still there");
    CHECK_EQ(stored_len, u2f::pin::kRecordKeyedLen, "in the keyed shape, so the guessable one is gone");
    CHECK(memcmp(stored + 1, legacy_hash, sizeof(legacy_hash)) != 0, "and byte for byte not the old one");

    const uint32_t stores_after = fake_keystore::storeCalls();
    CHECK(u2f::pin::migrateLegacyRecord(), "a second pass says nothing is owed");
    CHECK_EQ(fake_keystore::storeCalls(), stores_after, "and it wrote nothing");

    fake_keystore::reset();
    CHECK(u2f::pin::migrateLegacyRecord(), "and a store with no PIN has nothing to migrate either");
  }

  // §6.5.5.6: three consecutive mismatches, then CTAP2_ERR_PIN_AUTH_BLOCKED until a power cycle.
  CHECK(!u2f::pin::authBlocked(), "no mismatches, no block");
  u2f::pin::noteMismatch();
  u2f::pin::noteMismatch();
  CHECK(!u2f::pin::authBlocked(), "two mismatches are still CTAP2_ERR_PIN_INVALID territory");
  u2f::pin::noteMismatch();
  CHECK(u2f::pin::authBlocked(), "the third blocks further PIN auth");
  u2f::pin::clearMismatches();
  CHECK(!u2f::pin::authBlocked(), "and clearing the streak (a power cycle) unblocks it");

  // §6.5.5.6 on a wrong PIN: "Calls regenerate for the selected pinUvAuthProtocol", so the next
  // exchange has to start from a fresh getKeyAgreement. A regenerate that kept the old key would
  // let a platform reuse the secret it already had.
  {
    uint8_t before[64], after[64];
    CHECK(u2f::pin::publicPoint(before), "publicPoint before regenerate()");
    CHECK(u2f::pin::regenerate(), "regenerate() succeeds");
    CHECK(u2f::pin::publicPoint(after), "publicPoint after regenerate()");
    CHECK(memcmp(before, after, sizeof(before)) != 0, "regenerate() really replaces the key");
  }
}

// ---------------------------------------------------------------------------
// §6.5.7 PIN/UV Auth Protocol Two: the four primitives it overrides, on their own.
//
// Nothing on the wire selects protocol two yet - GetInfo still answers [1] - so this is the layer
// test, not the command test. It runs the same four functions the command layer will call, against
// vectors computed from the RFC 5869 equations by a program that never ran this code.
// ---------------------------------------------------------------------------

static void test_pin_protocol_two() {
  begin("PIN protocol Two");

  // kdf2, against vectors from test/host/pin2_vectors.py (stdlib hmac/hashlib, HKDF written out from
  // RFC 5869 §2.2-2.3). This one comparison carries most of the weight of the whole function: an info
  // string off by one character, a salt left absent rather than 32 zero bytes, or one HKDF call
  // instead of two all change these 64 bytes, and in every other respect the output would look fine.
  {
    uint8_t z[32], got[64], want[64];
    for (size_t i = 0; i < sizeof(z); i++) z[i] = static_cast<uint8_t>(i);
    hexTo("a689b3b92a6ebab91192408da9c4f05c674a2bc5f938d613077716c719a8df39"
          "0f6ff2ef211829c11638ef2893ea02edf195658c0572393e7680d93bc2b58d44",
          want, sizeof(want));
    u2f::pin::kdf2(z, got);
    CHECK(memcmp(got, want, sizeof(want)) == 0, "kdf2 answers the two-invocation vectors");
    CHECK(memcmp(got, got + 32, 32) != 0, "and the HMAC half is not the AES half");

    // A second input, so the case above cannot be satisfied by one hard-coded answer.
    for (size_t i = 0; i < sizeof(z); i++) z[i] = static_cast<uint8_t>(0xa0 + i);
    hexTo("1b287dcfe1353ef816d66614e863b8020a5aa3b3b42f3c365c94059aa4f8f7fc"
          "3e13f2c841eea829746b89ed9fa141df34fdf9b13d06e2db9ce55d8b47677b43",
          want, sizeof(want));
    u2f::pin::kdf2(z, got);
    CHECK(memcmp(got, want, sizeof(want)) == 0, "the vectors hold for a second Z too");

    // The rule §6.5.7 spells out - "It can NOT be equivalently performed using a single invocation
    // with L=64" - is worth its own check because the wrong version is not wrong everywhere. T(1) is
    // the same either way, so a single call gets the HMAC half right and silently derives a different
    // AES key. Nothing downstream would ever say why.
    const uint8_t zeros[32] = {0};
    uint8_t one[64], scratch[u2f::hkdf::kScratchBytes];
    for (size_t i = 0; i < sizeof(z); i++) z[i] = static_cast<uint8_t>(i);
    CHECK(u2f::hkdf::derive(zeros, sizeof(zeros), z, sizeof(z),
                            reinterpret_cast<const uint8_t*>("CTAP2 HMAC key"), 14, one,
                            static_cast<uint16_t>(sizeof(one)), scratch),
          "one HKDF call with L=64 also produces 64 bytes");
    u2f::pin::kdf2(z, got);
    CHECK(memcmp(one, got, 32) == 0, "and its first half is the correct HMAC half");
    CHECK(memcmp(one + 32, got + 32, 32) != 0,
          "but its second half is not the AES half - which is exactly the trap");
  }

  // decapsulate2: the same ECDH as protocol one, both sides, and then kdf2 over the raw x.
  {
    CHECK(u2f::pin::initialize(), "a key agreement key for the protocol-two cases");
    uint8_t our_pub[64];
    CHECK(u2f::pin::publicPoint(our_pub), "publicPoint answers");
    uint8_t peer_pub[64], peer_priv[32];
    CHECK_EQ(uECC_make_key(peer_pub, peer_priv, uECC_secp256r1()), 1, "a peer key pair");

    uint8_t got[64];
    CHECK(u2f::pin::decapsulate2(peer_pub, got), "decapsulate2 accepts a valid peer point");
    uint8_t z[32], want[64];
    CHECK_EQ(uECC_shared_secret(our_pub, peer_priv, z, uECC_secp256r1()), 1,
             "the peer side derives a shared point too");
    u2f::pin::kdf2(z, want);
    CHECK(memcmp(got, want, sizeof(want)) == 0, "and both sides land on the same 64-byte secret");

    uint8_t v1[32];
    CHECK(u2f::pin::decapsulate(peer_pub, v1), "protocol one derives from the same point");
    CHECK(memcmp(v1, got, sizeof(v1)) != 0,
          "into a different secret - the two protocols do not share one sharedSecret");

    // The on-curve check is shared with protocol one, and it has to be: this is the entry point an
    // invalid-curve input would use if protocol two had its own copy of the ECDH code.
    uint8_t junk[64];
    memset(junk, 0x01, sizeof(junk));
    uint8_t out[64];
    memset(out, 0xa5, sizeof(out));
    CHECK(!u2f::pin::decapsulate2(junk, out), "an off-curve point is refused");
    uint8_t none[64];
    memset(none, 0, sizeof(none));
    CHECK(memcmp(out, none, sizeof(out)) == 0, "and the refusal leaves zeros, not the peer's bytes");
  }

  // encrypt2/decrypt2: AES-256-CBC under the second half of the secret, with a random IV in front.
  {
    uint8_t secret[64];
    for (size_t i = 0; i < sizeof(secret); i++) secret[i] = static_cast<uint8_t>(i);
    uint8_t pt[64], ct[80], ct2[80], back[64];
    for (size_t i = 0; i < sizeof(pt); i++) pt[i] = static_cast<uint8_t>(i * 3);

    CHECK(u2f::pin::encrypt2(secret, pt, ct, sizeof(pt)), "64 bytes encrypt into 16 + 64");
    CHECK(memcmp(ct + 16, pt, sizeof(pt)) != 0, "and the ciphertext is not the plaintext");
    CHECK(u2f::pin::decrypt2(secret, ct, back, 16 + sizeof(pt)), "decrypt2 takes iv || ct");
    CHECK(memcmp(back, pt, sizeof(pt)) == 0, "and the round trip returns the plaintext");

    CHECK(u2f::pin::encrypt2(secret, pt, ct2, sizeof(pt)), "the same plaintext encrypts again");
    CHECK(memcmp(ct, ct2, 80) != 0,
          "as a different message - protocol one's all-zero IV is what protocol two replaces");

    // Which half of the 64-byte secret the cipher uses, measured rather than read off the offset.
    uint8_t other[64];
    memcpy(other, secret, sizeof(other));
    memset(other, 0x00, 32);
    CHECK(u2f::pin::decrypt2(other, ct, back, 16 + sizeof(pt)) && memcmp(back, pt, sizeof(pt)) == 0,
          "the AES key is bytes 32..63: rewriting the HMAC half changes nothing");
    memcpy(other, secret, sizeof(other));
    memset(other + 32, 0x00, 32);
    CHECK(u2f::pin::decrypt2(other, ct, back, 16 + sizeof(pt)) && memcmp(back, pt, sizeof(pt)) != 0,
          "and rewriting that half changes the plaintext it yields");

    CHECK(!u2f::pin::decrypt2(secret, ct, back, 16), "an IV with nothing behind it is refused");
    CHECK(!u2f::pin::decrypt2(secret, ct, back, 17), "so is a length that is not whole blocks");
    CHECK(!u2f::pin::encrypt2(secret, pt, ct, 63), "in both directions");
  }

  // authenticate2/verify2: the whole HMAC-SHA-256.
  {
    // RFC 4231 test case 2, recomputed by the same Python program rather than quoted from memory.
    const uint8_t key[] = {'J', 'e', 'f', 'e'};
    const uint8_t data[] = {'w', 'h', 'a', 't', ' ', 'd', 'o', ' ', 'y', 'a', ' ',
                            'w', 'a', 'n', 't', ' ', 'f', 'o', 'r', ' ', 'n', 'o',
                            't', 'h', 'i', 'n', 'g', '?'};
    uint8_t mac[32], want[32];
    hexTo("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", want, sizeof(want));
    u2f::pin::authenticate2(key, sizeof(key), data, sizeof(data), mac);
    CHECK(memcmp(mac, want, sizeof(want)) == 0, "authenticate2 is HMAC-SHA-256 whole, RFC 4231 TC2");

    uint8_t short_mac[16];
    u2f::pin::authenticate(key, sizeof(key), data, sizeof(data), short_mac);
    CHECK(memcmp(mac, short_mac, 16) == 0,
          "whose first 16 bytes are protocol one's pinAuth - the two agree where they overlap");
    uint8_t padded[32];
    memset(padded, 0, sizeof(padded));
    memcpy(padded, short_mac, 16);
    CHECK(!u2f::pin::verify2(key, sizeof(key), data, sizeof(data), padded),
          "and a protocol-one MAC zero-padded to 32 does not satisfy protocol two");

    // "If key is longer than 32 bytes, discard the excess" - how the 64-byte shared secret picks its
    // half. Getting this wrong is not an error, it is a MAC nobody else can reproduce.
    uint8_t secret[64];
    for (size_t i = 0; i < sizeof(secret); i++) secret[i] = static_cast<uint8_t>(0x40 + i);
    uint8_t whole[32], first_half[32], unclamped[32], scratch[u2f::hmac::kScratchBytes];
    u2f::pin::authenticate2(secret, sizeof(secret), data, sizeof(data), whole);
    u2f::pin::authenticate2(secret, 32, data, sizeof(data), first_half);
    CHECK(memcmp(whole, first_half, sizeof(whole)) == 0,
          "a 64-byte key is truncated to its first 32 bytes");
    CHECK(u2f::hmac::compute(secret, sizeof(secret), data, sizeof(data), unclamped, scratch),
          "HMAC over all 64 bytes computes too");
    CHECK(memcmp(whole, unclamped, sizeof(whole)) != 0,
          "and that is not what the protocol asks for");

    CHECK(u2f::pin::verify2(key, sizeof(key), data, sizeof(data), mac), "verify2 accepts the MAC");
    mac[31] ^= 0x01;
    CHECK(!u2f::pin::verify2(key, sizeof(key), data, sizeof(data), mac),
          "and rejects one flipped bit at the far end of 32");

    // §6.5.7 keeps §6.5.6's non-comparison: a token that was never put into use authenticates
    // nothing, whatever its bytes or their MAC.
    u2f::pin::resetToken();
    const uint8_t two[] = {'a', 'b'};
    uint8_t tmac[32];
    u2f::pin::authenticate2(u2f::pin::token(), u2f::pin::kTokenLen, two, sizeof(two), tmac);
    CHECK(!u2f::pin::verify2(u2f::pin::token(), u2f::pin::kTokenLen, two, sizeof(two), tmac),
          "verify2 refuses a token that is not in use, MAC and all");
    u2f::pin::beginTokenUse();
    CHECK(u2f::pin::verify2(u2f::pin::token(), u2f::pin::kTokenLen, two, sizeof(two), tmac),
          "the same MAC verifies once it is");
  }

  // Leave the token state as test_pin_protocol() left it: not in use. The command-layer cases that
  // run after this one bring their own PIN and token, and none of them should inherit a live one.
  u2f::pin::resetToken();
}

// ---------------------------------------------------------------------------
// authenticatorClientPIN, end to end: the command layer driven the way a platform drives it
// ---------------------------------------------------------------------------

namespace {

// The platform half of one exchange: its own key agreement key and the shared secret it derives
// from ours. Rebuilt for every attempt, because §6.5.5.4 says so ("If there are subsequent
// authenticatorClientPIN transactions, a new sharedSecret is generated every time") and because a
// wrong PIN makes the device call regenerate(), which invalidates any secret derived before it.
struct Platform {
  uint8_t pub[64];
  uint8_t priv[32];
  uint8_t secret[32];
};

// A COSE_Key in the §6.5.6 key agreement shape: kty=2, alg=-25, crv=1, x, y, written in canonical
// key order (0x01, 0x03, then the negative labels 0x20, 0x21, 0x22).
void appendCoseKey(Req* w, const uint8_t pub[64]) {
  w->map(5);
  w->key(1);
  w->head(0, 2);
  w->key(3);
  w->neg(-25);
  w->neg(-1);
  w->head(0, 1);
  w->neg(-2);
  w->bytes(pub, 32);
  w->neg(-3);
  w->bytes(pub + 32, 32);
}

// getKeyAgreement, then encapsulate. Returns false if the device did not answer with exactly the
// structure §6.5.5.4 and §6.5.6 describe, which the caller reports as its own failure.
//
// `protocol` goes into the request as pinUvAuthProtocol; `secret2`, when given, receives the 64-byte
// §6.5.7 kdf over the same shared point. Both are computed from the one ECDH because that is what the
// device does too - the two protocols differ in what they do with Z, not in how they get it.
bool platformHandshake(uint32_t cid, Platform* p, int protocol = 1, uint8_t* secret2 = nullptr) {
  Req w;
  w.map(2);
  w.key(0x01);
  w.head(0, protocol);
  w.key(0x02);
  w.head(0, 2);
  const std::vector<uint8_t> reply = sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b));
  if (reply.empty() || reply[0] != u2f::ctap2::kOk) return false;

  CborReader r{reply.data() + 1, reply.size() - 1};
  uint64_t entries = 0;
  if (!r.head(5, &entries) || entries != 1u) return false;
  uint64_t outer = 0;
  if (!r.unsignedInt(&outer) || outer != 0x01u) return false;
  uint64_t members = 0;
  if (!r.head(5, &members) || members != 5u) return false;

  uint8_t auth_pub[64];
  bool saw_kty = false;
  bool saw_alg = false;
  bool saw_crv = false;
  bool saw_x = false;
  bool saw_y = false;
  for (int i = 0; i < 5; i++) {
    int32_t label = 0;
    if (i < 2) {
      uint64_t v = 0;
      if (!r.unsignedInt(&v)) return false;
      label = static_cast<int32_t>(v);
    } else {
      uint64_t v = 0;
      if (!r.head(1, &v)) return false;
      label = -1 - static_cast<int32_t>(v);
    }
    switch (label) {
      case 1: {
        uint64_t v = 0;
        if (!r.unsignedInt(&v) || v != 2u) return false;
        saw_kty = true;
        break;
      }
      case 3: {
        uint64_t v = 0;
        if (!r.head(1, &v) || v != 24u) return false;  // -25 is 24 under major type 1
        saw_alg = true;
        break;
      }
      case -1: {
        uint64_t v = 0;
        if (!r.unsignedInt(&v) || v != 1u) return false;
        saw_crv = true;
        break;
      }
      case -2: {
        const uint8_t* b = nullptr;
        size_t l = 0;
        if (!r.stringOf(2, &b, &l) || l != 32u) return false;
        memcpy(auth_pub, b, 32);
        saw_x = true;
        break;
      }
      case -3: {
        const uint8_t* b = nullptr;
        size_t l = 0;
        if (!r.stringOf(2, &b, &l) || l != 32u) return false;
        memcpy(auth_pub + 32, b, 32);
        saw_y = true;
        break;
      }
      default:
        return false;
    }
  }
  if (!saw_kty || !saw_alg || !saw_crv || !saw_x || !saw_y || !r.done()) return false;
  if (uECC_valid_public_key(auth_pub, uECC_secp256r1()) != 1) return false;

  if (uECC_make_key(p->pub, p->priv, uECC_secp256r1()) != 1) return false;
  uint8_t z[32];
  if (uECC_shared_secret(auth_pub, p->priv, z, uECC_secp256r1()) != 1) return false;
  if (secret2 != nullptr) u2f::pin::kdf2(z, secret2);
  u2f::Sha256Ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, z, sizeof(z));
  sha256_final(&ctx, p->secret);
  return true;
}

// newPinEnc: encrypt(sharedSecret, PIN right-padded with 0x00 to 64 bytes).
void sealPin(const uint8_t secret[32], const char* pin, uint8_t out[64]) {
  uint8_t padded[64];
  memset(padded, 0, sizeof(padded));
  const size_t n = strlen(pin);
  memcpy(padded, pin, n);
  CHECK(u2f::pin::encrypt(secret, padded, out, 64), "the test side encrypts a padded PIN");
}

// pinHashEnc: encrypt(sharedSecret, LEFT(SHA-256(PIN), 16)).
void sealPinHash(const uint8_t secret[32], const char* pin, uint8_t out[16]) {
  uint8_t hash[16];
  u2f::pin::hashPin(reinterpret_cast<const uint8_t*>(pin),
                    static_cast<uint16_t>(strlen(pin)), hash);
  CHECK(u2f::pin::encrypt(secret, hash, out, 16), "the test side encrypts a PIN hash");
}

// The platform side of §12.5's get() input, built the way a platform builds it: its own fresh key
// agreement pair, the salts encrypted under the shared secret it derives from the device's
// getKeyAgreement, and a MAC over that ciphertext. `p` comes from platformHandshake(), so the secret
// here and the one the device computes are the same ECDH from two sides - which is the thing under
// test as much as the extension is.
//
// `salt2` may be null for the one-salt case. `bad_mac` flips one byte of saltAuth, which is how the
// "the platform does not hold the shared secret" path gets driven without a second implementation.
//
// `protocol` selects the crypto the same way the device reads it from the same number, and protocol
// two needs `secret2`: the 64-byte kdf of the same shared point. The ciphertext grows by an IV and
// the MAC becomes the whole HMAC, so a caller that asked for two and brought one would be answered
// for the wrong reason.
std::vector<uint8_t> hmacGetSecretInput(const Platform& p, const uint8_t salt1[32],
                                        const uint8_t salt2[32], int protocol = 1,
                                        bool bad_mac = false, const uint8_t* secret2 = nullptr) {
  const bool v2 = (protocol == 2);
  const size_t salt_len = salt2 ? 64u : 32u;
  uint8_t salts[64];
  memcpy(salts, salt1, 32);
  if (salt2) memcpy(salts + 32, salt2, 32);
  uint8_t salt_enc[64 + u2f::pin::kIvLen];
  if (v2) {
    CHECK(secret2 != nullptr && u2f::pin::encrypt2(secret2, salts, salt_enc,
                                                   static_cast<uint16_t>(salt_len)),
          "the test side encrypts the salts under protocol two");
  } else {
    CHECK(u2f::pin::encrypt(p.secret, salts, salt_enc, static_cast<uint16_t>(salt_len)),
          "the test side encrypts the salts");
  }
  const size_t enc_len = salt_len + (v2 ? u2f::pin::kIvLen : 0);
  uint8_t salt_auth[u2f::pin::kMac2Len];
  const size_t mac_len = v2 ? u2f::pin::kMac2Len : u2f::pin::kMacLen;
  if (v2) {
    u2f::pin::authenticate2(secret2, 64, salt_enc, static_cast<uint16_t>(enc_len), salt_auth);
  } else {
    u2f::pin::authenticate(p.secret, 32, salt_enc, static_cast<uint16_t>(enc_len), salt_auth);
  }
  if (bad_mac) salt_auth[0] ^= 0x01;

  Req w;
  w.map(1);
  w.text("hmac-secret");
  // keyAgreement, saltEnc, saltAuth and pinUvAuthProtocol - the same four whether or not there is a
  // second salt, because §12.5 makes only salt2 optional.
  w.map(4);
  w.key(0x01);
  w.map(5);
  w.key(1);
  w.head(0, 2);  // kty = EC2
  w.key(3);
  w.neg(-25);  // alg = ECDH-ES + SHA-256, the label §6.5.6 fixes
  w.neg(-1);
  w.head(0, 1);  // crv = P-256
  w.neg(-2);
  w.bytes(p.pub, 32);
  w.neg(-3);
  w.bytes(p.pub + 32, 32);
  w.key(0x02);
  w.bytes(salt_enc, enc_len);
  w.key(0x03);
  w.bytes(salt_auth, mac_len);
  w.key(0x04);
  if (protocol >= 0) w.head(0, static_cast<uint32_t>(protocol));
  return w.b;
}

// The same input with a truncated ciphertext, for the case where the plaintext could not be 32 or
// 64 bytes however the device decrypts it.
std::vector<uint8_t> hmacGetSecretShortSalt(const Platform& p) {
  uint8_t salt_enc[16];
  memset(salt_enc, 0x5c, sizeof(salt_enc));
  uint8_t salt_auth[16];
  u2f::pin::authenticate(p.secret, 32, salt_enc, sizeof(salt_enc), salt_auth);
  Req w;
  w.map(1);
  w.text("hmac-secret");
  w.map(3);
  w.key(0x01);
  w.map(5);
  w.key(1);
  w.head(0, 2);
  w.key(3);
  w.neg(-25);
  w.neg(-1);
  w.head(0, 1);
  w.neg(-2);
  w.bytes(p.pub, 32);
  w.neg(-3);
  w.bytes(p.pub + 32, 32);
  w.key(0x02);
  w.bytes(salt_enc, sizeof(salt_enc));
  w.key(0x03);
  w.bytes(salt_auth, sizeof(salt_auth));
  return w.b;
}

// Protocol two declared with protocol one's field lengths, in the two shapes that keep the two
// answers apart. `mac_only` keeps protocol two's 48-byte ciphertext and sends a 16-byte MAC - the
// first 16 bytes of the correct one, which is precisely what protocol one's verify() would take - so
// the only thing wrong with the request is the MAC length. Without it the ciphertext is protocol
// one's as well, and the ciphertext rule answers first, with a different byte.
std::vector<uint8_t> hmacGetSecretV1Fields(const Platform& p, const uint8_t* secret2,
                                           bool mac_only) {
  uint8_t salts[32];
  memset(salts, 0x5a, sizeof(salts));
  uint8_t salt_enc[64];
  uint8_t salt_auth[u2f::pin::kMacLen];
  size_t enc_len = 0;
  if (mac_only) {
    CHECK(u2f::pin::encrypt2(secret2, salts, salt_enc, sizeof(salts)),
          "the test side encrypts one salt under protocol two");
    enc_len = sizeof(salts) + u2f::pin::kIvLen;
    uint8_t full[u2f::pin::kMac2Len];
    u2f::pin::authenticate2(secret2, 64, salt_enc, static_cast<uint16_t>(enc_len), full);
    memcpy(salt_auth, full, sizeof(salt_auth));
  } else {
    CHECK(u2f::pin::encrypt(p.secret, salts, salt_enc, sizeof(salts)),
          "the test side encrypts one salt under protocol one");
    enc_len = sizeof(salts);
    u2f::pin::authenticate(p.secret, 32, salt_enc, static_cast<uint16_t>(enc_len), salt_auth);
  }
  Req w;
  w.map(1);
  w.text("hmac-secret");
  w.map(4);
  w.key(0x01);
  w.map(5);
  w.key(1);
  w.head(0, 2);
  w.key(3);
  w.neg(-25);
  w.neg(-1);
  w.head(0, 1);
  w.neg(-2);
  w.bytes(p.pub, 32);
  w.neg(-3);
  w.bytes(p.pub + 32, 32);
  w.key(0x02);
  w.bytes(salt_enc, enc_len);
  w.key(0x03);
  w.bytes(salt_auth, sizeof(salt_auth));
  w.key(0x04);
  w.head(0, 2);
  return w.b;
}

// The cipher inside the extension entry of an assertion's authData, decrypted with the shared
// secret. Empty means "the reply carried no hmac-secret output", which is itself an answer the
// caller asserts on. `secret2` selects protocol two's decrypt - the 64-byte kdf and the IV at the
// head of the ciphertext - and passing it is what makes the two protocols' answers comparable: same
// salts, same HMACs, different wrapping.
std::vector<uint8_t> openAssertionSecret(const std::vector<uint8_t>& ad, const Platform& p,
                                         size_t* entry_len = nullptr,
                                         const uint8_t* secret2 = nullptr) {
  if (entry_len) *entry_len = 0;
  if (ad.size() <= 37u) return {};
  CborReader r{ad.data() + 37, ad.size() - 37};
  uint64_t entries = 0;
  if (!r.head(5, &entries) || entries != 1u) return {};
  if (!r.textIs("hmac-secret")) return {};
  const uint8_t* ct = nullptr;
  size_t ct_len = 0;
  if (!r.stringOf(2, &ct, &ct_len)) return {};
  if (entry_len) *entry_len = ad.size() - 37u;
  std::vector<uint8_t> out(ct_len);
  const bool opened =
      secret2 != nullptr
          ? u2f::pin::decrypt2(secret2, ct, out.data(), static_cast<uint16_t>(ct_len))
          : u2f::pin::decrypt(p.secret, ct, out.data(), static_cast<uint16_t>(ct_len));
  if (!opened) return {};
  if (secret2) out.resize(ct_len - u2f::pin::kIvLen);  // the IV is not part of the answer
  return out;
}

// One getPinToken attempt with a given PIN, returning the status byte. Every attempt starts with a
// fresh handshake, which is what the device's regenerate-on-mismatch forces a real platform to do.
uint8_t pinTokenAttempt(uint32_t cid, const char* pin) {
  Platform p;
  if (!platformHandshake(cid, &p)) return 0xFF;
  uint8_t hash_enc[16];
  sealPinHash(p.secret, pin, hash_enc);
  Req w;
  w.map(4);
  w.key(0x01);
  w.head(0, 1);
  w.key(0x02);
  w.head(0, 5);
  w.key(0x03);
  appendCoseKey(&w, p.pub);
  w.key(0x06);
  w.bytes(hash_enc, 16);
  return cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b)));
}

// One getPinUvAuthTokenUsingPinWithPermissions (0x09) attempt. Same handshake as getPinToken; the
// differences are exactly the two §6.5.5.7.2 adds — permissions (0x09) is mandatory there and rpId
// (0x0A) optional. A negative `permissions` omits the parameter, which is how the MISSING_PARAMETER
// case is reached, and a null rp_id omits that one.
uint8_t scopedTokenAttempt(uint32_t cid, const char* pin, int permissions, const char* rp_id) {
  Platform p;
  if (!platformHandshake(cid, &p)) return 0xFF;
  uint8_t hash_enc[16];
  sealPinHash(p.secret, pin, hash_enc);
  size_t entries = 4;
  if (permissions >= 0) entries++;
  if (rp_id != nullptr) entries++;
  Req w;
  w.map(entries);
  w.key(0x01);
  w.head(0, 1);
  w.key(0x02);
  w.head(0, 9);
  w.key(0x03);
  appendCoseKey(&w, p.pub);
  w.key(0x06);
  w.bytes(hash_enc, 16);
  if (permissions >= 0) {
    w.key(0x09);
    w.head(0, static_cast<uint32_t>(permissions));
  }
  if (rp_id != nullptr) {
    w.key(0x0A);
    w.text(rp_id);
  }
  return cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b)));
}

// Puts a PIN on the board through the same setPIN exchange a platform uses. Cases that need a PIN
// rather than a PIN-shaped record put it there over the wire because setPIN is refused once a PIN
// exists (§6.5.5.6), so writing the stored hash directly would leave the board in a state no
// exchange can produce - and clientPin in GetInfo is a state, not a variable.
void setPinOverWire(uint32_t cid, const char* pin) {
  Platform p;
  CHECK(platformHandshake(cid, &p), "key agreement for the PIN setup");
  uint8_t pin_enc[64];
  uint8_t mac[16];
  sealPin(p.secret, pin, pin_enc);
  u2f::pin::authenticate(p.secret, 32, pin_enc, 64, mac);
  Req w;
  w.map(5);
  w.key(0x01);
  w.head(0, 1);
  w.key(0x02);
  w.head(0, 3);
  w.key(0x03);
  appendCoseKey(&w, p.pub);
  w.key(0x04);
  w.bytes(mac, 16);
  w.key(0x05);
  w.bytes(pin_enc, 64);
  CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))) == u2f::ctap2::kOk,
        "setPIN over the wire, so clientPin is true from here on");
}

// getPINRetries as a platform sends it: subCommand and nothing else (§6.5.5.2).
std::vector<uint8_t> pinRetriesReply(uint32_t cid) {
  Req w;
  w.map(1);
  w.key(0x02);
  w.head(0, 1);
  return sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b));
}

// newPinEnc and pinHashEnc over protocol two. encrypt2 puts a random IV in front of both, so each
// field is 16 bytes longer than its protocol-one twin - the length alone tells a v2 message from a v1
// one, which is why the cases below also send the short forms and expect them refused.
void sealPin2(const uint8_t secret2[64], const char* pin, uint8_t out[80]) {
  uint8_t padded[64];
  memset(padded, 0, sizeof(padded));
  const size_t n = strlen(pin);
  memcpy(padded, pin, n);
  CHECK(u2f::pin::encrypt2(secret2, padded, out, 64),
        "the test side encrypts a padded PIN for protocol two");
}

void sealPinHash2(const uint8_t secret2[64], const char* pin, uint8_t out[32]) {
  uint8_t hash[16];
  u2f::pin::hashPin(reinterpret_cast<const uint8_t*>(pin),
                    static_cast<uint16_t>(strlen(pin)), hash);
  CHECK(u2f::pin::encrypt2(secret2, hash, out, 16),
        "the test side encrypts a PIN hash for protocol two");
}

// One getPinToken over protocol two, with the token unwrapped from the reply. `status` gets the
// device's byte; the return value says whether the reply was shaped like a protocol-two answer at
// all - iv || the 32-byte token, so 48 bytes where protocol one answers 32.
//
// The shape is checked rather than trusted: a device that answered a v2 request with a v1-shaped blob
// would otherwise decrypt into rubbish that this file would then compare against rubbish.
bool pinTokenAttempt2(uint32_t cid, const char* pin, uint8_t token[32], uint8_t* status) {
  Platform p;
  uint8_t secret2[64];
  if (!platformHandshake(cid, &p, 2, secret2)) {
    *status = 0xFF;
    return false;
  }
  uint8_t pin_hash_enc[32];
  sealPinHash2(secret2, pin, pin_hash_enc);
  Req w;
  w.map(4);
  w.key(0x01);
  w.head(0, 2);
  w.key(0x02);
  w.head(0, 5);
  w.key(0x03);
  appendCoseKey(&w, p.pub);
  w.key(0x06);
  w.bytes(pin_hash_enc, sizeof(pin_hash_enc));
  const std::vector<uint8_t> reply = sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b));
  *status = cborStatus(reply);
  if (*status != u2f::ctap2::kOk) return false;

  CborReader r{reply.data() + 1, reply.size() - 1};
  uint64_t entries = 0;
  if (!r.head(5, &entries) || entries != 1u) return false;
  uint64_t key = 0;
  if (!r.unsignedInt(&key) || key != 0x02u) return false;
  const uint8_t* blob = nullptr;
  size_t len = 0;
  if (!r.stringOf(2, &blob, &len) || len != 48u) return false;
  return u2f::pin::decrypt2(secret2, blob, token, static_cast<uint16_t>(len));
}

// setPIN over protocol two, with the pinAuth length left to the caller so the refusal cases can send
// the other protocol's. Returns the status byte.
uint8_t setPinAttempt2(uint32_t cid, const char* pin, uint16_t mac_len) {
  Platform p;
  uint8_t secret2[64];
  if (!platformHandshake(cid, &p, 2, secret2)) return 0xFF;
  uint8_t new_pin_enc[80];
  sealPin2(secret2, pin, new_pin_enc);
  uint8_t mac[32];
  u2f::pin::authenticate2(secret2, sizeof(secret2), new_pin_enc, sizeof(new_pin_enc), mac);
  Req w;
  w.map(5);
  w.key(0x01);
  w.head(0, 2);
  w.key(0x02);
  w.head(0, 3);
  w.key(0x03);
  appendCoseKey(&w, p.pub);
  w.key(0x04);
  w.bytes(mac, mac_len);
  w.key(0x05);
  w.bytes(new_pin_enc, sizeof(new_pin_enc));
  return cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b)));
}

}  // namespace

static void test_ctap2_client_pin() {
  begin("CTAP2 authenticatorClientPIN");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);
  const uint32_t cid = openChannel(0xE0);
  CHECK(cid != 0, "channel for ClientPIN");
  CHECK(u2f::pin::initialize(), "the protocol is initialised before the command cases");

  // --- the cheap cases first: no crypto, just parameter discipline ---

  // §6.5.5.2: getPINRetries needs no pinUvAuthProtocol, and before a PIN exists the counter is at
  // its maximum rather than zero.
  {
    const std::vector<uint8_t> reply = pinRetriesReply(cid);
    CHECK(cborStatus(reply) == u2f::ctap2::kOk, "getPINRetries answers with no PIN set");
    // status byte, then A2 03 08 04 F4: pinRetries = 8, powerCycleState = false.
    CHECK(reply.size() == 6u && reply[1] == 0xA2u && reply[2] == 0x03u && reply[3] == 0x08u &&
              reply[4] == 0x04u && reply[5] == 0xF4u,
          "pinRetries is the maximum and no power cycle is wanted");
  }

  {
    Req w;
    w.map(1);
    w.key(0x01);
    w.head(0, 1);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))) ==
              u2f::ctap2::kErrMissingParameter,
          "subCommand is the one Required parameter, and its absence says MISSING_PARAMETER");
  }

  {
    Req w;
    w.map(2);
    w.key(0x01);
    w.head(0, 3);  // a number nobody defined. It was 2 until protocol two became real, which is the
                   // whole point of this case: the refusal has to name a value that is genuinely out.
    w.key(0x02);
    w.head(0, 2);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))) ==
              u2f::ctap2::kErrInvalidParameter,
          "an unsupported pinUvAuthProtocol is CTAP1_ERR_INVALID_PARAMETER, not a silent fallback");
  }

  {
    Req w;
    w.map(2);
    w.key(0x01);
    w.head(0, 1);
    w.key(0x02);
    w.head(0, 0x06);  // getPinUvAuthTokenUsingUvWithPermissions: needs a UV method we do not have
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))) ==
              u2f::ctap2::kErrInvalidParameter,
          "a subcommand this device cannot serve is refused, not approximated");
  }

  // --- getKeyAgreement ---
  {
    Platform p;
    CHECK(platformHandshake(cid, &p),
          "getKeyAgreement returns a kty/alg/crv/x/y key the platform side can use");
  }

  // --- setPIN ---
  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "handshake for setPIN");
    uint8_t pin_enc[64];
    uint8_t mac[16];

    sealPin(p.secret, "12", pin_enc);  // two code points, below the default minimum of four
    u2f::pin::authenticate(p.secret, 32, pin_enc, 64, mac);
    Req short_pin;
    short_pin.map(5);
    short_pin.key(0x01);
    short_pin.head(0, 1);
    short_pin.key(0x02);
    short_pin.head(0, 3);
    short_pin.key(0x03);
    appendCoseKey(&short_pin, p.pub);
    short_pin.key(0x04);
    short_pin.bytes(mac, 16);
    short_pin.key(0x05);
    short_pin.bytes(pin_enc, 64);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, short_pin.b))) ==
              u2f::ctap2::kErrPinPolicyViolation,
          "a PIN below the four-code-point minimum is PIN_POLICY_VIOLATION");

    sealPin(p.secret, "1234", pin_enc);
    u2f::pin::authenticate(p.secret, 32, pin_enc, 64, mac);
    Req good;
    good.map(5);
    good.key(0x01);
    good.head(0, 1);
    good.key(0x02);
    good.head(0, 3);
    good.key(0x03);
    appendCoseKey(&good, p.pub);
    good.key(0x04);
    good.bytes(mac, 16);
    good.key(0x05);
    good.bytes(pin_enc, 64);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, good.b))) ==
              u2f::ctap2::kOk,
          "setPIN accepts a conforming PIN");

    // A MAC over the wrong bytes must not be accepted as a setPIN, and it must not be the same
    // answer as a bad PIN: this is the shared-secret check, not the PIN check.
    sealPin(p.secret, "1234", pin_enc);
    uint8_t wrong_mac[16];
    u2f::pin::authenticate(p.secret, 32, pin_enc, 63, wrong_mac);  // one byte short of the message
    Req bad_mac;
    bad_mac.map(5);
    bad_mac.key(0x01);
    bad_mac.head(0, 1);
    bad_mac.key(0x02);
    bad_mac.head(0, 3);
    bad_mac.key(0x03);
    appendCoseKey(&bad_mac, p.pub);
    bad_mac.key(0x04);
    bad_mac.bytes(wrong_mac, 16);
    bad_mac.key(0x05);
    bad_mac.bytes(pin_enc, 64);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, bad_mac.b))) ==
              u2f::ctap2::kErrPinAuthInvalid,
          "a pinUvAuthParam over the wrong message is PIN_AUTH_INVALID");

    // §6.5.5.5: "If a PIN has already been set, authenticator returns CTAP2_ERR_PIN_AUTH_INVALID".
    // Sent after the bad-MAC case so this is the second PIN attempt, not the first.
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, good.b))) ==
              u2f::ctap2::kErrPinAuthInvalid,
          "a second setPIN is refused - changing a PIN is changePIN's job");

    const std::vector<uint8_t> retries = pinRetriesReply(cid);
    CHECK(retries.size() == 6u && retries[3] == 0x08u, "setPIN left the counter at its maximum");
  }

  // --- getPinToken, and the two counters ---
  CHECK(pinTokenAttempt(cid, "0000") == u2f::ctap2::kErrPinInvalid,
        "a wrong PIN is PIN_INVALID on the first attempt");
  CHECK(pinTokenAttempt(cid, "0000") == u2f::ctap2::kErrPinInvalid,
        "and on the second");
  CHECK(pinTokenAttempt(cid, "0000") == u2f::ctap2::kErrPinAuthBlocked,
        "the third consecutive mismatch is PIN_AUTH_BLOCKED, which a power cycle fixes");
  CHECK(pinTokenAttempt(cid, "1234") == u2f::ctap2::kErrPinAuthBlocked,
        "even the right PIN is refused while the streak holds - that is what the block is for");

  // The power cycle the status byte asks for. initialize() is the power-up entry point (§6.5.5.1),
  // and the stored PIN and its counter survive it while the RAM streak does not.
  CHECK(u2f::pin::initialize(), "power cycle");
  CHECK(pinTokenAttempt(cid, "1234") == u2f::ctap2::kOk,
        "after a power cycle the correct PIN works again");

  // What a successful getPinToken hands back, checked rather than trusted: the answer is one
  // member, pinUvAuthToken, and it has to decrypt to the token the device is now holding.
  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "handshake for the token payload");
    uint8_t hash_enc[16];
    sealPinHash(p.secret, "1234", hash_enc);
    Req w;
    w.map(4);
    w.key(0x01);
    w.head(0, 1);
    w.key(0x02);
    w.head(0, 5);
    w.key(0x03);
    appendCoseKey(&w, p.pub);
    w.key(0x06);
    w.bytes(hash_enc, 16);
    const std::vector<uint8_t> reply = sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b));
    CHECK(cborStatus(reply) == u2f::ctap2::kOk, "getPinToken succeeded");
    CborReader r{reply.data() + 1, reply.size() - 1};
    uint64_t entries = 0;
    CHECK(r.head(5, &entries) && entries == 1u, "the answer is a one-member map");
    uint64_t key = 0;
    CHECK(r.unsignedInt(&key) && key == 0x02u, "and the member is pinUvAuthToken (0x02)");
    const uint8_t* blob = nullptr;
    size_t len = 0;
    CHECK(r.stringOf(2, &blob, &len) && len == u2f::pin::kTokenLen,
          "pinUvAuthToken is one AES block, the 16-byte token size");
    if (blob != nullptr && len == u2f::pin::kTokenLen) {
      uint8_t clear[16];
      CHECK(u2f::pin::decrypt(p.secret, blob, clear, 16), "the shared secret decrypts the token");
      CHECK(memcmp(clear, u2f::pin::token(), 16) == 0,
            "and it decrypts to the token the device is holding");
    }
    CHECK(u2f::pin::tokenInUse(), "handing the token out marked it in use, as §6.5.6 requires");
  }

  // --- changePIN ---
  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "handshake for changePIN");
    uint8_t new_enc[64];
    uint8_t hash_enc[16];
    uint8_t mac[16];

    // authenticate(sharedSecret, newPinEnc || pinHashEnc) - the order §6.5.5.6 states, and the one
    // place a swapped concatenation would otherwise go unnoticed.
    sealPin(p.secret, "abcd", new_enc);
    sealPinHash(p.secret, "wrong-pin", hash_enc);
    uint8_t joined[80];
    memcpy(joined, new_enc, 64);
    memcpy(joined + 64, hash_enc, 16);
    u2f::pin::authenticate(p.secret, 32, joined, sizeof(joined), mac);
    Req bad_current;
    bad_current.map(6);
    bad_current.key(0x01);
    bad_current.head(0, 1);
    bad_current.key(0x02);
    bad_current.head(0, 4);
    bad_current.key(0x03);
    appendCoseKey(&bad_current, p.pub);
    bad_current.key(0x04);
    bad_current.bytes(mac, 16);
    bad_current.key(0x05);
    bad_current.bytes(new_enc, 64);
    bad_current.key(0x06);
    bad_current.bytes(hash_enc, 16);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, bad_current.b))) ==
              u2f::ctap2::kErrPinInvalid,
          "changePIN with the wrong current PIN is PIN_INVALID");

    // The MAC is over newPinEnc || pinHashEnc, so the same request with the two byte strings
    // swapped has to fail - and fail as PIN_AUTH_INVALID, before any PIN is looked at.
    uint8_t swapped_mac[16];
    uint8_t swapped[80];
    memcpy(swapped, hash_enc, 16);
    memcpy(swapped + 16, new_enc, 64);
    u2f::pin::authenticate(p.secret, 32, swapped, sizeof(swapped), swapped_mac);
    Req swapped_req;
    swapped_req.map(6);
    swapped_req.key(0x01);
    swapped_req.head(0, 1);
    swapped_req.key(0x02);
    swapped_req.head(0, 4);
    swapped_req.key(0x03);
    appendCoseKey(&swapped_req, p.pub);
    swapped_req.key(0x04);
    swapped_req.bytes(swapped_mac, 16);
    swapped_req.key(0x05);
    swapped_req.bytes(new_enc, 64);
    swapped_req.key(0x06);
    swapped_req.bytes(hash_enc, 16);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, swapped_req.b))) ==
              u2f::ctap2::kErrPinAuthInvalid,
          "a MAC over newPinEnc || pinHashEnc in the other order is PIN_AUTH_INVALID");
  }

  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "handshake for the successful changePIN");
    uint8_t new_enc[64];
    uint8_t hash_enc[16];
    sealPin(p.secret, "56789", new_enc);
    sealPinHash(p.secret, "1234", hash_enc);
    uint8_t joined[80];
    memcpy(joined, new_enc, 64);
    memcpy(joined + 64, hash_enc, 16);
    uint8_t mac[16];
    u2f::pin::authenticate(p.secret, 32, joined, sizeof(joined), mac);
    Req w;
    w.map(6);
    w.key(0x01);
    w.head(0, 1);
    w.key(0x02);
    w.head(0, 4);
    w.key(0x03);
    appendCoseKey(&w, p.pub);
    w.key(0x04);
    w.bytes(mac, 16);
    w.key(0x05);
    w.bytes(new_enc, 64);
    w.key(0x06);
    w.bytes(hash_enc, 16);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))) == u2f::ctap2::kOk,
          "changePIN accepts the right current PIN and a conforming new one");
    CHECK(pinTokenAttempt(cid, "1234") != u2f::ctap2::kOk,
          "the old PIN stops working after a change");
    CHECK(pinTokenAttempt(cid, "56789") == u2f::ctap2::kOk, "the new PIN works");
  }

  // --- running the counter to zero: PIN_BLOCKED, which no power cycle fixes ---
  {
    // Burn the remaining attempts. Each round is a fresh handshake (the device regenerates on a
    // mismatch) and each round ends with a power cycle, so the three-strike rule never pre-empts
    // the stored counter and the answer under test is PIN_BLOCKED rather than PIN_AUTH_BLOCKED.
    uint8_t last = 0;
    for (int i = 0; i < 12; i++) {
      last = pinTokenAttempt(cid, "nope-nope");
      if (last == u2f::ctap2::kErrPinBlocked) break;
      u2f::pin::initialize();
    }
    CHECK(last == u2f::ctap2::kErrPinBlocked,
          "the stored counter reaches zero and says PIN_BLOCKED");
    u2f::pin::initialize();
    CHECK(pinTokenAttempt(cid, "56789") == u2f::ctap2::kErrPinBlocked,
          "and a power cycle does not lift it - §6.5.2.2 says only an authenticator reset does");
    const std::vector<uint8_t> retries = pinRetriesReply(cid);
    CHECK(retries.size() == 6u && retries[3] == 0x00u,
          "getPINRetries reports the exhausted counter");
  }

  // A PIN that is set but exhausted is still a PIN: setPIN must not offer a way around it.
  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "handshake after the counter ran out");
    uint8_t pin_enc[64];
    sealPin(p.secret, "999999", pin_enc);
    uint8_t mac[16];
    u2f::pin::authenticate(p.secret, 32, pin_enc, 64, mac);
    Req w;
    w.map(5);
    w.key(0x01);
    w.head(0, 1);
    w.key(0x02);
    w.head(0, 3);
    w.key(0x03);
    appendCoseKey(&w, p.pub);
    w.key(0x04);
    w.bytes(mac, 16);
    w.key(0x05);
    w.bytes(pin_enc, 64);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))) ==
              u2f::ctap2::kErrPinAuthInvalid,
          "setPIN cannot re-set a PIN the counter has locked");
  }

  fake_keystore::reset();
}

// Rewrites one stored credential's §12.1 level in place, finding the record by its account id.
//
// The level is written into the record rather than asked for over the wire on purpose: the request
// path is the next step of this milestone, and the part that could be quietly wrong is the
// enforcement. Every credential is still created at level 1, so nothing a client can send changes
// yet and no existing case moves.
static void setStoredProtection(const uint8_t* uid, size_t uid_len, uint8_t level) {
  bool rewritten = false;
  for (uint8_t slot = 0; slot < u2f::keystore::kCredentialSlots && !rewritten; ++slot) {
    u2f::keystore::Credential rec{};
    if (!u2f::keystore::load_credential(slot, &rec)) continue;
    if (rec.user_id_len != uid_len || memcmp(rec.user_id, uid, uid_len) != 0) continue;
    rec.cred_protect = level;
    rewritten = u2f::keystore::store_credential(slot, rec);
  }
  CHECK(rewritten, "the credential whose level is being set is still in the store");
}

// One GetAssertion, status byte only. A null allow_id omits the allowList, which is the request for
// the token's own accounts; the options map stays empty, because the uv option is refused outright
// (§6.2.1) and user verification here can only come from a pinUvAuthParam.
static uint8_t assertionStatus(uint32_t cid, const uint8_t* allow_id, size_t allow_len,
                               const PinParams& pin = PinParams()) {
  std::vector<uint8_t> reply;
  return cborStatus(sendCbor(
      cid, prependCommand(u2f::ctap2::kGetAssertion,
                          getAssertionBody(allow_id, allow_len, {}, allow_id ? 1u : 0u, pin))));
}

// §12.1 and the two rules it adds to §6.2 step 7, which are the whole reason the levels exist:
//
//   7.4  drop userVerificationRequired whenever user verification did not happen;
//   7.5  drop ...WithCredentialIDList when no allowList came and verification did not happen.
//
// What the levels buy is that a protected credential cannot be told apart from no credential, so
// the checks below are mostly about the negative answer being the same byte for the same reason.
// Step 7.4 applies to a named credential too - 7.5 asks for the list's *absence*, so it cannot fire
// on that branch - and both run above the presence gate, which is why a filtered-out list answers
// without waiting for a touch.
static void test_ctap2_credential_protection() {
  begin("CTAP2 credential protection (§12.1, §6.2 steps 7.4 and 7.5)");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  g_presence_asserted = true;
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);

  uint32_t cid = openChannel(0xCB);
  CHECK(cid != 0, "channel for the credential-protection cases");

  const std::vector<uint8_t> rk = optionsMap("rk", true);
  const uint8_t uid_a[] = {0x01, 0x02, 0x03};
  const uint8_t uid_b[] = {0x09, 0x08, 0x07};

  // Two accounts, so that "the newest one was filtered out" and "the store is empty" are different
  // observable answers rather than the same NO_CREDENTIALS read twice.
  std::vector<uint8_t> reply =
      sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                   makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_a,
                                                sizeof(uid_a))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "the older account registers");
  const std::vector<uint8_t> id_a = credIdFromReply(reply);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_b,
                                                    sizeof(uid_b))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "the newer account registers");
  const std::vector<uint8_t> id_b = credIdFromReply(reply);

  // The baseline the rest is a delta from: §6.2 step 12.2.1 ranks by creation time, newest first.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "an unprotected store answers without UV");
  CHECK(parseAssertion(reply).cred_id == id_b, "and the answer is the newest credential");

  // 7.4 with no allowList: the protected credential is dropped, the ceremony still succeeds - with
  // the other account, which only a filter (and not the ordering) explains.
  setStoredProtection(uid_b, sizeof(uid_b), u2f::keystore::kCredProtectRequired);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "a level 3 credential does not stop the unprotected one from answering");
  CHECK(parseAssertion(reply).cred_id == id_a, "7.4 dropped one credential, not the whole list");

  // 7.4 through an allowList. Naming a protected credential has to give the byte-for-byte answer of
  // naming a credential this token never minted, and both have to differ from naming a level 1 one.
  CHECK_EQ(assertionStatus(cid, id_b.data(), id_b.size()), u2f::ctap2::kErrNoCredentials,
           "a level 3 credential named in the allowList gives NO_CREDENTIALS");
  const uint8_t foreign[] = {0xaa, 0xbb};
  CHECK_EQ(assertionStatus(cid, foreign, sizeof(foreign)), u2f::ctap2::kErrNoCredentials,
           "which is the same answer as a handle that is not ours at all");
  CHECK_EQ(assertionStatus(cid, id_a.data(), id_a.size()), u2f::ctap2::kOk,
           "while the unprotected credential named next to it still answers");

  // Both accounts at 3: the filtered list is empty, so §6.2 step 7.6. With no touch armed, because
  // step 7 precedes step 9 - a token that filtered first and gated second would leak that it holds
  // something by going quiet for the whole timeout instead.
  setStoredProtection(uid_a, sizeof(uid_a), u2f::keystore::kCredProtectRequired);
  g_presence_asserted = false;
  CHECK_EQ(assertionStatus(cid, nullptr, 0), u2f::ctap2::kErrNoCredentials,
           "a store of only level 3 credentials answers NO_CREDENTIALS without UV");
  CHECK_EQ(assertionStatus(cid, id_a.data(), id_a.size()), u2f::ctap2::kErrNoCredentials,
           "and the same through the allowList, with no touch asked for");
  g_presence_asserted = true;

  // Level 2 is the level that splits on the allowList, and §12.1 notes the split only bites for
  // discoverable credentials: named it is usable without UV, unnamed it is not.
  setStoredProtection(uid_a, sizeof(uid_a), u2f::keystore::kCredProtectOptional);
  setStoredProtection(uid_b, sizeof(uid_b), u2f::keystore::kCredProtectWithCredentialIdList);
  CHECK_EQ(assertionStatus(cid, id_b.data(), id_b.size()), u2f::ctap2::kOk,
           "a level 2 credential named in the allowList is usable without UV");
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "with no allowList the level 2 account is dropped");
  CHECK(parseAssertion(reply).cred_id == id_a, "and the unprotected account is what answers");

  // Both at 2 with no allowList: nothing is left, and the answer is again the empty-list one.
  setStoredProtection(uid_a, sizeof(uid_a), u2f::keystore::kCredProtectWithCredentialIdList);
  CHECK_EQ(assertionStatus(cid, nullptr, 0), u2f::ctap2::kErrNoCredentials,
           "7.5 drops level 2 credentials when no allowList was passed");

  // With user verification the policy stops applying, which is the point of having levels at all. A
  // token carrying the ga permission is what sets the UV bit (§6.2.4), so the same request that just
  // came back empty has to succeed once it is signed.
  setStoredProtection(uid_b, sizeof(uid_b), u2f::keystore::kCredProtectRequired);
  setPinOverWire(cid, "1234");
  CHECK_EQ(pinTokenAttempt(cid, "1234"), u2f::ctap2::kOk, "a token for the UV case");
  const std::vector<uint8_t> cdh = challengeParam();
  uint8_t param[u2f::pin::kMacLen];
  u2f::pin::authenticate(u2f::pin::token(), u2f::pin::kTokenLen, cdh.data(), 32, param);
  PinParams uv;
  uv.param = param;
  uv.len = sizeof(param);
  // One request, not two: §6.2.4 step 12.1 clears the token's permissions after a credential command
  // consumes it, so a second signed request would fail for the wrong reason.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(nullptr, 0, {}, 1, uv)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "with UV the level 3 credentials are usable again");
  CHECK(parseAssertion(reply).cred_id == id_b,
        "and the newest one leads again, so nothing was filtered");

  // A request carrying no MAC is judged by the policy again: verification is a property of the one
  // command that proved it (§6.2 step 6 sets the flag per request), not something the authenticator
  // remembers for the rest of the session.
  CHECK_EQ(assertionStatus(cid, nullptr, 0), u2f::ctap2::kErrNoCredentials,
           "an unsigned request after a verified one is filtered again");

  fake_keystore::reset();
}

// §12.1 on the wire: what a client may ask for, what this build writes down, and what it answers
// with. The enforcement of a stored level is test_ctap2_credential_protection()'s business; this is
// the half that decides whether the stored level is the one that was asked for, and whether the
// answer says so.
static void test_ctap2_cred_protect_request() {
  begin("CTAP2 credProtect in authenticatorMakeCredential");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  g_presence_asserted = true;
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);

  const uint32_t cid = openChannel(0xCC);
  CHECK(cid != 0, "channel for the credProtect request cases");
  const std::vector<uint8_t> rk = optionsMap("rk", true);
  const uint8_t uid_plain[] = {0x01, 0x02, 0x03};
  const uint8_t uid_three[] = {0x11, 0x12, 0x13};
  const uint8_t uid_two[] = {0x21, 0x22, 0x23};
  const uint8_t uid_unknown_ext[] = {0x31, 0x32, 0x33};
  // {"credProtect": N} is a1, a text key of 11 bytes, and one integer: 14 bytes of authData, and the
  // EX bit beside it. Written out rather than derived, so a change in the encoder has to disagree
  // with these bytes and not with another piece of code.
  const uint8_t kExtMap3[] = {0xa1, 0x6b, 'c', 'r', 'e', 'd', 'P', 'r', 'o',
                              't',  'e',  'c', 't', 0x03};
  const uint8_t kExtMap2[] = {0xa1, 0x6b, 'c', 'r', 'e', 'd', 'P', 'r', 'o',
                              't',  'e',  'c', 't', 0x02};

  // The ordinary request, which is the majority of them and must not move: §12.1's "MUST NOT return
  // an unsolicited credProtect extension output" is about this byte-for-byte answer, not only about
  // the map.
  std::vector<uint8_t> reply =
      sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                   makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_plain,
                                                sizeof(uid_plain))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a registration without the extension still works");
  std::vector<uint8_t> ad = authDataFromReply(reply);
  CHECK_EQ(ad.size(), kAdLen, "authData keeps its 228 bytes - nothing was asked for, nothing added");
  CHECK(ad.size() == kAdLen && (ad[kAdFlags] & 0x80u) == 0u, "and the EX bit stays clear");
  CHECK_EQ(storedProtection(uid_plain, sizeof(uid_plain)), u2f::keystore::kCredProtectOptional,
           "while the record itself carries §12.1's default level");

  // Level 3 on a discoverable credential: stored, echoed, and - the part that makes the two above
  // mean something - enforced by the very next request.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_three,
                                                    sizeof(uid_three), nullptr,
                                                    credProtectMap(0x03))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a discoverable credential can be created at level 3");
  CHECK_EQ(storedProtection(uid_three, sizeof(uid_three)), u2f::keystore::kCredProtectRequired,
           "the level the client asked for is the level in the record");
  ad = authDataFromReply(reply);
  CHECK_EQ(ad.size(), kAdLen + sizeof(kExtMap3), "authData carries the extension map after the key");
  CHECK(ad.size() == kAdLen + sizeof(kExtMap3) && (ad[kAdFlags] & 0x80u) != 0u,
        "with the EX bit set, as WebAuthn L3 §6.1 requires of it");
  CHECK(ad.size() == kAdLen + sizeof(kExtMap3) &&
            memcmp(ad.data() + kAdLen, kExtMap3, sizeof(kExtMap3)) == 0,
        "and the value the authenticator actually set, which is what §12.1 asks the entry to be");
  // The end of the chain: a level asked for is a level enforced. The store holds one unprotected
  // account beside this one, so "cannot reach it" is measured two ways - it is not the credential
  // that answers the open request, and naming it gets the answer of a credential that does not exist.
  const std::vector<uint8_t> id_three = credIdFromReply(reply);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "the store still answers, from the other account");
  CHECK(parseAssertion(reply).cred_id != id_three,
        "and the credential that answered is not the one created at level 3");
  CHECK_EQ(assertionStatus(cid, id_three.data(), id_three.size()), u2f::ctap2::kErrNoCredentials,
           "while naming that credential gets NO_CREDENTIALS");

  // Level 2, the level whose whole meaning is the allowList.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_two,
                                                    sizeof(uid_two), nullptr,
                                                    credProtectMap(0x02))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "level 2 registers too");
  CHECK_EQ(storedProtection(uid_two, sizeof(uid_two)), u2f::keystore::kCredProtectWithCredentialIdList,
           "stored as 2, not folded into 1");
  ad = authDataFromReply(reply);
  CHECK(ad.size() == kAdLen + sizeof(kExtMap2) &&
            memcmp(ad.data() + kAdLen, kExtMap2, sizeof(kExtMap2)) == 0,
        "and echoed as 2");

  // A value outside the three levels is refused rather than skipped. Skipping is what §6.1 prescribes
  // for an extension the authenticator does not have, and credProtect is not one of those: ignoring a
  // level 4 would mint an unprotected credential for a client that asked not to have one.
  const size_t slots_before = usedCredentialSlots();
  CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                 u2f::ctap2::kMakeCredential,
                 makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_unknown_ext,
                              sizeof(uid_unknown_ext), nullptr, credProtectMap(0x00))))),
           u2f::ctap2::kErrInvalidParameter, "credProtect 0 is not a level and is refused");
  CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                 u2f::ctap2::kMakeCredential,
                 makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_unknown_ext,
                              sizeof(uid_unknown_ext), nullptr, credProtectMap(0x04))))),
           u2f::ctap2::kErrInvalidParameter, "neither is 4, one past the top");
  CHECK_EQ(usedCredentialSlots(), slots_before, "and neither left a credential behind");

  // The WebAuthn string rather than the mapped integer. §12.1 puts the mapping on the platform, so a
  // client that sends the string has the request wrong in its type, which is the answer §8 prescribes
  // for a member of the wrong type rather than the one for a value out of range.
  {
    Req bad;
    bad.map(1);
    bad.text("credProtect");
    bad.text("userVerificationRequired");
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                 u2f::ctap2::kMakeCredential,
                 makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_unknown_ext,
                              sizeof(uid_unknown_ext), nullptr, bad.b)))),
             u2f::ctap2::kErrCborUnexpectedType,
             "a string where §12.1 has the mapped integer is a type error");
  }

  // An extension this authenticator does not have is ignored, and ignored quietly: the credential is
  // still created, at the default level, and the answer carries no extension data at all - not even
  // an empty map, which would be an answer to a question nobody asked.
  //
  // This case used to send "hmac-secret", which was unknown then and is ours now; largeBlobKey takes
  // its place so the case keeps testing §6.1's "ignore what you do not have" rather than accidentally
  // testing the new extension's own rules.
  {
    Req unknown;
    unknown.map(1);
    unknown.text("largeBlobKey");
    unknown.boolean(true);
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                         makeCredBody(-7, nullptr, 0, rk, 1, PinParams(),
                                                      uid_unknown_ext, sizeof(uid_unknown_ext),
                                                      nullptr, unknown.b)));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "an unknown extension does not stop the request");
    CHECK_EQ(storedProtection(uid_unknown_ext, sizeof(uid_unknown_ext)),
             u2f::keystore::kCredProtectOptional, "and the credential it creates is at level 1");
    ad = authDataFromReply(reply);
    CHECK_EQ(ad.size(), kAdLen, "with no extension output of any kind in authData");
    CHECK(ad.size() == kAdLen && (ad[kAdFlags] & 0x80u) == 0u, "and no EX bit to go with it");
  }

  // hmac-secret: false. §12.5's client processing says "If set to false, do not process this
  // extension", so a false is neither an error nor a request: the credential is created and the
  // answer stays silent, exactly as if the key had not been there.
  //
  // Each case below gets its own account id. storedProtection() finds a record by user id, so
  // reusing one would make "what level did the record get" depend on which of two records the store
  // happens to return first.
  const uint8_t uid_hm_off[] = {0x41, 0x42, 0x43};
  const uint8_t uid_hm_on[] = {0x51, 0x52, 0x53};
  const uint8_t uid_both[] = {0x61, 0x62, 0x63};

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_hm_off,
                                                    sizeof(uid_hm_off), nullptr,
                                                    hmacSecretMap(false))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "hmac-secret false is not an error");
  ad = authDataFromReply(reply);
  CHECK_EQ(ad.size(), kAdLen, "and it is not a request either: authData did not grow");
  CHECK(ad.size() == kAdLen && (ad[kAdFlags] & 0x80u) == 0u, "with the EX bit left clear");

  // hmac-secret: true. The registration half of §12.5 - the two CredRandoms are associated with the
  // credential (derived, see src/credrandom.h) and the answer says so.
  const uint8_t kExtHmac[] = {0xa1, 0x6b, 'h', 'm', 'a', 'c', '-',
                              's',  'e',  'c', 'r', 'e', 't', 0xf5};
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_hm_on,
                                                    sizeof(uid_hm_on), nullptr,
                                                    hmacSecretMap(true))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "hmac-secret true registers");
  ad = authDataFromReply(reply);
  CHECK_EQ(ad.size(), kAdLen + sizeof(kExtHmac), "authData carries the hmac-secret entry");
  CHECK(ad.size() == kAdLen + sizeof(kExtHmac) && (ad[kAdFlags] & 0x80u) != 0u,
        "with the EX bit set");
  CHECK(ad.size() == kAdLen + sizeof(kExtHmac) &&
            memcmp(ad.data() + kAdLen, kExtHmac, sizeof(kExtHmac)) == 0,
        "and the entry is {\"hmac-secret\": true}, byte for byte");

  // Both extensions at once: one map, two entries, in canonical CBOR order - "credProtect" before
  // "hmac-secret" because the keys are the same length and 0x63 sorts before 0x68. This is also the
  // case that the authData buffer had exactly no room for.
  const uint8_t kExtBoth[] = {0xa2, 0x6b, 'c', 'r', 'e', 'd', 'P', 'r', 'o', 't', 'e', 'c', 't',
                              0x03, 0x6b, 'h', 'm', 'a', 'c', '-', 's', 'e', 'c', 'r', 'e', 't',
                              0xf5};
  {
    Req both;
    both.map(2);
    both.text("credProtect");
    both.head(0, 0x03);
    both.text("hmac-secret");
    both.boolean(true);
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                         makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_both,
                                                      sizeof(uid_both), nullptr, both.b)));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "both extensions together still register");
    ad = authDataFromReply(reply);
    CHECK_EQ(ad.size(), kAdLen + sizeof(kExtBoth), "one map, not two");
    CHECK(ad.size() == kAdLen + sizeof(kExtBoth) &&
              memcmp(ad.data() + kAdLen, kExtBoth, sizeof(kExtBoth)) == 0,
          "with credProtect first, as canonical CBOR orders them");
    CHECK_EQ(storedProtection(uid_both, sizeof(uid_both)), u2f::keystore::kCredProtectRequired,
             "and the policy still reached the record through the second extension");
  }

  // A value that is not a boolean. §12.5's create() input is a boolean, so this is the request being
  // wrong in its type rather than a client asking for something unsupported.
  {
    Req bad;
    bad.map(1);
    bad.text("hmac-secret");
    bad.head(0, 1);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                 u2f::ctap2::kMakeCredential,
                 makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid_unknown_ext,
                              sizeof(uid_unknown_ext), nullptr, bad.b)))),
             u2f::ctap2::kErrCborUnexpectedType,
             "an integer where §12.5 has a boolean is a type error");
  }

  // The non-discoverable half. Level 2 needs nothing, because §12.1 says so outright: such a
  // credential is only ever used with an allowList, so 1 and 2 are the same behaviour and honouring
  // the request is not a claim this build cannot keep.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, PinParams(), nullptr, 0,
                                                    nullptr, credProtectMap(0x02))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a server-side credential accepts level 2");
  ad = authDataFromReply(reply);
  CHECK(ad.size() == kAdLen + sizeof(kExtMap2) &&
            memcmp(ad.data() + kAdLen, kExtMap2, sizeof(kExtMap2)) == 0,
        "and the answer says 2, which is the behaviour it is going to get");

  // Level 3 is the one that cannot be kept: the policy has to outlive the request, and a stateless
  // handle has nowhere to put it. Refusing is the honest answer - see the comment at the check in
  // src/ctap2.cpp - and the check that nothing was stored is the difference between refusing and
  // pretending.
  const size_t slots_now = usedCredentialSlots();
  CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                                   makeCredBody(-7, nullptr, 0, {}, 1, PinParams(),
                                                                nullptr, 0, nullptr,
                                                                credProtectMap(0x03))))),
           u2f::ctap2::kErrInvalidParameter,
           "level 3 on a server-side credential is refused, not quietly downgraded");
  CHECK_EQ(usedCredentialSlots(), slots_now, "and no credential exists that nobody protected");

  fake_keystore::reset();
}

// §12.5's authenticatorGetAssertion half: the platform sends an encrypted salt, the token answers
// with HMAC(CredRandom, salt) encrypted back. Everything here is the real handshake - a P-256 pair
// of the test's own, ECDH against the device's getKeyAgreement - because the extension is mostly
// the PIN protocol's primitives under other names, and a stub would test the stub.
static void test_ctap2_hmac_secret() {
  begin("CTAP2 hmac-secret in authenticatorGetAssertion");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  g_presence_asserted = true;
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setMsgHandler(&u2f::commands::handle_msg);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);

  const uint32_t cid = openChannel(0xCD);
  CHECK(cid != 0, "channel for the hmac-secret cases");

  // One credential for all the cases below, named in an allowList each time. The secret is derived
  // from the credential id, so the cases must agree on which credential they are asking about - and
  // the expected value is computed from that same id rather than pasted.
  const std::vector<uint8_t> rk = optionsMap("rk", true);
  const uint8_t uid[] = {0x71, 0x72, 0x73};
  std::vector<uint8_t> reply =
      sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                   makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid,
                                                sizeof(uid))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a credential to ask the extension about");
  const std::vector<uint8_t> cred_id = credIdFromReply(reply);
  CHECK_EQ(cred_id.size(), u2f::keyhandle::kSize, "and its id is the wrapped handle");

  uint8_t salt1[32];
  for (uint8_t i = 0; i < 32; ++i) salt1[i] = static_cast<uint8_t>(0x10 + i);
  uint8_t salt2[32];
  for (uint8_t i = 0; i < 32; ++i) salt2[i] = static_cast<uint8_t>(0x90 + i);

  // What the token is supposed to hand back, computed here from the same inputs the firmware uses.
  // Not a copy of the implementation: this is HMAC over the derived CredRandom, and the derivation
  // itself has its own suite.
  auto expect_secret = [&](const std::vector<uint8_t>& ad, const Platform& p, bool with_uv,
                           size_t want_len, const uint8_t* secret2 = nullptr) {
    u2f::keyhandle::Keys keys;
    CHECK(u2f::device_keys::ensure(&keys),
          "the device keys are available to compute the expectation");
    uint8_t cred_random[32];
    uint8_t scratch[u2f::credrandom::kScratchBytes];
    CHECK(u2f::credrandom::derive(keys, cred_id.data(), static_cast<uint16_t>(cred_id.size()),
                                  with_uv, cred_random, scratch),
          "the expected CredRandom derives");
    const std::vector<uint8_t> plain = openAssertionSecret(ad, p, nullptr, secret2);
    CHECK_EQ(plain.size(), want_len, "the extension carries one HMAC per salt");
    if (plain.size() < 32u) return;
    uint8_t want[32];
    uint8_t hmac_scratch[u2f::hmac::kScratchBytes];
    CHECK(u2f::hmac::compute(cred_random, 32, salt1, 32, want, hmac_scratch),
          "HMAC(CredRandom, salt1) computes");
    CHECK(memcmp(plain.data(), want, 32) == 0,
          "output1 is HMAC(CredRandom, salt1) as §12.5 defines it");
    if (plain.size() == 64u) {
      CHECK(u2f::hmac::compute(cred_random, 32, salt2, 32, want, hmac_scratch),
            "HMAC(CredRandom, salt2) computes");
      CHECK(memcmp(plain.data() + 32, want, 32) == 0, "and output2 follows it");
    }
  };

  // --- one salt, no user verification ---
  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "a platform key agreement for the one-salt case");
    const std::vector<uint8_t> ext = hmacGetSecretInput(p, salt1, nullptr);
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                         getAssertionBody(cred_id.data(), cred_id.size(), {}, 1,
                                                          PinParams(), nullptr, ext)));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "the assertion succeeds with the extension");
    const std::vector<uint8_t> ad = authDataFromAssertion(reply);
    CHECK_EQ(ad.size(), 37u + 47u, "authData is the 37-byte form plus a 47-byte extension entry");
    CHECK(ad.size() > 37u && (ad[32] & 0x80u) != 0u, "with the EX bit set");
    CHECK(ad.size() > 37u && (ad[32] & 0x04u) == 0u, "and no uv bit - no PIN was involved");
    expect_secret(ad, p, false, 32u);
  }

  // --- two salts: the rollover case §12.5 describes ---
  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "a platform key agreement for the two-salt case");
    const std::vector<uint8_t> ext = hmacGetSecretInput(p, salt1, salt2);
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                         getAssertionBody(cred_id.data(), cred_id.size(), {}, 1,
                                                          PinParams(), nullptr, ext)));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "two salts are accepted");
    const std::vector<uint8_t> ad = authDataFromAssertion(reply);
    CHECK_EQ(ad.size(), 37u + 79u, "and the answer is 64 bytes of ciphertext, not 32");
    expect_secret(ad, p, false, 64u);
  }

  // --- the same two requests over PIN protocol two ---
  // What this pair is for is that the answer is the same bytes. §6.5.7 overrides kdf, encrypt,
  // decrypt, authenticate and verify and says nothing about what hmac-secret hands back, so a
  // protocol number that changed the secret would show up here and nowhere else - including the one
  // failure mode the two-invocation kdf exists to invite, an AES half derived from a single HKDF call
  // with L=64, which agrees with the correct kdf on the first 32 bytes and differs on the rest.
  {
    Platform p;
    uint8_t secret2[u2f::pin::kSecret2Len];
    CHECK(platformHandshake(cid, &p, 2, secret2), "a protocol-two handshake for the extension");
    const std::vector<uint8_t> ext = hmacGetSecretInput(p, salt1, nullptr, 2, false, secret2);
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                         getAssertionBody(cred_id.data(), cred_id.size(), {}, 1,
                                                          PinParams(), nullptr, ext)));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "one salt over protocol two is accepted");
    const std::vector<uint8_t> ad = authDataFromAssertion(reply);
    CHECK_EQ(ad.size(), 37u + 63u,
             "the entry is a 48-byte ciphertext - IV plus one block - inside 15 bytes of wrapper");
    expect_secret(ad, p, false, 32u, secret2);
  }
  {
    Platform p;
    uint8_t secret2[u2f::pin::kSecret2Len];
    CHECK(platformHandshake(cid, &p, 2, secret2), "a handshake for the two-salt protocol-two case");
    const std::vector<uint8_t> ext = hmacGetSecretInput(p, salt1, salt2, 2, false, secret2);
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                         getAssertionBody(cred_id.data(), cred_id.size(), {}, 1,
                                                          PinParams(), nullptr, ext)));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "two salts over protocol two are accepted");
    const std::vector<uint8_t> ad = authDataFromAssertion(reply);
    CHECK_EQ(ad.size(), 37u + 95u, "and the answer is 80 bytes of ciphertext: IV plus two blocks");
    expect_secret(ad, p, false, 64u, secret2);
  }

  // --- the same salt with user verification: the other CredRandom ---
  {
    setPinOverWire(cid, "1234");
    CHECK_EQ(pinTokenAttempt(cid, "1234"), u2f::ctap2::kOk, "a token for the UV case");
    Platform p;
    CHECK(platformHandshake(cid, &p), "a platform key agreement for the UV case");
    const std::vector<uint8_t> ext = hmacGetSecretInput(p, salt1, nullptr);
    // The token is consumed by the first credential command it signs (§6.2.4 step 12.1), so this is
    // one request and it carries both the MAC and the extension.
    const std::vector<uint8_t> cdh = challengeParam();
    uint8_t param[u2f::pin::kMacLen];
    u2f::pin::authenticate(u2f::pin::token(), u2f::pin::kTokenLen, cdh.data(), 32, param);
    PinParams uv;
    uv.param = param;
    uv.len = sizeof(param);
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                         getAssertionBody(cred_id.data(), cred_id.size(), {}, 1, uv,
                                                          nullptr, ext)));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "the extension works alongside a pinUvAuthParam");
    const std::vector<uint8_t> ad = authDataFromAssertion(reply);
    CHECK(ad.size() > 37u && (ad[32] & 0x04u) != 0u, "the uv bit is set in this response");
    expect_secret(ad, p, true, 32u);
  }

  // --- refusals ---
  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "a platform key agreement for the refusal cases");

    const std::vector<uint8_t> bad = hmacGetSecretInput(p, salt1, nullptr, 1, true);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                     u2f::ctap2::kGetAssertion,
                     getAssertionBody(cred_id.data(), cred_id.size(), {}, 1, PinParams(), nullptr,
                                      bad)))),
             u2f::ctap2::kErrPinAuthInvalid, "a saltAuth that does not check out is 0x33");

    const std::vector<uint8_t> proto_three = hmacGetSecretInput(p, salt1, nullptr, 3);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                     u2f::ctap2::kGetAssertion,
                     getAssertionBody(cred_id.data(), cred_id.size(), {}, 1, PinParams(), nullptr,
                                      proto_three)))),
             u2f::ctap2::kErrPinAuthInvalid,
             "and so is a pinUvAuthProtocol this device does not have");

    // The two lengths protocol two changes, each wrong on its own. These are the cases that say the
    // rules follow the protocol number rather than the field name: a 16-byte saltAuth is a correct
    // MAC for protocol one over the very bytes sent here, and a 32-byte ciphertext is a correct
    // ciphertext for protocol one, so neither refusal can be a coincidence of content.
    //
    // A Platform of its own, so the cases below this one keep the handshake they were written with.
    Platform p2;
    uint8_t hs_secret2[u2f::pin::kSecret2Len];
    CHECK(platformHandshake(cid, &p2, 2, hs_secret2), "a protocol-two secret for the length cases");
    const std::vector<uint8_t> short_mac = hmacGetSecretV1Fields(p2, hs_secret2, true);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                     u2f::ctap2::kGetAssertion,
                     getAssertionBody(cred_id.data(), cred_id.size(), {}, 1, PinParams(), nullptr,
                                      short_mac)))),
             u2f::ctap2::kErrPinAuthInvalid,
             "a 16-byte saltAuth is refused under protocol two, and says so as an auth failure");
    const std::vector<uint8_t> short_enc = hmacGetSecretV1Fields(p2, hs_secret2, false);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                     u2f::ctap2::kGetAssertion,
                     getAssertionBody(cred_id.data(), cred_id.size(), {}, 1, PinParams(), nullptr,
                                      short_enc)))),
             u2f::ctap2::kErrInvalidParameter,
             "a 32-byte saltEnc is refused under protocol two as a parameter, not as a MAC");

    const std::vector<uint8_t> shorty = hmacGetSecretShortSalt(p);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                     u2f::ctap2::kGetAssertion,
                     getAssertionBody(cred_id.data(), cred_id.size(), {}, 1, PinParams(), nullptr,
                                      shorty)))),
             u2f::ctap2::kErrInvalidParameter,
             "a ciphertext that cannot hold 32 or 64 bytes is a parameter error");

    // up=false with the extension: §12.5 names UNSUPPORTED_OPTION for exactly this, and the case is
    // worth having because the rest of GetAssertion treats up=false as legitimate (the excludeList
    // pre-flight), so "no touch" and "no secret" are different rules that must not merge.
    const std::vector<uint8_t> no_up = optionsMap("up", false);
    const std::vector<uint8_t> good = hmacGetSecretInput(p, salt1, nullptr);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                     u2f::ctap2::kGetAssertion,
                     getAssertionBody(cred_id.data(), cred_id.size(), no_up, 1, PinParams(), nullptr,
                                      good)))),
             u2f::ctap2::kErrUnsupportedOption,
             "a request that asked not to be confirmed does not get a secret");

    // The same request without the extension at all still works, so the case above refused the
    // combination and not the credential.
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                     u2f::ctap2::kGetAssertion,
                     getAssertionBody(cred_id.data(), cred_id.size(), no_up, 1)))),
             u2f::ctap2::kOk, "up=false on its own is still the pre-flight it always was");

    // A missing member of the extension map.
    Req missing;
    missing.map(1);
    missing.text("hmac-secret");
    missing.map(2);
    missing.key(0x01);
    missing.map(5);
    missing.key(1);
    missing.head(0, 2);
    missing.key(3);
    missing.neg(-25);
    missing.neg(-1);
    missing.head(0, 1);
    missing.neg(-2);
    missing.bytes(p.pub, 32);
    missing.neg(-3);
    missing.bytes(p.pub + 32, 32);
    missing.key(0x02);
    missing.bytes(salt1, 32);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                     u2f::ctap2::kGetAssertion,
                     getAssertionBody(cred_id.data(), cred_id.size(), {}, 1, PinParams(), nullptr,
                                      missing.b)))),
             u2f::ctap2::kErrMissingParameter, "saltAuth is not optional in §12.5's input");
  }

  // An extension this authenticator does not have is still ignored on this command, which is the
  // path that used to be `case 0x04: skip`.
  {
    Req unknown;
    unknown.map(1);
    unknown.text("largeBlobKey");
    unknown.boolean(true);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(
                     u2f::ctap2::kGetAssertion,
                     getAssertionBody(cred_id.data(), cred_id.size(), {}, 1, PinParams(), nullptr,
                                      unknown.b)))),
             u2f::ctap2::kOk, "an unknown extension does not stop the assertion");
    const std::vector<uint8_t> ad = authDataFromAssertion(
        sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                     getAssertionBody(cred_id.data(), cred_id.size(), {}, 1))));
    CHECK_EQ(ad.size(), 37u, "and no extension map appears in the answer");
  }

  fake_keystore::reset();
}

// §6.5.7 over the wire: authenticatorClientPIN answering protocol two.
//
// GetInfo still answers [1], so every request here asks for a protocol it was not offered. That is
// where the ladder stands mid-way, deliberately: the answers have to be right before the
// advertisement goes out, and the credential commands still refuse protocol two, so a token handed
// out here cannot sign a credential command yet either.
static void test_ctap2_client_pin_protocol_two() {
  begin("CTAP2 authenticatorClientPIN over PIN protocol two");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);
  CHECK(u2f::pin::initialize(), "power-up state for the protocol-two cases");
  const uint32_t cid = openChannel(0xC9);
  CHECK(cid != 0, "channel for the protocol-two cases");

  // getKeyAgreement for both protocols, compared byte for byte. One key agreement key serves both
  // (the project journal), so the two answers are identical - asserted rather than assumed because it is a
  // choice, not a necessity: §6.5.5.1 initialises per protocol, and a second key would be legal too.
  {
    auto ka = [cid](int protocol) {
      Req w;
      w.map(2);
      w.key(0x01);
      w.head(0, protocol);
      w.key(0x02);
      w.head(0, 2);
      return sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b));
    };
    const std::vector<uint8_t> one = ka(1);
    const std::vector<uint8_t> two = ka(2);
    CHECK_EQ(cborStatus(one), u2f::ctap2::kOk, "getKeyAgreement answers for protocol one");
    CHECK_EQ(cborStatus(two), u2f::ctap2::kOk, "and for protocol two");
    CHECK(one == two, "with the same key agreement point - one key, two wrappers");
  }

  {
    Req w;
    w.map(2);
    w.key(0x01);
    w.head(0, 3);
    w.key(0x02);
    w.head(0, 2);
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))),
             u2f::ctap2::kErrInvalidParameter, "a protocol nobody defined is still 0x11");
  }

  // The two length refusals, which is the part of the routing that cannot be got right by accident:
  // a protocol-one MAC is 16 bytes and a protocol-two one is 32, and each is the wrong length on the
  // other's request. Same request otherwise, so the only variable is the length.
  CHECK_EQ(setPinAttempt2(cid, "1234", 16), u2f::ctap2::kErrPinAuthInvalid,
           "a 16-byte pinAuth does not satisfy protocol two");
  CHECK_EQ(setPinAttempt2(cid, "1234", 32), u2f::ctap2::kOk,
           "the same request with a 32-byte one sets the PIN");

  uint8_t token[32];
  uint8_t status = 0xFF;
  const bool shaped = pinTokenAttempt2(cid, "1234", token, &status);
  CHECK_EQ(status, u2f::ctap2::kOk, "getPinToken answers protocol two");
  CHECK(shaped, "with iv || the 32-byte token: 48 bytes where protocol one answers 32");
  CHECK(memcmp(token, u2f::pin::token(), 32) == 0, "and what unwraps is the token now in use");

  uint8_t junk[32];
  const bool wrong_shaped = pinTokenAttempt2(cid, "9999", junk, &status);
  CHECK_EQ(status, u2f::ctap2::kErrPinInvalid, "a wrong PIN under protocol two is 0x31");
  CHECK(!wrong_shaped, "and no token comes back with it");

  // A protocol-one pinHashEnc - 16 bytes, no IV - sent under protocol two. The field is refused for
  // length, and the command layer reports that the way it reports anything that did not match: a
  // spent attempt and 0x31. That is protocol one's existing behaviour for a malformed field, kept
  // rather than turned into a distinguishable answer, because "your ciphertext is too short" is a
  // detail a caller cannot act on and the retry counter is the answer it does get.
  {
    Platform p;
    uint8_t secret2[64];
    CHECK(platformHandshake(cid, &p, 2, secret2), "a handshake for the short-field case");
    uint8_t short_hash[16];
    sealPinHash(secret2, "1234", short_hash);
    Req w;
    w.map(4);
    w.key(0x01);
    w.head(0, 2);
    w.key(0x02);
    w.head(0, 5);
    w.key(0x03);
    appendCoseKey(&w, p.pub);
    w.key(0x06);
    w.bytes(short_hash, sizeof(short_hash));
    CHECK_EQ(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))),
             u2f::ctap2::kErrPinInvalid, "a pinHashEnc without its IV is not a match");
  }

  // The other direction on the same PIN: protocol one still answers, so the stored record is
  // protocol-agnostic and nothing about a v2 exchange leaks into a v1 one. This also clears the two
  // mismatches above, which is what §6.5.5.6 says a correct PIN does.
  CHECK_EQ(pinTokenAttempt(cid, "1234"), u2f::ctap2::kOk,
           "protocol one still answers the PIN that protocol two set");

  fake_keystore::reset();
}

// One ceremony end to end over PIN protocol two: setPIN, getPinToken, a registration signed by a
// 32-byte pinUvAuthParam, an assertion that also carries hmac-secret over protocol two, and the same
// credential signed again with a protocol-one token.
//
// Every link of that chain has its own case elsewhere, and every one of them would still pass if the
// seam between two links were wrong - a token wrapped to bytes the credential command does not
// expect, a CredRandom chosen for the wrong response, a credential that only works on the protocol
// that minted it. Drift between two correct halves is the failure this series keeps meeting, so the
// chain is worth having in one place even though it repeats a lot.
static void test_ctap2_pin_two_end_to_end() {
  begin("CTAP2 one ceremony over PIN protocol two");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);
  u2f::presence::set_source(&fakePresenceSource);
  const uint32_t cid = openChannel(0xEC);
  CHECK(cid != 0, "channel for the end-to-end case");
  CHECK(u2f::pin::initialize(), "power-up state");

  CHECK_EQ(setPinAttempt2(cid, "1234", u2f::pin::kMac2Len), u2f::ctap2::kOk,
           "a PIN set over protocol two");
  uint8_t token[u2f::pin::kTokenLen];
  uint8_t status = 0xFF;
  CHECK(pinTokenAttempt2(cid, "1234", token, &status), "a token handed out over protocol two");
  CHECK_EQ(status, u2f::ctap2::kOk, "and the device said 0x00 while doing it");
  CHECK(u2f::pin::tokenInUse(), "the token is in use, which is what lets it sign");
  CHECK(memcmp(token, u2f::pin::token(), u2f::pin::kTokenLen) == 0,
        "and the bytes the platform unwrapped are the device's own, not something that merely "
        "survives a decrypt");

  // --- registration, discoverable, signed with the whole HMAC ---
  const std::vector<uint8_t> rk = optionsMap("rk", true);
  const uint8_t uid[] = {0xb1, 0xb2, 0xb3};
  const std::vector<uint8_t> cdh = challengeParam();
  uint8_t param[u2f::pin::kMac2Len];
  u2f::pin::authenticate2(u2f::pin::token(), u2f::pin::kTokenLen, cdh.data(), 32, param);
  PinParams pp;
  pp.param = param;
  pp.len = sizeof(param);
  pp.protocol = 2;
  g_presence_asserted = true;
  std::vector<uint8_t> reply =
      sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                   makeCredBody(-7, nullptr, 0, rk, 1, pp, uid, sizeof(uid))));
  g_presence_asserted = false;
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a 32-byte pinUvAuthParam registers a credential");
  const std::vector<uint8_t> cred_id = credIdFromReply(reply);
  CHECK_EQ(cred_id.size(), u2f::keyhandle::kSize, "and its id came back");
  CHECK(u2f::pin::tokenInUse(),
        "the token is still the one in use after the registration - §6.1 step 13 clears flags and "
        "permissions, not the token itself");
  CHECK_EQ(u2f::pin::tokenPermissions(), uint8_t(0),
           "and its permissions are gone, which is how one token buys one credential: the MAC still "
           "computes, the permission does not");

  // --- assertion with the extension, over protocol two again ---
  CHECK(pinTokenAttempt2(cid, "1234", token, &status), "a second token for the assertion");
  Platform p;
  uint8_t secret2[u2f::pin::kSecret2Len];
  CHECK(platformHandshake(cid, &p, 2, secret2), "a protocol-two handshake for the extension");
  uint8_t salt[32];
  for (uint8_t i = 0; i < 32; ++i) salt[i] = static_cast<uint8_t>(0x50 + i);
  const std::vector<uint8_t> ext = hmacGetSecretInput(p, salt, nullptr, 2, false, secret2);
  u2f::pin::authenticate2(u2f::pin::token(), u2f::pin::kTokenLen, cdh.data(), 32, param);
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(
                            u2f::ctap2::kGetAssertion,
                            getAssertionBody(cred_id.data(), cred_id.size(), {}, 1, pp, nullptr,
                                             ext)));
  g_presence_asserted = false;
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "the credential minted over protocol two answers with the extension on");
  const std::vector<uint8_t> ad = authDataFromAssertion(reply);
  CHECK_EQ(ad.size(), 37u + 63u, "the extension entry is protocol two's: IV plus one HMAC");
  CHECK((ad.size() > 37u) && (ad[32] & 0x04u) != 0u, "and this response carries the uv bit");
  const std::vector<uint8_t> plain = openAssertionSecret(ad, p, nullptr, secret2);
  CHECK_EQ(plain.size(), 32u, "the ciphertext opens to one HMAC");
  {
    u2f::keyhandle::Keys keys;
    uint8_t cred_random[32];
    uint8_t scratch[u2f::credrandom::kScratchBytes];
    CHECK(u2f::device_keys::ensure(&keys) &&
              u2f::credrandom::derive(keys, cred_id.data(),
                                      static_cast<uint16_t>(cred_id.size()), true, cred_random,
                                      scratch),
          "the CredRandom for this credential derives, with UV");
    uint8_t want[32];
    uint8_t hmac_scratch[u2f::hmac::kScratchBytes];
    CHECK(u2f::hmac::compute(cred_random, 32, salt, 32, want, hmac_scratch),
          "the expected HMAC computes");
    CHECK(plain.size() == 32u && memcmp(plain.data(), want, 32) == 0,
          "and what the platform gets is the value this credential means - the whole chain from the "
          "PIN to the secret, in one request each");
  }

  // --- the same credential, a protocol-one token ---
  // The protocol belongs to the exchange and not to the credential: nothing about a v2 ceremony is
  // supposed to be recorded against the credential it produced.
  CHECK_EQ(pinTokenAttempt(cid, "1234"), u2f::ctap2::kOk, "a token over protocol one");
  uint8_t param1[u2f::pin::kMacLen];
  u2f::pin::authenticate(u2f::pin::token(), u2f::pin::kTokenLen, cdh.data(), 32, param1);
  PinParams pp1;
  pp1.param = param1;
  pp1.len = sizeof(param1);
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(cred_id.data(), cred_id.size(), {}, 1,
                                                        pp1)));
  g_presence_asserted = false;
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "a credential minted over protocol two signs with a protocol-one token");

  fake_keystore::reset();
}

static void test_ctap2_pin_uv_auth_param() {
  begin("CTAP2 pinUvAuthParam in the credential commands");
  fake::reset();
  fake_keystore::reset();  // the ClientPIN case left a locked PIN and no device keys behind
  fake::tickMs(kIdleMs + 1);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);
  const uint32_t cid = openChannel(0xE2);
  CHECK(cid != 0, "channel for the pinUvAuthParam cases");
  CHECK(u2f::pin::initialize(), "power-up state");

  // A PIN first, because getPinToken is the only door to a token.
  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "key agreement for the PIN setup");
    uint8_t pin_enc[64];
    uint8_t mac[16];
    sealPin(p.secret, "1234", pin_enc);
    u2f::pin::authenticate(p.secret, 32, pin_enc, 64, mac);
    Req w;
    w.map(5);
    w.key(0x01);
    w.head(0, 1);
    w.key(0x02);
    w.head(0, 3);
    w.key(0x03);
    appendCoseKey(&w, p.pub);
    w.key(0x04);
    w.bytes(mac, 16);
    w.key(0x05);
    w.bytes(pin_enc, 64);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))) ==
              u2f::ctap2::kOk,
          "a PIN exists, so getPinToken has something to check");
  }

  // getPinToken, then the parameter the commands expect: authenticate(pinUvAuthToken,
  // clientDataHash), which is §6.1's and §6.2's own definition of it. `param` is one fixed buffer so
  // the PinParams below never point at a reallocated vector.
  auto freshToken = [cid](const char* pin) {
    return pinTokenAttempt(cid, pin) == u2f::ctap2::kOk && u2f::pin::tokenInUse();
  };
  const std::vector<uint8_t> cdh = challengeParam();
  uint8_t param[u2f::pin::kMacLen];
  auto fillParam = [&param, &cdh]() {
    u2f::pin::authenticate(u2f::pin::token(), u2f::pin::kTokenLen, cdh.data(), 32, param);
  };
  uint8_t wrong[u2f::pin::kMacLen];
  auto flipParam = [&param, &wrong]() {
    memcpy(wrong, param, sizeof(wrong));
    wrong[0] ^= 0x01;
  };

  // The same parameter under protocol two: the whole HMAC, so 32 bytes where protocol one's is 16.
  // One token serves both - it is the token's bytes that are MACed, and §6.5.7 changes the MAC, not
  // the key - so the pair of requests below differs in exactly one thing: how long the MAC is.
  uint8_t param2[u2f::pin::kMac2Len];
  auto fillParam2 = [&param2, &cdh]() {
    u2f::pin::authenticate2(u2f::pin::token(), u2f::pin::kTokenLen, cdh.data(), 32, param2);
  };

  PinParams good;
  good.param = param;
  good.len = sizeof(param);
  PinParams good2;
  good2.param = param2;
  good2.len = sizeof(param2);
  good2.protocol = 2;
  PinParams no_protocol = good;
  no_protocol.protocol = -1;
  PinParams protocol_three = good;
  protocol_three.protocol = 3;
  PinParams bad_mac;
  bad_mac.param = wrong;
  bad_mac.len = sizeof(wrong);
  PinParams short_mac = good;
  short_mac.len = 8;

  std::vector<uint8_t> reply;

  // --- the parameter rules, both of which §6.1 step 3 puts before the presence gate ---
  CHECK(freshToken("1234"), "a token for the parameter cases");
  fillParam();
  g_presence_asserted = false;  // and none of these may reach it
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, no_protocol)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrMissingParameter,
           "MakeCredential: a MAC with no pinUvAuthProtocol is MISSING_PARAMETER");
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, protocol_three)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidParameter,
           "MakeCredential: PIN/UV protocol 3 is CTAP1_ERR_INVALID_PARAMETER");
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(nullptr, 0, {}, 1, no_protocol)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrMissingParameter,
           "GetAssertion: the same missing parameter, the same answer");

  // --- the MAC ---
  flipParam();
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, bad_mac)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "one flipped bit in the MAC is PIN_AUTH_INVALID, and no touch was asked for");

  // Right length, wrong message. The parameter is defined over clientDataHash, so a MAC over the
  // rpIdHash - the other 32 bytes in this request - must not pass for being the right size.
  uint8_t wrong_base[u2f::pin::kMacLen];
  u2f::pin::authenticate(u2f::pin::token(), u2f::pin::kTokenLen, kRpIdHash, 32, wrong_base);
  PinParams mac_over_rp;
  mac_over_rp.param = wrong_base;
  mac_over_rp.len = sizeof(wrong_base);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, mac_over_rp)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "a MAC over anything but clientDataHash is refused");

  // §6.5.6 verify(): "Return success if signature is 16 bytes and is equal to the first 16 bytes of
  // the result". A short one is not padded out to try.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, short_mac)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "an 8-byte pinUvAuthParam is refused rather than padded");

  // §6.5.6's other rule: a token that was never put into use authenticates nothing. initialize() is
  // the power-up state, where a token exists but no getPinToken handed it out.
  CHECK(u2f::pin::initialize(), "power cycle: a token exists, unused");
  fillParam();
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "a correct MAC under a token nobody handed out is still refused");

  // --- the success path, and what it costs the token ---
  CHECK(freshToken("1234"), "a token for the success case");
  fillParam();
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a valid pinUvAuthParam mints a credential");
  std::vector<uint8_t> cred_id;
  {
    CborReader r{reply.data() + 1, reply.size() - 1};
    uint64_t entries = 0;
    uint64_t key = 0;
    const uint8_t* ad = nullptr;
    size_t ad_len = 0;
    CHECK(r.head(5, &entries) && entries == 3u, "the registration is a 3-entry map");
    CHECK(r.unsignedInt(&key) && key == 0x01u, "fmt first");
    r.textIs("fido-u2f");
    CHECK(r.unsignedInt(&key) && key == 0x02u, "then authData");
    CHECK(r.stringOf(2, &ad, &ad_len) && ad_len == kAdLen, "authData of the usual length");
    if (ad_len == kAdLen) {
      CHECK_EQ(ad[kAdFlags], 0x45u,
               "flags are UP|AT|UV - the uv bit is the whole thing the PIN bought");
      cred_id.assign(ad + kAdCid, ad + kAdCid + u2f::keyhandle::kSize);
    }
  }
  CHECK_EQ(cred_id.size(), size_t(u2f::keyhandle::kSize), "and its credential id was recovered");

  // §6.1 step 13 consumed the token, so this is §6.5.5.7's "the pinUvAuthToken becomes
  // permission-less and cannot be used for future operations" - refused even though the MAC itself
  // still computes, which is the only way that rule can be tested from the wire.
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "one token, one credential: the same MAC does not mint a second one");

  // --- the same parameter under protocol two ---
  // A 16-byte MAC and a 32-byte one, over one token and one clientDataHash, both asking for protocol
  // two. Nothing else about the two requests differs, so this pair is the only one here that cannot
  // pass by coincidence. The token is freshly handed out for both, which is what makes the first
  // refusal about the length rather than §6.5.6's not-in-use rule wearing someone else's clothes.
  CHECK(freshToken("1234"), "a token for the protocol-two cases");
  fillParam();
  PinParams v1_mac_under_two = good2;
  v1_mac_under_two.param = param;
  v1_mac_under_two.len = sizeof(param);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, v1_mac_under_two)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "a 16-byte MAC is refused under protocol two even when it is a correct one");
  fillParam2();
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, good2)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a 32-byte pinUvAuthParam mints a credential");
  {
    const std::vector<uint8_t> ad = authDataFromReply(reply);
    CHECK_EQ(ad.size(), size_t(kAdLen), "the registration has the usual shape");
    if (ad.size() == kAdLen)
      CHECK_EQ(ad[kAdFlags], 0x45u,
               "protocol two buys the same UP|AT|UV bits as protocol one, not a weaker set");
  }

  // pinUvAuthParam and the "uv" option are mutually exclusive with the parameter taking precedence,
  // so a platform that sets uv=true *and* presents a token must not be answered INVALID_OPTION -
  // this device has no built-in UV method, and before this rule it was refused for both.
  CHECK(freshToken("1234"), "a token for the uv-option precedence case");
  fillParam();
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, optionsMap("uv", true), 1,
                                                    good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "uv=true alongside a pinUvAuthParam is treated as false, not refused");

  // --- the permissions RP ID, from the wire ---
  // §6.1 step 12 with a token: still CREDENTIAL_EXCLUDED, and the token survives it (step 12 returns
  // before step 13's clear* calls) - but step 11 already bound the token to this RP.
  CHECK(freshToken("1234"), "a token for the excludeList case");
  fillParam();
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, cred_id.data(), cred_id.size(), {}, 1,
                                                    good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrCredentialExcluded,
           "an excluded credential is still excluded when a token is presented");
  CHECK(u2f::pin::tokenInUse(), "and the exclude hit did not consume the token");
  CHECK(u2f::pin::hasPermissionsRpId(), "but step 11 bound it to this relying party");

  // The same token against another rp.id, built by hand because makeCredBody is tied to kRpId. The
  // MAC is unchanged and still correct - the parameter covers clientDataHash, not the RP - so the
  // only thing refusing this is the binding above.
  {
    static const uint8_t kUid[3] = {0x01, 0x02, 0x03};
    Req w;
    w.map(6);  // clientDataHash, rp, user, pubKeyCredParams, pinUvAuthParam, pinUvAuthProtocol
    w.key(0x01);
    w.bytes(cdh.data(), cdh.size());
    w.key(0x02);
    w.map(1);
    w.text("id");
    w.text("other.example");
    w.key(0x03);
    w.map(1);
    w.text("id");
    w.bytes(kUid, sizeof(kUid));
    w.key(0x04);
    w.array(1);
    w.map(2);
    w.text("alg");
    w.neg(-7);
    w.text("type");
    w.text("public-key");
    w.key(0x08);
    w.bytes(param, sizeof(param));
    w.key(0x09);
    w.head(0, 1);
    reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, w.b));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
             "a token bound to one relying party is refused by another");
  }

  // --- GetAssertion ---
  CHECK(freshToken("1234"), "a token for the assertion case");
  fillParam();
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(cred_id.data(), cred_id.size(), {}, 1,
                                                        good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a valid pinUvAuthParam signs an assertion");
  {
    CborReader r{reply.data() + 1, reply.size() - 1};
    uint64_t entries = 0;
    uint64_t key = 0;
    const uint8_t* ad = nullptr;
    size_t ad_len = 0;
    CHECK(r.head(5, &entries) && entries == 3u, "the assertion is a 3-entry map");
    CHECK(r.unsignedInt(&key) && key == 0x01u, "credential first");
    r.head(5, &entries);
    r.textIs("id");
    const uint8_t* skip_id = nullptr;
    size_t skip_id_len = 0;
    r.stringOf(2, &skip_id, &skip_id_len);
    r.textIs("type");
    r.textIs("public-key");
    CHECK(r.unsignedInt(&key) && key == 0x02u, "then authData");
    CHECK(r.stringOf(2, &ad, &ad_len) && ad_len == 37u, "37 bytes, no attested credential data");
    if (ad_len == 37u) CHECK_EQ(ad[32], 0x05u, "flags are UP|UV");
  }

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(cred_id.data(), cred_id.size(), {}, 1,
                                                        good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid, "one token, one assertion");

  // The order matters as much as the answer here. With no allowList this request would otherwise be
  // answered NO_CREDENTIALS, and a caller that cannot prove it holds a token gets to learn nothing
  // about which credentials exist.
  CHECK(freshToken("1234"), "a token for the ordering case");
  fillParam();
  flipParam();
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(nullptr, 0, {}, 1, bad_mac)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "a bad MAC is PIN_AUTH_INVALID, not the NO_CREDENTIALS it would otherwise be");

  // --- what a token does not buy ---
  // A declined touch on a PIN-authenticated operation is CTAP2_ERR_OPERATION_DENIED (§6.1 step
  // 13.1.1.3), where the same timeout with no token answers USER_ACTION_TIMEOUT. Both are terminal;
  // the spec keeps them apart and so does this firmware.
  CHECK(freshToken("1234"), "a token for the declined case");
  fillParam();
  g_presence_asserted = false;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrOperationDenied,
           "a declined touch on a PIN-authenticated registration is OPERATION_DENIED");

  // And up=false still skips the touch with a token in hand, because §6.2 gates that block on the
  // option and not on the token. This is the excludeList pre-flight of the project journal: written down
  // as a test so the remaining gap is measured rather than remembered.
  CHECK(freshToken("1234"), "a token for the up=false case");
  fillParam();
  reply = sendCbor(cid, prependCommand(
                            u2f::ctap2::kGetAssertion,
                            getAssertionBody(cred_id.data(), cred_id.size(),
                                             optionsMap("up", false), 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "up=false with a token still asks for no touch");
  g_presence_asserted = false;

  fake_keystore::reset();
}

// §6.5.5.7.2 — the subcommand GetInfo's clientPin + pinUvAuthToken pairing makes mandatory — and the
// one refusal §6.1 adds to MakeCredential once the authenticator is protected by user verification.
// Both halves are answers a platform sees, so both are built the way a platform builds them.
static void test_ctap2_pin_permissions() {
  begin("CTAP2 token permissions, and uv=false once a PIN exists");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);
  u2f::presence::set_source(&fakePresenceSource);
  const uint32_t cid = openChannel(0xE3);
  CHECK(cid != 0, "channel for the permission cases");
  CHECK(u2f::pin::initialize(), "power-up state");

  std::vector<uint8_t> reply;

  // First the state where uv=false is legal. §6.1's makeCredUvNotRqd branch asks whether the
  // authenticator is protected by some form of user verification, and with no PIN record clientPin is
  // false in GetInfo, so it is not: the request is served on a touch instead of refused.
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, optionsMap("uv", false))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "with no PIN set, uv=false is still served - nothing claims this device verifies users");

  // A PIN, through the same setPIN exchange a platform uses, because clientPin is a state and the
  // rest of this case is about what changes when it flips.
  setPinOverWire(cid, "1234");

  const std::vector<uint8_t> cdh = challengeParam();
  uint8_t param[u2f::pin::kMacLen];
  auto fillParam = [&param, &cdh]() {
    u2f::pin::authenticate(u2f::pin::token(), u2f::pin::kTokenLen, cdh.data(), 32, param);
  };
  PinParams good;
  good.param = param;
  good.len = sizeof(param);

  // --- §6.1's makeCredUvNotRqd refusal, and the two neighbours it must not swallow ---
  g_presence_asserted = false;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, optionsMap("uv", false))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPuatRequired,
           "uv=false with a PIN on board is PUAT_REQUIRED, and nobody was asked to touch anything");
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, optionsMap("uv", true))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidOption,
           "uv=true is still INVALID_OPTION: no built-in user verification method exists (§6.1 step 4)");
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential, makeCredBody(-7, nullptr, 0, {})));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "and an absent uv is untouched by the new rule - this is the ordinary browser registration");
  g_presence_asserted = false;

  // --- §6.5.5.7.2's parameter rules ---
  CHECK_EQ(scopedTokenAttempt(cid, "1234", -1, nullptr), u2f::ctap2::kErrMissingParameter,
           "0x09 with no permissions is MISSING_PARAMETER: that section lists it as mandatory");
  CHECK_EQ(scopedTokenAttempt(cid, "1234", 0, nullptr), u2f::ctap2::kErrInvalidParameter,
           "permissions 0 is CTAP1_ERR_INVALID_PARAMETER, not an empty grant");
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermCm, nullptr), u2f::ctap2::kOk,
           "cm is grantable since credMgmt appeared in GetInfo - §6.5.5.7.2 step 4 refuses it while "
           "that option ID is false or absent, so the two changed in one step");
  CHECK_EQ(u2f::pin::tokenPermissions(), u2f::pin::kPermCm,
           "and cm is what the token holds, which is what authenticatorCredentialManagement checks");
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermBe, nullptr),
           u2f::ctap2::kErrUnauthorizedPermission, "be, because bioEnroll is absent");
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermLbw, nullptr),
           u2f::ctap2::kErrUnauthorizedPermission, "lbw, because largeBlobs is absent");
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermAcfg, nullptr),
           u2f::ctap2::kErrUnauthorizedPermission, "acfg, because authnrCfg is absent");
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermMc | u2f::pin::kPermBe, nullptr),
           u2f::ctap2::kErrUnauthorizedPermission,
           "one ungrantable bit among grantable ones refuses the whole request");
  CHECK_EQ(scopedTokenAttempt(cid, "1234", 0x80, nullptr), u2f::ctap2::kOk,
           "a bit outside the six defined ones is ignored rather than refused");
  CHECK_EQ(u2f::pin::tokenPermissions(), 0,
           "and the token holds nothing, not the 0x80 that was asked for");

  // --- the two permissions this device can honour, kept apart ---
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermMc, nullptr), u2f::ctap2::kOk,
           "mc alone is grantable");
  CHECK_EQ(u2f::pin::tokenPermissions(), u2f::pin::kPermMc, "and only mc was granted");
  fillParam();
  reply = sendCbor(cid,
                   prependCommand(u2f::ctap2::kGetAssertion, getAssertionBody(nullptr, 0, {}, 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "the same MAC is refused by GetAssertion: no ga permission, checked before the absent "
           "allowList would have answered NO_CREDENTIALS");
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "and MakeCredential accepts the mc-scoped token");
  g_presence_asserted = false;

  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermGa, nullptr), u2f::ctap2::kOk,
           "ga alone is grantable");
  CHECK_EQ(u2f::pin::tokenPermissions(), u2f::pin::kPermGa, "and only ga");
  fillParam();
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "MakeCredential refuses a ga-only token, which is the whole reason a platform is allowed "
           "to ask for less than mc|ga");

  // uv=false together with a token is not the refusal's case: that rule asks for a request with no
  // pinUvAuthParam, and here the user did verify.
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermMc, kRpId), u2f::ctap2::kOk,
           "a scoped token for the uv=false-with-token case");
  fillParam();
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, optionsMap("uv", false), 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "uv=false with a valid token is served: the PIN is the verification the rule wanted");
  g_presence_asserted = false;

  // The rpId parameter is the difference a platform can observe between the two token subcommands:
  // getPinToken leaves the permissions RP ID unset until first use, §6.5.5.7.2 binds it at issue time.
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermMc, "other.example"), u2f::ctap2::kOk,
           "0x09 with an rpId succeeds");
  CHECK(u2f::pin::hasPermissionsRpId(),
        "and associates the permissions RP ID immediately, before any credential command ran");
  uint8_t other_hash[32];
  {
    u2f::Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, reinterpret_cast<const uint8_t*>("other.example"), 13);
    sha256_final(&ctx, other_hash);
  }
  CHECK(memcmp(u2f::pin::permissionsRpId(), other_hash, 32) == 0,
        "bound to SHA-256 of the rpId it was handed, not of whatever request comes next");
  fillParam();
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "so a credential command for example.com is refused by a token bound to another RP");
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermMc, kRpId), u2f::ctap2::kOk,
           "the same flow for the RP the request is actually for");
  fillParam();
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, {}, 1, good)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "and that one is served");
  g_presence_asserted = false;

  // getPinToken (0x05) keeps refusing both parameters: it grants the default mc|ga and binds no RP ID,
  // so accepting them would let a platform believe it had scoped the token.
  {
    Platform p;
    CHECK(platformHandshake(cid, &p), "handshake for the getPinToken refusal");
    uint8_t hash_enc[16];
    sealPinHash(p.secret, "1234", hash_enc);
    Req w;
    w.map(5);
    w.key(0x01);
    w.head(0, 1);
    w.key(0x02);
    w.head(0, 5);
    w.key(0x03);
    appendCoseKey(&w, p.pub);
    w.key(0x06);
    w.bytes(hash_enc, 16);
    w.key(0x09);
    w.head(0, 1);
    CHECK(cborStatus(sendCbor(cid, prependCommand(u2f::ctap2::kClientPin, w.b))) ==
              u2f::ctap2::kErrInvalidParameter,
          "getPinToken (0x05) still refuses a permissions parameter");
  }

  fake_keystore::reset();
}

// ---------------------------------------------------------------------------
// authenticatorCredentialManagement (0x0A), §6.8
// ---------------------------------------------------------------------------

namespace {

// §6.8's subcommand numbers.
constexpr uint32_t kCmGetCredsMetadata = 0x01;
constexpr uint32_t kCmEnumerateRPsBegin = 0x02;
constexpr uint32_t kCmEnumerateRPsGetNext = 0x03;
constexpr uint32_t kCmEnumerateCredentialsBegin = 0x04;
constexpr uint32_t kCmEnumerateCredentialsGetNext = 0x05;
constexpr uint32_t kCmDeleteCredential = 0x06;
constexpr uint32_t kCmUpdateUserInformation = 0x07;

// One 0x0A request, signed with whatever token is in use. `sign` false leaves pinUvAuthParam out and
// `protocol` below zero leaves pinUvAuthProtocol out, which are two of the four different answers
// §6.8 gives for a request that cannot be authenticated.
//
// The MAC is the reason this builds subCommand and subCommandParams as separate byte strings: §6.8
// defines pinUvAuthParam as the first 16 bytes of HMAC-SHA-256 of "contents", and contents is those
// two members' ENCODING, not their values. So the same bytes go into the map and under the MAC. A
// helper that re-encoded the values would be checking its own arithmetic instead of the rule, and on
// the board every request would answer PIN_AUTH_INVALID with nothing on the wire to say why.
Req cmRequest(uint32_t sub, const std::vector<uint8_t>& params, bool sign = true, int protocol = 1,
              bool corrupt_mac = false) {
  Req sub_enc;
  sub_enc.head(0, sub);
  std::vector<uint8_t> mac_msg = sub_enc.b;
  mac_msg.insert(mac_msg.end(), params.begin(), params.end());

  size_t entries = 1;
  if (!params.empty()) entries++;
  if (protocol >= 0) entries++;
  if (sign) entries++;
  Req w;
  w.map(entries);
  w.key(0x01);
  w.raw(sub_enc.b);
  if (!params.empty()) {
    w.key(0x02);
    w.raw(params);
  }
  if (protocol >= 0) {
    w.key(0x03);
    w.head(0, static_cast<uint32_t>(protocol));
  }
  if (sign) {
    // The MAC follows the protocol this request declares, which is the only way a caller can ask for
    // a protocol-two request at all: the parameter is defined by §6.5.7's authenticate(), so its
    // length is a property of the protocol number in the same map.
    uint8_t mac[u2f::pin::kMac2Len];
    const size_t mac_len = (protocol == 2) ? u2f::pin::kMac2Len : u2f::pin::kMacLen;
    if (protocol == 2) {
      u2f::pin::authenticate2(u2f::pin::token(), u2f::pin::kTokenLen, mac_msg.data(),
                              static_cast<uint16_t>(mac_msg.size()), mac);
    } else {
      u2f::pin::authenticate(u2f::pin::token(), u2f::pin::kTokenLen, mac_msg.data(),
                             static_cast<uint16_t>(mac_msg.size()), mac);
    }
    if (corrupt_mac) mac[0] ^= 0xFF;
    w.key(0x04);
    w.bytes(mac, mac_len);
  }
  return w;
}

std::vector<uint8_t> cmParams(const uint8_t* rp_id_hash, size_t len) {
  Req w;
  w.map(1);
  w.key(0x01);
  w.bytes(rp_id_hash, len);
  return w.b;
}

// credentialID is a PublicKeyCredentialDescriptor rather than a byte string - §6.8's parameter table
// says so, and a client that sent the bare id would be refused for a reason it cannot see.
std::vector<uint8_t> cmDeleteParams(const uint8_t* rp_id_hash, const std::vector<uint8_t>& cred_id) {
  Req w;
  w.map(rp_id_hash ? 2 : 1);
  if (rp_id_hash) {
    w.key(0x01);
    w.bytes(rp_id_hash, 32);
  }
  w.key(0x02);
  w.map(2);
  w.text("id");
  w.bytes(cred_id.data(), cred_id.size());
  w.text("type");
  w.text("public-key");
  return w.b;
}

void rpHashOf(const char* rp, uint8_t out[32]) {
  u2f::Sha256Ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, reinterpret_cast<const uint8_t*>(rp), strlen(rp));
  sha256_final(&ctx, out);
}

// A reader sitting on the value of response member `key`, or a bad one. The member order is fixed by
// §6.8 and checked by test_ctap2_get_info for GetInfo's map; reading these by name keeps a case about
// what a response says from silently becoming a case about where it says it.
CborReader member(const std::vector<uint8_t>& reply, uint64_t key, bool* found) {
  *found = false;
  if (reply.size() < 2u) {  // no status byte and no map: whatever the caller asks is not there
    CborReader empty{nullptr, 0};
    empty.bad = true;
    return empty;
  }
  CborReader r{reply.data() + 1, reply.size() - 1};
  uint64_t entries = 0;
  if (!r.head(5, &entries)) return r;
  for (uint64_t i = 0; i < entries; i++) {
    uint64_t k = 0;
    if (!r.unsignedInt(&k)) return r;
    if (k == key) {
      *found = true;
      return r;
    }
    if (!r.skipValue()) return r;
  }
  return r;
}

bool hasMember(const std::vector<uint8_t>& reply, uint64_t key) {
  bool found = false;
  member(reply, key, &found);
  return found;
}

bool uintMemberIs(const std::vector<uint8_t>& reply, uint64_t key, uint64_t want) {
  bool found = false;
  CborReader r = member(reply, key, &found);
  uint64_t v = 0;
  return found && r.unsignedInt(&v) && v == want;
}

bool bytesMemberIs(const std::vector<uint8_t>& reply, uint64_t key, const uint8_t* want, size_t n) {
  bool found = false;
  CborReader r = member(reply, key, &found);
  const uint8_t* b = nullptr;
  size_t l = 0;
  return found && r.stringOf(2, &b, &l) && l == n && memcmp(b, want, n) == 0;
}

// An entity member of the response: a one-entry map whose entry is {"id": text}.
bool entityIs(const std::vector<uint8_t>& reply, uint64_t key, const char* want) {
  bool found = false;
  CborReader r = member(reply, key, &found);
  uint64_t entries = 0;
  return found && r.head(5, &entries) && entries == 1u && r.textIs("id") && r.textIs(want);
}

}  // namespace

static void test_ctap2_credential_management() {
  begin("CTAP2 authenticatorCredentialManagement");
  fake::reset();
  fake_keystore::reset();
  fake::tickMs(kIdleMs + 1);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);
  u2f::presence::set_source(&fakePresenceSource);
  const uint32_t cid = openChannel(0xE4);
  CHECK(cid != 0, "channel for the credential-management cases");
  CHECK(u2f::pin::initialize(), "power-up state");

  // Every subcommand of 0x0A needs a pinUvAuthToken, and a token needs a PIN.
  setPinOverWire(cid, "1234");

  // Four resident credentials, minted rather than planted: enumerateCredentialsBegin hands back a
  // public key, which means unwrapping the stored handle, and a hand-written record cannot survive
  // that. Three accounts under kRpId and one under another relying party, because totalCredentials
  // and totalRPs are the two numbers this command has to keep apart.
  g_presence_asserted = true;
  const std::vector<uint8_t> rk = optionsMap("rk", true);
  const uint8_t uid_a[3] = {0x01, 0x02, 0x03};
  const uint8_t uid_b[3] = {0x04, 0x05, 0x06};
  const uint8_t uid_c[3] = {0x07, 0x08, 0x09};
  std::vector<uint8_t> first_id, second_id, third_id, foreign_id;
  for (int i = 0; i < 4; i++) {
    const uint8_t* uid = i == 0 ? uid_a : i == 1 ? uid_b : i == 2 ? uid_c : uid_a;
    const size_t uid_len = i == 0 ? sizeof(uid_a) : i == 1 ? sizeof(uid_b) : i == 2 ? sizeof(uid_c)
                                                                                    : sizeof(uid_a);
    const std::vector<uint8_t> reply =
        sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                     makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid, uid_len,
                                                  i == 3 ? "other.example" : nullptr)));
    if (cborStatus(reply) != u2f::ctap2::kOk) {
      CHECK(false, "every resident credential this case reads was minted");
      break;
    }
    std::vector<uint8_t>& into =
        i == 0 ? first_id : i == 1 ? second_id : i == 2 ? third_id : foreign_id;
    into = credIdFromReply(reply);
  }
  g_presence_asserted = false;
  CHECK_EQ(usedCredentialSlots(), size_t(4), "four records in the store");

  // One account moved to level 3, so that the credProtect (0x0A) read below is a measurement and not
  // a constant: a reply that always said 1 would pass a check that only ever looked at a record
  // created at 1. The handle is untouched by the rewrite, so the public key still unwraps.
  setStoredProtection(uid_c, sizeof(uid_c), u2f::keystore::kCredProtectRequired);

  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermCm, nullptr), u2f::ctap2::kOk,
           "a token carrying cm");
  CHECK(!u2f::pin::hasPermissionsRpId(),
        "and no permissions RP ID, which is what the two sweeping subcommands ask for");

  auto cm = [cid](const Req& w) {
    return sendCbor(cid, prependCommand(u2f::ctap2::kCredentialManagement, w.b));
  };
  std::vector<uint8_t> reply;
  bool found = false;

  // --- getCredsMetadata, §6.8.2 ---
  reply = cm(cmRequest(kCmGetCredsMetadata, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "getCredsMetadata");
  CHECK(uintMemberIs(reply, 0x01, 4), "existingResidentCredentialsCount is the four records");
  CHECK(uintMemberIs(reply, 0x02, 44),
        "maxPossibleRemainingResidentCredentialsCount is the measured 48-record ceiling minus them");

  // --- the relying-party list, §6.8.3 ---
  reply = cm(cmRequest(kCmEnumerateRPsBegin, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "enumerateRPsBegin");
  CHECK(entityIs(reply, 0x03, kRpId),
        "rp (0x03) names the relying party out of the record - the one thing a hash could never "
        "answer, and the reason 6.5a put rp.id in it");
  CHECK(bytesMemberIs(reply, 0x04, kRpIdHash, 32), "rpIDHash (0x04) is the full 32 bytes");
  CHECK(uintMemberIs(reply, 0x05, 2),
        "totalRPs (0x05) counts relying parties, not the four credentials behind them");

  reply = cm(cmRequest(kCmEnumerateRPsGetNext, {}, false, -1));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "enumerateRPsGetNextRP continues on subCommand alone - §6.8.3 describes it that way, so a "
           "pinUvAuthParam here is verified when present and not demanded when absent");
  CHECK(entityIs(reply, 0x03, "other.example"), "and hands over the second relying party");
  CHECK(!hasMember(reply, 0x05), "totalRPs belongs to the subcommand that opened the list");

  reply = cm(cmRequest(kCmEnumerateRPsGetNext, {}, false, -1));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNoCredentials,
           "past the end of a two-entry list there is nothing further, which is what NO_CREDENTIALS "
           "means everywhere else in §6.8");

  // --- the credential list for one relying party, §6.8.4 ---
  reply = cm(cmRequest(kCmEnumerateCredentialsBegin, cmParams(kRpIdHash, 32)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "enumerateCredentialsBegin");
  {
    CborReader r = member(reply, 0x06, &found);
    uint64_t entries = 0;
    const uint8_t* b = nullptr;
    size_t l = 0;
    CHECK(found && r.head(5, &entries) && entries == 1u && r.textIs("id") && r.stringOf(2, &b, &l) &&
              l == sizeof(uid_c) && memcmp(b, uid_c, l) == 0,
          "user (0x06) carries the account handle, as a byte string - user.id is not text");
  }
  std::vector<uint8_t> listed_id;
  {
    CborReader r = member(reply, 0x07, &found);
    uint64_t entries = 0;
    const uint8_t* b = nullptr;
    size_t l = 0;
    CHECK(found && r.head(5, &entries) && entries == 2u && r.textIs("id") && r.stringOf(2, &b, &l),
          "credentialID (0x07) is a PublicKeyCredentialDescriptor, not a bare byte string");
    if (found && b != nullptr) listed_id.assign(b, b + l);
    CHECK(r.textIs("type") && r.textIs("public-key"), "with the type WebAuthn asks for");
  }
  CHECK(listed_id == third_id,
        "and the first one listed is the most recently created: this is the same list GetAssertion "
        "builds for the rp.id (§6.2 step 12.2.1), not the order the records happen to sit in");
  {
    CborReader r = member(reply, 0x08, &found);
    uint64_t entries = 0;
    CHECK(found && r.head(5, &entries) && entries == 5u,
          "publicKey (0x08) is a COSE_Key - derived by unwrapping the stored handle, the same "
          "authorization GetAssertion performs on the same bytes");
  }
  CHECK(uintMemberIs(reply, 0x09, 3), "totalCredentials (0x09) counts the accounts under this rp.id");
  CHECK(uintMemberIs(reply, 0x0A, u2f::keystore::kCredProtectRequired),
        "credProtect (0x0A) reports the level the record carries - 3 for this account, which is the "
        "one moved above, and §6.8.4 lists the field without the 'if any' that qualifies largeBlobKey");

  reply = cm(cmRequest(kCmEnumerateCredentialsGetNext, {}, false, -1));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "enumerateCredentialsGetNextCredential");
  {
    CborReader r = member(reply, 0x06, &found);
    uint64_t entries = 0;
    const uint8_t* b = nullptr;
    size_t l = 0;
    CHECK(found && r.head(5, &entries) && entries == 1u && r.textIs("id") && r.stringOf(2, &b, &l) &&
              l == sizeof(uid_b) && memcmp(b, uid_b, l) == 0,
          "the second account's handle, in slot order");
  }
  CHECK(!hasMember(reply, 0x09), "and no totalCredentials on a continuation");
  CHECK(uintMemberIs(reply, 0x0A, u2f::keystore::kCredProtectOptional),
        "but credProtect (0x0A) is on the continuation too, at the level of the record it belongs to "
        "- this account stayed where MakeCredential put it");
  reply = cm(cmRequest(kCmEnumerateCredentialsGetNext, {}, false, -1));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "the third account");
  reply = cm(cmRequest(kCmEnumerateCredentialsGetNext, {}, false, -1));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNoCredentials, "then nothing further");

  // --- the permissions RP ID, §6.8.2 to §6.8.5 ---
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermCm, kRpId), u2f::ctap2::kOk,
           "a cm token scoped to example.com");
  reply = cm(cmRequest(kCmGetCredsMetadata, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "getCredsMetadata counts every account on the key, so §6.8.2 wants a token with no "
           "permissions RP ID at all and refuses this one even though its MAC is correct");
  reply = cm(cmRequest(kCmEnumerateRPsBegin, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid, "enumerateRPsBegin sweeps, §6.8.3");
  reply = cm(cmRequest(kCmEnumerateCredentialsBegin, cmParams(kRpIdHash, 32)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "enumerateCredentialsBegin for the bound rp.id is allowed - none or a match, §6.8.4");
  uint8_t other_hash[32];
  rpHashOf("other.example", other_hash);
  reply = cm(cmRequest(kCmEnumerateCredentialsBegin, cmParams(other_hash, 32)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid, "and for another rp.id it is not");

  // --- the order the checks come in, which is the order each subcommand's procedure lists them ---
  CHECK_EQ(cborStatus(cm(cmRequest(kCmGetCredsMetadata, {}, false))), u2f::ctap2::kErrPuatRequired,
           "no pinUvAuthParam is PUAT_REQUIRED");
  CHECK_EQ(cborStatus(cm(cmRequest(0x08, {}))), u2f::ctap2::kErrInvalidSubcommand,
           "a number off §6.8's list is INVALID_SUBCOMMAND, §8.2");
  CHECK_EQ(cborStatus(cm(cmRequest(kCmUpdateUserInformation, {}))),
           u2f::ctap2::kErrInvalidSubcommand,
           "and so is updateUserInformation: name and displayName are not stored, and §8.2 says a "
           "subcommand that is not implemented is answered exactly like an invalid one");
  CHECK_EQ(cborStatus(cm(cmRequest(kCmGetCredsMetadata, {}, true, 3))),
           u2f::ctap2::kErrInvalidParameter,
           "pinUvAuthProtocol Three is CTAP1_ERR_INVALID_PARAMETER, not a silent fallback");
  // Protocol two is the same command with a longer MAC: §6.5.7 overrides authenticate() and says
  // nothing about the answer, so the reply has to be byte-identical to the protocol-one one. That
  // comparison is the point of the pair - a protocol number that changed the response would be a
  // second implementation of the command rather than a second MAC, and only equality catches it.
  // The token has to be re-obtained first: the one in force here is scoped to example.com, which
  // getCredsMetadata refuses, and a pair of identical refusals would prove nothing.
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermCm, nullptr), u2f::ctap2::kOk,
           "an unscoped cm token for the protocol pair");
  const std::vector<uint8_t> cm_v1 = cm(cmRequest(kCmGetCredsMetadata, {}));
  const std::vector<uint8_t> cm_v2 = cm(cmRequest(kCmGetCredsMetadata, {}, true, 2));
  CHECK_EQ(cborStatus(cm_v1), u2f::ctap2::kOk, "getCredsMetadata over PIN protocol one");
  CHECK_EQ(cborStatus(cm_v2), u2f::ctap2::kOk, "getCredsMetadata over PIN protocol two");
  CHECK(cm_v1 == cm_v2, "and the answer does not depend on the PIN protocol");
  CHECK_EQ(cborStatus(cm(cmRequest(kCmGetCredsMetadata, {}, true, -1))),
           u2f::ctap2::kErrMissingParameter, "a pinUvAuthParam with no pinUvAuthProtocol is refused");
  CHECK_EQ(cborStatus(cm(cmRequest(kCmGetCredsMetadata, {}, true, 1, true))),
           u2f::ctap2::kErrPinAuthInvalid, "a MAC that does not check out is PIN_AUTH_INVALID");
  reply = cm(cmRequest(kCmEnumerateCredentialsBegin, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrMissingParameter,
           "enumerateCredentialsBegin with no rpIDHash cannot answer the question it asks");
  reply = cm(cmRequest(kCmDeleteCredential, cmParams(kRpIdHash, 32)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrMissingParameter,
           "deleteCredential with no credentialID is the same");
  const uint8_t short_hash[31] = {0};
  reply = cm(cmRequest(kCmEnumerateCredentialsBegin, cmParams(short_hash, sizeof(short_hash))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidParameter,
           "and an rpIDHash of the wrong length is INVALID_PARAMETER rather than a hash of nothing");

  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermMc, nullptr), u2f::ctap2::kOk,
           "a fresh token with mc and not cm");
  reply = cm(cmRequest(kCmGetCredsMetadata, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "the MAC verifies and the permission is missing: PIN_AUTH_INVALID, not "
           "UNAUTHORIZED_PERMISSION - by the time a token is used, §6.8 has only the one code for "
           "\"this token may not do this\"");

  // --- deleteCredential, §6.8.5 ---
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermCm, "other.example"), u2f::ctap2::kOk,
           "a cm token scoped to other.example, to delete its own credential with");
  reply = cm(cmRequest(kCmDeleteCredential, cmDeleteParams(nullptr, second_id)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "the credential belongs to example.com, and §6.8.5 scopes a token to the RP ID of the "
           "credential - which is why this is checked after the record is found and before it goes");
  CHECK_EQ(usedCredentialSlots(), size_t(4), "and nothing was erased on the way to the refusal");
  reply = cm(cmRequest(kCmDeleteCredential, cmDeleteParams(other_hash, foreign_id)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "the credential that does belong to the bound rp.id is deleted");
  CHECK_EQ(usedCredentialSlots(), size_t(3), "and the store is one record smaller");

  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermCm, nullptr), u2f::ctap2::kOk,
           "unscoped again for the rest");
  reply = cm(cmRequest(kCmDeleteCredential, cmDeleteParams(kRpIdHash, first_id)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "deleteCredential answers with nothing but 0x00");
  reply = cm(cmRequest(kCmGetCredsMetadata, {}));
  CHECK(uintMemberIs(reply, 0x01, 2) && uintMemberIs(reply, 0x02, 46),
        "and both counts moved with the record");
  reply = cm(cmRequest(kCmDeleteCredential, cmDeleteParams(kRpIdHash, first_id)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNoCredentials, "deleting it a second time finds nothing");
  {
    std::vector<uint8_t> nobody(96, 0x5a);
    reply = cm(cmRequest(kCmDeleteCredential, cmDeleteParams(nullptr, nobody)));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNoCredentials,
             "and neither does a credential id this token never issued");
    reply = cm(cmRequest(kCmDeleteCredential, cmDeleteParams(other_hash, third_id)));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNoCredentials,
             "rpIDHash is honoured when a platform sends it: the same id under another rp.id is not "
             "the credential the request means");
  }

  // --- the state a GetNext continues, §6.5.4 ---
  reply = cm(cmRequest(kCmEnumerateCredentialsGetNext, {}, false, -1));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed,
           "a GetNext with no enumeration in progress is NOT_ALLOWED - it is not nothing to list, it "
           "is a continuation nobody started");
  reply = cm(cmRequest(kCmEnumerateRPsGetNext, {}, false, -1));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed, "the two lists do not continue each other");

  reply = cm(cmRequest(kCmEnumerateRPsBegin, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "an enumeration to let run out");
  // Longer than the 30 s §6.5.4 lets an authenticator assume between the two halves of a stateful
  // command. It outlives the HID channel too, so the continuation goes out on a fresh one: what is
  // under test is the enumeration's state, not the channel that carries it.
  fake::tickMs(30001);
  const uint32_t cid2 = openChannel(0xE5);
  reply = sendCbor(cid2, prependCommand(u2f::ctap2::kCredentialManagement,
                                        cmRequest(kCmEnumerateRPsGetNext, {}, false, -1).b));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed,
           "and NOT_ALLOWED once the window has closed");

  reply = sendCbor(cid2, prependCommand(u2f::ctap2::kCredentialManagement,
                                        cmRequest(kCmEnumerateRPsBegin, {}).b));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a second enumeration, on the new channel");
  CHECK_EQ(scopedTokenAttempt(cid2, "1234", u2f::pin::kPermCm, nullptr), u2f::ctap2::kOk,
           "and now the token that authorized it is replaced - a PIN change or a fresh getPinToken, "
           "either of which invalidates every token before it");
  reply = sendCbor(cid2, prependCommand(u2f::ctap2::kCredentialManagement,
                                        cmRequest(kCmEnumerateRPsGetNext, {}, false, -1).b));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed,
           "§6.5.4's MUST: the state goes with the token, because what is left would be a list of "
           "credentials nobody authorized reading");

  // A store that was upgraded rather than filled: a record with no rp.id sitting in a LOWER slot than
  // the records that have one. This is what a re-flashed key looks like with its records still in
  // NVS, and on 2026-11-18 the bench answered enumerateRPsBegin with no rp member at all for exactly
  // this state - the name was taken from the first slot found, and the first slot found was the old
  // record. Every record of one relying party carries the same rp.id, so a later record can only add
  // having one, and it has to be allowed to.
  {
    u2f::keystore::Credential older{};
    memcpy(older.rp_id_hash, kRpIdHash, 32);
    memset(older.cred_id, 0x22, sizeof(older.cred_id));
    older.user_id[0] = 0x66;
    older.user_id_len = 1;
    older.rp_id_len = 0;
    older.cred_protect = u2f::keystore::kCredProtectOptional;
    CHECK(u2f::keystore::store_credential(0, older),
          "an example.com record with no rp.id, in slot 0, ahead of the named ones");
    reply = sendCbor(cid2, prependCommand(u2f::ctap2::kCredentialManagement,
                                          cmRequest(kCmEnumerateRPsBegin, {}).b));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "and the relying party is still listed");
    CHECK(entityIs(reply, 0x03, kRpId),
          "with the name from the record that has one, not from the oldest record");
  }

  // --- a record from before rp.id was stored ---
  {
    const uint8_t legacy_hash[32] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
                                     0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x01, 0x12, 0x23, 0x34,
                                     0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde,
                                     0xef, 0xf0};
    u2f::keystore::Credential legacy{};
    memcpy(legacy.rp_id_hash, legacy_hash, 32);
    memset(legacy.cred_id, 0x33, sizeof(legacy.cred_id));
    legacy.user_id[0] = 0x77;
    legacy.user_id_len = 1;
    legacy.rp_id_len = 0;  // exactly what a blob written before 2026-11-18 decodes to
    // Level 1 rather than zero: an older blob has no policy byte, and decode_credential() reads that
    // absence as §12.1's default. The fake store copies structs, so it would accept 0 - the board
    // would not, and this record is here to be the state a re-flashed board really has.
    legacy.cred_protect = u2f::keystore::kCredProtectOptional;
    CHECK(u2f::keystore::store_credential(3, legacy), "a record with no stored rp.id");
    reply = sendCbor(cid2, prependCommand(u2f::ctap2::kCredentialManagement,
                                          cmRequest(kCmEnumerateRPsBegin, {}).b));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "is still enumerated");
    CHECK(uintMemberIs(reply, 0x05, 2), "as its own relying party");
    reply = sendCbor(cid2, prependCommand(u2f::ctap2::kCredentialManagement,
                                          cmRequest(kCmEnumerateRPsGetNext, {}, false, -1).b));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "and reached by the continuation");
    CHECK(!hasMember(reply, 0x03),
          "without an rp entity rather than one with an empty id: §6.8.3 asks for the id with SHOULD, "
          "and a name that is not one would be worse than no name");
    CHECK(bytesMemberIs(reply, 0x04, legacy_hash, 32),
          "with the hash, which §6.8.7 says is the half that MUST be there");
    reply = sendCbor(cid2, prependCommand(u2f::ctap2::kCredentialManagement,
                                          cmRequest(kCmEnumerateCredentialsBegin,
                                                    cmParams(legacy_hash, 32))
                                              .b));
    CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidCredential,
             "and its credential cannot be listed: the handle does not unwrap, so there is no public "
             "key to hand over - reported the way GetAssertion reports the same thing");
  }

  fake_keystore::reset();
}

namespace {

// One option out of GetInfo's options map (0x04), by name. The GetInfo case walks the whole map and
// asserts the order the entries arrive in; here the only question is what one option says after a
// command that changes state, and re-deriving it from the ordered walk would turn an unrelated
// ordering change into an apparent reset bug.
bool optionBool(const std::vector<uint8_t>& reply, const char* name, bool* value) {
  bool found = false;
  CborReader r = member(reply, 0x04, &found);
  if (!found) return false;
  uint64_t entries = 0;
  if (!r.head(5, &entries)) return false;
  for (uint64_t i = 0; i < entries; ++i) {
    const uint8_t* b = nullptr;
    size_t l = 0;
    if (!r.stringOf(3, &b, &l)) return false;
    const size_t want = strlen(name);
    const bool hit = l == want && memcmp(b, name, want) == 0;
    bool v = false;
    if (!r.boolean(&v)) return false;
    if (hit) {
      *value = v;
      return true;
    }
  }
  return false;
}

}  // namespace

// §6.6. Last in main() for the plain reason: it empties the credential store and the PIN record, and
// no other case should be left running against the device afterwards.
static void test_ctap2_reset() {
  begin("CTAP2 authenticatorReset");
  fake::reset();
  fake_keystore::reset();
  // The §6.6 window runs from power-up, and the clock here is whatever the previous cases left
  // behind - over a million milliseconds by now. So the channel is opened first and the clock is put
  // back afterwards: channel_live() compares with the wrap-safe signed idiom, which means a clock
  // that moved backwards makes every channel the suite ever allocated look live again, and an INIT
  // issued after it would find the table full and answer ERR_INVALID_CID. No INIT happens below, and
  // the late-window check at the end refreshes this channel rather than opening a second one.
  const uint32_t cid = openChannel(0xEA);
  CHECK(cid != 0, "channel for the reset cases");
  // 8 s of uptime: inside the window, and far enough from its edge that the one refused presence
  // gate below (1 s in this build, see run_host_tests.sh) still leaves the reset inside it.
  fake::setTimeMs(8000);
  u2f::presence::set_source(&fakePresenceSource);
  u2f::transport::setCborHandler(&u2f::ctap2::handle_cbor);
  CHECK(u2f::pin::initialize(), "power-up state");
  setPinOverWire(cid, "1234");

  // One discoverable record and one server-side credential. The second is the one no list can find -
  // nothing on the device points at it - so the only way to see that it was invalidated is to hand
  // the handle back and watch the unwrap fail.
  g_presence_asserted = true;
  const std::vector<uint8_t> rk = optionsMap("rk", true);
  const uint8_t uid[3] = {0x01, 0x02, 0x03};
  std::vector<uint8_t> reply =
      sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                   makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid,
                                                sizeof(uid))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "a discoverable credential to erase");
  reply = sendCbor(cid,
                   prependCommand(u2f::ctap2::kMakeCredential, makeCredBody(-7, nullptr, 0, {}, 1)));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "and a server-side one");
  const std::vector<uint8_t> server_id = credIdFromReply(reply);
  g_presence_asserted = false;
  CHECK_EQ(usedCredentialSlots(), size_t(1), "one record in the store, as expected");

  // A token and the MAC for one 0x0A request, both taken now and replayed after the reset. They have
  // to be taken before the burn-in below, because ClientPIN is refused once the retries run out.
  CHECK_EQ(scopedTokenAttempt(cid, "1234", u2f::pin::kPermCm, nullptr), u2f::ctap2::kOk,
           "a cm token issued while the PIN still works");
  const Req stale = cmRequest(kCmGetCredsMetadata, {});

  // --- what the command answers before it erases anything ---

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kReset, {0xa0}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrInvalidParameter,
           "0x07 takes no parameters, so a body is refused rather than quietly ignored");

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kReset, {}));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrUserActionTimeout,
           "with nobody on the pad, §6.6's evidence of user interaction is missing");
  CHECK_EQ(usedCredentialSlots(), size_t(1), "and a gate that refused erased nothing");
  {
    u2f::pin::Stored rec{};
    CHECK(u2f::pin::load(&rec), "the PIN record survived it too");
  }
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(server_id.data(), server_id.size(), {})));
  g_presence_asserted = false;
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk,
           "and the server-side handle still unwraps, so the device keys are still the ones that "
           "minted it");

  // Run the stored retry counter to zero: §6.5.2.2 disables ClientPIN there "until the authenticator
  // is reset", and this command is the only thing that lifts it. The streak is cleared with
  // clearMismatches() rather than the full initialize() the ClientPIN case uses, because initialize()
  // would hand out a new token and the one above has to stay the current one until the reset.
  uint8_t last = 0;
  for (int i = 0; i < 12; i++) {
    last = pinTokenAttempt(cid, "nope-nope");
    if (last == u2f::ctap2::kErrPinBlocked) break;
    u2f::pin::clearMismatches();
  }
  CHECK_EQ(last, u2f::ctap2::kErrPinBlocked, "the stored counter reached zero");
  u2f::pin::noteMismatch();
  u2f::pin::noteMismatch();
  u2f::pin::noteMismatch();
  CHECK(u2f::pin::authBlocked(), "and the three-mismatch streak is at the block too");

  // --- the reset ---

  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kReset, {}));
  g_presence_asserted = false;
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "0x07 on a touched pad resets the device");

  CHECK_EQ(usedCredentialSlots(), size_t(0), "every discoverable credential is gone (§6.6)");
  {
    u2f::pin::Stored rec{};
    CHECK(!u2f::pin::load(&rec),
          "the PIN record is gone with them, which is what lifts PIN_BLOCKED - §6.5.2.2 names this "
          "command as the only way out, and a power cycle is not it");
  }
  CHECK(!u2f::pin::authBlocked(),
        "and the mismatch streak went with it, since §6.5.5.6 has a power cycle clear that one");
  {
    const std::vector<uint8_t> retries = pinRetriesReply(cid);
    CHECK(retries.size() == 6u && retries[3] == u2f::pin::kMaxRetries,
          "getPINRetries is back at the maximum");
  }
  bool opt = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetInfo, {}));
  CHECK(optionBool(reply, "clientPin", &opt) && !opt,
        "clientPin is false again: §6.4 makes it report a PIN that exists, not one that could be set");

  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(server_id.data(), server_id.size(), {})));
  g_presence_asserted = false;
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNoCredentials,
           "the handle minted before the reset is no longer ours: §6.6 invalidates credentials "
           "created over CTAP1/U2F too, and those are wrapped handles with no record to delete, so "
           "what the reset destroyed is the wrap key - and, as the GetAssertion cases already "
           "assert, an unusable handle answers the same as no credentials at all rather than "
           "admitting it once was");

  reply = sendCbor(cid, prependCommand(u2f::ctap2::kCredentialManagement, stale.b));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrPinAuthInvalid,
           "and a MAC made with the pre-reset token does not verify against the new one");

  // The device has to work afterwards, not merely be empty: register again, assert, and read the
  // counter back. Starting the counter over is safe here and only here - see src/counter.h.
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kMakeCredential,
                                       makeCredBody(-7, nullptr, 0, rk, 1, PinParams(), uid,
                                                    sizeof(uid))));
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kOk, "registration works again after the reset");
  const std::vector<uint8_t> fresh_id = credIdFromReply(reply);
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kGetAssertion,
                                       getAssertionBody(fresh_id.data(), fresh_id.size(), {})));
  g_presence_asserted = false;
  const AssertionReply a = parseAssertion(reply);
  CHECK(a.parsed, "and the new credential asserts");
  CHECK_EQ(assertionCounter(a.authdata), 1u,
           "with the signature counter starting over, as the store it came from did");

  // --- the 10-second window ---
  //
  // A cheap command first, to put this channel's idle deadline at the current time, and then a step
  // that lands one millisecond past the window. The gap is therefore what the tick computes rather
  // than a constant that has to stay under the 3 s idle window of the second build, and the answer
  // below cannot be a dead channel. The pad is held high on purpose: if the window check ever moved
  // behind the gate, the touch would be granted and the status byte would say so.
  sendCbor(cid, prependCommand(u2f::ctap2::kGetInfo, {}));
  fake::tickMs(10001u - fake::nowMs());
  g_presence_asserted = true;
  reply = sendCbor(cid, prependCommand(u2f::ctap2::kReset, {}));
  g_presence_asserted = false;
  CHECK_EQ(cborStatus(reply), u2f::ctap2::kErrNotAllowed,
           "ten seconds after power-up the request is refused with NOT_ALLOWED, whatever the pad "
           "says, because this authenticator has no display");
  CHECK_EQ(usedCredentialSlots(), size_t(1), "and the refusal erased nothing");

  fake_keystore::reset();
}

int main() {
  printf("U2FHID host tests - transport + APDU + U2F commands (U2F_CHANNEL_IDLE_MS=%u)\n",
         (unsigned)U2F_CHANNEL_IDLE_MS);

  // First, because it needs a channel table nobody has touched yet - see the note in it.
  test_clock_wrap();
  test_init();
  test_broadcast_and_unknown_cid();
  test_ping_framing();
  test_sequence_and_busy();
  test_sync_abort();
  test_rx_timeout();
  test_wink();
  test_msg_without_backend();
  test_channel_lifetime();
  test_apdu_parse();
  test_apdu_response_framing();
  test_send_pacing();

  // Last, because installing the real command layer replaces the stub handler the APDU cases
  // above run against.
  test_u2f_register();
  test_u2f_authenticate();

  // CTAP2. The writer test touches no transport state; the GetInfo test installs the CBOR handler,
  // which is why test_init() asserts the absence of the capability bit before it runs.
  test_cbor_writer();
  test_cbor_reader();
  // The credential store before the commands that will use it: it needs no transport, and it resets
  // the fake keystore on the way out, which is the state GetInfo's clientPin check expects.
  test_keystore_credentials();
  test_keystore_record();
  test_device_keys();
  test_ctap2_get_info();
  test_keepalive_and_cancel();
  // MakeCredential before GetAssertion: the assertion cases sign with the credential the
  // registration case minted, which is also what proves the two commands share one handle format.
  test_ctap2_make_credential();
  test_ctap2_get_assertion();
  // After both, because it fills the fake keystore with resident records of its own and resets it on
  // the way out; the two cases above share one minted credential through globals and must not see it.
  test_ctap2_resident_credentials();
  // And after that one, for the same reason in reverse: asserting a resident credential needs the
  // store filled, mints its own three accounts, and resets the store on the way out.
  test_ctap2_resident_assertions();

  // The PIN protocol's crypto half, after the CTAP2 command tests because it is the layer those
  // commands will call once authenticatorClientPIN exists.
  test_pin_protocol();

  // Immediately after it, for the same reason and against the same key agreement code: §6.5.7's four
  // overridden primitives. Nothing on the wire picks protocol two yet, so this is the layer test.
  test_pin_protocol_two();

  // And the command layer over it, last: it owns the PIN state for its whole run, including
  // running the retry counter to zero.
  test_ctap2_client_pin();

  // Right after it, on the same command and the same PIN state it leaves: the same subcommands asked
  // over PIN protocol two. It brings its own PIN and resets the store on the way out.
  test_ctap2_client_pin_protocol_two();

  // After both halves exist: one ceremony that walks setPIN -> getPinToken -> MakeCredential ->
  // GetAssertion with hmac-secret, all of it over protocol two, then the same credential signed with
  // a protocol-one token. It brings its own PIN and resets the store on the way out.
  test_ctap2_pin_two_end_to_end();

  // After ClientPIN, because it needs a PIN and a token, and it brings its own of both.
  test_ctap2_pin_uv_auth_param();

  // Next to the PIN cases because user verification is what switches the policy off, so the case
  // needs a real token to prove the negative half. It mints its own two accounts and resets the
  // store on the way out.
  test_ctap2_credential_protection();

  // Right after it: that one rewrites stored levels to test the enforcement, this one asks over the
  // wire and checks that what got stored is what was asked for. Together they are the two halves of
  // §12.1 - the promise and the keeping of it.
  test_ctap2_cred_protect_request();

  // After the request cases and before the permission ones: this needs a credential of its own to
  // ask about, and it is the retrieval half of the extension whose registration half the case above
  // just covered.
  test_ctap2_hmac_secret();

  // Last as well, for the same reason and with its own PIN: this one owns the permission state and
  // runs the PIN record through setPIN rather than pin::store.
  test_ctap2_pin_permissions();

  // After both, because it needs a PIN, a token and a store full of credentials minted through the
  // PIN-protected path, and it brings all three of its own.
  test_ctap2_credential_management();

  // Last, and not by preference: authenticatorReset empties the credential store, the PIN record and
  // the device keys, so no case after it would have a device to run against. It sets the clock back
  // into the §6.6 window rather than waiting for one, which is the one place in the suite that does.
  test_ctap2_reset();

  printf("%d checks, %d failed\n", checks, failures);
  return failures == 0 ? 0 : 1;
}