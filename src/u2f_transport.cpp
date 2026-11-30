// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "u2f_transport.h"

#include <Arduino.h>
#include <string.h>

#include "u2f_backend.h"

// Framing and arbitration follow FIDO U2F HID 1.2 sections 2.4 (packet structure),
// 2.5.1-2.5.4 (busy states, transaction timeout, SYNC abort, sequencing) and 4.1-4.2
// (INIT/PING/MSG/ERROR, WINK). Where the spec leaves a choice to the vendor, the choice
// made here is written down at the line that makes it.

#ifndef U2F_DEBUG
// Set with build_flags = -DU2F_DEBUG=1; the frames are printed on the Serial console,
// which means the env has to have a console to print on (ARDUINO_USB_CDC_ON_BOOT=0 puts
// Serial on UART0, not on the native USB port the FIDO interface owns).
#define U2F_DEBUG 0
#endif

#if U2F_DEBUG
#define U2F_LOG(...) Serial.println(__VA_ARGS__)
#define U2F_LOG_HEX(label, value)                \
  do {                                           \
    Serial.print(F(label));                      \
    Serial.println((unsigned long)(value), HEX); \
  } while (0)
#else
#define U2F_LOG(...)
#define U2F_LOG_HEX(label, value) \
  do {                            \
  } while (0)
#endif

namespace u2f {
namespace transport {
namespace {

// Eight live channels. The spec leaves both the count and the allocation algorithm to the
// vendor. Eight because four was tight enough in practice that a busy desktop ran the key out
// of channels: slots here are cheap, an exhausted table is not.
constexpr uint8_t kNumChannels = 8;

// The reassembly cap lives in include/u2f_transport.h, where the APDU layer and the host
// tests can see it; the reasoning for the value is in that header.
static_assert(kRxMax >= 392, "must admit the largest spec-valid U2F request");
static_assert(kRxMax <= u2fhid::kMaxSpecMessage, "cannot exceed the spec ceiling");

// How long a partial message may sit waiting for its next continuation packet. Spec 2.5.2
// requires backing a stalled transaction out but sets no number; 500 ms is what real U2F
// hosts stay inside of, since they send a message's packets back to back at the 1 ms poll
// interval.
constexpr uint32_t kRxTimeoutMs = 500;

// How long a channel may go without a command before it stops existing. U2F HID has no
// command that releases a channel, and the spec leaves the channel's lifetime to the vendor
// ("a unique 32-bit channel identifier ... used by the requesting application during its
// lifetime", 2.3), so without an expiry a device with kNumChannels slots stops handing out
// channels for good after that many clients have come and gone - measured 2026-11-10,
// where four test runs had allocated four channels and every later INIT came
// back ERR_OTHER until the board was re-plugged. A client whose channel expired gets
// ERR_INVALID_CID, which is what makes it re-run INIT - normal client behaviour. One minute
// is long for a real browser session and short enough that the table cannot stay jammed.
// Overridable so the expiry can be verified on real hardware in seconds instead of a
// minute: build_flags = -DU2F_CHANNEL_IDLE_MS=3000. The shipping value stays
// 60000; a test build is not what gets flashed as a release.
//
// The expiry itself is exercised by the host suite (it runs twice, once at 3000 ms); the
// failure mode it prevents is a property of the protocol, not of a platform.
#ifndef U2F_CHANNEL_IDLE_MS
#define U2F_CHANNEL_IDLE_MS 60000
#endif
constexpr uint32_t kChannelIdleMs = U2F_CHANNEL_IDLE_MS;

// WINK: blink an on-board led so the key can be picked out of a bunch of them. The physical
// output is backend::winkLed(), which does nothing here yet - which is exactly
// why kSupportsWink is false (include/u2f_transport.h).
constexpr uint32_t kWinkMs = 1200;
constexpr uint32_t kWinkHalfPeriodMs = 150;

// Device version numbers in U2FHID_INIT_RESP; the spec says their meaning is vendor
// defined, so they are just this firmware's version.
constexpr uint8_t kDeviceMajor = 0;
constexpr uint8_t kDeviceMinor = 1;
constexpr uint8_t kDeviceBuild = 0;

struct Channel {
  uint32_t cid;  // kCidReserved (0) marks a free slot
  // Last INIT nonce for this channel, so a host that re-sends the same INIT after losing
  // our reply gets its old channel back instead of a second one.
  uint8_t nonce[u2fhid::kInitNonceSize];
  // Stamped on every command the channel gets served. See kChannelIdleMs.
  uint32_t last_ms;
};

Channel channels[kNumChannels];

// Scratch for one 64-byte report, in both directions: a received frame is copied into
// rx_buf before anything is sent, so the two paths never need the buffer at once.
uint8_t frame[u2fhid::kReportSize];

// One message in flight. Spec 2.5.1 makes a transaction atomic and locks the device for
// other channels until it is over, and this firmware finishes a transaction inside one
// call, so a single reassembly buffer with an owning channel id is exactly the state the
// spec describes. rx_cid = kCidReserved means idle.
uint32_t rx_cid = u2fhid::kCidReserved;
uint8_t rx_cmd = 0;
uint16_t rx_total = 0;  // bytes announced by the init frame's BCNT
uint16_t rx_got = 0;
uint8_t rx_next_seq = 0;
uint32_t rx_deadline_ms = 0;
uint8_t rx_buf[kRxMax];

MsgHandler msg_handler = nullptr;
CborHandler cbor_handler = nullptr;

// The transaction a command handler is running right now, and what the host has said about it.
// rx_cid is already released by the time a handler runs (the message is complete), so the handler
// needs its own record of which channel owns the device: that is what KEEPALIVE goes back on, what
// CANCEL has to name to count, and what every other frame gets ERR_CHANNEL_BUSY for.
uint32_t active_cid = u2fhid::kCidReserved;
bool tx_cancelled = false;
uint32_t keepalive_next_ms = 0;

uint32_t wink_until_ms = 0;
uint32_t wink_next_toggle_ms = 0;
bool wink_led_on = false;

// A channel that has not been served for kChannelIdleMs is dead, and dead is the same as
// never allocated: its cid answers ERR_INVALID_CID, which is what tells a still-running
// client to re-run INIT. See kChannelIdleMs for why an expiry is needed at all.
bool channel_live(const Channel& ch, uint32_t now) {
  return ch.cid != u2fhid::kCidReserved && (int32_t)(now - ch.last_ms) < (int32_t)kChannelIdleMs;
}

Channel* find_channel(uint32_t cid) {
  const uint32_t now = millis();
  for (uint8_t i = 0; i < kNumChannels; ++i) {
    if (channels[i].cid == cid && channel_live(channels[i], now)) return &channels[i];
  }
  return nullptr;
}

// Called for every command a channel gets served, so an active client keeps its channel for
// as long as it keeps using it.
void touch_channel(uint32_t cid) {
  const uint32_t now = millis();
  for (uint8_t i = 0; i < kNumChannels; ++i) {
    if (channels[i].cid == cid) channels[i].last_ms = now;
  }
}

// Rotating channel id. Uniqueness only has to hold among live channels (spec 2.3), and a
// reboot drops them all, so a timer-seeded LCG is enough for what a cid is: an index a
// client addresses itself by, not a secret. Expired slots are avoided too, not because
// their id has to stay reserved but because the slot is still in the table holding that
// value, and two slots with one cid would make find_channel answer for the wrong one.
//
// Deliberately not esp_random(), which this chip has in hardware: nothing here needs a
// guessable-resistant id, and keeping the transport free of ESP headers is what lets it be
// tested on a host (include/u2f_backend.h). Where randomness is a security property - key
// generation and the AES wrapping key in M3 - esp_random() is the source to use, and that
// is a separate decision with its own review.
uint32_t next_cid() {
  static uint32_t state = 0;
  if (state == 0) state = micros() | 1u;
  do {
    state = state * 1664525UL + 1013904223UL;
  } while (state == u2fhid::kCidReserved || state == u2fhid::kCidBroadcast || find_channel(state));
  return state;
}

bool write_frame() { return backend::writeFrame(frame); }

uint16_t read_from_ram(void* ctx, uint16_t offset, uint8_t* dst, uint16_t want) {
  memcpy(dst, static_cast<const uint8_t*>(ctx) + offset, want);
  return want;
}

void rx_release() {
  rx_cid = u2fhid::kCidReserved;
  rx_got = 0;
  rx_total = 0;
  rx_next_seq = 0;
}

void start_wink() {
  const uint32_t now = millis();
  wink_until_ms = now + kWinkMs;
  wink_next_toggle_ms = now;
  wink_led_on = false;
}

void run_wink() {
  if (wink_until_ms == 0) return;
  const uint32_t now = millis();
  if ((int32_t)(now - wink_until_ms) >= 0) {
    wink_until_ms = 0;
    backend::winkLed(false);
    return;
  }
  if ((int32_t)(now - wink_next_toggle_ms) >= 0) {
    wink_next_toggle_ms = now + kWinkHalfPeriodMs;
    wink_led_on = !wink_led_on;
    backend::winkLed(wink_led_on);
  }
}

// U2FHID_INIT_RESP is 17 bytes, so it always fits in one init frame; build it in place
// instead of going through send(), which would reuse `frame`.
void reply_init(uint32_t tx_cid, uint32_t new_cid, const uint8_t* nonce) {
  memset(frame, 0, sizeof(frame));
  memcpy(frame + 7, nonce, u2fhid::kInitNonceSize);
  u2fhid::write_be32(frame + 7 + u2fhid::kInitNonceSize, new_cid);
  frame[19] = u2fhid::kInterfaceVersion;
  frame[20] = kDeviceMajor;
  frame[21] = kDeviceMinor;
  frame[22] = kDeviceBuild;
  // Capability flags, CTAP 2.1 §11.2.9.1.3: WINK 0x01, CBOR 0x04, NMSG 0x08, everything else
  // reserved and required to be zero. Both bits here follow what this build can actually do -
  // kSupportsWink is false on this board (the only led is the undriven WS2812), and CBOR is set
  // exactly when a CTAPHID_CBOR handler is installed, which is what makes the claim in INIT and
  // the behaviour of the command impossible to separate. A device that advertised CBOR without a
  // handler would tell a host to speak a language that answers ERR_INVALID_CMD.
  //
  // This byte is why the key was dead to a browser: with caps 0x00 the Windows FIDO driver read
  // the device as U2F-only and refused a CTAP2 request in 5 ms, before any user-presence wait
  // (the project journal, measured 2026-11-17).
  frame[23] = advertised_caps();
  u2fhid::write_be32(frame, tx_cid);
  frame[4] = u2fhid::kCmdInit;
  frame[5] = 0;
  frame[6] = u2fhid::kInitRespSize;
  backend::writeFrame(frame);
}

void handle_init(uint32_t cid, const uint8_t* payload, uint16_t len) {
  if (len != u2fhid::kInitNonceSize) {
    sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidLen);
    return;
  }

  // INIT on an established channel is a channel sync, not an allocation request (spec
  // 4.1.2): answer with that same channel and refresh the stored nonce, which is what
  // makes a repeated INIT idempotent for a host that lost the first reply.
  if (cid != u2fhid::kCidBroadcast) {
    Channel* ch = find_channel(cid);
    if (ch == nullptr) {
      sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidCid);
      return;
    }
    memcpy(ch->nonce, payload, u2fhid::kInitNonceSize);
    ch->last_ms = millis();
    reply_init(cid, cid, payload);
    return;
  }

  const uint32_t now = millis();

  // A repeated broadcast INIT with a nonce we already served is the same client that lost
  // our reply, so it gets its channel back rather than a second one. Expired channels are
  // not offered back: that client is gone, and handing out a dead cid would only delay its
  // re-allocation.
  for (uint8_t i = 0; i < kNumChannels; ++i) {
    if (channel_live(channels[i], now) &&
        memcmp(channels[i].nonce, payload, u2fhid::kInitNonceSize) == 0) {
      channels[i].last_ms = now;
      reply_init(u2fhid::kCidBroadcast, channels[i].cid, payload);
      return;
    }
  }

  Channel* slot = nullptr;
  for (uint8_t i = 0; i < kNumChannels; ++i) {
    if (channels[i].cid == u2fhid::kCidReserved) {
      slot = &channels[i];
      break;
    }
  }
  if (slot == nullptr) {
    // Nothing free: take over the least recently used slot, but only if it is already dead.
    // Stealing a channel that is being served within kChannelIdleMs would break a live
    // client to satisfy a new one, and several live clients on one key is a real (if busy)
    // situation.
    for (uint8_t i = 0; i < kNumChannels; ++i) {
      if (channel_live(channels[i], now)) continue;
      if (slot == nullptr || (int32_t)(channels[i].last_ms - slot->last_ms) < 0) {
        slot = &channels[i];
      }
    }
  }
  if (slot == nullptr) {
    // The U2F HID error list has no "no channel available" code (that one only exists in
    // CTAP), so ERR_OTHER is the honest answer, and every slot really is busy.
    sendError(u2fhid::kCidBroadcast, (uint8_t)u2fhid::Error::kErrOther);
    return;
  }

  slot->cid = next_cid();
  slot->last_ms = now;
  memcpy(slot->nonce, payload, u2fhid::kInitNonceSize);
  U2F_LOG_HEX("u2f init: new cid ", slot->cid);
  reply_init(u2fhid::kCidBroadcast, slot->cid, payload);
}

void dispatch_command(uint32_t cid, uint8_t cmd, const uint8_t* payload, uint16_t len) {
  switch (cmd) {
    case u2fhid::kCmdInit:
      handle_init(cid, payload, len);
      return;

    case u2fhid::kCmdPing:
      send(cid, u2fhid::kCmdPing, payload, len);
      return;

    case u2fhid::kCmdSync:
      // Spec 2.5.3: a SYNC on the active channel aborts that transaction. The pending
      // message was already released before dispatch is called, and a SYNC on any other
      // channel is just an echo, so both cases are covered here.
      send(cid, u2fhid::kCmdSync, payload, len);
      return;

    case u2fhid::kCmdWink:
      if (!kSupportsWink) {
        sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidCmd);
        return;
      }
      if (len != 0) {
        sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidLen);
        return;
      }
      // The reply goes out first so the host is not kept waiting for a blink, and the
      // blink then runs from service() while the loop keeps polling USB. That ordering is
      // the part worth keeping even while winkLed() is a no-op: it is what stops a blink
      // from becoming a stall.
      start_wink();
      send(cid, u2fhid::kCmdWink, nullptr, 0);
      return;

    case u2fhid::kCmdMsg:
      if (msg_handler != nullptr) {
        // Runs with the transaction still ours. Until M3 installs a handler, MSG is not a
        // command this device implements, which the spec wants reported as
        // ERR_INVALID_CMD rather than silently ignored.
        msg_handler(cid, payload, len);
      } else {
        sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidCmd);
      }
      return;

    case u2fhid::kCmdCbor:
      // §11.2.9.1.2. ERR_INVALID_CMD when no CTAP2 layer is compiled in, which is also what makes
      // caps honest: the same condition decides both.
      if (cbor_handler != nullptr) {
        cbor_handler(cid, payload, len);
      } else {
        sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidCmd);
      }
      return;

    default:
      sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidCmd);
      return;
  }
}

// One served command, from the moment its message is complete to the moment its reply is out.
void dispatch(uint32_t cid, uint8_t cmd, const uint8_t* payload, uint16_t len) {
  // Any served command keeps the channel alive (kChannelIdleMs), so a client that is
  // actively using the key cannot lose its channel underneath it.
  touch_channel(cid);

  // Marked before the handler runs, and with the keepalive clock already expired, so the first
  // pump sends KEEPALIVE immediately rather than 100 ms into a wait. Nothing nests here:
  // handle_init_frame answers ERR_CHANNEL_BUSY for every frame while this is set, except the
  // CANCEL that clears it.
  active_cid = cid;
  tx_cancelled = false;
  keepalive_next_ms = millis();

  dispatch_command(cid, cmd, payload, len);

  active_cid = u2fhid::kCidReserved;
}

void handle_init_frame(uint32_t cid, uint8_t cmd, uint16_t bcnt) {
  if (cmd == u2fhid::kCmdCancel) {
    // §11.2.9.1.5: "transaction semantics do not apply" and "the authenticator MUST NOT reply to
    // the CTAPHID_CANCEL message itself", and one received while nothing is in flight or on a
    // non-active CID "SHALL be ignored". So: set the flag the running handler polls, and return
    // without any reply at all - not even an error.
    if (cid == active_cid) tx_cancelled = true;
    return;
  }

  if (active_cid != u2fhid::kCidReserved) {
    // §11.2.5.1: while a command is being processed the device is locked to that transaction, and
    // another channel gets ERR_CHANNEL_BUSY. This guard is also what makes
    // pump_active_transaction() safe to call from inside a handler: without it a frame arriving
    // during a 10 s presence wait would be dispatched as a second transaction inside the first,
    // reusing the one rx_buf and the one `frame`.
    sendError(cid, (uint8_t)u2fhid::Error::kErrChannelBusy);
    return;
  }

  if (cmd == u2fhid::kCmdSync && cid == rx_cid) {
    // Spec 2.5.3: a SYNC carrying the active channel's id aborts that transaction and
    // flushes what was buffered. Dropping the pending message here and then falling through
    // to the ordinary path is what makes the echo come out of rx_buf like any other
    // message, instead of from `frame`, which send() also stages through.
    U2F_LOG("u2f sync: abort transaction");
    rx_release();
  } else if (rx_cid != u2fhid::kCidReserved) {
    if (cid == rx_cid) {
      // An init frame where a continuation was due: the host lost track of the sequence,
      // so drop the partial message and tell it (spec 2.5.4).
      sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidSeq);
      rx_release();
    } else {
      sendError(cid, (uint8_t)u2fhid::Error::kErrChannelBusy);
    }
    return;
  }

  if (cid == u2fhid::kCidBroadcast && cmd != u2fhid::kCmdInit) {
    // Only INIT may be addressed to the broadcast channel; the error goes back on the
    // broadcast cid because we have no other one to answer on.
    sendError(u2fhid::kCidBroadcast, (uint8_t)u2fhid::Error::kErrInvalidCid);
    return;
  }

  if (cmd != u2fhid::kCmdInit && find_channel(cid) == nullptr) {
    sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidCid);
    return;
  }

  if (bcnt > kRxMax) {
    sendError(cid, (uint8_t)u2fhid::Error::kErrInvalidLen);
    return;
  }

  const uint16_t first = bcnt < u2fhid::kInitPayload ? bcnt : u2fhid::kInitPayload;
  memcpy(rx_buf, frame + 7, first);
  rx_cid = cid;
  rx_cmd = cmd;
  rx_total = bcnt;
  rx_got = first;
  rx_next_seq = 0;
  rx_deadline_ms = millis() + kRxTimeoutMs;

  if (rx_got < rx_total) return;  // continuation packets still to come

  const uint32_t done_cid = rx_cid;
  const uint8_t done_cmd = rx_cmd;
  const uint16_t done_len = rx_got;
  rx_release();
  dispatch(done_cid, done_cmd, rx_buf, done_len);
}

void handle_cont_frame(uint32_t cid, uint8_t seq) {
  if (rx_cid == u2fhid::kCidReserved) {
    // Spec 2.5.4: continuation packets with no preceding init packet are ignored, not
    // answered - replying here would confuse a host that is only cleaning up.
    return;
  }
  if (cid != rx_cid) {
    return;  // a stray packet for a channel we do not have
  }
  // The caller routed on the type bit, so bit 7 is clear here and seq is 0..127.
  if (seq != rx_next_seq) {
    sendError(rx_cid, (uint8_t)u2fhid::Error::kErrInvalidSeq);
    rx_release();
    return;
  }
  if (rx_total <= rx_got) {
    return;  // already complete; cannot happen while sequences are in order
  }

  const uint16_t want = rx_total - rx_got;
  const uint16_t n = want < u2fhid::kContPayload ? want : u2fhid::kContPayload;
  memcpy(rx_buf + rx_got, frame + 5, n);
  rx_got += n;
  rx_next_seq++;
  rx_deadline_ms = millis() + kRxTimeoutMs;

  if (rx_got < rx_total) return;

  const uint32_t done_cid = rx_cid;
  const uint8_t done_cmd = rx_cmd;
  const uint16_t done_len = rx_got;
  rx_release();
  dispatch(done_cid, done_cmd, rx_buf, done_len);
}

void service_incoming() {
  // One report per call: the rest wait for the next service(), which
  // keeps one long message from monopolising the loop.
  const int got = backend::readFrame(frame);
  if (got == 0) return;
  if (got < 7) {
    // Shorter than a header: not a U2FHID packet, drop it. Note the one case this cannot
    // recover from: a zero-length OUT report reads as
    // "nothing waiting", so nothing releases that endpoint and it NAKs until the next bus
    // reset. No conforming host sends one; the drop is logged under -DU2F_DEBUG so the case
    // would at least be visible if a host ever did.
    U2F_LOG_HEX("u2f short report dropped: ", got);
    return;
  }

  const uint32_t cid = u2fhid::read_be32(frame);
  if (frame[4] & u2fhid::kTypeInit) {
    const uint16_t bcnt = ((uint16_t)frame[5] << 8) | frame[6];
    U2F_LOG_HEX("u2f rx init cid ", cid);
    U2F_LOG_HEX("u2f rx cmd ", frame[4]);
    U2F_LOG_HEX("u2f rx bcnt ", bcnt);
    handle_init_frame(cid, frame[4], bcnt);
  } else {
    handle_cont_frame(cid, frame[4] & ~u2fhid::kTypeMask);
  }
}

}  // namespace

void service() {
  run_wink();

  if (rx_cid != u2fhid::kCidReserved && (int32_t)(millis() - rx_deadline_ms) >= 0) {
    const uint32_t timed_out_cid = rx_cid;
    rx_release();
    U2F_LOG("u2f rx timeout");
    sendError(timed_out_cid, (uint8_t)u2fhid::Error::kErrMsgTimeout);
  }

  service_incoming();
}

void setMsgHandler(MsgHandler handler) { msg_handler = handler; }

void setCborHandler(CborHandler handler) { cbor_handler = handler; }

uint8_t advertised_caps() {
  uint8_t caps = 0;
  if (kSupportsWink) caps |= u2fhid::kCapWink;
  if (cbor_handler != nullptr) caps |= u2fhid::kCapCbor;
  return caps;
}

bool pump_active_transaction(uint8_t keepalive_status) {
  if (active_cid == u2fhid::kCidReserved) return false;

  const uint32_t now = millis();
  if ((int32_t)(now - keepalive_next_ms) >= 0) {
    keepalive_next_ms = now + kKeepalivePeriodMs;
    const uint8_t status = keepalive_status;
    // A failed KEEPALIVE is not worth reacting to: it is not a response, so the transaction is
    // still open and the next pump will try again. §11.2.9.1.7 says exactly this - a KEEPALIVE
    // "does not constitute a response and does therefore not end an ongoing transaction".
    send(active_cid, u2fhid::kCmdKeepalive, &status, 1);
  }

  // One report per pump, like service(). The guard at the top of handle_init_frame keeps anything
  // other than a CANCEL on this channel from getting further than ERR_CHANNEL_BUSY.
  service_incoming();
  return tx_cancelled;
}

bool sendFrom(uint32_t cid, uint8_t cmd, const TxSource& src) {
  if (src.total > u2fhid::kMaxSpecMessage) return false;

  memset(frame, 0, sizeof(frame));
  const uint16_t first = src.total < u2fhid::kInitPayload ? src.total : u2fhid::kInitPayload;
  if (first) src.read(src.ctx, 0, frame + 7, first);
  u2fhid::write_be32(frame, cid);
  frame[4] = cmd;  // a full command byte, TYPE_INIT bit already set
  frame[5] = (uint8_t)(src.total >> 8);
  frame[6] = (uint8_t)src.total;
  if (!write_frame()) return false;

  uint16_t offset = first;
  for (uint8_t seq = 0; offset < src.total; seq++) {
    if (seq > 127) return false;  // spec's cap on continuation packets
    memset(frame, 0, sizeof(frame));
    const uint16_t rest = src.total - offset;
    const uint16_t n = rest < u2fhid::kContPayload ? rest : u2fhid::kContPayload;
    src.read(src.ctx, offset, frame + 5, n);
    u2fhid::write_be32(frame, cid);
    frame[4] = seq;  // TYPE_CONT is bit 7 clear, and seq <= 127 keeps it clear
    if (!write_frame()) return false;
    offset += n;
  }
  return true;
}

bool send(uint32_t cid, uint8_t cmd, const uint8_t* payload, uint16_t len) {
  const TxSource src = {read_from_ram, (void*)payload, len};
  return sendFrom(cid, cmd, src);
}

void sendError(uint32_t cid, uint8_t code) {
  memset(frame, 0, sizeof(frame));
  frame[7] = code;
  u2fhid::write_be32(frame, cid);
  frame[4] = u2fhid::kCmdError;
  frame[5] = 0;
  frame[6] = 1;  // spec: an error message is one byte long
  backend::writeFrame(frame);
}

}  // namespace transport
}  // namespace u2f
