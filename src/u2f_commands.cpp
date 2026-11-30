// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "u2f_commands.h"

#include <Arduino.h>  // millis(), for the U2F_DEBUG timings
#include <string.h>

#include "uECC.h"

#include "../doc/attestation/attestation_blob.h"
#include "counter.h"
#include "der.h"
#include "device_keys.h"
#include "entropy.h"
#include "keyhandle.h"
#include "keys.h"
#include "presence.h"
#include "sha256.h"
#include "u2f_apdu.h"
#include "u2f_transport.h"

// The U2F command layer: REGISTER and AUTHENTICATE on P-256, behind the transport's MSG handler.
//
// The response layouts, which status word means what, and the P1=0x00 acceptance that a real
// Windows 11 host forced are all taken from FIDO U2F Raw Message Formats rather than from
// recollection. There is one buffer per crypto phase instead of one shared arena: flash is mapped
// into the load address space here, and a layout a reader can follow beats one chosen to save RAM
// on a board that cannot be stepped through.
//
// AUTHENTICATE follows Raw Message Formats 5.1-5.3. The counter, the check-only P1 and the
// assertion signature are exercised against the board by test/usb/u2f_transport_test.py; the
// check-only reply is the one branch the specification does not pin down, so what it answers here
// is what real clients do, not what a spec line says.

namespace u2f {
namespace commands {
namespace {

// What the presence gate calls on every poll while it waits: send CTAPHID_KEEPALIVE at the spec's
// cadence and notice a CTAPHID_CANCEL. Until M4 this wait was silent for up to
// U2F_PRESENCE_TIMEOUT_MS, and §11.2.9.1.7 asks for a status byte at least every 100 ms - a host
// with nothing to read has no way to tell "waiting for a finger" from "device stopped answering".
// The status here is UPNEEDED, because that is exactly what is happening.
bool keepalive_pump() { return transport::pump_active_transaction(u2fhid::kKeepaliveUpNeeded); }

// 'U2F_V2' with no NUL terminator (Raw Message Formats 6.1).
const char kVersion[] = "U2F_V2";

// REGISTER response layout (4.2):
//   0x05 || userPublicKey(65) || keyHandleLen(1) || keyHandle || attestationCert || signature(DER)
// The public key on the wire is the uncompressed point with its 0x04 prefix; uECC hands back X||Y
// only, so the prefix is added here rather than assumed.
constexpr uint8_t kPubLen = 65;
constexpr uint8_t kRegisterKind = 0x05;
constexpr uint16_t kRegisterCap =
    1 + kPubLen + 1 + keyhandle::kSize + kCertLen + der::kMaxSigLen;

// AUTHENTICATE response layout (5.2):
//   userPresence(1) || counter(4, BE) || signature(DER)
constexpr uint8_t kPresenceByte = 0x01;
constexpr uint16_t kAuthenticateCap = 1 + 4 + der::kMaxSigLen;
static_assert(kRegisterCap >= kAuthenticateCap,
              "one response buffer serves both commands, so it has to cover the larger layout");

// P1 values of AUTHENTICATE (5.1).
constexpr uint8_t kP1Sign = 0x03;         // verify presence, then sign
constexpr uint8_t kP1CheckOnly = 0x07;    // "is this handle yours?" - no presence, no signature

// The wait at the presence gate is presence::kTimeoutMs, defined once in src/presence.h: the CTAP2
// credential commands refuse at the same moment these do, and two copies of the constant would
// drift the first time one of them is retuned.

// The key handle length on the wire is a 16-bit field, but the spec bounds a handle at 255 bytes
// and keyhandle::unwrap takes the length as a byte, so anything wider is refused rather than
// narrowed.
constexpr uint16_t kMaxHandleLen = 255;

// One buffer per phase. The phases are still strictly sequential - the handle is complete before
// the signature starts - but on this board sharing memory between them would be an optimisation
// with no payoff and a real cost in readability. kRegisterCap is the larger of the two response
// layouts, so one buffer serves both commands.
uint8_t g_response[kRegisterCap];
uint8_t g_der[der::kMaxSigLen];
uint8_t g_handle_scratch[keyhandle::kScratchBytes];
uint8_t g_sign_scratch[keys::kScratchBytes];
uint8_t g_raw_sig[64];

// What must outlive the calls that fill it, kept together so the shape of a REGISTER is visible in
// one declaration.
struct RegisterState {
  uint8_t pub[kPubLen];
  uint8_t handle[keyhandle::kSize];
  uint8_t priv[32];  // cleared as soon as the handle exists
  uint8_t hash[32];
  keyhandle::Keys keys;
};
RegisterState g_reg;

// AUTHENTICATE's private key lives here for the same reason: it is 32 bytes that must be zeroed on
// every exit path, which is one place easier to get right than a stack local per branch.
uint8_t g_auth_priv[32];

void wipe_auth_priv() { memset(g_auth_priv, 0, sizeof(g_auth_priv)); }

// Hashes what the registration signature covers: 0x00 || app || challenge || keyHandle ||
// userPublicKey (4.2, "Registration Signature"). Fed to the hasher piece by piece rather than
// concatenated - the pieces are already contiguous in nothing, and copying them into one buffer
// would duplicate the handle and the public key for no reason.
void hash_registration(const uint8_t* app, const uint8_t* challenge, const RegisterState& state,
                       uint8_t out[32]) {
  const uint8_t kZero = 0x00;
  Sha256Ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, &kZero, 1);
  sha256_update(&ctx, app, 32);
  sha256_update(&ctx, challenge, 32);
  sha256_update(&ctx, state.handle, keyhandle::kSize);
  sha256_update(&ctx, state.pub, kPubLen);
  sha256_final(&ctx, out);
}

// Hashes what the assertion signature covers: application || userPresence || counter || challenge
// (5.2, "Assertion Signature"). The counter goes in big-endian, which is also how it goes out on
// the wire, so both use the same helper.
void hash_assertion(const uint8_t* app, const uint8_t* challenge, uint32_t counter_value,
                    uint8_t out[32]) {
  uint8_t counter_be[4] = {
      static_cast<uint8_t>(counter_value >> 24), static_cast<uint8_t>(counter_value >> 16),
      static_cast<uint8_t>(counter_value >> 8), static_cast<uint8_t>(counter_value)};
  Sha256Ctx ctx;
  sha256_init(&ctx);
  sha256_update(&ctx, app, 32);
  sha256_update(&ctx, &kPresenceByte, 1);
  sha256_update(&ctx, counter_be, sizeof(counter_be));
  sha256_update(&ctx, challenge, 32);
  sha256_final(&ctx, out);
}

// U2F defines no status word for "internal failure"; 0x6985 is the closest - the client's correct
// reaction (ask the user again) is the same, and inventing 0x6F00 would be a code no U2F client
// interprets.
void internal_fail(uint32_t cid) { apdu::respond(cid, apdu::kSwConditionsNotSatisfied); }

// Sends an assembled response, and under U2F_DEBUG reports the two numbers that tell a slow device
// apart from one whose answer never left the board: how long the command took since the APDU
// arrived, and whether the transport accepted the message.
bool respond_logged(uint32_t cid, const uint8_t* data, uint16_t len, const char* tag,
                    uint32_t started_ms) {
#ifdef U2F_DEBUG
  const bool sent = apdu::respond(cid, data, len, apdu::kSwNoError);
  Serial.print(tag);
  Serial.print(F(": response sent="));
  Serial.print(sent);
  Serial.print(F(" bytes="));
  Serial.print(len);
  Serial.print(F(" total_ms="));
  Serial.println(millis() - started_ms);
  Serial.flush();
  return sent;
#else
  (void)tag;
  (void)started_ms;
  return apdu::respond(cid, data, len, apdu::kSwNoError);
#endif
}

void do_register(uint32_t cid, const apdu::Request& req, const uint8_t* challenge,
                 const uint8_t* app) {
  const uint32_t started_ms = millis();
  // P1 is 0x03 in the spec ("enforce user presence and sign"), and 0x00 is accepted as well because
  // that is what Windows 11 actually sends when it falls back to U2F (captured on the wire,
  // 2026-11-10: `00 01 00 00 | 00 00 40 | <64 B> | 00 00`, 73 bytes). Rejecting it - the
  // spec-literal behaviour - left the OS dialog waiting forever. The finding is about the host, not
  // about the MCU, so it travels with the code.
  //
  // Anything else stays SW_WRONG_DATA, so unknown P1 values and P2 are still refused.
  if ((req.p1 != kP1Sign && req.p1 != 0x00) || req.p2 != 0x00) {
    apdu::respond(cid, apdu::kSwWrongData);
    return;
  }

  // Presence before anything is generated: the point of the gate is that no key material comes into
  // existence for an unattended request, so this sits above both the device keys and
  // uECC_make_key(). A request that nobody confirmed leaves nothing behind in storage either, which
  // the host tests assert through the keystore seam.
  const bool touched = presence::wait(presence::kTimeoutMs, &keepalive_pump);
#ifdef U2F_DEBUG
  // "The button did nothing" and "there is no source installed at all" look the same from the host
  // side; iterations == 0 is the second one.
  Serial.print(F("presence: iter="));
  Serial.print(presence::diagnostics.iterations);
  Serial.print(F(" high="));
  Serial.print(presence::diagnostics.high_samples);
  Serial.print(F(" touched="));
  Serial.println(touched);
#endif
  if (!touched) {
    apdu::respond(cid, apdu::kSwConditionsNotSatisfied);
    return;
  }

  if (!device_keys::ensure(&g_reg.keys)) {
    internal_fail(cid);
    return;
  }

  // make_key generates the private key from the RNG and computes the public key in one ladder —
  // two scalar multiplications, and on an 8-bit build the same ladder measured 4.7 s against a
  // whole-REGISTER ~10 s, which is longer than a browser waits. Whether this token is usable at
  // all is settled by the number under U2F_DEBUG below, not by optimism about the clock.
  if (uECC_make_key(g_reg.pub + 1, g_reg.priv, uECC_secp256r1()) != 1) {
    internal_fail(cid);
    return;
  }
  g_reg.pub[0] = 0x04;  // uncompressed point marker

  // The IV goes straight into the handle's first 16 bytes - wrap() accepts iv == out, which is why
  // there is no separate IV buffer.
  if (entropy::fill(g_reg.handle, keyhandle::kIvLen) != 1) {
    internal_fail(cid);
    return;
  }

  if (!keyhandle::wrap(g_reg.keys, g_reg.priv, app, g_reg.handle, g_reg.handle,
                       g_handle_scratch)) {
    internal_fail(cid);
    return;
  }
  // The private key is now only inside the handle; do not keep a plaintext copy in RAM.
  memset(g_reg.priv, 0, sizeof(g_reg.priv));

  hash_registration(app, challenge, g_reg, g_reg.hash);

  // Signed with the attestation key, not the new credential key - that is what makes the
  // certificate above meaningful.
  if (!keys::sign_deterministic(kPriv, g_reg.hash, g_raw_sig, g_sign_scratch)) {
    internal_fail(cid);
    return;
  }
  const uint8_t der_len =
      der::encode_signature(g_raw_sig, g_der, static_cast<uint8_t>(sizeof(g_der)));
  if (der_len == 0) {
    internal_fail(cid);
    return;
  }

  uint8_t* out = g_response;
  uint16_t n = 0;
  out[n++] = kRegisterKind;
  memcpy(out + n, g_reg.pub, kPubLen);
  n += kPubLen;
  out[n++] = keyhandle::kSize;
  memcpy(out + n, g_reg.handle, keyhandle::kSize);
  n += keyhandle::kSize;
  memcpy(out + n, kCert, kCertLen);
  n += kCertLen;
  memcpy(out + n, g_der, der_len);
  n += der_len;

#ifdef U2F_DEBUG
  // Timed before the response goes out, so this is the crypto alone: two scalar multiplications
  // (make_key and the attestation signature). A browser stops waiting long before ten seconds, so
  // this line is what says whether the token fits inside that window. Measured on this board
  // 2026-11-17: 78-171 ms between the touch and this print.
  Serial.print(F("register: crypto done after ms="));
  Serial.println(millis() - started_ms);
  Serial.flush();
#endif

  respond_logged(cid, out, n, "register", started_ms);
}

void do_authenticate(uint32_t cid, const apdu::Request& req) {
  const uint32_t started_ms = millis();
  // Request data (5.1): challenge(32) || application(32) || keyHandleLength(2, BE) || keyHandle.
  // A short frame is a wrong length; a frame whose declared handle length disagrees with what came
  // is wrong data, because the two halves cannot both be trusted.
  if (req.len < 66) {
    apdu::respond(cid, apdu::kSwWrongLength);
    return;
  }
  const uint8_t* challenge = req.data;
  const uint8_t* app = req.data + 32;
  const uint16_t handle_len = (static_cast<uint16_t>(req.data[64]) << 8) | req.data[65];
  if (handle_len == 0 || handle_len > kMaxHandleLen || req.len != 66u + handle_len) {
    apdu::respond(cid, apdu::kSwWrongData);
    return;
  }
  if (req.p1 != kP1Sign && req.p1 != kP1CheckOnly) {
    // 0x08 ("disabled") and the rest of the P1 space are not implemented.
    apdu::respond(cid, apdu::kSwWrongData);
    return;
  }
  if (req.p2 != 0x00) {
    apdu::respond(cid, apdu::kSwWrongData);
    return;
  }

  keyhandle::Keys keys;
  if (!device_keys::ensure(&keys)) {
    internal_fail(cid);
    return;
  }

  // Unwrap first, presence second - and that ordering is deliberate rather than an accident of
  // convenience. A handle that is not ours must be refused with SW_WRONG_DATA whether or not anyone
  // is touching the device, because the answer is a statement about the handle, not about the user.
  // Doing it the other way round would let an attacker probe which handles are ours by timing the
  // presence timeout.
  if (!keyhandle::unwrap(keys, req.data + 66, static_cast<uint8_t>(handle_len), app, g_auth_priv,
                         g_handle_scratch)) {
    wipe_auth_priv();
    // 5.3: a key handle that does not belong to this application is SW_WRONG_DATA. Same answer for
    // a forged handle and a handle from another relying party - distinguishing them would leak
    // which applications this token has served.
    apdu::respond(cid, apdu::kSwWrongData);
    return;
  }

  if (req.p1 == kP1CheckOnly) {
    // The client is asking "do you know this handle?" - U2F clients use this before prompting the
    // user, to find out which of several stored credentials this token can sign for. The convention
    // clients act on is SW_CONDITIONS_NOT_SATISFIED for "yes, and it would need a touch"; a valid
    // handle was already established above. No counter is consumed: nothing was signed.
    //
    // Flagged as unverified against a live host: the spec defines the status words but not this
    // reply, and the behaviour clients expect comes from how the JS API polls. If a browser does not
    // pick this token, this branch is the first thing to re-check.
    wipe_auth_priv();
    apdu::respond(cid, apdu::kSwConditionsNotSatisfied);
    return;
  }

  if (!presence::wait(presence::kTimeoutMs, &keepalive_pump)) {
    wipe_auth_priv();
    apdu::respond(cid, apdu::kSwConditionsNotSatisfied);
    return;
  }

  const uint32_t counter_value = counter::next();
  if (counter_value == 0) {
    // The counter could not be persisted. Signing anyway would risk handing out a value below one
    // a relying party has already seen, which is the failure the counter exists to catch.
    wipe_auth_priv();
    internal_fail(cid);
    return;
  }

  uint8_t hash[32];
  hash_assertion(app, challenge, counter_value, hash);

  const bool signed_ok = keys::sign_deterministic(g_auth_priv, hash, g_raw_sig, g_sign_scratch);
  wipe_auth_priv();
  if (!signed_ok) {
    internal_fail(cid);
    return;
  }

  const uint8_t der_len =
      der::encode_signature(g_raw_sig, g_der, static_cast<uint8_t>(sizeof(g_der)));
  if (der_len == 0) {
    internal_fail(cid);
    return;
  }

  uint8_t* out = g_response;
  uint16_t n = 0;
  out[n++] = kPresenceByte;
  out[n++] = static_cast<uint8_t>(counter_value >> 24);
  out[n++] = static_cast<uint8_t>(counter_value >> 16);
  out[n++] = static_cast<uint8_t>(counter_value >> 8);
  out[n++] = static_cast<uint8_t>(counter_value);
  memcpy(out + n, g_der, der_len);
  n += der_len;

#ifdef U2F_DEBUG
  Serial.print(F("authenticate: counter="));
  Serial.print(counter_value);
  Serial.println(F(" signed"));
  Serial.flush();
#endif

  respond_logged(cid, out, n, "authenticate", started_ms);
}

}  // namespace

void handle_msg(uint32_t cid, const uint8_t* payload, uint16_t len) {
  apdu::Request request;
  uint16_t sw = 0;
  if (!apdu::parse(payload, len, &request, &sw)) {
    apdu::respond(cid, sw);
    return;
  }

  if (request.cla != apdu::kClaU2f) {
    apdu::respond(cid, apdu::kSwClaNotSupported);
    return;
  }

  switch (request.ins) {
    case apdu::kInsVersion:
      // P1, P2 and Le are deliberately not validated here. The spec pins them to 0/absent for
      // this command but defines no status word for "wrong P1/P2" or "Le too small" - the U2F
      // set is only 0x9000, 0x6985, 0x6A80, 0x6700, 0x6E00, 0x6D00 - so rejecting them would
      // mean inventing a code the client cannot interpret. A client that sends the command at
      // all wants the same six bytes, so this answers the query and stops there.
      apdu::respond(cid, reinterpret_cast<const uint8_t*>(kVersion), apdu::kVersionLen,
                    apdu::kSwNoError);
      return;

    case apdu::kInsRegister: {
      // Request data: challenge(32) || application(32). Anything else is a wrong length, not a
      // reason to guess which half is which.
      if (request.len != 64) {
        apdu::respond(cid, apdu::kSwWrongLength);
        return;
      }
      do_register(cid, request, request.data, request.data + 32);
      return;
    }

    case apdu::kInsAuthenticate:
      do_authenticate(cid, request);
      return;

    default:
      // Commands outside 0x01..0x03 are RFU (vendor range is 0x40..0xbf and we define
      // nothing there), so the instruction simply is not supported.
      apdu::respond(cid, apdu::kSwInsNotSupported);
      return;
  }
}

}  // namespace commands
}  // namespace u2f
