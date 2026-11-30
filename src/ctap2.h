// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

// The CTAP2 command layer: what the device does with a CBOR message that arrives inside
// CTAPHID_CBOR. The transport owns framing, channels and KEEPALIVE; this owns the commands.
//
// Implemented: authenticatorGetInfo (§6.4), authenticatorMakeCredential (§6.1), authenticator-
// GetAssertion (§6.2) and its continuation authenticatorGetNextAssertion (§6.3) — credentials of both
// kinds, server-side and discoverable, attested in the fido-u2f format — authenticatorClientPIN
// (§6.5.5) for PIN/UV Auth Protocol One, authenticatorCredentialManagement (§6.8) for the resident
// records, and authenticatorReset (§6.6). Anything else answers CTAP1_ERR_INVALID_COMMAND, which §8.1
// requires of a command code the authenticator does not implement - as opposed to pretending to
// accept a request and failing it later.
//
// What this is for: without it the key is invisible to a browser. Windows' FIDO driver reads the
// CBOR capability bit in INIT, asks for GetInfo, and with nothing to answer decides in milliseconds
// that the device is U2F-only (the project journal, measured 2026-11-17). GetInfo is the door; the
// credential commands are what walks through it.
//
// Not implemented, and each of those is a decision rather than an omission: extensions, large blobs,
// bio enrollment, large arrays and authenticatorConfig. Within 0x0A one subcommand stays out,
// updateUserInformation, because the two fields it would rewrite — user name and displayName — are
// not stored (src/keystore.h), and §8.2 gives "invalid or not implemented" a single status byte for
// exactly that case. Of ClientPIN's subcommands, the two that obtain a token through built-in user
// verification (getPinUvAuthTokenUsingUvWith-Permissions, 0x06) are absent for the same reason `uv`
// is: there is no biometric and no display.
//
// PIN is a special case in between, and the line matters. ClientPIN was implemented one step before
// GetInfo advertised it, because advertising a PIN the credential commands do not check would tell a
// client that user verification happens when it does not. Since 2026-11-17 the advertisement is in —
// `pinUvAuthProtocols = [1]` plus the "clientPin" and "pinUvAuthToken" option IDs — and both
// credential commands verify the pinUvAuthParam they receive, so the claim and the code agree.
// "clientPin" is not a constant: §6.4 makes it mean "capable of accepting a PIN and PIN has been
// set", so it reports whether a PIN record exists.
namespace u2f {
namespace ctap2 {

// CTAP command bytes, from the §6 headings. Only the ones this firmware has an opinion about.
enum Command : uint8_t {
  kMakeCredential = 0x01,
  kGetAssertion = 0x02,
  kGetInfo = 0x04,
  kClientPin = 0x06,
  kReset = 0x07,
  // §6.3. Not 0x03, which this file claimed until 2026-11-18: the byte comes off that section's
  // heading, and reading every §6 heading in order shows 0x03 belongs to none of them. Nothing
  // dispatched on the old value, so the mistake never reached the wire - it would have made 0x08
  // answer CTAP1_ERR_INVALID_COMMAND and a client paging through accounts would stop at the first.
  kGetNextAssertion = 0x08,
  // §6.8. Feature-detected by the credMgmt option ID in GetInfo (§6.8.1), and the two have to agree:
  // §6.5.5.7.2 refuses to grant the cm permission while credMgmt is false or absent, so a command
  // here without the option would be unreachable rather than merely undiscovered.
  kCredentialManagement = 0x0A,
};

// Response status bytes, CTAP 2.1 §8.2. The names are the spec's; the CTAP1_ and CTAP2_ prefixes
// are dropped here because the value is what goes on the wire either way.
enum Status : uint8_t {
  kOk = 0x00,
  kErrInvalidCommand = 0x01,
  kErrInvalidParameter = 0x02,
  kErrInvalidLength = 0x03,
  kErrCborUnexpectedType = 0x11,
  kErrInvalidCbor = 0x12,
  kErrMissingParameter = 0x14,
  kErrLimitExceeded = 0x15,
  kErrCredentialExcluded = 0x19,
  kErrInvalidCredential = 0x22,
  kErrUnsupportedAlgorithm = 0x26,
  kErrOperationDenied = 0x27,
  kErrKeyStoreFull = 0x28,
  kErrUnsupportedOption = 0x2B,
  kErrInvalidOption = 0x2C,
  kErrKeepaliveCancel = 0x2D,
  kErrNoCredentials = 0x2E,
  kErrUserActionTimeout = 0x2F,
  kErrNotAllowed = 0x30,
  // PIN family, §8.2. Added with the code that returns them (M4c), and the two "blocked" ones are
  // deliberately different answers: PIN_BLOCKED means the retries ran out and only an authenticator
  // reset fixes it (§6.5.2.2), PIN_AUTH_BLOCKED means three mismatches in a row and a power cycle
  // fixes it (§6.5.5.6). A client that conflates them would tell the user to replug a key that
  // needs a reset.
  kErrPinInvalid = 0x31,
  kErrPinBlocked = 0x32,
  kErrPinAuthInvalid = 0x33,
  kErrPinAuthBlocked = 0x34,
  kErrPinNotSet = 0x35,
  kErrPuatRequired = 0x36,
  kErrPinPolicyViolation = 0x37,
  kErrRequestTooLarge = 0x39,
  kErrUpRequired = 0x3B,
  // §8.2: "either invalid or not implemented" - which is why authenticatorCredentialManagement uses
  // one code for a subCommand number off the list and for one that is on it but has no behaviour
  // here (updateUserInformation, which would rewrite fields this build does not store).
  kErrInvalidSubcommand = 0x3E,
  // §6.5.5.7.2: a permissions parameter naming something this authenticator's GetInfo does not offer.
  // Distinct from kErrInvalidParameter, which is the answer for permissions == 0.
  kErrUnauthorizedPermission = 0x40,
  kErrOther = 0x7F,
};

// How many entries this build accepts in `allowList` / `excludeList`, advertised as GetInfo 0x07 and
// enforced with CTAP2_ERR_LIMIT_EXCEEDED.
//
// It has to be a stated number rather than whatever the message size allows, because the message
// size does not bound it: `kRxMax` is 1024 bytes, so a list of full-size credentials runs out of
// room after about seven entries (a well-formed entry carrying a 96-byte id is about 118 bytes), but
// the same list with one-byte ids fits fifty in the same 1024. A client that read only `maxMsgSize`
// would therefore be guessing. 8 is a promise this firmware keeps, checked before the list is
// walked, so an over-long list is refused cheaply instead of after eight failed unwraps.
constexpr uint16_t kMaxCredentialCountInList = 8;

// The claimed AAGUID (§6.4 key 0x03): "16 bytes in length and encoded the same as MakeCredential
// AuthenticatorData". It identifies the authenticator model, so every board running this firmware
// reports the same one and it is compiled in, not derived per device - the per-device identity is
// the wrapped key handle, as in U2F REGISTER.
//
// Locally assigned, NOT registered with the FIDO Alliance, and it must not be presented as if it
// were: this is a home-built token with a test attestation key (doc/attestation/). The value is
// reproducible rather than invented - it is the first 16 bytes of
//
//   python -c "import hashlib; print(hashlib.sha256(b'security_key-esp').hexdigest())"
//
// which is 6f98433e7b31c6eae8aa7739bc06b867..., chosen so that anyone can check the value is not
// somebody else's registered AAGUID and re-derive it without this file.
extern const uint8_t kAaguid[16];

// CTAPHID_CBOR handler; signature matches transport::CborHandler. `payload` is a CTAP command byte
// followed by CBOR parameters.
void handle_cbor(uint32_t cid, const uint8_t* payload, uint16_t len);

}  // namespace ctap2
}  // namespace u2f
