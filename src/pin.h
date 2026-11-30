// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

namespace u2f {

// PIN/UV Auth Protocol One (CTAP 2.1 §6.5.6), the cryptographic half. Quoted requirements and the
// section-by-section reasoning live in doc/spec/ctap21-pin-protocol.md; this file is the part that
// holds state and does math, and it deliberately knows nothing about CBOR or command codes - the
// `authenticatorClientPIN` command lives in src/ctap2.cpp and calls into here.
//
// What the protocol is, in one paragraph: the platform and the authenticator agree on a P-256 shared
// secret (ECDH, then SHA-256 of the x-coordinate). That 32-byte secret keys AES-256-CBC with an
// all-zero IV, which carries the PIN and the new PIN over the wire, and it keys a MAC (HMAC-SHA-256
// truncated to 16 bytes) that proves the caller holds the secret. Separately the authenticator holds
// a `pinUvAuthToken`, a random 16- or 32-byte value it hands to the platform (encrypted with the
// shared secret) after a correct PIN; the platform then MACs each later command with it, which is
// how "the user proved who they are" survives the round trip.
//
// Byte order, measured on 2026-11-17 rather than taken from a README, because getting it wrong here
// produces a wrong pinAuth and nothing else: the vendored micro-ecc reads the private key and writes
// the point in the order the wire wants. Feeding it the byte string 01 00 ... 00 returns the point
// whose raw X is 9bbf06dad9ab5905..., which is 2^248 * G written big-endian (checked against python
// `cryptography`), and a make_key pair satisfies pub == priv*G under that same reading. So
// `uECC_shared_secret`'s output is the big-endian x-coordinate and can go straight into SHA-256, and
// a peer's COSE_Key x/y can go straight into uECC. src/ctap2.cpp already relies on this for the
// credential public key ("X||Y as uECC produces it"), which is how a browser would have told us.
namespace pin {

// The protocol this module speaks by default. §6.5.6: "It is given the numeric identifier 1, and
// that is the value to pass in the pinUvAuthProtocol parameter". Protocol two's primitives are here
// too (see kProtocol2 below) but nothing selects them and GetInfo does not advertise 2.
constexpr uint8_t kProtocol = 1;

constexpr uint8_t kPrivLen = 32;
constexpr uint8_t kPubLen = 64;    // X||Y, no 0x04 prefix
constexpr uint8_t kSecretLen = 32;  // SHA-256 of the shared point's x-coordinate
constexpr uint8_t kMacLen = 16;     // "the first 16 bytes of HMAC-SHA-256"
constexpr uint8_t kPinHashLen = 16;  // LEFT(SHA-256(pin), 16)

// PIN/UV Auth Protocol Two (§6.5.7). The section is small by construction: "It inherits all the
// behavior of PIN protocol one and overrides only these functions" - kdf, resetPinUvAuthToken,
// encrypt, decrypt, authenticate, verify. So the four functions declared below are the whole of
// protocol two, and the key agreement, the retry counters, the token's permission state and the
// authenticatorClientPIN frame are the ones above, shared.
//
// What the override amounts to, in bytes: the shared secret doubles (two HKDF outputs instead of one
// hash), the MAC quadruples (the whole HMAC, not its first 16), and every ciphertext grows by a
// random IV that travels in front of it.
//
// Not here, and deliberately: the token length. §6.5.7 - "The length of the pinUvAuthToken for
// PIN/UV auth protocol two MUST be 32 bytes" - while kTokenLen below is 16, and whether one token
// serves both protocols or each gets its own is the open decision recorded in the project journal. It is a
// step-2 question because that is the first step that hands a token out over protocol two.
constexpr uint8_t kProtocol2 = 2;
constexpr uint8_t kSecret2Len = 64;  // HKDF("CTAP2 HMAC key") || HKDF("CTAP2 AES key")
constexpr uint8_t kMac2Len = 32;     // the whole HMAC-SHA-256
constexpr uint8_t kIvLen = 16;       // random per message, and sent in front of the ciphertext

// §6.5.6: the token "MUST be either 16 or 32 bytes long", and §6.5.7: "The length of the
// pinUvAuthToken for PIN/UV auth protocol two MUST be 32 bytes". 32 is chosen for both protocols,
// which settles the open question the project journal left at this step, and the argument is the state
// rather than the bytes.
//
// §6.5.2.1 hangs permissions, the permissions RP ID binding and in-use/verified off the token, and
// §6.5.5.1 initialises per protocol. Two tokens therefore mean two complete state sets that must
// agree about one PIN: a PIN change invalidates both, a permission grant belongs to whichever token
// was handed out, and the retry counter belongs to neither. One token of the length both protocols
// accept makes the protocol a question about wrapping and MAC length only, and leaves exactly one
// copy of the state that has to be right.
//
// The cost, named: getPinToken's reply carries the token encrypted, so every protocol-one client now
// receives two AES blocks where it used to receive one. That is legal for v1 by the sentence quoted
// above, and the token is opaque to the platform either way - but it is a change on the path that
// already works, which is why it is its own commit.
constexpr uint8_t kTokenLen = 32;

// §6.5.5.5: the PIN is padded on the right with 0x00 to 64 bytes before encryption, and "the maximum
// length of newPin is 63 bytes, there is always at least one byte of padding".
constexpr uint16_t kPaddedPinLen = 64;
constexpr uint8_t kMaxPinBytes = 63;

// §6.5.5.5: the default minimum is four Unicode code points, which the platform enforces and this
// device re-checks against the UTF-8 byte length it actually received.
constexpr uint8_t kMinPinCodePoints = 4;

// §6.5.2.2: "Authenticators MUST allow no more than 8 retries but MAY set a lower maximum."
constexpr uint8_t kMaxRetries = 8;

// §6.5.5.6 and §6.5.5.7.1: "If the authenticator sees 3 consecutive mismatches, it returns
// CTAP2_ERR_PIN_AUTH_BLOCKED, indicating that power cycling is needed". Consecutive, and cleared by
// a power cycle - which is why the counter is RAM rather than part of the stored record. Keeping it
// in flash would turn a rule that a replug fixes into one that does not.
constexpr uint8_t kBlockAfterMismatches = 3;

// What survives a replug. `retries` does because running it out disables ClientPIN until the
// authenticator is reset (§6.5.2.2), which a power cycle explicitly does not fix.
struct Stored {
  // What the store holds for this PIN, which is deliberately not the PIN hash:
  // LEFT(HMAC-SHA-256(device_keys::pinHashKey(), LEFT(SHA-256(pin), 16)), 16).
  //
  // Nothing here hands the hash to anyone either: setPinHash() turns a fresh hash into this, and
  // pinHashMatches() turns a candidate into this and compares. See src/keystore.h for why the stored
  // form stopped being the bare hash (the project journal).
  uint8_t pin_mac[kPinHashLen];
  uint8_t retries;
};

// The record's shape on the far side of the seam: a version byte, then the MAC. The length is what
// says which format a blob is (src/keystore.h), and the form this replaced was kPinHashLen bytes with
// no header at all - which is exactly how migrateLegacyRecord() recognises it.
constexpr uint8_t kRecordKeyed = 0x01;
constexpr uint8_t kRecordKeyedLen = 1 + kPinHashLen;

// Runs at power-up (§6.5.5.1: "At power-up, the authenticator calls initialize for each
// pinUvAuthProtocol that it supports"): a fresh key agreement key and a fresh token, both marked
// unused. Safe to call more than once; each call invalidates whatever a platform might hold.
// False means the RNG would not produce a key, which leaves this protocol unusable until the next
// boot rather than running with a key nobody generated.
bool initialize();

// §6.5.5.6/§6.5.5.7.1 on a wrong PIN: "Calls regenerate for the selected pinUvAuthProtocol". The
// next exchange therefore has to start from a new getKeyAgreement, which is the point - a platform
// that keeps using the old public key gets an error rather than a second chance at the same secret.
bool regenerate();

// A fresh token, marked not-in-use. Called at power-up, on a successful getPinToken, and on any PIN
// change (§6.5.5.6: "all existing pinUvAuthTokens are invalidated").
void resetToken();

// The token and its state. `token()` is only meaningful while a token exists; it is handed to the
// command layer, which encrypts it before it goes anywhere.
const uint8_t* token();
bool tokenInUse();

// Which token this is, in the sense of "how many times has this authenticator replaced the token
// since power-up". A stateful command (§6.8's enumerateRPsGetNextRP and
// enumerateCredentialsGetNextCredential) remembers the value it saw when the token authenticated its
// initializer, because §6.5.4's accommodations for stateful commands say the state MUST be discarded
// when that token expires.
//
// There is no expiry timer here to compare against: this device grants the token no usage timer, so
// the ways a token dies are resetToken() - a power-up, a fresh getPinToken, a PIN change - and none
// of them leave a timestamp behind. A generation counter is what makes "the token was replaced under
// me" observable at all, and it costs four bytes.
uint32_t tokenGeneration();

// §6.5.5.7.1: "Call beginUsingPinUvAuthToken(userIsPresent: false)". §6.5.3.2 defines what that does:
// userVerified := true, in-use := true, and the usage timer starts.
//
// The userIsPresent argument is not part of this signature, and that is a chosen value rather than a
// dropped one. §6.5.2.1 lets an authenticator set the user present time limit - how long a token
// keeps cached presence after a touch - to anything down to zero, and calls out zero as the setting
// for an authenticator that "does not wish to support maintaining user present state". This device
// uses zero: it has a touch pad and no display, so "the user proved who they are" (uv, from the PIN)
// and "the user is here right now" (up, from the pad) stay separate facts, and a token never carries
// presence into a second command. getUserPresentFlagValue() is therefore constant false here, which
// is why no command layer caller asks for it - it always asks for a touch instead.
void beginTokenUse();
bool userVerified();

// pinUvAuthToken permissions, from the §6.5.5.7 table. The first three are grantable: mc and ga for
// the credential commands, cm for authenticatorCredentialManagement since 2026-11-18. be, lbw and
// acfg belong to commands that are not implemented, and a token holding a permission the
// authenticator cannot honour is a claim rather than a state.
//
// cm is the one bit whose grantability depends on GetInfo: §6.5.5.7.2 step 4 refuses it while the
// credMgmt option ID is false or absent, so granting it and advertising credMgmt are one change and
// not two.
//
// The other four are named anyway, because §6.5.5.7.2 asks for them by name when it decides what to
// refuse: "For each pinUvAuthToken permission present in the permissions parameter, if the statement
// corresponding to the permission is currently true, terminate these steps and return
// CTAP2_ERR_UNAUTHORIZED_PERMISSION", and each statement is about a GetInfo option ID this
// authenticator leaves absent. A bit that is none of the six is undefined, and the same step says
// undefined permissions are ignored — so the difference between 0x04 and 0x80 in a request is the
// difference between an error and nothing, and only holds if the two sets are kept apart.
constexpr uint8_t kPermMc = 0x01;
constexpr uint8_t kPermGa = 0x02;
constexpr uint8_t kPermCm = 0x04;
constexpr uint8_t kPermBe = 0x08;
constexpr uint8_t kPermLbw = 0x10;
constexpr uint8_t kPermAcfg = 0x20;

// What the token is allowed to do from now on. getPinToken (0x05) grants the default
// mc|ga (§6.5.5.7: "default permissions of mc and ga (value 0x03) are granted");
// getPinUvAuthTokenUsingPinWithPermissions (0x09) grants exactly what was asked for and survived the
// checks above, which is why the value is a parameter rather than a constant. Either way this is
// called before beginTokenUse(): grantPermissions() only writes a fresh token, so that a token which
// has already been used cannot accumulate permissions from a second request.
void grantPermissions(uint8_t permissions);
uint8_t tokenPermissions();

// The permissions RP ID (§6.5.2.1, §6.5.5.7): null until the first operation that uses the token
// binds it, after which every later operation must present the same RP. Stored as SHA-256(rp.id)
// instead of the text, because that is the form both callers already hold and equality is the only
// question ever asked of it.
bool hasPermissionsRpId();
const uint8_t* permissionsRpId();  // 32 bytes, meaningful only when hasPermissionsRpId()
void bindPermissionsRpId(const uint8_t hash[32]);

// What a successful operation that tested user presence leaves behind. §6.1 step 13 and §6.2
// step 8 both end the presence block with "Call clearUserPresentFlag(), clearUserVerifiedFlag(),
// and clearPinUvAuthTokenPermissionsExceptLbw()", and §6.5.3.2 defines each of the three as a no-op
// unless a token is in use.
//
// All three collapse into one call here because on this device two of them are fixed: there is no
// userPresent flag to clear (the user present time limit is zero, see beginTokenUse), and "except
// lbw" removes everything, because no command that could grant lbw is implemented. What is left is
// the rule §6.5.5.7 states outright: "the pinUvAuthToken becomes permission-less and cannot be used
// for future operations". A platform therefore gets one credential operation per getPinToken, which
// is the point of consuming the token instead of letting one captured MAC sign forever.
//
// The permissions RP ID is deliberately kept: only stopUsingPinUvAuthToken() resets the whole state
// (§6.5.3.2), and this is not that.
void clearTokenAfterPresenceTest();

// getPublicKey(): the key agreement key's public point, X||Y big-endian. The COSE_Key wrapper
// (kty=2, alg=-25, crv=1) is built by the caller, because §6.5.5 asks for exactly those members and
// none of the others.
bool publicPoint(uint8_t out[kPubLen]);

// decapsulate(peerCoseKey) - §6.5.6's ecdh(): multiply the peer's point by our private key, take the
// 32-byte big-endian x-coordinate, hash it. Returns false if the peer point is not usable. The
// on-curve check is ours to make: uECC_shared_secret does not validate the point it is handed
// (measured 2026-11-17, see src/pin.cpp), so this calls uECC_valid_public_key first.
bool decapsulate(const uint8_t peer_pub[kPubLen], uint8_t out_secret[kSecretLen]);

// encrypt/decrypt: AES-256-CBC with an all-zero IV and no padding, so the length must be a whole
// number of blocks (§6.5.4 restricts the plaintext and §6.5.6 makes a short ciphertext an error).
bool encrypt(const uint8_t key[kSecretLen], const uint8_t* in, uint8_t* out, uint16_t n);
bool decrypt(const uint8_t key[kSecretLen], const uint8_t* in, uint8_t* out, uint16_t n);

// authenticate/verify: HMAC-SHA-256 over `key`, truncated to 16 bytes. `key` is the shared secret for
// the ClientPIN subcommands and the 16-byte token for pinAuth, hence the length is a parameter.
//
// verify() carries one rule that is not a comparison: §6.5.6 - "If the key parameter value is the
// current pinUvAuthToken and it is not in use, then return error." A token that was never handed out
// cannot authenticate anything, even if a platform somehow knows its bytes.
void authenticate(const uint8_t* key, uint8_t key_len, const uint8_t* msg, uint16_t msg_len,
                  uint8_t out[kMacLen]);
bool verify(const uint8_t* key, uint8_t key_len, const uint8_t* msg, uint16_t msg_len,
            const uint8_t mac[kMacLen]);

// §6.5.7's kdf, on its own rather than folded into decapsulate2(). Two reasons, both about what can
// be checked: the RFC 5869 equations can be pinned against vectors computed independently once this
// is a function of a 32-byte input, and the rule §6.5.7 spells out - "This is two separate
// invocations of HKDF whose results are concatenated together. It can NOT be equivalently performed
// using a single invocation with L=64" - is then testable. That rule is worth the indirection on its
// own, because the single-call version is not wrong everywhere: its first 32 bytes are identical to
// the correct answer, and only the AES half silently differs.
void kdf2(const uint8_t z[kSecretLen], uint8_t out_secret[kSecret2Len]);

// decapsulate() for protocol two: the same ECDH step, including the same on-curve check, and then
// kdf2() over the raw x-coordinate instead of SHA-256.
bool decapsulate2(const uint8_t peer_pub[kPubLen], uint8_t out_secret[kSecret2Len]);

// encrypt/decrypt for protocol two: AES-256-CBC under the AES half of the shared secret (bytes
// 32..63 - §6.5.7 says "discard the first 32 bytes") with a fresh random IV. The IV is part of the
// message and sits in front of the ciphertext, so encrypt2 writes kIvLen + n bytes and decrypt2 is
// handed kIvLen + n.
//
// Unlike protocol one's encrypt, this one is not a pure function of its arguments: the IV comes from
// the RNG. Two calls on the same plaintext must differ, which is the point of the change and what
// the host test asserts.
bool encrypt2(const uint8_t secret[kSecret2Len], const uint8_t* in, uint8_t* out, uint16_t n);
bool decrypt2(const uint8_t secret[kSecret2Len], const uint8_t* in, uint8_t* out, uint16_t n);

// authenticate/verify for protocol two: HMAC-SHA-256 untruncated.
//
// The one rule that is not a comparison is inherited: "If the key parameter value is the current
// pinUvAuthToken and it is not in use, then return error", for the same reason verify() gives it.
//
// A key longer than 32 bytes is truncated to 32 here, which is §6.5.7's "If key is longer than 32
// bytes, discard the excess" and is how the 64-byte shared secret selects its HMAC half. Handing all
// 64 bytes to HMAC instead would produce a MAC every platform rejects, and reject quietly.
void authenticate2(const uint8_t* key, uint8_t key_len, const uint8_t* msg, uint16_t msg_len,
                   uint8_t out[kMac2Len]);
bool verify2(const uint8_t* key, uint8_t key_len, const uint8_t* msg, uint16_t msg_len,
             const uint8_t mac[kMac2Len]);

// LEFT(SHA-256(pin), 16) - the form §6.5.5.5 defines and the form a client proves knowledge of. What
// the device keeps is a MAC of this, not this; see Stored and setPinHash(). `pin_bytes` is UTF-8, not
// NUL-terminated; the parameter is not called `pin` because it would shadow this namespace.
void hashPin(const uint8_t* pin_bytes, uint16_t len, uint8_t out[kPinHashLen]);

// The stored record. load() returns false when no PIN has been set, which is a state the command
// layer has to distinguish from a zeroed hash: setPIN is refused once a PIN exists, and
// changePIN/getPinToken are refused while none does.
bool load(Stored* out);
bool store(const Stored& in);

// Turns a fresh PIN hash into the record's secret half, in RAM; store() is what writes it. Used by
// setPIN and changePIN, the two places that hold a PIN hash worth keeping.
//
// False when this chip cannot produce the key. The caller must refuse the operation: writing the hash
// as it came would put the offline-guessable record back, which is what the keyed form replaced.
bool setPinHash(Stored* io, const uint8_t pin_hash[kPinHashLen]);

// "Is this the PIN", in constant time. The candidate is MACed and compared against the record, so
// answering the question never needs the hash to be stored or the stored MAC to be handed out.
// False - not a mismatch, an inability - when the chip key is unavailable.
bool pinHashMatches(const Stored& st, const uint8_t candidate[kPinHashLen]);

// Rewrites a PIN record left over from before 2026-11-20, which held LEFT(SHA-256(pin), 16) in the
// clear, into the keyed form.
//
// No PIN and no touch are needed: the new bytes are a function of the old ones and the chip key, so
// this runs unasked from setup() beside device_keys::migrateLegacyStore(). Without it an updated board
// would keep the guessable record until its owner happened to change the PIN, which for a PIN nobody
// changes is never.
//
// True when there was nothing to rewrite. False only when a legacy record is present and could not be
// re-keyed - and that is worth printing, because load() answers "no PIN" for such a record afterwards
// and the owner deserves more than a silent lockout.
bool migrateLegacyRecord();

// RAM-only mismatch streak. Returns true once kBlockAfterMismatches has been reached, which the
// command layer reports as CTAP2_ERR_PIN_AUTH_BLOCKED until the next power cycle.
bool authBlocked();
void noteMismatch();
void clearMismatches();

}  // namespace pin
}  // namespace u2f
