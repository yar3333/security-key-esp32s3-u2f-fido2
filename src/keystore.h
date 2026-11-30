// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace u2f {
namespace keystore {

// The two things that have to survive a replug: the device keys that unwrap key handles, and the
// signature counter.
//
// This is a link-time seam (the same shape as include/u2f_backend.h) rather than a set of #ifdefs
// inside the callers, so counter and the credential slots run unchanged in the host tests:
// src/keystore_nvs.cpp is the board's side, test/host/keystore_host.cpp keeps the same things in RAM.
//
// What it holds since 2026-11-19: the signature counter, the PIN record and the credential slots.
// What it deliberately no longer holds: the device keys. They used to be generated on the first
// REGISTER and written here, next to the records they protect - and this header used to say so
// ("anyone with read access to the partition gets the wrap key and can mint handles for this
// device"). They come from src/device_secret.h now, which is an eFuse block on the board and cannot
// be read out of flash. The store is still not a security boundary for what remains in it - the PIN
// hash is a brute-force target for anyone who can read the partition, and the 8-retry cap and the
// CTAP2_ERR_PIN_AUTH_BLOCKED streak limit guessing over USB, not a reader with the chip in hand.

// True when this store still carries the device-key pair that the firmware wrote before 2026-11-19.
//
// It exists for one reason: that pair is the marker of a store older than the eFuse scheme. Records
// wrapped under it cannot be unwrapped with keys derived from the chip, so they are not credentials
// any more - they are 96 bytes per slot that enumerate, fail, and take up the space of real
// credentials. device_keys::ensure() answers the state by emptying the store rather than by keeping
// a second format alive.
//
// The old pair is the marker precisely because nothing writes it any more: after one pass through
// ensure() this answers false forever, so the migration cannot fire twice and cannot fire on a store
// that was created by the current firmware.
bool legacy_pair_present();

// ---------------------------------------------------------------------------
// The key epoch - what makes authenticatorReset (§6.6) still destroy something.
//
// The device keys derive from the chip (src/device_secret.h), and the chip does not change. Derive
// from the chip alone and a reset would empty the store while leaving the wrap key intact, so every
// non-resident credential - the U2F handles, which are exactly wrapped key material with no record
// to delete - would keep unwrapping after the reset that promised they would not. The host suite
// asserts that promise, and it failed the first time this file stopped storing the pair.
//
// So the derivation takes a second input, and this is it: sixteen random bytes, minted on first use
// and erased with everything else. The split of duties is the point - the eFuse secret is what an
// attacker cannot read off the flash, the epoch is what the device can throw away. Neither alone
// gives both properties, and the epoch on its own is exactly the design this milestone removed.
//
// Returns false when no epoch exists yet, which is the state of a store that has never run a
// REGISTER under this scheme.
bool load_epoch(uint8_t epoch[16]);
bool store_epoch(const uint8_t epoch[16]);

bool load_counter(uint32_t* out);
bool store_counter(uint32_t value);

// The PIN record (§6.5.5.5): the retries counter plus a value whose meaning belongs to src/pin.cpp.
//
// Separate keys rather than a field of the device-key record, so "no PIN has been set" is a load()
// that fails instead of a hash of all zeros that happens to match nothing. The counter is stored with
// the hash because the two become valid and invalid together: setting a PIN sets retries to the
// maximum, and running retries out disables ClientPIN until the authenticator is reset - which a
// power cycle does not fix, so neither half may live only in RAM.
//
// The value is opaque to this seam, and its length is its version tag - which is why the seam carries
// a length instead of a fixed array. 16 bytes is the record as it was written before 2026-11-20:
// LEFT(SHA-256(pin), 16), in the clear. 17 is the current one: a version byte, then a MAC of that
// hash under a key the chip derives (src/device_keys.h, src/pin.cpp). The store reads neither form;
// pin::migrateLegacyRecord() turns the first into the second once, at boot.
//
// Why the length carries the version rather than a second record saying so: NVS reports a blob's
// length on read, so the two formats are distinguishable without a marker free to disagree with the
// thing it marks, and once a store has been through the migration the short form cannot come back.
//
// The reason the record stopped being the bare hash: a hash of the PIN is a public function of four
// to sixty-three digits, so a dump of this partition is an offline guessing machine. The 8-retry cap
// and the CTAP2_ERR_PIN_AUTH_BLOCKED streak live in the same partition and limit nothing for a reader
// that never writes. A MAC under a key only this chip can produce moves the guessing back to the one
// place where those limits are enforced.
constexpr uint8_t kPinRecordMaxLen = 17;

// *len is the stored length, meaningful only when this returns true. False when the record is absent
// or when the two halves are not both present: a hash with no retry counter would be a PIN verified
// against whatever the caller happened to leave in the out-parameter.
bool load_pin(uint8_t* value, uint8_t* len, uint8_t* retries);
bool store_pin(const uint8_t* value, uint8_t len, uint8_t retries);

// ---------------------------------------------------------------------------
// Discoverable (resident) credentials - §6.1 step 17.
//
// Slot-addressed, not keyed by credential id. NVS caps a key at 15 characters, so a 96-byte handle
// cannot be a key, and a directory record that maps ids to slots is a second copy of the truth free
// to disagree with the entries it describes. Slots are numbered from zero and a hole is simply a
// slot whose load() fails, which costs one failed read to find and nothing to maintain.
//
// cred_id holds the wrapped key handle itself. That is deliberate: an allowList assertion keeps
// running through keyhandle::unwrap exactly as it does for a non-resident credential, so making a
// credential discoverable adds a lookup rather than a second authorization path. What the record
// carries is what unwrap cannot give back - which relying party the credential belongs to, and
// which user handle to return.
//
// The rp.id TEXT is in the record since 2026-11-18, and only for one reason: §6.8's
// enumerateRPsBegin answers with a PublicKeyCredentialRpEntity, and SHA-256(rp.id) - which is all
// the record used to hold - says whose credential this is but never what the relying party is
// called. A management UI given the hash alone has nothing to show a user.
//
// user name and displayName are still not stored. §6.1 step 17.3 does ask for the user parameter,
// but the response fields those two feed are optional, and 128 bytes per record is about a quarter of
// what a record costs - on a 20 KB NVS partition that is credential capacity spent on fields no
// client on this bench reads. Recorded in the project journal as a limit of this build, not as an oversight.
constexpr uint8_t kCredentialIdLen = 96;  // == keyhandle::kSize; asserted where both headers meet
constexpr uint8_t kMaxUserIdLen = 64;     // WebAuthn §5.1 caps user.id at 64 bytes
constexpr uint8_t kCredentialSlots = 64;  // scan bound only; the real ceiling is what NVS accepts

// §6.8.7: "If authenticators store relying party identifiers at all, they MUST store at least 32
// bytes", and the procedure it supplies is written for MAX_STORED_RPID_LENGTH = 32. Truncating is
// allowed, comparing a truncated value is not, which is why the hash stays the ownership key.
constexpr uint8_t kMaxRpIdLen = 32;

// The credential protection policy (§12.1), one of three values, stored with the credential.
//
// Level 1 is the spec's default for a credential created without the extension, and that is what
// makes this field cheap to add: a record written before it existed decodes to 1, which is the
// protection that credential actually had, not a guess. See decode_credential().
constexpr uint8_t kCredProtectOptional = 0x01;              // userVerificationOptional
constexpr uint8_t kCredProtectWithCredentialIdList = 0x02;  // ...WithCredentialIDList
constexpr uint8_t kCredProtectRequired = 0x03;              // userVerificationRequired

struct Credential {
  uint8_t rp_id_hash[32];
  uint8_t cred_id[kCredentialIdLen];
  // §6.2 step 12.2.1 orders the applicable credentials by creation time, most recent first, and a
  // record has to carry that itself: nothing here is a clock that survives a replug. The writer sets
  // it to one past the highest value among the records it scanned, so no counter of its own lives in
  // NVS and no second write is needed. Deleting the newest record lets the next one reuse its number,
  // which ties two records for one rank rather than reordering them.
  uint32_t created;
  uint8_t user_id[kMaxUserIdLen];
  uint8_t user_id_len;
  // Written by truncate_rp_id(), so this is what a management UI would display, not necessarily the
  // whole identifier the client sent. Zero length means the record predates the field - see
  // decode_credential() - and the enumeration that reads it has no name to offer for it.
  uint8_t rp_id[kMaxRpIdLen];
  uint8_t rp_id_len;
  // §12.1. Read by §6.2 steps 7.4 and 7.5, which decide whether this credential may be used without
  // user verification. Only levels 2 and 3 differ from 1, and §12.1 notes that for non-discoverable
  // credentials even those two collapse into 1, because such a credential is only ever used with an
  // allowList. A server-side credential has no record to carry a policy, so this field exists only
  // where a record does - the limit is recorded in the project journal, not hidden here.
  uint8_t cred_protect;
};

// ---------------------------------------------------------------------------
// The record's byte layout, in one translation unit (src/keystore_record.cpp) so that both the
// board's NVS side and the host tests exercise the same encoder:
//
//   [rpIdHash 32][credId 96][created 4 BE][user_id_len 1][user_id N][rp_id_len 1][rp_id M]
//                                                              [cred_protect 1]
//
// The two length bytes are what let the record grow at the end. A blob of exactly
// kCredFixedLen + N bytes - the format before rp.id existed - still decodes, with rp_id_len 0,
// because the reader only looks for the tail when bytes are left over. That is the difference
// between a format change and a wiped store: the credentials already on a bench keep signing, they
// just enumerate without a name. (The 4-byte `created` added in 6.3 had no such tail to grow into,
// which is why that change did make older records unreadable.)
//
// The policy byte grows the same way and lands on the same trick from the other side: the value it
// would take when absent is §12.1's own default, so a record without it is not "a record whose
// protection is unknown" - it is level 1, which is what it was created at. Two absent tails, three
// readable formats, and no record changes meaning by being rewritten.
constexpr size_t kCredFixedLen = 32 + kCredentialIdLen + 4 + 1;
constexpr size_t kCredentialRecordMaxBytes = kCredFixedLen + kMaxUserIdLen + 1 + kMaxRpIdLen + 1;

// Writes the record and returns its length, or 0 when `cap` could not hold it. A 0 answer is the
// caller's "this will not fit in NVS either", so it can refuse before opening a handle.
size_t encode_credential(const Credential& cred, uint8_t* buf, size_t cap);

// False for anything that is not a record this firmware may read: too short, a length byte that
// disagrees with the blob, trailing bytes that promise an rp.id tail and do not deliver one, a policy
// byte outside the three §12.1 levels. NVS
// CRCs every entry, so a decoded-but-wrong record here means another writer, not corruption - and
// this is the guard that keeps a foreign blob from being copied out of the buffer.
bool decode_credential(const uint8_t* buf, size_t len, Credential* out);

// §6.8.7's maybe_truncate_rpid, ported rather than reinvented because the spec gives the procedure
// and five worked examples of it (test/host/u2f_host_test.cpp asserts all five). Keeps a leading
// "protocol:" prefix when there is room, then U+2026, then the tail of the identifier. Returns the
// number of bytes written to `out`, which is at most kMaxRpIdLen; an identifier of
// kMaxRpIdLen bytes or fewer is copied whole.
size_t truncate_rp_id(uint8_t out[kMaxRpIdLen], const uint8_t* rpid, size_t len);

// Writing a slot replaces whatever was there. §6.1 step 17.2 wants exactly that: a request for an
// rp.id and account id that already has a credential overwrites it rather than being refused.
bool store_credential(uint8_t slot, const Credential& cred);

// False when the slot holds nothing, leaving *out untouched, so "empty" and "zero" stay
// distinguishable the way load_keys() does it.
bool load_credential(uint8_t slot, Credential* out);

// False when the slot was already empty.
bool erase_credential(uint8_t slot);

// Factory reset (§6.6): after this the store holds nothing, including entries this header has not
// been taught about yet. One seam call rather than a loop over the functions above, because a reset
// that has to remember every key is a reset that misses the next one - and a missed entry is a
// credential that outlived the reset, which is the one thing §6.6 promises against.
//
// False when the store could not be emptied. The caller must not report success in that case: the
// promise is a factory-default device, and "OK" with the PIN and the records still in place is a
// worse answer than an error with everything still in place.
//
// "Holds nothing" is physical here since 2026-11-20: the board implementation erases the partition
// instead of unlinking its items, because a value NVS has once written survives a rewrite, a
// compaction and nvs_erase_all alike (measured, the project journal).
bool erase_all();

}  // namespace keystore
}  // namespace u2f
