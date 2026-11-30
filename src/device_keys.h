// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include "keyhandle.h"

namespace u2f {
namespace device_keys {

// The two keys every key handle is wrapped under. They are derived per chip from
// src/device_secret.h and are stored nowhere - that is the whole point of that seam: a dump of the
// flash chip still has the records and no longer has the key that reads them.
//
// What did not change when the keys moved out of NVS: a handle minted before a replug still unwraps
// after it, because the derivation is a function of the chip rather than of anything written to
// flash; and ensure() still answers false instead of producing keys it cannot stand behind.
//
// What an earlier storage layout needed and this one does not: a "U2FK" magic and half-written-block
// detection. There is no block to be half-written now, and src/keystore_nvs.cpp's CRC story no longer
// applies to these bytes.

// Fills *out, deriving the pair on the first call and handing back the cache after that. Returns
// false when this chip cannot produce the secret - an unburned board is that state - and the caller
// must not answer REGISTER: minting under a value this device could not reproduce would hand out
// credentials that die at the next boot.
bool ensure(keyhandle::Keys* out);

// The key the stored PIN record is MACed with (src/pin.cpp, the project journal).
//
// Derived the same way as the pair above - the chip secret salted with the epoch - under its own
// domain tag, so no two of the three can ever come out equal. What it buys is the same thing the
// pair buys and for the same reason: the bytes in the PIN record mean nothing to whoever reads the
// partition, because producing them needs the eFuse block that a flash dump does not contain.
//
// Returns false when this chip cannot produce the secret. The caller must refuse, not fall back to
// the unkeyed form - storing a bare PIN hash is the hole this exists to close, and a fallback would
// reopen it silently on exactly the boards that can least afford it.
bool pinHashKey(uint8_t out[16]);

// Empties a store written before the keys came from eFuse, and says whether that left nothing
// behind. True means "this store is fine to use": either it never held the old pair, or it did and
// it has been erased. False means a legacy store was found and could not be erased, which the caller
// should say out loud rather than swallow - the credentials in it are unreadable either way, and a
// silent boot would spend the next weeks failing them one command at a time.
//
// Why it is a separate call and not a step inside ensure(): erasing the store invalidates the PIN and
// the counter too, and both have a RAM copy somewhere. Run from setup() before pin::initialize(),
// where neither has been read yet, and the wipe cannot leave a module believing something the flash
// no longer holds. Run from a command handler and it would.
//
// Why the store has to go at all: every record in it was wrapped under the pair that used to live
// beside it, so none of them unwrap under keys derived from the chip. They are not credentials any
// more - they enumerate, they fail, and they occupy slots that real credentials could use.
bool migrateLegacyStore();

// Drops the cached pair after authenticatorReset (§6.6) emptied the store. Not optional: the cache
// outlives the erase, so a "reset" device would keep minting and unwrapping handles under keys the
// client was just told are invalid - which is the failure mode §6.6's "invalidates all generated
// credentials, including those created over CTAP1/U2F" is written against.
void forget();

}  // namespace device_keys
}  // namespace u2f
