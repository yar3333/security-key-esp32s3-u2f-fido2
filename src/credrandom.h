// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

#include "hkdf.h"
#include "hmac.h"
#include "keyhandle.h"

namespace u2f {
namespace credrandom {

// The per-credential symmetric secret CTAP 2.1 §12.5 hands out through the hmac-secret extension.
//
// §12.5 describes it as stored: "The authenticator generates two random 32-byte values (called
// CredRandomWithUV and CredRandomWithoutUV) and associates them with the credential." This project
// does not store them, and the reason is the one recorded in the project journal: the key handle is
// IV(16) || CT(64) || MAC(16) with exactly priv(32) || appHash(64 B of ciphertext) inside, so there
// is no room for 64 more bytes, and growing the plaintext would break every handle already issued -
// including the copies that live inside resident records.
//
// So they are derived instead:
//
//   root = HKDF-SHA-256(salt = none, IKM = the device MAC key, info = "hmac-secret")
//   CredRandom(uv) = HMAC-SHA-256(root, tag(uv) || credential ID)
//
// which is legal for the extension by the same reasoning §12.4 spells out for largeBlobKey: "Since
// this value is a random key, an authenticator MAY derive it as needed from other key material,
// rather than storing the value itself. If an authenticator does this, the same value MUST NOT be
// plausibly derivable via other means." The other means here is the handle's own MAC, and the root
// step is what keeps the two apart: without it, CredRandomWithoutUV would be an HMAC under the very
// key that authenticates handles, over an input that overlaps what that MAC covers.
//
// What this trades, stated rather than buried: the two values are not two draws from the RNG. They
// are two outputs of one key under different tags, and their independence rests on HMAC being
// modelled as a random oracle. §12.5 asks for two values, and this gives two that no outsider can
// compute and that differ per credential and per UV state; it does not give two coin flips.
//
// The credential ID is the input that scopes the value, and it is the 96-byte wrapped handle for
// both kinds of credential - stored inside the record for a discoverable one, handed back by the
// platform for a non-discoverable one. That is what makes §12.5's "MUST support it for both
// discoverable and non-discoverable credentials" satisfiable without a storage change, which is the
// whole point of this file.
//
// Rotation follows the device keys for free: authenticatorReset() calls device_keys::forget(), the
// next ensure() draws a new pair, and every derived secret with them - which is the behaviour §6.6
// already promises when it invalidates all credentials.

constexpr uint8_t kLen = 32;

// The longest credential ID this accepts, which is the handle's own size: a credential ID longer
// than the wrapped handle is not something this device ever mints, and the input buffer below is
// sized from it rather than from a guess.
constexpr uint16_t kMaxCredIdBytes = keyhandle::kSize;

// Working memory, and why it is this shape:
//
//   [0 .. kInputBytes)          the HMAC input: tag || credential ID
//   [kInputBytes .. +hmac)      hmac::compute's own scratch
//
// The root derivation runs first and uses the same buffer as hkdf::derive, whose layout is
// 72 + 32 + hmac::kScratchBytes. The two sizes come out equal (3 + 96 padded to 8 is 104, and
// 72 + 32 is 104), which the static_assert below pins: if either constant moves, this file has to be
// re-read rather than silently handed a buffer that is too small. The final HMAC's input therefore
// overlaps hkdf's now-dead regions - safe because the root is already extracted into a local by
// then, and nothing reads hkdf's buffer afterwards.
//
// Same arena rule as every other crypto buffer here; must be 8-byte aligned at the top, see hkdf.h.
constexpr uint16_t kInputBytes = ((3 + kMaxCredIdBytes + 7) / 8) * 8;
constexpr uint16_t kScratchBytes = kInputBytes + hmac::kScratchBytes;
static_assert(kScratchBytes >= hkdf::kScratchBytes,
              "credrandom::kScratchBytes must also hold hkdf's layout - see the comment above");
static_assert(3 + kMaxCredIdBytes <= kInputBytes,
              "the input buffer must hold the longest tag together with the longest credential ID "
              "that derive() accepts");

// `cred_id` is the credential ID as it appears in authData (for this device, the wrapped handle).
// Returns false if the inputs are empty or the primitives refused, and leaves `out` untouched then -
// a caller must not answer the extension with a half-written secret, and §12.5 lets it drop the
// extension instead: "If the authenticator cannot find corresponding CredRandom associated with the
// credential, authenticator ignores this extension".
bool derive(const keyhandle::Keys& keys, const uint8_t* cred_id, uint16_t cred_id_len, bool with_uv,
            uint8_t out[kLen], uint8_t* scratch);

}  // namespace credrandom
}  // namespace u2f
