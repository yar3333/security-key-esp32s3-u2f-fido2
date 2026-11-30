// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

namespace u2f {
namespace device_secret {

// Thirty-two bytes that belong to this chip and to no other, which is what the device keys are
// derived from.
//
// Why this exists: until 2026-11-19 the wrap and mac keys were generated on the first REGISTER and
// written to NVS, next to the records they protect - src/keystore.h said so in its own header comment
// ("anyone with read access to the partition gets the wrap key and can mint handles for this device").
// Flash Encryption is not the fix and this is the point where that gets recorded rather than hoped:
// the IDF v5.5 flash-encryption document lists what it covers - the second-stage bootloader, the
// partition table, the NVS *key* partition, otadata and the app partitions - and says of the rest
// that "NVS partitions for non-volatile storage cannot be encrypted since the NVS library is not
// directly compatible with flash encryption". The keystore lives in exactly that partition.
//
// What replaces it: the key material is an eFuse block, and the bytes below are the HMAC-SHA-256 the
// hardware computes over a fixed domain string under that block. A dump of the flash chip contains
// neither the block nor these bytes, and the block is read-protected, so software - including this
// firmware - never holds the key itself, only a value derived from it.
//
// The seam is link-time, the same shape as src/keystore.h: src/device_secret_esp.cpp is the board's
// side, test/host/device_secret_host.cpp the host's. Nothing here is a security boundary by itself;
// what makes it one is that the board's side has no path to a stored copy.

constexpr uint8_t kLen = 32;

// False when this chip cannot produce the secret, which is the state of a board whose key block was
// never burned. That is a refusal, not a fallback: deriving from an all-zero block would hand every
// unburned board the same wrap key, and a shared key is worse than no key, because a handle minted on
// one such board unwraps on all the others. device_keys::ensure() propagates the false, and the
// caller must not answer REGISTER.
bool load(uint8_t out[kLen]);

// Bench-only, compiled in with -DU2F_DEVICE_SECRET_PROBE: call the ROM HMAC on the block whatever
// purpose it carries right now, and hand back the return code instead of a verdict.
//
// The burn that makes load() able to succeed is irreversible, and it is the kind that does not break
// anything visible if the firmware turns out to be wrong - so the wrongness would only surface later,
// with the block already spent. This asks the one question that can be asked beforehand on a virgin
// board: does the ROM HMAC entry point work at all in this environment, where the Arduino libraries
// ship no driver for it. The digest of an unburned (all-zero, purpose USER) block is neither secret
// nor usable; the return code is the whole point.
bool probe(int* rc_out, uint8_t digest_out[kLen]);

// The purpose field the block currently carries, as the ROM enum's number, so the log says which
// block state the probe above ran against.
int probe_purpose();

}  // namespace device_secret
}  // namespace u2f
