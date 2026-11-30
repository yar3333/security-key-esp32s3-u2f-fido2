#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
"""Known-answer vectors for CTAP 2.1 §6.5.7 (PIN/UV auth protocol two).

These are the numbers test/host/u2f_host_test.cpp compares pin::kdf2 and pin::authenticate2 against.
They live in the tree rather than in a scratch directory because the project journal names this file, and
because the point of them is that they were produced without running any of the firmware: HKDF is
re-implemented here from the equations in RFC 5869 §2.2-2.3, so a bug in src/hkdf.cpp cannot make both
sides agree.

Run: python3 test/host/pin2_vectors.py
"""
import hashlib
import hmac

HASHLEN = 32


def hkdf(salt, ikm, info, length):
    """RFC 5869 §2.2 (extract) and §2.3 (expand), written out rather than imported."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


zero_salt = bytes(HASHLEN)  # §6.5.7: "salt = 32 zero bytes"

for name, z in (
    ("Z", bytes(range(0x00, 0x20))),
    ("Z2", bytes((0xA0 + i) & 0xFF for i in range(32))),
):
    hmac_half = hkdf(zero_salt, z, b"CTAP2 HMAC key", HASHLEN)
    aes_half = hkdf(zero_salt, z, b"CTAP2 AES key", HASHLEN)
    one_call = hkdf(zero_salt, z, b"CTAP2 HMAC key", 2 * HASHLEN)
    print(name.ljust(14), "=", z.hex())
    print("kdf2 whole".ljust(14), "=", (hmac_half + aes_half).hex())
    print("one L=64 call".ljust(14), "=", one_call.hex())
    print("halves differ".ljust(14), "=", hmac_half != aes_half)
    print("first 32 equal".ljust(14), "=", one_call[:HASHLEN] == hmac_half)
    print("two != one".ljust(14), "=", (hmac_half + aes_half) != one_call)
    print()

# RFC 4231 test case 2, recomputed rather than quoted: pin::authenticate2 must equal this.
print("hmac sha256 tc2".ljust(14), "=",
      hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest())
