#pragma once

#include <stdint.h>

namespace u2f {
namespace keys {

// Installs the board's noise source as micro-ecc's RNG. Must run once at boot before any key
// generation or signature: micro-ecc has no default RNG on an embedded target and returns 0
// rather than inventing one.
void init();

// Deterministic (RFC 6979) ECDSA signature on P-256 over an already-computed 32-byte hash.
// Deterministic is the point: a random nonce that is ever reused - even in a single bit - leaks the
// private key out of the pair of signatures, and nothing in the output shows that it happened.
// Deriving the nonce from the key and the hash removes the failure mode instead of depending on the
// RNG never repeating itself — which holds even here, where the RNG is the SoC's hardware one and
// the extra assurance costs nothing. Output is r||s, 64 bytes, big-endian.
//
// `scratch` is the hash context micro-ecc needs for one deterministic signature: the streaming
// SHA-256 state, the 128-byte tmp buffer RFC 6979 keeps across the whole retry loop, and the
// callback table. Passed in rather than held statically so the caller decides where it lives.
//
// The size is not a constant of the protocol - it is the sizeof of a struct holding three function
// pointers, so it moves with the platform: 264 on ESP32-S3, wider again on a 64-bit host where
// those pointers double. The number below has to cover
// every target this is compiled for, and src/keys.cpp is where that is checked; if the assert ever
// fires, this constant is the stale part, not the layout.
constexpr uint16_t kScratchBytes = 320;

bool sign_deterministic(const uint8_t private_key[32], const uint8_t hash[32],
                        uint8_t signature[64], uint8_t* scratch);

}  // namespace keys
}  // namespace u2f
