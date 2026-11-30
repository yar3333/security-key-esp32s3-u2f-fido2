#pragma once

#include <stdint.h>

namespace u2f {
namespace der {

// ASN.1 encoding of an ECDSA signature, as FIDO U2F requires for REGISTER and AUTHENTICATE
// responses: ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (Raw Message Formats 4.2/5.2).
//
// micro-ecc produces r||s, 64 bytes, fixed width - raw, not DER. The two are not interchangeable on
// the wire and a relying party rejects the raw form, so the conversion has to happen here.
//
// kMaxSigLen is the worst case: both integers get a leading zero because their top bit is set,
//   0x30 0x46  0x02 0x21 <33 bytes>  0x02 0x21 <33 bytes>  = 72 bytes.
constexpr uint8_t kMaxSigLen = 72;

// Encodes raw r||s into `out`. Returns the number of bytes written, or 0 when the raw input is not
// a usable signature (r or s all zero) or `cap` is too small. Callers must treat 0 as a failure to
// answer, not as an empty signature.
uint8_t encode_signature(const uint8_t raw[64], uint8_t* out, uint8_t cap);

}  // namespace der
}  // namespace u2f
