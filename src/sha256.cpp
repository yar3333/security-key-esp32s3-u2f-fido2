#include "sha256.h"

#include <string.h>

namespace u2f {
namespace {

const uint32_t kK[64] = {
    0x428a2f98UL, 0x71374491UL, 0xb5c0fbcfUL, 0xe9b5dba5UL, 0x3956c25bUL, 0x59f111f1UL,
    0x923f82a4UL, 0xab1c5ed5UL, 0xd807aa98UL, 0x12835b01UL, 0x243185beUL, 0x550c7dc3UL,
    0x72be5d74UL, 0x80deb1feUL, 0x9bdc06a7UL, 0xc19bf174UL, 0xe49b69c1UL, 0xefbe4786UL,
    0x0fc19dc6UL, 0x240ca1ccUL, 0x2de92c6fUL, 0x4a7484aaUL, 0x5cb0a9dcUL, 0x76f988daUL,
    0x983e5152UL, 0xa831c66dUL, 0xb00327c8UL, 0xbf597fc7UL, 0xc6e00bf3UL, 0xd5a79147UL,
    0x06ca6351UL, 0x14292967UL, 0x27b70a85UL, 0x2e1b2138UL, 0x4d2c6dfcUL, 0x53380d13UL,
    0x650a7354UL, 0x766a0abbUL, 0x81c2c92eUL, 0x92722c85UL, 0xa2bfe8a1UL, 0xa81a664bUL,
    0xc24b8b70UL, 0xc76c51a3UL, 0xd192e819UL, 0xd6990624UL, 0xf40e3585UL, 0x106aa070UL,
    0x19a4c116UL, 0x1e376c08UL, 0x2748774cUL, 0x34b0bcb5UL, 0x391c0cb3UL, 0x4ed8aa4aUL,
    0x5b9cca4fUL, 0x682e6ff3UL, 0x748f82eeUL, 0x78a5636fUL, 0x84c87814UL, 0x8cc70208UL,
    0x90befffaUL, 0xa4506cebUL, 0xbef9a3f7UL, 0xc67178f2UL};

inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

void compress(uint32_t state[8], const uint8_t* block) {
  // 16-word rolling window instead of 64: the message schedule for step i needs W[i-16],
  // W[i-15], W[i-7] and W[i-2], and W[i-16] lives in the very slot W[i] is about to overwrite.
  // 64 words would be 256 B of stack, which on this board is not a free thing to spend.
  uint32_t w[16];
  for (unsigned i = 0; i < 16; ++i) {
    w[i] = (static_cast<uint32_t>(block[4 * i]) << 24) |
           (static_cast<uint32_t>(block[4 * i + 1]) << 16) |
           (static_cast<uint32_t>(block[4 * i + 2]) << 8) |
           static_cast<uint32_t>(block[4 * i + 3]);
  }

  uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

  for (unsigned i = 0; i < 64; ++i) {
    const unsigned p = i & 15;
    if (i >= 16) {
      const uint32_t s0 = rotr(w[(p + 1) & 15], 7) ^ rotr(w[(p + 1) & 15], 18) ^
                          (w[(p + 1) & 15] >> 3);
      const uint32_t s1 = rotr(w[(p + 14) & 15], 17) ^ rotr(w[(p + 14) & 15], 19) ^
                          (w[(p + 14) & 15] >> 10);
      w[p] += s0 + w[(p + 9) & 15] + s1;
    }
    const uint32_t t1 = h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) +
                        kK[i] + w[p];
    const uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

}  // namespace

void sha256_init(Sha256Ctx* ctx) {
  ctx->state[0] = 0x6a09e667UL;
  ctx->state[1] = 0xbb67ae85UL;
  ctx->state[2] = 0x3c6ef372UL;
  ctx->state[3] = 0xa54ff53aUL;
  ctx->state[4] = 0x510e527fUL;
  ctx->state[5] = 0x9b05688cUL;
  ctx->state[6] = 0x1f83d9abUL;
  ctx->state[7] = 0x5be0cd19UL;
  ctx->bitlen = 0;
  ctx->buflen = 0;
}

void sha256_update(Sha256Ctx* ctx, const uint8_t* data, uint16_t len) {
  ctx->bitlen += static_cast<uint64_t>(len) * 8u;
  while (len > 0) {
    // Complete a staged block first, so a caller may hand us any chunk size it likes - the HID
    // report boundaries the registration stream is cut on are 64 bytes but need not be.
    if (ctx->buflen > 0) {
      const uint16_t take = (len < static_cast<uint16_t>(64 - ctx->buflen))
                                ? len
                                : static_cast<uint16_t>(64 - ctx->buflen);
      for (uint16_t i = 0; i < take; ++i) {
        ctx->block[ctx->buflen + i] = data[i];
      }
      ctx->buflen += static_cast<uint8_t>(take);
      data += take;
      len -= take;
      if (ctx->buflen < 64) break;
      compress(ctx->state, ctx->block);
      ctx->buflen = 0;
    }
    if (len >= 64) {
      compress(ctx->state, data);
      data += 64;
      len -= 64;
    } else if (len > 0) {
      for (uint16_t i = 0; i < len; ++i) {
        ctx->block[i] = data[i];
      }
      ctx->buflen = static_cast<uint8_t>(len);
      break;
    }
  }
}

void sha256_final(Sha256Ctx* ctx, uint8_t out[32]) {
  const uint64_t bitlen = ctx->bitlen;

  // Padding is done against the staging block directly instead of by feeding update() a one-byte
  // and an eight-byte tail: that would need bitlen un-counted and re-counted around it.
  uint8_t* b = ctx->block;
  unsigned n = ctx->buflen;
  b[n++] = 0x80;
  for (;;) {
    if (n == 64) {
      compress(ctx->state, b);
      n = 0;
      continue;
    }
    if (n == 56) break;
    b[n++] = 0;
  }
  for (unsigned i = 0; i < 8; ++i) {
    b[56 + i] = static_cast<uint8_t>(bitlen >> (56 - 8 * i));
  }
  compress(ctx->state, b);
  ctx->buflen = 0;

  for (unsigned i = 0; i < 8; ++i) {
    out[4 * i] = static_cast<uint8_t>(ctx->state[i] >> 24);
    out[4 * i + 1] = static_cast<uint8_t>(ctx->state[i] >> 16);
    out[4 * i + 2] = static_cast<uint8_t>(ctx->state[i] >> 8);
    out[4 * i + 3] = static_cast<uint8_t>(ctx->state[i]);
  }
}

}  // namespace u2f
