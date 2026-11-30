#include "keys.h"

#include "uECC.h"

#include "entropy.h"
#include "sha256.h"

namespace u2f {
namespace keys {
namespace {

// uECC_HashContext must be followed by whatever the hash implementation needs, and micro-ecc
// hands it back to the callbacks unchanged - the layout below is the one uECC.h documents in its
// sign_deterministic comment. tmp has to hold 2 * result_size + block_size = 128 bytes, and
// micro-ecc keeps state there across the whole RFC 6979 loop, so it cannot be a scratch buffer
// that another call reuses.
struct Sha256HashContext {
  uECC_HashContext uecc;
  Sha256Ctx sha;
  uint8_t tmp[2 * 32 + 64];
};

// The header states the size the caller has to provide; this is where the two are forced to agree.
static_assert(sizeof(Sha256HashContext) <= kScratchBytes,
              "kScratchBytes in keys.h must cover the hash context");

// micro-ecc hands the context back to the callbacks as a const uECC_HashContext*, and by contract
// that pointer is the address of a struct whose first member is the uECC_HashContext - so the
// conversion is a reinterpret, not an up/down-cast between related types (static_cast is rejected
// here because the two types are unrelated in C++ terms).
Sha256HashContext* self(const uECC_HashContext* base) {
  return reinterpret_cast<Sha256HashContext*>(const_cast<uECC_HashContext*>(base));
}

void init_hash(const uECC_HashContext* base) {
  sha256_init(&self(base)->sha);
}

void update_hash(const uECC_HashContext* base, const uint8_t* message, unsigned size) {
  // micro-ecc never hands us more than a block at a time here, so the narrowing is safe; the
  // width is what the streaming hasher takes.
  sha256_update(&self(base)->sha, message, static_cast<uint16_t>(size));
}

void finish_hash(const uECC_HashContext* base, uint8_t hash_result[32]) {
  sha256_final(&self(base)->sha, hash_result);
}

}  // namespace

void init() {
  uECC_set_rng(&entropy::fill);
}

bool sign_deterministic(const uint8_t private_key[32], const uint8_t hash[32],
                        uint8_t signature[64], uint8_t* scratch) {
  // Built inside the caller's buffer rather than in a static of its own: the caller owns the
  // scratch region for this phase, and a second static would sit unused while the AES and HMAC
  // phases run. It also keeps a 264-byte struct off the stack (measured 2026-11-10 — that is what
  // took a USB core down once, on a smaller target). Here the loop task has 8 KB and would fit it
  // easily; the caller-provided buffer stays because the size is checked by the static_assert above
  // rather than by a stack-size config elsewhere.
  Sha256HashContext* hc = reinterpret_cast<Sha256HashContext*>(scratch);
  hc->uecc.init_hash = &init_hash;
  hc->uecc.update_hash = &update_hash;
  hc->uecc.finish_hash = &finish_hash;
  hc->uecc.block_size = 64;
  hc->uecc.result_size = 32;
  hc->uecc.tmp = hc->tmp;

  return uECC_sign_deterministic(private_key, hash, 32, &hc->uecc, signature,
                                 uECC_secp256r1()) == 1;
}

}  // namespace keys
}  // namespace u2f
