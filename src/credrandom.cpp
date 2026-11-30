// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "credrandom.h"

#include <string.h>

#include "hmac.h"

namespace u2f {
namespace credrandom {
namespace {

// The two strings that separate the outputs. They are not secret and they are not allowed to change:
// a different tag is a different secret, so a credential issued before a rename could never be
// authenticated with hmac-secret again. Lengths are baked into the memcpy below by sizeof-1.
constexpr char kRootInfo[] = "hmac-secret";
constexpr char kWithUvTag[] = "uv";
constexpr char kWithoutUvTag[] = "nuv";

}  // namespace

bool derive(const keyhandle::Keys& keys, const uint8_t* cred_id, uint16_t cred_id_len, bool with_uv,
            uint8_t out[kLen], uint8_t* scratch) {
  if (cred_id == nullptr || cred_id_len == 0 || cred_id_len > kMaxCredIdBytes) {
    return false;
  }

  // Root first: one HKDF call turns the 16-byte device MAC key into a 32-byte key that belongs to
  // this extension alone. It is recomputed per call rather than cached - the derivation happens once
  // per credential operation, and a cached root would be 32 bytes of secret material living past the
  // command that needs it.
  uint8_t root[kLen];
  if (!hkdf::derive(nullptr, 0, keys.mac, sizeof(keys.mac),
                    reinterpret_cast<const uint8_t*>(kRootInfo), sizeof(kRootInfo) - 1, root,
                    sizeof(root), scratch)) {
    return false;
  }

  // tag || credential ID, assembled in the caller's scratch because hmac::compute takes one buffer.
  // The tag is at the front, so the two UV states cannot produce the same input by any choice of
  // credential ID. The length was already bounded by kMaxCredIdBytes above, which is what makes the
  // copy fit - see the static_assert next to that constant.
  uint8_t* input = scratch;
  const size_t tag_len = with_uv ? sizeof(kWithUvTag) - 1 : sizeof(kWithoutUvTag) - 1;
  memcpy(input, with_uv ? kWithUvTag : kWithoutUvTag, tag_len);
  memcpy(input + tag_len, cred_id, cred_id_len);

  if (!hmac::compute(root, sizeof(root), input, static_cast<uint16_t>(tag_len + cred_id_len), out,
                     scratch + kInputBytes)) {
    memset(root, 0, sizeof(root));
    return false;
  }
  memset(root, 0, sizeof(root));
  return true;
}

}  // namespace credrandom
}  // namespace u2f
