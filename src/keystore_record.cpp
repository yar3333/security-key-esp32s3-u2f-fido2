// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#include "keystore.h"

#include <string.h>

// The resident-credential record's byte layout, kept out of src/keystore_nvs.cpp so the host tests
// compile the same encoder the board flashes. The format has now changed twice (6.3 added `created`,
// this adds the rp.id tail), and both times the byte layout was only ever exercised by writing to
// real NVS - which is how a stale length formula in the capacity probe survived long enough to be
// noticed here. Living in a translation unit with no ESP headers, the layout gets asserted against
// the spec's own worked examples instead.
namespace u2f {
namespace keystore {

namespace {
// Offsets inside the blob, named once. Big-endian for `created`, so a hex dump of the partition
// ranks the records by reading them left to right.
constexpr size_t kSeqAt = 32 + kCredentialIdLen;
constexpr size_t kUserIdLenAt = kSeqAt + 4;
}  // namespace

size_t encode_credential(const Credential& cred, uint8_t* buf, size_t cap) {
  if (buf == nullptr || cred.user_id_len > kMaxUserIdLen || cred.rp_id_len > kMaxRpIdLen) return 0;
  // Refusing here rather than writing the byte and letting the reader reject it later: a record that
  // does not decode is a credential the token can neither use nor list nor delete, and the only thing
  // that writes a policy is this firmware. An out-of-range value is a bug in a caller, and the bug
  // should cost the call that has it, not a user's credential.
  if (cred.cred_protect < kCredProtectOptional || cred.cred_protect > kCredProtectRequired) return 0;
  const size_t need = kCredFixedLen + cred.user_id_len + 1 + cred.rp_id_len + 1;
  if (cap < need) return 0;

  memcpy(buf, cred.rp_id_hash, 32);
  memcpy(buf + 32, cred.cred_id, kCredentialIdLen);
  buf[kSeqAt] = static_cast<uint8_t>(cred.created >> 24);
  buf[kSeqAt + 1] = static_cast<uint8_t>(cred.created >> 16);
  buf[kSeqAt + 2] = static_cast<uint8_t>(cred.created >> 8);
  buf[kSeqAt + 3] = static_cast<uint8_t>(cred.created);
  buf[kUserIdLenAt] = cred.user_id_len;
  memcpy(buf + kCredFixedLen, cred.user_id, cred.user_id_len);

  const size_t rp_len_at = kCredFixedLen + cred.user_id_len;
  buf[rp_len_at] = cred.rp_id_len;
  memcpy(buf + rp_len_at + 1, cred.rp_id, cred.rp_id_len);
  buf[rp_len_at + 1 + cred.rp_id_len] = cred.cred_protect;
  return need;
}

bool decode_credential(const uint8_t* buf, size_t len, Credential* out) {
  if (buf == nullptr || out == nullptr || len < kCredFixedLen) return false;

  // The length bytes have to agree with the blob they travelled in. NVS CRCs every entry, so a
  // record that reaches here intact but disagrees was written by other code rather than damaged -
  // and copying user_len bytes out of a shorter blob is the bug this guard exists to prevent.
  const uint8_t user_len = buf[kUserIdLenAt];
  if (user_len > kMaxUserIdLen) return false;
  size_t at = kCredFixedLen + user_len;

  // The rp.id tail is only there in records written since 2026-11-18. Reading it conditionally is
  // what keeps the credentials already on a bench usable: they decode with rp_id_len 0 and enumerate
  // without a name, rather than reading as empty slots and being overwritten.
  uint8_t rp_len = 0;
  if (len > at) {
    rp_len = buf[at];
    if (rp_len > kMaxRpIdLen) return false;
    at += 1 + rp_len;
  }

  // The policy byte is the newest tail, and absent here means §12.1's default rather than something
  // unknown: a credential created without the extension was created at level 1, so a record written
  // before this field existed keeps exactly the protection it has always had. Reading the absent byte
  // as 0 would be the bug - 0 is not one of the three levels, and it is not the default either.
  uint8_t protect = kCredProtectOptional;
  if (len > at) {
    protect = buf[at];
    if (protect < kCredProtectOptional || protect > kCredProtectRequired) return false;
    at += 1;
  }
  if (len != at) return false;

  memcpy(out->rp_id_hash, buf, 32);
  memcpy(out->cred_id, buf + 32, kCredentialIdLen);
  out->created = (static_cast<uint32_t>(buf[kSeqAt]) << 24) |
                 (static_cast<uint32_t>(buf[kSeqAt + 1]) << 16) |
                 (static_cast<uint32_t>(buf[kSeqAt + 2]) << 8) |
                 static_cast<uint32_t>(buf[kSeqAt + 3]);
  out->user_id_len = user_len;
  memcpy(out->user_id, buf + kCredFixedLen, user_len);
  out->rp_id_len = rp_len;
  memcpy(out->rp_id, buf + kCredFixedLen + user_len + 1, rp_len);
  out->cred_protect = protect;
  return true;
}

size_t truncate_rp_id(uint8_t out[kMaxRpIdLen], const uint8_t* rpid, size_t len) {
  if (out == nullptr || rpid == nullptr) return 0;
  if (len <= kMaxRpIdLen) {
    memcpy(out, rpid, len);
    return len;
  }

  // §6.8.7's maybe_truncate_rpid, ported line for line. The five examples under that code are the
  // test vectors for it, including the two that look like mistakes and are not: a protocol prefix
  // may eat the whole budget, and a 32-byte identifier is never truncated.
  size_t used = 0;
  const uint8_t* colon = static_cast<const uint8_t*>(memchr(rpid, ':', len));
  if (colon != nullptr) {
    const size_t protocol_len = static_cast<size_t>(colon - rpid) + 1;
    const size_t to_copy = protocol_len <= kMaxRpIdLen ? protocol_len : kMaxRpIdLen;
    memcpy(out, rpid, to_copy);
    used += to_copy;
  }

  if (kMaxRpIdLen - used < 3) return used;

  // U+2026, horizontal ellipsis.
  out[used++] = 0xe2;
  out[used++] = 0x80;
  out[used++] = 0xa6;

  const size_t to_copy = kMaxRpIdLen - used;
  memcpy(out + used, rpid + len - to_copy, to_copy);
  return kMaxRpIdLen;
}

}  // namespace keystore
}  // namespace u2f
