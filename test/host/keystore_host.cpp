// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
// Host side of the src/keystore.h seam: both values live in RAM, and a test can make a write
// fail. Compiled only by test/host/run_host_tests.sh, never into firmware - the board's side is
// src/keystore_nvs.cpp.
#include "keystore.h"

#include <string.h>

#include "keystore_host.h"

namespace {

bool g_have_keys = false;
uint8_t g_wrap[16];
uint8_t g_mac[16];

bool g_have_epoch = false;
uint8_t g_epoch[16];

bool g_have_counter = false;
uint32_t g_counter = 0;

bool g_have_pin = false;
uint8_t g_pin_record[u2f::keystore::kPinRecordMaxLen];
uint8_t g_pin_record_len = 0;
uint8_t g_pin_retries = 0;

// Resident credentials, slot for slot, mirroring the board's "c00".."c63" layout: a slot is either
// empty or holds a whole record, and there is no count to fall out of step with the entries.
bool g_cred_used[u2f::keystore::kCredentialSlots];
u2f::keystore::Credential g_creds[u2f::keystore::kCredentialSlots];

bool g_fail_next_store = false;
uint32_t g_store_calls = 0;

// One fault consumed per store attempt, so a test that arms it sees exactly one failure and the
// suite does not need to know how many writes one command performs.
bool storeAllowed() {
  g_store_calls++;
  if (g_fail_next_store) {
    g_fail_next_store = false;
    return false;
  }
  return true;
}

// The stored values only, never the fault-injection flags: fake_keystore::reset() runs between cases
// and must not disarm a fault the next case arms on purpose, and keystore::erase_all() is the factory
// reset under test, which has even less business touching the harness.
void clearData() {
  g_have_keys = false;
  g_have_epoch = false;
  g_have_counter = false;
  g_counter = 0;
  g_have_pin = false;
  g_pin_record_len = 0;
  g_pin_retries = 0;
  memset(g_wrap, 0, sizeof(g_wrap));
  memset(g_mac, 0, sizeof(g_mac));
  memset(g_epoch, 0, sizeof(g_epoch));
  memset(g_pin_record, 0, sizeof(g_pin_record));
  memset(g_cred_used, 0, sizeof(g_cred_used));
  memset(g_creds, 0, sizeof(g_creds));
}

}  // namespace

namespace fake_keystore {

void reset() {
  clearData();
  g_fail_next_store = false;
  g_store_calls = 0;
}

void failNextStore(bool fail) { g_fail_next_store = fail; }

uint32_t storeCalls() { return g_store_calls; }

void plantLegacyPair() {
  // Not through storeAllowed(): planting a pre-eFuse store is staging, not a write the firmware
  // performed, and it must not move the counter that tells a test "the walk issued no store call".
  memset(g_wrap, 0xa5, sizeof(g_wrap));
  memset(g_mac, 0x5a, sizeof(g_mac));
  g_have_keys = true;
}

void plantLegacyPinRecord(const uint8_t pin_hash[16], uint8_t retries) {
  // Same reasoning as plantLegacyPair(): this is the state the firmware can no longer create, staged
  // so the migration branch is reachable at all.
  memcpy(g_pin_record, pin_hash, 16);
  g_pin_record_len = 16;
  g_pin_retries = retries;
  g_have_pin = true;
}

}  // namespace fake_keystore

namespace u2f {
namespace keystore {

bool legacy_pair_present() { return g_have_keys; }

bool load_epoch(uint8_t epoch[16]) {
  if (!g_have_epoch) return false;
  memcpy(epoch, g_epoch, sizeof(g_epoch));
  return true;
}

bool store_epoch(const uint8_t epoch[16]) {
  if (!storeAllowed()) return false;
  memcpy(g_epoch, epoch, sizeof(g_epoch));
  g_have_epoch = true;
  return true;
}

bool load_counter(uint32_t* out) {
  if (!g_have_counter) return false;
  *out = g_counter;
  return true;
}

bool store_counter(uint32_t value) {
  if (!storeAllowed()) return false;
  g_counter = value;
  g_have_counter = true;
  return true;
}

bool load_pin(uint8_t* value, uint8_t* len, uint8_t* retries) {
  if (!g_have_pin) return false;
  memcpy(value, g_pin_record, g_pin_record_len);
  *len = g_pin_record_len;
  *retries = g_pin_retries;
  return true;
}

bool store_pin(const uint8_t* value, uint8_t len, uint8_t retries) {
  if (len == 0 || len > u2f::keystore::kPinRecordMaxLen) return false;
  if (!storeAllowed()) return false;
  memcpy(g_pin_record, value, len);
  g_pin_record_len = len;
  g_pin_retries = retries;
  g_have_pin = true;
  return true;
}

bool store_credential(uint8_t slot, const Credential& cred) {
  if (slot >= kCredentialSlots || cred.user_id_len > kMaxUserIdLen) return false;
  if (!storeAllowed()) return false;
  g_creds[slot] = cred;
  g_cred_used[slot] = true;
  return true;
}

bool load_credential(uint8_t slot, Credential* out) {
  if (slot >= kCredentialSlots || out == nullptr || !g_cred_used[slot]) return false;
  *out = g_creds[slot];
  return true;
}

bool erase_credential(uint8_t slot) {
  if (slot >= kCredentialSlots || !g_cred_used[slot]) return false;
  g_cred_used[slot] = false;
  memset(&g_creds[slot], 0, sizeof(g_creds[slot]));
  return true;
}

bool erase_all() {
  // Gated like a write, so a case can put authenticatorReset's "the store refused to empty" path on
  // the table with failNextStore(true) and check that nothing else was touched.
  if (!storeAllowed()) return false;
  clearData();
  return true;
}

}  // namespace keystore
}  // namespace u2f
