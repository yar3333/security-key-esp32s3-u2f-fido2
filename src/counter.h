// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#pragma once

#include <stdint.h>

namespace u2f {
namespace counter {

// Monotonic signature counter. U2F Raw Message Formats 5.2 puts a 4-byte counter in every
// AUTHENTICATE response and a relying party rejects an assertion whose counter is not larger than
// the last one it saw - that is how a cloned token is detected. So the rule that matters here is
// that the value must never go backwards, including across a replug, which is why it is persisted
// before it is handed out rather than flushed later.
//
// Returns the next value, or 0 when it could not be persisted. This token's first value is 1, so 0
// is never a counter it would emit and callers can use it as "refuse the command" without guessing.
//
// Cost, stated plainly: every call is one NVS write plus commit. The partition is 20 KB
// (`nvs, data, nvs, 0x9000, 0x5000` in default_16MB.csv), which NVS wear-levels over its own
// sectors - order of a few hundred thousand writes before it is a problem, so for a bench token
// this is the right trade against losing monotonicity. A device meant to sign continuously would
// use a dedicated flash sector with an append-only 4-byte log instead (the project journal, M5).
uint32_t next();

// Factory reset (§6.6): back to "nothing counted yet". This drops the RAM cache only - the persisted
// value goes with the store the caller just emptied. Rolling the number back is safe here and only
// here: every credential that ever consumed a counter value was invalidated by the same reset, so no
// relying party is left holding a number this token now has to stay above. Anywhere else this would
// be the clone-detection bug this whole module exists to avoid.
void forget();

}  // namespace counter
}  // namespace u2f
