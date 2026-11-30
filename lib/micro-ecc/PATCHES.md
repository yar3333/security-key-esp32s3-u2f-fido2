# micro-ecc vendored copy — provenance and patches

**Upstream:** https://github.com/kmackay/micro-ecc , tag `1.0.0` (also what the PlatformIO registry
serves as `kmackay/micro-ecc@1.0.0`). License: BSD 2-clause, `LICENSE.txt` is upstream's.

Vendored rather than pulled through `lib_deps` because one upstream file does not compile in the
configuration this project needs, and a patch applied to a downloaded library disappears on the
next machine.

## Why the patch is needed at all

FIDO U2F uses P-256 and nothing else, so the other four curves are cut with
`-DuECC_SUPPORTS_secp160r1=0` &c. Keeping the upstream default (all five) is not an option on this
board: measured on 2026-11-10, the same source with all curves enabled needed **28720 B of flash
against a 28672 B limit** — it does not link even before the registration code is written — and
grew the data segment by ~630 B of a 2560 B RAM budget.

Cutting to one curve, however, hits an upstream bug. `uECC_MAX_WORDS` is the widest enabled curve
and `asm_avr.inc` defines `uECC_MIN_WORDS` as the narrowest one; with a single curve the two are
equal, and every `#if (uECC_MAX_WORDS != uECC_MIN_WORDS)` block disappears. In one place that
leaves the last item of an inline-asm clobber list ending in a comma with nothing after it:

```
error: expected string literal before ')' token     (asm_avr.inc, uECC_vli_set)
```

Preprocessing `uECC.c` for a P-256-only AVR build finds exactly **one** such site, and it is the
same single site at `uECC_OPTIMIZATION_LEVEL` 2, 3 and 3+`uECC_SQUARE_FUNC=1`. So this is not a
deep incompatibility — no single-curve configuration of micro-ecc 1.0.0 has ever been compiled
through the AVR asm path, and the one place that shows it is a syntactic slip.

## Patch 1 — `asm_avr.inc`, clobber list of `uECC_vli_set`

```diff
-        : "r0",
+        : "r0"
     #if (uECC_MAX_WORDS != uECC_MIN_WORDS)
-          "r30", "r31", "cc"
+          , "r30", "r31", "cc"
     #endif
     );
```

The comma moves inside the guard. The resulting clobber list is byte-for-byte the same set in both
configurations (`r0` always; `r30 r31 cc` additionally when curves of different widths coexist),
and both spellings are valid C. No instruction changed; this is syntax only.

## Patch 2 — `asm_avr.inc`, missing Z initialisation in `uECC_vli_add` / `uECC_vli_sub`

Same configuration as patch 1, same class of bug: a code path that only exists while
`uECC_MAX_WORDS != uECC_MIN_WORDS`, and thus disappears from any single-curve build.

Both routines emit `uECC_MAX_WORDS` unrolled bodies that store through Z (`st z+`), and select how
many of them to execute by jumping into the middle of that block. The pointer to `result` is loaded
into Z **only inside the jump table** (`ADD_RJPM_TABLE` / `SUB_RJPM_TABLE`, `movw r30, %A[result]`).
When every enabled curve has the same word count, that table is compiled out by `#if` — so Z holds
whatever the caller left there and the bodies write to an unrelated address while the caller's
`result` is never touched.

```diff
         "clc \n\t"
     #if (uECC_MAX_WORDS != uECC_MIN_WORDS)
         IJMP
         REPEATM(uECC_MAX_WORDS, ADD_RJPM_TABLE)
     #endif
+    #if (uECC_MAX_WORDS == uECC_MIN_WORDS)
+        "movw r30, %A[result] \n\t"
+    #endif
         REPEATM(uECC_MAX_WORDS, ADD_RJPM_DEST)
```

(and the identical change with `SUB_RJPM_TABLE` / `SUB_RJPM_DEST` in `uECC_vli_sub`.)

**How it was found, and how the fix is checked** — `test/host/asm_probe.c` plus
`test/host/run_asm_probe.sh`, run under simavr with `avr-gdb`, one routine per build (`OPSEL`):

| probe | level 1 (C) | level 2, before | level 2, after |
| --- | --- | --- | --- |
| `1 + 2` | `0x03` | `0x00` | `0x03` |
| `5 - 3` | `0x02` | `0x00` | `0x02` |
| one field multiplication | `7bba…1e85` | hangs forever | `7bba…1e85` |

The hang is the consequence, not a separate defect: `vli_mmod_fast_secp256r1` reduces with
`while (carry || cmp != 1) carry -= uECC_vli_sub(...)`, and a subtraction that returns zero without
writing anything can never satisfy that condition.

After the patch the full deterministic signature at `uECC_OPTIMIZATION_LEVEL=3` in simavr equals the
x86 answer byte for byte (`780d76a0c49ebbbc36ff6d07b39b81ba`), so the assembler multiply/square path
is correct too.

**Price:** level 3 costs about **+10 KB of flash** (release build 24958 → 35302 B against a 28672 B
limit), so it does not fit this board as the firmware stands. Level 1 remains the level in use.

## Removed from the upstream tree (no content changes)

- `asm_arm.inc`, `asm_arm_mult_square.inc`, `asm_arm_mult_square_umaal.inc` — `uECC.c:176-178`
  includes them only when `uECC_PLATFORM` is an ARM variant, which no target of this project is
  (atmelavr only). A host-side native test would build for x86 and take the generic C path, which
  needs none of them.
- `examples/`, `scripts/`, `emk_project.py`, `emk_rules.py`, `.gitignore` — upstream's Arduino
  example, their asm generators, and their build system.

Everything else is upstream `1.0.0` verbatim: `uECC.c`, `uECC.h`, `uECC_vli.h`, `types.h`,
`asm_avr.inc` (plus Patch 1), `asm_avr_mult_square.inc`, `curve-specific.inc`,
`platform-specific.inc`, `README.md`, `LICENSE.txt`.

`asm_avr_mult_square.inc` is kept although unused at optimization level 2: `asm_avr.inc:210` pulls
it in at level 3, and level 3 is a measurement this project has to make (signature speed vs flash),
not a decision to take on assumption.

## How to re-derive

```
pio lib install "kmackay/micro-ecc@1.0.0"
```
copies the upstream tree into `.pio/libdeps/<env>/micro-ecc`; compare it with
`git diff --no-index` against `lib/micro-ecc` to see exactly Patch 1 after re-applying the
file removals above.

If upstream ever fixes the single-curve build, drop PATCHES.md, restore the deleted files and go
back to `lib_deps`.
