# security_key-esp

A hardware **FIDO U2F / FIDO2 (CTAP2)** security key built on an **ESP32-S3-DevKitC-1** in the
**N16R8** variant (16 MB flash + 8 MB octal PSRAM). The firmware turns a development board into the
kind of token that lives in your pocket: an HID device on usage page `0xF1D0` that answers the
browser's `authenticatorMakeCredential` and `authenticatorGetAssertion`, asks for a touch on a pad,
and never hands out private keys — they are wrapped under a secret of the chip itself, so a read of
the flash chip is useless on its own.

## What works today (2026-11-20)

- **CTAP2**: `MakeCredential`, `GetAssertion` + `GetNextAssertion`, `GetInfo`, `ClientPIN`
  (PIN/UV Auth Protocol One), `Reset`, `CredentialManagement`. **U2F (CTAP1)**:
  `REGISTER` / `AUTHENTICATE` / `VERSION`. Extensions: `credProtect`, `hmac-secret`.
  Resident credentials that fit: **48** — measured by writing until full, not by arithmetic.
- **Real clients**: Chromium, Edge and Firefox on Windows — `create()` and `get()` pass; with
  `attestation: 'direct'` our `fido-u2f` attestation reaches the page with an intact AAGUID.
  The key is enrolled and in use on **GitHub** and **npmjs**.
- **Size**: RAM 65,184 B (19.9 %), Flash 414,904 B (6.3 %).
- **Host tests**: 2478 and 2483 checks across two builds of the same suite, 30 AES vectors, 22 HKDF,
  21 CredRandom — 0 failures. Command: `test/host/run_host_tests.sh`.

## Where to start if you found this on GitHub

```bash
pio run -e esp32-s3-usbhid                          # build
pio run -e esp32-s3-usbhid -t upload --upload-port COM8   # flash (Windows; on Linux /dev/ttyACM0)
```

Then [QUICK_START.md](QUICK_START.md): what to plug in, which of the two USB connectors, what the
console should print, and how to check that the key answers.

**Two warnings before your first flash.** First, this is a DIY key with no backup —
[SECURITY.md](SECURITY.md) explains what it protects and what it does not, and why hanging your only
second factor on it is unwise. Second, `Secure Boot` in this project is enabled **once and
irreversibly**, and after that the board accepts firmware only when signed with your own key; a fresh
board has it off and you do not have to do anything.

## Documents

| file                               | what it covers                                                        |
| ---------------------------------- | --------------------------------------------------------------------- |
| [QUICK_START.md](QUICK_START.md)   | setup, build, flash, first check                                      |
| [HARDWARE.md](HARDWARE.md)         | the board, the two USB connectors, pins, the presence sensor, which chips will not do |
| [PROTOCOL.md](PROTOCOL.md)         | what is implemented from CTAP2/U2F and what is not — with reasons     |
| [TESTING.md](TESTING.md)           | host tests, on-the-wire tests (WSL + usbipd), the browser run         |
| [BUILDING.md](BUILDING.md)         | the two envs, sizes, `qio_opi`, build traps, image signing            |
| [PORTING.md](PORTING.md)           | moving to another board: what to change and what stays as it is       |
| [SECURITY.md](SECURITY.md)         | threat model: eFuse, Secure Boot, reset, what a stranger's reader sees |
| [RELATED_WORK.md](RELATED_WORK.md) | survey of finished ESP32-S3 projects and the licence fork             |
| [HISTORY.md](HISTORY.md)           | milestones, the decisions behind them, and what was wrong before it was right |

Language: everything here is English — the documents, the firmware sources (`src/`, `include/`), the
tests and the scripts. In `doc/spec/` the block quotes stay verbatim from FIDO CTAP 2.1: only the
connective prose around them is ours. The browser probe page and its runner match each other on the
word `OK` in the page output, so those two files move together.

## What is deliberately missing

- **Credential export.** A copy of the keys is a handed-over key; the owner's decision of 2026-11-19.
- **Built-in user verification** (biometrics, a screen) — the board has neither, so `uv` stays a PIN.
- **Attestation anyone would trust by default**: the certificate is self-signed and the AAGUID is one
  we assigned.
- **`WINK`**: the single LED on the board (WS2812, GPIO48) is not driven, so the capability bit is 0
  and the command answers `ERR_INVALID_CMD`. Half-promising is worse than saying "we can't".

## Licence

Our code is **MIT** ([`LICENSE`](LICENSE)); the origin of every piece and the licence status of the
dependencies is in [`NOTICE`](NOTICE). Nothing was copied from the AGPL/GPL projects or from the ones
with no licence at all; why that was a decision of its own is in
[RELATED_WORK.md](RELATED_WORK.md).
