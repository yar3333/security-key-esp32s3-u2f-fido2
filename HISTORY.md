# History and decisions

A short digest of how this firmware got here and which choices were deliberate. The day-by-day journal
(every measurement, every failed run, every wrong guess) is kept outside this repository; this page keeps
only what a reader needs to judge the code.

## Milestones

| when       | what became true                                                                       |
| ---------- | -------------------------------------------------------------------------------------- |
| 2026-11-11 | the board question settled: FIDO HID needs `ARDUINO_USB_MODE=0` (TinyUSB-OTG), and the console survives it because `Serial` follows `ARDUINO_USB_CDC_ON_BOOT`, not the USB mode |
| 2026-11-11 | U2FHID transport + APDU layer: channels, `INIT`, fragmentation, 64/64 reports           |
| 2026-11-16 | the transport verified on real hardware; the board is an ESP32-S3-DevKitC-1 N16R8       |
| 2026-11-17 | `REGISTER` / `AUTHENTICATE` (CTAP1) verified on the board with a live finger            |
| 2026-11-17 | `GetInfo`, KEEPALIVE/CANCEL, the CBOR decoder, `MakeCredential`, `GetAssertion`         |
| 2026-11-17 | first browser runs: Chromium and Edge against Windows WebAuthN; `attestation: 'direct'` reaches the page, `'none'` strips it |
| 2026-11-18 | PIN/UV Auth Protocol One on the wire (`getKeyAgreement`, `setPIN`, `changePIN`, `getPinToken`) |
| 2026-11-18 | resident credentials: `rk=true`, `GetAssertion` without an allowList, `GetNextAssertion`, `CredentialManagement`, `Reset`; capacity measured at 48 records by filling NVS to full |
| 2026-11-19 | `credProtect` end to end, `hmac-secret`; the credential form measured through the platform rather than assumed |
| 2026-11-19 | an audit of what actually sits in storage, and the move of the wrapping keys from NVS to a key derived from the chip's eFuse secret |
| 2026-11-20 | Secure Boot v2 enabled on the bench board; images are signed at `upload` time by a build script |
| 2026-11-20 | Firefox, then a real relying party from a different machine: GitHub and npmjs accept the key |

## Decisions, with the reason

- **Own code on the Arduino skeleton** rather than porting `pico-fido`/`pico-keys-sdk`, so that the firmware
  is readable without ESP-IDF. The price is stated in [RELATED_WORK.md](RELATED_WORK.md): this is a subset of
  what pico-fido does.
- **MIT**, with `NOTICE` naming every third-party piece. The active ESP32 FIDO projects are AGPL-3.0 or
  unlicensed, so nothing was copied from them; they were read as a reference only.
- **No credential export.** A copy of the keys is a handed-over key. Decided 2026-11-19 after the storage
  audit, and it stayed decided.
- **Keys derived from the chip, not stored.** Wrapping keys come from an eFuse-derived secret, so a flash
  dump is not a key. Consequence: credentials cannot be moved by moving the firmware, and `Reset` changes
  the wrapping epoch, which invalidates old handles even when the store looks empty.
- **PIN/UV Auth Protocol One only.** Protocol Two would add code for a request no client here has made
  (measured against Chromium, Edge, Firefox on Windows).
- **No `WINK`, no Large Blobs, no `authenticatorConfig`** — see the table in
  [PROTOCOL.md](PROTOCOL.md). Each is absent because the thing it needs does not exist on this board, not
  because it is queued.
- **Self-signed test attestation.** The AAGUID is assigned by the project. There is no FIDO certification,
  and no relying party is expected to trust it.
- **Presence is a touch pad, not the BOOT button.** GPIO0 is a strapping pin; a dedicated pin keeps the
  presence signal from being a boot signal.

## Things that were wrong before they were right

Kept because they are the useful part for anyone repeating this work:

- The report descriptor was "almost right" — `Report Count × Report Size` is in **bits**, and the device is
  simply not a FIDO key until that is correct.
- `maxCredentialCountInList` was first put at the "next free" GetInfo key `0x0A`, which is `algorithms`. The
  CBOR map stayed sorted, so the ordering test could not catch it; only the spec table could.
- The build was green on Linux and red on Windows for a while: PlatformIO on Windows mangles a `-I` path
  from `build_flags` (drive letter lost). Absolute include paths belong in a pre-script, in `CCFLAGS`.
- A first AES test vector was written from memory and was an AES-192 vector under an AES-256 name. Every
  expected value in `test/host/aes_test.cpp` is now checked against an independent implementation first.
- "The browser accepted the key" was read too early as "the browser saw our attestation" — with
  `attestation: 'none'` the platform strips it before the page sees anything.
- Two browsers on Windows are one client: both go through `MicrosoftCtapHidProvider`.

## What is still open

- Source comments and one spec extract (`doc/spec/`) are still in Russian; an English pass is planned.
- The browser probe page (`test/browser/`) prints its UI strings in Russian, and its runner matches those
  strings — the two files have to be translated together.
- Not verified: macOS and Android, `rk=true` against a relying party that requires it, HID-queue behaviour
  under load, the ESP32-S2 port.
