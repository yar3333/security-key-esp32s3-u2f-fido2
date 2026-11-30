# Protocol: what is implemented and what is not

This page is about **what the key promises a client**. The numbers and strings were taken from `src/`,
not from memory; if the code and this file disagree, the code is right — and please say so, that is a
documentation bug.

## Transport

An HID device with usage page `0xF1D0`, usage `0x01`, 64/64-byte reports. On top of that sits
**CTAPHID** (channels, `INIT`, fragmentation); `CTAPHID_CBOR` carries CTAP2 and `CTAPHID_MSG` carries
legacy U2F. The report descriptor is hand-built: `Report Count × Report Size` is in bits, and that is the
place where an "almost correct" descriptor makes the device unusable.

`WINK` is not advertised (see [HARDWARE.md](HARDWARE.md)).

## CTAP2 commands

| code   | command                | status                                    |
| ------ | ---------------------- | ----------------------------------------- |
| `0x01` | `MakeCredential`       | implemented                               |
| `0x02` | `GetAssertion`         | implemented                               |
| `0x04` | `GetInfo`              | implemented                               |
| `0x06` | `ClientPIN`            | implemented, **PIN/UV Auth Protocol One only** |
| `0x07` | `Reset`                | implemented                               |
| `0x08` | `GetNextAssertion`     | implemented                               |
| `0x0A` | `CredentialManagement` | implemented, except `updateUserInformation` |
| —      | everything else        | `CTAP1_ERR_INVALID_COMMAND`               |

Refusal is a response with a status code, not silence. Silence during a presence timeout poisons the next
request on the channel, and that is a separate, already-accounted-for story.

### What `GetInfo` answers

Eleven members. The values a client actually reads:

| member                                  | value                                                                               |
| --------------------------------------- | ----------------------------------------------------------------------------------- |
| `0x01 versions`                         | `["FIDO_2_0", "U2F_V2"]`                                                            |
| `0x02 extensions`                       | `["credProtect", "hmac-secret"]`                                                    |
| `0x03 aaguid`                           | `6f98433e-7b31-c6ea-e8aa-7739bc06b867` — **assigned by this project, not certified** |
| `0x04 options`                          | see below                                                                           |
| `0x05 maxMsgSize`                       | `1024` (`transport::kRxMax`)                                                        |
| `0x06 pinUvAuthProtocols`               | `[1]`                                                                               |
| `0x07 maxCredentialCountInList`         | `8`                                                                                 |
| `0x08 maxCredentialIdLength`            | `96` (`keyhandle::kSize`)                                                           |
| `0x09 transports`                       | `["usb"]`                                                                           |
| `0x0D minPINLength`                     | `4` — exactly the bound `setPIN`/`changePIN` enforce                                |
| `0x14 remainingDiscoverableCredentials` | how many resident records still fit (capacity 48)                                   |

`"FIDO_2_0"` is a commitment, not decoration: once a client sees it, it sends credential commands. If
`MakeCredential`/`GetAssertion` are ever compiled back out of the firmware, the string has to leave with
them.

### `options`

| option           | what it reports                     |
| ---------------- | ----------------------------------- |
| `rk`             | `true` — resident keys exist        |
| `up`             | `true` — presence exists            |
| `plat`           | `false` — this is a token, not a platform |
| `credMgmt`       | `true`                              |
| `clientPin`      | `true` when a PIN is set            |
| `pinUvAuthToken` | `true`                              |

## Extensions

- **`credProtect`** — the protection level of a stored credential.
- **`hmac-secret`** — `GetAssertion` returns an HMAC result; the output travels **inside `authData`**, it
  is not a separate response field.

An extension in a request is a map with **integer** keys; its shape is validated before the presence gate,
which lets you check the parsing without lifting a finger.

## U2F (CTAP1) over `CTAPHID_MSG`

`REGISTER`, `AUTHENTICATE`, `VERSION` (`"U2F_V2"`). This is the legacy-client road; it lives next to CTAP2
and uses the same cryptography and the same storage.

## Credential storage

The private key **never leaves the board**: it is wrapped (AES-256) around the chip's secret, and what goes
out is a 96-byte handle. A resident record takes space in NVS, capacity **48** (measured by writing until
full, 2026-11-18). When space runs out the answer is `CTAP2_ERR_KEY_STORE_FULL`, and `0x14` at zero exists
so a client backs off in advance.

**There is no export** — no `exportCredential`, not even a hint of one. A copy of the keys is a handed-over
key (the owner's decision, 2026-11-19).

## PIN

**PIN/UV Auth Protocol One** only: ECDH P-256, `pinAuth` is HMAC-SHA-256 over a 32-byte pinToken,
`pinUvAuthParam` is 64 bytes. Minimum 4 characters, `kMaxRetries = 8`, the retry counter is reported by
`getPINRetries`. There is no Protocol Two.

## What is missing — and why that is not a "later"

| not implemented                        | reason                                                                                                                     |
| -------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| `0x0C` Large Blobs                     | `GetInfo` and the other answers fit in one `CBOR` response at `maxMsgSize = 1024`; the command would exist for a problem that does not exist here |
| `0x0D` `authenticatorConfig`           | no screen and no configuration channel; `setMinPINLength` is missing for the same reason                                   |
| biometrics / built-in UV               | the board has no sensor; `uv` stays a PIN                                                                                  |
| `updateUserInformation` (in `credMgmt`)| nobody needs `userName`/`displayName` changed, and there is nobody to change it                                            |
| PIN/UV Auth Protocol Two               | v1 already covers the requests the clients here have made                                                                   |
| `WINK`                                 | nothing to blink; half-promising is worse than saying "we can't"                                                            |
| certified attestation                  | the certificate is self-signed and the AAGUID is ours                                                                       |

## What is known about live-client behaviour (measured, 2026-11-20)

- On this bench `signCount` grows by **2** per `get()` operation: the Windows platform issues a pre-request
  with `up=false`, and that one counts too. The page shows `counter: undefined` at the same time — WebAuthn
  exposes the counter only via `getCredential()` with `getExtensions: { credProps: true }`.
- With `attestation: 'none'` the platform strips the attestation and zeroes the AAGUID before the page ever
  sees it. So "the site accepted the key" ≠ "the site saw our attestation".
- Chromium and Firefox on Windows reach the key through **the same** Windows WebAuthN stack
  (`MicrosoftCtapHidProvider`), so a second browser is not a second independent client.

Not verified and not claimed: behaviour on macOS and Android, `rk=true` against a real RP, HID-queue
behaviour under load.
