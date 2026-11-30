# Threat model

Honestly about what this key protects, what it does not, and what in it is irreversible.

## What is secret here

1. **The credential private keys.** They are not stored in the clear anywhere: they are derived from the
   secret of the specific chip (`ets_hmac_calculate_message`, purpose `ETS_EFUSE_KEY_PURPOSE_HMAC_UP`) and
   wrapped with AES-256. What goes out is a 96-byte handle.
2. **The wrapping secret** — which is also the binding "this key to this board".
3. **The firmware signing key** (`key/secure_boot_signing_rsa3072.pem`) — once `SECURE_BOOT_EN` is burned,
   whoever holds it can put any firmware on this board.

## What a person who read the flash gets

Nothing useful. After Secure Boot is on, the ROM's download mode refuses `flash_id` (`0x0a`) and
`read_flash` (`0xe`) — on this board `esptool` answers `This command ... is not supported in Secure Download
Mode` and never reaches the contents. Even if it did: the data is inside a wrapper, and the wrapper does not
unwrap without this chip.

What stays true alongside that and is worth remembering:

- **NVS does not physically wash out what was written.** A value survives overwrite, compaction and
  `nvs_erase_all` (measured 2026-11-20 with a reader firmware, not with a cable). The leftovers include
  material from before the move to eFuse wrapping. So "deleting credentials" is a logical event, not a
  physical one; a board that went to another person counts as compromised.
- The silicon level (probing, extraction) is outside this model. A 40-dollar key does not resist someone who
  can read a die.

## Irreversible

| action                            | why it is irreversible                                                                                                  |
| --------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `SECURE_BOOT_EN`                  | burned once; after it the board boots **only** firmware signed with your key. The key does not rotate after `SECURE_BOOT_DIGEST0` |
| `SECURE_BOOT_DIGEST0`             | binds you to one signing key                                                                                             |
| `SECURE_BOOT_KEY_REVOKE1/2`       | on the bench board the bootloader burned them itself (measured: `REVOKE1 = REVOKE2 = 1`); the spare digest slots are closed |
| **any** later `RD_CONFIG`         | enabling Secure Boot silently takes away the ability to put eFuse into read-protected state — the order of the important steps can no longer be changed |

**`authenticatorReset`** does not damage the hardware, but it breaks every credential enrolled on the key —
it changes the wrapping epoch, and old handles stop unwrapping even with an empty store. The bench key has
held real account credentials since 2026-11-20, so a reset here is not a test step.

## What this key does not do

- **It is not a backup.** Export is missing on purpose: a copy of the keys is a handed-over key (the owner's
  decision, 2026-11-19). A lost board = a lost second factor. Put **two** keys or another recovery method on
  any account you care about.
- **It has no trusted attestation.** The certificate is self-signed and the AAGUID was assigned by this
  project. A site will accept the key but gains no reason to tell it apart from another DIY build. There is
  no FIDO certification.
- **It has no built-in user verification.** `uv` is a PIN, not biometrics.
- **It does not defend against "put your finger down, please".** Presence is a touch on the pad; social
  engineering is outside the perimeter.
- **It does not hide the fact that a key is present**: the device enumerates as FIDO HID always.

## PIN

Minimum 4 characters (`minPINLength` is exactly the bound `setPIN`/`changePIN` enforce), 8 attempts, then a
block. PIN/UV Auth Protocol One. The PIN does not travel to the host in the clear: the exchange is over ECDH
P-256, `pinAuth` is HMAC-SHA-256 over a 32-byte token.

A note from live runs: the Windows platform may set a PIN on the key itself and then supply it on its own
without asking the user every time. "I was never asked" ≠ "the PIN was not used".

## Who holds the signing key

While `SECURE_BOOT_EN` is unburned, anyone with a cable can flash the board. After that, only the owner of
the `.pem`. Practical rules:

- the `.pem` stays out of git (it is in `.gitignore`) and **out of history**; you cannot recover from a leak
  afterwards;
- losing the `.pem` = the board never accepts an update again. That is not "inconvenient", it is a brick in
  the sense "the firmware cannot be updated";
- `SB_NO_SIGN=1` is the only way to flash unsigned, and also the only way to accidentally end up without
  updates on a protected board.

## What to do if the key is stolen

1. From the services' side — remove the credential (which is what a recovery second factor is for).
2. `authenticatorReset` on the key — so the next owner does not get whatever still unwraps.
3. Remember about NVS: the flash contents do not become unreadable after that, they become useless.
