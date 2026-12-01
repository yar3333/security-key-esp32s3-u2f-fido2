# CTAP 2.1: PIN/UV Auth Protocol — a digest for M4c

Dump date: 2026-11-17.

Source: [FIDO Client to Authenticator Protocol (CTAP) 2.1, Public Review Draft, 15 June 2021](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html).
The file was downloaded whole (`http=200`, 1 046 666 bytes), the text extracted from the HTML by parsing tags; the quotations below are verbatim, with the spec's section numbers.

Why this file exists: the project rule is not to state anything about the protocol from memory. The
PIN protocol is ECDH + AES-256-CBC + two different derived keys, and a mistake in the concatenation
order does not crash the exchange — it quietly yields a wrong `pinAuth`, which only a wire dump
debugs. So the order of operations here is given as quotations, not as a paraphrase.

Section numbers follow CTAP 2.1. In CTAP 2.0 the protocol was called "PIN Protocol Version 1"; in 2.1
it is renamed **PIN/UV Auth Protocol One (§6.5.6)** and is numbered with the value `1` in the
`pinUvAuthProtocol` parameter.

---

## 1. §6.4 authenticatorGetInfo — the map keys that concern the PIN

Verbatim from the `GetInfo` key table:

> | maxMsgSize (0x05) | Unsigned Integer | Optional | Maximum message size supported by the authenticator.
> | pinUvAuthProtocols (0x06) | Array of Unsigned Integers | Optional | List of supported PIN/UV auth protocols in order of decreasing authenticator preference. MUST NOT contain duplicate values nor be empty if present.
> | maxCredentialCountInList (0x07) | Unsigned Integer | Optional | Maximum number of credentials supported in credentialID list at a time by the authenticator. MUST be greater than zero if present.
> | maxCredentialIdLength (0x08) | Unsigned Integer | Optional | Maximum Credential ID Length supported by the authenticator. MUST be greater than zero if present.
> | transports (0x09) | Array of strings | Optional | List of supported transports. Values are taken from the AuthenticatorTransport enum in [WebAuthn]. The list MUST NOT include duplicate values nor be empty if present. Platforms MUST tolerate unknown values.
> | algorithms (0x0A) | Array of PublicKeyCredentialParameters | Optional | ...

**What this already fixed (2026-11-17).** The first version of the `maxCredentialCountInList` block in
`src/ctap2.cpp` took the "next free" key `0x0A`. Per the table above, `0x0A` is `algorithms`, so a
client would have read an integer where it expects an array of `PublicKeyCredentialParameters`. The
right key is `0x07`, and it went between `0x05` and `0x08` so the ascending key order (canonical CBOR)
would not break. The "keys ascend" check in the host test could not catch this mistake: `0x09 <
0x0A`, the order was honest — it was the number itself that lied.

`clientPin` in `options` (key `0x04`) has no separate number — it is the text key `"clientPin"`;
in §6.4 an absent option reads as "not supported", so it is deliberately missing from our map for now.

## 2. §6.5.4 PIN/UV Auth Protocol Abstract Definition

> A specific PIN/UV auth protocol defines an implementation of two interfaces to cryptographic
> services: one for the authenticator, and one for the platform.

The authenticator's interface (verbatim, signatures):

> ```
>  initialize()
>  regenerate()
>  resetPinUvAuthToken()
>  getPublicKey() → coseKey
>  decapsulate(peerCoseKey) → sharedSecret | error
>  decrypt(sharedSecret, ciphertext) → plaintext | error
>  verify(key, message, signature) → success | error
> ```
> verify(key, message, signature) → success | error
> Verifies that the signature is a valid MAC for the given message.
> If the key parameter value is the current pinUvAuthToken, it also checks whether the pinUvAuthToken is in use or not.

The platform's interface:

> ```
>  initialize()
>  encapsulate(peerCoseKey) → (coseKey, sharedSecret) | error
>  encrypt(key, demPlaintext) → ciphertext
>  decrypt(key, ciphertext) → plaintext | error
>  authenticate(key, message) → signature
> ```
> encrypt(key, demPlaintext) → ciphertext
> Encrypts a plaintext to produce a ciphertext, which may be longer than the plaintext. The plaintext
> is restricted to being a multiple of the AES block size (16 bytes) in length.

From this: every piece of PIN material on the wire is a multiple of 16 bytes. That is not
"preferable" but a format boundary — `decrypt` must refuse a length that is not a multiple of a block.

## 3. §6.5.6 PIN/UV Auth Protocol One — the concrete primitives

> This section specifies a concrete instance of the abstract PIN/UV auth protocol interfaces. It is
> given the numeric identifier 1, and that is the value to pass in the pinUvAuthProtocol parameter in
> various commands, to select it.

State:

> Key agreement key: a P-256 private key, x, and the associated public point xB, which is the result
> of a scalar-multiplication of the P-256 base point, B, by the private key.
> pinUvAuthToken, a random, opaque byte string that MUST be either 16 or 32 bytes long. This is
> generated afresh at power-on and reset when specified below.

`ecdh` and `kdf` — the whole order of derived keys is here:

> ```
>  ecdh(peerCoseKey) → sharedSecret | error
> Parse peerCoseKey as specified for getPublicKey, below, and produce a P-256 point, Y. If
> unsuccessful, or if the resulting point is not on the curve, return error.
> Calculate xY, the shared point. (I.e. the scalar-multiplication of the peer's point, Y, with the
> local private key agreement key.)
> Let Z be the 32-byte, big-endian encoding of the x-coordinate of the shared point.
> Return kdf(Z).
>  kdf(Z) → sharedSecret
> Return SHA-256(Z)
> ```

`getPublicKey` — a COSE_Key with a mandatory `alg`, which an account key does not have:

> ```
>  1 (kty) = 2 (EC2)
>  3 (alg) = -25 (although this is not the algorithm actually used)
> -1 (crv) = 1 (P-256)
> -2 (x) = 32-byte, big-endian encoding of the x-coordinate of xB (the key agreement key's public point)
> -3 (y) = 32-byte, big-endian encoding of the y-coordinate of xB
> ```

Encryption and MAC:

> ```
>  encrypt(key, demPlaintext) → ciphertext
> Return the AES-256-CBC encryption of demPlaintext using an all-zero IV. (No padding is performed as
> the size of demPlaintext is required to be a multiple of the AES block length.)
>  decrypt(key, demCiphertext) → plaintext | error
> If the size of demCiphertext is not a multiple of the AES block length, return error. Otherwise
> return the AES-256-CBC decryption of demCiphertext using an all-zero IV.
>  authenticate(key, message) → signature
> Return the first 16 bytes of the result of computing HMAC-SHA-256 with the given key and message.
>  verify(key, message, signature) → success | error
> If the key parameter value is the current pinUvAuthToken and it is not in use, then return error.
> Compute HMAC-SHA-256 with the given key and message. Return success if signature is 16 bytes and is
> equal to the first 16 bytes of the result, otherwise return error.
> ```

What follows from this directly for the code:

- The AES key is the `sharedSecret`, that is 32 bytes. Hence all of M4c step 2: `src/aes128.*` handles
  a 128-bit key only, while the protocol requires **AES-256-CBC**.
- The IV is 16 zeros, no padding. No CBC "guessing" from the last block: `decrypt` must check
  divisibility by 16 before decrypting.
- `pinAuth`/`pinUvAuthParam` is HMAC-SHA-256 truncated to 16 bytes. Not 32 and not ECDSA.
- `verify` with a `pinUvAuthToken` additionally requires the token to be "in use" — that is state, not
  only a byte comparison.
- `alg = -25` in the agreement key is sent although it is not actually used. That is not a typo and not
  a reason to omit it: see the `keyAgreement` requirement in §6.5.5.

## 4. §6.5.5 authenticatorClientPIN (0x06) — the command's parameters

Input (verbatim):

> | pinUvAuthProtocol (0x01) | Unsigned Integer | Optional | PIN/UV protocol version chosen by the platform. This MUST be a value supported by the authenticator, as determined by the pinUvAuthProtocols field of the authenticatorGetInfo response.
> | subCommand (0x02) | Unsigned Integer | Required | The specific action being requested.
> | keyAgreement (0x03) | COSE_Key | Optional | The platform key-agreement key. This COSE_Key-encoded public key MUST contain the optional "alg" parameter and MUST NOT contain any other optional parameters. The "alg" parameter MUST contain a COSEAlgorithmIdentifier value.
> | pinUvAuthParam (0x04) | Byte String | Optional | The output of calling authenticate on some context specific to the subcommand.
> | newPinEnc (0x05) | Byte String | Optional | An encrypted PIN.
> | pinHashEnc (0x06) | Byte String | Optional | An encrypted proof-of-knowledge of a PIN.
> | permissions (0x09) | Unsigned Integer | Optional | Bitfield of permissions. If present, MUST NOT be 0.
> | rpId (0x0A) | String | Optional | The RP ID to assign as the permissions RP ID.

Subcommands (verbatim, with numbers):

> | getPINRetries | 0x01
> | getKeyAgreement | 0x02
> | setPIN | 0x03
> | changePIN | 0x04
> | getPinToken (superseded by getPinUvAuthTokenUsingUvWithPermissions or getPinUvAuthTokenUsingPinWithPermissions, thus for backwards compatibility only) | 0x05
> | getPinUvAuthTokenUsingUvWithPermissions | 0x06
> | getUVRetries | 0x07
> | getPinUvAuthTokenUsingPinWithPermissions | 0x09

Response:

> | KeyAgreement (0x01) | COSE_Key | Optional | The result of the authenticator calling getPublicKey. ...
> | pinUvAuthToken (0x02) | Byte String | Optional | The pinUvAuthToken, encrypted by calling encrypt with the shared secret as the key.
> | pinRetries (0x03) | Unsigned Integer | Optional | Number of PIN attempts remaining before lockout. ...
> | powerCycleState (0x04) | Boolean | Optional | Present and true if the authenticator requires a power cycle before any future PIN operation, false if no power cycle needed. If the field is omitted, no information is given about whether a power cycle is needed or not.
> | uvRetries (0x05) | Unsigned Integer | Optional | Number of uv attempts remaining before lockout.

About `powerCycleState` there is an important caveat in the same place — it must not be returned
instead of an error code:

> This field is only valid in response to a getRetries request and authenticators MUST NOT use this
> field as an alternative to returning CTAP2_ERR_PIN_AUTH_BLOCKED when that is required by this
> specification: the power cycle behaviour is a security property and cannot be delegated to the
> platform to enforce.

`getKeyAgreement` (§6.5.5.4) and the refusal codes on that path:

> If the authenticator does not receive mandatory parameters for this subcommand, end the operation by
> returning CTAP2_ERR_MISSING_PARAMETER.
> If the authenticator does not support the selected pinUvAuthProtocol, it returns
> CTAP1_ERR_INVALID_PARAMETER.
> Otherwise the authenticator sends a response with the following parameters: keyAgreement: the result
> of calling getPublicKey for the selected pinUvAuthProtocol.

And on reusing the secret (this answers "should sharedSecret be cached"):

> Platforms obtain a shared secret for each transaction. The authenticator does not have to keep a
> list of sharedSecrets for all active sessions.
> If there are subsequent authenticatorClientPIN transactions, a new sharedSecret is generated every
> time.

## 5. §6.5.5.5 setPIN — exactly what is encrypted and in what order

> newPinEnc: the result of calling encrypt(shared secret, paddedPin) where paddedPin is newPin padded
> on the right with 0x00 bytes to make it 64 bytes long. (Since the maximum length of newPin is 63
> bytes, there is always at least one byte of padding.)
> pinUvAuthParam: the result of calling authenticate(shared secret, newPinEnc).

Checks on the authenticator (verbatim, in order):

> If the authenticator does not receive mandatory parameters for this command, it returns
> CTAP2_ERR_MISSING_PARAMETER error.
> If pinUvAuthProtocol is not supported, return CTAP1_ERR_INVALID_PARAMETER.
> If a PIN has already been set, authenticator returns CTAP2_ERR_PIN_AUTH_INVALID error.
> The authenticator calls decapsulate on the provided platform key-agreement key to obtain the shared
> secret. If an error results, it returns CTAP1_ERR_INVALID_PARAMETER.
> The authenticator calls verify(shared secret, newPinEnc, pinUvAuthParam)
> If an error results, it returns CTAP2_ERR_PIN_AUTH_INVALID.
> The authenticator calls decrypt(shared secret, newPinEnc) to produce paddedNewPin. If an error
> results, it returns CTAP2_ERR_PIN_AUTH_INVALID.
> If paddedNewPin is NOT 64 bytes long, it returns CTAP1_ERR_INVALID_PARAMETER.
> The authenticator drops all trailing 0x00 bytes from paddedNewPin to produce newPin.
> The authenticator checks the length of newPin against the current minimum PIN length, returning
> CTAP2_ERR_PIN_POLICY_VIOLATION if it is too short.
> ...
> Authenticator remembers newPin length internally as PINCodePointLength.
> Authenticator stores LEFT(SHA-256(newPin), 16) internally as CurrentStoredPIN, sets the pinRetries
> counter to maximum count, and returns CTAP2_OK.

About the PIN length (the platform counts code points, the authenticator counts UTF-8 bytes):

> Let "newPin" be the UTF-8 representation of newPinUnicode.
> If the byte length of "newPin" is greater than the max UTF-8 representation limit of 63 bytes, then
> the platform SHOULD display a "PIN too long" error message to the user.
> ... If the minPINLength member of the authenticatorGetInfo response is absent, then let
> platformMinPINLengthInCodePoints be 4. (The default minimum value)

That is: what we store is **16 bytes of SHA-256 over the PIN**, not the PIN; the default minimum is 4
code points, the maximum is 63 UTF-8 bytes.

## 6. §6.5.5.6 changePIN — the concatenation order for the MAC

> pinHashEnc: The result of calling encrypt(shared secret, LEFT(SHA-256(curPin), 16)).
> newPinEnc: the result of calling encrypt(shared secret, paddedPin) where paddedPin is newPin padded
> on the right with 0x00 bytes to make it 64 bytes long.
> pinUvAuthParam: the result of calling authenticate(shared secret, newPinEnc || pinHashEnc).

Here `newPinEnc || pinHashEnc` is **in exactly that order**, and it differs from `setPIN`, where the
MAC covers `newPinEnc` alone. This is the place where a "silent" bug was most likely.

Handling a wrong current PIN (verbatim):

> Authenticator decrements the pinRetries counter by 1.
> Authenticator decrypts pinHashEnc using decrypt(shared secret, pinHashEnc) and verifies against its
> internal stored LEFT(SHA-256(curPin), 16).
> If an error results, or a mismatch is detected, the authenticator performs the following operations:
> Calls regenerate for the selected pinUvAuthProtocol.
> Authenticator returns errors according to following conditions:
> If the pinRetries counter is 0, return CTAP2_ERR_PIN_BLOCKED error.
> If the authenticator sees 3 consecutive mismatches, it returns CTAP2_ERR_PIN_AUTH_BLOCKED,
> indicating that power cycling is needed for further operations. This is done so that malware running
> on the platform should not be able to block the device without user interaction.
> Else return CTAP2_ERR_PIN_INVALID error.

And the end of a successful change:

> Authenticator stores LEFT(SHA-256(newPin), 16) internally as the new value of CurrentStoredPIN.
> Authenticator sets the pinRetries counter to maximum count.
> Authenticator calls resetPinUvAuthToken() for all pinUvAuthProtocols supported by this
> authenticator. (I.e. all existing pinUvAuthTokens are invalidated.)

Note `regenerate()` on a wrong PIN: the agreement private key is reset, so the next exchange must start
with a fresh `getKeyAgreement` rather than reusing the old one.

## 7. §6.5.5.7.1 getPinToken (0x05) — getting a token from a PIN

The subcommand is marked superseded, but it is exactly what CTAP 2.0 platforms send, and Windows falls
into this path (checked on the wire in the project journal — there `clientPin` was not supported by us yet,
so no token is requested at all for now).

> subCommand: getPinToken (0x05).
> keyAgreement: the platform key-agreement key.
> pinHashEnc: the result of calling encrypt(shared secret, LEFT(SHA-256(PIN), 16)).

Refusals:

> If authenticatorClientPIN's permissions parameter is present in the getPinToken (0x05) subcommand,
> return CTAP1_ERR_INVALID_PARAMETER.
> If authenticatorClientPIN's rpId parameter is present in the getPinToken (0x05) subcommand, return
> CTAP1_ERR_INVALID_PARAMETER.
> If the pinRetries counter is 0, return CTAP2_ERR_PIN_BLOCKED error.
> ...
> If the authenticator has a display, request user consent for the default permissions. If this is not
> approved, return CTAP2_ERR_OPERATION_DENIED.
> Authenticator decrements the pinRetries counter by 1.
> Authenticator decrypts pinHashEnc using decrypt and verifies against its internally stored
> CurrentStoredPIN.

Success (and exactly what goes onto the wire):

> Create a new pinUvAuthToken by calling resetPinUvAuthToken() for all pinUvAuthProtocols supported by
> this authenticator. (I.e. all existing pinUvAuthTokens are invalidated.)
> Call beginUsingPinUvAuthToken(userIsPresent: false).
> If the noMcGaPermissionsWithClientPin option ID is present and set to false, or absent, then assign
> the pinUvAuthToken the default permissions.
> The authenticator returns the encrypted pinUvAuthToken for the specified pinUvAuthProtocol, i.e.
> encrypt(shared secret, pinUvAuthToken).

About the default permissions:

> If authenticatorClientPIN's getPinToken subcommand is invoked, default permissions of mc and ga
> (value 0x03) are assigned to the pinUvAuthToken.

## 8. §6.5.2.2 the retry counters

> pinRetries counter represents the number of attempts left before PIN is disabled.
> Authenticators MUST allow no more than 8 retries but MAY set a lower maximum.
> Each correct PIN entry resets the pinRetries and the uvRetries counters back to their maximum values
> unless the PIN is already disabled.
> Each incorrect PIN entry decrements the pinRetries by 1.
> Once the pinRetries counter reaches 0, both ClientPin as well as built-in user verification are
> disabled and can only be enabled if authenticator is reset.

So 8 is a ceiling, not a default, and "the PIN unlocks" only happens by resetting the authenticator
entirely; `powerCycleState`/re-plugging USB does not help with that (unlike
`CTAP2_ERR_PIN_AUTH_BLOCKED`, which is exactly about a power cycle).

## 9. §8.2 — the PIN-family status codes (for `src/ctap2.h`)

Verbatim from the table:

> | 0x31 | CTAP2_ERR_PIN_INVALID | PIN Invalid.
> | 0x32 | CTAP2_ERR_PIN_BLOCKED | PIN Blocked.
> | 0x33 | CTAP2_ERR_PIN_AUTH_INVALID | PIN authentication, pinUvAuthParam, verification failed.
> | 0x34 | CTAP2_ERR_PIN_AUTH_BLOCKED | PIN authentication using pinUvAuthToken blocked. Requires power cycle to reset.
> | 0x35 | CTAP2_ERR_PIN_NOT_SET | No PIN has been set.
> | 0x36 | CTAP2_ERR_PUAT_REQUIRED | A pinUvAuthToken is required for the selected operation. See also the pinUvAuthToken option ID.
> | 0x37 | CTAP2_ERR_PIN_POLICY_VIOLATION | PIN policy violation. Currently only enforces minimum length.

`src/ctap2.h` currently has none of them — they are added together with the code that returns them.

## 10. How the PIN token enters MakeCredential / GetAssertion

The commands' parameters (verbatim):

> authenticatorMakeCredential:
> | pinUvAuthParam (0x08) | Byte String | Optional | Result of calling authenticate(pinUvAuthToken, clientDataHash)
> | pinUvAuthProtocol (0x09) | Unsigned Integer | Optional | PIN/UV protocol version chosen by the platform
>
> authenticatorGetAssertion:
> | pinUvAuthParam (0x06) | Byte String | Optional | Result of calling authenticate(pinUvAuthToken, clientDataHash)
> | pinUvAuthProtocol (0x07) | Unsigned Integer | Optional | PIN/UV protocol version selected by platform.

The numbers differ (0x08/0x09 against 0x06/0x07) — that is exactly the risk of "copying the keys from
one command into the other".

`pinUvAuthParam` and the `uv` option are mutually exclusive, and the parameter wins:

> If the pinUvAuthParam is present, let the "uv" option be treated as being present with the value
> false.
> Note: pinUvAuthParam and the "uv" option are processed as mutually exclusive with pinUvAuthParam
> taking precedence.

The check on the authenticator (§6.1, the step with `pinUvAuthParam`):

> If pinUvAuthParam parameter is present (implying the "uv" option is false (see Step 5)):
> Call verify(pinUvAuthToken, clientDataHash, pinUvAuthParam).
> If the verification returns error, then end the operation by returning CTAP2_ERR_PIN_AUTH_INVALID
> error.
> Verify that the pinUvAuthToken has the mc permission, if not, then end the operation by returning
> CTAP2_ERR_PIN_AUTH_INVALID.
> If the pinUvAuthToken has a permissions RP ID associated:
> If the permissions RP ID does not match the rp.id in this request, then end the operation by
> returning CTAP2_ERR_PIN_AUTH_INVALID.

And the rule about the UP flag in authData — the reason the "assertion without a touch" gap documented
in the project journal gets closed:

> Let userPresentFlagValue be false.
> If the pinUvAuthParam parameter is present then let userPresentFlagValue be the result of calling
> getUserPresentFlagValue().
> Else, if evidence of user interaction was provided as part of Step ...

So by default the presence flag is **false** when a PIN token is present, and only the state "the user
has already confirmed presence" raises it. The wording `getUserPresentFlagValue()` refers to §6.5.3.2
(the `pinUvAuthToken` state), which is where to look when implementing it.

---

## What M4c takes from this

1. **AES-256-CBC with a zero IV** — a cipher block with a 32-byte key (step 2). The existing
   `src/aes128.*` is not parameterisable: both its round-key context size (176 B) and its round count
   (10) are baked into types and `constexpr`, so this is a separate small module, not a `template`.
2. **HMAC-SHA-256 truncated to 16 bytes** — already in `src/hmac.h`, only the slice is needed.
3. **ECDH on P-256** — `uECC_shared_secret` (`lib/micro-ecc/uECC.h:183`) gives the shared point; take
   the 32 bytes of the X coordinate and run them through SHA-256 once. Check that
   `uECC_shared_secret` returns exactly X in big-endian and that the point is checked for being on the
   curve.
4. **Store 16 bytes of SHA-256(PIN)**, not the PIN; `pinRetries` maximum 8; three wrong ones in a row —
   `PIN_AUTH_BLOCKED` until a power cycle.
5. **`pinUvAuthToken` 16 or 32 bytes**, regenerated at power-on and on a PIN change; in the response it
   goes out encrypted with the shared secret.
6. The agreement key's **COSE_Key** must contain `alg = -25` and no other optional fields.
7. **`GetInfo`**: add `0x06 pinUvAuthProtocols = [1]` and the `"clientPin"` option; do not invent key
   numbers — see the `0x07` story above.
