# CTAP 2.1: PIN/UV Auth Protocol — выжимка для M4c

Дата выгрузки: 2026-11-17.

Источник: [FIDO Client to Authenticator Protocol (CTAP) 2.1, Public Review Draft, 15 June 2021](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html).
Файл скачан целиком (`http=200`, 1 046 666 байт), текст извлечён из HTML разбором тегов, цитаты ниже — дословные, с номерами разделов спеки.

Зачем этот файл: правило проекта — не утверждать о протоколе по памяти. PIN-протокол это ECDH +
AES-256-CBC + два разных производных ключа, и ошибка в порядке конкатенации не роняет обмен, а тихо
даёт неверный `pinAuth`, который отлаживается только разбором проводов. Поэтому порядок операций
здесь приведён цитатами, а не пересказом.

Номера разделов соответствуют CTAP 2.1. В CTAP 2.0 протокол назывался «PIN Protocol Version 1»;
в 2.1 он переименован в **PIN/UV Auth Protocol One (§6.5.6)** и нумеруется значением `1` в
параметре `pinUvAuthProtocol`.

---

## 1. §6.4 authenticatorGetInfo — ключи карты, которые касаются PIN

Дословно из таблицы ключей `GetInfo`:

> | maxMsgSize (0x05) | Unsigned Integer | Optional | Maximum message size supported by the authenticator.
> | pinUvAuthProtocols (0x06) | Array of Unsigned Integers | Optional | List of supported PIN/UV auth protocols in order of decreasing authenticator preference. MUST NOT contain duplicate values nor be empty if present.
> | maxCredentialCountInList (0x07) | Unsigned Integer | Optional | Maximum number of credentials supported in credentialID list at a time by the authenticator. MUST be greater than zero if present.
> | maxCredentialIdLength (0x08) | Unsigned Integer | Optional | Maximum Credential ID Length supported by the authenticator. MUST be greater than zero if present.
> | transports (0x09) | Array of strings | Optional | List of supported transports. Values are taken from the AuthenticatorTransport enum in [WebAuthn]. The list MUST NOT include duplicate values nor be empty if present. Platforms MUST tolerate unknown values.
> | algorithms (0x0A) | Array of PublicKeyCredentialParameters | Optional | ...

**Что это уже починило (2026-11-17).** Первый вариант блока `maxCredentialCountInList` в
`src/ctap2.cpp` занял «следующий свободный» ключ `0x0A`. По таблице выше `0x0A` — это `algorithms`,
то есть клиент прочитал бы целое там, где ждёт массив `PublicKeyCredentialParameters`. Правильный
ключ — `0x07`, и он встал между `0x05` и `0x08`, чтобы восходящий порядок ключей (канонический CBOR)
не сломался. Проверка «ключи идут по возрастанию» в хост-тесте эту ошибку поймать не могла: `0x09 <
0x0A`, порядок был честным, врал сам номер.

Для `clientPin` в `options` (ключ `0x04`) отдельного числа нет — это текстовый ключ `"clientPin"`;
в §6.4 отсутствующий option читается как «не поддерживается», поэтому сейчас его нет в нашей карте
намеренно.

## 2. §6.5.4 PIN/UV Auth Protocol Abstract Definition

> A specific PIN/UV auth protocol defines an implementation of two interfaces to cryptographic
> services: one for the authenticator, and one for the platform.

Интерфейс аутентификатора (дословно, сигнатуры):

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

Интерфейс платформы:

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

Отсюда: любой PIN-материал на проводе кратен 16 байтам. Это не «желательно», а граница формата —
`decrypt` обязан отказать на длине, не кратной блоку.

## 3. §6.5.6 PIN/UV Auth Protocol One — конкретные примитивы

> This section specifies a concrete instance of the abstract PIN/UV auth protocol interfaces. It is
> given the numeric identifier 1, and that is the value to pass in the pinUvAuthProtocol parameter in
> various commands, to select it.

Состояние:

> Key agreement key: a P-256 private key, x, and the associated public point xB, which is the result
> of a scalar-multiplication of the P-256 base point, B, by the private key.
> pinUvAuthToken, a random, opaque byte string that MUST be either 16 or 32 bytes long. This is
> generated afresh at power-on and reset when specified below.

`ecdh` и `kdf` — здесь весь порядок производных ключей:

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

`getPublicKey` — COSE_Key с обязательным `alg`, которого нет у ключа учётной записи:

> ```
>  1 (kty) = 2 (EC2)
>  3 (alg) = -25 (although this is not the algorithm actually used)
> -1 (crv) = 1 (P-256)
> -2 (x) = 32-byte, big-endian encoding of the x-coordinate of xB (the key agreement key's public point)
> -3 (y) = 32-byte, big-endian encoding of the y-coordinate of xB
> ```

Шифрование и MAC:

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

Что из этого прямо следует для кода:

- Ключ AES — это `sharedSecret`, то есть 32 байта. Отсюда и весь шаг 2 M4c: `src/aes128.*` умеет
  только 128-битный ключ, а протокол требует **AES-256-CBC**.
- IV — 16 нулей, без padding. Никакого CBC-«догадывания» по последнему блоку: `decrypt` обязан
  проверить кратность 16 до расшифрования.
- `pinAuth`/`pinUvAuthParam` — усечённый до 16 байт HMAC-SHA-256. Не 32 и не ECDSA.
- `verify` с `pinUvAuthToken` дополнительно требует, чтобы токен был «в использовании» — это состояние,
  а не только сравнение байтов.
- `alg = -25` в ключе соглашения передаётся, хотя фактически не используется. Это не опечатка и не
  повод его опускать: см. требование к `keyAgreement` в §6.5.5.

## 4. §6.5.5 authenticatorClientPIN (0x06) — параметры команды

Вход (дословно):

> | pinUvAuthProtocol (0x01) | Unsigned Integer | Optional | PIN/UV protocol version chosen by the platform. This MUST be a value supported by the authenticator, as determined by the pinUvAuthProtocols field of the authenticatorGetInfo response.
> | subCommand (0x02) | Unsigned Integer | Required | The specific action being requested.
> | keyAgreement (0x03) | COSE_Key | Optional | The platform key-agreement key. This COSE_Key-encoded public key MUST contain the optional "alg" parameter and MUST NOT contain any other optional parameters. The "alg" parameter MUST contain a COSEAlgorithmIdentifier value.
> | pinUvAuthParam (0x04) | Byte String | Optional | The output of calling authenticate on some context specific to the subcommand.
> | newPinEnc (0x05) | Byte String | Optional | An encrypted PIN.
> | pinHashEnc (0x06) | Byte String | Optional | An encrypted proof-of-knowledge of a PIN.
> | permissions (0x09) | Unsigned Integer | Optional | Bitfield of permissions. If present, MUST NOT be 0.
> | rpId (0x0A) | String | Optional | The RP ID to assign as the permissions RP ID.

Подкоманды (дословно, с числами):

> | getPINRetries | 0x01
> | getKeyAgreement | 0x02
> | setPIN | 0x03
> | changePIN | 0x04
> | getPinToken (superseded by getPinUvAuthTokenUsingUvWithPermissions or getPinUvAuthTokenUsingPinWithPermissions, thus for backwards compatibility only) | 0x05
> | getPinUvAuthTokenUsingUvWithPermissions | 0x06
> | getUVRetries | 0x07
> | getPinUvAuthTokenUsingPinWithPermissions | 0x09

Ответ:

> | KeyAgreement (0x01) | COSE_Key | Optional | The result of the authenticator calling getPublicKey. ...
> | pinUvAuthToken (0x02) | Byte String | Optional | The pinUvAuthToken, encrypted by calling encrypt with the shared secret as the key.
> | pinRetries (0x03) | Unsigned Integer | Optional | Number of PIN attempts remaining before lockout. ...
> | powerCycleState (0x04) | Boolean | Optional | Present and true if the authenticator requires a power cycle before any future PIN operation, false if no power cycle needed. If the field is omitted, no information is given about whether a power cycle is needed or not.
> | uvRetries (0x05) | Unsigned Integer | Optional | Number of uv attempts remaining before lockout.

Про `powerCycleState` там же важная оговорка — её нельзя отдавать вместо кода ошибки:

> This field is only valid in response to a getRetries request and authenticators MUST NOT use this
> field as an alternative to returning CTAP2_ERR_PIN_AUTH_BLOCKED when that is required by this
> specification: the power cycle behaviour is a security property and cannot be delegated to the
> platform to enforce.

`getKeyAgreement` (§6.5.5.4) и коды отказа на этом пути:

> If the authenticator does not receive mandatory parameters for this subcommand, end the operation by
> returning CTAP2_ERR_MISSING_PARAMETER.
> If the authenticator does not support the selected pinUvAuthProtocol, it returns
> CTAP1_ERR_INVALID_PARAMETER.
> Otherwise the authenticator sends a response with the following parameters: keyAgreement: the result
> of calling getPublicKey for the selected pinUvAuthProtocol.

И про переиспользование секрета (это ответ на «кэшировать ли sharedSecret»):

> Platforms obtain a shared secret for each transaction. The authenticator does not have to keep a
> list of sharedSecrets for all active sessions.
> If there are subsequent authenticatorClientPIN transactions, a new sharedSecret is generated every
> time.

## 5. §6.5.5.5 setPIN — что именно шифруется и в каком порядке

> newPinEnc: the result of calling encrypt(shared secret, paddedPin) where paddedPin is newPin padded
> on the right with 0x00 bytes to make it 64 bytes long. (Since the maximum length of newPin is 63
> bytes, there is always at least one byte of padding.)
> pinUvAuthParam: the result of calling authenticate(shared secret, newPinEnc).

Проверки на аутентификаторе (дословно, по порядку):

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

Про длину PIN (платформа считает символы, аутентификатор — байты UTF-8):

> Let "newPin" be the UTF-8 representation of newPinUnicode.
> If the byte length of "newPin" is greater than the max UTF-8 representation limit of 63 bytes, then
> the platform SHOULD display a "PIN too long" error message to the user.
> ... If the minPINLength member of the authenticatorGetInfo response is absent, then let
> platformMinPINLengthInCodePoints be 4. (The default minimum value)

То есть: храним мы **16 байт SHA-256 от PIN**, а не PIN; минимум по умолчанию 4 кодовых точки,
максимум 63 байта UTF-8.

## 6. §6.5.5.6 changePIN — порядок конкатенации для MAC

> pinHashEnc: The result of calling encrypt(shared secret, LEFT(SHA-256(curPin), 16)).
> newPinEnc: the result of calling encrypt(shared secret, paddedPin) where paddedPin is newPin padded
> on the right with 0x00 bytes to make it 64 bytes long.
> pinUvAuthParam: the result of calling authenticate(shared secret, newPinEnc || pinHashEnc).

Здесь `newPinEnc || pinHashEnc` — **именно в таком порядке**, и он отличается от `setPIN`, где MAC
идет по одному `newPinEnc`. Это и есть то место, где «тихий» баг был бы вероятнее всего.

Обработка неверного текущего PIN (дословно):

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

И финал успешной смены:

> Authenticator stores LEFT(SHA-256(newPin), 16) internally as the new value of CurrentStoredPIN.
> Authenticator sets the pinRetries counter to maximum count.
> Authenticator calls resetPinUvAuthToken() for all pinUvAuthProtocols supported by this
> authenticator. (I.e. all existing pinUvAuthTokens are invalidated.)

Заметьте `regenerate()` при неверном PIN: приватный ключ соглашения сбрасывается, поэтому следующий
обмен обязан начаться с нового `getKeyAgreement`, а не с переиспользования старого.

## 7. §6.5.5.7.1 getPinToken (0x05) — получаем токен по PIN

Подкоманда помечена superseded, но именно её шлют CTAP 2.0-платформы, и Windows входит в этот путь
(проверено на проводах в журнале проекта, §3.6 — там `clientPin` нами ещё не поддерживается, поэтому токен
пока не запрашивается вовсе).

> subCommand: getPinToken (0x05).
> keyAgreement: the platform key-agreement key.
> pinHashEnc: the result of calling encrypt(shared secret, LEFT(SHA-256(PIN), 16)).

Отказы:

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

Успех (и что именно уходит на провод):

> Create a new pinUvAuthToken by calling resetPinUvAuthToken() for all pinUvAuthProtocols supported by
> this authenticator. (I.e. all existing pinUvAuthTokens are invalidated.)
> Call beginUsingPinUvAuthToken(userIsPresent: false).
> If the noMcGaPermissionsWithClientPin option ID is present and set to false, or absent, then assign
> the pinUvAuthToken the default permissions.
> The authenticator returns the encrypted pinUvAuthToken for the specified pinUvAuthProtocol, i.e.
> encrypt(shared secret, pinUvAuthToken).

Про разрешения по умолчанию:

> If authenticatorClientPIN's getPinToken subcommand is invoked, default permissions of mc and ga
> (value 0x03) are assigned to the pinUvAuthToken.

## 8. §6.5.2.2 счётчики повторов

> pinRetries counter represents the number of attempts left before PIN is disabled.
> Authenticators MUST allow no more than 8 retries but MAY set a lower maximum.
> Each correct PIN entry resets the pinRetries and the uvRetries counters back to their maximum values
> unless the PIN is already disabled.
> Each incorrect PIN entry decrements the pinRetries by 1.
> Once the pinRetries counter reaches 0, both ClientPin as well as built-in user verification are
> disabled and can only be enabled if authenticator is reset.

Значит 8 — это потолок, а не значение по умолчанию, и «PIN разблокируется» только полным сбросом
аутентификатора; `powerCycleState`/переподключение USB от этого не спасает (в отличие от
`CTAP2_ERR_PIN_AUTH_BLOCKED`, который как раз про power cycle).

## 9. §8.2 — коды статуса PIN-семейства (для `src/ctap2.h`)

Дословно из таблицы:

> | 0x31 | CTAP2_ERR_PIN_INVALID | PIN Invalid.
> | 0x32 | CTAP2_ERR_PIN_BLOCKED | PIN Blocked.
> | 0x33 | CTAP2_ERR_PIN_AUTH_INVALID | PIN authentication, pinUvAuthParam, verification failed.
> | 0x34 | CTAP2_ERR_PIN_AUTH_BLOCKED | PIN authentication using pinUvAuthToken blocked. Requires power cycle to reset.
> | 0x35 | CTAP2_ERR_PIN_NOT_SET | No PIN has been set.
> | 0x36 | CTAP2_ERR_PUAT_REQUIRED | A pinUvAuthToken is required for the selected operation. See also the pinUvAuthToken option ID.
> | 0x37 | CTAP2_ERR_PIN_POLICY_VIOLATION | PIN policy violation. Currently only enforces minimum length.

В `src/ctap2.h` сейчас нет ни одного из них — добавляются вместе с кодом, который их возвращает.

## 10. Как PIN-токен входит в MakeCredential / GetAssertion

Параметры команд (дословно):

> authenticatorMakeCredential:
> | pinUvAuthParam (0x08) | Byte String | Optional | Result of calling authenticate(pinUvAuthToken, clientDataHash)
> | pinUvAuthProtocol (0x09) | Unsigned Integer | Optional | PIN/UV protocol version chosen by the platform
>
> authenticatorGetAssertion:
> | pinUvAuthParam (0x06) | Byte String | Optional | Result of calling authenticate(pinUvAuthToken, clientDataHash)
> | pinUvAuthProtocol (0x07) | Unsigned Integer | Optional | PIN/UV protocol version selected by platform.

Числа разные (0x08/0x09 против 0x06/0x07) — в этом и состоит риск «перенести ключи из одной команды в
другую».

`pinUvAuthParam` и опция `uv` взаимоисключающи, и приоритет у параметра:

> If the pinUvAuthParam is present, let the "uv" option be treated as being present with the value
> false.
> Note: pinUvAuthParam and the "uv" option are processed as mutually exclusive with pinUvAuthParam
> taking precedence.

Проверка на аутентификаторе (§6.1, шаг с `pinUvAuthParam`):

> If pinUvAuthParam parameter is present (implying the "uv" option is false (see Step 5)):
> Call verify(pinUvAuthToken, clientDataHash, pinUvAuthParam).
> If the verification returns error, then end the operation by returning CTAP2_ERR_PIN_AUTH_INVALID
> error.
> Verify that the pinUvAuthToken has the mc permission, if not, then end the operation by returning
> CTAP2_ERR_PIN_AUTH_INVALID.
> If the pinUvAuthToken has a permissions RP ID associated:
> If the permissions RP ID does not match the rp.id in this request, then end the operation by
> returning CTAP2_ERR_PIN_AUTH_INVALID.

И правило про флаг UP в authData — то, ради чего закрывается задокументированный в §3.6 пробел
«утверждение без касания»:

> Let userPresentFlagValue be false.
> If the pinUvAuthParam parameter is present then let userPresentFlagValue be the result of calling
> getUserPresentFlagValue().
> Else, if evidence of user interaction was provided as part of Step ...

То есть по умолчанию presence-флаг при наличии PIN-токена ставится в **false**, и только состояние
«пользователь уже подтверждало присутствие» поднимает его. Формулировка `getUserPresentFlagValue()`
относится к §6.5.3.2 (состояние `pinUvAuthToken`), куда и надо смотреть при реализации.

---

## Что берём из этого в M4c

1. **AES-256-CBC с нулевым IV** — блок шифрования с 32-байтным ключом (шаг 2). Существующий
   `src/aes128.*` не параметризуется: у него и размер контекста round-ключей (176 B), и число раундов
   (10) зашиты в типы и `constexpr`, так что это отдельный небольшой модуль, а не `template`.
2. **HMAC-SHA-256, усечённый до 16 байт** — уже есть в `src/hmac.h`, нужен только срез.
3. **ECDH на P-256** — `uECC_shared_secret` (`lib/micro-ecc/uECC.h:183`) даёт общую точку; берём
   32 байт X-координаты и один раз прогоняем через SHA-256. Проверить, что `uECC_shared_secret`
   возвращает именно X в big-endian и что точка проверяется на принадлежности кривой.
4. **Храним 16 байт SHA-256(PIN)**, а не PIN; `pinRetries` максимум 8; три подряд неверных —
   `PIN_AUTH_BLOCKED` до перезагрузки по питанию.
5. **`pinUvAuthToken` 16 или 32 байта**, генерируется заново на включении и при смене PIN; в ответе
   уходит зашифрованным общим секретом.
6. **COSE_Key ключа соглашения** обязан содержать `alg = -25` и не содержать других опциональных
   полей.
7. **`GetInfo`**: добавить `0x06 pinUvAuthProtocols = [1]` и опцию `"clientPin"`; не выдумывать номера
   ключей — см. историю с `0x07` выше.
