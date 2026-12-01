#!/usr/bin/env python3
"""authenticatorClientPIN and authenticatorCredentialManagement on the board.

Why a separate file. Everything in u2f_transport_test.py is about framing and about refusals that
need no secret; those run on every bench pass. Here a PIN is needed — the one the bench key carries —
and this is the only place where getPinToken and getPinUvAuthTokenUsingPinWithPermissions and the six
subcommands of 0x0A execute on hardware: before 2026-11-18 they lived only in the host test, and the
evidence on the wire was "the firmware says so".

setPIN and changePIN have been here since 2026-11-19 and the old reason "we do not touch the PIN" is
gone: neither §6.5.5.5 nor §6.5.5.6 has a single user-presence step — a finger is needed only by
authenticatorReset itself (§6.6), and that is already a separate run. The refusals of these two
subcommands are read on a board with a PIN already set; the success paths only next to a reset, where
the PIN gets set anew anyway, and those live in reset_test.py. Provisioning the bench PIN is still
Windows' job (measured, the project journal): this file does not replace it. setPIN is needed by the other
file — reset_test.py, which sets the bench PIN itself after a reset, without a browser.

Since 2026-11-19 the client speaks protocol two as well: handshake, field packing and MAC take the
number from the request instead of living as one hardcoded one — exactly like `pinwire` in the
firmware, where the same idea replaced four singleton functions. Before that day protocol two on the
board was exercised only by the platform (Windows); the bench's own client did not have it.

Run from WSL, key attached (usbipd attach --wsl --busid <N>):

    python3 test/usb/pin_protocol_test.py --pin 123456
    python3 test/usb/pin_protocol_test.py --pin 123456 --touch
    python3 test/usb/pin_protocol_test.py --pin 123456 --wrong-pin

--touch is off by default: these checks create (and sign with, and delete) a real credential, and
every such command waits for the pad — twelve windows in total. The refusals that need no finger
(0x14, 0x02, 0x40, 0x36, 0x3E, 0x30 and 0x33 on a wrong scope) arrive before any touch wait — both are
visible in the firmware log. No 0x0A subcommand asks for a touch itself, so its refusals read without
the flag too. --wrong-pin spends one of the eight attempts on a wrong pinHashEnc and immediately
checks that after a successful getPinToken the counter returned to its maximum.

Resetting the key lives in reset_test.py: it is the only one allowed to erase what the other files
measure with, and since 2026-11-19 it is also the one that gives this file its PIN back via setPIN.
"""

import argparse
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import hid  # noqa: E402  (after sys.path: the helpers come from the neighbouring set)
import u2f_transport_test as T  # noqa: E402

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:
    print("python3-cryptography is required: this is ECDH and AES-256-CBC, without them there is "
          "nothing to check")
    sys.exit(2)

CTAP_CLIENT_PIN = 0x06
CTAP_CRED_MGMT = 0x0A
# 0x07, not 0x04 or 0x05: §6.6 is titled "authenticatorReset (0x07)", and it is the same number as in
# src/ctap2.h (kReset). CTAP command numbering does not match what memory suggests from the name —
# checked against the specification text.
CTAP_RESET = 0x07
SUB_PIN_RETRIES = 0x01
SUB_KEY_AGREEMENT = 0x02
SUB_SET_PIN = 0x03
SUB_CHANGE_PIN = 0x04
SUB_GET_PIN_TOKEN = 0x05
SUB_PIN_TOKEN_PERMS = 0x09
PROTO_V1 = 1
PROTO_V2 = 2
# A protocol number the key does not actually have — what 2 was before 2026-11-19. The roles swapped
# in more than a cosmetic way: as soon as the key spoke protocol two, "a protocol number outside the
# list" queried under number 2 silently became a check of someone else's sharedSecret — a v1
# pinHashEnc under the declared v2 decrypts to garbage, and the key honestly answered PIN_INVALID
# instead of INVALID_PARAMETER. Caught by the 2026-11-19 run; that answer cost one PIN attempt,
# because the decrement happens before the comparison (§6.5.5.7.1).
PROTO_UNSUPPORTED = 3

# Subcommands of authenticatorCredentialManagement (§6.8). updateUserInformation is in the list but
# there is no implementation: name and displayName are not stored anywhere, and §8.2 says to answer
# INVALID_SUBCOMMAND both for that and for the other reason.
SUB_CM_METADATA = 0x01
SUB_CM_RPS_BEGIN = 0x02
SUB_CM_RPS_NEXT = 0x03
SUB_CM_CREDS_BEGIN = 0x04
SUB_CM_CREDS_NEXT = 0x05
SUB_CM_DELETE = 0x06
SUB_CM_UPDATE_USER = 0x07

# permission bits from the §6.5.4 registry. mc, ga and — since 2026-11-18, when credMgmt appeared in
# GetInfo — cm are grantable; §6.5.5.7.2 step 4 refuses cm exactly while credMgmt is false or absent.
PERM_MC, PERM_GA = 0x01, 0x02
PERM_CM, PERM_BE, PERM_LBW, PERM_ACFG = 0x04, 0x08, 0x10, 0x20

MAX_RETRIES = 8

NAMES = {
    0x00: "CTAP2_OK",
    0x02: "CTAP1_ERR_INVALID_PARAMETER",
    0x14: "CTAP2_ERR_MISSING_PARAMETER",
    0x2E: "CTAP2_ERR_NO_CREDENTIALS",
    0x2F: "CTAP2_ERR_USER_ACTION_TIMEOUT",
    0x30: "CTAP2_ERR_NOT_ALLOWED",
    0x31: "CTAP2_ERR_PIN_INVALID",
    0x32: "CTAP2_ERR_PIN_BLOCKED",
    0x33: "CTAP2_ERR_PIN_AUTH_INVALID",
    0x34: "CTAP2_ERR_PIN_AUTH_BLOCKED",
    0x35: "CTAP2_ERR_PIN_NOT_SET",
    0x36: "CTAP2_ERR_PUAT_REQUIRED",
    0x3E: "CTAP2_ERR_INVALID_SUBCOMMAND",
    0x40: "CTAP2_ERR_UNAUTHORIZED_PERMISSION",
}


def name(code: int) -> str:
    return NAMES.get(code) or T.CTAP_ERR_NAMES.get(code, f"0x{code:02x}")


class Report:
    """The same report format as u2f_transport_test: one line per check, one line for the total."""

    def __init__(self):
        self.passed = 0
        self.skipped = 0
        self.failed = []

    def check(self, what, fn):
        try:
            detail = fn()
        except Exception as exc:  # noqa: BLE001 - an exception of any kind here is a failed check
            self.failed.append(what)
            print(f"FAIL  {what}  -  {exc}")
            return
        self.passed += 1
        print(f"PASS  {what}" + (f"  ({detail})" if detail else ""))

    def skip(self, what, why):
        self.skipped += 1
        print(f"SKIP  {what}  ({why})")

    def finish(self):
        if self.failed:
            print(f"\nRESULT: FAIL - {len(self.failed)} of "
                  f"{self.passed + len(self.failed)} checks failed, {self.skipped} skipped")
            for what in self.failed:
                print(f"  - {what}")
            return 1
        print(f"\nRESULT: PASS - {self.passed} checks passed, {self.skipped} skipped")
        return 0


def connect():
    """Open the FIDO collection and establish a channel: every PIN command goes over the one."""
    path = None
    for entry in hid.enumerate():
        if entry["vendor_id"] == 0x303A:
            path = entry["path"]
    if path is None:
        raise SystemExit("no device 303a:*: usbipd attach --wsl --busid <N>, "
                         "or the key is with Windows right now")
    key = T.Key(path)
    resp = key.init(bytes(range(8)))
    cid = int.from_bytes(bytes(resp[2][8:12]), "big")
    return key, cid


def ctap(key, cid, cmd, body=b"", timeout_ms=4000):
    """One CTAP request, (status, the rest). We step over KEEPALIVE — recv() already handles it, the
    loop here is for a stack that still hands them out."""
    key.message(cid, T.CMD_CBOR, bytes([cmd]) + body)
    while True:
        got = key.recv(timeout_ms=timeout_ms)
        if got is None:
            raise T.UsbHidError(f"no answer to CTAP command 0x{cmd:02x}")
        if got[1] == T.CMD_KEEPALIVE:
            continue
        if got[1] != T.CMD_CBOR:
            raise T.UsbHidError(f"answered with command 0x{got[1]:02x}, expected CTAPHID_CBOR")
        payload = bytes(got[2])
        if not payload:
            raise T.UsbHidError("empty CTAPHID_CBOR response")
        return payload[0], payload[1:]


def client_pin(key, cid, fields, timeout_ms=4000):
    return ctap(key, cid, CTAP_CLIENT_PIN, T.cbor_write(fields), timeout_ms)


def aes(key: bytes, data: bytes, decrypt: bool = False, iv: bytes = b"\x00" * 16) -> bytes:
    """AES-256-CBC without padding: in the protocol (§6.5.5.1) the length is a multiple of the block
    by construction, so any padding here would itself be a bug. A zero IV is protocol one; protocol
    two carries its own IV in the first 16 bytes of the message and passes it in explicitly
    (`seal`/`unseal`)."""
    if len(data) % 16:
        raise ValueError(f"length {len(data)} is not a multiple of the AES block")
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    ctx = cipher.decryptor() if decrypt else cipher.encryptor()
    return ctx.update(data) + ctx.finalize()


def kdf2(z: bytes) -> bytes:
    """§6.5.7: kdf is TWO HKDF invocations, salt = 32 zeros, L = 32, contexts "CTAP2 HMAC key" and
    "CTAP2 AES key". It is not replaceable by one invocation with L=64: T(1) comes out the same for
    both, so the HMAC half would be right and only the AES half would disagree — a divergence without
    a single symptom. The host test compares against a single invocation for exactly that reason; here
    the client does the same computation, and a mistake in either context would yield 64 plausible
    bytes."""
    return b"".join(
        HKDF(algorithm=hashes.SHA256(), length=32, salt=b"\x00" * 32, info=info).derive(z)
        for info in (b"CTAP2 HMAC key", b"CTAP2 AES key"))


def seal(secret: bytes, plain: bytes, protocol: int = PROTO_V1) -> bytes:
    """One encrypted request field (pinHashEnc and the like). Protocol two puts a random IV in front
    of the ciphertext, so its field is a block longer — and that is not cosmetic: a 32-byte
    pinHashEnc where protocol one expects 16 is read by the device as a different message, not as the
    same secret."""
    if protocol == PROTO_V1:
        return aes(secret, plain)
    iv = os.urandom(16)
    return iv + aes(secret[32:], plain, iv=iv)


def unseal(secret: bytes, msg: bytes, protocol: int = PROTO_V1) -> bytes:
    """Parse a response field. For protocol two 16 bytes is an IV and nothing (§6.5.7), so the lower
    bound is strictly more than a block, not "at least"."""
    if protocol == PROTO_V1:
        return aes(secret, msg, decrypt=True)
    if len(msg) <= 16:
        raise T.UsbHidError(f"a protocol-two message of {len(msg)} B is an IV and nothing")
    return aes(secret[32:], msg[16:], decrypt=True, iv=msg[:16])


def handshake(key, cid, protocol=PROTO_V1):
    """getKeyAgreement plus our ephemeral pair.

    Returns the sharedSecret and OUR COSE key for the request. That is not a detail but the place
    where the first 2026-11-18 run tripped: sending the device's key instead of your own asks the
    authenticator to compute ECDH from its own public point, get a different sharedSecret and see
    PIN_INVALID with a PIN that is definitely correct.

    A separate pair per exchange, as §6.5.5.3 requires: after a failed PIN check the authenticator
    regenerates its side, and the old sharedSecret stops being anything.
    """
    status, body = client_pin(key, cid, {0x01: protocol, 0x02: SUB_KEY_AGREEMENT})
    if status != 0x00:
        raise T.UsbHidError(f"getKeyAgreement: {name(status)}")
    resp, _ = T.cbor_read(body)
    peer_cose = resp[0x01]
    x, y = peer_cose[-2], peer_cose[-3]
    if len(x) != 32 or len(y) != 32:
        raise T.UsbHidError(f"keyAgreement returned x/y of {len(x)}/{len(y)} B, expected 32/32")
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + x + y)

    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    # alg is -25 here (ECDH-ES + HKDF-256), not -7: keyAgreement is an agreement key, and §6.5.6
    # names it explicitly. The firmware checks it while parsing and answers INVALID_PARAMETER for
    # anything else, which would push a refusal even into the checks that are about scopes and
    # required parameters.
    our_cose = {1: 2, 3: -25, -1: 1,
                -2: nums.x.to_bytes(32, "big"),
                -3: nums.y.to_bytes(32, "big")}
    # §6.5.5.1: sharedSecret = SHA-256 of the x-coordinate of the shared point, not of the whole
    # point. Protocol two replaces this with the kdf of §6.5.7: the same 32 bytes of Z in, 64 out,
    # and the first 32 of those are the HMAC key, the second 32 the AES key.
    z = priv.exchange(ec.ECDH(), peer)
    return (hashlib.sha256(z).digest() if protocol == PROTO_V1 else kdf2(z)), our_cose


def pin_hash_enc(shared: bytes, pin: str, protocol: int = PROTO_V1) -> bytes:
    return seal(shared, hashlib.sha256(pin.encode("utf-8")).digest()[:16], protocol)


def token_mac(token: bytes, msg: bytes, protocol: int = PROTO_V1) -> bytes:
    """pinUvAuthParam: the left 16 bytes of HMAC-SHA-256 (§6.5.6 authenticate) for protocol one, the
    full 32 (§6.5.7 authenticate2) for two.

    Truncating the key to 32 bytes comes out of §6.5.7 too, and it is not about buffer size: with a
    64-byte shared secret the HMAC would be computed under a key no platform has, which is not a
    refusal but a MAC that simply never matches.
    """
    full = hmac.new(token[:32], msg, hashlib.sha256).digest()
    return full[:16] if protocol == PROTO_V1 else full


def padded_pin(pin: str) -> bytes:
    """paddedPin: the PIN's UTF-8 bytes, padded on the right with 0x00 to 64 (§6.5.5.5 step 4.4).

    The padding is part of the protocol, not a convenience for the caller: at most 63 bytes leaves
    exactly one zero, so "cut at the first 0x00" is safe at the boundary for both the authenticator
    and us.
    """
    raw = pin.encode("utf-8")
    if not 1 <= len(raw) <= 63:
        raise ValueError(f"PIN is {len(raw)} B, the spec holds 1..63 before padding")
    return raw + b"\x00" * (64 - len(raw))


def pin_write_request(key, cid, sub, pin=None, new_pin=None, protocol=PROTO_V1, declared=None,
                      pin_auth="auto", permissions=None):
    """setPIN (0x03) / changePIN (0x04). Parameter numbers per §6.5.5: pinUvAuthParam 0x04,
    newPinEnc 0x05, pinHashEnc 0x06.

    The MAC is computed over DIFFERENT messages: setPIN signs newPinEnc alone (§6.5.5.5 step 4.5),
    changePIN — newPinEnc || pinHashEnc in exactly that order (§6.5.5.6 step 4.6). So `msg` is built
    in the same sequence as the fields: swapping them would not give "almost right" but 0x33 on every
    changePIN request at once.

    pin_auth="auto" is the correct MAC, None means the parameter is absent altogether (that is the
    0x14 answer), raw bytes means send them as they are: a zero MAC is what the "compared before the
    attempt is decremented" check needs. declared changes the protocol number in the request while
    leaving the handshake at the first one: checking "this protocol does not exist" with someone
    else's handshake is pointless, the refusal would come from somewhere else (see refusal_request).
    """
    shared, cose = handshake(key, cid, protocol)
    fields = {0x01: protocol if declared is None else declared, 0x02: sub, 0x03: cose}
    msg = b""
    if new_pin is not None:
        enc = seal(shared, padded_pin(new_pin), protocol)
        fields[0x05] = enc
        msg += enc
    if pin is not None:
        enc = pin_hash_enc(shared, pin, protocol)
        fields[0x06] = enc
        msg += enc
    if pin_auth == "auto":
        fields[0x04] = token_mac(shared, msg, protocol)
    elif pin_auth is not None:
        fields[0x04] = pin_auth
    if permissions is not None:
        fields[0x09] = permissions
    return client_pin(key, cid, fields)


def get_token(key, cid, pin, permissions=None, rp_id=None, protocol=PROTO_V1):
    """One token per full exchange: handshake -> 0x05 (without permissions) or 0x09 -> token.

    Every call reissues the token, and that is not waste: a successful use clears the permissions
    (pin::clearTokenAfterPresenceTest), so reusing one token between checks would test the call order
    rather than the scopes.
    """
    shared, cose = handshake(key, cid, protocol)
    fields = {0x01: protocol,
              0x02: SUB_PIN_TOKEN_PERMS if permissions is not None else SUB_GET_PIN_TOKEN,
              0x03: cose,
              0x06: pin_hash_enc(shared, pin, protocol)}
    if permissions is not None:
        fields[0x09] = permissions
    if rp_id is not None:
        fields[0x0A] = rp_id
    status, body = client_pin(key, cid, fields)
    if status != 0x00:
        raise T.UsbHidError(f"subCommand 0x{fields[0x02]:02x}: {name(status)}")
    resp, _ = T.cbor_read(body)
    token = unseal(shared, resp[0x02], protocol)
    # §6.5.6: "MUST be either 16 or 32 bytes long". On this bench 32 is one value for both protocols
    # (decision 7.6), and the response length confirms it: there is no padding in the protocol, so the
    # ciphertext is exactly the token's length, and in protocol two an IV is added to it — 48 bytes of
    # response for a 32-byte token.
    if len(token) not in (16, 32):
        raise T.UsbHidError(f"the token decrypted to {len(token)} B, expected 16 or 32")
    return token


def retries(key, cid):
    status, body = client_pin(key, cid, {0x01: PROTO_V1, 0x02: SUB_PIN_RETRIES})
    if status != 0x00:
        raise T.UsbHidError(f"getPINRetries: {name(status)}")
    resp, _ = T.cbor_read(body)
    return resp[0x03], resp.get(0x04)


def refusal_request(key, cid, permissions, rp_id=None, sub=SUB_PIN_TOKEN_PERMS,
                    protocol=PROTO_V1):
    """A 0x09 (or 0x05) request for a refusal check.

    The pinHashEnc here comes from a real handshake but from the PIN "000000": every refusal under
    test happens before the PIN is compared, and that is exactly what these checks prove — the order,
    not the secret.

    The handshake is always of protocol v1: checking "this protocol does not exist" with a request
    whose getKeyAgreement would also be under that protocol is pointless — the refusal would come
    from somewhere other than where it should. The number for this comes from PROTO_UNSUPPORTED: as
    of 2026-11-19 two is a perfectly existing protocol.
    """
    shared, our_cose = handshake(key, cid)
    fields = {0x01: protocol, 0x02: sub, 0x03: our_cose, 0x06: pin_hash_enc(shared, "000000")}
    if permissions is not None:
        fields[0x09] = permissions
    if rp_id is not None:
        fields[0x0A] = rp_id
    return fields


def expect_refusal(key, cid, permissions, want, rp_id=None, sub=SUB_PIN_TOKEN_PERMS,
                   protocol=PROTO_V1):
    status, _ = client_pin(key, cid, refusal_request(key, cid, permissions, rp_id, sub, protocol))
    if status != want:
        raise T.UsbHidError(f"0x{status:02x} {name(status)}, expected 0x{want:02x} {name(want)}")
    return f"0x{want:02x} {name(want)}"


def credential_command_body(cmd, token, rp_id=None, cred_protect=None, allow_list=True,
                            cred_id=None, protocol=PROTO_V1, user_id=None):
    """MakeCredential (0x01) / GetAssertion (0x02) with a pinUvAuthParam. The key numbers differ:
    creation carries the parameter at 0x08 and the protocol at 0x09, assertion at 0x06 and 0x07.

    cred_protect=<1..3> adds the extension at creation. The firmware itself rejects level 3 without
    rk (§12.1: userVerificationRequired requires a discoverable credential), so rk travels with the
    level rather than always: the ordinary cases register non-resident and do not move the record
    counter.

    allow_list=False — GetAssertion along the discoverable path; together with token=None that is
    exactly the pair on which §6.2 step 7.5 must filter out level 2. token=None means no
    pinUvAuthParam at all, so the answer will carry no uv bit.

    user_id — the record's account. Different accounts are needed where there are two of them:
    store_resident_credential OVERWRITES the slot of the same account when rp.id + user.id match
    (ctap2.cpp:568), so two resident-credential registrations under one user.id give one record, not
    two.
    """
    cdh = T.CLIENT_DATA_HASH
    if cmd == T.CTAP_MAKE_CREDENTIAL:
        user = {"id": user_id} if user_id is not None else {"id": T.USER_ID}
        body = {0x01: cdh, 0x02: {"id": rp_id or T.RP_ID}, 0x03: user,
                0x04: [{"alg": -7, "type": "public-key"}]}
        if cred_protect is not None:
            body[0x06] = {"credProtect": cred_protect}
            body[0x07] = {"rk": True}
        if token is not None:
            body[0x08] = token_mac(token, cdh, protocol)
            body[0x09] = protocol
        return T.cbor_write(body)
    body = {0x01: rp_id or T.RP_ID, 0x02: cdh}
    if allow_list:
        body[0x03] = [{"id": cred_id if cred_id is not None else CRED["id"],
                       "type": "public-key"}]
    if token is not None:
        body[0x06] = token_mac(token, cdh, protocol)
        body[0x07] = protocol
    return T.cbor_write(body)


# The credential registered by the first verified token: there is nothing else to sign with and the
# device has no resident keys, so the allowList is built from what MakeCredential itself returned.
CRED = {}

# Two credentials created with credProtect requested — see touch_checks.
CP3 = {}
CP2 = {}

# The level in the extension output is `a1 6b "credProtect" <level>`: a one-member map with an
# 11-byte text key. The whole sequence is searched for, not the level byte alone: "no extension" and
# "extension present but a different level" are different failures, and §12.1 requires the first not
# to happen at all when the extension was not requested.
CP_ECHO = {level: bytes.fromhex("a16b6372656450726f74656374") + bytes([level])
           for level in (1, 2, 3)}


def cm_request(token, sub, params=None, protocol=PROTO_V1, sign=True, corrupt=False,
               short_mac=False):
    """One authenticatorCredentialManagement request.

    The map is assembled by hand rather than through T.cbor_write, and here is why: pinUvAuthParam is
    a MAC over subCommand || subCommandParams (§6.8), that is over their ENCODING. In a finished
    dictionary the key 0x02 sits between those two values, so signing "value after value" means
    signing something other than what the device sees, and gives 0x33 on every request at once. Here
    sub and params are encoded once and enter both the signature and the body as the same bytes.

    sign=False removes pinUvAuthParam (that is its own answer, 0x36), protocol=None leaves out only
    pinUvAuthProtocol, corrupt=False→True spoils one bit of the MAC, short_mac=True cuts it to
    protocol one's length while declaring protocol two.
    """
    sub_enc = T.cbor_write(sub)
    params_enc = T.cbor_write(params) if params is not None else b""
    entries = [T.cbor_write(0x01) + sub_enc]
    if params is not None:
        entries.append(T.cbor_write(0x02) + params_enc)
    if protocol is not None:
        entries.append(T.cbor_write(0x03) + T.cbor_write(protocol))
    if sign:
        # The MAC length follows the number declared in pinUvAuthProtocol. protocol=None is the "the
        # parameter is absent altogether" case: it never reaches the MAC comparison, so computing it
        # as v1 is safe.
        mac = token_mac(token, sub_enc + params_enc, protocol or PROTO_V1)
        if short_mac:
            # Cut to protocol one's length without touching the declared number: exactly the pair
            # "declared two, sent 16 bytes" on which the firmware must catch itself.
            mac = mac[:16]
        if corrupt:
            mac = bytes([mac[0] ^ 0xFF]) + mac[1:]
        entries.append(T.cbor_write(0x04) + T.cbor_write(mac))
    return T.cbor_head_write(5, len(entries)) + b"".join(entries)


def cm_status(key, cid, token, sub, params=None, want=None, **kw):
    status, body = ctap(key, cid, CTAP_CRED_MGMT, cm_request(token, sub, params, **kw))
    if want is not None and status != want:
        raise T.UsbHidError(f"0x{status:02x} {name(status)}, expected 0x{want:02x} {name(want)}")
    return status, body


def cm_counts(key, cid, token, **kw):
    """getCredsMetadata as (existing, remaining). kw go on into cm_status so that the same walk is
    counted under protocol one and under protocol two."""
    status, body = cm_status(key, cid, token, SUB_CM_METADATA, want=0x00, **kw)
    resp, _ = T.cbor_read(body)
    return resp[0x01], resp[0x02]


def cred_mgmt_checks(rep, key, cid, pin, touch):
    """authenticatorCredentialManagement (0x0A) on hardware.

    None of the six subcommands asks for user presence — unlike the mc/ga scopes above, this whole
    block reads without a finger. A finger is needed by the round-trip under --touch: to enumerate and
    delete, a credential is really created (rk=true) and at the end removed by the same command, so
    the bench returns to the same record count it had before the test.

    The token is taken fresh inside every check rather than once for the block: 0x09 reissues the
    token, so a second request with the old value would be signed with a key the device no longer
    knows — 0x33 instead of the answer the check wanted to see.
    """
    def cm_token():
        return get_token(key, cid, pin, permissions=PERM_CM)

    def t_cm_granted():
        status, _ = cm_status(key, cid, cm_token(), SUB_CM_METADATA)
        if status != 0x00:
            raise T.UsbHidError(f"getCredsMetadata with a cm token: 0x{status:02x} {name(status)}")
        return "cm is grantable since credMgmt appeared in GetInfo"

    rep.check("a cm token passes getCredsMetadata", t_cm_granted)

    def t_counts_match_get_info():
        status, body = ctap(key, cid, T.CTAP_GET_INFO)
        info, _ = T.cbor_read(body)
        left = info[0x14]
        existing, remaining = cm_counts(key, cid, cm_token())
        if remaining != left:
            raise T.UsbHidError(f"maxPossibleRemainingResidentCredentialsCount {remaining}, while "
                                f"GetInfo says remainingDiscoverableCredentials {left}")
        return f"{existing} records, {remaining} slots — the same number as in GetInfo"

    rep.check("getCredsMetadata counters agree with GetInfo", t_counts_match_get_info)

    def t_no_param():
        cm_status(key, cid, cm_token(), SUB_CM_METADATA, want=0x36, sign=False)
        return "0x36 PUAT_REQUIRED"

    rep.check("0x0A without pinUvAuthParam - PUAT_REQUIRED", t_no_param)

    def t_unknown_sub():
        cm_status(key, cid, cm_token(), 0x08, want=0x3E)
        return "0x3E"

    rep.check("0x0A with a subcommand outside the list - INVALID_SUBCOMMAND", t_unknown_sub)

    def t_update_user():
        cm_status(key, cid, cm_token(), SUB_CM_UPDATE_USER, want=0x3E)
        return "0x3E: name and displayName are not stored anywhere"

    rep.check("0x0A updateUserInformation - INVALID_SUBCOMMAND (not implemented)", t_update_user)

    def t_protocol_unsupported():
        cm_status(key, cid, cm_token(), SUB_CM_METADATA, want=0x02, protocol=PROTO_UNSUPPORTED)
        return "0x02"

    rep.check("0x0A with pinUvAuthProtocol=3 - INVALID_PARAMETER", t_protocol_unsupported)

    def t_no_protocol():
        cm_status(key, cid, cm_token(), SUB_CM_METADATA, want=0x14, protocol=None)
        return "0x14"

    rep.check("0x0A with a pinUvAuthParam but no protocol - MISSING_PARAMETER", t_no_protocol)

    def t_bad_mac():
        cm_status(key, cid, cm_token(), SUB_CM_METADATA, want=0x33, corrupt=True)
        return "0x33"

    rep.check("0x0A with a corrupted MAC - PIN_AUTH_INVALID", t_bad_mac)

    def t_missing_params():
        token = cm_token()
        cm_status(key, cid, token, SUB_CM_CREDS_BEGIN, want=0x14)
        cm_status(key, cid, token, SUB_CM_DELETE, want=0x14)
        return "0x14 in both places"

    rep.check("0x0A without rpIDHash and without credentialID - MISSING_PARAMETER",
              t_missing_params)

    def t_mc_token():
        mc = get_token(key, cid, pin, permissions=PERM_MC)
        cm_status(key, cid, mc, SUB_CM_METADATA, want=0x33)
        return "0x33: the MAC is right, the permission is not"

    rep.check("an mc token does not grant 0x0A", t_mc_token)

    def t_scoped_denied():
        scoped = get_token(key, cid, pin, permissions=PERM_CM, rp_id=T.RP_ID)
        cm_status(key, cid, scoped, SUB_CM_METADATA, want=0x33)
        cm_status(key, cid, scoped, SUB_CM_RPS_BEGIN, want=0x33)
        return "0x33 on both subcommands that look at the whole key"

    rep.check("an rpId-scoped token is rejected by getCredsMetadata and enumerateRPsBegin",
              t_scoped_denied)

    def t_next_without_state():
        # A fresh token here is not for the signature (there is none): it clears from the books any
        # enumeration started earlier — §6.5.4 binds the state to the token that authorised it.
        cm_status(key, cid, cm_token(), SUB_CM_RPS_NEXT, want=0x30, sign=False, protocol=None)
        return "0x30 NOT_ALLOWED"

    rep.check("0x0A GetNext without a started enumeration - NOT_ALLOWED", t_next_without_state)

    if not touch:
        rep.skip("enumerating and deleting a real resident credential",
                 "creation waits for a finger; --touch")
        return

    cm_user = b"\xf0\x0a"  # nobody else registers under this id: the +1 growth is measurable

    def cm_drop_user(user_id):
        """Erases a leftover from an earlier run, if there is one.

        Without this the cycle is not idempotent: the `rp.id` + account ID pair is overwritten on a
        re-registration rather than taking a second slot (§6.1 step 17.2), so after a run that broke
        between creation and deletion, the +1 growth would turn into a failure. This is also the
        second deleteCredential call — now on a record the test did not create itself.
        """
        token = cm_token()
        status, resp = cm_status(key, cid, token, SUB_CM_CREDS_BEGIN, {0x01: T.RP_ID_HASH})
        if status == 0x2E:
            return 0
        if status != 0x00:
            raise T.UsbHidError(f"enumerateCredentialsBegin: {name(status)}")
        creds, _ = T.cbor_read(resp)
        doomed = []
        while True:
            if creds[0x06]["id"] == user_id:
                doomed.append(creds[0x07]["id"])
            status, resp = cm_status(key, cid, token, SUB_CM_CREDS_NEXT, sign=False, protocol=None)
            if status == 0x2E:
                break
            if status != 0x00:
                raise T.UsbHidError(f"enumerateCredentialsGetNextCredential: {name(status)}")
            creds, _ = T.cbor_read(resp)
        for cred_id in doomed:
            cm_status(key, cid, token, SUB_CM_DELETE,
                      {0x01: T.RP_ID_HASH, 0x02: {"id": cred_id, "type": "public-key"}}, want=0x00)
            # Every deletion clears the enumeration state (§6.5.4), which is why the list above is
            # walked to the end before anything is erased here.
        return len(doomed)

    def t_round_trip():
        dropped = cm_drop_user(cm_user)
        before_existing, _ = cm_counts(key, cid, cm_token())
        body = T.cbor_write({0x01: T.CLIENT_DATA_HASH, 0x02: {"id": T.RP_ID},
                             0x03: {"id": cm_user},
                             0x04: [{"alg": -7, "type": "public-key"}],
                             0x07: {"rk": True}})
        print(">>> Touch the TTP223 pad and hold ~1 s (MakeCredential rk=true for 0x0A) <<<",
              flush=True)
        status, resp = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL, body, timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"MakeCredential: {name(status)}")
        made, _ = T.cbor_read(resp)
        auth = made[0x02]
        cred_len = int.from_bytes(auth[53:55], "big")
        cred_id = auth[55:55 + cred_len]

        # The token is taken again, after the registration, and that is not over-caution: §6.1 step 13
        # ends the presence-check block with "clearPinUvAuthTokenPermissionsExceptLbw()", and the
        # firmware calls it unconditionally — so creating a credential strips permissions from whatever
        # token was in play at that moment, even if the request itself carried no pinUvAuthParam. The
        # first 2026-11-18 run fell to 0x33 exactly here.
        token = cm_token()
        existing, _ = cm_counts(key, cid, token)
        if existing != before_existing + 1:
            raise T.UsbHidError(f"{existing} records, expected {before_existing + 1}")

        # The list the list deserves: walk it to the end, not "the first record is ours".
        status, resp = cm_status(key, cid, token, SUB_CM_RPS_BEGIN, want=0x00)
        rps, _ = T.cbor_read(resp)
        total = rps[0x05]
        seen = []
        while True:
            if 0x04 in rps:
                seen.append((rps[0x04], rps.get(0x03, {}).get("id")))
            status, resp = cm_status(key, cid, token, SUB_CM_RPS_NEXT, sign=False, protocol=None)
            if status == 0x2E:
                break
            if status != 0x00:
                raise T.UsbHidError(f"enumerateRPsGetNextRP: {name(status)}")
            rps, _ = T.cbor_read(resp)
        if len(seen) != total:
            raise T.UsbHidError(f"the walk returned {len(seen)} of the listed, totalRPs {total}")
        if (T.RP_ID_HASH, T.RP_ID) not in seen:
            raise T.UsbHidError(f"the list has no (hash, id) for example.com: {seen}")

        status, resp = cm_status(key, cid, token, SUB_CM_CREDS_BEGIN,
                                 {0x01: T.RP_ID_HASH}, want=0x00)
        creds, _ = T.cbor_read(resp)
        listed = []
        while True:
            listed.append((creds[0x06]["id"], creds[0x07]["id"], creds[0x08]))
            status, resp = cm_status(key, cid, token, SUB_CM_CREDS_NEXT, sign=False, protocol=None)
            if status == 0x2E:
                break
            if status != 0x00:
                raise T.UsbHidError(f"enumerateCredentialsGetNextCredential: {name(status)}")
            creds, _ = T.cbor_read(resp)
        ours = [(u, c, k) for u, c, k in listed if c == cred_id]
        if not ours:
            raise T.UsbHidError("the fresh credential is not among the enumerated ones")
        user_id, _, cose = ours[0]
        if user_id != cm_user:
            raise T.UsbHidError(f"user.id enumerated as {user_id.hex()}, expected {cm_user.hex()}")
        if len(cose) != 5 or cose[-1] != 1 or cose[3] != -7:
            raise T.UsbHidError(f"publicKey does not look like a COSE_Key ES256 P-256: {cose}")

        status, _ = cm_status(key, cid, token, SUB_CM_DELETE,
                              {0x01: T.RP_ID_HASH,
                               0x02: {"id": cred_id, "type": "public-key"}}, want=0x00)
        existing, _ = cm_counts(key, cid, token)
        if existing != before_existing:
            raise T.UsbHidError(f"after the deletion there are {existing} records, expected "
                                f"{before_existing}")
        cm_status(key, cid, token, SUB_CM_DELETE,
                  {0x01: T.RP_ID_HASH, 0x02: {"id": cred_id, "type": "public-key"}}, want=0x2E)
        return (f"{total} RPs, {len(listed)} credential for example.com, the rp.id name read out of "
                f"the record, COSE_Key of {len(cose)} fields, {existing} again after delete"
                + (f" (+{dropped} leftovers erased before the start)" if dropped else ""))

    rep.check("resident credential: create, name the rp.id, enumerate, delete", t_round_trip)


def touch_checks(rep, key, cid, pin):
    """Scopes, the permissions RP ID binding and credProtect on live commands.

    Seven checks demand a finger. The rest refuse before any touch wait: in both MakeCredential and
    GetAssertion the token is checked earlier (§6.1 step 11 against step 13, §6.2 step 6 against step
    8), and the credProtect filter does exactly the same. So asking to touch continuously is safe: an
    empty window cannot turn any refusal into a false pass.

    An empty window answers 0x2F, and if the wait ended by something other than a cancel — 0x27
    (ctap2.cpp:1191). Both mean "nobody touched anything", but 0x27 does not say so: it reads as a
    policy refusal.
    """

    def t_mc_with_mc_token():
        token = get_token(key, cid, pin, permissions=PERM_MC)
        print(">>> Touch the TTP223 pad and hold ~1 s (MakeCredential with an mc token) <<<",
              flush=True)
        status, body = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                            credential_command_body(T.CTAP_MAKE_CREDENTIAL, token),
                            timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"MakeCredential: {name(status)}")
        resp, _ = T.cbor_read(body)
        auth = resp[0x02]
        if not auth[32] & 0x04:
            raise T.UsbHidError(f"uv bit clear with an accepted pinUvAuthParam (flags "
                                f"0x{auth[32]:02x})")
        if b"credProtect" in auth:
            # This request did not send the extension. §12.1: "MUST NOT return an unsolicited
            # credProtect extension output" — an extra output here would not be cosmetic but a promise
            # of a level nobody chose.
            raise T.UsbHidError("credProtect output in authData without a request for the extension")
        cred_len = int.from_bytes(auth[53:55], "big")
        CRED["id"] = auth[55:55 + cred_len]
        return f"credential {auth[55:59].hex()}… ({cred_len} B), flags 0x{auth[32]:02x} with uv"

    rep.check("an mc token passes MakeCredential and raises the uv bit", t_mc_with_mc_token)

    def t_ga_denied_for_mc_token():
        token = get_token(key, cid, pin, permissions=PERM_MC)
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, token))
        if status != 0x33:
            raise T.UsbHidError(f"0x{status:02x} {name(status)}, expected 0x33 PIN_AUTH_INVALID")
        return "0x33 before any touch"

    rep.check("an mc token does not grant GetAssertion", t_ga_denied_for_mc_token)

    def t_ga_with_ga_token():
        token = get_token(key, cid, pin, permissions=PERM_GA)
        print(">>> Touch the TTP223 pad and hold ~1 s (GetAssertion with a ga token) <<<",
              flush=True)
        status, body = ctap(key, cid, T.CTAP_GET_ASSERTION,
                            credential_command_body(T.CTAP_GET_ASSERTION, token),
                            timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"GetAssertion: {name(status)}")
        resp, _ = T.cbor_read(body)
        if not resp[0x02][32] & 0x04:
            raise T.UsbHidError("uv bit clear in an assertion made with a ga token")
        return f"signed, flags 0x{resp[0x02][32]:02x} with uv"

    rep.check("a ga token passes GetAssertion", t_ga_with_ga_token)

    def t_mc_denied_for_ga_token():
        token = get_token(key, cid, pin, permissions=PERM_GA)
        status, _ = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                         credential_command_body(T.CTAP_MAKE_CREDENTIAL, token))
        if status != 0x33:
            raise T.UsbHidError(f"0x{status:02x} {name(status)}, expected 0x33")
        return "0x33 PIN_AUTH_INVALID"

    rep.check("a ga token does not grant MakeCredential", t_mc_denied_for_ga_token)

    def t_other_rp_denied():
        token = get_token(key, cid, pin, permissions=PERM_MC, rp_id="other.example")
        status, _ = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                         credential_command_body(T.CTAP_MAKE_CREDENTIAL, token))
        if status != 0x33:
            raise T.UsbHidError(f"MakeCredential for {T.RP_ID} with a token bound to "
                                f"other.example: 0x{status:02x} {name(status)}, expected 0x33")
        return "the permissions RP ID is bound at issue time and checked"

    rep.check("a token bound to another rpId is rejected", t_other_rp_denied)

    def register(level):
        """MakeCredential with a requested credProtect level; returns the credential id.

        Each level has its own account. One resident-credential record per account is not a storage
        limit but a firmware decision: when rp.id + user.id match, the slot is overwritten
        (ctap2.cpp:568). Under a shared user.id a second registration would erase the first, and the
        removals below failed exactly on that: there was nothing left to delete the second record
        with, and the counter showed +1 instead of +2.
        """
        token = get_token(key, cid, pin, permissions=PERM_MC)
        print(f">>> Touch the TTP223 pad (MakeCredential, credProtect={level}) <<<", flush=True)
        status, body = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                            credential_command_body(T.CTAP_MAKE_CREDENTIAL, token,
                                                    cred_protect=level,
                                                    user_id=bytes(T.USER_ID) + bytes([level])),
                            timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"MakeCredential with credProtect={level}: {name(status)}")
        resp, _ = T.cbor_read(body)
        auth = resp[0x02]
        if not auth[32] & 0x40:
            raise T.UsbHidError(f"AT bit clear with credProtect requested (flags "
                                f"0x{auth[32]:02x})")
        if CP_ECHO[level] not in auth:
            raise T.UsbHidError(f"authData has no credProtect={level} output: the level was either "
                                "not remembered or not returned")
        cred_len = int.from_bytes(auth[53:55], "big")
        return auth[55:55 + cred_len]

    def t_credprotect3():
        CP3["id"] = register(3)
        return f"level 3 accepted and echoed back in authData ({len(CP3['id'])} B id)"

    rep.check("MakeCredential with credProtect=3 accepts the level and returns it", t_credprotect3)

    def t_level3_needs_uv():
        # §6.2 step 7.4 drops a level-3 credential from the applicable list when the uv bit is false,
        # and step 7.6 orders NO_CREDENTIALS on an empty list. The refusal arrives before the pad — the
        # level is checked above the touch wait, and that is part of the check too, not a side effect.
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, None, cred_id=CP3["id"]))
        if status != 0x2E:
            raise T.UsbHidError(f"0x{status:02x} {name(status)}, expected 0x2E NO_CREDENTIALS")
        return "0x2E before any touch: level 3 does not sign without user verification"

    rep.check("GetAssertion without PIN on a credProtect=3 credential - NO_CREDENTIALS",
              t_level3_needs_uv)

    def t_level3_with_uv():
        token = get_token(key, cid, pin, permissions=PERM_GA)
        print(">>> Touch the TTP223 pad (GetAssertion on the level-3 credential) <<<", flush=True)
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, token, cred_id=CP3["id"]),
                         timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"GetAssertion with a ga token: {name(status)}")
        return "the same credential does sign once UV is present"

    rep.check("the same credProtect=3 signs with a ga token", t_level3_with_uv)

    # credProtect (0x0A) in the enumeration, §6.8.4. The field is named there without the "if any"
    # caveat that qualifies largeBlobKey (0x0B), and it is present in both answers — begin and GetNext.
    # This credential is what gives it meaning: the other records on the key were created without the
    # extension, and a check that always answered 1 would have passed over them just as green.
    def t_enumeration_reports_level():
        token = get_token(key, cid, pin, permissions=PERM_CM)
        status, resp = cm_status(key, cid, token, SUB_CM_CREDS_BEGIN, {0x01: T.RP_ID_HASH})
        if status != 0x00:
            raise T.UsbHidError(f"enumerateCredentialsBegin: {name(status)}")
        creds, _ = T.cbor_read(resp)
        levels, ours = set(), []
        while True:
            if 0x0A not in creds:
                raise T.UsbHidError(f"the answer has no credProtect (0x0A): {sorted(creds)}")
            levels.add(creds[0x0A])
            if creds[0x07]["id"] == CP3["id"]:
                ours.append(creds[0x0A])
            status, resp = cm_status(key, cid, token, SUB_CM_CREDS_NEXT, sign=False, protocol=None)
            if status == 0x2E:
                break
            if status != 0x00:
                raise T.UsbHidError(f"enumerateCredentialsGetNextCredential: {name(status)}")
            creds, _ = T.cbor_read(resp)
        if ours != [3]:
            raise T.UsbHidError(f"the level-3 credential enumerated as {ours}, expected [3]")
        return (f"0x0A in both answers, ours is 3, the list holds levels {sorted(levels)} in total")

    rep.check("the enumeration reports credProtect (0x0A) of the real level",
              t_enumeration_reports_level)

    def t_level2_differs_from_level3():
        CP2["id"] = register(2)
        # Level 2, on the contrary, signs without UV but only when the credential is named in the
        # allowList: §6.2 step 7.5 drops it only when that list is absent. That is the difference
        # between 2 and 3 — a firmware that treats 2 like 3 would pass every check above and trip here.
        print(">>> Touch the TTP223 pad (GetAssertion on the level-2 credential) <<<", flush=True)
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, None, cred_id=CP2["id"]),
                         timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"level 2 in an allowList without UV: 0x{status:02x} "
                                f"{name(status)}, expected 0x00")
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, None, allow_list=False))
        if status != 0x2E:
            raise T.UsbHidError(f"level 2 without an allowList: 0x{status:02x} {name(status)}, "
                                "expected 0x2E")
        return "signs inside an allowList (one touch), 0x2E without one"

    rep.check("credProtect=2 differs from 3: the presence of an allowList decides",
              t_level2_differs_from_level3)

    def t_credprotect_cleanup():
        token = get_token(key, cid, pin, permissions=PERM_CM)
        for cred in (CP3, CP2):
            cm_status(key, cid, token, SUB_CM_DELETE,
                      {0x01: T.RP_ID_HASH, 0x02: {"id": cred["id"], "type": "public-key"}},
                      want=0x00)
        return "both credProtect credentials deleted, the slots given back"

    rep.check("remove the credProtect credentials", t_credprotect_cleanup)


# The credential for §12.5 — see hmac_secret_checks.
HS = {}


def pin_provisioning_checks(rep, key, cid, pin, costly):
    """setPIN and changePIN on the board — exactly those answers that do not write into NVS.

    A successful setPIN under an already-set PIN is impossible (§6.5.5.5 step 3: "If a PIN has already
    been set, authenticator returns CTAP2_ERR_PIN_AUTH_INVALID"), and a successful changePIN would
    rewrite the bench PIN. Both live in reset_test.py — where the store is emptied anyway. What is
    checked here is the order of the steps, because that order is what the specification is about:
    required parameters, the protocol number, "a PIN already exists", and where an attempt is
    decremented and where it is not.
    """

    def expect(want, **kw):
        status, _ = pin_write_request(key, cid, **kw)
        if status != want:
            raise T.UsbHidError(f"0x{status:02x} {name(status)}, expected 0x{want:02x} {name(want)}")
        return f"0x{want:02x} {name(want)}"

    rep.check("setPIN without newPinEnc and without pinUvAuthParam - MISSING_PARAMETER",
              lambda: expect(0x14, sub=SUB_SET_PIN, pin_auth=None))
    rep.check("setPIN with newPinEnc but without pinUvAuthParam - MISSING_PARAMETER",
              lambda: expect(0x14, sub=SUB_SET_PIN, new_pin=pin, pin_auth=None))
    rep.check("setPIN under protocol three - INVALID_PARAMETER (step 2 comes before \"a PIN already "
              "exists\")",
              lambda: expect(0x02, sub=SUB_SET_PIN, new_pin=pin, declared=PROTO_UNSUPPORTED))
    rep.check("a second PIN is not set - PIN_AUTH_INVALID",
              lambda: expect(0x33, sub=SUB_SET_PIN, new_pin=pin))
    rep.check("changePIN without newPinEnc - MISSING_PARAMETER",
              lambda: expect(0x14, sub=SUB_CHANGE_PIN, pin=pin))
    rep.check("changePIN with permissions - INVALID_PARAMETER",
              lambda: expect(0x02, sub=SUB_CHANGE_PIN, pin=pin, new_pin=pin, permissions=PERM_MC))

    def t_bad_mac_is_free():
        # §6.5.5.6: verify is step 5, decrementing the attempt is step 6. So a request with a correct
        # pinHashEnc and a broken MAC must cost a refusal and NOTHING more. This is the only ordering
        # check that cannot be read off the code: the firmware could decrement before comparing, and
        # the counter is the only witness.
        before, _ = retries(key, cid)
        status, _ = pin_write_request(key, cid, SUB_CHANGE_PIN, pin=pin, new_pin=pin,
                                      pin_auth=bytes(16))
        after, _ = retries(key, cid)
        if status != 0x33:
            raise T.UsbHidError(f"a broken MAC was accepted as 0x{status:02x} {name(status)}")
        if after != before:
            raise T.UsbHidError(f"attempts were {before}, now {after}: the decrement sits before the "
                                "MAC comparison")
        return f"0x33, {after} attempts left — the MAC is compared before the decrement"

    rep.check("changePIN with a broken MAC costs no attempt", t_bad_mac_is_free)

    if costly:
        def t_wrong_pin_costs():
            before, _ = retries(key, cid)
            status, _ = pin_write_request(key, cid, SUB_CHANGE_PIN, pin="000000", new_pin=pin)
            after, _ = retries(key, cid)
            if status not in (0x31, 0x32, 0x34):
                raise T.UsbHidError(f"a wrong PIN in changePIN was accepted as "
                                    f"0x{status:02x} {name(status)}")
            if after != before - 1:
                raise T.UsbHidError(f"attempts were {before}, now {after}, expected {before - 1}")
            get_token(key, cid, pin)
            back, _ = retries(key, cid)
            return f"0x{status:02x} {name(status)}, {before} -> {after}, {back} after a success"

        rep.check("changePIN with a wrong pinHashEnc spends an attempt", t_wrong_pin_costs)
    else:
        rep.skip("changePIN with a wrong pinHashEnc spends an attempt", "--wrong-pin")


def hmac_secret_checks(rep, key, cid, pin):
    """hmac-secret (§12.5) on the wire.

    Five checks wait for a finger: one registration and four assertions. The authenticator puts the
    output inside authData (bytes 37..), not as its own response member, and computes it from
    CredRandom — that per-credential secret a client neither has nor should have. So what is checked is
    not the value but its law: two different salts give two different outputs, the output for two salts
    decomposes into two single outputs (which covers determinism too: the first half comes from a
    different assertion), and UV changes CredRandom — §12.5: "If uv bit is set to 1 in the response,
    let CredRandom be CredRandomWithUV".
    """

    def ga(salts: bytes, token=None, protocol=PROTO_V1):
        """One GetAssertion with the extension: (authData flags, decrypted output)."""
        secret, our_cose = handshake(key, cid, protocol)
        enc = seal(secret, salts, protocol)
        # saltAuth is computed over the same ciphertext that goes into saltEnc. Running seal a second
        # time would give a different protocol-two IV and a MAC that is bound to match nothing.
        # The nested map's keys are the integers 1/2/3/4: the parser reads them with unsigned_int, and
        # the text names from §12.5 do not work here — those are field names, not bytes on the wire.
        body = {0x01: T.RP_ID, 0x02: T.CLIENT_DATA_HASH,
                0x03: [{"id": HS["id"], "type": "public-key"}],
                0x04: {"hmac-secret": {1: our_cose, 2: enc,
                                       3: token_mac(secret, enc, protocol), 4: protocol}}}
        if token is not None:
            body[0x06] = token_mac(token, T.CLIENT_DATA_HASH, protocol)
            body[0x07] = protocol
        print(">>> Touch the TTP223 pad (GetAssertion with hmac-secret) <<<", flush=True)
        status, resp = ctap(key, cid, T.CTAP_GET_ASSERTION, T.cbor_write(body), timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"GetAssertion with hmac-secret: {name(status)}")
        out, _ = T.cbor_read(resp)
        auth = out[0x02]
        # cbor_read returns (value, next offset), not the remaining bytes: what has to be checked is
        # whether the parse reached the end of the slice, not "is the second element non-zero" (the
        # first 2026-11-19 run tripped exactly there, taking offset 95 for a tail).
        tail = auth[37:]
        ext, off = T.cbor_read(tail)
        if off != len(tail):
            raise T.UsbHidError(f"{len(tail) - off} B remained after the extension map in authData")
        if "hmac-secret" not in ext:
            raise T.UsbHidError(f"there is no extension output in authData: {sorted(ext)}")
        return auth[32], unseal(secret, ext["hmac-secret"], protocol)

    def t_hs_register():
        print(">>> Touch the TTP223 pad (MakeCredential with hmac-secret) <<<", flush=True)
        body = {0x01: T.CLIENT_DATA_HASH, 0x02: {"id": T.RP_ID}, 0x03: {"id": T.USER_ID},
                0x04: [{"alg": -7, "type": "public-key"}], 0x06: {"hmac-secret": True}}
        status, resp = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL, T.cbor_write(body), timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"MakeCredential with hmac-secret: {name(status)}")
        made, _ = T.cbor_read(resp)
        auth = made[0x02]
        cred_len = int.from_bytes(auth[53:55], "big")
        HS["id"] = auth[55:55 + cred_len]
        if not auth[32] & 0x40:
            raise T.UsbHidError("AT bit not set — there are no extensions in authData")
        # The extension output is searched for by bytes, not by offset: after the credential id sits a
        # COSE_Key, and reading "right after the id" returns exactly that (the first 2026-11-19 run
        # fell on this, taking the key for the extension map). a1 6b = a one-member map with an
        # 11-byte text key.
        want = bytes.fromhex("a16b") + b"hmac-secret" + b"\xf5"
        if want not in auth:
            raise T.UsbHidError(f"no `hmac-secret: true` echo in authData ({len(auth)} B)")
        return f"accepted, echo true in authData ({len(HS['id'])} B id)"

    rep.check("MakeCredential with hmac-secret accepts the extension", t_hs_register)

    def t_hs_bad_salt_auth():
        secret, our_cose = handshake(key, cid)
        enc = seal(secret, bytes(range(32)))
        body = {0x01: T.RP_ID, 0x02: T.CLIENT_DATA_HASH,
                0x03: [{"id": HS["id"], "type": "public-key"}],
                0x04: {"hmac-secret": {1: our_cose, 2: enc, 3: bytes(16), 4: PROTO_V1}}}
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION, T.cbor_write(body))
        if status != 0x33:
            raise T.UsbHidError(f"saltAuth of zeros: 0x{status:02x} {name(status)}, expected 0x33")
        return "0x33 before any touch: the MAC over the salt is checked before the wait"

    rep.check("hmac-secret with a wrong saltAuth is rejected", t_hs_bad_salt_auth)

    salt_a = bytes(range(32))
    salt_b = bytes((0xa0 + i) & 0xff for i in range(32))

    def t_hs_salts():
        flags, out_a = ga(salt_a)
        _, out_b = ga(salt_b)
        if len(out_a) != 32 or len(out_b) != 32:
            raise T.UsbHidError(f"one salt must give 32 B, got {len(out_a)} and {len(out_b)}")
        if out_a == out_b:
            raise T.UsbHidError("two different salts produced the same output")
        _, out_both = ga(salt_a + salt_b)
        if len(out_both) != 64:
            raise T.UsbHidError(f"two salts must give 64 B, got {len(out_both)}")
        if out_both[:32] != out_a or out_both[32:] != out_b:
            raise T.UsbHidError("the 64-byte output does not decompose into two 32-byte ones")
        HS["out_a"] = out_a
        return (f"32 B per salt, 64 B for two, halves matched the singles (uv 0x{flags:02x})")

    rep.check("hmac-secret: the output follows the salt and decomposes in half", t_hs_salts)

    def t_hs_with_uv():
        token = get_token(key, cid, pin, permissions=PERM_GA)
        flags, out = ga(salt_a, token=token)
        if not flags & 0x04:
            raise T.UsbHidError(f"no uv bit in the answer (flags 0x{flags:02x})")
        if out == HS["out_a"]:
            raise T.UsbHidError("the output with UV equalled the without-UV one — CredRandom does "
                                "not tell them apart")
        return f"uv 0x{flags:02x}, the output differs from the without-UV one"

    rep.check("hmac-secret with UV is computed from CredRandomWithUV", t_hs_with_uv)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pin", required=True, help="the bench key's PIN")
    ap.add_argument("--touch", action="store_true",
                    help="check token scopes on create/assert commands, credProtect on live "
                         "credentials, the full 0x0A cycle on a real resident credential and "
                         "hmac-secret (§12.5); twelve checks wait for a finger, without the flag "
                         "those blocks are skipped")
    ap.add_argument("--wrong-pin", action="store_true",
                    help="spend one attempt on a wrong pinHashEnc")
    args = ap.parse_args()

    rep = Report()
    key, cid = connect()

    status, body = ctap(key, cid, T.CTAP_GET_INFO)
    info, _ = T.cbor_read(body)
    options = info[0x04]
    print(f"GetInfo: clientPin={options.get('clientPin')}, "
          f"pinUvAuthToken={options.get('pinUvAuthToken')}, "
          f"credMgmt={options.get('credMgmt')}")
    if options.get("clientPin") is not True:
        print("\nRESULT: FAIL - the board has no PIN "
              f"(clientPin {options.get('clientPin')!r}); the whole set is about what only happens "
              "with a PIN")
        key.close()
        return 1

    left, blocked = retries(key, cid)
    print(f"getPINRetries: {left}, powerCycleState={blocked}\n")

    def t_token():
        token = get_token(key, cid, args.pin)
        return f"pinUvAuthToken {len(token)} B, decrypted with our AES key"

    rep.check("getKeyAgreement + getPinToken return a readable pinUvAuthToken", t_token)

    def t_retries_back_to_max():
        again, _ = retries(key, cid)
        if again != MAX_RETRIES:
            raise T.UsbHidError(f"{again} attempts left, expected {MAX_RETRIES} (§6.5.5.6: a "
                                "successful check returns the counter to its maximum)")
        return f"{MAX_RETRIES} after a successful check"

    rep.check("a successful PIN check returns the attempt counter to its maximum",
              t_retries_back_to_max)

    def t_wrong_pin():
        shared, cose = handshake(key, cid)
        status, _ = client_pin(key, cid, {0x01: PROTO_V1, 0x02: SUB_GET_PIN_TOKEN,
                                         0x03: cose, 0x06: pin_hash_enc(shared, "000000")})
        # The order of §6.5.5.6: first the exhausted counter, then the RAM series, then "try again".
        if status not in (0x31, 0x32, 0x34):
            raise T.UsbHidError(f"a wrong PIN was accepted as 0x{status:02x} {name(status)}")
        return f"0x{status:02x} {name(status)}"

    if args.wrong_pin:
        rep.check("a wrong pinHashEnc is rejected", t_wrong_pin)

        def t_recovers_after_wrong():
            # A successful check has to stand between the refusal and the counter: without it 7 is the
            # correct answer, and on exactly that the first 2026-11-18 run reported a false failure.
            get_token(key, cid, args.pin)
            return t_retries_back_to_max()

        rep.check("after a wrong PIN a successful check gives the maximum again",
                  t_recovers_after_wrong)
    else:
        rep.skip("a wrong pinHashEnc is rejected", "spends one of eight attempts; --wrong-pin")
        rep.skip("after a wrong PIN a successful check gives the maximum again", "--wrong-pin")

    # The 0x09 refusals. All of them happen before the PIN is compared, so the order of the answers is
    # the only way to make sure the required parameters are parsed before the secrets.
    rep.check("0x09 without permissions - MISSING_PARAMETER",
              lambda: expect_refusal(key, cid, None, 0x14))
    rep.check("0x09 with permissions=0 - INVALID_PARAMETER",
              lambda: expect_refusal(key, cid, 0, 0x02))
    for bit, label in ((PERM_BE, "be"), (PERM_LBW, "lbw"), (PERM_ACFG, "acfg")):
        rep.check(f"0x09 with {label} - UNAUTHORIZED_PERMISSION",
                  lambda bit=bit: expect_refusal(key, cid, bit, 0x40))
    rep.check("0x09 with mc|be - UNAUTHORIZED_PERMISSION (one grantable bit is not enough)",
              lambda: expect_refusal(key, cid, PERM_MC | PERM_BE, 0x40))

    def t_cm_perm_granted():
        get_token(key, cid, args.pin, permissions=PERM_CM)
        return "cm is grantable since 2026-11-18: §6.5.5.7.2 step 4 refuses while credMgmt is absent"

    rep.check("0x09 with cm issues a token", t_cm_perm_granted)

    rep.check("0x09 with pinUvAuthProtocol=3 - INVALID_PARAMETER",
              lambda: expect_refusal(key, cid, PERM_MC, 0x02, protocol=3))

    def t_token_v2():
        shared, cose = handshake(key, cid, PROTO_V2)
        status, body = client_pin(key, cid, {0x01: PROTO_V2, 0x02: SUB_GET_PIN_TOKEN,
                                             0x03: cose,
                                             0x06: pin_hash_enc(shared, args.pin, PROTO_V2)})
        if status != 0x00:
            raise T.UsbHidError(f"0x05 under protocol two: {name(status)}")
        resp, _ = T.cbor_read(body)
        enc = resp[0x02]
        # A shape protocol one does not have at all: an IV in front of the ciphertext. A 32-byte token
        # gives 48 bytes; 32 here would mean the IV arrived only in pinHashEnc and is missing from the
        # output.
        if len(enc) != 48:
            raise T.UsbHidError(f"answer {len(enc)} B, expected 48 = IV(16) + ciphertext(32)")
        token = unseal(shared, enc, PROTO_V2)
        if len(token) != 32:
            raise T.UsbHidError(f"the token decrypted to {len(token)} B out of 48, expected 32")
        return f"answer {len(enc)} B (IV + CT), token {len(token)} B"

    rep.check("getPinToken under protocol two: a 48-byte answer, a readable token", t_token_v2)

    def t_mac_v2_rejects_short():
        # The same token and the same command, but a MAC of protocol one's length. The length belongs
        # to the protocol, and accepting both would let a client pick the verification method after
        # the fact.
        token = get_token(key, cid, args.pin, permissions=PERM_CM, protocol=PROTO_V2)
        cm_status(key, cid, token, SUB_CM_METADATA, want=0x33, protocol=PROTO_V2, short_mac=True)
        return "0x33: a 16-byte MAC under a declared protocol two is rejected"

    rep.check("a 16-byte MAC under protocol two is rejected", t_mac_v2_rejects_short)

    def t_cm_v2():
        token = get_token(key, cid, args.pin, permissions=PERM_CM, protocol=PROTO_V2)
        existing, remaining = cm_counts(key, cid, token, protocol=PROTO_V2)
        return f"getCredsMetadata under protocol two: {existing} records, {remaining} slots"

    rep.check("the 32-byte MAC of protocol two passes in CredentialManagement", t_cm_v2)
    rep.check("getPinToken (0x05) with permissions - INVALID_PARAMETER",
              lambda: expect_refusal(key, cid, PERM_MC, 0x02, sub=SUB_GET_PIN_TOKEN))

    def t_undefined_bit_ignored():
        get_token(key, cid, args.pin, permissions=PERM_MC | 0x80)
        return "a bit outside the six defined ones was ignored, the token was issued"

    rep.check("0x09 with an undefined bit issues a token instead of refusing",
              t_undefined_bit_ignored)

    def t_scoped_token():
        get_token(key, cid, args.pin, permissions=PERM_MC, rp_id=T.RP_ID)
        return "0x09 with mc and rpId issued a token"

    rep.check("0x09 with mc and rpId issues a scoped token", t_scoped_token)

    pin_provisioning_checks(rep, key, cid, args.pin, args.wrong_pin)

    if args.touch:
        touch_checks(rep, key, cid, args.pin)
        hmac_secret_checks(rep, key, cid, args.pin)
    else:
        rep.skip("token scopes on MakeCredential/GetAssertion",
                 "two checks wait for a finger; --touch")
        rep.skip("the permissions RP ID binding", "--touch")
        rep.skip("hmac-secret (§12.5) on live commands", "five checks wait for a finger; --touch")

    cred_mgmt_checks(rep, key, cid, args.pin, args.touch)

    key.close()
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
