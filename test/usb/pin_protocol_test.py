#!/usr/bin/env python3
"""authenticatorClientPIN и authenticatorCredentialManagement на плате.

Почему отдельным файлом. Всё в u2f_transport_test.py — про кадрирование и про отказы, которым не
нужен секрет; они гоняются на каждом прогоне стенда. Здесь нужен PIN, который несёт стендовый ключ,
и это единственное место, где getPinToken и getPinUvAuthTokenUsingPinWithPermissions и шесть
подкоманд 0x0A исполняются на железе: до 2026-11-18 они жили только в хост-тесте, а доказательством
на проводе было «прошивка так написала».

setPIN и changePIN здесь есть с 2026-11-19, и прежнего повода «не трогаем PIN» больше нет: ни в
§6.5.5.5, ни в §6.5.5.6 нет ни одного шага проверки присутствия — палец нужен только самому
authenticatorReset (§6.6), а он и так отдельный прогон. Отказы этих двух подкоманд читаются на плате
с установленным PIN'ом; успешные пути — только рядом со сбросом, где PIN всё равно ставится заново,
и лежат они в reset_test.py. Провижининг стендового PIN'а по-прежнему дело Windows (замерено): этот файл его не подменяет. setPIN нужен другому файлу — reset_test.py, который после сброса
ставит стендовый PIN сам, без браузера.

С 2026-11-19 клиент говорит и по протоколу два: handshake, упаковка полей и MAC берут номер из
запроса, а не живут одной единицей — ровно как `pinwire` в прошивке, где та же идея заменила четыре
функции-синглтона. До этого дня протокол два на плате проверяла только платформа (Windows), у
собственного стендового клиента его не было.

Запуск из WSL, ключ присоединён (usbipd attach --wsl --busid <N>):

    python3 test/usb/pin_protocol_test.py --pin 123456
    python3 test/usb/pin_protocol_test.py --pin 123456 --touch
    python3 test/usb/pin_protocol_test.py --pin 123456 --wrong-pin

--touch по умолчанию выключен: эти проверки создают (и подписывают, и удаляют) настоящий credential,
а каждая такая команда ждёт площадку — всего двенадцать окон. Нужные без пальца отказы (0x14, 0x02,
0x40, 0x36, 0x3E, 0x30 и 0x33 по неверному скоупу) приходят до ожидания касания — и то, и другое
видно в логе прошивки. Ни одна подкоманда 0x0A сама касания не просит, поэтому её отказы читаются и
без флага. --wrong-pin тратит одну попытку из восьми на неверный pinHashEnc и тут же проверяет, что
после удачного getPinToken счётчик вернулся к максимуму.

Сброс ключа — в reset_test.py: он единственный имеет право тереть то, чем измеряются остальные
файлы, и с 2026-11-19 он же и возвращает этому файлу PIN через setPIN.
"""

import argparse
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import hid  # noqa: E402  (после sys.path: хелперы берутся из соседнего набора)
import u2f_transport_test as T  # noqa: E402

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError:
    print("нужен python3-cryptography: здесь ECDH и AES-256-CBC, без них проверять нечего")
    sys.exit(2)

CTAP_CLIENT_PIN = 0x06
CTAP_CRED_MGMT = 0x0A
# 0x07, а не 0x04 и не 0x05: §6.6 называется «authenticatorReset (0x07)», и это тот же номер, что в
# src/ctap2.h (kReset). Нумерация команд CTAP не совпадает с тем, что подсказывает память на глаз по
# алфавиту, — сверено по тексту спецификации.
CTAP_RESET = 0x07
SUB_PIN_RETRIES = 0x01
SUB_KEY_AGREEMENT = 0x02
SUB_SET_PIN = 0x03
SUB_CHANGE_PIN = 0x04
SUB_GET_PIN_TOKEN = 0x05
SUB_PIN_TOKEN_PERMS = 0x09
PROTO_V1 = 1
PROTO_V2 = 2
# Номер протокола, которого у ключа нет на самом деле — тот, чем до 2026-11-19 был 2. Роль
# поменялась не косметически: как только ключ заговорил по протоколу два, «проверка номера вне
# списка» запросом под номером 2 молча стала проверкой чужого sharedSecret — v1-ный pinHashEnc под
# объявленным v2 расшифровывается мусором, и ключ честно ответил PIN_INVALID вместо
# INVALID_PARAMETER. Поймано прогоном 2026-11-19; тот ответ стоил одной попытки PIN'а, потому что
# списывание стоит до сравнения (§6.5.5.7.1).
PROTO_UNSUPPORTED = 3

# Подкоманды authenticatorCredentialManagement (§6.8). updateUserInformation в списке есть, а
# реализации нет: name и displayName нигде не хранятся, и §8.2 велит отвечать
# INVALID_SUBCOMMAND и по тому, и по другой причине.
SUB_CM_METADATA = 0x01
SUB_CM_RPS_BEGIN = 0x02
SUB_CM_RPS_NEXT = 0x03
SUB_CM_CREDS_BEGIN = 0x04
SUB_CM_CREDS_NEXT = 0x05
SUB_CM_DELETE = 0x06
SUB_CM_UPDATE_USER = 0x07

# Биты permissions из реестра §6.5.4. Разрешимы mc, ga и — с 2026-11-18, когда в GetInfo появился
# credMgmt — cm; §6.5.5.7.2 шаг 4 отказывает cm ровно пока credMgmt ложен или отсутствует.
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
    """Тот же формат отчёта, что у u2f_transport_test: строка на проверку, итог одной строкой."""

    def __init__(self):
        self.passed = 0
        self.skipped = 0
        self.failed = []

    def check(self, what, fn):
        try:
            detail = fn()
        except Exception as exc:  # noqa: BLE001 - пролёт любой природы здесь есть провал проверки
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
    """Открыть FIDO-коллекцию и завести канал: все PIN-команды идут по одному."""
    path = None
    for entry in hid.enumerate():
        if entry["vendor_id"] == 0x303A:
            path = entry["path"]
    if path is None:
        raise SystemExit("устройства 303a:* нет: usbipd attach --wsl --busid <N>, "
                         "или ключ сейчас у Windows")
    key = T.Key(path)
    resp = key.init(bytes(range(8)))
    cid = int.from_bytes(bytes(resp[2][8:12]), "big")
    return key, cid


def ctap(key, cid, cmd, body=b"", timeout_ms=4000):
    """Один CTAP-запрос, (status, остальное). KEEPALIVE перешагиваем — recv() это уже умеет,
    цикл здесь на случай набора, который их всё-таки отдаёт."""
    key.message(cid, T.CMD_CBOR, bytes([cmd]) + body)
    while True:
        got = key.recv(timeout_ms=timeout_ms)
        if got is None:
            raise T.UsbHidError(f"нет ответа на CTAP-команду 0x{cmd:02x}")
        if got[1] == T.CMD_KEEPALIVE:
            continue
        if got[1] != T.CMD_CBOR:
            raise T.UsbHidError(f"ответ командой 0x{got[1]:02x}, ждали CTAPHID_CBOR")
        payload = bytes(got[2])
        if not payload:
            raise T.UsbHidError("пустой CTAPHID_CBOR-ответ")
        return payload[0], payload[1:]


def client_pin(key, cid, fields, timeout_ms=4000):
    return ctap(key, cid, CTAP_CLIENT_PIN, T.cbor_write(fields), timeout_ms)


def aes(key: bytes, data: bytes, decrypt: bool = False, iv: bytes = b"\x00" * 16) -> bytes:
    """AES-256-CBC без дополнения: в протоколе (§6.5.5.1) длина кратна блоку по построению, так что
    любое дополнение здесь было бы само по себе ошибкой. Нулевой IV — это протокол один; протокол
    два приносит свой IV в первых 16 байтах сообщения, и его передают сюда явно (`seal`/`unseal`)."""
    if len(data) % 16:
        raise ValueError(f"длина {len(data)} не кратна блоку AES")
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    ctx = cipher.decryptor() if decrypt else cipher.encryptor()
    return ctx.update(data) + ctx.finalize()


def kdf2(z: bytes) -> bytes:
    """§6.5.7: kdf — это ДВЕ инвокации HKDF, salt = 32 нуля, L = 32, контексты "CTAP2 HMAC key" и
    "CTAP2 AES key". Одной инвокацией с L=64 это не заменяется: T(1) при обоих способах одинаков,
    значит HMAC-половина вышла бы верной, а разошлась бы только AES-половина — расходимость без
    единого симптома. Хост-тест сравнивает с однократной инвокацией именно поэтому; здесь тот же
    расчёт ведёт клиент, и ошибка в любом из двух контекстов дала бы 64 правдоподобных байта."""
    return b"".join(
        HKDF(algorithm=hashes.SHA256(), length=32, salt=b"\x00" * 32, info=info).derive(z)
        for info in (b"CTAP2 HMAC key", b"CTAP2 AES key"))


def seal(secret: bytes, plain: bytes, protocol: int = PROTO_V1) -> bytes:
    """Одно зашифрованное поле запроса (pinHashEnc и т.п.). Протокол два ставит перед шифротекстом
    случайный IV, поэтому его поле на блок длиннее — и это не косметика: 32-байтный pinHashEnc там,
    где протокол один ждёт 16, читается устройством как другое сообщение, а не как та же тайна."""
    if protocol == PROTO_V1:
        return aes(secret, plain)
    iv = os.urandom(16)
    return iv + aes(secret[32:], plain, iv=iv)


def unseal(secret: bytes, msg: bytes, protocol: int = PROTO_V1) -> bytes:
    """Разобрать поле ответа. Для протокола два 16 байт — это IV и ничего (§6.5.7), поэтому нижняя
    граница строго больше блока, а не «не меньше»."""
    if protocol == PROTO_V1:
        return aes(secret, msg, decrypt=True)
    if len(msg) <= 16:
        raise T.UsbHidError(f"сообщение протокола два длиной {len(msg)} B — это IV и ничего")
    return aes(secret[32:], msg[16:], decrypt=True, iv=msg[:16])


def handshake(key, cid, protocol=PROTO_V1):
    """getKeyAgreement плюс наша эфемерная пара.

    Возвращает sharedSecret и НАШ COSE-ключ для ответа. Это не мелочь, а место, где первый прогон
    2026-11-18 и споткнулся: вернуть в запросе ключ устройства вместо своего — значит попросить
    аутентикатор вычислить ECDH от собственной публичной точки, получить другой sharedSecret и
    увидеть PIN_INVALID при заведомо верном PIN.

    Отдельная пара на каждый обмен, как требует §6.5.5.3: после неудачной проверки PIN'а
    аутентикатор перегенерирует свою сторону, и старый sharedSecret перестаёт чем-либо быть.
    """
    status, body = client_pin(key, cid, {0x01: protocol, 0x02: SUB_KEY_AGREEMENT})
    if status != 0x00:
        raise T.UsbHidError(f"getKeyAgreement: {name(status)}")
    resp, _ = T.cbor_read(body)
    peer_cose = resp[0x01]
    x, y = peer_cose[-2], peer_cose[-3]
    if len(x) != 32 or len(y) != 32:
        raise T.UsbHidError(f"keyAgreement вернул x/y по {len(x)}/{len(y)} B, ждали 32/32")
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + x + y)

    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.public_key().public_numbers()
    # alg здесь -25 (ECDH-ES + HKDF-256), не -7: keyAgreement — это ключ обмена, и §6.5.6 называет
    # его явно. Прошивка сверяет его на разборе и на любом другом отвечает INVALID_PARAMETER, из-за
    # чего отказ заходит даже в те проверки, что про скоупы и обязательные параметры.
    our_cose = {1: 2, 3: -25, -1: 1,
                -2: nums.x.to_bytes(32, "big"),
                -3: nums.y.to_bytes(32, "big")}
    # §6.5.5.1: sharedSecret = SHA-256 от x-координаты общей точки, не от точки целиком. Протокол
    # два заменяет это на kdf из §6.5.7: те же 32 байта Z на входе, 64 на выходе, и первые 32 из них
    # — HMAC-ключ, вторые — AES-ключ.
    z = priv.exchange(ec.ECDH(), peer)
    return (hashlib.sha256(z).digest() if protocol == PROTO_V1 else kdf2(z)), our_cose


def pin_hash_enc(shared: bytes, pin: str, protocol: int = PROTO_V1) -> bytes:
    return seal(shared, hashlib.sha256(pin.encode("utf-8")).digest()[:16], protocol)


def token_mac(token: bytes, msg: bytes, protocol: int = PROTO_V1) -> bytes:
    """pinUvAuthParam: левые 16 байт HMAC-SHA-256 (§6.5.6 authenticate) для протокола один, полные
    32 (§6.5.7 authenticate2) для двух.

    Обрезка ключа до 32 байт — тоже из §6.5.7, и она не про размер буфера: с 64-байтным shared
    secret HMAC считался бы по ключу, которого ни у одной платформы нет, и это не отказ, а MAC,
    который просто никогда не сходится.
    """
    full = hmac.new(token[:32], msg, hashlib.sha256).digest()
    return full[:16] if protocol == PROTO_V1 else full


def padded_pin(pin: str) -> bytes:
    """paddedPin: UTF-8 представление PIN'а, дополненное справа 0x00 до 64 байт (§6.5.5.5 шаг 4.4).

    Дополнение — часть протокола, а не удобство вызывающего: максимум 63 байта оставляет ровно один
    ноль, поэтому «обрезать по первому 0x00» на границе безопасно и у аутентикатора, и у нас.
    """
    raw = pin.encode("utf-8")
    if not 1 <= len(raw) <= 63:
        raise ValueError(f"PIN {len(raw)} B, специка держит 1..63 до дополнения")
    return raw + b"\x00" * (64 - len(raw))


def pin_write_request(key, cid, sub, pin=None, new_pin=None, protocol=PROTO_V1, declared=None,
                      pin_auth="auto", permissions=None):
    """setPIN (0x03) / changePIN (0x04). Номера параметров по §6.5.5: pinUvAuthParam 0x04,
    newPinEnc 0x05, pinHashEnc 0x06.

    MAC считается по РАЗНЫМ сообщениям: setPIN подписывает один newPinEnc (§6.5.5.5 шаг 4.5),
    changePIN — newPinEnc || pinHashEnc и именно в этом порядке (§6.5.5.6 шаг 4.6). Поэтому `msg`
    собирается в той же последовательности, что и поля: перестановка дала бы не «почти верно», а
    0x33 на всех запросах changePIN сразу.

    pin_auth="auto" — верный MAC, None — параметра нет вовсе (это ответ 0x14), байты — прислать их
    как есть: нулевой MAC нужен проверке «сверка раньше списания попытки». declared меняет номер
    протокола в запросе, оставив handshake первым: проверять «протокола нет» чужим handshake'ом
    бессмысленно, отказ придёт не оттуда (см. refusal_request).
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
    """Полный обмен за одним токеном: handshake -> 0x05 (без permissions) или 0x09 -> токен.

    Каждый вызов перевыпускает токен, и это не расточительность: успешное использование счищает
    permissions (pin::clearTokenAfterPresenceTest), так что переиспользовать один токен между
    проверками значило бы проверять не скоупы, а порядок вызовов.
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
    # §6.5.6: "MUST be either 16 or 32 bytes long". На этом стенде 32 — одно значение на оба
    # протокола (решение 7.6), и длина ответа это подтверждает: дополнения в протоколе нет, значит
    # шифротекст ровно длиной токена, а в протоколе два к нему добавлен IV — 48 байт ответа на
    # 32-байтный токен.
    if len(token) not in (16, 32):
        raise T.UsbHidError(f"токен расшифровался длиной {len(token)} B, ждали 16 или 32")
    return token


def retries(key, cid):
    status, body = client_pin(key, cid, {0x01: PROTO_V1, 0x02: SUB_PIN_RETRIES})
    if status != 0x00:
        raise T.UsbHidError(f"getPINRetries: {name(status)}")
    resp, _ = T.cbor_read(body)
    return resp[0x03], resp.get(0x04)


def refusal_request(key, cid, permissions, rp_id=None, sub=SUB_PIN_TOKEN_PERMS,
                    protocol=PROTO_V1):
    """Запрос 0x09 (или 0x05) для проверки отказа.

    pinHashEnc здесь от настоящего handshake, но от PIN'а «000000»: все проверяемые отказы
    случаются до сравнения PIN'а, и именно это эти проверки и доказывают — порядок, а не секрет.

    handshake всегда протокола v1: проверять «протокола не существует» запросом, у которого и
    getKeyAgreement был бы под тем же протоколом, бессмысленно — отказ придёт не оттуда, откуда надо.
    Номер для этого берётся из PROTO_UNSUPPORTED: двойка с 2026-11-19 протокол вполне существующий.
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
        raise T.UsbHidError(f"0x{status:02x} {name(status)}, ждали 0x{want:02x} {name(want)}")
    return f"0x{want:02x} {name(want)}"


def credential_command_body(cmd, token, rp_id=None, cred_protect=None, allow_list=True,
                            cred_id=None, protocol=PROTO_V1, user_id=None):
    """MakeCredential (0x01) / GetAssertion (0x02) с pinUvAuthParam. Номера ключей разные:
    у создания параметр — 0x08 и протокол 0x09, у утверждения — 0x06 и 0x07.

    cred_protect=<1..3> добавляет extension при создании. Уровень 3 без rk прошивка отвергает сама
    (§12.1: userVerificationRequired требует discoverable-креденшела), поэтому rk едет вместе с
    уровнем, а не всегда: обычные кейсы регистрируют non-resident и не двигают счётчик записей.

    allow_list=False — GetAssertion по discoverable-пути; вместе с token=None это ровно та пара, на
    которой §6.2 шаг 7.5 обязан отфильтровать уровень 2. token=None — без pinUvAuthParam вовсе, т.е.
    uv-бита в ответе не будет.

    user_id — аккаунт записи. Разные аккаунты нужны там, где их два: store_resident_credential при
    совпадении rp.id + user.id ПЕРЕЗАПИСЫВАЕТ слот того же аккаунта (ctap2.cpp:568), поэтому две
    регистрации resident-креденшела под одним user.id дают одну запись, а не две.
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


# credential, зарегистрированный первым проверенным токеном: подписывать больше нечем, resident-
# ключей у устройства нет, поэтому allowList строится из того, что вернул сам MakeCredential.
CRED = {}

# Два креденшела с запрошенным credProtect — см. touch_checks.
CP3 = {}
CP2 = {}

# Уровень в выводе расширения — это `a1 6b "credProtect" <уровень>`: карта из одного члена и
# текстовый ключ длиной 11. Ищется вся последовательность, а не один байт уровня: «расширения нет»
# и «расширение есть, но уровень другой» — разные отказы, и §12.1 требует, чтобы первого не было
# вовсе, когда о расширении не просили.
CP_ECHO = {level: bytes.fromhex("a16b6372656450726f74656374") + bytes([level])
           for level in (1, 2, 3)}


def cm_request(token, sub, params=None, protocol=PROTO_V1, sign=True, corrupt=False,
               short_mac=False):
    """Один запрос authenticatorCredentialManagement.

    Карта собирается вручную, а не через T.cbor_write, и вот зачем: pinUvAuthParam — MAC от
    subCommand || subCommandParams (§6.8), т.е. от их КОДИРОВКИ. В готовом словаре между этими двумя
    значениями стоит ключ 0x02, так что подписывать «значение за значением» — значит подписывать не
    то, что видит устройство, и получить 0x33 на всех запросах сразу. Здесь sub и params кодируются
    один раз и теми же байтами входят и в подпись, и в тело.

    sign=False снимает pinUvAuthParam (это отдельный ответ, 0x36), protocol=None — только
    pinUvAuthProtocol, corrupt=False→True портит один бит MAC, short_mac=True обрезает его до
    длины протокола один, оставив объявленным протокол два.
    """
    sub_enc = T.cbor_write(sub)
    params_enc = T.cbor_write(params) if params is not None else b""
    entries = [T.cbor_write(0x01) + sub_enc]
    if params is not None:
        entries.append(T.cbor_write(0x02) + params_enc)
    if protocol is not None:
        entries.append(T.cbor_write(0x03) + T.cbor_write(protocol))
    if sign:
        # Длина MAC идёт за номером, объявленным в pinUvAuthProtocol. protocol=None — это кейс
        # «параметра нет вовсе»: до сверки MAC там не доходит, так что считать его по v1 безопасно.
        mac = token_mac(token, sub_enc + params_enc, protocol or PROTO_V1)
        if short_mac:
            # Обрезать до длины протокола один, не трогая объявленный номер: ровно та пара
            # «объявили два, прислали 16 байт», на которой прошивка обязана ловить себя сама.
            mac = mac[:16]
        if corrupt:
            mac = bytes([mac[0] ^ 0xFF]) + mac[1:]
        entries.append(T.cbor_write(0x04) + T.cbor_write(mac))
    return T.cbor_head_write(5, len(entries)) + b"".join(entries)


def cm_status(key, cid, token, sub, params=None, want=None, **kw):
    status, body = ctap(key, cid, CTAP_CRED_MGMT, cm_request(token, sub, params, **kw))
    if want is not None and status != want:
        raise T.UsbHidError(f"0x{status:02x} {name(status)}, ждали 0x{want:02x} {name(want)}")
    return status, body


def cm_counts(key, cid, token, **kw):
    """getCredsMetadata как (existing, remaining). kw уходят в cm_status, чтобы один и тот же
    обход считался и по протоколу один, и по протоколу два."""
    status, body = cm_status(key, cid, token, SUB_CM_METADATA, want=0x00, **kw)
    resp, _ = T.cbor_read(body)
    return resp[0x01], resp[0x02]


def cred_mgmt_checks(rep, key, cid, pin, touch):
    """authenticatorCredentialManagement (0x0A) на железе.

    Ни одна из шести подкоманд не просит проверки присутствия — в отличие от mc/ga-скоупов выше,
    весь блок читается без пальца. Палец нужен round-trip'у под --touch: чтобы перечислять и
    удалять, credential создаётся по-настоящему (rk=true), а в конце удаляется этой же командой, и
    стенд возвращается к тому же числу записей, что было до теста.

    Токен берётся заново внутри каждой проверки, а не один на блок: 0x09 перевыпускает токен, и
    второй же запрос со старым значением подписывался бы ключом, которого устройство уже не знает,
    — 0x33 вместо того ответа, который проверка и хочет увидеть.
    """
    def cm_token():
        return get_token(key, cid, pin, permissions=PERM_CM)

    def t_cm_granted():
        status, _ = cm_status(key, cid, cm_token(), SUB_CM_METADATA)
        if status != 0x00:
            raise T.UsbHidError(f"getCredsMetadata cm-токеном: 0x{status:02x} {name(status)}")
        return "cm разрешим с тех пор, как credMgmt есть в GetInfo"

    rep.check("cm-токен проходит getCredsMetadata", t_cm_granted)

    def t_counts_match_get_info():
        status, body = ctap(key, cid, T.CTAP_GET_INFO)
        info, _ = T.cbor_read(body)
        left = info[0x14]
        existing, remaining = cm_counts(key, cid, cm_token())
        if remaining != left:
            raise T.UsbHidError(f"maxPossibleRemainingResidentCredentialsCount {remaining}, а в "
                                f"GetInfo remainingDiscoverableCredentials {left}")
        return f"{existing} записей, {remaining} мест — то же число, что в GetInfo"

    rep.check("счётчики getCredsMetadata сходятся с GetInfo", t_counts_match_get_info)

    def t_no_param():
        cm_status(key, cid, cm_token(), SUB_CM_METADATA, want=0x36, sign=False)
        return "0x36 PUAT_REQUIRED"

    rep.check("0x0A без pinUvAuthParam - PUAT_REQUIRED", t_no_param)

    def t_unknown_sub():
        cm_status(key, cid, cm_token(), 0x08, want=0x3E)
        return "0x3E"

    rep.check("0x0A с номером вне списка - INVALID_SUBCOMMAND", t_unknown_sub)

    def t_update_user():
        cm_status(key, cid, cm_token(), SUB_CM_UPDATE_USER, want=0x3E)
        return "0x3E: name и displayName нигде не хранятся"

    rep.check("0x0A updateUserInformation - INVALID_SUBCOMMAND (не реализована)", t_update_user)

    def t_protocol_unsupported():
        cm_status(key, cid, cm_token(), SUB_CM_METADATA, want=0x02, protocol=PROTO_UNSUPPORTED)
        return "0x02"

    rep.check("0x0A с pinUvAuthProtocol=3 - INVALID_PARAMETER", t_protocol_unsupported)

    def t_no_protocol():
        cm_status(key, cid, cm_token(), SUB_CM_METADATA, want=0x14, protocol=None)
        return "0x14"

    rep.check("0x0A с pinUvAuthParam, но без протокола - MISSING_PARAMETER", t_no_protocol)

    def t_bad_mac():
        cm_status(key, cid, cm_token(), SUB_CM_METADATA, want=0x33, corrupt=True)
        return "0x33"

    rep.check("0x0A с испорченным MAC - PIN_AUTH_INVALID", t_bad_mac)

    def t_missing_params():
        token = cm_token()
        cm_status(key, cid, token, SUB_CM_CREDS_BEGIN, want=0x14)
        cm_status(key, cid, token, SUB_CM_DELETE, want=0x14)
        return "0x14 и там, и там"

    rep.check("0x0A без rpIDHash и без credentialID - MISSING_PARAMETER", t_missing_params)

    def t_mc_token():
        mc = get_token(key, cid, pin, permissions=PERM_MC)
        cm_status(key, cid, mc, SUB_CM_METADATA, want=0x33)
        return "0x33: MAC верный, разрешения нет"

    rep.check("mc-токен не даёт 0x0A", t_mc_token)

    def t_scoped_denied():
        scoped = get_token(key, cid, pin, permissions=PERM_CM, rp_id=T.RP_ID)
        cm_status(key, cid, scoped, SUB_CM_METADATA, want=0x33)
        cm_status(key, cid, scoped, SUB_CM_RPS_BEGIN, want=0x33)
        return "0x33 на обеих подкомандах, что смотрят на весь ключ"

    rep.check("скоупированный rpId токен отвергается getCredsMetadata и enumerateRPsBegin",
              t_scoped_denied)

    def t_next_without_state():
        # Свежий токен здесь не для подписи (её нет): он снимает с учёта любое перечисление,
        # начатое раньше, — §6.5.4 привязывает состояние к тому токену, что его авторизовал.
        cm_status(key, cid, cm_token(), SUB_CM_RPS_NEXT, want=0x30, sign=False, protocol=None)
        return "0x30 NOT_ALLOWED"

    rep.check("0x0A GetNext без начатой enumeration - NOT_ALLOWED", t_next_without_state)

    if not touch:
        rep.skip("перечисление и удаление настоящего resident-credential",
                 "создание ждёт палец; --touch")
        return

    cm_user = b"\xf0\x0a"  # под этим id больше никто не регистрируется: прирост на единицу измерим

    def cm_drop_user(user_id):
        """Стирает остаток от прошлого прогона, если он есть.

        Без этого круг не идемпотентен: пара `rp.id` + account ID при повторной регистрации
        перезаписывается, а не занимает второй слот (§6.1 шаг 17.2), так что после прогона,
        оборвавшегося между созданием и удалением, прирост на единицу превратился бы в провал.
        Заодно это второй вызов deleteCredential — уже на записи, которую тест не создал сам.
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
            # Каждое удаление снимает состояние перечисления (§6.5.4), поэтому список выше уже
            # обойдён целиком, прежде чем здесь что-то стирается.
        return len(doomed)

    def t_round_trip():
        dropped = cm_drop_user(cm_user)
        before_existing, _ = cm_counts(key, cid, cm_token())
        body = T.cbor_write({0x01: T.CLIENT_DATA_HASH, 0x02: {"id": T.RP_ID},
                             0x03: {"id": cm_user},
                             0x04: [{"alg": -7, "type": "public-key"}],
                             0x07: {"rk": True}})
        print(">>> Коснись площадки TTP223 и держи ~1 с (MakeCredential rk=true для 0x0A) <<<",
              flush=True)
        status, resp = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL, body, timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"MakeCredential: {name(status)}")
        made, _ = T.cbor_read(resp)
        auth = made[0x02]
        cred_len = int.from_bytes(auth[53:55], "big")
        cred_id = auth[55:55 + cred_len]

        # Токен берётся заново, уже после регистрации, и это не перестраховка: §6.1 шаг 13 заканчивает
        # блок проверки присутствия «clearPinUvAuthTokenPermissionsExceptLbw()», и вызов этот в
        # прошивке стоит безусловно — то есть создание credential снимает permissions с любого токена,
        # который был в это время в ходу, даже если сам запрос pinUvAuthParam не нёс. Первый прогон
        # 2026-11-18 и упал на 0x33 ровно здесь.
        token = cm_token()
        existing, _ = cm_counts(key, cid, token)
        if existing != before_existing + 1:
            raise T.UsbHidError(f"записей {existing}, ждали {before_existing + 1}")

        # Список полагающихся списку: обход до конца, а не «первая запись — наша».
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
            raise T.UsbHidError(f"обход вернул {len(seen)} полагающихся списку, totalRPs {total}")
        if (T.RP_ID_HASH, T.RP_ID) not in seen:
            raise T.UsbHidError(f"в списке нет (hash, id) example.com: {seen}")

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
            raise T.UsbHidError("свежий credential не найден среди перечисленных")
        user_id, _, cose = ours[0]
        if user_id != cm_user:
            raise T.UsbHidError(f"user.id перечислился {user_id.hex()}, ждали {cm_user.hex()}")
        if len(cose) != 5 or cose[-1] != 1 or cose[3] != -7:
            raise T.UsbHidError(f"publicKey не похож на COSE_Key ES256 P-256: {cose}")

        status, _ = cm_status(key, cid, token, SUB_CM_DELETE,
                              {0x01: T.RP_ID_HASH,
                               0x02: {"id": cred_id, "type": "public-key"}}, want=0x00)
        existing, _ = cm_counts(key, cid, token)
        if existing != before_existing:
            raise T.UsbHidError(f"после удаления записей {existing}, ждали {before_existing}")
        cm_status(key, cid, token, SUB_CM_DELETE,
                  {0x01: T.RP_ID_HASH, 0x02: {"id": cred_id, "type": "public-key"}}, want=0x2E)
        return (f"{total} RP, {len(listed)} credential у example.com, имя rp.id прочитано из "
                f"записи, COSE_Key {len(cose)} полей, после delete снова {existing}"
                + (f" (+{dropped} остатка стёрто перед стартом)" if dropped else ""))

    rep.check("resident-credential: создать, назвать rp.id, перечислить, удалить", t_round_trip)


def touch_checks(rep, key, cid, pin):
    """Скоупы, привязка permissions RP ID и credProtect на живых командах.

    Пальца требуют семь проверок. Остальные отказывают до ожидания касания: и в MakeCredential, и в
    GetAssertion токен проверяется раньше (§6.1 шаг 11 против шага 13, §6.2 шаг 6 против шага 8), и
    ровно так же поступает фильтр credProtect. Поэтому просить касаться непрерывно безопасно: пустые
    окна не превращают ни один отказ в ложное прохождение.

    Пустое окно отвечает 0x2F, а если ожидание оборвалось не отменой — 0x27 (ctap2.cpp:1191). Оба
    означают «никто не трогал», но по 0x27 так не скажешь: он читается как отказ по политике.
    """

    def t_mc_with_mc_token():
        token = get_token(key, cid, pin, permissions=PERM_MC)
        print(">>> Коснись площадки TTP223 и держи ~1 с (MakeCredential с mc-токеном) <<<",
              flush=True)
        status, body = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                            credential_command_body(T.CTAP_MAKE_CREDENTIAL, token),
                            timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"MakeCredential: {name(status)}")
        resp, _ = T.cbor_read(body)
        auth = resp[0x02]
        if not auth[32] & 0x04:
            raise T.UsbHidError(f"uv-бит сброшен при принятом pinUvAuthParam (flags "
                                f"0x{auth[32]:02x})")
        if b"credProtect" in auth:
            # Этот запрос расширение не слал. §12.1: "MUST NOT return an unsolicited credProtect
            # extension output" — лишний вывод здесь был бы не косметикой, а обещанием уровня,
            # который никто не выбирал.
            raise T.UsbHidError("вывод credProtect в authData без запроса на расширение")
        cred_len = int.from_bytes(auth[53:55], "big")
        CRED["id"] = auth[55:55 + cred_len]
        return f"credential {auth[55:59].hex()}… ({cred_len} B), flags 0x{auth[32]:02x} с uv"

    rep.check("mc-токен проходит MakeCredential и поднимает uv-бит", t_mc_with_mc_token)

    def t_ga_denied_for_mc_token():
        token = get_token(key, cid, pin, permissions=PERM_MC)
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, token))
        if status != 0x33:
            raise T.UsbHidError(f"0x{status:02x} {name(status)}, ждали 0x33 PIN_AUTH_INVALID")
        return "0x33 до всякого касания"

    rep.check("mc-токен не даёт GetAssertion", t_ga_denied_for_mc_token)

    def t_ga_with_ga_token():
        token = get_token(key, cid, pin, permissions=PERM_GA)
        print(">>> Коснись площадки TTP223 и держи ~1 с (GetAssertion с ga-токеном) <<<",
              flush=True)
        status, body = ctap(key, cid, T.CTAP_GET_ASSERTION,
                            credential_command_body(T.CTAP_GET_ASSERTION, token),
                            timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"GetAssertion: {name(status)}")
        resp, _ = T.cbor_read(body)
        if not resp[0x02][32] & 0x04:
            raise T.UsbHidError("uv-бит сброшен в утверждении по ga-токену")
        return f"подписано, flags 0x{resp[0x02][32]:02x} с uv"

    rep.check("ga-токен проходит GetAssertion", t_ga_with_ga_token)

    def t_mc_denied_for_ga_token():
        token = get_token(key, cid, pin, permissions=PERM_GA)
        status, _ = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                         credential_command_body(T.CTAP_MAKE_CREDENTIAL, token))
        if status != 0x33:
            raise T.UsbHidError(f"0x{status:02x} {name(status)}, ждали 0x33")
        return "0x33 PIN_AUTH_INVALID"

    rep.check("ga-токен не даёт MakeCredential", t_mc_denied_for_ga_token)

    def t_other_rp_denied():
        token = get_token(key, cid, pin, permissions=PERM_MC, rp_id="other.example")
        status, _ = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                         credential_command_body(T.CTAP_MAKE_CREDENTIAL, token))
        if status != 0x33:
            raise T.UsbHidError(f"MakeCredential для {T.RP_ID} токеном, привязанным к "
                                f"other.example: 0x{status:02x} {name(status)}, ждали 0x33")
        return "permissions RP ID привязывается при выдаче и проверяется"

    rep.check("токен, привязанный к другому rpId, отвергнут", t_other_rp_denied)

    def register(level):
        """MakeCredential с запрошенным уровнем credProtect; возвращает credential id.

        Аккаунт у каждого уровня свой. Одна запись resident-креденшела на аккаунт — не ограничение
        хранилища, а решение прошивки: при совпадении rp.id + user.id слот перезаписывается
        (ctap2.cpp:568). Под общим user.id вторая регистрация стёрла бы первую, и убранные ниже
        падали именно на этом: удалить вторую запись было нечем, а счётчик показывал +1, а не +2.
        """
        token = get_token(key, cid, pin, permissions=PERM_MC)
        print(f">>> Коснись площадки TTP223 (MakeCredential, credProtect={level}) <<<", flush=True)
        status, body = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                            credential_command_body(T.CTAP_MAKE_CREDENTIAL, token,
                                                    cred_protect=level,
                                                    user_id=bytes(T.USER_ID) + bytes([level])),
                            timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"MakeCredential с credProtect={level}: {name(status)}")
        resp, _ = T.cbor_read(body)
        auth = resp[0x02]
        if not auth[32] & 0x40:
            raise T.UsbHidError(f"бит Ex сброшен при запрошенном credProtect (flags "
                                f"0x{auth[32]:02x})")
        if CP_ECHO[level] not in auth:
            raise T.UsbHidError(f"в authData нет вывода credProtect={level}: уровень либо не "
                                "запомнен, либо не возвращён")
        cred_len = int.from_bytes(auth[53:55], "big")
        return auth[55:55 + cred_len]

    def t_credprotect3():
        CP3["id"] = register(3)
        return f"уровень 3 принят и вернулся эхом в authData ({len(CP3['id'])} B id)"

    rep.check("MakeCredential с credProtect=3 принимает уровень и возвращает его", t_credprotect3)

    def t_level3_needs_uv():
        # §6.2 шаг 7.4 снимает креденшел уровня 3 из списка применимых, когда uv-бит false, а шаг
        # 7.6 на пустом списке велит NO_CREDENTIALS. Отказ приходит до площадки — уровень проверяется
        # выше ожидания касания, и это тоже часть проверки, а не побочный эффект.
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, None, cred_id=CP3["id"]))
        if status != 0x2E:
            raise T.UsbHidError(f"0x{status:02x} {name(status)}, ждали 0x2E NO_CREDENTIALS")
        return "0x2E до касания: уровень 3 без user verification не продаётся"

    rep.check("GetAssertion без PIN на креденшеле credProtect=3 - NO_CREDENTIALS",
              t_level3_needs_uv)

    def t_level3_with_uv():
        token = get_token(key, cid, pin, permissions=PERM_GA)
        print(">>> Коснись площадки TTP223 (GetAssertion по креденшелу уровня 3) <<<", flush=True)
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, token, cred_id=CP3["id"]),
                         timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"GetAssertion с ga-токеном: {name(status)}")
        return "тот же креденшел подписывается, когда UV есть"

    rep.check("тот же credProtect=3 подписывается с ga-токеном", t_level3_with_uv)

    # credProtect (0x0A) в перечислении, §6.8.4. Поле названо там без оговорки «if any», которой
    # оговорён largeBlobKey (0x0B), и оно есть в обоих ответах — и в begin, и в GetNext. Смысл ему
    # даёт именно этот креденшел: остальные записи на ключе созданы без расширения, и проверка,
    # отвечавшая всегда 1, прошла бы по ним так же зелёно.
    def t_enumeration_reports_level():
        token = get_token(key, cid, pin, permissions=PERM_CM)
        status, resp = cm_status(key, cid, token, SUB_CM_CREDS_BEGIN, {0x01: T.RP_ID_HASH})
        if status != 0x00:
            raise T.UsbHidError(f"enumerateCredentialsBegin: {name(status)}")
        creds, _ = T.cbor_read(resp)
        levels, ours = set(), []
        while True:
            if 0x0A not in creds:
                raise T.UsbHidError(f"в ответе нет credProtect (0x0A): {sorted(creds)}")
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
            raise T.UsbHidError(f"креденшел уровня 3 перечислился как {ours}, ждали [3]")
        return (f"0x0A в обоих ответах, наш креденшел — 3, всего в списке уровни {sorted(levels)}")

    rep.check("перечисление отдаёт credProtect (0x0A) настоящего уровня",
              t_enumeration_reports_level)

    def t_level2_differs_from_level3():
        CP2["id"] = register(2)
        # Уровень 2, наоборот, подписывает без UV, но только когда креденшел назван в allowList:
        # §6.2 шаг 7.5 снимает его лишь при её отсутствии. Это и есть различие 2 от 3 — прошивка,
        # которая обращается с 2 как с 3, прошла бы все проверки выше и споткнулась бы здесь.
        print(">>> Коснись площадки TTP223 (GetAssertion по креденшелу уровня 2) <<<", flush=True)
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, None, cred_id=CP2["id"]),
                         timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"уровень 2 в allowList без UV: 0x{status:02x} {name(status)}, "
                                "ждали 0x00")
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION,
                         credential_command_body(T.CTAP_GET_ASSERTION, None, allow_list=False))
        if status != 0x2E:
            raise T.UsbHidError(f"уровень 2 без allowList: 0x{status:02x} {name(status)}, "
                                "ждали 0x2E")
        return "в allowList подписывает (одно касание), без allowList — 0x2E"

    rep.check("credProtect=2 отличается от 3: наличие allowList решает",
              t_level2_differs_from_level3)

    def t_credprotect_cleanup():
        token = get_token(key, cid, pin, permissions=PERM_CM)
        for cred in (CP3, CP2):
            cm_status(key, cid, token, SUB_CM_DELETE,
                      {0x01: T.RP_ID_HASH, 0x02: {"id": cred["id"], "type": "public-key"}},
                      want=0x00)
        return "оба credProtect-креденшела удалены, слоты вернулись"

    rep.check("убрать credProtect-креденшелы", t_credprotect_cleanup)


# Креденшел для §12.5 — см. hmac_secret_checks.
HS = {}


def pin_provisioning_checks(rep, key, cid, pin, costly):
    """setPIN и changePIN на плате — ровно те ответы, что не пишут в NVS.

    Успешный setPIN под установленным PIN'ом невозможен (§6.5.5.5 шаг 3: «If a PIN has already been
    set, authenticator returns CTAP2_ERR_PIN_AUTH_INVALID»), а успешный changePIN переписал бы
    стендовый PIN. Оба живут в reset_test.py — там, где хранилище всё равно вычищено. Здесь же
    проверяется порядок шагов, потому что он и есть предмет спецификации: обязательные параметры,
    номер протокола, «PIN уже есть», и то, где попытка списывается, а где нет.
    """

    def expect(want, **kw):
        status, _ = pin_write_request(key, cid, **kw)
        if status != want:
            raise T.UsbHidError(f"0x{status:02x} {name(status)}, ждали 0x{want:02x} {name(want)}")
        return f"0x{want:02x} {name(want)}"

    rep.check("setPIN без newPinEnc и без pinUvAuthParam - MISSING_PARAMETER",
              lambda: expect(0x14, sub=SUB_SET_PIN, pin_auth=None))
    rep.check("setPIN с newPinEnc, но без pinUvAuthParam - MISSING_PARAMETER",
              lambda: expect(0x14, sub=SUB_SET_PIN, new_pin=pin, pin_auth=None))
    rep.check("setPIN под протоколом три - INVALID_PARAMETER (шаг 2 раньше «PIN уже есть»)",
              lambda: expect(0x02, sub=SUB_SET_PIN, new_pin=pin, declared=PROTO_UNSUPPORTED))
    rep.check("второй PIN не ставится - PIN_AUTH_INVALID",
              lambda: expect(0x33, sub=SUB_SET_PIN, new_pin=pin))
    rep.check("changePIN без newPinEnc - MISSING_PARAMETER",
              lambda: expect(0x14, sub=SUB_CHANGE_PIN, pin=pin))
    rep.check("changePIN с permissions - INVALID_PARAMETER",
              lambda: expect(0x02, sub=SUB_CHANGE_PIN, pin=pin, new_pin=pin, permissions=PERM_MC))

    def t_bad_mac_is_free():
        # §6.5.5.6: verify — шаг 5, списание попытки — шаг 6. Значит запрос с верным pinHashEnc и
        # битым MAC обязан стоить отказа и НИЧЕГО больше. Это единственная проверка порядка, которую
        # нельзя подсмотреть в код: прошивка могла бы списывать до сверки, и счётчик — единственный
        # свидетель.
        before, _ = retries(key, cid)
        status, _ = pin_write_request(key, cid, SUB_CHANGE_PIN, pin=pin, new_pin=pin,
                                      pin_auth=bytes(16))
        after, _ = retries(key, cid)
        if status != 0x33:
            raise T.UsbHidError(f"битый MAC принят как 0x{status:02x} {name(status)}")
        if after != before:
            raise T.UsbHidError(f"попыток было {before}, стало {after}: списание встало до сверки MAC")
        return f"0x33, попыток {after} — сверка MAC раньше списания"

    rep.check("changePIN с битым MAC не стоит попытки", t_bad_mac_is_free)

    if costly:
        def t_wrong_pin_costs():
            before, _ = retries(key, cid)
            status, _ = pin_write_request(key, cid, SUB_CHANGE_PIN, pin="000000", new_pin=pin)
            after, _ = retries(key, cid)
            if status not in (0x31, 0x32, 0x34):
                raise T.UsbHidError(f"неверный PIN в changePIN принят как "
                                    f"0x{status:02x} {name(status)}")
            if after != before - 1:
                raise T.UsbHidError(f"попыток было {before}, стало {after}, ждали {before - 1}")
            get_token(key, cid, pin)
            back, _ = retries(key, cid)
            return f"0x{status:02x} {name(status)}, {before} -> {after}, после удачи {back}"

        rep.check("changePIN с неверным pinHashEnc тратит попытку", t_wrong_pin_costs)
    else:
        rep.skip("changePIN с неверным pinHashEnc тратит попытку", "--wrong-pin")


def hmac_secret_checks(rep, key, cid, pin):
    """hmac-secret (§12.5) на проводе.

    Пальца ждут пять проверок: регистрация и четыре утверждения. Вывод аутентикатор кладёт внутрь
    authData (байты 37..), а не отдельным членом ответа, и считает его от CredRandom — того самого
    per-credential секрета, которого у клиента нет и быть не должно. Поэтому проверяется не значение,
    а его закон: две разные соли дают два разных вывода, вывод для двух солей раскладывается на два
    вывода по одной (что заодно и про детерминизм: первая половина взята из другого утверждения), и
    UV меняет CredRandom — §12.5: «If uv bit is set to 1 in the response, let CredRandom be
    CredRandomWithUV».
    """

    def ga(salts: bytes, token=None, protocol=PROTO_V1):
        """Один GetAssertion с расширением: (флаги authData, расшифрованный вывод)."""
        secret, our_cose = handshake(key, cid, protocol)
        enc = seal(secret, salts, protocol)
        # saltAuth считается по тому же шифротексту, что уходит в saltEnc. Пересчитать seal второй
        # раз — значит получить другой IV протокола два и MAC, который ни с чем не обязан сходиться.
        # Ключи вложенной карты — целые 1/2/3/4: парсер читает их через unsigned_int, и текстовые
        # имена из §12.5 здесь не работают, это имена полей, а не байты на проводе.
        body = {0x01: T.RP_ID, 0x02: T.CLIENT_DATA_HASH,
                0x03: [{"id": HS["id"], "type": "public-key"}],
                0x04: {"hmac-secret": {1: our_cose, 2: enc,
                                       3: token_mac(secret, enc, protocol), 4: protocol}}}
        if token is not None:
            body[0x06] = token_mac(token, T.CLIENT_DATA_HASH, protocol)
            body[0x07] = protocol
        print(">>> Коснись площадки TTP223 (GetAssertion с hmac-secret) <<<", flush=True)
        status, resp = ctap(key, cid, T.CTAP_GET_ASSERTION, T.cbor_write(body), timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"GetAssertion с hmac-secret: {name(status)}")
        out, _ = T.cbor_read(resp)
        auth = out[0x02]
        # cbor_read возвращает (значение, следующее смещение), а не остаток байтов: проверять надо
        # дошло ли разbor до конца среза, а не «ненулевой ли второй элемент» (первый прогон 2026-11-19
        # споткнулся именно на этом, приняв смещение 95 за хвост).
        tail = auth[37:]
        ext, off = T.cbor_read(tail)
        if off != len(tail):
            raise T.UsbHidError(f"после карты расширений в authData осталось {len(tail) - off} B")
        if "hmac-secret" not in ext:
            raise T.UsbHidError(f"вывода расширения в authData нет: {sorted(ext)}")
        return auth[32], unseal(secret, ext["hmac-secret"], protocol)

    def t_hs_register():
        print(">>> Коснись площадки TTP223 (MakeCredential с hmac-secret) <<<", flush=True)
        body = {0x01: T.CLIENT_DATA_HASH, 0x02: {"id": T.RP_ID}, 0x03: {"id": T.USER_ID},
                0x04: [{"alg": -7, "type": "public-key"}], 0x06: {"hmac-secret": True}}
        status, resp = ctap(key, cid, T.CTAP_MAKE_CREDENTIAL, T.cbor_write(body), timeout_ms=30000)
        if status != 0x00:
            raise T.UsbHidError(f"MakeCredential с hmac-secret: {name(status)}")
        made, _ = T.cbor_read(resp)
        auth = made[0x02]
        cred_len = int.from_bytes(auth[53:55], "big")
        HS["id"] = auth[55:55 + cred_len]
        if not auth[32] & 0x40:
            raise T.UsbHidError("бит Ex не выставлен — расширения в authData нет")
        # Вывод расширения ищется байтами, а не по смещению: после credential id лежит COSE_Key, и
        # чтение «сразу за id» отдаёт именно его (первый прогон 2026-11-19 и упал на этом, приняв
        # ключ за карту расширений). a1 6b = карта из одного члена и текстовый ключ длиной 11.
        want = bytes.fromhex("a16b") + b"hmac-secret" + b"\xf5"
        if want not in auth:
            raise T.UsbHidError(f"эха `hmac-secret: true` в authData нет ({len(auth)} B)")
        return f"принято, эхо true в authData ({len(HS['id'])} B id)"

    rep.check("MakeCredential с hmac-secret принимает расширение", t_hs_register)

    def t_hs_bad_salt_auth():
        secret, our_cose = handshake(key, cid)
        enc = seal(secret, bytes(range(32)))
        body = {0x01: T.RP_ID, 0x02: T.CLIENT_DATA_HASH,
                0x03: [{"id": HS["id"], "type": "public-key"}],
                0x04: {"hmac-secret": {1: our_cose, 2: enc, 3: bytes(16), 4: PROTO_V1}}}
        status, _ = ctap(key, cid, T.CTAP_GET_ASSERTION, T.cbor_write(body))
        if status != 0x33:
            raise T.UsbHidError(f"saltAuth из нулей: 0x{status:02x} {name(status)}, ждали 0x33")
        return "0x33 до касания: MAC по соли проверяется до ожидания"

    rep.check("hmac-secret с неверным saltAuth отвергается", t_hs_bad_salt_auth)

    salt_a = bytes(range(32))
    salt_b = bytes((0xa0 + i) & 0xff for i in range(32))

    def t_hs_salts():
        flags, out_a = ga(salt_a)
        _, out_b = ga(salt_b)
        if len(out_a) != 32 or len(out_b) != 32:
            raise T.UsbHidError(f"одна соль должна давать 32 B, получили {len(out_a)} и {len(out_b)}")
        if out_a == out_b:
            raise T.UsbHidError("две разные соли дали один и тот же вывод")
        _, out_both = ga(salt_a + salt_b)
        if len(out_both) != 64:
            raise T.UsbHidError(f"две соли должны давать 64 B, получили {len(out_both)}")
        if out_both[:32] != out_a or out_both[32:] != out_b:
            raise T.UsbHidError("64-байтный вывод не раскладывается на два 32-байтных")
        HS["out_a"] = out_a
        return (f"32 B на соль, 64 B на две, halves совпали с одиночными (uv 0x{flags:02x})")

    rep.check("hmac-secret: вывод следует соли и раскладывается пополам", t_hs_salts)

    def t_hs_with_uv():
        token = get_token(key, cid, pin, permissions=PERM_GA)
        flags, out = ga(salt_a, token=token)
        if not flags & 0x04:
            raise T.UsbHidError(f"uv-бита в ответе нет (флаги 0x{flags:02x})")
        if out == HS["out_a"]:
            raise T.UsbHidError("вывод с UV совпал с безuv-ным — CredRandom их не различает")
        return f"uv 0x{flags:02x}, вывод отличается от безuv-ного"

    rep.check("hmac-secret с UV считается по CredRandomWithUV", t_hs_with_uv)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pin", required=True, help="PIN стендового ключа")
    ap.add_argument("--touch", action="store_true",
                    help="проверить скоупы токена на командах создания/утверждения, credProtect на "
                         "живых креденшелах, полный круг 0x0A на настоящем resident-credential и "
                         "hmac-secret (§12.5); двенадцать проверок ждут палец, без флага эти блоки "
                         "пропускаются")
    ap.add_argument("--wrong-pin", action="store_true",
                    help="потратить одну попытку на неверный pinHashEnc")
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
        print("\nRESULT: FAIL - на плате нет PIN "
              f"(clientPin {options.get('clientPin')!r}); весь набор про то, что бывает только с PIN")
        key.close()
        return 1

    left, blocked = retries(key, cid)
    print(f"getPINRetries: {left}, powerCycleState={blocked}\n")

    def t_token():
        token = get_token(key, cid, args.pin)
        return f"pinUvAuthToken {len(token)} B, расшифрован нашим AES-ключом"

    rep.check("getKeyAgreement + getPinToken выдают читаемый pinUvAuthToken", t_token)

    def t_retries_back_to_max():
        again, _ = retries(key, cid)
        if again != MAX_RETRIES:
            raise T.UsbHidError(f"попыток {again}, ждали {MAX_RETRIES} (§6.5.5.6: удачная проверка "
                                "возвращает счётчик к максимуму)")
        return f"{MAX_RETRIES} после удачной проверки"

    rep.check("удачная проверка PIN возвращает счётчик попыток к максимуму", t_retries_back_to_max)

    def t_wrong_pin():
        shared, cose = handshake(key, cid)
        status, _ = client_pin(key, cid, {0x01: PROTO_V1, 0x02: SUB_GET_PIN_TOKEN,
                                         0x03: cose, 0x06: pin_hash_enc(shared, "000000")})
        # Порядок §6.5.5.6: сначала исчерпанный счётчик, потом RAM-серия, потом «пробуй ещё».
        if status not in (0x31, 0x32, 0x34):
            raise T.UsbHidError(f"неверный PIN принят как 0x{status:02x} {name(status)}")
        return f"0x{status:02x} {name(status)}"

    if args.wrong_pin:
        rep.check("неверный pinHashEnc отвергнут", t_wrong_pin)

        def t_recovers_after_wrong():
            # Между отказом и счётчиком обязана встать удачная проверка: без неё 7 и есть правильный
            # ответ, и ровно на этом первый прогон 2026-11-18 выдал ложный провал.
            get_token(key, cid, args.pin)
            return t_retries_back_to_max()

        rep.check("после неверного PIN удачная проверка снова даёт максимум",
                  t_recovers_after_wrong)
    else:
        rep.skip("неверный pinHashEnc отвергнут", "тратит попытку из восьми; --wrong-pin")
        rep.skip("после неверного PIN удачная проверка снова даёт максимум", "--wrong-pin")

    # Отказы 0x09. Все они случаются до сравнения PIN'а, поэтому порядок ответов — единственный
    # способ убедиться, что обязательные параметры разбираются раньше секретов.
    rep.check("0x09 без permissions - MISSING_PARAMETER",
              lambda: expect_refusal(key, cid, None, 0x14))
    rep.check("0x09 с permissions=0 - INVALID_PARAMETER",
              lambda: expect_refusal(key, cid, 0, 0x02))
    for bit, label in ((PERM_BE, "be"), (PERM_LBW, "lbw"), (PERM_ACFG, "acfg")):
        rep.check(f"0x09 с {label} - UNAUTHORIZED_PERMISSION",
                  lambda bit=bit: expect_refusal(key, cid, bit, 0x40))
    rep.check("0x09 с mc|be - UNAUTHORIZED_PERMISSION (одного разрешённого бита мало)",
              lambda: expect_refusal(key, cid, PERM_MC | PERM_BE, 0x40))

    def t_cm_perm_granted():
        get_token(key, cid, args.pin, permissions=PERM_CM)
        return "cm выдаётся с 2026-11-18: §6.5.5.7.2 шаг 4 отказывает, пока credMgmt отсутствует"

    rep.check("0x09 с cm выдает токен", t_cm_perm_granted)

    rep.check("0x09 с pinUvAuthProtocol=3 - INVALID_PARAMETER",
              lambda: expect_refusal(key, cid, PERM_MC, 0x02, protocol=3))

    def t_token_v2():
        shared, cose = handshake(key, cid, PROTO_V2)
        status, body = client_pin(key, cid, {0x01: PROTO_V2, 0x02: SUB_GET_PIN_TOKEN,
                                             0x03: cose,
                                             0x06: pin_hash_enc(shared, args.pin, PROTO_V2)})
        if status != 0x00:
            raise T.UsbHidError(f"0x05 под протоколом два: {name(status)}")
        resp, _ = T.cbor_read(body)
        enc = resp[0x02]
        # Форма, которой у протокола один нет вообще: IV перед шифротекстом. 32-байтный токен даёт
        # 48 байт; 32 здесь означали бы, что IV приехал только в pinHashEnc, а на выходе его нет.
        if len(enc) != 48:
            raise T.UsbHidError(f"ответ {len(enc)} B, ждали 48 = IV(16) + шифротекст(32)")
        token = unseal(shared, enc, PROTO_V2)
        if len(token) != 32:
            raise T.UsbHidError(f"токен расшифровался {len(token)} B из 48, ждали 32")
        return f"ответ {len(enc)} B (IV + CT), токен {len(token)} B"

    rep.check("getPinToken по протоколу два: 48-байтный ответ, читаемый токен", t_token_v2)

    def t_mac_v2_rejects_short():
        # Тот же токен и та же команда, но MAC длиной протокола один. Длина принадлежит протоколу,
        # и принять обе — значит позволить клиенту выбрать способ проверки уже после отказа.
        token = get_token(key, cid, args.pin, permissions=PERM_CM, protocol=PROTO_V2)
        cm_status(key, cid, token, SUB_CM_METADATA, want=0x33, protocol=PROTO_V2, short_mac=True)
        return "0x33: 16-байтный MAC под объявленным протоколом два отвергнут"

    rep.check("16-байтный MAC под протоколом два отвергается", t_mac_v2_rejects_short)

    def t_cm_v2():
        token = get_token(key, cid, args.pin, permissions=PERM_CM, protocol=PROTO_V2)
        existing, remaining = cm_counts(key, cid, token, protocol=PROTO_V2)
        return f"getCredsMetadata по протоколу два: {existing} записей, {remaining} мест"

    rep.check("32-байтный MAC протокола два проходит в CredentialManagement", t_cm_v2)
    rep.check("getPinToken (0x05) с permissions - INVALID_PARAMETER",
              lambda: expect_refusal(key, cid, PERM_MC, 0x02, sub=SUB_GET_PIN_TOKEN))

    def t_undefined_bit_ignored():
        get_token(key, cid, args.pin, permissions=PERM_MC | 0x80)
        return "бит вне шести определённых проигнорирован, токен выдан"

    rep.check("0x09 с неопределённым битом выдаёт токен, а не отказ", t_undefined_bit_ignored)

    def t_scoped_token():
        get_token(key, cid, args.pin, permissions=PERM_MC, rp_id=T.RP_ID)
        return "0x09 с mc и rpId выдал токен"

    rep.check("0x09 с mc и rpId выдает скоупированный токен", t_scoped_token)

    pin_provisioning_checks(rep, key, cid, args.pin, args.wrong_pin)

    if args.touch:
        touch_checks(rep, key, cid, args.pin)
        hmac_secret_checks(rep, key, cid, args.pin)
    else:
        rep.skip("скоупы токена на MakeCredential/GetAssertion",
                 "две проверки ждут палец; --touch")
        rep.skip("привязка permissions RP ID", "--touch")
        rep.skip("hmac-secret (§12.5) на живых командах", "пять проверок ждут палец; --touch")

    cred_mgmt_checks(rep, key, cid, args.pin, args.touch)

    key.close()
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
