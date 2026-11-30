#!/usr/bin/env python3
"""authenticatorReset (0x07) на плате.

Почему отдельным файлом. 0x07 — единственная команда стенда, которая уничтожает то, чем измеряются
остальные: и счётчик записей, на который смотрит pin_protocol_test.py, и сам PIN, и ключи, которыми
разворачиваются ручки. Проверять её внутри того файла значило бы считать «до» и «после» там, где он
по ним сверяет свои ответы.

Два режима, и различаются они не флагом, а тем, сколько времени ключу:

  без флагов     — то, что безопасно на живом стенде. Команда уходит без пальца на площадке, поэтому
                   ничего не стирается в принципе: §6.6 требует доказательства участия человека, и
                   без касания ответ — отказ. На плате, которая включена больше десяти секунд, это
                   ещё и 0x30 (окно §6.6), то есть отказ до всякого ожидания.
  --fresh        — ждёт перетыка ключа и работает внутри окна 10 с. Без --touch здесь проверяется
                   только отказ по таймауту касания; палец нужен ровно одной проверке — самой
                   команде сброса.

Что стирается: все discoverable-записи, PIN со счётчиком попыток, wrap/MAC-ключи устройства (без
них переживают сброс только сохранённые где-то ручки, а §6.6 велит аннулировать и CTAP1/U2F),
счётчик подписей. Что остаётся: AAGUID и аттестационный ключ — они собраны в образе, а не лежат в
NVS.

С --pin скрипт после сброса ставит PIN сам. Раньше это делала Windows (журнал проекта) и только она:
казалось, что провижининг PIN'а — чужая территория. Оказалось, что держал нас не палец, а отсутствие
setPIN в клиенте: ни §6.5.5.5, ни §6.5.5.6 не требуют проверки присутствия — палец нужен самой
команде сброса, а она и так под --touch. С этого же --pin исполняются единственные успешные setPIN и
changePIN стенда (пока PIN есть, setPIN обязан отказывать по шагу 3 §6.5.5.5) и считается настоящий
результат erase_all: не «свободных мест стало больше», а 0 записей и счётчик подписи, начавшийся
с 1.

Запуск из WSL, ключ присоединён (usbipd attach --wsl --busid <N>):

    python3 test/usb/reset_test.py
    python3 test/usb/reset_test.py --fresh
    python3 test/usb/reset_test.py --fresh --touch
    python3 test/usb/reset_test.py --fresh --touch --pin 123456
    python3 test/usb/reset_test.py --counter --pin 123456

С --fresh перетык нужно сделать по слову скрипта. Присоединение к WSL после перетыка скрипт делает
сам, но до прогона стоит один раз сказать Windows держать ключ за WSL:

    usbipd attach --wsl --busid 1-9 --auto-attach

Без этого окно §6.6 уходит на переприсоединение: прогон 2026-11-19 поймал касание и всё равно получил
0x30 NOT_ALLOWED, потому что spawn `usbipd attach` из цикла стоит секунды, а окно — 10 с от подачи
питания. Отмена — `usbipd detach --busid 1-9`.
"""

import argparse
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import hid  # noqa: E402
import pin_protocol_test as P  # noqa: E402
import u2f_transport_test as T  # noqa: E402

CTAP_RESET = 0x07

# Гейт присутствия на плате ждёт shipping-таймаут (10 с из presence.h), а не хостовый секундный.
PRESENCE_TIMEOUT_MS = 15000

# Момент, когда ключ снова стал виден после перетыка. Нужен затем, чтобы в логе было видно, сколько
# из окна §6.6 съел канал: без этой строки 0x30 остаётся догадкой.
SEEN_AT = None


def remaining(key, cid):
    """remainingDiscoverableCredentials из GetInfo (0x14) — единственный свидетель содержимого
    хранилища, доступный без PIN'а. Сам сброс PIN'а тут и нужен, поэтому 0x0A не свидетель."""
    status, body = P.ctap(key, cid, T.CTAP_GET_INFO)
    if status != 0x00:
        raise T.UsbHidError(f"GetInfo: {P.name(status)}")
    info, _ = T.cbor_read(body)
    return info[0x14], info.get(0x04, {}).get("clientPin")


def _attach_hammer(busid, stop):
    """Дёргает usbipd attach без пауз, пока его не попросят встать.

    Отдельным потоком, потому что spawn Windows-exe из WSL стоит секунды, а окно §6.6 — 10 с от
    подачи питания: пока основной цикл ждёт один attach, он же и теряет окно. Прогон 2026-11-19
    упал ровно на этом — 0x30 NOT_ALLOWED при пойманном касании. Ошибки attach'а молча
    проглатываются: пока ключ не поднялся, они и должны быть.
    """
    while not stop.is_set():
        subprocess.run(["usbipd.exe", "attach", "--wsl", "--busid", str(busid)],
                       capture_output=True)


def wait_for_replug(busid, timeout_s=90.0):
    """Ждём разрыва и появления ключа: для устройства это и есть подача питания по §6.6.

    Появлением считается момент, когда ключ видно из WSL: до attach hidapi его не видит. Цикл
    опроса — 0,1 с и ничего в нём не блокирует, кроме самого появления; attach крутится рядом.
    """
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if not any(e["vendor_id"] == 0x303A for e in hid.enumerate()):
            break
        time.sleep(0.1)
    else:
        return False

    gone_at = time.time()
    stop = threading.Event()
    threading.Thread(target=_attach_hammer, args=(busid, stop), daemon=True).start()
    while time.time() < deadline:
        if any(e["vendor_id"] == 0x303A for e in hid.enumerate()):
            stop.set()
            global SEEN_AT
            SEEN_AT = time.time()
            print(f"    ключ снова виден через {SEEN_AT - gone_at:.1f} с после перетыка", flush=True)
            return True
        time.sleep(0.1)
    stop.set()
    return False


def connect_ready(busid, tries=10):
    """Открыть канал и подтвердить его живой командой.

    Прогон 2026-11-19 упал именно здесь, а не на прошивке: handle, открытый в окне между
    появлением устройства и последним пересозданием hidraw-узла, доживает до первой команды,
    первая команда даёт `read error`, и дальше все проверки сыплются строкой
    `hid write returned -1`. getPINRetries — самая дешёвая команда, которая это ловит: без PIN'а,
    без касания, и она не двигает ничего из того, что потом измеряется.
    """
    last = None
    for _ in range(tries):
        key = None
        try:
            key, cid = P.connect()
            P.retries(key, cid)
            return key, cid
        except Exception as exc:  # noqa: BLE001 - мёртвый handle выглядит по-разному с обеих сторон
            last = exc
            if key is not None:
                key.close()
            subprocess.run(["usbipd.exe", "attach", "--wsl", "--busid", str(busid)],
                           capture_output=True)
            time.sleep(0.3)
    raise T.UsbHidError(f"канал не ожил за {tries} попыток: {last}")


def safe_checks(rep, key, cid):
    """Ответы, которые приходят до всякого стирания."""

    def t_body():
        status, _ = P.ctap(key, cid, CTAP_RESET, T.cbor_write({}))
        if status != T.CTAP_ERR_INVALID_PARAMETER:
            raise T.UsbHidError(f"0x07 с телом ответил 0x{status:02x} {P.name(status)}, "
                                f"ждали 0x02 INVALID_PARAMETER")
        return "тело отказано до гейта касания: у команды нет параметров, а значит и у отказа"

    rep.check("0x07 с параметром - 0x02", t_body)

    def t_window():
        left_before, _ = remaining(key, cid)
        status, _ = P.ctap(key, cid, CTAP_RESET, timeout_ms=PRESENCE_TIMEOUT_MS)
        left_after, _ = remaining(key, cid)
        if status != T.CTAP_ERR_NOT_ALLOWED:
            raise T.UsbHidError(f"0x07 без пальца ответил 0x{status:02x} {P.name(status)}; "
                                f"ждали 0x30 NOT_ALLOWED - либо ключ включён меньше 10 с назад, "
                                f"либо окно §6.6 перестало проверяться")
        if left_after != left_before:
            raise T.UsbHidError(f"отказ изменил хранилище: свободных мест было {left_before}, "
                                f"стало {left_after}")
        return (f"0x30 до ожидания касания, свободных мест {left_after} как было; если ключ "
                f"только что включили, этот ответ означает, что окно закрылось раньше")

    rep.check("0x07 позже 10 с после включения - 0x30, и ничего не стёрто", t_window)


def check_counter_restarts(rep, key, cid, pin, busid):
    """Единственный свидетель стёртой записи счётчика: первая после сброса assertion даёт 1.

    MakeCredential пишет в signCount ноль намеренно (`ctap2.cpp:1266`: «the counter relying parties
    watch lives in GetAssertion»), поэтому регистрация нужна только ради ручки. Смещение — 33, не
    37: под 37 лежит начало AAGUID, и прогон 2026-11-19 принял `0x6f98433e` (1 872 249 662) за
    выживший счётчик.

    Вызывается и из `--pin` последней проверкой, и отдельно из `--counter`: если сброс уже был, а
    assertion после него не было ни одной, свидетель не портится сколько угодно и закрывается двумя
    касаниями без перетыка.
    """

    def t():
        # Подсказка — ПОСЛЕ проверки канала, а не до неё: прогон 2026-11-19 дважды выводил человека
        # на площадку по строке, которая ничего не доказывала, потому что печаталась раньше
        # connect_ready.
        # Сначала закрыть пришедший handle, и только потом открывать новый: второй open на том же
        # узле при живом первом даёт `open failed`, и на этом `--counter` упал 2026-11-19, ни разу
        # не дойдя до площадки.
        key.close()
        key2, cid2 = connect_ready(busid)

        # По три окна на каждое касание: в одну десятисекундную щель человека не поймаешь, а
        # пропущенное окно не должно стоить прогона.
        handle = None
        for attempt in (1, 2, 3):
            print(f">>> Коснись площадки: регистрация, попытка {attempt} из 3 <<<", flush=True)
            mc = P.get_token(key2, cid2, pin, permissions=P.PERM_MC)
            status, body = P.ctap(key2, cid2, T.CTAP_MAKE_CREDENTIAL,
                                  P.credential_command_body(T.CTAP_MAKE_CREDENTIAL, mc),
                                  timeout_ms=PRESENCE_TIMEOUT_MS)
            if status == 0x00:
                auth = T.cbor_read(body)[0][0x02]
                cred_len = int.from_bytes(auth[53:55], "big")
                handle = auth[55:55 + cred_len]
                break
        if handle is None:
            raise T.UsbHidError("регистрация не поймана ни в одно из трёх окон")

        value = None
        for attempt in (1, 2, 3):
            print(f">>> Коснись площадки: утверждение, попытка {attempt} из 3 <<<", flush=True)
            ga = P.get_token(key2, cid2, pin, permissions=P.PERM_GA)
            status, body = P.ctap(key2, cid2, T.CTAP_GET_ASSERTION,
                                  P.credential_command_body(T.CTAP_GET_ASSERTION, ga,
                                                            cred_id=handle),
                                  timeout_ms=PRESENCE_TIMEOUT_MS)
            if status == 0x00:
                value = int.from_bytes(T.cbor_read(body)[0][0x02][33:37], "big")
                break
        if value is None:
            raise T.UsbHidError("утверждение не поймано ни в одно из трёх окон")
        if value != 1:
            raise T.UsbHidError(f"счётчик подписи {value}, ждали 1: запись счётчика в NVS пережила "
                                "erase_all")
        return "счётчик 1 на первой assertion — counter.cpp начинает с 0 только на пустом NVS"

    rep.check("erase_all стёр запись счётчика", t)


def restore_checks(rep, key, cid, pin, busid):
    """Возвращает ключ к жизни — и это же единственные успешные setPIN и changePIN стенда.

    Порядок не переставить: `changePIN` без PIN'а проверяется до `setPIN`, иначе это будет уже
    другая команда. Счётчик подписи — последним: он единственный требует касания, а до него все
    четыре проверки читаются без пальца.
    """

    def t_change_without_pin():
        status, _ = P.pin_write_request(key, cid, P.SUB_CHANGE_PIN, pin=pin, new_pin=pin)
        if status != 0x35:
            raise T.UsbHidError(f"0x{status:02x} {P.name(status)}, ждали 0x35 PIN_NOT_SET (§8.2)")
        return "0x35 PIN_NOT_SET: менять нечего, и это отдельный ответ, а не 0x33"

    rep.check("changePIN на ключе без PIN'а - PIN_NOT_SET", t_change_without_pin)

    def t_set_pin():
        status, _ = P.pin_write_request(key, cid, P.SUB_SET_PIN, new_pin=pin)
        if status != 0x00:
            raise T.UsbHidError(f"setPIN: 0x{status:02x} {P.name(status)}")
        left, _ = P.retries(key, cid)
        if left != P.MAX_RETRIES:
            raise T.UsbHidError(f"попыток {left}, ждали {P.MAX_RETRIES} (§6.5.5.5 шаг 12)")
        P.get_token(key, cid, pin)
        return (f"PIN поставлен без касания (§6.5.5.5 его не требует), попыток {left}, "
                "токен читается")

    rep.check("setPIN ставит PIN на ключе без PIN'а", t_set_pin)

    def t_store_empty():
        token = P.get_token(key, cid, pin, permissions=P.PERM_CM)
        existing, remaining = P.cm_counts(key, cid, token)
        if existing != 0:
            raise T.UsbHidError(f"getCredsMetadata отдаёт {existing} записей после erase_all: "
                                "стирание чистит не всё")
        return f"0 записей, {remaining} свободных мест — стёрто содержимое, а не только флаг PIN'а"

    rep.check("erase_all оставил ровно 0 записей", t_store_empty)

    def t_change_same_pin():
        # Смена PIN'а на тот же самый. forcePINChange в GetInfo нет, поэтому шаг 13 §6.5.5.6 к нам
        # не применяется и такая смена законна. Ценность не в смене, а в том, что это единственный
        # успешный changePIN, который ничего не стоит: MAC считается по newPinEnc || pinHashEnc, и
        # перестановка полей дала бы 0x33 вместо 0x00, а не правдоподобный ответ.
        status, _ = P.pin_write_request(key, cid, P.SUB_CHANGE_PIN, pin=pin, new_pin=pin)
        if status != 0x00:
            raise T.UsbHidError(f"changePIN: 0x{status:02x} {P.name(status)}")
        P.get_token(key, cid, pin)
        return "0x00, PIN тот же, токен после смены читается"

    rep.check("успешный changePIN: MAC по newPinEnc || pinHashEnc", t_change_same_pin)

    check_counter_restarts(rep, key, cid, pin, busid)


def fresh_checks(rep, key, cid, touch, pin=None, busid="1-9"):
    """Внутри окна 10 с.

    Один физический сценарий на запуск, и это не аккуратность, а условие проверки: отказ по таймауту
    касания снимается только незанятой площадкой, а сброс — занятой. Держать палец во время отказа
    значило бы увидеть 0x00 там, где ждёшь 0x2F, и это был бы провал теста, а не прошивки.
    """

    def t_no_touch():
        left_before, _ = remaining(key, cid)
        status, _ = P.ctap(key, cid, CTAP_RESET, timeout_ms=PRESENCE_TIMEOUT_MS)
        left_after, _ = remaining(key, cid)
        if status != T.CTAP_ERR_USER_ACTION_TIMEOUT:
            raise T.UsbHidError(f"0x07 внутри окна без пальца ответил 0x{status:02x} "
                                f"{P.name(status)}, ждали 0x2F USER_ACTION_TIMEOUT (0x30 значит, "
                                f"что перетык не засчитан: attach не успел или окно уже прошло)")
        if left_after != left_before:
            raise T.UsbHidError(f"отказ по таймауту изменил хранилище: {left_before} -> "
                                f"{left_after}")
        return "окно открыто, касания нет - 0x2F, хранилище нетронуто"

    def t_reset():
        left_before, pin_before = remaining(key, cid)
        # Resident-запись до сброса: после него её ручка должна перестать быть нашей. Отдельный
        # rp.id, чтобы не пересекаться с записями, которые на стенде оставили другие прогоны.
        print(">>> Коснись площадки и держи ~1 с (MakeCredential rk=true) <<<", flush=True)
        status, body = P.ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                              T.make_credential_body(options={"rk": True},
                                                     rp="reset-probe.example"),
                              timeout_ms=PRESENCE_TIMEOUT_MS)
        if status != 0x00:
            raise T.UsbHidError(f"регистрация до сброса: {P.name(status)}")
        # Ручку берём из authData, а не из члена ответа: у MakeCredential их три (fmt, authData,
        # attStmt), и отдельного credential id в них нет - он лежит внутри authData.
        made, _ = T.cbor_read(body)
        auth = made[0x02]
        cred_len = int.from_bytes(auth[53:55], "big")
        handle = auth[55:55 + cred_len]
        left_registered, _ = remaining(key, cid)
        if left_registered != left_before - 1:
            raise T.UsbHidError(f"регистрация заняла не одно место: {left_before} -> "
                                f"{left_registered}")

        print(">>> Коснись площадки ещё раз: это authenticatorReset, он стирает всё <<<",
              flush=True)
        status, _ = P.ctap(key, cid, CTAP_RESET, timeout_ms=PRESENCE_TIMEOUT_MS)
        if status != 0x00:
            raise T.UsbHidError(f"0x07 на коснутой площадке: {P.name(status)}")

        left_after, pin_after = remaining(key, cid)
        # Больше, чем было до нашей записи: значит ушли и те, что лежали до теста.
        if left_after <= left_before:
            raise T.UsbHidError(f"после сброса свободных мест {left_after}, до нашей регистрации "
                                f"было {left_before} - записи не освободились")
        if pin_after:
            raise T.UsbHidError("clientPin остался true: PIN пережил сброс, а §6.5.2.2 ждёт "
                                "обратного - именно сброс снимает PIN_BLOCKED")

        status, _ = P.ctap(key, cid, T.CTAP_GET_ASSERTION,
                           T.get_assertion_body(allow=handle, rp="reset-probe.example"),
                           timeout_ms=PRESENCE_TIMEOUT_MS)
        if status != T.CTAP_ERR_NO_CREDENTIALS:
            raise T.UsbHidError(f"ручка до сброса отвечает 0x{status:02x} {P.name(status)}, "
                                f"ждали 0x2E - wrap-ключ должен был умереть вместе с хранилищем")
        return (f"свободных мест {left_before} -> {left_after}, clientPin {pin_before} -> "
                f"{pin_after}, старая ручка больше не разворачивается")

    def t_reset_bare():
        """Тот же сброс, но без предварительной регистрации.

        С --pin окно присутствия обязано быть одно: между перетыком и командой не должно влезать
        второе касание, потому что окно §6.6 — 10 с от подачи питания, а не от команды. Проверка
        «старая ручка после сброса не разворачивается» остаётся за t_reset без --pin; её результат
        2026-11-18 в силе.
        """
        left_before, pin_before = remaining(key, cid)
        if SEEN_AT is not None:
            print(f"    0x07 уходит через {time.time() - SEEN_AT:.1f} с после того, как ключ стал "
                  f"виден", flush=True)
        status, _ = P.ctap(key, cid, CTAP_RESET, timeout_ms=PRESENCE_TIMEOUT_MS)
        if status != 0x00:
            raise T.UsbHidError(f"0x07 на коснутой площадке: {P.name(status)}")
        left_after, pin_after = remaining(key, cid)
        if left_after <= left_before:
            raise T.UsbHidError(f"свободных мест {left_before} -> {left_after}: записи не "
                                "освободились")
        if pin_after:
            raise T.UsbHidError("clientPin остался true: PIN пережил сброс")
        return (f"свободных мест {left_before} -> {left_after}, clientPin {pin_before} -> "
                f"{pin_after}")

    if touch:
        rep.skip("внутри окна без пальца - 0x2F",
                 "с --touch площадка занята всю проверку; отказ снимается заходом без флага")
        if pin is None:
            rep.check("0x07 на коснутой площадке стирает записи, PIN и ключи", t_reset)
        else:
            rep.check("0x07 на коснутой площадке стирает записи и PIN", t_reset_bare)
            restore_checks(rep, key, cid, pin, busid)
    else:
        rep.check("внутри окна без пальца - 0x2F", t_no_touch)
        rep.skip("полный сброс", "нужен --touch: команда стирает записи, PIN и ключи устройства")


def main() -> int:
    ap = argparse.ArgumentParser(description="authenticatorReset (0x07) на плате")
    ap.add_argument("--fresh", action="store_true",
                    help="ждать перетыка ключа и работать внутри окна 10 с")
    ap.add_argument("--touch", action="store_true",
                    help="разрешить настоящий сброс; нужен палец на площадке")
    ap.add_argument("--pin",
                    help="после сброса поставить этот PIN (setPIN) и проверить успешные setPIN и "
                         "changePIN, которыми ключ возвращается к работе")
    ap.add_argument("--busid", default="1-9", help="порт usbipd стендового ключа")
    ap.add_argument("--counter", action="store_true",
                    help="сброс не трогать: только закрыть свидетель счётчика парой "
                         "регистрация + GetAssertion. Два касания, перетык не нужен")
    args = ap.parse_args()

    if args.counter:
        if not args.pin:
            print("--counter нужен PIN стендового ключа: без него нечем взять токен")
            return 2
        key, cid = connect_ready(args.busid)
        rep = P.Report()
        check_counter_restarts(rep, key, cid, args.pin, args.busid)
        return rep.finish()

    if args.touch and not args.fresh:
        print("--touch без --fresh: вне окна 10 с команда отказывает до касания, "
              "проверять было бы нечего")
        return 2

    if args.pin and not args.touch:
        print("--pin без --touch: сброса не будет, а без него нечего ни восстанавливать, "
              "ни измерять")
        return 2

    if args.fresh:
        print("ЖДУ ПЕРЕТЫКА. Вынь и вставь ключ обратно; как только он появится в WSL, команды "
              "пойдут сразу - окно §6.6 идёт с момента подачи питания, а палец держи на площадке.")
        if not wait_for_replug(args.busid):
            print("RESULT: FAIL - за 90 с ключ не исчезал и не появлялся")
            return 1

    key, cid = connect_ready(args.busid)
    rep = P.Report()
    if args.fresh:
        fresh_checks(rep, key, cid, args.touch, args.pin, args.busid)
    else:
        safe_checks(rep, key, cid)
    return rep.finish()


if __name__ == "__main__":
    sys.exit(main())
