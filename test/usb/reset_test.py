#!/usr/bin/env python3
"""authenticatorReset (0x07) on the board.

Why a separate file. 0x07 is the only command on this bench that destroys the very things the other
tests measure with: the record counter that pin_protocol_test.py watches, the PIN itself, and the
keys credential handles are unwrapped with. Checking it inside that file would mean counting "before"
and "after" where that file compares its own answers against them.

Two modes, and they differ not by a flag but by how much time the key gets:

  no flags    — what is safe on a live bench. The command goes out with no finger on the pad, so
                nothing can be erased at all: §6.6 demands proof of human involvement, and without a
                touch the answer is a refusal. On a board powered for more than ten seconds this is
                also 0x30 (the §6.6 window), that is a refusal before any waiting.
  --fresh     — waits for the key to be replugged and works inside the 10 s window. Without --touch
                only the touch-timeout refusal is checked here; a finger is needed by exactly one
                check — the reset command itself.

What gets erased: every discoverable record, the PIN with its attempt counter, the device's wrap/MAC
keys (without them only handles saved somewhere else survive a reset, and §6.6 says to annul
CTAP1/U2F as well), and the signature counter. What stays: the AAGUID and the attestation key — they
are built into the image, not kept in NVS.

With --pin the script sets the PIN itself after the reset. Windows used to do that (the project journal)
and only Windows: PIN provisioning looked like someone else's territory. What really held us was not
a finger but the absence of setPIN in the client: neither §6.5.5.5 nor §6.5.5.6 requires user
presence — the finger is needed by the reset command itself, and that one is already under --touch.
This same --pin runs the only successful setPIN and changePIN the bench has had (while a PIN exists
setPIN must refuse per step 3 of §6.5.5.5), and it measures the real erase_all result: not "there
are more free slots now" but 0 records and a signature counter that started at 1.

Run from WSL, key attached (usbipd attach --wsl --busid <N>):

    python3 test/usb/reset_test.py
    python3 test/usb/reset_test.py --fresh
    python3 test/usb/reset_test.py --fresh --touch
    python3 test/usb/reset_test.py --fresh --touch --pin 123456
    python3 test/usb/reset_test.py --counter --pin 123456

With --fresh the replug happens on the script's word. The script re-attaches to WSL after the replug
by itself, but before the run it is worth telling Windows once to keep the key with WSL:

    usbipd attach --wsl --busid 1-9 --auto-attach

Without that the §6.6 window is spent on re-attaching: the 2026-11-19 run caught the touch and still
got 0x30 NOT_ALLOWED, because spawning `usbipd attach` from the loop costs seconds while the window
is 10 s from power-up. Undo with `usbipd detach --busid 1-9`.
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

# The board's presence gate waits for the shipping timeout (10 s from presence.h), not the host's
# one-second timeout.
PRESENCE_TIMEOUT_MS = 15000

# The moment the key became visible again after the replug. Needed so the log shows how much of the
# §6.6 window the channel ate: without this line a 0x30 stays a guess.
SEEN_AT = None


def remaining(key, cid):
    """remainingDiscoverableCredentials from GetInfo (0x14) — the only witness of what the store
    holds that is reachable without a PIN. The reset here needs a PIN itself, so 0x0A is no witness."""
    status, body = P.ctap(key, cid, T.CTAP_GET_INFO)
    if status != 0x00:
        raise T.UsbHidError(f"GetInfo: {P.name(status)}")
    info, _ = T.cbor_read(body)
    return info[0x14], info.get(0x04, {}).get("clientPin")


def _attach_hammer(busid, stop):
    """Pulls usbipd attach repeatedly with no pause, until asked to stop.

    A separate thread, because spawning a Windows exe from WSL costs seconds while the §6.6 window is
    10 s from power-up: while the main loop waits for one attach, it is losing the window. The
    2026-11-19 run fell exactly here — 0x30 NOT_ALLOWED with the touch already caught. attach errors
    are swallowed silently: while the key has not come up, they are expected.
    """
    while not stop.is_set():
        subprocess.run(["usbipd.exe", "attach", "--wsl", "--busid", str(busid)],
                       capture_output=True)


def wait_for_replug(busid, timeout_s=90.0):
    """Waits for the disconnect and for the key to appear: for the device that is the power-up of §6.6.

    Appearing means visible from WSL: before attach, hidapi does not see it. The polling loop is 0.1 s
    and blocks on nothing but the appearance itself; attach spins alongside it.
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
            print(f"    the key is visible again {SEEN_AT - gone_at:.1f} s after the replug", flush=True)
            return True
        time.sleep(0.1)
    stop.set()
    return False


def connect_ready(busid, tries=10):
    """Open a channel and confirm it with a live command.

    The 2026-11-19 run fell exactly here rather than in the firmware: a handle opened in the window
    between the device appearing and the last hidraw node re-creation survives until the first
    command, the first command gives `read error`, and from there every check falls over with
    `hid write returned -1`. getPINRetries is the cheapest command that catches this: no PIN, no
    touch, and it moves nothing that is measured later.
    """
    last = None
    for _ in range(tries):
        key = None
        try:
            key, cid = P.connect()
            P.retries(key, cid)
            return key, cid
        except Exception as exc:  # noqa: BLE001 - a dead handle looks different from each side
            last = exc
            if key is not None:
                key.close()
            subprocess.run(["usbipd.exe", "attach", "--wsl", "--busid", str(busid)],
                           capture_output=True)
            time.sleep(0.3)
    raise T.UsbHidError(f"the channel did not come back in {tries} attempts: {last}")


def safe_checks(rep, key, cid):
    """The answers that arrive before any erasing happens."""

    def t_body():
        status, _ = P.ctap(key, cid, CTAP_RESET, T.cbor_write({}))
        if status != T.CTAP_ERR_INVALID_PARAMETER:
            raise T.UsbHidError(f"0x07 with a body answered 0x{status:02x} {P.name(status)}, "
                                f"expected 0x02 INVALID_PARAMETER")
        return ("body refused before the touch gate: the command has no parameters, so the refusal "
                "has none either")

    rep.check("0x07 with a parameter - 0x02", t_body)

    def t_window():
        left_before, _ = remaining(key, cid)
        status, _ = P.ctap(key, cid, CTAP_RESET, timeout_ms=PRESENCE_TIMEOUT_MS)
        left_after, _ = remaining(key, cid)
        if status != T.CTAP_ERR_NOT_ALLOWED:
            raise T.UsbHidError(f"0x07 with no finger answered 0x{status:02x} {P.name(status)}; "
                                f"expected 0x30 NOT_ALLOWED - either the key was powered less than "
                                f"10 s ago, or the §6.6 window stopped being checked")
        if left_after != left_before:
            raise T.UsbHidError(f"the refusal changed the store: free slots were {left_before}, "
                                f"now {left_after}")
        return (f"0x30 before waiting for a touch, free slots {left_after} as before; if the key was "
                f"just powered on, this answer means the window closed earlier")

    rep.check("0x07 more than 10 s after power-up - 0x30, and nothing erased", t_window)


def check_counter_restarts(rep, key, cid, pin, busid):
    """The only witness of an erased counter record: the first assertion after a reset gives 1.

    MakeCredential writes zero into signCount on purpose (`ctap2.cpp:1266`: "the counter relying
    parties watch lives in GetAssertion"), so the registration is needed only for the handle. The
    offset is 33, not 37: at 37 sits the start of the AAGUID, and the 2026-11-19 run took
    `0x6f98433e` (1 872 249 662) for a surviving counter.

    Called both as the last check of `--pin` and separately from `--counter`: if the reset already
    happened and no assertion followed it, the witness does not spoil for as long as you like and
    closes with two touches and no replug.
    """

    def t():
        # The hint goes AFTER the channel check, not before it: the 2026-11-19 run twice sent the
        # person to the pad over a line that proved nothing, because it printed before connect_ready.
        # Close the handle that arrived first, and only then open a new one: a second open on the same
        # node while the first is alive gives `open failed`, and on that `--counter` fell over
        # 2026-11-19 without ever reaching the pad.
        key.close()
        key2, cid2 = connect_ready(busid)

        # Three windows per touch: a person cannot be caught in one ten-second gap, and a missed
        # window must not cost the whole run.
        handle = None
        for attempt in (1, 2, 3):
            print(f">>> Touch the pad: registration, attempt {attempt} of 3 <<<", flush=True)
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
            raise T.UsbHidError("the registration was caught in none of the three windows")

        value = None
        for attempt in (1, 2, 3):
            print(f">>> Touch the pad: assertion, attempt {attempt} of 3 <<<", flush=True)
            ga = P.get_token(key2, cid2, pin, permissions=P.PERM_GA)
            status, body = P.ctap(key2, cid2, T.CTAP_GET_ASSERTION,
                                  P.credential_command_body(T.CTAP_GET_ASSERTION, ga,
                                                            cred_id=handle),
                                  timeout_ms=PRESENCE_TIMEOUT_MS)
            if status == 0x00:
                value = int.from_bytes(T.cbor_read(body)[0][0x02][33:37], "big")
                break
        if value is None:
            raise T.UsbHidError("the assertion was caught in none of the three windows")
        if value != 1:
            raise T.UsbHidError(f"signature counter {value}, expected 1: the counter record in NVS "
                                "survived erase_all")
        return "counter 1 on the first assertion — counter.cpp starts at 0 only on an empty NVS"

    rep.check("erase_all erased the counter record", t)


def restore_checks(rep, key, cid, pin, busid):
    """Brings the key back to life — and these are the only successful setPIN and changePIN here.

    The order cannot be shuffled: `changePIN` without a PIN is checked before `setPIN`, otherwise it
    would already be a different command. The signature counter comes last: it is the only one that
    needs a touch, and everything before it reads without a finger.
    """

    def t_change_without_pin():
        status, _ = P.pin_write_request(key, cid, P.SUB_CHANGE_PIN, pin=pin, new_pin=pin)
        if status != 0x35:
            raise T.UsbHidError(f"0x{status:02x} {P.name(status)}, expected 0x35 PIN_NOT_SET (§8.2)")
        return "0x35 PIN_NOT_SET: there is nothing to change, and that is its own answer, not 0x33"

    rep.check("changePIN on a key without a PIN - PIN_NOT_SET", t_change_without_pin)

    def t_set_pin():
        status, _ = P.pin_write_request(key, cid, P.SUB_SET_PIN, new_pin=pin)
        if status != 0x00:
            raise T.UsbHidError(f"setPIN: 0x{status:02x} {P.name(status)}")
        left, _ = P.retries(key, cid)
        if left != P.MAX_RETRIES:
            raise T.UsbHidError(f"{left} attempts left, expected {P.MAX_RETRIES} (§6.5.5.5 step 12)")
        P.get_token(key, cid, pin)
        return (f"PIN set without a touch (§6.5.5.5 does not require one), {left} attempts left, "
                "the token reads")

    rep.check("setPIN sets a PIN on a key without a PIN", t_set_pin)

    def t_store_empty():
        token = P.get_token(key, cid, pin, permissions=P.PERM_CM)
        existing, remaining = P.cm_counts(key, cid, token)
        if existing != 0:
            raise T.UsbHidError(f"getCredsMetadata reports {existing} records after erase_all: "
                                "the erasing does not clean everything")
        return f"0 records, {remaining} free slots — the content was erased, not just the PIN flag"

    rep.check("erase_all left exactly 0 records", t_store_empty)

    def t_change_same_pin():
        # Changing the PIN to the same one. GetInfo carries no forcePINChange, so step 13 of §6.5.5.6
        # does not apply to us and such a change is legal. The value is not in the change but in this
        # being the only successful changePIN that costs nothing: the MAC is computed over
        # newPinEnc || pinHashEnc, and swapping the fields would give 0x33 instead of 0x00 rather than
        # a plausible answer.
        status, _ = P.pin_write_request(key, cid, P.SUB_CHANGE_PIN, pin=pin, new_pin=pin)
        if status != 0x00:
            raise T.UsbHidError(f"changePIN: 0x{status:02x} {P.name(status)}")
        P.get_token(key, cid, pin)
        return "0x00, same PIN, the token still reads after the change"

    rep.check("successful changePIN: MAC over newPinEnc || pinHashEnc", t_change_same_pin)

    check_counter_restarts(rep, key, cid, pin, busid)


def fresh_checks(rep, key, cid, touch, pin=None, busid="1-9"):
    """Inside the 10 s window.

    One physical scenario per run, and that is not tidiness but a condition of the check: the
    touch-timeout refusal is only taken by an unoccupied pad, while the reset needs an occupied one.
    Holding a finger during the refusal would mean seeing 0x00 where 0x2F is expected, and that would
    be the test failing rather than the firmware.
    """

    def t_no_touch():
        left_before, _ = remaining(key, cid)
        status, _ = P.ctap(key, cid, CTAP_RESET, timeout_ms=PRESENCE_TIMEOUT_MS)
        left_after, _ = remaining(key, cid)
        if status != T.CTAP_ERR_USER_ACTION_TIMEOUT:
            raise T.UsbHidError(f"0x07 inside the window with no finger answered 0x{status:02x} "
                                f"{P.name(status)}, expected 0x2F USER_ACTION_TIMEOUT (0x30 means "
                                f"the replug was not counted: attach was too slow or the window had "
                                f"already passed)")
        if left_after != left_before:
            raise T.UsbHidError(f"the timeout refusal changed the store: {left_before} -> "
                                f"{left_after}")
        return "window open, no touch - 0x2F, the store untouched"

    def t_reset():
        left_before, pin_before = remaining(key, cid)
        # A resident record before the reset: afterwards its handle must stop being ours. A separate
        # rp.id so as not to cross records other runs left on the bench.
        print(">>> Touch the TTP223 pad and hold ~1 s (MakeCredential rk=true) <<<", flush=True)
        status, body = P.ctap(key, cid, T.CTAP_MAKE_CREDENTIAL,
                              T.make_credential_body(options={"rk": True},
                                                     rp="reset-probe.example"),
                              timeout_ms=PRESENCE_TIMEOUT_MS)
        if status != 0x00:
            raise T.UsbHidError(f"registration before the reset: {P.name(status)}")
        # The handle comes out of authData, not out of a response member: MakeCredential has three of
        # them (fmt, authData, attStmt) and no credential id among them - it sits inside authData.
        made, _ = T.cbor_read(body)
        auth = made[0x02]
        cred_len = int.from_bytes(auth[53:55], "big")
        handle = auth[55:55 + cred_len]
        left_registered, _ = remaining(key, cid)
        if left_registered != left_before - 1:
            raise T.UsbHidError(f"the registration did not take exactly one slot: {left_before} -> "
                                f"{left_registered}")

        print(">>> Touch the pad once more: this is authenticatorReset, it erases everything <<<",
              flush=True)
        status, _ = P.ctap(key, cid, CTAP_RESET, timeout_ms=PRESENCE_TIMEOUT_MS)
        if status != 0x00:
            raise T.UsbHidError(f"0x07 on a touched pad: {P.name(status)}")

        left_after, pin_after = remaining(key, cid)
        # More than there was before our record: that means the ones from before the test left too.
        if left_after <= left_before:
            raise T.UsbHidError(f"free slots after the reset {left_after}, before our registration "
                                f"there were {left_before} - the records did not free up")
        if pin_after:
            raise T.UsbHidError("clientPin stayed true: the PIN survived the reset, and §6.5.2.2 "
                                "expects the opposite - it is the reset that clears PIN_BLOCKED")

        status, _ = P.ctap(key, cid, T.CTAP_GET_ASSERTION,
                           T.get_assertion_body(allow=handle, rp="reset-probe.example"),
                           timeout_ms=PRESENCE_TIMEOUT_MS)
        if status != T.CTAP_ERR_NO_CREDENTIALS:
            raise T.UsbHidError(f"the pre-reset handle answers 0x{status:02x} {P.name(status)}, "
                                f"expected 0x2E - the wrap key should have died with the store")
        return (f"free slots {left_before} -> {left_after}, clientPin {pin_before} -> "
                f"{pin_after}, the old handle no longer unwraps")

    def t_reset_bare():
        """The same reset, but without a registration first.

        With --pin there must be exactly one presence window: no second touch may fit between the
        replug and the command, because the §6.6 window is 10 s from power-up, not from the command.
        The "the old handle stops unwrapping after a reset" check stays with t_reset without --pin;
        its 2026-11-18 result stands.
        """
        left_before, pin_before = remaining(key, cid)
        if SEEN_AT is not None:
            print(f"    0x07 goes out {time.time() - SEEN_AT:.1f} s after the key became "
                  f"visible", flush=True)
        status, _ = P.ctap(key, cid, CTAP_RESET, timeout_ms=PRESENCE_TIMEOUT_MS)
        if status != 0x00:
            raise T.UsbHidError(f"0x07 on a touched pad: {P.name(status)}")
        left_after, pin_after = remaining(key, cid)
        if left_after <= left_before:
            raise T.UsbHidError(f"free slots {left_before} -> {left_after}: the records did not "
                                "free up")
        if pin_after:
            raise T.UsbHidError("clientPin stayed true: the PIN survived the reset")
        return (f"free slots {left_before} -> {left_after}, clientPin {pin_before} -> "
                f"{pin_after}")

    if touch:
        rep.skip("inside the window with no finger - 0x2F",
                 "with --touch the pad is busy for the whole check; the refusal is taken by a run "
                 "without the flag")
        if pin is None:
            rep.check("0x07 on a touched pad erases records, PIN and keys", t_reset)
        else:
            rep.check("0x07 on a touched pad erases records and the PIN", t_reset_bare)
            restore_checks(rep, key, cid, pin, busid)
    else:
        rep.check("inside the window with no finger - 0x2F", t_no_touch)
        rep.skip("full reset", "needs --touch: the command erases records, the PIN and the device keys")


def main() -> int:
    ap = argparse.ArgumentParser(description="authenticatorReset (0x07) on the board")
    ap.add_argument("--fresh", action="store_true",
                    help="wait for the key to be replugged and work inside the 10 s window")
    ap.add_argument("--touch", action="store_true",
                    help="allow a real reset; needs a finger on the pad")
    ap.add_argument("--pin",
                    help="after the reset, set this PIN (setPIN) and check the successful setPIN and "
                         "changePIN that bring the key back to work")
    ap.add_argument("--busid", default="1-9", help="usbipd port of the bench key")
    ap.add_argument("--counter", action="store_true",
                    help="leave the reset alone: only close the counter witness with a "
                         "registration + GetAssertion pair. Two touches, no replug")
    args = ap.parse_args()

    if args.counter:
        if not args.pin:
            print("--counter needs the bench key's PIN: without it there is nothing to take a token with")
            return 2
        key, cid = connect_ready(args.busid)
        rep = P.Report()
        check_counter_restarts(rep, key, cid, args.pin, args.busid)
        return rep.finish()

    if args.touch and not args.fresh:
        print("--touch without --fresh: outside the 10 s window the command refuses before the "
              "touch, so there would be nothing to check")
        return 2

    if args.pin and not args.touch:
        print("--pin without --touch: there will be no reset, and without one there is nothing to "
              "restore or measure")
        return 2

    if args.fresh:
        print("WAITING FOR A REPLUG. Take the key out and put it back; as soon as it shows up in "
              "WSL the commands go straight away - the §6.6 window runs from power-up, and keep a "
              "finger on the pad.")
        if not wait_for_replug(args.busid):
            print("RESULT: FAIL - in 90 s the key neither disappeared nor reappeared")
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
