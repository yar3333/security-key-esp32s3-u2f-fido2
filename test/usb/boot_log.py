#!/usr/bin/env python3
"""Capture the firmware's console output over the board's UART0 bridge.

Why this exists: the bench has no second serial adapter, and the boot banner plus the heartbeat are
the only way to see what the firmware decided (which USB stack, which presence source, how much heap
and stack a signature left behind). Resetting the board by hand is the other thing this avoids - the
"COM/UART" connector's CH343 (1A86:55D3) drives EN and GPIO0 through the usual DTR/RTS pair, so the
same reset esptool uses to enter the bootloader can be pulsed here to restart the app and read the
banner from the first line.

Usage:
    python boot_log.py [port] [seconds]        # defaults: COM8, 15
    python boot_log.py COM8 60 --no-reset      # listen only, do not restart the app

Lines are printed as they arrive with a millisecond timestamp relative to the reset, because the
question usually asked afterwards is "how long after boot did that appear".

--no-reset exists for the runs that must not lose the board's state: capturing the console while a
U2F command is in flight is pointless if the capture itself restarts the firmware first.
"""

import argparse
import sys
import time

import serial

DEFAULT_PORT = "COM8"
DEFAULT_SECONDS = 15.0


def reset_chip(ser: serial.Serial) -> None:
    """Pulse EN through RTS, the way esptool's classic reset does it.

    DTR stays low so GPIO0 reads high: the chip restarts the application instead of sitting in the
    bootloader, which is the difference between reading a banner and reading nothing.
    """
    ser.dtr = False
    ser.rts = True
    time.sleep(0.1)
    ser.rts = False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("port", nargs="?", default=DEFAULT_PORT)
    ap.add_argument("seconds", nargs="?", type=float, default=DEFAULT_SECONDS)
    ap.add_argument("--no-reset", action="store_true",
                    help="listen to the running firmware instead of restarting it")
    args = ap.parse_args()

    with serial.Serial(args.port, 115200, timeout=0.1) as ser:
        ser.reset_input_buffer()
        if not args.no_reset:
            reset_chip(ser)
        started = time.monotonic()
        deadline = started + args.seconds
        line = bytearray()
        while time.monotonic() < deadline:
            chunk = ser.read(256)
            if not chunk:
                continue
            for byte in chunk:
                if byte == 0x0A:
                    text = line.decode("utf-8", "replace").rstrip("\r")
                    if text:
                        # Timestamp first: the interesting part is when, not just what.
                        print(f"[{time.monotonic() - started:7.3f}] {text}", flush=True)
                    line = bytearray()
                else:
                    line.append(byte)
    return 0


if __name__ == "__main__":
    sys.exit(main())
