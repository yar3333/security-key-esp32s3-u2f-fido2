#!/usr/bin/env python3
"""Run the USB suite from WSL while the board's UART0 console is captured at the same time.

Why one process has to own both halves: a U2F command lives on two cables. The request and the
answer go through the native USB port, which is handed to WSL with usbipd; the firmware's own
explanation of what it did - `presence: iter=... high=... touched=...`,
`register: crypto done after ms=` - goes out on UART0 to the CH343, which stays a Windows COM port
whatever the native port is doing. Captured separately they cannot be lined up: the console can say
"the gate saw 0 high samples", and only a shared clock can say whether that was during the command
that just failed.

The console capture runs with --no-reset: restarting the firmware to start listening would cancel
the command being diagnosed.

Usage:
    python run_with_console.py                       # --touch suite, 90 s of console
    python run_with_console.py --seconds 120
    python run_with_console.py --no-touch            # the unattended half, for comparison
"""

import argparse
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(os.path.dirname(HERE))
WSL_DISTRO = "Ubuntu-24.04"
SUITE = "test/usb/u2f_transport_test.py"


def wsl_path(win_path: str) -> str:
    """C:\\dir\\sub -> /mnt/c/dir/sub.

    Two spellings fail here and both fail quietly for the suite: the Windows path as it is, and the
    Git-Bash-style /c/dir which this distro does not mount. Handing bash either one exits before
    the suite starts, which is easy to read as "the device is gone" because the console capture
    next to it looks perfectly healthy.
    """
    drive, rest = os.path.splitdrive(win_path)
    return f"/mnt/{drive[0].lower()}{rest.replace(os.sep, '/')}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", default="COM8")
    ap.add_argument("--seconds", type=float, default=90.0,
                    help="how long to capture the console; the suite finishes first and the"
                         " capture is stopped then, so this is only an upper bound")
    ap.add_argument("--no-touch", action="store_true",
                    help="run the suite without --touch, i.e. the half that needs no finger")
    args = ap.parse_args()

    console_path = os.path.join(tempfile.gettempdir(), "u2f_console.log")
    touch_flag = "" if args.no_touch else " --touch"

    console = open(console_path, "w", encoding="utf-8", errors="replace")
    capture = subprocess.Popen(
        [sys.executable, "-u", os.path.join(HERE, "boot_log.py"), args.port,
         str(args.seconds + 5), "--no-reset"],
        stdout=console, stderr=subprocess.STDOUT)

    # The suite is the run we wait for, so its output goes straight to this console: the touch
    # prompts are the only place a person at the board can see what the device is waiting for.
    print(f">>> the board console goes to {console_path}; the test runs in WSL <<<", flush=True)
    result = subprocess.run(
        ["wsl", "-d", WSL_DISTRO, "bash", "-lc",
         f"cd '{wsl_path(PROJECT)}' && python3 {SUITE}{touch_flag}"],
        stdout=sys.stdout, stderr=sys.stderr)

    # Stopping the capture before reading it, otherwise the tail of the log is still in flight.
    capture.terminate()
    capture.wait(timeout=10)
    console.close()

    print("\n================ console (UART0) ================")
    with open(console_path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    # The heartbeat is noise here; the lines that decide anything are the command and presence ones.
    keep = [line for line in text.splitlines()
            if "beat free heap" not in line]
    print("\n".join(keep) if keep else "(nothing captured - is the port the right one?)")
    print("=================================================\n")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
