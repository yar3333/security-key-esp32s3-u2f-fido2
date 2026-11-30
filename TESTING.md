# How this is tested

Three tiers, cheap to expensive. A higher tier does not replace a lower one: a green build is not
"works", and "works on the board" is not "works with a browser".

## Tier 1 — host tests, no hardware

```bash
bash test/host/run_host_tests.sh
```

Plain `g++` builds the **same** `src/` that goes into the firmware, with ASan and UBSan. Linux is
required; on Windows run it from WSL (`wsl -d Ubuntu-24.04`). Current run:

```
30/30 AES vectors
hkdf_test:      22 checks, 0 failures
credrandom_test: 21 checks, 0 failures
2478 checks, 0 failed
2483 checks, 0 failed
```

The last two numbers are one suite in two builds with a different channel timeout, not two different suites.

⚠️ If a test aborts inside ASan, the `abort` takes the stdout buffer with it and **not every `FAIL` line is
visible**. Before concluding "everything was fine, it just crashed", look at the exit code and the last lines.

## Tier 2 — the wire (a real key, a real host)

Windows will not hand over an HID collection on usage page `0xF1D0`: the WebAuthN stack holds it. So the
wire tests run from Linux, with the key handed over through `usbipd-win`. **Attach from inside the
distribution**, otherwise the device leaves for WSL and Windows stops seeing it:

```powershell
wsl -d Ubuntu-24.04 bash -lc "usbipd.exe attach --wsl --busid <BUSID>; sleep 4; python3 -u test/usb/u2f_transport_test.py"
```

`usbipd.exe list` shows the busid; `--busid` below is that value. Back: `usbipd.exe detach --busid <BUSID>`.

What is in `test/usb/`:

| script                    | what for                                                                                              | flags                                                                      |
| ------------------------- | ----------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `u2f_transport_test.py`   | transport, descriptor, `INIT`, fragmentation, U2F commands                                            | `--list` (show collections), `--touch`, `--vid/--pid/--path`               |
| `pin_protocol_test.py`    | `ClientPIN`: `getKeyAgreement`, `setPIN`, `changePIN`, `pinUvAuthParam`, `hmac-secret`, `credProtect` | `--pin` (required), `--touch`, `--wrong-pin`                               |
| `reset_test.py`           | `Reset`, NVS behaviour after a reset                                                                  | `--touch`, `--pin`, `--busid`, `--counter`, `--fresh`                      |
| `boot_log.py`             | the boot log through DTR/RTS                                                                          | `port`, `seconds`, `--no-reset`                                            |
| `run_with_console.py`     | keep the console open during a run                                                                    | `--port <COMx>`, `--seconds`, `--no-touch`                                 |
| `read_product_string.ps1` | what the device claims about itself                                                                   | —                                                                          |

**About `--fresh`: it calls `authenticatorReset`.** A reset breaks every credential enrolled on that key,
even when the store looks empty (it changes the wrapping epoch). Do not press that flag on a key you
actually use, unless you have said yes to it out loud.

**About the PIN:** it is typed on the command line once and must not end up in the repository, in a log, or
in notes. Re-read run logs for that before publishing anything.

### Rules that are worth the runs they cost

- A command that did not get presence leaves a **pending request** hanging: it poisons the next request on
  the channel. Between a timeout and the next test — pause or reconnect.
- You cannot "coordinate" a touch by voice across several commands: each window gets its own time interval,
  and they are better run one after another.
- Before asking a human to put a finger on the pad, prove the run is alive (timestamps in the log, a live
  process), otherwise they hold a finger there for nothing.
- The Windows stack's logs are a free wire recording: `Get-WinEvent` on the WebAuthN channel shows
  `ProviderName: MicrosoftCtapHidProvider` and the device path. Silence from that log proves nothing.

## Tier 3 — the browser

```bash
python -m http.server 8765 --directory .
# http://localhost:8765/test/browser/webauthn_probe.html
```

`localhost`, not `127.0.0.1`: the rpId comes from the origin and an IP literal is rejected before any
traffic. The **"show capabilities"** button answers **without a touch** — the cheapest answer to "did the
browser reach WebAuthn at all".

The manual run is convenient; the repeatable one is the script:

```bash
node test/browser/webauthn_probe_run.js
```

Environment variables: `PROBE_BROWSER` (`chromium` | `firefox`), `PROBE_EXECUTABLE_PATH` (when the browser
cache holds a different revision than the one Playwright asks for), `PLAYWRIGHT_REQUIRE` (path to a global
package), `PROBE_CAPS_ONLY` (capabilities block only, no touch), `PROBE_SETTLE_MS`, `PROBE_ATTEMPTS`,
`PROBE_PENDING_MS`.

Two traps, both already handled inside the script: Firefox has to be a Playwright build (not the system one
— Playwright talks to it over Juggler), and **clicking `create()` again on top of a hanging request gives
`AbortError`/`UnknownError`** — on a timeout you wait, you do not click again.

## What these tiers do not cover

Host tests know nothing about USB or about a real ESP32 (the HMAC accelerator, NVS, timings). The wire knows
nothing about the browser. A browser on Windows knows nothing about "another platform": Chromium and Firefox
go through the same Windows stack. Uncovered directions: macOS/Android, `rk=true` against a real RP,
HID-queue behaviour under load.
