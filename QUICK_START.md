# Quick start

From cloning to "the browser asked me to touch the key". About an hour, five minutes of it at the board.

## What you need

- An **ESP32-S3-DevKitC-1 N16R8** (16 MB flash + 8 MB PSRAM). Other boards — [PORTING.md](PORTING.md);
  chips without a USB-OTG device (classic ESP32, C3, C6, H2) cannot do it physically.
- **A presence source**: a **TTP223-B** touch sensor on GPIO10 (as on the bench) or a plain button
  between GPIO10 and GND. Without presence the key still answers `GETINFO` but refuses to sign — that
  is correct behaviour, not a fault.
- A USB cable **with data lines** (not "charge only") and PlatformIO Core.

```bash
pip install platformio        # or the PlatformIO for VS Code installer
pio --version
```

## 1. Generate the attestation material, then build

```bash
bash doc/attestation/generate.sh    # one-off, needs sh + openssl + xxd (from WSL or Git-Bash on Windows)
pio run -e esp32-s3-usbhid
```

`generate.sh` writes `doc/attestation/attestation_blob.h`: a self-signed P-256 certificate and the key
that signs `REGISTER_RES` with it. That file is generated, not committed — publishing a private
attestation key would let anyone mint attestations for this project's AAGUID. Without it the build stops
on a missing `attestation_blob.h`. It is test material and nobody is expected to trust it
([SECURITY.md](SECURITY.md)).

A green build ends with `RAM: [== ] 19.9% (used 65184 bytes ...)` and `SUCCESS`. The project has two
envs; the working one is `esp32-s3-usbhid`, the other (`esp32-s3-devkitc-1`) exists as a baseline
without HID and for size comparison. Why two and what each overrides — [BUILDING.md](BUILDING.md).

## 2. Plug into the right connector

The DevKitC-1 has two USB connectors, and this is the minute most people lose:

| connector      | what it is                          | when to use it                                          |
| -------------- | ----------------------------------- | ------------------------------------------------------- |
| **COM/UART**   | CH343 bridge (`1a86:55d3`), gives a COM port | flashing and the console — **always this one**  |
| **USB**        | the chip's native USB-OTG           | the key itself only; after flashing there is no COM port there |

Before the firmware brings HID up you can also flash over "USB" — but once the key works, the native
connector stops exposing a serial port, and you get back into the bootloader through **COM/UART** (or
by holding BOOT while applying power).

## 3. Flash

```bash
pio run -e esp32-s3-usbhid -t upload --upload-port COM8      # Windows
pio run -e esp32-s3-usbhid -t upload --upload-port /dev/ttyACM0   # Linux
```

The port is not committed to the repository — it is different on every machine. If esptool cannot find
the board, hold **BOOT** and tap **RST**, then release BOOT.

## 4. See that the key came up

Console on the same CH343, 115200:

```bash
pio device monitor --port COM8 --baud 115200
```

What the boot log should contain (the important lines; the rest is a bring-up probe):

```
security_key-esp M4 CTAP2 GetInfo + U2F REGISTER/AUTHENTICATE
device secret = ready
FIDO HID interface up (usage page 0xF1D0)
WINK advertised = no (no led driven yet)
flash = 16 MB @ 80 MHz, mode 0 (QIO)
psram found = yes
psram size = 8 MB
```

`device secret = ready` means the keys are derived from the chip's secret (see [SECURITY.md](SECURITY.md));
`FIDO HID interface up` means the host will see the FIDO interface. If `USB DEVICE START FAILED - no HID
interface` appears instead of the second line, the interface did not come up.

Check from the host side without starting anything else:

```powershell
# Windows. Only a device whose descriptor the OS recognised as FIDO shows up as "HID-compliant fido"
Get-PnpDevice | Where-Object HardwareID -like '*VID_303A*' | Select-Object Status,FriendlyName
```

```bash
# Linux
lsusb | grep -i 303a        # 303a:1001 Espressif Device
```

`303a:1001` is the core's default for a TinyUSB HID composite, not "our" VID/PID; identify the device by
its usage page, not by identifiers ([HARDWARE.md](HARDWARE.md)).

## 5. The first real exchange

The cheapest thing that proves the whole path up to the browser is the bench page from
[TESTING.md](TESTING.md):

```bash
python -m http.server 8765 --directory .
# in the browser: http://localhost:8765/test/browser/webauthn_probe.html
```

Press "show capabilities" (no touch needed), then **Register** — and keep a finger on the pad when the
system asks. A line `create(): УСПЕХ через 2729 мс` means transport, CBOR, cryptography and presence work
together. (The page's own UI strings are still Russian; an English pass over `test/browser/` is planned —
until then the runner `webauthn_probe_run.js` matches that word, so do not translate one file without the
other.)

⚠️ Exactly `http://localhost:8765`, not `http://127.0.0.1:8765`: the rpId comes from the origin, and
WebAuthn rejects an IP literal before any traffic reaches the key.

## 6. Host tests (no hardware needed)

```bash
bash test/host/run_host_tests.sh
```

They compile the same `src/` that goes into the firmware, with plain g++ under ASan/UBSan. On Windows,
run them from WSL or another Linux environment. Current result: `2478 checks, 0 failed` and
`2483 checks, 0 failed` (two numbers because one suite runs in two builds with a different channel timeout).

## 7. Using it as a real key

The key is a standard FIDO authenticator on the wire, so you enrol it the way you would a bought one.
On the bench this flow was completed against **GitHub** and **npmjs** (Firefox and Chromium on Windows):

1. In the service's security settings, add a **security key / passkey** (on GitHub:
   *Settings → Password and authentication → Two-factor authentication → Add a security key*; the exact
   label moves between releases).
2. The browser prompts for touch — hold a finger on the pad until it accepts.
3. The first time, the platform asks you to **create a PIN for the key**. That PIN is stored on the key
   (it protects `credProtect` and `hmac-secret`), so pick one you will remember; after that the browser
   stops asking on the same machine.
4. From then on the service asks for the key at login: touch, sometimes PIN.

Two things to know before you rely on it:

- **There is no export and no backup.** Lose the board and every credential on it is gone — plan the
  recovery path in the service first (recovery codes, a second key). [SECURITY.md](SECURITY.md) says why
  export was left out on purpose.
- **Relying parties do not trust this attestation.** The certificate is self-signed and the AAGUID is one
  we assigned, so a service that requires a certified authenticator (some enterprises) will refuse it.

## If it does not work

| symptom                                   | where to look                                                                                       |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------- |
| esptool "Failed to connect"               | other connector; BOOT+RST; a charge-only cable                                                      |
| it built, but the board says nothing      | the console is on the CH343, not on the native USB; baud 115200                                     |
| flashed and does not boot, though the build is green | this board has Secure Boot enabled → the image must be signed, [BUILDING.md](BUILDING.md) |
| Windows will not let Python read HID      | by design: the WebAuthN stack holds the `0xF1D0` collection, use WSL for tests ([TESTING.md](TESTING.md)) |
| the browser does not offer the key        | `mediation`, another browser, and whether the key is on the right connector at that moment           |
