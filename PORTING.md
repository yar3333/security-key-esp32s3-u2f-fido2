# Porting to another board

Written for the person who found this project on GitHub and wants either to build the same thing on their
own DevKitC-1 or to bring their own board. The order is: physics first, then the manifest, then pins, then
storage — and only then the protocol, which you almost certainly will not touch.

## Step 0. Does the chip have a USB device

The key lives on HID, so a USB-OTG device block is required:

- **ESP32-S3** — yes, everything here was verified on it.
- **ESP32-S2** — the block exists; our code has not run on S2, so that is "most likely".
- **Classic ESP32, C3, C6, H2** — **no**. On C3/C6 the USB block is Serial/JTAG and will not serve an
  arbitrary HID collection; the classic ESP32 has no USB device at all. That is exactly why other projects
  for those chips use BLE instead of HID — and a BLE token does not act as a security key for a browser.

If the chip does not qualify, stop reading: rewriting the protocol will not help, the question is a
descriptor that has nothing to hang on.

## Step 1. The board manifest

Take `board` from the platform's list and **check it against the real variant**, not against the label on
the box: the `esp32-s3-devkitc-1` manifest describes an N8 without PSRAM, and our `platformio.ini` overrides
the flash size, the partition table and `memory_type`.

| what you have           | what to change                                                                     |
| ----------------------- | ---------------------------------------------------------------------------------- |
| different flash size    | `board_upload.flash_size`, `board_build.partitions`                                |
| quad PSRAM instead of octal | `board_build.arduino.memory_type = qio_qspi` and the matching `-D`            |
| no PSRAM                | drop `BOARD_HAS_PSRAM` and `memory_type`; check that storage fits without it       |
| different mode/frequency | `board_build.flash_mode`, `board_build.f_flash`                                   |

Check: `psram found = yes` / `psram size = ...` in the log and the `esp32s3-libs/<variant>/` path in
`firmware.map`. A memory variant that does not match reality is not "a bit slower", it is PSRAM that never
came up.

## Step 2. The presence pin

Free GPIOs on the N16R8 are limited: 26–32 are flash, 33–37 octal PSRAM, 19/20 native USB, 43/44 UART0, 48
the WS2812. Plus the strapping pins (0, 3, 45, 46) — better left alone: pin 0 is also the bootloader entry.

```ini
build_flags = ... -DU2F_PRESENCE_GPIO=10          ; your pin
                -DU2F_PRESENCE_ACTIVE_LOW         ; if it is a button to GND rather than a sensor to VCC
```

Power the sensor **from 3V3**: its output level equals its VCC, and the S3 pin does not tolerate 5 V.

## Step 3. Console and flashing

Our build runs with `ARDUINO_USB_CDC_ON_BOOT=0`, meaning the native USB port exposes no COM port — it is all
HID. Options:

- **the board has a USB-UART bridge** (the CH343 on the DevKitC-1) → flash and log through it, change nothing;
- **no bridge** → flash over the native USB (enter the bootloader by holding BOOT while applying power) and
  live without a log, or enable CDC and **re-check enumeration**: the composite's makeup changes, and with it
  the risk that the host stops recognising the FIDO collection. A second option is a log on another pin.

## Step 4. Storage

Credentials live in NVS. The capacity of **48** resident records came from writing until full with **our**
partition table — with a different table it is different, and you cannot compute it arithmetically: measure
it the same way, by filling it up (`U2F_CRED_PROBE`).

Separately: a value NVS has written once does not physically disappear, neither after an overwrite nor after
`nvs_erase_all` (measured 2026-11-20). If the board is going to another person, "erasing the credentials" is
not something NVS does.

## Step 5. The chip secret — the biggest difference

Private keys are not stored in the clear: they are derived from the secret of the specific chip
(`ets_hmac_calculate_message`, purpose `ETS_EFUSE_KEY_PURPOSE_HMAC_UP`) and wrapped with AES-256. Practical
consequences:

- **a different board has different keys** — you cannot move credentials by moving the firmware;
- on a chip with no burned HMAC key the derivation path is different or unavailable, and that has to be
  checked before the first credential is enrolled on the board;
- `authenticatorReset` changes the wrapping epoch, and old handles stop unwrapping — even with an empty store.

The Arduino components contain neither an efuse driver nor an HMAC module, so the code works through ROM
symbols. When porting to another core/platform, that is the first place the build will stop linking.

## Step 6. What stays as it is

CTAPHID parsing, CBOR, the CTAP2/U2F commands, the cryptography (AES/HMAC/HKDF/ECDSA), the host tests — none
of that knows about the board. `test/host/run_host_tests.sh` builds the same `src/` with plain g++, so half of
the port can be verified before the first flash.

## Porting checklist

```bash
pio run -e esp32-s3-usbhid                      # it builds
pio run -e esp32-s3-usbhid -t upload --upload-port <port>
pio device monitor --port <port> --baud 115200  # FIDO HID interface up / psram found
lsusb | grep -i 303a                            # the device is visible
python -m http.server 8765 --directory .        # http://localhost:8765/test/browser/webauthn_probe.html
bash test/host/run_host_tests.sh                # 0 failed
```

Then [TESTING.md](TESTING.md), tier by tier. Sizes and results on your board will differ; write down
everything you measure with a date — in this project that is the one thing that keeps the documentation from
lying.
