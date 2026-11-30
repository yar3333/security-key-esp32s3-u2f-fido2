# Finished projects for ESP32-S3 and the licence fork

The survey was done **2026-11-11** (GitHub API + repository READMEs). Stars and last-push dates are frozen
at that day — by now they are stale, so check again before quoting them as "current". The "confirmed" column
distinguishes **"the author claims it"** from **"I saw it in the code/logs"**.

## The table

| Project                                                                      | ★ / last push | Licence        | Chip                                       | Protocol                                       | Approach                                          | Confirmed / notes                                                                                                                                                                                                                                                                                                    |
| ---------------------------------------------------------------------------- | ------------- | -------------- | ------------------------------------------ | ---------------------------------------------- | ------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [polhenarejos/pico-fido](https://github.com/polhenarejos/pico-fido)          | 1649 / 2026-11-03 | **AGPL-3.0** | RP2040/RP2350 + **ESP32-S3**              | CTAP2.3 + CTAP1/U2F, ECDSA/EdDSA, OTP emulation | ESP-IDF + TinyUSB, a layer over `pico-keys-sdk`   | README: officially "Pico **or ESP32**", for S3 there is its own web flasher `picokeys.com/esp32-flasher/`; Secure Boot + MKEK in OTP on RP2350/S3. `CMakeLists.txt` has `if(ESP_PLATFORM)` branches (I read it). The most active option |
| [Escape2snap/esp32-fido2](https://github.com/Escape2snap/esp32-fido2)        | 6 / 2026-11-11 | **AGPL-3.0**   | **ESP32-S3**                               | CTAP2.1 + U2F + OpenPGP v3.4 + OATH            | standalone ESP-IDF, TinyUSB, CCID + HID           | Claims 16 MB QIO + 8 MB octal PSRAM = exactly our N16R8 (PSRAM unused). I read `sdkconfig.defaults`: `CONFIG_TINYUSB=y`, `FLASHSIZE_16MB`, `FLASHMODE_QIO`, `USJ_ENABLE_USB_SERIAL_JTAG=n`, a custom `partitions.csv`. The RSA-accelerator claim for P-256 is from the README, I did not look at the code |
| [4noha/diy-fido-key](https://github.com/4noha/diy-fido-key)                  | 28 / 2026-10-23 | **AGPL-3.0**  | **ESP32-S3** (+S2)                         | all of pico-fido                               | pico-fido firmware + ST7735 display, CLI build     | README: confirmed on a live S3 — `GetInfo` CTAP 2.3, registration (packed), 71 B signature, persistence after reboot; plus Flash Encryption + Secure Boot v2 (RSA-3072). Explicitly: **C3 / unnamed ESP32 / C6 / H2 will not do** (no USB-OTG device) |
| [dkyazzentwatwa/esp32-key](https://github.com/dkyazzentwatwa/esp32-key)      | 41 / 2026-06-24 | **none**       | **ESP32-S3** (Waveshare AMOLED / LCD 1.47) | CTAP2-first + legacy U2F                       | **Arduino CLI**, core 3.3.8                       | The closest analogue of our code in skeleton. I read `src/UsbFidoHid.cpp`: `<USB.h>` + `<USBHID.h>` + `TUD_HID_REPORT_DESC_FIDO_U2F(64)`, and an `#error` there when `ARDUINO_USB_MODE == 1` — i.e. it needs TinyUSB-OTG, not Hardware CDC/JTAG. BOOT/GPIO0 = user presence. A lab project, it says outright "not for work accounts" |
| [jocover/esp32_u2f](https://github.com/jocover/esp32_u2f)                    | 204 / 2024-06-28 | GPL-3.0       | ESP32-S2 / **S3**                          | U2F                                            | ESP-IDF                                           | README: "Any ESP board that have USB-OTG supported", flashing with `--flash_mode dio --flash_size 2MB`. In scope a narrow U2F without CTAP2, and unmaintained (2024) |
| [uru-card/uru-card](https://github.com/uru-card/uru-card)                    | 193 / 2023-01-05 | **Apache-2.0** | ESP32 (WROOM, classic)                     | FIDO2                                          | PlatformIO, **BLE** transport                     | The classic ESP32 has no USB device → BLE transport, and browser support for it is limited (README: Windows / Chrome on Android). The only serious project not under GPL/AGPL |
| [pmvr/esp32-u2f-ble](https://github.com/pmvr/esp32-u2f-ble)                  | 58 / 2022-10-18 | —              | ESP32                                      | U2F                                            | BLE                                               | Same: BLE instead of USB, dead since 2022 |
| [merlokk/ESP32Authenticator](https://github.com/merlokk/ESP32Authenticator)  | 13 / 2026-11-05 | MIT            | ESP32                                      | TOTP + passwords + FIDO2                       | BLE                                               | Not a USB key but an "authenticator keyfob"; FIDO2 over BLE |
| [krim404/cdc-badge-os](https://github.com/krim404/cdc-badge-os)              | 9 / 2026-11-03  | —              | **ESP32-S3**                               | U2F-like                                       | ESP-IDF, an e-ink badge                           | Specific hardware (CDC Badge v1.0), not our board |

## What follows from it

1. **The hardware qualifies, and that is the main filter.** USB-HID needs a USB-OTG device: the S3 (and S2)
   have it, the classic ESP32 and C3/C6/H2 do not — hence BLE in `uru-card` and `pmvr`. `diy-fido-key`
   reaches the same conclusion independently in its README.
2. **You do not have to write the FIDO descriptor** — the installed package has
   `TUD_HID_REPORT_DESC_FIDO_U2F(report_size)`
   (`framework-arduinoespressif32-esp32s3-libs/include/arduino_tinyusb/tinyusb/src/class/hid/hid_device.h:421`)
   and `HID_USAGE_PAGE_FIDO = 0xF1D0` (same place, `hid.h:802`).
3. **The native USB mode has to be switched — but you do not lose the console.** The board builds by default
   with `ARDUINO_USB_MODE=1` (Hardware CDC/JTAG), while FIDO HID needs TinyUSB-OTG (`=0`). It was first
   predicted that this would move debugging to the native USB — **that turned out wrong**: `Serial` is chosen
   by `ARDUINO_USB_CDC_ON_BOOT`, and with `=0` it stays UART0 in both modes. The working configuration is
   `MODE=0` + `CDC_ON_BOOT=0`.
4. **The TinyUSB build already ships CDC and MSC** (`CONFIG_TINYUSB_CDC_ENABLED=y`,
   `CONFIG_TINYUSB_MSC_ENABLED=y`) and `CONFIG_USJ_ENABLE_USB_SERIAL_JTAG=y`. "How many interfaces to show
   the host" is a question of deliberate `#define`s, not of fighting for every endpoint. The other side: extra
   interfaces are extra surface. The S3's endpoint budget is not declared in the Arduino package
   (`soc/soc_caps.h` gives only `SOC_USB_OTG_SUPPORTED=1`, `SOC_USB_OTG_PERIPH_NUM=1`) — get the number from
   the IDF's dwc2 caps rather than remembering it.

## The licence fork

Everything most active and complete (`pico-fido`, `esp32-fido2`, `diy-fido-key`) is **AGPL-3.0**,
`esp32_u2f` is **GPL-3.0**, and `esp32-key` has **no licence at all**, which means "all rights reserved" and
copying is not allowed. For personal use AGPL is not in the way; if the code ever goes out into the world, a
project derived from AGPL has to stay AGPL. The only clean-licence alternative was in the BLE projects
(`uru-card`, Apache-2.0), which do not fit on transport.

**Decision: our own code under MIT** (`LICENSE` + `NOTICE`). It is reachable because everything third-party is
either linked against (Arduino core — LGPL-2.1, ESP-IDF — Apache-2.0, TinyUSB — MIT), licence-compatible
(micro-ecc — BSD-2-Clause), or translated into constants with attribution (`u2f_hid.h`, BSD-3-Clause). Nothing
was copied from the AGPL/GPL/no-licence projects: they were read as a reference on what works on S3 at all; the
exceptions are named one by one in `NOTICE`.

## The branch that was taken

The fork had three options: (a) own code on the Arduino skeleton, (b) port `pico-fido`/`pico-keys-sdk` to the
DevKitC-1, (c) a hybrid — own transport over the core's libraries. **(a)** was chosen: own code on the Arduino
skeleton, for the same reason the project exists on PlatformIO at all — so that a person who does not need all
of ESP-IDF can read it. The price is stated honestly: `pico-fido` does CTAP2.3, OTP emulation and MKEK, while
this is the subset listed in [PROTOCOL.md](PROTOCOL.md).

If you want the most ready-made functionality and AGPL does not bother you — install `pico-fido`, it officially
supports S3 and is more alive than this project. If you want a skeleton "like ours but with a screen", look at
`esp32-key`, remembering that it has no licence and its code cannot be taken.
