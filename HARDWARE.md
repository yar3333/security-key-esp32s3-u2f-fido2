# Hardware

## The board on the bench

**ESP32-S3-DevKitC-1** in the **N16R8** variant: 16 MB flash, 8 MB PSRAM on an octal bus. On the bench
since 2026-11-16.

The `board = esp32-s3-devkitc-1` manifest in the platform package describes a **different** variant —
`Espressif ESP32-S3-DevKitC-1-N8 (8 MB QD, No PSRAM)`. That is why 16 MB and the octal PSRAM are set by
overrides in `platformio.ini`, and why the board name in the build log stays "N8". Hence the first rule of
identification: **neither the board name nor the product string on the wire describes this variant.**

The product string is replaced with `security_key-esp FIDO Key (ESP32-S3)` by `usb_product_string.py` —
without it the core takes the string from the manifest and the device claims "N8, no PSRAM" while it is an
N16R8.

## Two USB connectors — and one is not a spare

| connector | bridge | COM port | what it is for |
| --- | --- | --- | --- |
| **COM/UART** | CH343 (`1a86:55d3`) | yes, always | flashing, the console, and the only way back into the bootloader once the key has HID up |
| **USB** | the chip's native USB-OTG | appears only while HID is not up | the key itself: the FIDO HID interface hangs off it |

While the firmware has no HID composite, you can flash over "USB" too. Once the key works, the native
connector belongs to FIDO and looking for `esptool` there is wasted — work through **COM/UART**.

## What the S3 has taken, and where there is room left

| GPIO | taken by | known from |
| --- | --- | --- |
| 19 / 20 | native USB `D-` / `D+` — the FIDO HID hangs here too | datasheet; the package headers have no such table |
| 26–32 | flash | `include/soc/esp32s3/include/soc/spi_pins.h` |
| 33–37 | octal PSRAM (this is the "R8") | same file |
| 43 / 44 | UART0 — console and flashing | `variants/esp32s3/pins_arduino.h` |
| 48 | onboard WS2812 (`PIN_RGB_LED`) | same file |
| **10** | **presence** (bench: TTP223-B) | chosen as free out of the rest of that list |

## Presence: how to wire it

**TTP223-B** (as on the bench):

```
TTP223 VCC -> 3V3      (3V3 only, see below)
TTP223 GND -> GND
TTP223 OUT -> GPIO10
```

Power it **from `3V3` only**: the sensor's output level equals its VCC, and the S3 pin is not 5 V
tolerant. Polarity is active-high — idle 0, touched 1 (measured on this board 2026-11-17) — so the build
needs nothing extra: `-DU2F_PRESENCE_GPIO=10` is already in `platformio.ini`.

A plain **button between GPIO10 and GND** works as well, but its polarity is inverted, so it needs
`-DU2F_PRESENCE_ACTIVE_LOW`. The **BOOT** button (GPIO0) is the third option other projects use; it is
debatable because GPIO0 is also a strapping pin at boot.

With no presence source the key is not "broken": it enumerates, answers `U2F_VERSION` and `GETINFO`, and
refuses to sign — exactly as it should.

## WS2812

The LED on GPIO48 is alive (the factory demo printed `RGB Demo`) but the firmware does not drive it.
Therefore `WINK` is **not advertised**: the capability bit in `INIT` is 0 and the command itself answers
`ERR_INVALID_CMD`. When a `backend::winkLed()` implementation appears, `kSupportsWink` flips with it.

## Power

The presence module and the board are a multimeter question, not a "5 V or 3.3 V on the silkscreen"
question: another board of mine, labelled "USB 5V", measured 3.3 V between VCC and GND. That measurement
has not been made on this board yet (logged as an open item in the project journal), so for now there is
one rule: power the sensor from `3V3`.

## Which chips will do and which will not

The key is a USB **device**, so it needs a USB-OTG device peripheral block:

- **ESP32-S3** — works; everything here was verified on it.
- **ESP32-S2** — has OTG (other FIDO projects target S2/S3), but our code has never run on S2: that is
  "most likely", not verified.
- **Classic ESP32, ESP32-C3, C6, H2** — **no**. On C3/C6 the USB block is Serial/JTAG and cannot present an
  arbitrary HID collection; the classic ESP32 has no USB device at all. That is why other projects for
  those chips use BLE.

When buying the same board: N16R8 and N8R8 look identical, and firmware built for 16 MB will not work
correctly on an 8 MB board. Identify by the chip marking and `esptool flash_id`, not by the box.
