# Building and flashing

## Two environments

| env                  | what it is                                                                                                     |
| -------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `esp32-s3-usbhid`    | **the working one**: TinyUSB HID composite, FIDO usage page, presence on GPIO10                                 |
| `esp32-s3-devkitc-1` | baseline: `build_src_filter = +<main.cpp>`, no HID. Needed to tell the project's code size apart from the price of the USB stack |

The price of TinyUSB + HID was measured as **+33 KB RAM and +103 KB flash** over the baseline. Build the
baseline when you suspect your code grew, not the stack.

```bash
pio run -e esp32-s3-usbhid              # build
pio run -e esp32-s3-usbhid -t upload --upload-port COM8
pio run -e esp32-s3-usbhid -t erase     # erase NVS (you lose the PIN and the credentials)
```

Current sizes of the working build: **RAM 65,184 B (19.9 %)**, **Flash 414,904 B (6.3 %)**.

## The attestation blob is generated

`doc/attestation/attestation_blob.h` is not in the repository — `bash doc/attestation/generate.sh` writes
it (sh + openssl + xxd). It holds the self-signed certificate that U2F `REGISTER` puts on the wire and the
private scalar that signs with it, and a published attestation key is a key anyone could attest with, so it
is generated per checkout and listed in `.gitignore`. Until it exists the build fails on a missing include;
that failure is the intended first-run experience, not a broken tree.

## What is overridden for N16R8 and why

The `esp32-s3-devkitc-1` manifest describes the **N8 variant without PSRAM**, so `platformio.ini` has:

| override                                      | why                                                                |
| --------------------------------------------- | ------------------------------------------------------------------ |
| `board_upload.flash_size = 16MB`              | otherwise the image is laid out for 8 MB                           |
| `board_build.partitions = default_16MB.csv`   | partition table for 16 MB                                          |
| `board_build.arduino.memory_type = qio_opi`   | a **condition**, not a speed-up: without the octal variant the library will not bring PSRAM up |
| `-DBOARD_HAS_PSRAM`                           | the same thing from the code side                                  |

How to check you got it right: the log shows `psram found = yes`, `psram size = 8 MB`; `firmware.map` has
references from `esp32s3-libs/qio_opi/`.

⚠️ **The flash mode in the image header is DIO**, even though `board_build.flash_mode = qio` is set:
`builder/main.py` (`_get_board_flash_mode`) downgrades QIO→DIO for Arduino builds. This is not a
misconfiguration and should not be "fixed" silently: an image with QIO in the header will not build the way
the bootloader expects on this toolchain.

## Three build scripts

`extra_scripts = pre:fix_fs_include.py, pre:usb_product_string.py, post:sign_secure_boot.py`

**`fix_fs_include.py`** — puts `libraries/FS/src` on the include path. Without it the build dies on
`fatal error: FS.h: No such file or directory` inside the core's USB library (its `USBHostMSC.h` pulls
`FS.h`, and LDF does not add that path; `lib_deps = FS` does not help). It is a script rather than a line in
`build_flags` because on Windows PlatformIO "nodizes" the path in `-I...` and loses the drive letter; in
`CCFLAGS` the string goes out verbatim. The same line worked on Linux — hence "green on one machine, red on
the other".

**`usb_product_string.py`** — overrides the product string with `security_key-esp FIDO Key (ESP32-S3)`.
Without it the core takes the string from the manifest and the device claims "N8, no PSRAM".

**`sign_secure_boot.py`** — signs `bootloader.bin` and the application image right before flashing and
substitutes our second-stage bootloader. Details below.

## Flashing: two flags you must not lose

- **`upload_flags = --no-stub`** — with Secure Boot enabled, the ROM in Secure Download Mode does not support
  `flash_id` (`0x0a`) or `read_flash` (`0xe`); flashing this board does not go through with the stub.
- **Compression is off** (`-z` is cut out by the same script): `FLASH_MD5_SUM` (`0x10`) is part of a
  compressed transfer and the ROM fails on it. The platform bakes `-z` into the builder, and `upload_flags`
  land _before_ the subcommand, so it could not be removed from `platformio.ini`.

## Signing images (Secure Boot v2)

PlatformIO has no signing step, so the hash tail is attached at `upload` time: `AddPreAction` runs when the
images already exist but before `esptool`.

**On a fresh clone you do not have to do anything.** The key lives at
`key/secure_boot_signing_rsa3072.pem`, the directory is in `.gitignore`; if the file is missing the script
prints `flashing UNSIGNED images` and flashes a plain image. That is correct: on a new board Secure Boot is
off.

If you are enabling Secure Boot **on your own** board, the order is:

```bash
# 1. generate your own key and put it where the script expects it
openssl genrsa -out key/secure_boot_signing_rsa3072.pem 3072
# 2. build and flash the signed images
pio run -e esp32-s3-usbhid -t upload --upload-port COM8
# 3. only then burn the eFuse SECURE_BOOT_EN — see SECURITY.md
```

| variable               | effect                                                              |
| ---------------------- | ------------------------------------------------------------------- |
| `SB_NO_SIGN=1`         | flash unsigned (the only "deliberately unsigned" way)               |
| `SB_SIGN_KEY=<path>`   | a different key                                                     |
| `SB_ESPSECURE=<path>`  | a different `espsecure` (otherwise the repository's venv is looked for) |
| `SB_BOOTLOADER=none`   | flash the core's bootloader instead of ours                         |
| `SB_BOOTLOADER=<path>` | a different bootloader                                              |

What the script can do and why:

- "already signed" is detected from the first four bytes of the last sector — `e7 02 00 00`. A signed image
  contains no `ESPC` string, so searching for the word misses.
- A `.sbkey` with the key's SHA-256 is stored next to it. Signing with a different key while the live file
  is present is the one case where "carry on silently" would be wrong: the board rejects the image while the
  log calls the build green.
- The bootloader is size-checked: **`size + 4096 ≤ 0x8000`**, i.e. the ceiling is **28,672 B**, not the
  32,768 that `check_sizes.py` checks. A 32 KB file builds and then loops on the board with
  `Image length 36864 doesn't fit in partition length 32768`.

## Compile-time keys

One-off `-D` defines go through `PLATFORMIO_BUILD_FLAGS`, not a command-line flag:

```bash
PLATFORMIO_BUILD_FLAGS=-DU2F_DEBUG pio run -e esp32-s3-usbhid
```

| macro                           | what it turns on                                                    |
| ------------------------------- | ------------------------------------------------------------------- |
| `U2F_PRESENCE_GPIO=<n>`         | the presence pin (the env sets 10)                                  |
| `U2F_PRESENCE_ACTIVE_LOW`       | a button to GND instead of a sensor to VCC                          |
| `U2F_PRESENCE_ALWAYS`           | presence is always "there" — **debug only**, never in a release     |
| `U2F_CHANNEL_IDLE_MS=<n>`       | CTAPHID channel idle timeout                                        |
| `U2F_DEBUG`                     | verbose log                                                         |
| `U2F_CRED_PROBE` (+`_USER_LEN`) | a credential-storage probe                                          |
| `U2F_NVS_PROBE` (+`_CHURNS`)    | a "what is left in NVS after overwrite" probe                       |
| `U2F_EFUSE_PROBE`               | the firmware reads eFuse                                            |
| `U2F_DEVICE_SECRET_PROBE`       | prints the state of the chip secret                                 |

The probes are a way to check a path on the board **without hands**: a build with the flag does the work
itself, and a human is only needed to read the log.

## Traps

| symptom                                             | cause                                                                       |
| --------------------------------------------------- | --------------------------------------------------------------------------- |
| `FS.h: No such file or directory`                   | `fix_fs_include.py` was removed or did not run                              |
| `attestation_blob.h: No such file or directory`      | `bash doc/attestation/generate.sh` was not run in this checkout             |
| `-I<path>` with the drive letter eaten in the compile command | PlatformIO on Windows nodizes paths from `build_flags`; move them into a pre-script |
| `-O1` in `build_flags` changes nothing              | the optimization level is removed via `build_unflags`                       |
| `sh: set: Illegal option` in a test script          | Windows added CRLF; convert to LF                                           |
| it built, the board stays silent                    | wrong USB connector, [HARDWARE.md](HARDWARE.md)                             |
| flashed and does not boot                           | Secure Boot is on and the image is unsigned                                 |
