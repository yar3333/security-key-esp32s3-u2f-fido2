# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
# Overrides the USB product string the host sees for this device.
#
# Why it needs overriding: core 3.3.12 takes the string from ARDUINO_BOARD
# (cores/esp32/USB.cpp:38, `#define USB_PRODUCT ARDUINO_BOARD` behind an #ifndef), and
# PlatformIO defines ARDUINO_BOARD from the `name` field of the board manifest. Our board is
# `esp32-s3-devkitc-1`, whose manifest name describes a different variant, so the device
# enumerated as "Espressif ESP32-S3-DevKitC-1-N8 (8 MB QD, No PSRAM)" while it is an N16R8 -
# and that wrong string is what the WebAuthN event log and any onlooker reads (the project journal).
#
# Why a script rather than a line in build_flags, measured 2026-11-17 on Windows:
#
#   build_flags = -DUSB_PRODUCT=\"security_key-esp FIDO Key (ESP32-S3)\"
#
# reaches the compiler cut at the first space:
#
#   -DUSB_PRODUCT=\"security_key-esp -DARDUINO_ARCH_ESP32 ...
#
# so the macro is defined as an unterminated string. Every other translation unit only warns
# ("missing terminating \" character") because none of them expands USB_PRODUCT; the build
# stops at USB.cpp:133, the one place that does. Quoting inside build_flags is parsed by
# PlatformIO's flag splitter, which does not keep the value together.
#
# CPPDEFINES with a (name, value) pair is not enough: SCons wraps the argument in quotes because
# of the spaces but leaves the inner ones bare, and the compiler then sees
#
#   "-DUSB_PRODUCT="security_key-esp FIDO Key (ESP32-S3)""
#
# which splits into a define plus three stray input files ("error: Key: linker input file not
# found"). The platform's own ARDUINO_BOARD line survives the same trip because its value carries
# backslash-escaped quotes, so this does the same and writes the escapes itself:
#
#   "-DARDUINO_BOARD=\"Espressif ESP32-S3-DevKitC-1-N8 (8 MB QD, No PSRAM)\""
#
# Checked by reading the compile line out of `pio run -e esp32-s3-usbhid -v`, then reading the
# string back from the device over USB - not by trusting any of the above.

Import("env")

env.Append(CCFLAGS=[r'-DUSB_PRODUCT=\"security_key-esp FIDO Key (ESP32-S3)\"'])
