# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
# A minimal ESP-IDF project that exists for one artifact: bootloader.bin.
#
# Why it is needed: the prebuilt bootloader of the Arduino core does not verify the application -
# none of its four variants contains the esp_secure_boot module (the project journal, 2026-11-19). Per the
# document it is the second-stage bootloader that verifies the application signature, so without a
# bootloader of one's own, SECURE_BOOT_EN gives bootloader protection with the look of full
# protection.
#
# It is not signed by itself: CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES is off, the signature is
# applied by sign_secure_boot.py - one loop, one key, one place where the key is mentioned at all.
#
# Build (needs ESP-IDF v5.5.5 - the same version the core was built with; the board prints it
# itself in "sdk = v5.5.5"):
#
#   idf.py -C bootloader -B build -DIDF_TARGET=esp32s3 bootloader
#
# and then sign_secure_boot.py puts build/bootloader/bootloader.bin into the PlatformIO build.

cmake_minimum_required(VERSION 3.16)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(security_key_bootloader)
