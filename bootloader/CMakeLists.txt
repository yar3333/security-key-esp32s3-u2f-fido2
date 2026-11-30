# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
# Минимальный ESP-IDF-проект, существующий ради одного артефакта: bootloader.bin.
#
# Зачем он нужен: предсобранный загрузчик Arduino-ядра приложение не проверяет — модуля
# esp_secure_boot в нём нет ни в одном из четырёх вариантов (журнал проекта, 2026-11-19). По документу
# подпись приложения проверяет именно второй стадией загрузчик, поэтому без своего загрузчика
# SECURE_BOOT_EN даёт защиту загрузчика при внешности полной защиты.
#
# Сам он не подписывается: CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES снят, подпись накладывает
# sign_secure_boot.py — один контур, один ключ, одна точка, где ключ вообще упоминается.
#
# Сборка (нужен ESP-IDF v5.5.5 — та же версия, на которой собрано ядро; плата сама её печатает в
# "sdk = v5.5.5"):
#
#   idf.py -C bootloader -B build -DIDF_TARGET=esp32s3 bootloader
#
# и дальше sign_secure_boot.py подкладывает build/bootloader/bootloader.bin в сборку PlatformIO.

cmake_minimum_required(VERSION 3.16)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(security_key_bootloader)
