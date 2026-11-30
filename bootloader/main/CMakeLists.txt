# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
# Приложение-заглушка. Нужно только потому, что idf.py строит загрузчик внутри проекта: без
# компонента main проект не конфигурируется. В плату этот код не попадает — берётся только
# build/bootloader/bootloader.bin.

idf_component_register(SRCS "app_main.c"
                       INCLUDE_DIRS ".")
