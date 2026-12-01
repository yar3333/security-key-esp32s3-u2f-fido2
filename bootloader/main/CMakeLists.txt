# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
# A stub application. It is needed only because idf.py builds the bootloader from inside a project:
# without a main component the project does not configure. This code never reaches the board - only
# build/bootloader/bootloader.bin is taken.

idf_component_register(SRCS "app_main.c"
                       INCLUDE_DIRS ".")
