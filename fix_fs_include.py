# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
# Adds the Arduino core's FS/src to the include path of every compilation.
#
# Why this file exists at all: the USB library of core 3.3.12 includes FS.h from its own
# sources (USBHostMSC.h -> USBMSCFS.h:26) and LDF does not put FS/src on the include path of
# that library's compilation, so the build stops with "fatal error: FS.h: No such file or
# directory". lib_deps = FS does not fix it (Dependency Graph still shows only `|-- USB`).
#
# Why a script rather than a line in build_flags, measured 2026-11-16 on Windows:
#
#   * `-I${platformio.packages_dir}/...` in build_flags reaches the command line, but the
#     path is node-ised as if it were relative: the compiler got
#     `-I<platforms>\espressif32\builder\UsersYaroslav.platformiopackages\framework-...`
#     (drive letter and separators gone, glued to the builder directory). On Linux the same
#     line works, because the path starts with "/" and survives the same treatment - which is
#     why this was green on one machine and red on the other.
#   * `build_include_dirs = ...` resolves in `pio project config` and still does not appear
#     in the library's compile command at all, so it cannot be the fix either.
#
# CCFLAGS is the one place the string reaches the command line verbatim: it is not turned
# into include-path nodes, so no path rewriting happens. Forward slashes are forced because
# the Windows compiler accepts them and the string is passed through untouched.
#
# The path is derived from the platform, not written out, so it follows a different
# `platformio_core_dir` or a relocated installation.

Import("env")

from os.path import isdir

fs_include = env.PioPlatform().get_package_dir(
    "framework-arduinoespressif32").replace("\\", "/") + "/libraries/FS/src"

if not isdir(fs_include):
    # Loud rather than mysterious: without this directory the failure comes back as a
    # compiler error inside a framework library, where nobody looks for a project setting.
    print("WARNING: security_key-esp: FS include dir not found at " + fs_include)

env.Append(CCFLAGS=["-I" + fs_include])
