# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
# Signs bootloader.bin and the app image for Secure Boot v2 immediately before they are flashed.
#
# Why this exists at all: PlatformIO has no signing step. `pio run -t upload` flashes
# $BUILD_DIR/bootloader.bin at 0x0 and $BUILD_DIR/${PROGNAME}.bin at 0x10000 (the command is
# assembled from the board manifest's flash_images list), so the only way to make the ordinary
# upload path flash ordinary-looking files that the ROM will accept once SECURE_BOOT_EN is burned
# is to sign those two files in place, after the build and before the flash.
#
# Why the action hangs off the upload target and not off the script's own execution: a `post:`
# extra script is evaluated after the platform's build script has *defined* the targets, not after
# they have been built. Signing there would sign the previous build's output. AddPreAction("upload")
# runs when the images exist and before esptool is called, which is also the only moment at which
# "unsigned" is still a recoverable mistake.
#
# Why the key defaults to the project's own key/ directory: after SECURE_BOOT_EN is burned, an
# unsigned image simply does not boot, and "the build was green" says nothing about it. Signing by
# default makes the dangerous case the one that has to be asked for (SB_NO_SIGN=1) instead of the
# one that happens by forgetting. The directory is gitignored (projects/security_key-esp/.gitignore)
# - the private half in git history would be the key handed to everyone with a clone, and it cannot
# be rotated once SECURE_BOOT_DIGEST0 is burned.
#
# How "already signed" is recognised, measured 2026-11-19 rather than assumed: espsecure
# `sign_data --version 2` appends exactly one 4096-byte sector (firmware.bin 425984 -> 430080 B)
# whose first four bytes are e7 02 00 00 - the sector descriptor and the scheme version. The string
# "ESPC" is NOT present anywhere in the signed image, so a magic-word search would have missed it.
# Re-signing an already-signed image would stack a second signature block, hence the check.
#
# The .sbkey marker next to each image holds the SHA-256 of the key file that produced the
# signature. A different key with a still-valid signature on disk is the one case where silently
# continuing would be wrong: the board would reject the image for a reason the build log calls green.
#
# The same hook also swaps in the project's own second-stage bootloader (see _install_bootloader).
# It happens first, because signing bootloader.bin of the core - which does not verify the app -
# would produce a green build that protects less than the log claims.

import hashlib
import os
import shutil
import subprocess

Import("env")

SECTOR = 4096
SIG_SECTOR_MAGIC = b"\xe7\x02\x00\x00"
DEFAULT_KEY = os.path.join("key", "secure_boot_signing_rsa3072.pem")
DEFAULT_BOOTLOADER = os.path.join("bootloader", "build", "bootloader", "bootloader.bin")


def _keyfile():
    # SB_NO_SIGN is the deliberate escape; everything else signs when the key is there.
    if os.environ.get("SB_NO_SIGN"):
        return None
    explicit = os.environ.get("SB_SIGN_KEY")
    if explicit:
        return explicit
    candidate = os.path.join(env.Dir("#").abspath, DEFAULT_KEY)
    return candidate if os.path.isfile(candidate) else None


def _espsecure():
    candidates = []
    if os.environ.get("SB_ESPSECURE"):
        candidates.append(os.environ["SB_ESPSECURE"])
    # The venv lives at the repository root, two levels above this project.
    repo = os.path.dirname(os.path.dirname(env.Dir("#").abspath))
    candidates.append(os.path.join(repo, ".qwen", "espsecure-venv", "Scripts", "espsecure.exe"))
    candidates.append(os.path.join(repo, ".qwen", "espsecure-venv", "bin", "espsecure"))
    for path in candidates:
        if os.path.isfile(path):
            return path
    env.Exit(
        "secure boot: espsecure not found. Install it (esptool==4.5.1 in a venv) or set "
        "SB_ESPSECURE to its path; refusing to flash an unsigned image."
    )


def _is_signed(path):
    size = os.path.getsize(path)
    if size < SECTOR:
        return False
    with open(path, "rb") as handle:
        handle.seek(size - SECTOR)
        return handle.read(len(SIG_SECTOR_MAGIC)) == SIG_SECTOR_MAGIC


def _fingerprint(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _install_bootloader():
    """Replace the core's prebuilt bootloader with the one built in bootloader/.

    The core ships four prebuilt bootloaders and none of them contains the esp_secure_boot module
    (the project journal, 2026-11-19), so with SECURE_BOOT_EN burned they verify the bootloader and nothing
    else - an attacker-flashed app could still call ets_hmac_calculate_message. It is the second
    stage bootloader that verifies the app image, hence this substitution.

    Default-on when the file exists: after building a bootloader that *does* verify the app,
    silently flashing the core's non-verifying one again would be the quiet regression.
    SB_BOOTLOADER=none opts out, SB_BOOTLOADER=<path> picks another file.
    """
    setting = os.environ.get("SB_BOOTLOADER", "")
    if setting.lower() in ("none", "off"):
        print("secure boot: SB_BOOTLOADER=%s - flashing the bootloader built by the core" % setting)
        return
    if setting:
        source = setting
        if not os.path.isfile(source):
            env.Exit("secure boot: SB_BOOTLOADER points at nothing: %s" % source)
    else:
        source = os.path.join(env.Dir("#").abspath, DEFAULT_BOOTLOADER)
        if not os.path.isfile(source):
            return

    # A signed source would end up with two signature blocks after this hook signs the copy.
    if _is_signed(source):
        env.Exit("secure boot: %s is already signed; copy the unsigned build output instead"
                 % source)

    # The runtime limit is not the 0x8000 that check_sizes.py enforces. esp_image_format.c computes
    # the bootloader's footprint as ALIGN_UP(len, 4096) + sizeof(ets_secure_boot_signature_t), and
    # the signature sector is 4096 bytes, so a 32768-byte file passes the build and then loops on
    # the board with "Image length 36864 doesn't fit in partition length 32768" (measured
    # 2026-11-19). Refuse to flash that; the real ceiling is 28672.
    size = os.stat(source).st_size
    if size + SECTOR > 0x8000:
        env.Exit(
            "secure boot: %s is %d bytes - no room left for the 4096-byte signature sector before "
            "the partition table at 0x8000. The board would boot-loop. Rebuild with a smaller "
            "bootloader (see bootloader/sdkconfig.defaults, 'РАЗМЕР')." % (source, size)
        )

    target = env.subst(os.path.join("$BUILD_DIR", "bootloader.bin"))
    shutil.copyfile(source, target)
    marker = target + ".sbkey"
    if os.path.isfile(marker):
        os.remove(marker)
    stamp = os.stat(source)
    print("secure boot: bootloader replaced by %s (%d B, mtime %d)"
          % (source, stamp.st_size, stamp.st_mtime))


def sign_for_upload(target, source, env):
    # Before signing: the file signed below as bootloader.bin must be the one we built.
    _install_bootloader()

    keyfile = _keyfile()
    if keyfile is None:
        print("secure boot: no signing key in use - flashing UNSIGNED images")
        return

    if not os.path.isfile(keyfile):
        env.Exit("secure boot: SB_SIGN_KEY points at nothing: %s" % keyfile)

    espsecure = _espsecure()
    fingerprint = _fingerprint(keyfile)

    for path in (
        env.subst(os.path.join("$BUILD_DIR", "bootloader.bin")),
        env.subst(os.path.join("$BUILD_DIR", "${PROGNAME}.bin")),
    ):
        if not os.path.isfile(path):
            env.Exit("secure boot: %s is not built yet" % path)

        marker = path + ".sbkey"
        if _is_signed(path):
            if os.path.isfile(marker) and open(marker).read().strip() == fingerprint:
                print("secure boot: %s already signed with this key" % os.path.basename(path))
                continue
            env.Exit(
                "secure boot: %s is signed, but not with %s. Run `pio run -t clean` first - "
                "stacking a second signature block is legal and would hide which key the board "
                "is supposed to trust." % (os.path.basename(path), keyfile)
            )

        signed = path + ".signed.tmp"
        command = [espsecure, "sign_data", "--version", "2", "--keyfile", keyfile,
                   "--output", signed, path]
        if subprocess.call(command) != 0:
            if os.path.isfile(signed):
                os.remove(signed)
            env.Exit("secure boot: espsecure sign_data failed for %s" % path)

        os.replace(signed, path)
        with open(marker, "w") as handle:
            handle.write(fingerprint)
        print("secure boot: signed %s" % os.path.basename(path))


env.AddPreAction("upload", sign_for_upload)

# Compressed writes are the one thing the secured ROM will not do.
#
# Once SECURE_BOOT_EN is burned the ROM answers FLASH_MD5_SUM (0x10) with "This command is not
# supported in Secure Download Mode", and that command is only sent as part of a *compressed*
# transfer: measured 2026-11-20 on this board, esptool 5.4.0 writes 4 KiB into a spare partition
# cleanly and dies at 0x10 on the same bytes once -z is added. The platform's builder hardcodes
# "write-flash", "-z" (platforms/espressif32/builder/main.py:474), and ini `upload_flags` are
# prepended before the subcommand, so the matching `-u` has nowhere to go from platformio.ini.
#
# Dropping compression costs upload time and nothing else; leaving it in costs the ability to
# flash this board at all.
_upload_flags = env.get("UPLOADERFLAGS", [])
_stripped = [flag for flag in _upload_flags if flag not in ("-z", "--compress")]
if _stripped != _upload_flags:
    env.Replace(UPLOADERFLAGS=_stripped)
