#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Yaroslav Sivakov
#
# Builds and runs the host tests for the U2FHID transport, the APDU layer and the U2F command
# layer (REGISTER / AUTHENTICATE).
#
# This is the only real behavioural check available for everything that is not USB: the framing,
# the channels, the timeouts, the ISO 7816-4 length encodings, the key-handle wrapping and the
# ECDSA signatures all run here against a scripted USB peer. The code under test is the same src/
# that gets flashed; only the two platform seams are implemented differently - the transport's
# (include/u2f_backend.h) in fake_backend.cpp and the persistent store's (src/keystore.h) in
# keystore_host.cpp.
#
# What this does NOT cover: TinyUSB, enumeration, the report descriptor reaching a host, the WS2812,
# real bus timing, and the attestation chain a relying party walks - the test certificate is
# self-signed and nothing here validates it.
#
# Three binaries are built:
#   aes_test                   - FIPS-197 / SP 800-38A known-answer tests for both AES sizes
#   hkdf_test                  - RFC 5869 known-answer tests for src/hkdf.cpp
#   credrandom_test            - property tests for src/credrandom.cpp (the §12.5 per-credential key)
#   u2f_host_test              - the shipping default (channel idle window 60 s)
#   u2f_host_test_idle3000     - the same suite with U2F_CHANNEL_IDLE_MS=3000, which asserts a
#                                different expiry point so the override cannot be silently
#                                ignored by the transport
#
# Sanitizers are on: the code under test copies bytes across 64-byte report boundaries by
# hand, which is exactly the kind of arithmetic ASan and UBSan catch.
#
# Usage: test/host/run_host_tests.sh

set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
project=$(cd -- "${here}/../.." && pwd)
out=${TMPDIR:-/tmp}/security_key-esp-host-tests
cxx=${CXX:-g++}
cc=${CC:-gcc}

if ! command -v "${cxx}" >/dev/null 2>&1; then
  echo "no C++ compiler found (${cxx}); set CXX to point at one" >&2
  exit 1
fi
if ! command -v "${cc}" >/dev/null 2>&1; then
  echo "no C compiler found (${cc}); micro-ecc is C. Set CC to point at one" >&2
  exit 1
fi

mkdir -p "${out}"

# micro-ecc is vendored in lib/micro-ecc, the same copy the firmware builds, and compiled with the
# same curve cuts as platformio.ini - a test that runs four extra curves is not testing the code
# that ships. Built once and linked into both binaries; the flags are identical for both.
uecc_cflags=(
  -std=gnu11
  -O1 -g
  -fsanitize=address,undefined -fno-omit-frame-pointer
  -I"${project}/lib/micro-ecc"
  -DuECC_SUPPORTS_secp160r1=0
  -DuECC_SUPPORTS_secp192r1=0
  -DuECC_SUPPORTS_secp224r1=0
  -DuECC_SUPPORTS_secp256k1=0
  -DuECC_SUPPORT_COMPRESSED_POINT=0
)
# -Wall but not -Werror here: this is upstream code we patch minimally (see lib/micro-ecc/
# PATCHES.md), and a warning added by a newer gcc must not turn into a red suite for a reason
# outside this project.
uecc_cflags+=(-Wall)

# U2F_PRESENCE_TIMEOUT_MS is the one shipping constant the suite shortens (10 s -> 1 s): a refused
# presence gate waits out the whole timeout, and in the second build's 3 s channel idle window that
# would expire the channel between two unrelated cases. Nothing branches on the value.
common=(
  -std=gnu++17
  -Wall -Wextra -Werror
  -O1 -g
  -fsanitize=address,undefined -fno-omit-frame-pointer
  -DU2F_PRESENCE_TIMEOUT_MS=1000
  -I"${project}/include"
  -I"${project}/src"
  -I"${project}/lib/micro-ecc"
  -I"${here}"
)

# The same translation units that get flashed, plus the fake side of the platform seams.
tested=(
  "${project}/src/u2f_transport.cpp"
  "${project}/src/u2f_apdu.cpp"
  "${project}/src/u2f_commands.cpp"
  "${project}/src/sha256.cpp"
  "${project}/src/hmac.cpp"
  "${project}/src/aes_block.cpp"
  "${project}/src/aes128.cpp"
  "${project}/src/aes256.cpp"
  "${project}/src/der.cpp"
  "${project}/src/keyhandle.cpp"
  "${project}/src/keys.cpp"
  "${project}/src/device_keys.cpp"
  "${project}/src/keystore_record.cpp"
  "${project}/src/counter.cpp"
  "${project}/src/credrandom.cpp"
  "${project}/src/hkdf.cpp"
  "${project}/src/entropy.cpp"
  "${project}/src/presence.cpp"
  "${project}/src/pin.cpp"
  "${project}/src/cbor.cpp"
  "${project}/src/ctap2.cpp"
  "${here}/fake_backend.cpp"
  "${here}/keystore_host.cpp"
  "${here}/device_secret_host.cpp"
)

echo "=== building micro-ecc with $("${cc}" --version | head -n 1)"
"${cc}" "${uecc_cflags[@]}" -c "${project}/lib/micro-ecc/uECC.c" -o "${out}/uECC.o"

echo "=== building with $("${cxx}" --version | head -n 1)"
"${cxx}" "${common[@]}" "${tested[@]}" "${here}/u2f_host_test.cpp" \
  "${out}/uECC.o" -o "${out}/u2f_host_test"
"${cxx}" "${common[@]}" -DU2F_CHANNEL_IDLE_MS=3000 "${tested[@]}" \
  "${here}/u2f_host_test.cpp" "${out}/uECC.o" -o "${out}/u2f_host_test_idle3000"

# The AES known-answer tests are a binary of their own: they need three source files and none of the
# platform seams, so a wrong S-box reports itself as a failed vector instead of as a broken
# transport somewhere upstream. HKDF is split out for the same reason - it needs sha256 and hmac and
# nothing that touches a channel.
"${cxx}" "${common[@]}" "${here}/aes_test.cpp" "${project}/src/aes_block.cpp" \
  "${project}/src/aes128.cpp" "${project}/src/aes256.cpp" -o "${out}/aes_test"

"${cxx}" "${common[@]}" "${here}/hkdf_test.cpp" "${project}/src/hkdf.cpp" \
  "${project}/src/hmac.cpp" "${project}/src/sha256.cpp" -o "${out}/hkdf_test"

"${cxx}" "${common[@]}" "${here}/credrandom_test.cpp" "${project}/src/credrandom.cpp" \
  "${project}/src/hkdf.cpp" "${project}/src/hmac.cpp" "${project}/src/sha256.cpp" \
  -o "${out}/credrandom_test"

status=0
for binary in aes_test hkdf_test credrandom_test u2f_host_test u2f_host_test_idle3000; do
  echo "=== running ${binary}"
  if ! "${out}/${binary}"; then
    status=1
  fi
done

exit "${status}"
