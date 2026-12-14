#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT

# Keep the broad source profile so each entry point tests linker removal.
flags=(-mcpu=cortex-m4 -mthumb)
cmake -S "$root" -B "$build" -DCMAKE_SYSTEM_NAME=Generic \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCMAKE_C_COMPILER=arm-none-eabi-gcc \
  -DCMAKE_BUILD_TYPE=MinSizeRel -DCMAKE_C_FLAGS="${flags[*]}" \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_RESOURCE_PROFILE=desktop \
  -DTINY_CRYPTO_BUILD_SPLIT_SECTIONS=ON -DTINY_CRYPTO_X509_NAME_UNICODE=OFF
cmake --build "$build" --target tiny-crypto-c --parallel 4

check_flash() {
  local entry=$1 budget=$2 image="$build/$1.elf" bytes
  arm-none-eabi-gcc "${flags[@]}" -nostartfiles -Wl,--gc-sections,-e,"$entry" \
    -o "$image" "$build/libtiny-crypto-c.a"
  # An absent entry point can link an empty image with only a warning.
  arm-none-eabi-nm "$image" | grep -E " T ${entry}$"
  bytes=$(arm-none-eabi-size "$image" | awk 'NR == 2 {print $1 + $2}')
  printf '%s uses %s of %s flash bytes\n' "$entry" "$bytes" "$budget"
  (( bytes > 0 && bytes <= budget ))
}

check_flash TC_SHA256_digest 3072
check_flash TC_X509_name_equal 12288
