# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Build and exercise the same installed host libraries locally and in CI."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

FEATURES = {
    "enabled": (
        "ENABLE_EC=ON", "EC_ENABLE_KEYGEN=OFF", "ENABLE_SCP=ON", "SCP_ENABLE_01=OFF",
        "SCP_ENABLE_02=OFF", "SCP_ENABLE_03=ON", "SCP_ENABLE_11=ON", "ENABLE_TLV=ON",
        "TLV_ENCODE_PROFILES=iso7816",
        "AES_ENABLE_DYNAMIC=ON", "AES_SBOX_MODE=runtime-words",
    ),
    "disabled": (
        "ENABLE_EC=ON", "ENABLE_AES=OFF", "ENABLE_SHA256=OFF",
        "EC_ENABLE_KEYGEN=ON", "EC_ENABLE_USE=OFF",
    ),
    "card": (
        "ENABLE_AES=OFF", "ENABLE_TLV=ON", "TLV_ENABLE_BER=ON", "ENABLE_DER=ON",
        "ENABLE_RSA=ON", "ENABLE_SHA256=ON", "ENABLE_X509=ON", "ENABLE_X509_PATH=ON",
        "X509_NATIVE_OPERATIONS=message", "ENABLE_X509_REVOCATION=ON",
        "ENABLE_CMS=ON", "ENABLE_CMS_VALIDATION=ON", "ENABLE_FASCN=ON",
        "ENABLE_PIV_OIDS=ON", "ENABLE_PIV_CHUID=ON", "ENABLE_TWIC_UUID=ON",
        "PIV_CHUID_ENABLE_TWIC_SIGNED=ON",
        "ENABLE_PIV_CERTIFICATE_IDENTITY=ON", "ENABLE_TWIC_CERTIFICATE_IDENTITY=ON",
        "ENABLE_PIV_CARD_CERTIFICATE_VALIDATION=ON",
    ),
    "full": (
        "EC_ENABLE_POINT_OPS=ON",
        "ENABLE_PBKDF2=ON", "ENABLE_BLAKE2=ON", "ENABLE_CHACHA20=ON", "ENABLE_SALSA20=ON",
        "TARGET=full", "AES_SBOX_MODE=constant-time", "TLV_ENCODE_PROFILES=all-enabled",
        "AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256",
        "AES_CMAC_GENERATE_WIDTHS=128-192-256", "AES_CMAC_VERIFY_WIDTHS=128-192-256",
        "AES_SIV_SEAL_WIDTHS=128-192-256", "AES_SIV_OPEN_WIDTHS=128-192-256",
        "AES_KW_WRAP_WIDTHS=128-192-256", "AES_KW_UNWRAP_WIDTHS=128-192-256",
        "AES_KWP_WRAP_WIDTHS=128-192-256", "AES_KWP_UNWRAP_WIDTHS=128-192-256",
        "AES_GCM_SEAL_ONESHOT_WIDTHS=128-192-256", "AES_GCM_OPEN_WIDTHS=128-192-256",
        "AES_CCM_SEAL_WIDTHS=128-192-256", "AES_CCM_OPEN_WIDTHS=128-192-256",
        "AES_EAX_SEAL_WIDTHS=128-192-256", "AES_EAX_OPEN_WIDTHS=128-192-256",
    ),
}


def configured(build, options):
    """CMake's build step tracks source changes. Reconfigure for changed options."""
    cache = build / "CMakeCache.txt"
    if not cache.is_file() or not (build / "cmake_install.cmake").is_file():
        return False
    values = {}
    for line in cache.read_text(encoding="utf-8", errors="replace").splitlines():
        key, separator, value = line.partition("=")
        if separator and not key.startswith(("#", "//")):
            values[key.partition(":")[0]] = value
    if Path(values.get("CMAKE_HOME_DIRECTORY", build)).resolve() != Path.cwd().resolve():
        return False
    return all(values.get(key) == value for key, value in
               (option[2:].split("=", 1) for option in options))


def exercise(mode, directory, dotnet_output, full):
    build = directory / mode
    print(f"Checking installed {mode} ABI", flush=True)
    options = ["-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_COMPILE_WARNING_AS_ERROR=ON",
               "-DTINY_CRYPTO_BUILD_TESTS=OFF", "-DTINY_CRYPTO_BUILD_FFI=ON",
               *(f"-DTINY_CRYPTO_{feature}" for feature in FEATURES[mode])]
    if not configured(build, options):
        subprocess.run(["cmake", "-S", ".", "-B", build, *options], check=True)
    subprocess.run(["cmake", "--build", build, "--config", "Release"],
                   env={"CMAKE_BUILD_PARALLEL_LEVEL": "4", **os.environ}, check=True)
    # Reuse compiled objects, but keep obsolete installed files out of the test.
    with TemporaryDirectory(dir=build) as prefix:
        subprocess.run(["cmake", "--install", build, "--config", "Release", "--prefix",
                        Path(prefix).resolve()], check=True)
        command = [sys.executable, "tests/ffi/smoke.py", "--prefix", prefix, "--mode", mode]
        if mode == "full" and full:
            command.append("--vectors")
        if mode == "full" and dotnet_output:
            command.extend(["--dotnet-output", dotnet_output])
        subprocess.run(command, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, default=Path("build-ffi-matrix"))
    parser.add_argument("--dotnet-output", type=Path, help="stage the full-profile .NET artifact")
    parser.add_argument("--full", action="store_true", help="replay installed ABI vectors")
    args = parser.parse_args()
    for profile in FEATURES:
        exercise(profile, args.build_dir, args.dotnet_output, args.full)
