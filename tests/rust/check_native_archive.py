# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify generated Rust declarations against native archives and selected operations."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from tempfile import TemporaryDirectory


def archive_symbols(features, profile=None):
    environment = dict(os.environ)
    if profile is not None:
        environment["TINY_CRYPTO_CONFIG"] = str(profile)
    messages = subprocess.check_output(
        ["cargo", "build", "--offline", "--locked", "-p", "tiny-crypto-rust",
         "--features", features,
         "--message-format=json"],
        env=environment,
        text=True,
    )
    return archive_symbols_from_messages(map(json.loads, messages.splitlines()))


def configured_archive_symbols(selectors, features=""):
    with TemporaryDirectory(prefix="tc-des-tdea-archive-") as directory:
        profile = Path(directory) / "crypto.toml"
        profile.write_text(f"schema = 1\nselect = {json.dumps(selectors.split(','))}\n")
        return archive_symbols(features, profile=profile)


def tested_archive_symbols(features, test, *test_args, profile=None, vector_root=None):
    environment = dict(os.environ)
    if profile is not None:
        environment["TINY_CRYPTO_CONFIG"] = str(profile)
    if vector_root is not None:
        environment["TINY_CRYPTO_VECTOR_ROOT"] = str(vector_root)
    result = subprocess.run(
        ["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--features", features,
         "--test", test, "--message-format=json-render-diagnostics", *test_args],
        cwd=Path(__file__).resolve().parents[2], env=environment, stdout=subprocess.PIPE, text=True,
    )
    messages = []
    for line in result.stdout.splitlines():
        if line.startswith('{"reason":'):
            messages.append(json.loads(line))
        else:
            print(line)
    result.check_returncode()
    return archive_symbols_from_messages(messages)


def archive_symbols_from_messages(messages):
    native_builds = [
        item for item in messages
        if item["reason"] == "build-script-executed" and "tiny-crypto-c-sys" in item["package_id"]
    ]
    (native,) = native_builds
    out = Path(native["out_dir"])
    archive = out / "lib/libtiny-crypto-c.a"
    flags = ["-gU"] if sys.platform == "darwin" else ["-g", "--defined-only"]
    symbols = subprocess.check_output(["nm", *flags, archive], text=True)
    defined = {
        words[-1].removeprefix("_") for words in map(str.split, symbols.splitlines())
        if len(words) >= 3 and words[-2] == "T"
    }
    # Compare the actual pair produced by this build. An allowlist alone
    # cannot tell whether a selected C header reached bindgen.
    # Minimal Rust toolchains leave bindgen's space before the opening parenthesis.
    declared = set(re.findall(r"\bpub\s+fn\s+(TC_\w+)\s*\(", (out / "bindings.rs").read_text()))
    assert_symbols(f"{out} Rust sys declarations", declared, public_symbols(defined))
    return defined


def public_symbols(symbols):
    return {name for name in symbols if name.startswith("TC_")}


def assert_symbols(features, actual, expected):
    if actual != expected:
        raise SystemExit(f"{features}: extra {actual - expected}, missing {expected - actual}")


def check_digest_archives():
    digests = ("md5", "sha1", "sha224", "sha256", "sha384", "sha512")
    registry = Path(__file__).resolve().parents[2] / "bindings/rust/sys/capabilities.toml"
    capabilities = tomllib.loads(registry.read_text())["capabilities"]
    support = {"TC_ct_equal", "TC_secure_zero"}
    suffixes = {
        "oneshot": ("digest",),
        "stream": ("init", "update", "final", "ctx_clear"),
    }
    for digest in digests:
        assert set(capabilities[digest]["includes"]) == {f"{digest}-{mode}" for mode in suffixes}

    with TemporaryDirectory(prefix="tc-digest-archive-") as directory:
        profile = Path(directory) / "profile.toml"
        modes = tuple(suffixes)
        for offset in range(len(modes)):
            operations = {
                digest: modes[(index + offset) % len(modes)]
                for index, digest in enumerate(digests)
            }
            selected = [f"{digest}-{mode}" for digest, mode in operations.items()]
            profile.write_text(f"schema = 1\nselect = {json.dumps(selected)}\n")
            symbols = tested_archive_symbols("", "known_answers", profile=profile)
            expected = {
                f"TC_{digest.upper()}_{name}"
                for digest, mode in operations.items() for name in suffixes[mode]
            }
            assert_symbols(selected, public_symbols(symbols), expected | support)
            subprocess.run(["cargo", "test", "--locked", "-p", "tiny-crypto-rust", "--doc"],
                           env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)}, check=True)

        selected = ["sha256-stream"]
        profile.write_text(f"schema = 1\nselect = {json.dumps(selected)}\n")
        symbols = archive_symbols("", profile)
        assert "tc_hash_core_digest" not in symbols, selected
        assert_symbols(selected, public_symbols(symbols),
                       support | {f"TC_SHA256_{suffix}" for suffix in suffixes["stream"]})

        profile.write_text('schema = 1\nallow = ["sha256-oneshot"]\n')
        denied = subprocess.run(["cargo", "check", "--locked", "-p", "tiny-crypto-rust",
                                 "--features", "sha256"],
                                env={**os.environ, "TINY_CRYPTO_CONFIG": str(profile)},
                                capture_output=True, text=True)
        assert denied.returncode and 'outside manifest allowlist: ["sha256-stream"]' in denied.stderr


def check_hmac_generation_archives():
    hashes = ("sha1", "sha224", "sha256", "sha384", "sha512")
    registry = Path(__file__).resolve().parents[2] / "bindings/rust/sys/capabilities.toml"
    capabilities = tomllib.loads(registry.read_text())["capabilities"]
    suffixes = {
        "oneshot": ("digest", "digest_short_tag"),
        "stream": ("init", "update", "final", "ctx_clear"),
    }
    for digest in hashes:
        alias = f"hmac-{digest}-generate"
        expected = {f"{alias}-{mode}" for mode in suffixes}
        assert set(capabilities[alias].get("includes", [])) == expected, alias

    with TemporaryDirectory(prefix="tc-hmac-archive-") as directory:
        profile = Path(directory) / "profile.toml"
        modes = tuple(suffixes)
        for offset in range(len(modes)):
            operations = {
                digest: modes[(index + offset) % len(modes)]
                for index, digest in enumerate(hashes)
            }
            selected = [f"hmac-{digest}-generate-{mode}" for digest, mode in operations.items()]
            profile.write_text(f"schema = 1\nselect = {json.dumps(selected)}\n")
            symbols = tested_archive_symbols("", "known_answers", "hmac_", profile=profile)
            expected = {
                f"TC_HMAC_{digest.upper()}_{name}"
                for digest, mode in operations.items() for name in suffixes[mode]
            }
            assert_symbols(selected, public_symbols(symbols),
                           expected | {"TC_ct_equal", "TC_secure_zero"})

        selected = ["hmac-sha256-generate-stream"]
        profile.write_text(f"schema = 1\nselect = {json.dumps(selected)}\n")
        symbols = archive_symbols("", profile)
        assert not {"tc_hmac_core_digest", "tc_hmac_core_verify"} & symbols, selected


def check_kmac_generation_archives():
    registry = Path(__file__).resolve().parents[2] / "bindings/rust/sys/capabilities.toml"
    capabilities = tomllib.loads(registry.read_text())["capabilities"]
    operations = {
        "oneshot": {"digest", "digest_short_tag"},
        "stream": {"init", "update", "ctx_clear", "final", "final_short_tag"},
    }
    generate = "kmac256-generate"
    leaves = {f"{generate}-{mode}" for mode in operations}
    assert set(capabilities[generate].get("includes", [])) == leaves, generate

    common = {"TC_ct_equal", "TC_secure_zero"}
    with TemporaryDirectory(prefix="tc-kmac-archive-") as directory:
        profile = Path(directory) / "profile.toml"
        for mode, entries in operations.items():
            selector = f"{generate}-{mode}"
            profile.write_text(f'schema = 1\nselect = ["{selector}"]\nallow = ["{selector}"]\n')
            symbols = tested_archive_symbols("", "known_answers", "kmac256_fixed_output", profile=profile)
            assert_symbols(selector, public_symbols(symbols),
                           {f"TC_KMAC256_{entry}" for entry in entries} | common)

    for feature, entries in [
        (generate, operations["oneshot"] | operations["stream"]),
        ("kmac256-verify", {"verify", "verify_short_tag"}),
    ]:
        symbols = archive_symbols(feature)
        assert_symbols(feature, public_symbols(symbols),
                       {f"TC_KMAC256_{entry}" for entry in entries} | common)


def check_des_mac_generation_archives():
    registry = Path(__file__).resolve().parents[2] / "bindings/rust/sys/capabilities.toml"
    capabilities = tomllib.loads(registry.read_text())["capabilities"]
    for name in ("des-cmac", "tdea2-cmac", "tdea3-cmac", *(
        f"iso9797-{algorithm}-{width}-{padding}"
        for algorithm in ("alg1", "alg3")
        for width in ("tdea2", "tdea3")
        for padding in ("aligned", "method1", "method2")
    )):
        generate = f"{name}-generate"
        assert set(capabilities[generate].get("includes", [])) == {
            f"{generate}-oneshot", f"{generate}-stream",
        }, generate


    common = {"TC_ct_equal", "TC_secure_zero"}
    with TemporaryDirectory(prefix="tc-des-mac-archive-") as directory:
        profile = Path(directory) / "profile.toml"
        for family, selector, prefix, operations in [
            ("des_cmac", "des-cmac", "TC_DES_CMAC", {
                "oneshot": {"", "_short_tag"},
                "stream": {"_init", "_set_iv", "_update", "_ctx_clear", "_final"},
            }),
            ("iso9797_alg3_tdea2_method2", "iso9797-alg3-tdea2-method2", "TC_DES_ISO9797", {
                "oneshot": {"_MAC", "_MAC_short_tag"},
                "stream": {"_init", "_update", "_ctx_clear", "_final"},
            }),
        ]:
            for mode, entries in operations.items():
                selected = f"{selector}-generate-{mode}"
                profile.write_text(f'schema = 1\nselect = ["{selected}"]\nallow = ["{selected}"]\n')
                symbols = tested_archive_symbols(
                    "", "known_answers", f"{family}_generate_{mode}", "--", "--exact",
                    profile=profile,
                )
                assert_symbols(selected, public_symbols(symbols),
                               {f"{prefix}{entry}" for entry in entries} | common)


RSA_SUPPORT = {"TC_ct_equal", "TC_secure_zero", "TC_RSA_modulus_supported", "TC_RSA_workspace_words"}
RSA_PSS_VERIFY = {
    "TC_RSA_encode_pss_work", "TC_RSA_public_work", "TC_RSA_verify_pss_work", "TC_RSA_verify_pss_digest",
}


def check_rsa_keygen_archives():
    keygen_exports = RSA_SUPPORT | {
        "TC_RSA_keygen_init", "TC_RSA_keygen_step", "TC_RSA_keygen_step_work", "TC_RSA_keygen_clear",
    }
    generation = {"tc_mp_miller_rabin_prepare", "tc_rsa_factors_far_apart"}
    verification = {"tc_rsa_public_operation", "tc_rsa_pss_check"}
    unrelated = {
        "tc_rsa_private_operation_magnitude", "tc_rsa_crt_private_operation", "tc_rsa_pss_encode",
        "tc_rsa_oaep_encode", "tc_rsa_oaep_decode",
    }
    with TemporaryDirectory(prefix="tc-rsa-keygen-archive-") as directory:
        profile = Path(directory) / "profile.toml"
        for keygen_width, verify_width in [(1024, 4096), (2048, 1024), (3072, 2048), (4096, 3072)]:
            keygen = f"rsa{keygen_width}-keygen"
            verify = f"rsa{verify_width}-pss-verify-sha256-mgf1-sha256"
            for selected, exports, expected in [
                ([keygen], keygen_exports, generation),
                ([keygen, verify], keygen_exports | RSA_PSS_VERIFY, generation | verification),
            ]:
                print(", ".join(selected), flush=True)
                profile.write_text(f"schema = 1\nselect = {json.dumps(selected)}\n")
                symbols = tested_archive_symbols("", "rsa_keygen", "modulus_selection", profile=profile)
                assert_symbols(selected, public_symbols(symbols), exports)
                assert_symbols(selected, symbols & (generation | verification | unrelated), expected)


APDU_CHANNEL = {
    "TC_APDU_channel_init", "TC_APDU_channel_init_manual", "TC_APDU_channel_clear",
    "TC_APDU_channel_restrict", "TC_APDU_channel_exchanges_left", "TC_APDU_exchange_begin",
    "TC_APDU_exchange_resume", "TC_APDU_exchange_abort", "TC_APDU_transceive",
    "TC_APDU_transceive_proprietary",
}


def check_apdu_archives():
    with TemporaryDirectory(prefix="tc-apdu-archive-") as directory:
        profile = Path(directory) / "tiny-crypto.toml"
        for mode, entries in [
            ("command", {"TC_APDU_command_size", "TC_APDU_command_encode",
                         "TC_APDU_proprietary_command_encode"}),
            ("response", {"TC_APDU_response_read"}),
            ("status", {"TC_APDU_status_classify"}),
            ("channel", APDU_CHANNEL),
        ]:
            selector = f"apdu-{mode}"
            profile.write_text(f'schema = 1\nselect = ["{selector}"]\n')
            assert_symbols(selector, public_symbols(archive_symbols("", profile)),
                           entries | {"TC_ct_equal", "TC_secure_zero"})


def check_rsa_operation_archives():
    features = "rsa2048-raw-public"
    symbols = archive_symbols(features)
    assert_symbols(features, public_symbols(symbols),
                   RSA_SUPPORT | {"TC_RSA_public_work", "TC_RSA_raw_public"})
    private_arithmetic = {
        "tc_mp_power_padded", "tc_mp_power_window", "tc_mp_inverse",
        "tc_mp_gcd", "tc_mp_miller_rabin_prepare", "tc_rsa_factors_far_apart",
    }
    if private_arithmetic & symbols:
        raise SystemExit(f"{features}: archive contains {private_arithmetic & symbols}")

    features = "rsa2048-raw-private"
    symbols = archive_symbols(features)
    assert_symbols(features, public_symbols(symbols),
                   RSA_SUPPORT | {"TC_RSA_private_work", "TC_RSA_raw_private"})
    for omitted in ("tc_rsa_crt_private_operation", "tc_rsa_crt_derive", "tc_mp_miller_rabin_prepare",
                    "tc_mp_divide_words", "tc_rsa_pss_encode"):
        assert omitted not in symbols, (features, omitted)

    for mode, exports in [
        ("derive-crt", {"TC_RSA_derive_crt"}),
        ("validate-crt", {"TC_RSA_validate_crt"}),
        ("validate-key", {"TC_RSA_validation_work", "TC_RSA_validate_private_key", "TC_RSA_exponent_in_fips_range"}),
    ]:
        features = f"rsa2048-{mode}"
        symbols = archive_symbols(features)
        assert_symbols(features, public_symbols(symbols), RSA_SUPPORT | exports)
        if mode != "validate-key":
            assert "tc_mp_miller_rabin_prepare" not in symbols, features
        if mode == "validate-crt":
            assert "tc_mp_inverse" not in symbols, features

    # A static archive retains all selected entry points, including component
    # work queries that the linker can discard from a particular application.
    prepared = {"TC_RSA_prepare_public_key", "TC_RSA_prepared_public_key_clear",
                "TC_RSA_prepared_public_work"}
    for padding, scheme, digest in [
        ("pkcs1v15", "v15", "sha256"),
        ("pss", "pss", "sha256-mgf1-sha256"),
    ]:
        common = RSA_SUPPORT | {f"TC_RSA_encode_{scheme}_work"}
        features = f"rsa2048-{padding}-encode-{digest}"
        symbols = archive_symbols(features)
        assert_symbols(features, public_symbols(symbols), common | {f"TC_RSA_encode_{scheme}_digest"})
        if any(symbol.startswith("tc_mp_") for symbol in symbols):
            raise SystemExit(f"{features}: archive contains multiprecision arithmetic")
        assert "tc_rsa_pss_check" not in symbols, features

        for mode, entry in [
            ("verify", {f"TC_RSA_verify_{scheme}_work", f"TC_RSA_verify_{scheme}_digest"}),
            ("verify-prepared", prepared | {
                f"TC_RSA_verify_{scheme}_prepared_work", f"TC_RSA_verify_{scheme}_prepared",
            }),
        ]:
            features = f"rsa2048-{padding}-{mode}-{digest}"
            symbols = archive_symbols(features)
            assert_symbols(features, public_symbols(symbols), common | {"TC_RSA_public_work"} | entry)
            forbidden = private_arithmetic | {"tc_rsa_pss_encode"}
            if forbidden & symbols:
                raise SystemExit(f"{features}: archive contains {forbidden & symbols}")

        for mode, present, absent in [
            ("sign", "tc_rsa_private_operation_magnitude", "tc_rsa_crt_private_operation"),
            ("sign-crt", "tc_rsa_crt_private_operation", "tc_rsa_private_operation_magnitude"),
        ]:
            features = f"rsa2048-{padding}-{mode}-{digest}"
            symbols = archive_symbols(features)
            assert_symbols(features, public_symbols(symbols), common | {
                "TC_RSA_private_work", f"TC_RSA_sign_{scheme}_work", f"TC_RSA_sign_{scheme}_digest",
            })
            assert present in symbols and absent not in symbols, (features, present, absent)
            assert "tc_rsa_pss_check" not in symbols, features
            if scheme == "v15":
                assert "tc_rsa_pss_encode" not in symbols, features

    for mode, operation in [("encrypt", set()), ("decrypt", {"tc_rsa_private_operation_magnitude"}),
                            ("decrypt-crt", {"tc_rsa_crt_private_operation"})]:
        features = f"rsa2048-oaep-{mode}-sha256-mgf1-sha256"
        symbols = archive_symbols(features)
        common = RSA_SUPPORT | {"TC_RSA_oaep_work"}
        if mode == "encrypt":
            assert_symbols(features, public_symbols(symbols),
                           common | {"TC_RSA_public_work", "TC_RSA_encrypt_oaep_work", "TC_RSA_encrypt_oaep"})
            assert {"tc_rsa_oaep_encode", "tc_rsa_public_operation"} <= symbols, features
            assert not (private_arithmetic | {"tc_rsa_oaep_decode"}) & symbols, features
        else:
            assert_symbols(features, public_symbols(symbols),
                           common | {"TC_RSA_private_work", "TC_RSA_decrypt_oaep_work", "TC_RSA_decrypt_oaep"})
            private_modes = {"tc_rsa_private_operation_magnitude", "tc_rsa_crt_private_operation"}
            assert private_modes & symbols == operation, features
            assert "tc_rsa_oaep_decode" in symbols and "tc_rsa_oaep_encode" not in symbols, features
        assert {"tc_rsa_pss_encode", "tc_rsa_pss_check"}.isdisjoint(symbols), features


def check_raw_archives():
    inventory = Path(__file__).resolve().parents[1] / "bindings/public-api.txt"
    public = {line.split()[0] for line in inventory.read_text().splitlines()
              if line.startswith("TC_") and not line.startswith("TC_FFI_")}
    # Runtime tables bring in the conditional TC_AES_init_sbox entry point.
    with TemporaryDirectory(prefix="tc-sys-exports-") as directory:
        profile = Path(directory) / "crypto.toml"
        profile.write_text('schema = 1\n[tuning]\naes_sbox = "runtime"\n')
        assert_symbols("full runtime", public_symbols(archive_symbols("full", profile)), public)

    support = {"TC_secure_zero", "TC_ct_equal"}
    setup = {"TC_AES_init", "TC_AES_ctx_clear", "TC_AES_key_init", "TC_AES_key_ctx_clear"}
    for family in ("AES", "DES"):
        selector = f"raw-{family.lower()}-modes"
        modes = {name for name in public if re.fullmatch(
            rf"TC_{family}_(init|ctx_clear|set_iv|(ECB|CBC|CFB1|CFB8|CFB64)_(encrypt|decrypt)"
            r"(_inverse)?|(CTR|OFB)_crypt)", name)}
        expected = support | modes
        if family == "AES":
            expected |= setup
        assert_symbols(selector, public_symbols(configured_archive_symbols(selector)), expected)

    # Safe CBC streams use separate key and IV storage. Keep the public C
    # context operations out of archives selected through those adapters.
    narrow = "aes128-cbc-encrypt,des-cbc-decrypt"
    assert_symbols(narrow, public_symbols(configured_archive_symbols(narrow)), support | setup)
    print(f"Checked {len(public)} raw operations, two context builds and narrow CBC")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--family", choices=["apdu", "rsa", "raw"], help="check only this selector family")
    args = parser.parse_args()
    if args.family == "rsa":
        check_rsa_keygen_archives()
        check_rsa_operation_archives()
        return
    if args.family != "apdu":
        check_raw_archives()
        if args.family == "raw":
            return
    check_apdu_archives()
    if args.family == "apdu":
        return

    features = "gzip-decode"
    symbols = archive_symbols(features)
    assert_symbols(features, public_symbols(symbols),
                   {"TC_ct_equal", "TC_secure_zero", "TC_GZIP_decode"})

    drbg = {
        "TC_ct_equal", "TC_secure_zero", "TC_DRBG_instantiate", "TC_DRBG_reseed",
        "TC_DRBG_generate", "TC_DRBG_uninstantiate", "TC_DRBG_random", "TC_DRBG_random_source",
    }
    for mechanism in ("hash", "hmac"):
        features = f"drbg-{mechanism}-sha256"
        assert_symbols(features, public_symbols(archive_symbols(features)), drbg)

    aes = {"TC_AES_ctx_clear", "TC_AES_init", "TC_AES_key_ctx_clear", "TC_AES_key_init"}
    for mode in ("df", "no-df"):
        features = f"drbg-ctr-aes128-{mode}"
        symbols = archive_symbols(features)
        assert_symbols(features, public_symbols(symbols), drbg | aes)
        forbidden = {"tc_aes_inverse_rounds"}
        if mode == "no-df":
            forbidden.update(("tc_mac_cbc_block", "tc_mac_cbc_update", "tc_mac_cbc_pad"))
        if forbidden & symbols:
            raise SystemExit(f"{features}: archive contains {forbidden & symbols}")

    check_rsa_keygen_archives()
    check_rsa_operation_archives()

    features = "p256-ecdsa-rfc6979-sha256,p384-ecdsa-rfc6979-sha384"
    assert_symbols(
        features,
        public_symbols(archive_symbols(features)),
        {
            "TC_ct_equal", "TC_secure_zero", "TC_EC_coordinate_bytes",
            "TC_EC_operation_work", "TC_ECDSA_sign_digest",
        },
    )
    features = "aes256-gcm-open"
    support = {
        "TC_ct_equal", "TC_secure_zero", "TC_AES_ctx_clear", "TC_AES_init",
        "TC_AES_key_ctx_clear", "TC_AES_key_init",
    }
    assert_symbols(
        features,
        public_symbols(archive_symbols(features)) - support,
        {"TC_AES_GCM_decrypt", "TC_AES_GCM_decrypt_short_tag"},
    )
    for features, operation in [
        ("aes192-ccm-seal", "encrypt"),
        ("aes256-ccm-open", "decrypt"),
    ]:
        entry = f"TC_AES_CCM_{operation}"
        assert_symbols(
            features,
            public_symbols(archive_symbols(features)) - support,
            {entry, f"{entry}_short_tag"},
        )
    for features, exports in [
        ("aes128-eax-seal", {"TC_AES_EAX_encrypt", "TC_AES_EAX_encrypt_short_tag"}),
        ("aes256-eax-open", {"TC_AES_EAX_decrypt", "TC_AES_EAX_decrypt_short_tag"}),
        ("aes192-eax-prime-seal", {"TC_AES_EAX_PRIME_encrypt"}),
        ("aes128-eax-prime-open", {"TC_AES_EAX_PRIME_decrypt"}),
        ("aes192-siv-seal", {"TC_AES_SIV_encrypt"}),
        ("aes256-siv-open", {"TC_AES_SIV_decrypt"}),
        ("aes128-siv-seal,aes256-siv-open", {"TC_AES_SIV_encrypt", "TC_AES_SIV_decrypt"}),
    ]:
        assert_symbols(features, public_symbols(archive_symbols(features)) - support, exports)
    for features, exports, missing in [
        ("aes128-kw-wrap", {"TC_AES_KW_wrap"}, "tc_aes_inverse_rounds"),
        ("aes256-kwp-unwrap", {"TC_AES_KWP_unwrap"}, "tc_aes_cipher_rounds"),
        ("aes128-kw-wrap,aes256-kwp-unwrap", {"TC_AES_KW_wrap", "TC_AES_KWP_unwrap"}, None),
    ]:
        symbols = archive_symbols(features)
        assert_symbols(features, public_symbols(symbols) - support, exports)
        if missing in symbols:
            raise SystemExit(f"{features}: archive contains unselected cipher {missing}")
    features = "aes256-cmac-verify"
    assert_symbols(
        features,
        public_symbols(archive_symbols(features)) - support,
        {"TC_AES_CMAC_verify", "TC_AES_CMAC_verify_short_tag"},
    )
    for algorithm in ("des", "tdea2", "tdea3"):
        for direction in ("generate", "verify"):
            features = f"{algorithm}-cmac-{direction}"
            if direction == "generate":
                exports = {"TC_DES_CMAC"} | {
                    f"TC_DES_CMAC_{suffix}"
                    for suffix in ("short_tag", "init", "set_iv", "update", "final", "ctx_clear")
                }
            else:
                exports = {"TC_DES_CMAC_verify", "TC_DES_CMAC_verify_short_tag"}
            assert_symbols(features, public_symbols(archive_symbols(features)),
                           exports | {"TC_ct_equal", "TC_secure_zero"})
    for features, exports in [
        ("hmac-sha384-verify", {"TC_HMAC_SHA384_verify", "TC_HMAC_SHA384_verify_short_tag"}),
        (
            "hmac-sha256-generate",
            {"TC_HMAC_SHA256_" + suffix for suffix in ("init", "update", "final", "ctx_clear",
                                                      "digest", "digest_short_tag")},
        ),
    ]:
        symbols = archive_symbols(features)
        assert_symbols(
            features, public_symbols(symbols),
            exports | {"TC_ct_equal", "TC_secure_zero"},
        )
        excluded = {"tc_hmac_core_parts", "tc_hmac_core_save", "tc_hmac_core_restore",
                    "tc_hmac_core_resume_parts"}
        excluded.add(
            "tc_hmac_core_digest" if features.endswith("-verify") else "tc_hmac_core_verify"
        )
        if extra := symbols & excluded:
            raise SystemExit(f"{features}: archive contains unselected HMAC operations {extra}")
    check_digest_archives()
    check_hmac_generation_archives()
    iso9797_generate = {
        f"TC_DES_ISO9797_{suffix}"
        for suffix in ("init", "update", "final", "ctx_clear", "MAC", "MAC_short_tag")
    }
    iso9797_verify = {"TC_DES_ISO9797_verify", "TC_DES_ISO9797_verify_short_tag"}
    for features, operations in [
        ("iso9797-alg3-tdea2-method2-generate", iso9797_generate),
        ("iso9797-alg1-tdea3-aligned-verify", iso9797_verify),
        ("iso9797-alg3-tdea2-method2-generate,iso9797-alg3-tdea2-method1-verify,"
         "iso9797-alg1-tdea3-aligned-verify", iso9797_generate | iso9797_verify),
    ]:
        symbols = configured_archive_symbols(features)
        assert_symbols(features, public_symbols(symbols),
                       operations | {"TC_ct_equal", "TC_secure_zero"})
        if "tc_aes_cipher_rounds" in symbols or "tc_des_decrypt_scheduled" in symbols:
            raise SystemExit(f"{features}: archive contains an unselected cipher")
    check_kmac_generation_archives()
    check_des_mac_generation_archives()
    for features, exports, omitted in [
        ("hkdf-sha1-extract", {"TC_HKDF_SHA1_extract"}, "tc_hmac_core_resume_parts"),
        ("hkdf-sha384-expand", {"TC_HKDF_SHA384_expand"}, "tc_hmac_core_parts"),
        ("hkdf-sha256-derive", {"TC_HKDF_SHA256_derive"}, None),
        ("hkdf-sha1-extract,hkdf-sha384-expand,hkdf-sha256-derive",
         {"TC_HKDF_SHA1_extract", "TC_HKDF_SHA384_expand", "TC_HKDF_SHA256_derive"}, None),
    ]:
        symbols = archive_symbols(features)
        assert_symbols(
            features, public_symbols(symbols), exports | {"TC_ct_equal", "TC_secure_zero"},
        )
        if omitted in symbols:
            raise SystemExit(f"{features}: archive contains unselected HMAC operation {omitted}")
    for features, operations in [
        ("kbkdf-fixed-input", {"TC_KBKDF_fixed_input"}),
        ("kbkdf-hmac-sha1-counter", {"TC_KBKDF_HMAC_SHA1_counter"}),
        ("kbkdf-hmac-sha224-feedback", {"TC_KBKDF_HMAC_SHA224_feedback"}),
        ("kbkdf-hmac-sha512-pipeline", {"TC_KBKDF_HMAC_SHA512_pipeline"}),
        ("kbkdf-hmac-sha256-counter,kbkdf-hmac-sha384-pipeline",
         {"TC_KBKDF_HMAC_SHA256_counter", "TC_KBKDF_HMAC_SHA384_pipeline"}),
    ]:
        symbols = archive_symbols(features)
        assert_symbols(features, public_symbols(symbols),
                       operations | {"TC_ct_equal", "TC_secure_zero"})
        unused_hmac = symbols & {"tc_hmac_core_digest", "tc_hmac_core_verify",
                                 "tc_hmac_core_parts", "tc_hmac_core_resume_parts"}
        if unused_hmac:
            raise SystemExit(f"{features}: archive contains unselected HMAC helpers {unused_hmac}")
    for features, config, operations, base, excluded in [
        ("kbkdf-cmac-aes256-pipeline", "", {"TC_KBKDF_AES_CMAC_pipeline"}, support,
         {"tc_aes_inverse_rounds", "tc_des_cipher_block"}),
        ("", "kbkdf-cmac-des-counter", {"TC_KBKDF_DES_CMAC_counter"},
         {"TC_ct_equal", "TC_secure_zero"}, {"tc_aes_cipher_rounds"}),
        ("kbkdf-cmac-aes128-counter,kbkdf-cmac-aes256-pipeline",
         "kbkdf-cmac-des-counter,kbkdf-cmac-tdea2-feedback",
         {"TC_KBKDF_AES_CMAC_counter", "TC_KBKDF_AES_CMAC_pipeline",
          "TC_KBKDF_DES_CMAC_counter", "TC_KBKDF_DES_CMAC_feedback"}, support,
         {"tc_aes_inverse_rounds"}),
    ]:
        symbols = configured_archive_symbols(config, features) if config else archive_symbols(features)
        selectors = ",".join(filter(None, (features, config)))
        assert_symbols(selectors, public_symbols(symbols), operations | base)
        if found := symbols & excluded:
            raise SystemExit(f"{selectors}: archive contains unselected ciphers {found}")
    features = "kbkdf-hmac-sha256-counter,aes128-cmac-verify"
    assert_symbols(
        features, public_symbols(archive_symbols(features)),
        support | {"TC_KBKDF_HMAC_SHA256_counter", "TC_AES_CMAC_verify",
                   "TC_AES_CMAC_verify_short_tag"},
    )
    features = "sskdf-sha224,sha384"
    assert_symbols(
        features, public_symbols(archive_symbols(features)),
        {"TC_SSKDF_SHA224", "TC_ct_equal", "TC_secure_zero"}
        | {f"TC_SHA384_{operation}" for operation in ("init", "update", "final", "digest", "ctx_clear")},
    )
    for features in ("an10922-aes128", "an10922-tdea2", "an10922-tdea3"):
        symbols = archive_symbols(features)
        common = support if features.endswith("-aes128") else {"TC_ct_equal", "TC_secure_zero"}
        assert_symbols(features, public_symbols(symbols), common | {"TC_AN10922_diversify"})
        opposite_cipher = "tc_des_cipher_block" if features.endswith("-aes128") else "tc_aes_cipher_rounds"
        if opposite_cipher in symbols:
            raise SystemExit(f"{features}: archive contains unselected cipher {opposite_cipher}")
    for features, operations, absent in [
        ("des-block-encrypt", {"tc_des_binding_encrypt_block"},
         {"tc_des_decrypt_scheduled", "tc_block_cbc_encrypt", "tc_block_cbc_decrypt"}),
        ("tdea3-block-decrypt", {"tc_des_binding_decrypt_block"},
         {"tc_des_encrypt_scheduled", "tc_block_cbc_encrypt", "tc_block_cbc_decrypt"}),
        ("tdea2-cbc-encrypt-inverse", {"tc_des_binding_cbc_encrypt_inverse"},
         {"tc_des_encrypt_scheduled", "tc_block_cbc_decrypt"}),
        ("des-cbc-decrypt-inverse", {"tc_des_binding_cbc_decrypt_inverse"},
         {"tc_des_decrypt_scheduled", "tc_block_cbc_encrypt"}),
    ]:
        symbols = configured_archive_symbols(features) if features.endswith("-inverse") else archive_symbols(features)
        assert_symbols(features, public_symbols(symbols), {"TC_ct_equal", "TC_secure_zero"})
        assert_symbols(features, {name for name in symbols if name.startswith("tc_des_binding_")},
                       operations | {"tc_des_binding_key_init"})
        if extra := symbols & absent:
            raise SystemExit(f"{features}: archive contains unselected DES operations {extra}")
    for selector, operation, core, config in [
        ("des-ctr", "ctr_apply", "tc_block_ctr_crypt", False),
        ("tdea2-ofb", "ofb_apply", "tc_block_ofb_crypt", False),
        ("tdea3-cfb1-decrypt", "cfb1_decrypt", "tc_des_cfb1_apply", True),
        ("des-cfb8-encrypt", "cfb8_encrypt", "tc_des_cfb8_apply", True),
        ("tdea2-cfb64-decrypt", "cfb64_decrypt", "tc_des_cfb64_apply", True),
    ]:
        symbols = configured_archive_symbols(selector) if config else archive_symbols(selector)
        assert_symbols(selector, public_symbols(symbols), {"TC_ct_equal", "TC_secure_zero"})
        assert_symbols(selector, {name for name in symbols if name.startswith("tc_des_binding_")},
                       {"tc_des_binding_key_init", f"tc_des_binding_{operation}"})
        mode_cores = {name for name in symbols if name.startswith(
            ("tc_des_cfb", "tc_block_ctr", "tc_block_ofb", "tc_block_cbc", "tc_des_decrypt_scheduled")
        )}
        assert_symbols(selector, mode_cores, {core})
    for features, functions, cores in [
        ("aes256-cbc-decrypt", {"tc_aes_iv_cbc_decrypt"}, {"tc_block_cbc_decrypt"}),
        ("aes128-ctr", {"tc_aes_iv_ctr_apply"}, {"tc_block_ctr_crypt"}),
        ("aes192-ofb", {"tc_aes_iv_ofb_apply"}, {"tc_block_ofb_crypt"}),
    ]:
        symbols = archive_symbols(features)
        assert_symbols(features, public_symbols(symbols), support)
        assert_symbols(features, {s for s in symbols if s.startswith(("tc_aes_iv_", "tc_aes_binding_"))},
                       functions | {"tc_aes_binding_key_init"})
        assert_symbols(features, {s for s in symbols if s.startswith("tc_block_")}, cores)
    for features, direction, missing in [
        ("aes128-block-encrypt", "encrypt", "tc_aes_inverse_rounds"),
        ("aes256-block-decrypt", "decrypt", "tc_aes_cipher_rounds"),
    ]:
        symbols = archive_symbols(features)
        assert_symbols(features, public_symbols(symbols), support)
        assert_symbols(
            features,
            {s for s in symbols if s.startswith(("tc_aes_iv_", "tc_aes_binding_"))},
            {"tc_aes_binding_key_init", f"tc_aes_binding_{direction}_block"},
        )
        if missing in symbols:
            raise SystemExit(f"{features}: archive contains unselected cipher {missing}")
    print("Narrow native archives expose only the selected operations")


if __name__ == "__main__":
    main()
