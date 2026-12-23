# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
import fnmatch
import json
import re
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

if __package__:
    from .test_argument_order import strip_comments_and_strings, top_level_arguments
else:
    from test_argument_order import strip_comments_and_strings, top_level_arguments

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from stage_embedded_package import package_entries, stage  # noqa: E402

MAX_EMBEDDED_PACKAGE_BYTES = 5 * 1024 * 1024
DOTNET_PACKAGE = "OpenPhysical.TinyCryptoNet"
DOTNET_PROJECT = f"bindings/dotnet/{DOTNET_PACKAGE}.csproj"


def repository_files():
    """Return tracked and new repository files, excluding ignored build output."""
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT, check=True, capture_output=True,
    )
    return {
        Path(name.decode()).as_posix()
        for name in result.stdout.split(b"\0") if name and (ROOT / name.decode()).is_file()
    }


def read_match(path, pattern):
    """Return the first capture group of pattern in a repository file."""
    match = re.search(pattern, (ROOT / path).read_text(), re.MULTILINE)
    if match is None:
        raise AssertionError(path + " has no version matching " + pattern)
    return match.group(1)


# Guard direct clears of named contexts even when a feature is compiled out.
# This lexical check covers ordinary C definitions, without macro expansion
# or alias tracking. A cleanup entry point also protects untyped scratch.
C_FUNCTION = re.compile(r"^[ \t]*(?:\w+[ \t]+)+(\w+)\s*\([^;{}]*\)\s*\{", re.M)
SECRET_DECLARATION = re.compile(
    r"\b(?:TC_(?:\w+_ctx|AES_dynamic_(?:key|CMAC)|DRBG|RSA_keygen_state|"
    r"PIV_SM(?:_workspace)?|OSDP_SC_session|SCP\d+_session(?:_keys)?)|tc_aes_ccm_packet)"
    r"\b\s*\*?\s*(\w+)\b"
)
# These initialize fresh state. Permit only the first fill of each object.
INITIAL_FILLS = {("tc_kmac_init", "ctx"), ("TC_RSA_keygen_init", "initialized"),
                 ("tc_aes_ccm_start", "packet")}


def insecure_fills(source):
    """Report direct memset calls that could be optimized away during cleanup."""
    if "memset" not in source:
        return
    code = strip_comments_and_strings(source)
    for definition in C_FUNCTION.finditer(code):
        name = definition.group(1)
        cleanup = name.endswith(("_clear", "_abort", "_wipe", "_destroy", "_uninstantiate"))
        _, end = top_level_arguments(code, definition.end() - 1)
        body = code[definition.start():end]
        sensitive = set(SECRET_DECLARATION.findall(body))
        initialized = set()
        for call in re.finditer(r"\bmemset\s*\(", body):
            args, _ = top_level_arguments(body, call.end() - 1)
            if not args:
                continue
            target = args[0].strip().lstrip("&").strip()
            if (name, target) in INITIAL_FILLS and target not in initialized:
                initialized.add(target)
                continue
            if cleanup or target in sensitive:
                yield code.count("\n", 0, definition.start() + call.start()) + 1, name


class SecretWipeTests(unittest.TestCase):
    def test_direct_and_nested_cleanup(self):
        samples = [
            "void finish(struct TC_AES_ctx* ctx) { memset(ctx, 0, sizeof *ctx); }",
            "void stop(void) { TC_SCP03_session_keys keys; memset(&keys, 0, sizeof keys); }",
            "void reset(TC_DRBG *state) { if (state) {\n memset (state, 0, sizeof *state); } }",
            "void stream_clear(void* p) { memset((void*)p, 0, sizeof(long)); }",
            "void tc_kmac_init(struct TC_KMAC256_ctx* ctx) { memset(ctx, 0, sizeof *ctx);\n"
            "memset(ctx, 0, sizeof *ctx); }",
        ]
        for sample in samples:
            self.assertEqual(len(list(insecure_fills(sample))), 1, sample)

    def test_initialization_padding_and_comments(self):
        source = """
        void tc_kmac_init(struct TC_KMAC256_ctx* ctx) { memset(ctx, 0, sizeof *ctx); }
        void pad(struct TC_AES_GCM_ctx* ctx) { memset(ctx->ghash, 0, 16); }
        void local(void) { int ctx[2]; memset(ctx, 0, sizeof ctx); }
        void key_clear(TC_DRBG* key) {
          /* memset(key, 0, sizeof *key); */
          log("memset(key, 0, size)");
          TC_secure_zero(key, sizeof *key);
        }
        """
        self.assertEqual(list(insecure_fills(source)), [])

    def test_native_clears(self):
        found = []
        for folder in ("src", "ffi"):
            for path in sorted((ROOT / folder).rglob("*.[ch]")):
                for line, name in insecure_fills(path.read_text(encoding="utf-8")):
                    found.append(f"{path.relative_to(ROOT)}:{line}: {name} must use TC_secure_zero")
        self.assertEqual(found, [], "\n".join(found))


class PackageTests(unittest.TestCase):
    def test_platformio_exports(self):
        patterns = json.loads((ROOT / "library.json").read_text())["export"]["include"]
        expected = set(package_entries())
        exported = {
            name for name in repository_files()
            if any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)
        }
        self.assertEqual(exported, expected)

    def test_advertised_examples_are_arduino_sketches(self):
        examples = json.loads((ROOT / "library.json").read_text())["examples"]
        self.assertEqual(examples, [
            "examples/AESCTR/AESCTR.ino",
            "examples/SHA256/SHA256.ino",
        ])
        self.assertTrue((ROOT / "examples/platformio.ini").is_file())
        for name in examples:
            path = ROOT / name
            self.assertTrue((path.parent / "platformio.ini").is_file())
            with self.subTest(example=name):
                self.assertTrue(path.is_file())
                self.assertEqual(path.stem, path.parent.name)

    def test_embedded_package_tree_is_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "tiny-crypto-c"
            stage(destination)
            staged = {
                path.relative_to(destination).as_posix()
                for path in destination.rglob("*") if path.is_file()
            }
            expected = set(package_entries())
            self.assertEqual(staged, expected)
            self.assertEqual((destination / "README.md").read_bytes(),
                             (ROOT / "docs/README-C.md").read_bytes())
            size = sum(path.stat().st_size for path in destination.rglob("*") if path.is_file())
            self.assertLessEqual(size, MAX_EMBEDDED_PACKAGE_BYTES)
            self.assertFalse({"tests", "tools", "benchmarks", "docs"} &
                             {path.parts[0] for path in map(Path, staged)})

    def test_embedded_uploads_are_confined_to_the_publisher(self):
        folder = ROOT / ".github/workflows"
        for path in sorted(folder.glob("*.y*ml")):
            workflow = path.read_text().lower()
            with self.subTest(path=path.name):
                for command in ("platformio.org/publish", "arduino/library-registry",
                                "arduino-cli lib publish"):
                    self.assertNotIn(command, workflow)
                expected = 1 if path.name == "publish.yml" else 0
                self.assertEqual(len(re.findall(r"\b(?:pio|platformio)\s+pkg\s+publish\b",
                                                workflow)), expected)

    def test_platformio_requires_manual_dispatch_and_the_tested_archive(self):
        workflow = (ROOT / ".github/workflows/publish.yml").read_text()
        triggers = re.search(r"(?m)^on:\n((?:[ \t].*\n)+)", workflow)
        self.assertIsNotNone(triggers)
        self.assertEqual(re.findall(r"(?m)^  (\S+):", triggers[1]), ["workflow_dispatch"])
        jobs = dict(re.findall(r"(?m)^  ([\w-]+):\n((?:(?:    .*|)\n)+)",
                               workflow.split("\njobs:\n", 1)[1]))
        for check in ('refs/tags/v', 'head_sha="$GITHUB_SHA"', 'event=push',
                      '.head_branch == $tag', '.name == "Release gate" and .conclusion == "success"',
                      'ci-run: ${{ steps.gate.outputs.run }}'):
            self.assertIn(check, jobs["verify"])
        job = jobs["platformio"]
        for line in ("needs: verify", "if: inputs.registry == 'platformio'", "environment: platformio",
                     "run-id: ${{ needs.verify.outputs.ci-run }}", "name: platformio-${{ github.sha }}"):
            self.assertIn(line, job)
        self.assertIn("actions/download-artifact@", job)
        self.assertIn('and .version == $version', job)
        self.assertIn("pio pkg publish tiny-crypto-c.tar.gz --type library --owner mistial ", job)
        self.assertEqual(workflow.count("secrets.PLATFORMIO_AUTH_TOKEN"), 1)
        self.assertIn("secrets.PLATFORMIO_AUTH_TOKEN", job)

    def test_publishing_requires_full_verification_for_the_tagged_commit(self):
        workflow = (ROOT / ".github/workflows/publish.yml").read_text()
        verify = workflow.split("\n  verify:\n", 1)[1].split("\n  platformio:\n", 1)[0]
        self.assertIn('-f head_sha="$GITHUB_SHA" -f event=workflow_dispatch', verify)
        self.assertIn('.name == "Full verification" and .conclusion == "success"', verify)
        self.assertLess(verify.index('No successful Full verification'),
                        verify.index('echo "run=$run"'))

    def test_python_distribution(self):
        self.assertEqual(read_match("bindings/python/pyproject.toml", r'^name = "([^"]+)"$'),
                         "tiny-crypto-python")

    def test_versions_match_cmake_project(self):
        version = read_match("CMakeLists.txt",
                             r"^project\(tiny-crypto-c VERSION (\S+)")
        consumer = "tests/cmake/consumer/CMakeLists.txt"
        requested = read_match(consumer, r"^find_package\(tiny-crypto-c (\S+) CONFIG REQUIRED\)")
        self.assertEqual(requested.split(".")[0], version.split(".")[0], consumer)
        common = "src/tiny_crypto/common.h"
        sources = {
            common: ".".join(read_match(common, rf"^#define TC_VERSION_{part} ([0-9]+)$")
                             for part in ("MAJOR", "MINOR", "PATCH")),
            DOTNET_PROJECT: read_match(DOTNET_PROJECT, r"<Version>([^<]+)</Version>"),
            "bindings/python/pyproject.toml": read_match(
                "bindings/python/pyproject.toml", r'^version = "([^"]+)"$'),
            "library.json": json.loads((ROOT / "library.json").read_text())["version"],
            "library.properties": read_match("library.properties",
                                             r"^version=(\S+)$"),
            "examples/esp32-p4/CMakeLists.txt": read_match(
                "examples/esp32-p4/CMakeLists.txt",
                r'^set\(PROJECT_VER "([^"]+)"\)'),
        }
        for path, value in sources.items():
            with self.subTest(path=path):
                self.assertEqual(value, version)

    def test_host_abi_versions(self):
        abi = read_match("ffi/tiny_crypto/ffi.h",
                         r"^#define TC_FFI_ABI_VERSION UINT32_C\(([0-9]+)\)$")
        self.assertEqual(abi, read_match("src/tiny_crypto/common.h", r"^#define TC_VERSION_MAJOR ([0-9]+)$"))
        version = read_match("CMakeLists.txt", r"^project\(tiny-crypto-c VERSION (\S+)")
        python = read_match("bindings/python/pyproject.toml", r'^name = "([^"]+)"$')
        row = read_match("docs/ffi.md", r"^\| (\d+\.\d+\.\d+\s*\|[^\n]+)\|$")
        self.assertEqual([cell.strip() for cell in row.split("|")],
                         [version, abi, f"{python} {version}", f"{DOTNET_PACKAGE} {version}"])
        clients = {
            "bindings/python/_tiny_crypto_session.py": r"^ABI_VERSION = ([0-9]+)$",
            "bindings/dotnet/SecureChannel.cs": r"\bconst uint AbiVersion = ([0-9]+);",
            "bindings/rust/ffi.rs": r"^pub const TC_FFI_ABI_VERSION: u32 = ([0-9]+);",
        }
        for path, pattern in clients.items():
            with self.subTest(path=path):
                self.assertEqual(read_match(path, pattern), abi)

    def test_rust_package_versions(self):
        release = read_match("CMakeLists.txt", r"^project\(tiny-crypto-c VERSION (\S+)")
        safe = "bindings/rust/safe/Cargo.toml"
        for name, manifest in (("tiny-crypto-rust", safe), ("tiny-crypto-c-sys", "Cargo.toml")):
            with self.subTest(crate=name):
                version = read_match(manifest, r'^version = "([^"]+)"$')
                locked = read_match("Cargo.lock", rf'^name = "{name}"\nversion = "([^"]+)"$')
                self.assertEqual(version, release)
                self.assertEqual(locked, version)
        pinned = read_match(safe, r'^tiny-crypto-c-sys = .*version = "=([^"]+)"')
        self.assertEqual(pinned, read_match("Cargo.toml", r'^version = "([^"]+)"$'))

    def test_source_archive_includes_only_staging_tools(self):
        files = sorted(name for name in repository_files() if name.startswith("tools/"))
        result = subprocess.run(["git", "check-attr", "export-ignore", "--",
                                 "tests", "bindings/rust/safe/tests", "src", *files], cwd=ROOT,
                                check=True, capture_output=True, text=True)
        included = {line.split(": ")[0] for line in result.stdout.splitlines()
                    if not line.endswith(": set")}
        self.assertEqual(included, {"src", "tools/stage_embedded_package.py",
                                    "tools/select_sources.py", "tools/feature_registry.py"})

    def test_export_ignore_paths_exist(self):
        for line in (ROOT / ".gitattributes").read_text().splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[1].lstrip("-") == "export-ignore":
                with self.subTest(path=fields[0]):
                    self.assertTrue(any(ROOT.glob(fields[0].lstrip("/"))))

    def test_arduino_settings_are_explicit_and_local_to_staged_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            header = Path(tmp) / "project.h"
            header.write_text("#define TC_ENABLE_HMAC 1\n")
            dest = Path(tmp) / "package"
            stage(dest, arduino_config=header)
            public = dest / "src/tiny_crypto"
            self.assertEqual((public / "tc_arduino_config.h").read_bytes(), header.read_bytes())
            self.assertIn('#include "tc_arduino_config.h"', (public / "build_config.h").read_text())
            source = ROOT / "src/tiny_crypto"
            for config in [source / "config.h", *source.glob("config_*.h")]:
                self.assertEqual((public / config.name).read_bytes(), config.read_bytes(),
                                 config.name)
            with self.assertRaises(ValueError):
                stage(Path(tmp) / "invalid", flipper=True, arduino_config=header)

    def test_commentable_sources_have_spdx_identifiers(self):
        extensions = {".c", ".h", ".cpp", ".hpp", ".py", ".cmake", ".yml", ".yaml", ".ino"}
        names = {"CMakeLists.txt", "Makefile"}
        excluded = ("ports/esp-idf/vendor/", "tests/vectors/", "tests/fuzz/")
        missing = []
        for name in sorted(repository_files()):
            path = Path(name)
            if name.startswith(excluded) or (path.suffix not in extensions and path.name not in names):
                continue
            if "SPDX-License-Identifier:" not in (ROOT / path).read_text(errors="replace"):
                missing.append(name)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--archive":
        expected = package_entries()
        with tarfile.open(sys.argv[2]) as archive:
            size = 0
            for member in archive:
                if member.isdir():
                    continue
                source = expected.pop(member.name, None)
                if source is None or not member.isfile():
                    raise SystemExit("Unexpected package member: " + member.name)
                size += member.size
                if size > MAX_EMBEDDED_PACKAGE_BYTES:
                    raise SystemExit("Package exceeds embedded release size limit")
                if archive.extractfile(member).read() != source.read_bytes():
                    raise SystemExit("Package content differs: " + member.name)
        if expected:
            raise SystemExit("Missing package members: " + ", ".join(sorted(expected)))
    else:
        unittest.main()
