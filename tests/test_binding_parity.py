# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare public declarations and binding evidence.

Use --report to list every gap, including known ones. An adapter can
implement several operations, and a reference alone cannot demonstrate
correct behavior. Review the affected consumers before refreshing the
signature and reference inventory with --inventory.
"""
import ctypes
import difflib
from functools import lru_cache
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import Mock, patch

from null_guard import generate
from bindings import host_adapters, rust_adapters
from bindings.rust_adapters import references

ROOT = Path(__file__).resolve().parents[1]
BINDINGS = ROOT / "bindings"
INVENTORY = ROOT / "tests/bindings/public-api.txt"


def inventory_definitions():
    # Runtime builds expose the additional one-time AES initializer.
    return [*generate.feature_definitions(), "-DTC_AES_SBOX_MODE=TC_AES_SBOX_MODE_RUNTIME"]


@lru_cache(None)
def declarations(host):
    if host:
        ast = generate.translation_unit("clang", "#include <tiny_crypto/ffi.h>\n")
    else:
        ast = generate.clang_ast("clang", definitions=inventory_definitions())
    operations = {name: (signature, len(parameters))
                  for name, signature, parameters in generate.functions(ast)}
    require_operation_docs(ast, operations)
    return operations


def require_operation_docs(ast, operations):
    # Only comments attached to a declaration reach consumers of the Clang AST.
    documented = {node["name"] for node in ast["inner"]
                  if node["kind"] == "FunctionDecl"
                  and any(child["kind"] == "FullComment" for child in node.get("inner", ()))}
    missing = sorted(set(operations) - documented)
    if missing:
        raise ValueError("Missing public API documentation for " + ", ".join(missing))


def inventory():
    rows = []
    for host, clients in ((False, native_clients()), (True, host_clients())):
        for name, (signature, _) in declarations(host).items():
            users = ", ".join(client for client, symbols in clients.items() if name in symbols)
            rows.append(f"{name} {signature} [{users}]")
    return sorted(rows)


def signature_changes(expected, actual):
    return [line for line in difflib.unified_diff(expected, actual, n=0)
            if not line.startswith(("--- ", "+++ ", "@@ "))]


@lru_cache(None)
def python_imports():
    # Record actual ctypes bindings, including names assembled by shared helpers.
    # Only constructor-time ABI version and layout probes run here.
    with patch.object(sys, "path", [str(BINDINGS / "python"), *sys.path]):
        from tiny_crypto import Crypto
        from _tiny_crypto_session import ABI_VERSION
        from tiny_crypto_osdp import Osdp
        from tiny_crypto_scp_tdea import ScpTdea
        from tiny_crypto_scp03 import Scp03
        from tiny_crypto_scp11 import Scp11

    functions = {}

    class Library:
        def __getattr__(self, name):
            function = Mock(return_value=ABI_VERSION if name == "TC_FFI_abi_version" else 1)
            functions.setdefault(name, []).append(function)
            return function

    with patch("ctypes.CDLL", return_value=Library()):
        Crypto("unused")
        Osdp("unused")
        ScpTdea("unused")
        Scp03("unused")
        Scp11("unused")
    signatures = {}
    for name, imports in functions.items():
        if len({(fn.restype, fn.argtypes) for fn in imports}) != 1:
            raise ValueError(f"Python: inconsistent declaration of {name}")
        signatures[name] = (imports[0].restype, *imports[0].argtypes)
    return signatures


def struct_name(native):
    return re.sub(r"^TC_FFI_(?:scp(?:03|11|_tdea)_)?", "", native).title().replace("_", "")


@lru_cache(None)
def host_callbacks():
    """Resolve callback typedefs independently from the client declarations."""
    callbacks = {}
    ast = generate.translation_unit("clang", "#include <tiny_crypto/ffi.h>\n")
    for node in ast["inner"]:
        name = node.get("name", "")
        if node["kind"] == "TypedefDecl" and name.startswith("TC_FFI_"):
            match = re.fullmatch(r"(.+) \(\*\)\((.+)\)", node["type"]["qualType"])
            if match:
                callbacks[name] = (match[1], *match[2].split(", "))
    return callbacks


def python_type(native):
    if native == "void *":
        return ctypes.c_void_p
    if native in host_callbacks():
        return ctypes.CFUNCTYPE(*map(python_type, host_callbacks()[native]))
    if native.endswith(" *"):
        return ctypes.POINTER(python_type(native[:-2].removeprefix("const ")))
    if native.startswith("TC_FFI_"):
        module = re.match(r"TC_FFI_(scp(?:03|11|_tdea))_", native)
        owner = "tiny_crypto_" + module[1] if module else "_tiny_crypto_session"
        name = "Span" if native == "TC_FFI_bytes" else struct_name(native)
        return getattr(sys.modules[owner], "_" + name)
    return {"int32_t": ctypes.c_int32, "uint8_t": ctypes.c_uint8, "uint16_t": ctypes.c_uint16,
            "uint32_t": ctypes.c_uint32, "uint64_t": ctypes.c_uint64, "int64_t": ctypes.c_int64, "size_t": ctypes.c_size_t}[native]


def dotnet_type(native):
    if native == "void *":
        return "nint"
    if native in host_callbacks():
        result, *parameters = host_callbacks()[native]
        types = ", ".join(map(dotnet_type, [*parameters, result]))
        return f"delegate* unmanaged[Cdecl]<{types}>"
    if native.endswith(" *"):
        return dotnet_type(native[:-2].removeprefix("const ")) + "*"
    if native.startswith("TC_FFI_"):
        prefix = "Native" if native in ("TC_FFI_bytes", "TC_FFI_workspace",
                                        "TC_FFI_trust", "TC_FFI_validation_report") else ""
        return prefix + struct_name(native)
    return {"int32_t": "int", "uint8_t": "byte", "uint16_t": "ushort",
            "uint32_t": "uint", "uint64_t": "ulong", "int64_t": "long", "size_t": "nuint"}[native]


@lru_cache(None)
def dotnet_imports():
    source = "\n".join(path.read_text() for path in sorted((BINDINGS / "dotnet").glob("*.cs")))
    enums = dict(re.findall(r"enum\s+(\w+)\s*:\s*(\w+)", source))
    pattern = r"partial\s+(\w+)\s+(TC_FFI_\w+)\s*\(([^()]*)\)\s*;"
    signatures = {}
    for result, name, params in re.findall(pattern, source):
        # A delegate's parameter list is part of a single C# argument.
        arguments = re.split(r",(?![^<>]*>)", params)
        types = [result] + [" ".join(p.split()[:-1]) for p in arguments if p.strip()]
        signature = tuple(enums.get(t.rstrip("*"), t.rstrip("*")) + t[len(t.rstrip("*")):]
                          for t in types)
        if signatures.setdefault(name, signature) != signature:
            raise ValueError(f".NET: inconsistent declaration of {name}")
    return signatures


def import_arities(files, pattern):
    imports = {}
    for path in files:
        for name, parameters in re.findall(pattern, path.read_text()):
            arity = sum(bool(part.strip()) for part in parameters.split(","))
            if imports.setdefault(name, arity) != arity:
                raise ValueError(f"{path}: inconsistent declaration of {name}")
    return imports


@lru_cache(None)
def host_clients():
    return {
        "Python": {n: len(t) - 1 for n, t in python_imports().items()},
        ".NET": {n: len(t) - 1 for n, t in dotnet_imports().items()},
        "Rust raw ABI": import_arities([BINDINGS / "rust/ffi.rs"],
                                       r"fn\s+(TC_FFI_\w+)\s*\(([^()]*)\)"),
    }


def host_arities():
    return {name: arity for name, (_, arity) in declarations(True).items()}


def client_errors(native, client):
    errors = []
    for name, arity in sorted(client.items()):
        if name not in native:
            errors.append(f"{name} is undeclared")
        elif native[name] != arity:
            errors.append(f"{name} has {arity} arguments, expected {native[name]}")
    return errors


@lru_cache(None)
def native_clients():
    definitions = inventory_definitions()
    cpp = generate.translation_unit("clang", "#include <tiny_crypto/tiny_crypto.hpp>\n",
                                    cpp=True, definitions=definitions)
    host = set()
    for path in sorted((ROOT / "ffi").glob("*.c")):
        tree = generate.translation_unit("clang", f'#include "{path.as_posix()}"\n',
                                         definitions=definitions)
        host.update(references(tree))

    host.update(host_adapters.shims(declarations(True).keys(), definitions))

    build = (BINDINGS / "rust/sys/build.rs").read_text()
    patterns = [re.compile(pattern) for pattern in
                re.findall(r'\.allowlist_function\("([^"]+)"\)', build)]
    safe, direct, macros, adapters = set(), set(), set(), set()
    for path in (BINDINGS / "rust/safe/src").rglob("*.rs"):
        tokens = rust_adapters.source_tokens(path.read_text())
        safe.update(re.findall(r"\bTC_\w+", tokens))
        direct.update(re.findall(r"\b(?:sys|tiny_crypto_c_sys)::(TC_\w+)", tokens))
        adapters.update(re.findall(r"\bsys::(tc_\w+)", tokens))
        macros.update(rust_adapters.macro_calls(tokens))
    native = declarations(False).keys()
    allowed = {name for name in native | adapters if any(p.fullmatch(name) for p in patterns)}
    macros = (macros & allowed) - direct
    return {"C++": set(references(cpp)), "sys allowlist": native & allowed,
            "safe Rust literals": safe - macros, "safe Rust macros": macros,
            "safe Rust shims": rust_adapters.shims(allowed, adapters | direct),
            "host adapters": host}


def report(title, native, clients):
    print(f"{title} ({len(native)} functions)")
    rust = {key: names & native.keys() for key, names in clients.items()
            if key.startswith("safe Rust ")}
    if rust:
        for label, names in rust.items():
            print(f"{label}: {len(names)}")
        clients = {key: value for key, value in clients.items() if key not in rust}
        clients["safe Rust"] = set.union(*rust.values())
    for client, imports in clients.items():
        missing = sorted(native.keys() - imports)
        print(f"{client}: {len(missing)} without recorded evidence")
        for name in missing:
            print(f"  {name}")


class BindingTests(unittest.TestCase):
    def test_host_status_errors(self):
        with patch.object(sys, "path", [str(BINDINGS / "python"), *sys.path]):
            import tiny_crypto as crypto
        with self.assertRaises(ValueError):
            crypto.Trust(())
        for status, error in ((crypto.Status.ARGUMENT, ValueError), (crypto.Status.LIMIT, OverflowError),
                              (crypto.Status.UNSUPPORTED, NotImplementedError), (999, RuntimeError)):
            with self.subTest(status=status), self.assertRaises(error):
                crypto._check(status)

    def test_generated_constant_values(self):
        from bindings.constants import render, verify
        for path, expected in render():
            with self.subTest(path=path):
                verify(path, expected, path.read_text())

    def test_host_enum_values(self):
        from bindings.host_enums import check_values
        with patch.object(sys, "path", [str(BINDINGS / "python"), *sys.path]):
            check_values(self, BINDINGS)

    def test_managed_enum_numbering(self):
        from bindings.host_enums import dotnet_enums
        source = """public enum Example : uint {
            First, Second = 0x10, // explicit gap
            Third, Fourth = 23,
        }"""
        self.assertEqual(dotnet_enums(source)["Example"],
                         {"First": 0, "Second": 16, "Third": 17, "Fourth": 23})
        source = """public static class NativeConstants { public const int Role = 18; }
        public enum Role : byte { Application = 0, Intermediate = NativeConstants.Role }"""
        self.assertEqual(dotnet_enums(source)["Role"], {"Application": 0, "Intermediate": 18})
        with self.assertRaises(ValueError):
            dotnet_enums("public enum Example : uint { First = 1 << 3 }")

    def test_hash_cleanup(self):
        clears = {name for name in declarations(False)
                  if re.fullmatch(r"TC_(MD5|SHA[0-9]+)_ctx_clear", name)}
        self.assertTrue(clears)
        self.assertEqual(clears - native_clients()["safe Rust macros"], set())

    def test_sys_public_operations(self):
        public = set(declarations(False))
        self.assertEqual(public - native_clients()["sys allowlist"], set())

    def test_rust_shim_evidence(self):
        clients = native_clients()
        for public in ("TC_AES_OFB_crypt", "TC_AES_ECB_encrypt", "TC_DES_CFB64_decrypt",
                       "TC_DES_CBC_encrypt_inverse", "TC_PIV_inventory_read",
                       "TC_APDU_channel_init",
                       "TC_APDU_transceive", "TC_APDU_transceive_proprietary"):
            with self.subTest(public=public):
                self.assertIn(public, clients["safe Rust shims"])
                self.assertNotIn(public, clients["safe Rust literals"])
        # Standalone builds use the narrow lookup. The composed credential
        # profile also exports and calls its public PIV entry point.
        self.assertIn("TC_PIV_security_group_find", clients["safe Rust shims"])
        for public in ("TC_PIV_security_group_find", "TC_PIV_security_authenticate",
                       "TC_PIV_security_digest_check", "TC_PIV_security_validate",
                       "TC_PIV_CHUID_validate", "TC_PIV_biometric_validate", "TC_PIV_CVC_validate",
                       "TC_PIV_content_signer_validate", "TC_TWIC_unsigned_CHUID_validate",
                       "TC_PIV_card_certificate_validate",
                       "TC_PIV_card_certificate_validate_with_ocsp"):
            with self.subTest(public=public):
                self.assertIn(public, clients["safe Rust literals"])
                self.assertIn(public, clients["sys allowlist"])
        self.assertIn("TC_AES_set_iv", clients["safe Rust shims"])
        # A split operation needs both ends of the exchange, exposed by
        # bindgen and consumed by safe Rust.
        shims = rust_adapters.shims
        for public, begin, end in (
            ("TC_PIV_select", "tc_piv_select_begin", "tc_piv_select_finish"),
            ("TC_APDU_transceive", "TC_APDU_exchange_begin", "TC_APDU_exchange_resume"),
        ):
            with self.subTest(public=public):
                self.assertIn(public, shims({begin, end}, {begin, end}))
                self.assertNotIn(public, shims({begin}, {begin, end}))
                self.assertNotIn(public, shims({begin, end}, {end}))

    def test_rust_macro_evidence(self):
        source = """
macro_rules! example {
    ($call:ident, $unused:ident) => {
        sys::$call();
    };
}
example!(TC_used, TC_omitted);
// example!(TC_comment, TC_other);
const DOC: &str = "example!(TC_quoted, TC_other)";
"""
        tokens = rust_adapters.source_tokens(source)
        self.assertEqual(rust_adapters.macro_calls(tokens), {"TC_used"})
        clients = native_clients()
        self.assertIn("TC_SHA256_digest", clients["safe Rust macros"])
        self.assertIn("TC_ct_equal", clients["safe Rust literals"])

    def test_rust_abi(self):
        from bindings.generate_rust_ffi import outputs

        for path, expected in outputs():
            with self.subTest(path=path):
                self.assertTrue(path.read_text() == expected,
                                "Run python3 tests/bindings/generate_rust_ffi.py")

    def test_host_sources_with_native_names(self):
        # Both directories contain hkdf.c and tlv.c. Inspect each adapter
        # even when its source has the same name as a native module.
        host = native_clients()["host adapters"]
        for step in ("extract", "expand", "derive"):
            self.assertIn("TC_HKDF_SHA256_" + step, host)
        for operation in ("encoded_size", "encode", "header_read", "read", "read_tree",
                          "reader_init", "reader_child", "next", "walk", "stream_init",
                          "stream_feed", "stream_finish"):
            self.assertIn("TC_TLV_" + operation, host)

    def test_declaration_drift(self):
        self.assertEqual(signature_changes(["TC_example void (void)"],
                                           ["TC_example int (void)"]),
                         ["-TC_example void (void)", "+TC_example int (void)"])

    def test_inconsistent_clients(self):
        self.assertEqual(client_errors({"digest": 3}, {"digest": 2, "old": 1}),
                         ["digest has 2 arguments, expected 3", "old is undeclared"])

    def test_lost_reference(self):
        self.assertTrue(signature_changes(["TC_example int (void) [C++]"],
                                          ["TC_example int (void) []"]))

    def test_native_operations_reach_bindings(self):
        # A refreshed signature inventory cannot authorize missing operations.
        clients = native_clients()
        rust = set().union(*(names for label, names in clients.items()
                             if label.startswith("safe Rust ")))
        for label, evidence in (("safe Rust", rust), ("host adapters", clients["host adapters"])):
            with self.subTest(binding=label):
                missing = sorted(declarations(False).keys() - evidence)
                if missing:
                    self.fail(f"{label}: {len(missing)} public operations need binding evidence:\n"
                              + "\n".join(missing))

    def test_cpp_references(self):
        # Refreshing the inventory must preserve the C++ coverage requirement.
        missing = declarations(False).keys() - native_clients()["C++"]
        self.assertFalse(missing, "Missing C++ references: " + ", ".join(sorted(missing)))

    def test_python_record_order(self):
        # Offsets alone miss swaps of equally sized fields in ctypes declarations.
        python_imports()
        ast = generate.translation_unit("clang", "#include <tiny_crypto/ffi.h>\n")
        types = generate.Types(ast)
        for node in ast["inner"]:
            name = node.get("name", "")
            if node["kind"] != "TypedefDecl" or not name.startswith("TC_FFI_"):
                continue
            fields = types.fields(name)
            if fields:
                with self.subTest(record=name):
                    self.assertEqual([key for key, _ in python_type(name)._fields_],
                                     [key for key, _ in fields])

    def test_host_parameter_types(self):
        # Argument counts alone miss return truncation and pointer/value swaps.
        for name, (signature, _) in declarations(True).items():
            with self.subTest(function=name):
                result, parameters = signature.split(" (", 1)
                native = [result]
                if parameters != "void)":
                    native.extend(parameters[:-1].split(", "))
                actual = python_imports()[name]
                self.assertEqual(len(actual), len(native))
                for index, (ctype, bound) in enumerate(zip(native, actual)):
                    # ctypes accepts immutable bytes via void* for read-only input.
                    if ctype == "const uint8_t *" and bound is ctypes.c_void_p:
                        continue
                    self.assertIs(bound, python_type(ctype), f"{name} parameter {index}")
                self.assertEqual(dotnet_imports()[name], tuple(map(dotnet_type, native)))

    def test_host_consumers(self):
        from bindings.consumers import host_calls
        for client, calls in host_calls(BINDINGS).items():
            with self.subTest(client=client):
                missing = sorted(declarations(True).keys() - calls)
                if missing:
                    self.fail(f"{client}: {len(missing)} exports lack consumer calls:\n"
                              + "\n".join(missing))

    def test_host_declarations(self):
        for client, bindings in host_clients().items():
            with self.subTest(client=client):
                self.assertEqual(set(host_arities()), set(bindings))
                self.assertEqual(client_errors(host_arities(), bindings), [])

    def test_operation_docs(self):
        ast = generate.translation_unit("clang", """
            /** Return the number of bytes written. */
            int TC_written(void);
            /* Internal note. */
            void TC_clear(void);
        """)
        require_operation_docs(ast, {"TC_written"})
        with self.assertRaisesRegex(ValueError, "TC_clear"):
            require_operation_docs(ast, {"TC_written", "TC_clear"})

    def test_public_declarations(self):
        changed = signature_changes(INVENTORY.read_text().splitlines(), inventory())
        self.assertFalse(changed, "Review binding changes before updating the inventory:\n"
                         + "\n".join(changed))


if __name__ == "__main__":
    if sys.argv[1:] == ["--inventory"]:
        print(*inventory(), sep="\n")
        sys.exit()
    if "--report" in sys.argv:
        sys.argv.remove("--report")
        print("Source and adapter evidence only. Workflow equivalence requires consumer tests.")
        from bindings.constants import report_profiles
        report_profiles()
        report("All-enabled native C", declarations(False), native_clients())
        report("Standalone host ABI", declarations(True), host_clients())
    unittest.main()
