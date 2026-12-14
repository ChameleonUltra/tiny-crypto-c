# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""A foreign declaration can survive the deletion of its only caller."""
import re
import unittest
from pathlib import Path

from bindings.consumers import dotnet_calls, host_calls, python_calls, rust_calls
from bindings.rust_adapters import reachable, source_tokens


def public_modules(sources):
    """Follow public declarations from host.rs through the flat installed files."""
    graph = {}
    for name, source in sources.items():
        # Preserve path attributes as identifiers when stripping strings and comments.
        code = source_tokens(re.sub(r'^#\[path = "(\w+)\.rs"\]', r'#[path = \1]', source, flags=re.M))
        graph[name] = set()
        for path, module in re.findall(r"^(?:#\[path = (\w+)\]\s+)?pub mod (\w+);", code, re.M):
            # Without a path, a child of foo.rs resolves under foo/, outside this flat set.
            if path or name == "host":
                graph[name].add(path or module)
    return reachable(graph, "host")


class ConsumerTests(unittest.TestCase):
    def test_dotnet_stack_buffers_have_fixed_sizes(self):
        dotnet = Path(__file__).resolve().parents[1] / "bindings/dotnet"
        for path in dotnet.glob("*.cs"):
            constants = dict(re.findall(r"\bconst int (\w+) = (\d+);", path.read_text()))
            for size in re.findall(r"\bstackalloc\s+\w+\s*\[([^]]*)\]", path.read_text()):
                with self.subTest(file=path.name, size=size):
                    count = constants.get(size.removeprefix("CmsLayout."), size)
                    self.assertTrue(count.isdecimal(), "Use a managed array for variable sizes")
                    self.assertLessEqual(int(count), 24)

    def test_standalone_modules_are_public(self):
        rust = Path(__file__).resolve().parents[1] / "bindings/rust"
        sources = {path.stem: path.read_text() for path in rust.glob("*.rs")}
        self.assertEqual(set(sources), public_modules(sources))

    def test_nested_module_requires_public_path_from_host(self):
        sources = {
            "host": "pub mod objects;",
            "objects": '#[path = "card.rs"]\npub mod reader;',
            "card": "",
        }
        self.assertEqual(public_modules(sources), set(sources))
        for parent, child in (
                ("mod objects;", sources["objects"]),
                ("pub mod objects;", '#[path = "card.rs"]\nmod reader;'),
                ("pub mod objects;", '/*\n#[path = "card.rs"]\npub mod reader;\n*/'),
                ("pub mod objects;", "pub mod card;")):
            with self.subTest(parent=parent, child=child):
                modules = public_modules(dict(sources, host=parent, objects=child))
                self.assertNotIn("card", modules)

    def test_every_consumer_uses_apdu_encoding(self):
        calls = host_calls(Path(__file__).resolve().parents[1] / "bindings")
        self.assertEqual(set(calls), {"Python", ".NET", "Rust host"})
        for language, used in calls.items():
            with self.subTest(language=language):
                self.assertIn("TC_FFI_apdu_command_encode", used)

    def test_declarations_survive_removing_call(self):
        for check, declaration, use in (
                (dotnet_calls, "internal static partial int TC_FFI_op();", "return Native.TC_FFI_op();"),
                (rust_calls, "pub fn TC_FFI_op() -> i32;", "unsafe { ffi::TC_FFI_op() }")):
            with self.subTest(check=check.__name__):
                source = declaration + '\n// ' + use + '\n"TC_FFI_op()"\n'
                self.assertEqual(check(source + use), {"TC_FFI_op"})
                self.assertEqual(check(source), set())

    def test_adjacent_rust_delegates(self):
        source = "dispatch(mode, ffi::TC_FFI_first, ffi::TC_FFI_second, output)"
        self.assertEqual(rust_calls(source), {"TC_FFI_first", "TC_FFI_second"})
        self.assertEqual(rust_calls(source.replace("ffi::TC_FFI_second", "other")), {"TC_FFI_first"})

    def test_python_declaration_survives_removing_call(self):
        source = """ops = {"op": (int, ())}
def init():
    self._ops = {"op": bind("op", int)}
    # self._ops["op"]()
"""
        self.assertEqual(python_calls({"tiny_crypto": source}), set())
        source += '    self._ops["op"]()\n'
        self.assertEqual(python_calls({"tiny_crypto": source}), {"TC_FFI_op"})

    def test_workspace_forwarder_requires_selector_and_native_dispatch(self):
        client = """def _lookup(self, operation, query):
    return self._call(operation, query)
def contains(self, query):
    return self._lookup("lookup", query)
"""
        session = """def _call(self, operation, *args):
    return self._operations[operation](*args)
"""
        def calls(code, dispatch=session):
            return python_calls({"tiny_crypto": code, "_tiny_crypto_session": dispatch})

        self.assertEqual(calls(client), {"TC_FFI_lookup"})
        self.assertFalse(calls(client.replace('self._lookup("lookup", query)', 'False')))
        self.assertFalse(calls(client.replace('self._call(operation, query)', 'False')))
        self.assertFalse(calls(client, ""))

    def test_session_key_cleanup_requires_dispatch_and_selector(self):
        shared = """class _NativeSession:
    def _call(self, operation):
        self._operations[operation]()
    def close(self):
        self._call(self._clear_operation)
"""
        keys = """class SessionKeys(_NativeSession):
    _clear_operation = "keys_clear"
"""
        def called(base, module):
            return "TC_FFI_scp03_keys_clear" in python_calls(
                {"_tiny_crypto_session": base, "tiny_crypto_scp03": module})

        self.assertTrue(called(shared, keys))
        self.assertFalse(called(shared.replace("self._call(self._clear_operation)", "pass"), keys))
        self.assertFalse(called(shared, keys.replace("_NativeSession", "object")))
        self.assertFalse(called(shared, keys.replace("_clear_operation", "other")))

    def test_python_indirect_path_requires_both_ends(self):
        source = """def _send(self, operation):
    return self._ops[operation]()
def run(self):
    return self._send("op")
"""
        def calls(code):
            return python_calls({"tiny_crypto": code})

        self.assertEqual(calls(source), {"TC_FFI_op"})
        self.assertFalse(calls(source.replace('self._send("op")', '0')))
        self.assertFalse(calls(source.replace('self._ops[operation]()', '0')))


if __name__ == "__main__":
    unittest.main()
