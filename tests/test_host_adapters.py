# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Reject host routes when a consumer loses the operation or its output."""
import unittest

from bindings import host_adapters as host
from test_binding_parity import declarations, inventory_definitions


class HostAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.exports = declarations(True).keys()
        cls.definitions = inventory_definitions()
        cls.verified = host.shims(cls.exports, cls.definitions)

    def test_required_exports(self):
        for public, required in (
                ("DRBG_random", "drbg_random"),
                ("APDU_command_size", "apdu_command_size"),
                ("APDU_channel_init", "apdu_channel_init"),
                ("APDU_channel_init", "apdu_channel_restrict"),
                ("APDU_transceive", "apdu_exchange_begin"),
                ("APDU_transceive", "apdu_exchange_resume"),
                ("APDU_transceive_proprietary", "apdu_exchange_begin"),
                ("APDU_transceive_proprietary", "apdu_exchange_abort"),
                ("AES_key_ctx_clear", "cipher_init"),
                ("AES_ctx_clear", "cipher_workspace_size"),
                ("DES_ctx_clear", "cipher_clear"),
                ("ChaCha20_ctx_clear", "stream_cipher_init"),
                ("Salsa20_ctx_clear", "stream_cipher_workspace_size"),
                ("SCP01_session_clear", "scp_tdea_session_init"),
                ("SCP02_session_clear", "scp_tdea_session_clear"),
                ("SCP03_session_clear", "scp03_session_clear"),
                ("SCP11_session_clear", "scp11_session_clear")):
            with self.subTest(public=public):
                self.assertIn("TC_" + public, self.verified)
                remaining = self.exports - {"TC_FFI_" + required}
                self.assertNotIn("TC_" + public, host.shims(remaining, self.definitions))

    def test_lost_data_flow(self):
        for public, function, fragment in (
                ("DRBG_random", "TC_DRBG_random_source", "TC_DRBG_random, drbg"),
                ("DRBG_random", "TC_FFI_drbg_random", "random.fill(random.context, output.data"),
                ("APDU_command_size", "TC_FFI_apdu_command_size", "*size = form.size"),
                ("APDU_command_size", "TC_FFI_apdu_command_size", "ne, cla"),
                ("APDU_channel_init", "TC_FFI_apdu_channel_init", "&options, scratch"),
                ("APDU_channel_init", "TC_FFI_apdu_channel_restrict", "max_command, max_response"),
                ("APDU_transceive", "TC_FFI_apdu_exchange_begin", "ne, cla, ins, p1, p2"),
                ("APDU_transceive", "publish_command", "next.response.capacity"),
                ("APDU_transceive", "TC_FFI_apdu_exchange_resume", "*sw = response.sw"),
                ("APDU_transceive_proprietary", "TC_FFI_apdu_exchange_begin",
                 "kind == TC_FFI_APDU_PROPRIETARY"),
                ("APDU_command_size", "TC_FFI_apdu_command_size", "TC_APDU_command_size(&command"),
                ("AES_ctx_clear", "ffi_workspace_clear", "workspace->capacity"),
                ("DES_ctx_clear", "TC_FFI_cipher_init", "memcpy(storage + HEADER"),
                ("ChaCha20_ctx_clear", "TC_FFI_stream_cipher_init", "TC_secure_zero(&state"),
                ("SCP01_session_clear", "TC_FFI_scp_tdea_session_init", "initialize_tdea(0,"),
                ("SCP01_session_clear", "initialize_tdea", "&storage->scratch"),
                ("SCP02_session_clear", "TC_FFI_scp_tdea_session_clear", "sizeof *storage"),
                ("SCP03_session_clear", "TC_FFI_scp03_session_clear", "&scp03"),
                ("SCP11_session_clear", "session_clear", "ops->protocol")):
            with self.subTest(public=public, fragment=fragment):
                def mutate(path, definitions):
                    graph, bodies = host.functions(path, definitions)
                    if function in bodies:
                        body = bodies[function].replace(host.compact(fragment), "0")
                        bodies = {**bodies, function: body}
                    return graph, bodies

                self.assertNotIn("TC_" + public, host.shims(self.exports, self.definitions, mutate))

    def test_lost_proprietary_handler(self):
        def removed(path, definitions):
            graph, bodies = host.functions(path, definitions)
            if path == "src/apdu_channel.c":
                name = "TC_APDU_exchange_resume"
                graph = {**graph, name: graph[name] - {"accept_proprietary"}}
            return graph, bodies

        remaining = host.shims(self.exports, self.definitions, removed)
        self.assertEqual(self.verified - remaining, {"TC_APDU_transceive_proprietary"})

    def test_lost_call(self):
        def removed(path, definitions):
            graph, bodies = host.functions(path, definitions)
            return {**graph, "session_clear": set()}, bodies

        remaining = host.shims(self.exports, self.definitions, removed)
        self.assertEqual(self.verified - remaining, {"TC_SCP03_session_clear", "TC_SCP11_session_clear"})


if __name__ == "__main__":
    unittest.main()
