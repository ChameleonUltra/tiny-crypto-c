# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Mutation tests for safe Rust operation evidence."""
import unittest

from bindings import rust_adapters as rust


class RustAdapterTests(unittest.TestCase):
    def test_shared_cores_need_both_binding_and_call(self):
        for public, adapter in (
                ("TC_AES_init", "tc_aes_binding_key_init"),
                ("TC_DES_init", "tc_des_binding_key_init"),
                ("TC_AES_ctx_clear", "TC_secure_zero"),
                ("TC_AES_key_ctx_clear", "TC_secure_zero"),
                ("TC_DES_ctx_clear", "TC_secure_zero"),
                ("TC_DRBG_random_source", "TC_DRBG_random"),
                ("TC_CMS_credential_validate", "TC_CMS_validate"),
                ("TC_X509_path_validate", "TC_X509_path_validate_with_anchor"),
                ("TC_SCP11_messaging_init", "TC_SCP11_messaging_init_with_policy")):
            with self.subTest(public=public):
                self.assertIn(public, rust.shims({adapter}, {adapter}))
                self.assertNotIn(public, rust.shims(set(), {adapter}))
                self.assertNotIn(public, rust.shims({adapter}, set()))

    def test_incomplete_stream_support(self):
        adapters = set.union(*rust.routes().values())
        for cipher, adapter in (("AES", "tc_aes_iv_ctr_apply"), ("DES", "tc_des_binding_cfb1_encrypt")):
            with self.subTest(cipher=cipher):
                public = f"TC_{cipher}_set_iv"
                self.assertIn(public, rust.shims(adapters, adapters))
                self.assertNotIn(public, rust.shims(adapters - {adapter}, adapters))
                self.assertNotIn(public, rust.shims(adapters, adapters - {adapter}))

    def test_state_mutations(self):
        for public, module, token in (
                ("TC_AES_init", "aes_key", "Self::expand(key)"),
                ("TC_DES_init", "des", "Self::prepare(key)"),
                ("TC_AES_key_ctx_clear", "aes_key", "self.0.as_mut_ptr().cast(), S"),
                ("TC_AES_ctx_clear", "modes", "wipe_stream!(tc_aes_ctr"),
                ("TC_DES_ctx_clear", "des", "self.state.as_mut_ptr().cast()"),
                ("TC_DES_ctx_clear", "des", "(self as *mut Self).cast()"),
                ("TC_DRBG_random_source", "drbg", "output.as_mut_ptr(), output.len()"),
                ("TC_AES_set_iv", "modes", "used: 16, exhausted: 0"),
                ("TC_AES_set_iv", "modes", "feedback: iv"),
                ("TC_DES_set_iv", "des", "iv, finished: 0"),
                ("TC_DES_set_iv", "des", "CbcSession::new(self.prepared(), iv,")):
            with self.subTest(public=public, token=token):
                def mutate(name):
                    source = rust.rust_module(name)
                    return source.replace(rust.compact(token), "0", 1) if name == module else source

                self.assertIn(public, rust.state_routes(set(rust.routes())))
                self.assertNotIn(public, rust.state_routes(set(rust.routes()), mutate))


if __name__ == "__main__":
    unittest.main()
