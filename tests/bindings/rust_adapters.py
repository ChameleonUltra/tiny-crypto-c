# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Evidence for indirect calls in the safe Rust crate."""
from functools import lru_cache
from pathlib import Path
import re

from null_guard import generate


def source_tokens(source):
    # Discard documentation examples and quoted names. Preserve argument
    # positions in macro calls by replacing strings with a single token.
    tokens = re.sub(r'//[^\n]*|/\*.*?\*/|r#+".*?"#+|"(?:\\.|[^"\\])*"',
                    lambda m: " " if m[0].startswith("/") else '""', source, flags=re.S)
    for alias in re.findall(r"\buse\s+tiny_crypto_c_sys\s+as\s+(\w+);", tokens):
        tokens = re.sub(rf"\b{alias}::", "sys::", tokens)
    return tokens


def macro_calls(tokens):
    """Recognize simple local macros dispatching a positional argument to sys."""
    calls = set()
    # Leave nested invocations and repeated argument groups as literal evidence.
    for name, parameters, body in re.findall(
            r"^macro_rules!\s+(\w+)\s*\{\s*\((.*?)\)\s*=>\s*\{(.*?)^\}",
            tokens, re.M | re.S):
        fields = parameters.split(",")
        dispatched = set(re.findall(r"\bsys::\$(\w+)\s*\(", body))
        indexes = [i for i, field in enumerate(fields)
                   if (match := re.fullmatch(r"\s*\$(\w+):ident\s*", field))
                   and match[1] in dispatched]
        for args in re.findall(rf"\b{name}!\s*\(([^()]*)\)", tokens):
            values = args.rstrip().rstrip(",").split(",")
            if len(fields) == len(values):
                calls.update(values[i].strip() for i in indexes
                             if re.fullmatch(r"\s*TC_\w+\s*", values[i]))
    return calls


def references(node):
    declaration = node.get("referencedDecl", {})
    if declaration.get("kind") == "FunctionDecl":
        yield declaration["name"]
    for child in node.get("inner", ()):
        yield from references(child)


def reachable(graph, *roots):
    seen = set()
    pending = list(roots)
    while pending:
        name = pending.pop()
        if name not in seen:
            seen.add(name)
            pending.extend(graph.get(name, ()))
    return seen


def reviewed_routes():
    """Yield source, public operation, required adapters and shared implementation."""
    for cipher in ("AES", "DES"):
        prefix = f"TC_{cipher}_"
        key = f"tc_{cipher.lower()}_binding_"
        stream = "tc_aes_iv_" if cipher == "AES" else key
        source = cipher.lower()
        for direction in ("encrypt", "decrypt"):
            core = ("tc_aes_cipher_rounds" if direction == "encrypt" else "tc_aes_inverse_rounds")
            if cipher == "DES":
                core = "tc_des_block_" + direction
            yield source, prefix + "ECB_" + direction, (key + direction + "_block",), (core,)
            for suffix in ("", "_inverse") if cipher == "DES" else ("",):
                mode = "CBC_" + direction + suffix
                yield (source, prefix + mode, (stream + mode.lower(),),
                       ("tc_block_cbc_" + direction,))
        for mode in ("CTR", "OFB"):
            yield (source, prefix + mode + "_crypt", (stream + mode.lower() + "_apply",),
                   ("tc_block_" + mode.lower() + "_crypt",))
    yield "aes", "TC_AES_key_init", ("tc_aes_binding_key_init",), ("tc_aes_key_expansion",)
    # A Rust key owns only the expanded schedule. A new borrow starts a
    # message. Verify the Rust half of this split separately in state_routes.
    yield "aes", "TC_AES_init", ("tc_aes_binding_key_init",), ("tc_aes_key_expansion",)
    yield "des", "TC_DES_init", ("tc_des_binding_key_init",), ("tc_des_schedule_key",)
    for cipher in ("aes", "des"):
        yield cipher, f"TC_{cipher.upper()}_ctx_clear", ("TC_secure_zero",), ("TC_secure_zero",)
    yield "aes", "TC_AES_key_ctx_clear", ("TC_secure_zero",), ("TC_secure_zero",)
    yield "drbg_random", "TC_DRBG_random_source", ("TC_DRBG_random",), ("TC_DRBG_random",)
    yield ("cms_path", "TC_CMS_credential_validate", ("TC_CMS_validate",),
           ("tc_cms_credential_validate_internal",))
    yield ("x509_path", "TC_X509_path_validate", ("TC_X509_path_validate_with_anchor",),
           ("tc_x509_path_validate_anchor",))
    yield ("scp_aes_message", "TC_SCP11_messaging_init", ("TC_SCP11_messaging_init_with_policy",),
           ("TC_SCP11_messaging_init_with_policy",))
    for width in (1, 8, 64):
        for direction in ("encrypt", "decrypt"):
            yield ("des", f"TC_DES_CFB{width}_{direction}",
                   (f"tc_des_binding_cfb{width}_{direction}",), (f"tc_des_cfb{width}_apply",))

    # Channel borrows the transport in Rust. Both modes use the manual C
    # exchange API and share command validation and response publication.
    yield ("apdu_channel", "TC_APDU_channel_init", ("TC_APDU_channel_init_manual",),
           ("channel_init",))
    exchange = ("TC_APDU_exchange_begin", "TC_APDU_exchange_resume")
    yield ("apdu_channel", "TC_APDU_transceive", exchange,
           ("transceive_check", "sequence_init", "sequence_accept", "publish_answer"))
    yield ("apdu_channel", "TC_APDU_transceive_proprietary", exchange,
           ("transceive_check", "accept_proprietary", "publish_answer"))

    for operation, core in (("select", "selection"), ("get_data", "data")):
        yield ("piv_" + operation, "TC_PIV_" + operation,
               (f"tc_piv_{operation}_begin", f"tc_piv_{operation}_finish"),
               (core + "_prepare", core + "_finish"))
    verify = ("tc_piv_verify_begin", "tc_piv_verify_finish")
    yield "piv_verify", "TC_PIV_verify_status", verify, ("query_check", "query_result")
    yield ("piv_verify", "TC_PIV_pin_verify",
           (*verify, "tc_piv_pin_check", "tc_piv_pin_retry_check", "tc_piv_pin_pad"),
           ("verify_command", "verify_answer", "submitted_result"))
    yield ("piv_inventory", "TC_PIV_inventory_read",
           ("tc_piv_inventory_init", "tc_piv_inventory_begin", "tc_piv_inventory_finish"),
           ("inventory_init", "inventory_next", "inventory_received"))
    yield ("piv_discovery_get", "TC_PIV_discovery_get",
           ("tc_piv_discovery_begin", "tc_piv_discovery_finish"),
           ("discovery_request_valid", "discovery_finish"))
    yield ("piv_sm_key_request", "TC_PIV_SM_key_request",
           ("tc_piv_sm_key_request_begin", "tc_piv_sm_key_request_finish"),
           ("prepare_request", "finish_request"))
    yield ("piv_vci", "TC_PIV_vci_establish",
           ("tc_piv_vci_prepare", "tc_piv_pairing_begin", "tc_piv_pairing_finish"),
           ("prepare_vci", "finish_pairing"))
    for name, begin in (("PIV", "tc_piv_key_proof_begin"),
                        ("TWIC_nexgen", "tc_twic_nexgen_key_proof_begin")):
        yield ("piv_key_proof", f"TC_{name}_key_prove", (begin, "tc_piv_key_proof_finish"),
               ("prepare_proof", "finish_proof", "proof_response"))
    for source, public in (("piv_link", "TC_PIV_link_info_get"),
                           ("piv_security", "TC_PIV_security_group_find"),
                           ("x509_time", "TC_X509_time_check")):
        yield source, public, (public.lower(),), (public.lower(),)
    yield ("piv_sm_apdu", "TC_PIV_link_unsecure", ("tc_piv_link_unsecure_scoped",),
           ("TC_PIV_link_unsecure",))


@lru_cache(None)
def routes():
    """Check each pair against the C bodies, including function pointer arguments."""
    definitions = generate.feature_definitions()
    # DES binding masks default to none even with the public switches enabled.
    for name, feature in generate.feature_registry.features().items():
        if name.startswith("TC_DES_BINDING_") and name.endswith("_WIDTHS"):
            widths = next(v["value"] for v in feature["values"] if v["name"] == "des-tdea2-tdea3")
            definitions.append(f"-D{name}={widths}")

    graphs = {}
    verified = {}
    for source, public, adapters, cores in reviewed_routes():
        if source not in graphs:
            graph = {}
            files = {"aes": ("aes", "aes_modes", "aes_bindings", "common"),
                     "cms_path": ("cms_path", "validation"),
                     "des": ("des_modes", "des_bindings", "common")}.get(source, (source,))
            for file in files:
                ast = generate.translation_unit("clang", f'#include "{file}.c"\n',
                                                definitions=definitions)
                for node in ast["inner"]:
                    if node["kind"] == "FunctionDecl" and any(
                            child["kind"] == "CompoundStmt" for child in node.get("inner", ())):
                        graph[node["name"]] = set(references(node))
            graphs[source] = graph
        graph = graphs[source]
        if ({public, *adapters} <= graph.keys()
                and set(cores) <= reachable(graph, public) & reachable(graph, *adapters)):
            verified[public] = set(adapters)
    return verified


def compact(tokens):
    return re.sub(r",(?=[})])", "", re.sub(r"\s+", "", tokens))


def rust_module(name):
    root = Path(__file__).resolve().parents[2] / "bindings/rust/safe/src"
    return compact(source_tokens((root / f"{name}.rs").read_text()))


def stream_constructors(cipher, source, width):
    """Each borrow must supply fresh state, including the partial-block cursor."""
    def constructs(method, state, argument="iv"):
        signature = compact(f"pub fn {method}(&self, {argument}: [u8; {width}])")
        body = source.partition(signature)[2].partition("pubfn")[0]
        return compact(state) in body

    if not constructs("ctr", f"tc_{cipher}_ctr_stream {{counter, keystream: [0; {width}], "
                      f"used: {width}, exhausted: 0}}", "counter"):
        return False
    if not constructs("ofb", f"tc_{cipher}_ofb_stream {{feedback: iv, used: {width}}}"):
        return False
    if compact(f"tc_{cipher}_cbc_stream {{iv, active: 1}}") not in source:
        return False
    for direction in ("encryptor", "decryptor"):
        if cipher == "aes":
            if not constructs("cbc_" + direction, "tc_aes_cbc_stream {iv, active: 1}"):
                return False
        else:
            for mode in ("cbc_", "cbc_inverse_"):
                if not constructs(mode + direction, "CbcSession::new(self.prepared(), iv,"):
                    return False
            for mode in ("cfb1_", "cfb8_"):
                if not constructs(mode + direction, "tc_des_cfb_stream {iv}"):
                    return False
            if not constructs("cfb64_" + direction, "tc_des_cfb64_stream {iv, finished: 0}"):
                return False
    return True


def wipes(source, owner, address, length):
    return compact(f"Drop for {owner} {{ fn drop(&mut self) {{ unsafe {{ "
                   f"sys::TC_secure_zero({address}.cast(), {length})") in source


def state_routes(verified, read=rust_module):
    """Require ownership-specific evidence where no combined C context exists."""
    aes, modes, des = (read(name) for name in ("aes_key", "modes", "des"))
    if compact("pub fn new(key: &[u8; $key]) -> Result<Self, Error> { Self::expand(key) }") not in aes:
        verified.discard("TC_AES_init")
    if compact("pub fn new(key: &[u8; $key_bytes]) -> Result<Self, Error> { Self::prepare(key) }") not in des:
        verified.discard("TC_DES_init")
    if not wipes(aes, "AesKey<S>", "self.0.as_mut_ptr()", "S"):
        verified.difference_update({"TC_AES_key_ctx_clear", "TC_AES_ctx_clear"})
    streams = (("cbc_encrypt", "CbcEncryptor"), ("cbc_decrypt", "CbcDecryptor"),
               ("ctr", "Ctr"), ("ofb", "Ofb"))
    if (not wipes(modes, "$session<'_>", "(&mut self.stream as *mut $state)",
                  "core::mem::size_of::<$state>()")
            or not all(compact(f"wipe_stream!(tc_aes_{mode}, {owner}, "
                               f"sys::tc_aes_{mode.split('_')[0]}_stream)") in modes
                       for mode, owner in streams)):
        verified.discard("TC_AES_ctx_clear")
    if (not wipes(des, "DesKey<KEY_BYTES, ROUND_KEYS>", "(self as *mut Self)",
                  "core::mem::size_of::<Self>()")
            or not wipes(des, "Stream<'_, State, Apply>", "self.state.as_mut_ptr()",
                         "core::mem::size_of::<State>()")):
        verified.discard("TC_DES_ctx_clear")
    if compact("impl Entropy for Drbg<'_> { fn fill(&mut self, output: &mut [u8]) "
               "-> Result<(), EntropyError> { if unsafe { sys::TC_DRBG_random("
               "self.state.as_mut_ptr().cast(), output.as_mut_ptr(), output.len())") not in read("drbg"):
        verified.discard("TC_DRBG_random_source")
    # The native set_iv routines copy fields directly. Check the equivalent
    # Rust state and require every stream consumer to reach its native core.
    for cipher, source, width in (("AES", modes, 16), ("DES", des, 8)):
        prefix = f"TC_{cipher}_"
        modes_used = {"CBC_encrypt", "CBC_decrypt", "CTR_crypt", "OFB_crypt"}
        if cipher == "DES":
            modes_used.update({"CBC_encrypt_inverse", "CBC_decrypt_inverse"})
            modes_used.update(f"CFB{bits}_{way}" for bits in (1, 8, 64) for way in ("encrypt", "decrypt"))
        if (all(prefix + mode in verified for mode in modes_used)
                and stream_constructors(cipher.lower(), source, width)):
            verified.add(prefix + "set_iv")
    return verified


def shims(exposed, used):
    consumed = exposed & used
    return state_routes({public for public, adapters in routes().items() if adapters <= consumed})
