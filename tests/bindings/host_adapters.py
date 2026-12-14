# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Reviewed public host operations with a shared native implementation."""
from functools import lru_cache
from pathlib import Path
import re

from null_guard import generate
from bindings.rust_adapters import reachable, references, reviewed_routes

ROOT = Path(__file__).resolve().parents[2]


def compact(source):
    return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\s+', "", source, flags=re.S)


@lru_cache(None)
def functions(path, definitions):
    """Collect only compiled definitions, keeping static names local to their unit."""
    source = (ROOT / path).read_bytes()
    tree = generate.translation_unit("clang", f'#include "{ROOT / path}"\n',
                                     definitions=definitions)
    graph, bodies = {}, {}
    for node in tree["inner"]:
        if node["kind"] != "FunctionDecl":
            continue
        for block in node.get("inner", ()):
            if block["kind"] != "CompoundStmt":
                continue
            name = node["name"]
            graph[name] = set(references(block))
            span = block["range"]
            # This inline helper lives in a header, so its byte offsets
            # are relative to the header rather than to the C source.
            if name == "ffi_workspace_clear":
                content = (ROOT / "ffi/internal_ffi.h").read_bytes()
            elif span["begin"].get("includedFrom", {}).get("file") == "<stdin>":
                content = source
            else:
                continue
            begin, end = span["begin"]["offset"], span["end"]["offset"]
            bodies[name] = compact(content[begin:end + 1].decode())
    return graph, bodies


def shims(exposed, definitions, load=functions):
    """Require a public export, a live call path and the reviewed data flow."""
    verified = set()
    definitions = tuple(definitions)

    def check(path, name, core, *fragments):
        graph, bodies = load(path, definitions)
        return (name in bodies and (core is None or core in reachable(graph, name))
                and all(compact(fragment) in bodies[name] for fragment in fragments))

    def host(file, name, core, *fragments):
        export = "TC_FFI_" + name
        return export in exposed and check(f"ffi/{file}.c", export, core, *fragments)

    # The host uses the same random source a native consumer would pass to
    # a primitive. Check the callback, its context and the actual invocation.
    if (check("src/drbg_random.c", "TC_DRBG_random_source", "TC_DRBG_random",
              "TC_random_source source = {TC_DRBG_random, drbg};", "return source;")
            and host("drbg", "drbg_random", "TC_DRBG_random_source",
                     "TC_DRBG* drbg = state->data;",
                     "const TC_random_source random = TC_DRBG_random_source(drbg);",
                     "TC_status result = random.fill(random.context, output.data, output.capacity);",
                     "return finish(drbg, result == TC_OK ? TC_RESULT_OK : TC_RESULT_ERROR);")):
        verified.add("TC_DRBG_random")

    # Command size has a second proprietary mode on the host. Its standard
    # branch must forward caller data, Ne, CLA and format, and publish on OK.
    size = "if (result == TC_APDU_OK) *size = form.size;"
    if (check("src/apdu_encode.c", "TC_APDU_command_size", "tc_apdu_command_check",
              "tc_apdu_command_check(command, format, &form, 0)", size)
            and host("apdu", "apdu_command_size", "tc_apdu_command_check",
                     "{ffi_bytes(data), ne, cla, 0, 0, 0}",
                     "if (kind == TC_FFI_APDU_STANDARD) return ffi_result("
                     "TC_APDU_command_size(&command, command_format(format), size));",
                     "tc_apdu_command_check(&command, command_format(format), &form, 1)",
                     size, "return ffi_result(result);")):
        verified.add("TC_APDU_command_size")

    # Host clients drive the same split exchange as safe Rust. The initial
    # restrictions are applied separately, before the first transmission.
    initialized = (
        host("apdu", "apdu_channel_init", "TC_APDU_channel_init_manual",
             "TC_APDU_channel_init_manual(&state->native, &options, scratch)",
             "TC_APDU_SHORT : TC_APDU_EXTENDED, 0, exchanges, 0, 0")
        and host("apdu", "apdu_channel_restrict", "TC_APDU_channel_restrict",
                 "TC_APDU_channel_restrict(&state->native, max_command, max_response, "
                 "plain_cla ? TC_APDU_GET_RESPONSE_PLAIN_CLA : 0)"))
    exchange = (
        initialized
        and host("apdu", "apdu_exchange_begin", "TC_APDU_exchange_begin",
                 "memcpy(saved, data.data, data.length);",
                 "{{saved, data.length}, ne, cla, ins, p1, p2}",
                 "TC_APDU_exchange_begin(&state->native, &state->exchange, &command, "
                 "response, kind == TC_FFI_APDU_PROPRIETARY, &next)",
                 "publish_command(state, next, frame, offered);")
        and check("ffi/apdu.c", "publish_command", None, "state->pending = next.response;",
                  "*frame = (TC_FFI_bytes){next.command.data, next.command.length};",
                  "*offered = next.response.capacity;")
        and host("apdu", "apdu_exchange_resume", "TC_APDU_exchange_resume",
                 "memcpy(state->pending.data, answer.data, answer.length);",
                 "TC_APDU_exchange_resume(&state->exchange, answer.length, &next, &response)",
                 "publish_command(state, next, frame, offered);",
                 "*frame = (TC_FFI_bytes){response.data.data, response.data.length};",
                 "*offered = 0;", "*sw = response.sw;")
        and host("apdu", "apdu_exchange_abort", "TC_APDU_exchange_abort",
                 "TC_APDU_exchange_abort(&state->exchange);"))
    graph, _ = load("src/apdu_channel.c", definitions)
    for source, public, adapters, cores in reviewed_routes():
        if source != "apdu_channel":
            continue
        ready = initialized if public == "TC_APDU_channel_init" else exchange
        if (ready and {public, *adapters} <= graph.keys()
                and set(cores) <= reachable(graph, public) & reachable(graph, *adapters)):
            verified.add(public)

    # The public clear operation wipes the complete caller-owned workspace.
    # Require each context to be constructible in that same workspace.
    if (host("cipher", "cipher_clear", "ffi_workspace_clear",
             "return ffi_workspace_clear(workspace, 1);")
            and check("ffi/cipher.c", "ffi_workspace_clear", "TC_secure_zero",
                      "TC_secure_zero(workspace->data, workspace->capacity);")):
        for name, file in (("AES", "aes"), ("AES_key", "aes"), ("DES", "des_modes"),
                           ("ChaCha20", "stream"), ("Salsa20", "stream")):
            public = f"TC_{name}_ctx_clear"
            stream = file == "stream"
            family = "stream_cipher" if stream else "cipher"
            length = "required - HEADER" if stream else "size"
            context = f"sizeof(struct TC_{name}_ctx)"
            if stream:
                sized = host("cipher", family + "_workspace_size", None, "return HEADER + " + context)
            else:
                sized = (host("cipher", family + "_workspace_size", "state_size")
                         and check("ffi/cipher.c", "state_size", None, context))
            if (sized and check(f"src/{file}.c", public, "TC_secure_zero")
                    and host("cipher", family + "_init", f"TC_{name}_init",
                             "storage = workspace->data;",
                             f"memcpy(storage + HEADER, &state, {length});",
                             "TC_secure_zero(&state, sizeof state);")):
                verified.add(public)

    # Both the session and its scratch must belong to the allocation wiped
    # by the common TDEA clear operation.
    for protocol in ("01", "02"):
        public = f"TC_SCP{protocol}_session_clear"
        if (check(f"src/scp{protocol}.c", public, "TC_secure_zero",
                  "TC_secure_zero(session->workspace, sizeof *session->workspace);",
                  "TC_secure_zero(session, sizeof *session);")
                and host("scp_tdea", "scp_tdea_session_size", None,
                         f"case TC_FFI_SCP{protocol}: return sizeof(tdea_storage);")
                and host("scp_tdea", "scp_tdea_session_init", "initialize_tdea",
                         "return initialize_tdea(0, workspace, configuration, challenges);")
                and check("ffi/scp_tdea.c", "initialize_tdea", f"TC_SCP{protocol}_session_init",
                         f"TC_SCP{protocol}_session_init(&storage->session.scp{protocol}, "
                         "&request, &storage->scratch)")
                and host("scp_tdea", "scp_tdea_session_clear", "TC_secure_zero",
                         "storage = storage_from(workspace);", "TC_secure_zero(storage, sizeof *storage);")):
            verified.add(public)

    for protocol in ("03", "11"):
        public = f"TC_SCP{protocol}_session_clear"
        core = "tc_scp_aes_session_clear"
        if (check("src/scp_aes_message.c", public, core,
                  f"{core}(TC_SCP{protocol}_SESSION_MAGIC, storage);")
                and host("scp_aes", f"scp{protocol}_session_clear", core,
                         f"return session_clear(&scp{protocol}, workspace);")
                and check("ffi/scp_aes.c", "session_clear", core,
                          "return ffi_result(tc_scp_aes_session_clear(ops->protocol, "
                          "ffi_buffer(*workspace)));")):
            verified.add(public)
    return verified
