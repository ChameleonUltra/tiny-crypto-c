# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the installed C ABI from Python, Rust, and .NET."""

import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bindings" / "python"))

from _tiny_crypto_session import (
    ABI_VERSION, _Span as ByteSpan, _Workspace as Workspace, _Limits, _Trust,
    _ValidationReport, _CardCertificateRequest, _CmsRequest, _Entropy,
)
from tiny_crypto_scp_tdea import (
    _SIGNATURES as TDEA_SIGNATURES, _Configuration as TdeaConfiguration,
    _Challenges as TdeaChallenges, _Command as TdeaCommand,
)
from tiny_crypto import _SIGNATURES as CRYPTO_SIGNATURES
from tiny_crypto_osdp import _SIGNATURES as OSDP_SIGNATURES
from tiny_crypto_scp11 import _TRANSCRIPT_SIGNATURES
from tiny_crypto_scp03 import _key_signatures

SHA256, P192, P256, P384 = 3, 192, 256, 384
OK, ARGUMENT, LIMIT, UNSUPPORTED, INVALID = range(5)
LIBRARY_NAME = "tiny-crypto-c-ffi"
CLIENTS = Path(__file__).resolve().parent

# RFC 6979 A.2.5, P-256 and SHA-256, message "sample". The point has the
# SEC 1 uncompressed prefix and the signature is the concatenation of r and s.
PUBLIC_KEY = (
    "04"
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
)
DIGEST = "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf"
SIGNATURE = (
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
)
EMPTY_DIGEST = bytes.fromhex(
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)


SCP11_AUTHORIZE = ctypes.CFUNCTYPE(
    ctypes.c_int32, ctypes.c_void_p, *([ctypes.c_uint8] * 4),
    ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
)


class Scp11Policy(ctypes.Structure):
    _fields_ = [("authorize", SCP11_AUTHORIZE), ("context", ctypes.c_void_p)]


class Scp11AuthCommand(ctypes.Structure):
    _fields_ = [
        ("curve", ctypes.c_uint32), ("variant", ctypes.c_uint32), ("key_version", ctypes.c_uint8),
        ("key_usage", ctypes.c_uint8), ("key_length", ctypes.c_uint8), ("host_id", ByteSpan),
        ("ca_klcc_id", ByteSpan), ("ephemeral_public", ByteSpan),
    ]


class Scp11Configuration(ctypes.Structure):
    _fields_ = [
        ("curve", ctypes.c_uint32), ("mode", ctypes.c_uint32), ("work_units", ctypes.c_uint32),
        ("key_version", ctypes.c_uint8), ("sin_or_group", ByteSpan), ("sdin", ByteSpan),
    ]


class Scp11HostRequest(ctypes.Structure):
    _fields_ = [
        ("status_word", ctypes.c_uint16), ("command", ByteSpan), ("response", ByteSpan),
        ("trusted_card", ByteSpan), ("static_private", ByteSpan), ("ephemeral_private", ByteSpan),
    ]


class Scp11CardRequest(ctypes.Structure):
    _fields_ = [
        ("command", ByteSpan), ("trusted_host", ByteSpan), ("static_private", ByteSpan),
        ("ephemeral_private", ByteSpan), ("card_public", ByteSpan),
    ]


class Scp03Configuration(ctypes.Structure):
    _fields_ = [
        ("implementation", ctypes.c_uint8), ("static_encryption", ByteSpan), ("static_mac", ByteSpan),
    ]


class Scp03Challenges(ctypes.Structure):
    _fields_ = [("host", ByteSpan), ("card", ByteSpan)]


def span(buffer):
    return ByteSpan(buffer, len(buffer))


def workspace_view(buffer):
    return Workspace(ctypes.addressof(buffer), ctypes.sizeof(buffer))


def check_layouts(library):
    records = (ByteSpan, Scp11AuthCommand, Scp11Configuration, Scp11HostRequest,
               Scp11CardRequest, Scp11Policy, Scp03Configuration, Scp03Challenges, TdeaConfiguration, TdeaChallenges,
               TdeaCommand, Workspace, _Limits, _Trust, _ValidationReport, _CardCertificateRequest,
               _CmsRequest, _Entropy)
    layout = library.TC_FFI_layout_matches
    for record, struct in enumerate(records, start=1):
        offsets = (ctypes.c_size_t * len(struct._fields_))(
            *(getattr(struct, field).offset for field, _ in struct._fields_)
        )
        size, alignment, count = ctypes.sizeof(struct), ctypes.alignment(struct), len(offsets)
        name = struct.__name__
        expect(f"{name} layout", layout(record, size, alignment, offsets, count), 1)
        expect(f"{name} size", layout(record, size + 1, alignment, offsets, count), 0)
        expect(f"{name} alignment", layout(record, size, alignment * 2, offsets, count), 0)
        expect(f"{name} null offsets", layout(record, size, alignment, None, count), 0)
        expect(f"{name} short offsets", layout(record, size, alignment, offsets, count - 1), 0)
        for index, (field, _) in enumerate(struct._fields_):
            offsets[index] += 1
            expect(f"{name}.{field} offset", layout(record, size, alignment, offsets, count), 0)
            offsets[index] -= 1
    expect("unknown layout", layout(999, 0, 0, None, 0), 0)


def configure_abi(library):
    byte_pointer = ctypes.POINTER(ctypes.c_uint8)
    size = ctypes.c_size_t
    identifier = ctypes.c_uint32
    status = ctypes.c_int32
    signatures = {
        **{f"TC_FFI_{name}": signature for name, signature in TDEA_SIGNATURES.items()},
        **{f"TC_FFI_scp11_{name}": signature for name, signature in _TRANSCRIPT_SIGNATURES.items()},
        **{f"TC_FFI_scp03_{name}": signature for name, signature in _key_signatures().items()},
        "TC_FFI_scp03_implementation_check": (status, [ctypes.c_uint8]),
        "TC_FFI_scp03_session_response_ne": (
            status, [ctypes.POINTER(Workspace), identifier, ctypes.POINTER(identifier)],
        ),
        "TC_FFI_scp11_session_response_ne": (
            status, [ctypes.POINTER(Workspace), identifier, ctypes.POINTER(identifier)],
        ),
        "TC_FFI_scp11_message_capacity": (
            status, [ctypes.POINTER(Workspace), identifier, ctypes.c_uint16, size, ctypes.POINTER(size)],
        ),
        "TC_FFI_scp03_message_capacity": (
            status, [ctypes.POINTER(Workspace), identifier, ctypes.c_uint16, size, ctypes.POINTER(size)],
        ),

        "TC_FFI_abi_version": (identifier, []),
        **{f"TC_FFI_{name}": signature for name, signature in CRYPTO_SIGNATURES.items()},
        "TC_FFI_scp11_auth_command": (
            status, [ctypes.POINTER(Scp11AuthCommand), ctypes.POINTER(Workspace),
                     ctypes.POINTER(size)],
        ),
        "TC_FFI_layout_matches": (identifier, [identifier, size, size, ctypes.POINTER(size), size]),
        "TC_FFI_scp11_messaging_init": (
            status, [ctypes.POINTER(Workspace), identifier, ctypes.c_uint8, ByteSpan, identifier,
                     identifier, ByteSpan, ByteSpan, ctypes.POINTER(Scp11Policy)],
        ),
        "TC_FFI_scp11_card_reply": (
            status, [ctypes.POINTER(Workspace), ctypes.POINTER(Workspace),
                     ctypes.POINTER(Scp11Configuration), ctypes.POINTER(Scp11CardRequest),
                     ctypes.POINTER(Scp11Policy), ctypes.POINTER(Workspace),
                     ctypes.POINTER(Workspace), ctypes.POINTER(size)],
        ),
        "TC_FFI_scp11_handshake_requirements": (
            status, [ctypes.POINTER(Scp11Configuration), ctypes.POINTER(ByteSpan),
                     ctypes.POINTER(size), ctypes.POINTER(size), ctypes.POINTER(size)],
        ),
        "TC_FFI_scp11_host_confirm": (
            status, [ctypes.POINTER(Workspace), ctypes.POINTER(Workspace),
                     ctypes.POINTER(Scp11Configuration), ctypes.POINTER(Scp11HostRequest),
                     ctypes.POINTER(Workspace)],
        ),
        **{f"TC_FFI_osdp_sc_{name}": signature for name, signature in OSDP_SIGNATURES.items()},
        "TC_FFI_scp11_session_size": (size, [size]),
        "TC_FFI_scp11_session_alignment": (size, [size]),
        "TC_FFI_scp11_ec_workspace_size": (size, [identifier]),
        "TC_FFI_scp11_ec_workspace_alignment": (size, [identifier]),
        "TC_FFI_scp11_session_clear": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp03_session_size": (size, [size]),
        "TC_FFI_scp03_session_alignment": (size, [size]),
        "TC_FFI_scp03_host_begin": (
            status, [ctypes.POINTER(Workspace), ctypes.POINTER(Scp03Configuration),
                     ctypes.POINTER(Scp03Challenges), ctypes.POINTER(ByteSpan)],
        ),
        "TC_FFI_scp03_card_begin": (
            status, [ctypes.POINTER(Workspace), ctypes.POINTER(Scp03Configuration),
                     ctypes.POINTER(Scp03Challenges), ctypes.POINTER(Workspace),
                     ctypes.POINTER(size)],
        ),
        "TC_FFI_scp03_session_clear": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp03_session_begin_rmac": (status, [ctypes.POINTER(Workspace), ctypes.c_uint8]),
        "TC_FFI_scp03_session_end_rmac": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp03_session_abort": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp11_session_abort": (status, [ctypes.POINTER(Workspace)]),
        "TC_FFI_scp03_host_external_command": (
            status, [ctypes.POINTER(Workspace), ctypes.c_uint8, ctypes.c_uint8,
                     ctypes.POINTER(Workspace), ctypes.POINTER(size)],
        ),
        "TC_FFI_scp03_card_external_accept": (
            status, [ctypes.POINTER(Workspace), ctypes.c_uint8, ctypes.c_uint8,
                     ctypes.c_uint8, ctypes.c_uint8, byte_pointer, size],
        ),
        "TC_FFI_scp03_host_external_finish": (
            status, [ctypes.POINTER(Workspace), ctypes.c_uint16],
        ),
        **{
            f"TC_FFI_{protocol}_command_{operation}": (
                status, [ctypes.POINTER(Workspace), byte_pointer, ctypes.c_uint8, ctypes.c_uint8,
                         ctypes.c_uint8, byte_pointer, size, byte_pointer, size,
                         ctypes.POINTER(size)],
            )
            for protocol in ("scp03", "scp11")
            for operation in ("protect", "unprotect")
        },
        **{
            f"TC_FFI_{protocol}_response_{operation}": (
                status, [ctypes.POINTER(Workspace), ctypes.c_uint16, byte_pointer, size,
                         byte_pointer, size, ctypes.POINTER(size)],
            )
            for protocol in ("scp03", "scp11")
            for operation in ("protect", "unprotect")
        },
    }
    for name, (result, arguments) in signatures.items():
        function = getattr(library, name)
        function.restype = result
        function.argtypes = arguments
    return set(signatures)


def expect(label, actual, expected):
    if actual != expected:
        raise AssertionError(f"{label}: got {actual!r}, expected {expected!r}")


def check_exports(library, path, expected):
    for name in ("TC_SHA256_digest", "TC_ECDSA_verify_digest", "tc_internal_writes_disjoint"):
        expect(f"native symbol {name} visible through ctypes", hasattr(library, name), False)

    nm = shutil.which("nm")
    if nm and sys.platform == "darwin":
        result = subprocess.check_output([nm, "-gUj", str(path)], text=True)
        exports = {name[1:] for name in result.splitlines() if name.startswith("_")}
    elif nm and sys.platform.startswith("linux"):
        result = subprocess.check_output([nm, "-D", "-g", "--defined-only", str(path)], text=True)
        exports = {line.split()[-1] for line in result.splitlines() if line.strip()}
    else:
        return
    expect("shared library exports", exports, expected)


def check_scp11_storage(library, enabled):
    parse_rules = library.TC_FFI_scp11_authorizations_parse
    layout = (ctypes.c_size_t * 4)(1, 2, 3, 4)
    value = ByteSpan.borrow(bytes.fromhex("e300"))
    if enabled:
        expect("SCP11 short BF20 layout", parse_rules(value, layout, 3), LIMIT)
        expect("SCP11 null BF20 layout", parse_rules(value, None, 4), ARGUMENT)
        overlap = ByteSpan(ctypes.cast(layout, ctypes.POINTER(ctypes.c_uint8)), 2)
        expect("SCP11 overlapping BF20 layout", parse_rules(overlap, layout, 4), ARGUMENT)
        expect("SCP11 BF20 failure preserves output", list(layout), [1, 2, 3, 4])
        expect("SCP11 empty registry", parse_rules(value, layout, 4), OK)
        expect("SCP11 absent system", list(layout), [2, 0, ctypes.c_size_t(-1).value, 0])
    else:
        expect("SCP11 disabled BF20 parser", parse_rules(value, layout, 4), UNSUPPORTED)
        expect("SCP11 disabled BF20 layout", list(layout), [1, 2, 3, 4])

    size = library.TC_FFI_scp11_session_size(16)
    alignment = library.TC_FFI_scp11_session_alignment(16)
    ec_size = library.TC_FFI_scp11_ec_workspace_size(P256)
    ec_alignment = library.TC_FFI_scp11_ec_workspace_alignment(P256)
    for label, value in (
        ("session size", size), ("session alignment", alignment),
        ("EC size", ec_size), ("EC alignment", ec_alignment),
    ):
        expect(f"SCP11 {label} available", bool(value), enabled)
    expect("SCP11 unknown key width", library.TC_FFI_scp11_session_size(15), 0)
    expect("SCP11 unknown EC curve", library.TC_FFI_scp11_ec_workspace_size(0), 0)
    expect("SCP11 P-192 EC workspace", library.TC_FFI_scp11_ec_workspace_alignment(192), 0)
    clear = library.TC_FFI_scp11_session_clear
    if not enabled:
        expect("SCP11 disabled storage cleanup", clear(None), UNSUPPORTED)
        return

    expect("SCP11 null workspace", clear(None), ARGUMENT)
    data = ctypes.create_string_buffer(size + alignment)
    address = ctypes.addressof(data)
    aligned_address = address + (-address % alignment)
    workspace = Workspace(aligned_address, size)
    ctypes.memset(aligned_address, 0xa5, size)
    if alignment > 1:
        misaligned = Workspace(aligned_address + 1, size)
        expect("SCP11 misaligned workspace", clear(ctypes.byref(misaligned)), ARGUMENT)
    overlapping = Workspace()
    overlapping.data = ctypes.addressof(overlapping)
    overlapping.capacity = ctypes.sizeof(overlapping)
    expect("SCP11 overlapping descriptor", clear(ctypes.byref(overlapping)), ARGUMENT)
    expect("SCP11 storage cleanup", clear(ctypes.byref(workspace)), OK)
    expect("SCP11 storage wiped", ctypes.string_at(aligned_address, size), bytes(size))


def check_scp11_host(library, enabled):
    encode = library.TC_FFI_scp11_auth_command
    confirm = library.TC_FFI_scp11_host_confirm
    if not enabled:
        expect("SCP11 disabled command encoding", encode(None, None, None), UNSUPPORTED)
        expect("SCP11 disabled handshake sizing",
               library.TC_FFI_scp11_handshake_requirements(None, None, None, None, None),
               UNSUPPORTED)
        expect("SCP11 disabled host confirmation",
               confirm(None, None, None, None, None), UNSUPPORTED)
        return

    def native_bytes(value):
        data = bytes.fromhex(value)
        return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)

    def aligned_workspace(size, alignment):
        data = ctypes.create_string_buffer(size + alignment - 1)
        address = ctypes.addressof(data)
        return data, Workspace(address + (-address % alignment), size)

    # Samsung OpenSCP-Java fixture, b9876fc36a5b18fb90ce03d0894f39edb08a905b.
    # Vector provenance is recorded in tests/scp/scp11_test.c.
    oce_ephemeral_public = native_bytes(
        "0470b0bd7863e90e32da5401188354d1f41999442fdfdcba7472b7f1e5dbbf8a32f92d9d4f9d55c60d57d39bd6d7973306cea55f7a86884096651a9ccac8239c92"
    )
    sd_ephemeral_public = native_bytes(
        "0492cafd79d7e39ea433611e9aad9742d85b3bd06f3d6055d7cde28fc44d0ab556bc0f94d2100d87727fdfa2b49033c78f07a30aa8d5a6a505e59f99fcdfb25266"
    )
    expected_receipt = native_bytes(
        "0b63c42c2d5138936ff5894f10c1234f"
    )
    oce_static_private = native_bytes(
        "a5116b848d41bd93737f187abc03886bf7a80422d150025109c6749f45bb9b6d"
    )
    oce_ephemeral_private = native_bytes(
        "b69d2d4a2544b5938ed3c4f6319810837e4dbbeff115bd9955607e8cdbbbace5"
    )
    sd_static_public = native_bytes(
        "044f92a07d168c309959eed99e288381dd192979cd452d8fbe1f163447979207c5e6cd1f4dd11609e2100c033bbd723be78b71477e64883eb41ec366713e44af1e"
    )
    command = (ctypes.c_uint8 * 83)()
    written = ctypes.c_size_t()
    encoding = Scp11AuthCommand(P256, 0x11, 0x11, 0x3c, 16,
                                ephemeral_public=span(oce_ephemeral_public))
    output_view = workspace_view(command)
    for curve, expected in ((P192, UNSUPPORTED), (P384, INVALID)):
        encoding.curve = curve
        expect(f"SCP11 rejects an incompatible preparation curve {curve}", encode(
            ctypes.byref(encoding), ctypes.byref(output_view), ctypes.byref(written)), expected)
        expect("SCP11 incompatible curve leaves the command untouched", bytes(command),
               bytes(len(command)))
        expect("SCP11 incompatible curve leaves the written size untouched", written.value, 0)
    encoding.curve = P256
    measured = ctypes.c_size_t()
    expect("SCP11 exact command size", encode(ctypes.byref(encoding), None,
                                             ctypes.byref(measured)), OK)
    expect("SCP11 exact command size matches published fixture", measured.value, len(command))
    overlap = workspace_view(encoding)
    encoded_fields = bytes(encoding)
    expect("SCP11 rejects output overlapping the command request", encode(
        ctypes.byref(encoding), ctypes.byref(overlap), ctypes.byref(written)), ARGUMENT)
    expect("SCP11 rejected overlap leaves the command request untouched",
           bytes(encoding), encoded_fields)
    expect("SCP11 rejected overlap leaves the written size untouched", written.value, 0)
    expect("SCP11 host authentication command", encode(
        ctypes.byref(encoding), ctypes.byref(output_view), ctypes.byref(written)), OK)
    expect("SCP11 command length", written.value, len(command))
    expect("SCP11 command CRT", bytes(command[:15]), bytes.fromhex("a60d9002110195013c800188810110"))
    wire = (bytes.fromhex("5f4941") + bytes(sd_ephemeral_public) +
            bytes.fromhex("8610") + bytes(expected_receipt))
    response = (ctypes.c_uint8 * len(wire)).from_buffer_copy(wire)

    session_data, session = aligned_workspace(library.TC_FFI_scp11_session_size(16),
                                               library.TC_FFI_scp11_session_alignment(16))
    ec_data, ec = aligned_workspace(library.TC_FFI_scp11_ec_workspace_size(P256),
                                    library.TC_FFI_scp11_ec_workspace_alignment(P256))
    scratch = (ctypes.c_uint8 * 67)()
    scratch_view = workspace_view(scratch)
    configuration = Scp11Configuration(P256, 8, 0xffffffff, 0x11)
    command_span = span(command)
    key_bytes, scratch_bytes, reply_bytes = (ctypes.c_size_t() for _ in range(3))
    requirements = library.TC_FFI_scp11_handshake_requirements
    expect("SCP11 exact handshake requirements", requirements(
        ctypes.byref(configuration), ctypes.byref(command_span), ctypes.byref(key_bytes),
        ctypes.byref(scratch_bytes), ctypes.byref(reply_bytes)), OK)
    expect("SCP11 exact handshake key width", key_bytes.value, 16)
    expect("SCP11 exact handshake scratch", scratch_bytes.value, len(scratch))
    expect("SCP11 exact handshake reply", reply_bytes.value, len(response))
    expect("SCP11 requirements reject aliased outputs", requirements(
        ctypes.byref(configuration), ctypes.byref(command_span), ctypes.byref(key_bytes),
        ctypes.byref(key_bytes), ctypes.byref(reply_bytes)), ARGUMENT)
    expect("SCP11 requirements preserve outputs on error", key_bytes.value, 16)
    host_request = Scp11HostRequest(0x9000, span(command), span(response), span(sd_static_public),
                                   span(oce_static_private), span(oce_ephemeral_private))
    expect("SCP11 overlapping EC and session storage", confirm(
        ctypes.byref(ec), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(host_request),
        ctypes.byref(scratch_view)), ARGUMENT)
    for record in (configuration, host_request):
        overlap = workspace_view(record)
        fields = bytes(record)
        expect("SCP11 rejects scratch overlapping a host handshake record", confirm(
            ctypes.byref(session), ctypes.byref(ec), ctypes.byref(configuration),
            ctypes.byref(host_request), ctypes.byref(overlap)), ARGUMENT)
        expect("SCP11 rejected overlap leaves the host handshake record untouched",
               bytes(record), fields)
    scratch_view.capacity -= 1
    expect("SCP11 short SharedInfo scratch", confirm(
        ctypes.byref(session), ctypes.byref(ec), ctypes.byref(configuration),
        ctypes.byref(host_request), ctypes.byref(scratch_view)), LIMIT)
    scratch_view.capacity += 1
    expect("SCP11 successful receipt", confirm(
        ctypes.byref(session), ctypes.byref(ec), ctypes.byref(configuration),
        ctypes.byref(host_request), ctypes.byref(scratch_view)), OK)
    expect("SCP11 session initialized", bool(any(ctypes.string_at(session.data, session.capacity))),
           True)
    response[-1] ^= 1
    for sw in (0x9000, 0x6982):
        ctypes.memset(ec.data, 0xa5, ec.capacity)
        ctypes.memset(scratch, 0xa5, len(scratch))
        host_request.status_word = sw
        expect("SCP11 rejected authentication", confirm(
            ctypes.byref(session), ctypes.byref(ec), ctypes.byref(configuration),
            ctypes.byref(host_request), ctypes.byref(scratch_view)), INVALID)
        expect("SCP11 rejected session wiped", ctypes.string_at(session.data, session.capacity),
               bytes(session.capacity))
        expect("SCP11 EC scratch wiped", ctypes.string_at(ec.data, ec.capacity), bytes(ec.capacity))
        expect("SCP11 SharedInfo scratch wiped", bytes(scratch), bytes(len(scratch)))


def check_scp11_card(library, enabled):
    reply = library.TC_FFI_scp11_card_reply
    if not enabled:
        expect("SCP11 disabled card reply",
               reply(None, None, None, None, None, None, None, None), UNSUPPORTED)
        expect("SCP11 disabled command protection", library.TC_FFI_scp11_command_protect(
            None, None, 0, 0, 0, None, 0, None, 0, None), UNSUPPORTED)
        expect("SCP11 disabled response unprotection", library.TC_FFI_scp11_response_unprotect(
            None, 0x9000, None, 0, None, 0, None), UNSUPPORTED)
        return

    def native(hex_bytes):
        data = bytes.fromhex(hex_bytes)
        return (ctypes.c_uint8 * len(data)).from_buffer_copy(data)

    p256_generator = native(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    )
    p256_double = native(
        "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
    )
    command = (ctypes.c_uint8 * 83)()
    written = ctypes.c_size_t()
    command_view = workspace_view(command)
    encoding = Scp11AuthCommand(P256, 0x12, 0x11, 0x3c, 16,
                                ephemeral_public=span(p256_generator))
    expect("SCP11b authentication command", library.TC_FFI_scp11_auth_command(
        ctypes.byref(encoding), ctypes.byref(command_view), ctypes.byref(written)), OK)
    one = native("00" * 31 + "01")
    two = native("00" * 31 + "02")

    def workspace(size, alignment):
        owner = ctypes.create_string_buffer(size + alignment - 1)
        address = ctypes.addressof(owner)
        return owner, Workspace(address + (-address % alignment), size)

    session_size = library.TC_FFI_scp11_session_size(16)
    session_alignment = library.TC_FFI_scp11_session_alignment(16)
    card_storage, card = workspace(session_size, session_alignment)
    host_storage, host = workspace(session_size, session_alignment)
    ec_storage, ec = workspace(library.TC_FFI_scp11_ec_workspace_size(P256),
                               library.TC_FFI_scp11_ec_workspace_alignment(P256))
    scratch = (ctypes.c_uint8 * 67)()
    output = (ctypes.c_uint8 * 86)()
    written = ctypes.c_size_t()
    configuration = Scp11Configuration(P256, 8, 0xffffffff, 0x11)
    card_request = Scp11CardRequest(span(command), ByteSpan(), span(one), span(two),
                                    span(p256_double))
    scratch_view, output_view = workspace_view(scratch), workspace_view(output)
    for record in (configuration, card_request):
        overlap = workspace_view(record)
        fields = bytes(record)
        expect("SCP11 rejects response overlapping a card handshake record", reply(
            ctypes.byref(card), ctypes.byref(ec), ctypes.byref(configuration),
            ctypes.byref(card_request), None, ctypes.byref(scratch_view), ctypes.byref(overlap),
            ctypes.byref(written)), ARGUMENT)
        expect("SCP11 rejected overlap leaves the card handshake record untouched",
               bytes(record), fields)
        expect("SCP11 rejected overlap leaves response size untouched", written.value, 0)
    expect("SCP11b card reply", reply(
        ctypes.byref(card), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(card_request),
        None, ctypes.byref(scratch_view), ctypes.byref(output_view), ctypes.byref(written)), OK)
    expect("SCP11b response length", written.value, 86)
    expect("SCP11b card point", bytes(output[3:68]), bytes(p256_double))
    host_request = Scp11HostRequest(0x9000, span(command), span(output), span(p256_generator),
                                   ByteSpan(), span(one))
    expect("SCP11b host verifies card reply", library.TC_FFI_scp11_host_confirm(
        ctypes.byref(host), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(host_request),
        ctypes.byref(scratch_view)), OK)
    expect("SCP11 card scratch wiped", bytes(scratch), bytes(len(scratch)))

    command[5] = 3
    ctypes.memset(output, 0xa5, len(output))
    written.value = 0
    card_request.trusted_host = span(p256_double)
    card_request.ephemeral_private = ByteSpan()
    card_request.card_public = span(p256_generator)
    output_arguments = (ctypes.byref(scratch_view), ctypes.byref(output_view), ctypes.byref(written))
    expect("SCP11c missing card policy", reply(
        ctypes.byref(card), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(card_request),
        None, *output_arguments), ARGUMENT)
    expect("SCP11c reply not published", written.value, 0)
    expect("SCP11c session invalidated", ctypes.string_at(card.data, card.capacity),
           bytes(card.capacity))
    expect("SCP11c unmodified output", bytes(output), bytes([0xa5]) * len(output))
    calls = []

    @SCP11_AUTHORIZE
    def authorize(context, cla, ins, p1, p2, data, length):
        value = ctypes.string_at(data, length)
        calls.append((context, cla, ins, p1, p2, value))
        return OK if value == b"query" else INVALID

    policy = Scp11Policy(authorize, 23)
    expect("SCP11c card reply with policy", reply(
        ctypes.byref(card), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(card_request),
        ctypes.byref(policy), *output_arguments), OK)
    host_request.static_private = span(two)
    expect("SCP11c host verifies card reply", library.TC_FFI_scp11_host_confirm(
        ctypes.byref(host), ctypes.byref(ec), ctypes.byref(configuration), ctypes.byref(host_request),
        ctypes.byref(scratch_view)), OK)
    before = ctypes.string_at(host.data, host.capacity)
    expect("SCP03 clear rejects SCP11 storage", library.TC_FFI_scp03_session_clear(
        ctypes.byref(host)), ARGUMENT)
    expect("SCP11 host preserved", ctypes.string_at(host.data, host.capacity), before)
    protected = (ctypes.c_uint8 * 40)()
    clear = (ctypes.c_uint8 * 40)()
    for request, result in ((b"query", OK), (b"deny", INVALID)):
        cla = ctypes.c_uint8(0x80)
        plaintext = (ctypes.c_uint8 * len(request)).from_buffer_copy(request)
        expect("SCP11c command protection", library.TC_FFI_scp11_command_protect(
            ctypes.byref(host), ctypes.byref(cla), 0xca, 1, 2, plaintext, len(plaintext),
            protected, len(protected), ctypes.byref(written)), OK)
        expect("SCP11c protected command CLA", cla.value, 0x84)
        expect("SCP11c command policy decision", library.TC_FFI_scp11_command_unprotect(
            ctypes.byref(card), ctypes.byref(cla), 0xca, 1, 2, protected, written.value,
            clear, len(clear), ctypes.byref(written)), result)
        if result != OK:
            expect("SCP11c rejected command plaintext cleared", bytes(clear[:16]), bytes(16))
            expect("SCP11c terminal card session", library.TC_FFI_scp11_response_protect(
                ctypes.byref(card), 0x9000, None, 0, protected, len(protected),
                ctypes.byref(written)), INVALID)
            continue
        expect("SCP11c recovered command", bytes(clear[:written.value]), request)
        answer = (ctypes.c_uint8 * 6).from_buffer_copy(b"answer")
        expect("SCP11c response protection", library.TC_FFI_scp11_response_protect(
            ctypes.byref(card), 0x9000, answer, len(answer), protected, len(protected),
            ctypes.byref(written)), OK)
        expect("SCP11c response unprotection", library.TC_FFI_scp11_response_unprotect(
            ctypes.byref(host), 0x9000, protected, written.value, clear, len(clear),
            ctypes.byref(written)), OK)
        expect("SCP11c recovered response", bytes(clear[:written.value]), b"answer")
    expect("SCP11c policy sees authenticated commands", calls,
           [(23, 0x80, 0xca, 1, 2, b"query"), (23, 0x80, 0xca, 1, 2, b"deny")])
    expect("SCP11 card session clear", library.TC_FFI_scp11_session_clear(ctypes.byref(card)), OK)
    expect("SCP11 host session abort", library.TC_FFI_scp11_session_abort(ctypes.byref(host)), OK)
    expect("SCP11 aborted host rejects command protection", library.TC_FFI_scp11_command_protect(
        ctypes.byref(host), ctypes.byref(cla), 0xca, 0, 0, None, 0, None, 0,
        ctypes.byref(written)), INVALID)
    expect("SCP11 host session clear", library.TC_FFI_scp11_session_clear(ctypes.byref(host)), OK)


def check_scp03_storage(library, enabled):
    size = library.TC_FFI_scp03_session_size(16)
    alignment = library.TC_FFI_scp03_session_alignment(16)
    expect("SCP03 availability", bool(size), enabled)
    if not enabled:
        for measure in (library.TC_FFI_scp03_session_response_ne,
                        library.TC_FFI_scp11_session_response_ne):
            expect("disabled protected response size", measure(None, 0, None), UNSUPPORTED)
        for measure in (library.TC_FFI_scp03_message_capacity,
                        library.TC_FFI_scp11_message_capacity):
            expect("disabled secure messaging capacity", measure(None, 1, 0, 0, None), UNSUPPORTED)
        expect("disabled SCP03 alignment", alignment, 0)
        expect("disabled SCP03 host begin", library.TC_FFI_scp03_host_begin(
            None, None, None, None), UNSUPPORTED)
        expect("disabled SCP03 card begin", library.TC_FFI_scp03_card_begin(
            None, None, None, None, None), UNSUPPORTED)
        expect("disabled SCP03 storage cleanup", library.TC_FFI_scp03_session_clear(None),
               UNSUPPORTED)
        expect("disabled SCP03 finish", library.TC_FFI_scp03_host_external_finish(None, 0x9000),
               UNSUPPORTED)
        expect("disabled SCP03 command protection", library.TC_FFI_scp03_command_protect(
            None, None, 0, 0, 0, None, 0, None, 0, None), UNSUPPORTED)
        for operation in (library.TC_FFI_scp03_session_end_rmac,
                          library.TC_FFI_scp03_session_abort,
                          library.TC_FFI_scp11_session_abort):
            expect("disabled SCP session control", operation(None), UNSUPPORTED)
        expect("disabled SCP03 R-MAC begin", library.TC_FFI_scp03_session_begin_rmac(None, 0x30),
               UNSUPPORTED)
        return
    expect("SCP03 unknown key width", library.TC_FFI_scp03_session_size(15), 0)
    storage = (ctypes.c_ubyte * (size + alignment))()
    address = (ctypes.addressof(storage) + alignment - 1) // alignment * alignment
    workspace = Workspace(address, size)
    key = (ctypes.c_ubyte * 16)(*range(16))
    host = (ctypes.c_ubyte * 8)(*range(8))
    card = (ctypes.c_ubyte * 8)(*range(8, 16))
    mac = (ctypes.c_ubyte * 16)(*range(16, 32))
    configuration = Scp03Configuration(0x60, span(key), span(mac))
    challenges = Scp03Challenges(span(host), span(card))
    companion = (ctypes.c_ubyte * (size + alignment))()
    card_address = (ctypes.addressof(companion) + alignment - 1) // alignment * alignment
    card_workspace = Workspace(card_address, size)
    cryptogram = (ctypes.c_ubyte * 8)()
    cryptogram_output = workspace_view(cryptogram)
    written = ctypes.c_size_t()

    card_begin = library.TC_FFI_scp03_card_begin
    short = Workspace(card_address, size - 1)
    expect("SCP03 short storage", card_begin(
        ctypes.byref(short), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(cryptogram_output), ctypes.byref(written)), LIMIT)
    overlap = workspace_view(configuration)
    fields = bytes(configuration)
    expect("SCP03 rejects cryptogram output overlapping configuration", card_begin(
        ctypes.byref(card_workspace), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(overlap), ctypes.byref(written)), ARGUMENT)
    expect("SCP03 rejected overlap leaves configuration untouched", bytes(configuration), fields)
    expect("SCP03 rejected overlap leaves cryptogram length untouched", written.value, 0)
    expect("SCP03 card begins and writes its cryptogram", card_begin(
        ctypes.byref(card_workspace), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(cryptogram_output), ctypes.byref(written)), OK)
    expect("SCP03 card cryptogram length", written.value, len(cryptogram))
    expect("SCP03 card cryptogram bytes", bytes(cryptogram), bytes.fromhex("6e3e560916763faa"))

    peer = span(cryptogram)
    host_begin = library.TC_FFI_scp03_host_begin
    cryptogram[-1] ^= 1
    expect("SCP03 rejects an incorrect card cryptogram at host begin", host_begin(
        ctypes.byref(workspace), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(peer)), INVALID)
    cryptogram[-1] ^= 1
    expect("SCP03 host begins with the authenticated card cryptogram", host_begin(
        ctypes.byref(workspace), ctypes.byref(configuration), ctypes.byref(challenges),
        ctypes.byref(peer)), OK)
    before = ctypes.string_at(workspace.data, workspace.capacity)
    expect("SCP11 clear rejects SCP03 storage", library.TC_FFI_scp11_session_clear(
        ctypes.byref(workspace)), ARGUMENT)
    expect("SCP03 host preserved", ctypes.string_at(workspace.data, workspace.capacity), before)
    auth = (ctypes.c_ubyte * 16)()
    auth_output = workspace_view(auth)
    expect("SCP03 EXTERNAL AUTHENTICATE", library.TC_FFI_scp03_host_external_command(
        ctypes.byref(workspace), 0x84, 0x03, ctypes.byref(auth_output), ctypes.byref(written)), OK)
    expect("SCP03 host cryptogram bytes", bytes(auth[:8]), bytes.fromhex("c44d56ded351f5a4"))
    expect("SCP03 card authorization", library.TC_FFI_scp03_card_external_accept(
        ctypes.byref(card_workspace), 0x84, 0x82, 0x03, 0, auth, written.value), OK)
    expect("SCP03 host authorization", library.TC_FFI_scp03_host_external_finish(
        ctypes.byref(workspace), 0x9000), OK)
    expect("SCP03 invalid response security", library.TC_FFI_scp03_session_begin_rmac(
        ctypes.byref(workspace), 0x01), ARGUMENT)
    for session in (workspace, card_workspace):
        expect("SCP03 R-MAC begin", library.TC_FFI_scp03_session_begin_rmac(
            ctypes.byref(session), 0x30), OK)
    command = (ctypes.c_ubyte * 3)(4, 5, 6)
    wire = (ctypes.c_ubyte * 32)()
    plain = (ctypes.c_ubyte * 32)()
    cla = ctypes.c_uint8(0xc7)
    capacity = ctypes.c_size_t()
    measure = library.TC_FFI_scp03_message_capacity
    expect("SCP03 command protection capacity", measure(
        ctypes.byref(workspace), 1, 0, len(command), ctypes.byref(capacity)), OK)
    expect("SCP03 protected command requires padding and MAC", capacity.value, 24)
    expect("SCP03 command overlap", library.TC_FFI_scp03_command_protect(
        ctypes.byref(workspace), ctypes.byref(cla), 0xca, 0, 0, command, len(command), command,
        len(command), ctypes.byref(written)), ARGUMENT)
    expect("SCP03 class on rejection", cla.value, 0xc7)
    expect("SCP03 command protection", library.TC_FFI_scp03_command_protect(
        ctypes.byref(workspace), ctypes.byref(cla), 0xca, 0, 0, command, len(command), wire,
        len(wire), ctypes.byref(written)), OK)
    expect("SCP03 wire class", cla.value, 0xe7)
    expect("SCP03 command unprotection capacity", measure(
        ctypes.byref(card_workspace), 2, 0, written.value, ctypes.byref(capacity)), OK)
    expect("SCP03 decrypt buffer excludes the command MAC", capacity.value, 16)
    expect("SCP03 command unprotection", library.TC_FFI_scp03_command_unprotect(
        ctypes.byref(card_workspace), ctypes.byref(cla), 0xca, 0, 0, wire, written.value,
        plain, len(plain), ctypes.byref(written)), OK)
    expect("SCP03 clear class", cla.value, 0xc7)
    expect("SCP03 command plaintext", bytes(plain[:written.value]), bytes(command))
    expect("SCP03 response protection capacity", measure(
        ctypes.byref(card_workspace), 3, 0x9000, len(command), ctypes.byref(capacity)), OK)
    expect("SCP03 protected response requires padding and MAC", capacity.value, 24)
    expect("SCP03 response protection", library.TC_FFI_scp03_response_protect(
        ctypes.byref(card_workspace), 0x9000, command, len(command), wire, len(wire),
        ctypes.byref(written)), OK)
    expect("SCP03 response unprotection capacity", measure(
        ctypes.byref(workspace), 4, 0x9000, written.value, ctypes.byref(capacity)), OK)
    expect("SCP03 decrypt buffer excludes the response MAC", capacity.value, 16)
    expect("SCP03 response unprotection", library.TC_FFI_scp03_response_unprotect(
        ctypes.byref(workspace), 0x9000, wire, written.value, plain, len(plain),
        ctypes.byref(written)), OK)
    expect("SCP03 response plaintext", bytes(plain[:written.value]), bytes(command))
    for session in (workspace, card_workspace):
        expect("SCP03 R-MAC end", library.TC_FFI_scp03_session_end_rmac(ctypes.byref(session)), OK)
        expect("SCP03 session abort", library.TC_FFI_scp03_session_abort(ctypes.byref(session)), OK)
    expect("SCP03 aborted session rejects R-MAC begin", library.TC_FFI_scp03_session_begin_rmac(
        ctypes.byref(workspace), 0x30), INVALID)
    expect("SCP03 card clear", library.TC_FFI_scp03_session_clear(
        ctypes.byref(card_workspace)), OK)
    expect("SCP03 card storage wiped", ctypes.string_at(card_address, size), bytes(size))
    expect("SCP03 clear", library.TC_FFI_scp03_session_clear(ctypes.byref(workspace)), OK)
    expect("SCP03 storage wiped", ctypes.string_at(address, size), bytes(size))


def check_python_buffers():
    from _tiny_crypto_session import Command, _SecureSession
    from tiny_crypto_scp03 import Scp03Error

    from threading import RLock

    class DecryptSession(_SecureSession):
        _lock = RLock()

        def _message_capacity(self, operation, status_word, length):
            return length

        def _call(self, operation, *args):
            self.output = args[-3]
            self.output[:3] = b"abc"
            ctypes.cast(args[-1], ctypes.POINTER(ctypes.c_size_t))[0] = 3
            if self.fail:
                raise RuntimeError("native result rejected")

    session = DecryptSession()
    session._protocol = "test"
    protected = Command(0x84, 0xca, 0, 0, b"ciphertext")
    for unprotect in (
        lambda: session.unprotect_command(protected).data,
        lambda: session.unprotect_response(0x9000, protected.data),
    ):
        for session.fail in (False, True):
            try:
                result = unprotect()
            except RuntimeError as error:
                if not session.fail:
                    raise
                expect("decryption failed", str(error), "native result rejected")
            else:
                expect("decryption succeeds", session.fail, False)
                expect("decryption returns plaintext", result, b"abc")
            expect("temporary output is wiped", bytes(session.output), bytes(len(protected.data)))

    class FailingClearLibrary:
        _size = staticmethod(lambda _: 32)
        _alignment = staticmethod(lambda _: 8)
        _operations = {"session_clear": lambda _: INVALID}

    class ClearSession(_SecureSession):
        _protocol = "test"
        _error = Scp03Error

    session = ClearSession()
    session._open(FailingClearLibrary(), 16)
    storage = session._storage
    ctypes.memset(storage, 0xa5, len(storage))
    try:
        session.close()
    except Scp03Error as error:
        expect("native clear error is reported", error.status, INVALID)
    else:
        raise AssertionError("failed native clear returned success")
    expect("session storage wiped after failed native clear", bytes(storage), bytes(len(storage)))
    session.close()

    try:
        Command(True, 0xca, 0, 0)
    except ValueError:
        pass
    else:
        raise AssertionError("Boolean APDU header byte was accepted")


def check_scp03_python(path, enabled):
    from tiny_crypto_scp03 import Command, Configuration, Scp03, Scp03Error

    encryption = bytes(range(16))
    mac = bytes(range(16, 32))
    challenges = bytes(range(8)), bytes(range(8, 16))
    library = Scp03(path)
    expect("SCP03 option", library.supports_implementation(0x60), enabled)
    expect("SCP03 reserved option", library.supports_implementation(0x80), False)
    if not enabled:
        try:
            library.begin_host(Configuration(0, encryption, mac), *challenges, bytes(8))
        except Scp03Error as error:
            expect("Python disabled SCP03", error.status, UNSUPPORTED)
        else:
            raise AssertionError("disabled Python SCP03 initialization succeeded")
        return
    configuration = Configuration(0x60, encryption, mac)
    from tiny_crypto_scp03 import Proof
    expected = bytes.fromhex("4b36acf3df07d67d")
    challenge = library.derive_card_challenge(
        bytes.fromhex("1d72cd9283fd55162722c6beaa4dc1877f4c0cd0ecc15e05"),
        bytes.fromhex("00082a"), bytes.fromhex("a000000003000000"), 8)
    expect("SCP03 card challenge", challenge, expected)
    with library.derive_keys(configuration, *challenges) as keys:
        for sender, tag in ((Proof.HOST, "c44d56ded351f5a4"), (Proof.CARD, "6e3e560916763faa")):
            proof = keys.cryptogram(sender)
            expect("SCP03 cryptogram", proof.hex(), tag)
            expect("SCP03 matched proof", keys.verify(sender, proof), True)
            expect("SCP03 rejected proof", keys.verify(sender, bytes(8)), False)
        command = Command(0x84, 0xca, 0, 0, b"query")
        wire_mac, chain = keys.command_mac(bytes(16), command)
        expect("SCP03 MAC prefix", wire_mac, chain[:8])
        expect("SCP03 response MAC length", len(keys.response_mac(chain, b"reply", 0x9000)), 8)
        for sender in Proof:
            ciphertext = keys.encrypt(sender, 1, b"test")
            expect("SCP03 padded length", len(ciphertext), 16)
            expect("SCP03 decrypted bytes", keys.decrypt(sender, 1, ciphertext), b"test")
    card, cryptogram = library.begin_card(configuration, *challenges)
    with card, library.begin_host(configuration, *challenges, cryptogram) as host:
        authentication = host.external_authenticate(0x84, 0x03)
        card.accept_external_authentication(authentication)
        host.finish_external_authentication(0x9000)
        host.begin_rmac(0x30)
        card.begin_rmac(0x30)
        clear = Command(0xc7, 0xca, 0, 0, b"query")
        protected = host.protect_command(clear)
        expect("SCP03 protected Ne", host.response_ne(6), 24)
        expect("Python SCP03 decrypted command", card.unprotect_command(protected), clear)
        response = card.protect_response(0x9000, b"answer")
        expect("Python SCP03 decrypted response", host.unprotect_response(0x9000, response),
               b"answer")
        host.end_rmac()
        card.end_rmac()
        host.abort()
        try:
            host.begin_rmac(0x30)
        except Scp03Error as error:
            expect("Python SCP03 aborted session", error.status, INVALID)
        else:
            raise AssertionError("aborted Python SCP03 session was usable")
    try:
        host.protect_command(clear)
    except RuntimeError:
        pass
    else:
        raise AssertionError("closed Python SCP03 session was usable")

    configuration = Configuration(0x61, encryption, mac)
    challenges = bytes(range(16)), bytes(range(16, 32))
    card, cryptogram = library.begin_card(configuration, *challenges)
    with card, library.begin_host(configuration, *challenges, cryptogram) as host:
        expect("SCP03 S16 card cryptogram length", len(cryptogram), 16)
        authentication = host.external_authenticate(0x84, 0x03)
        expect("SCP03 S16 external authentication length", len(authentication.data), 32)
        card.accept_external_authentication(authentication)
        host.finish_external_authentication(0x9000)
        protected = host.protect_command(clear)
        expect("SCP03 S16 command ciphertext and tag length", len(protected.data), 32)
        tampered = Command(protected.cla, protected.instruction, protected.p1, protected.p2,
                           bytes([protected.data[0] ^ 1]) + protected.data[1:])
        for label, command in (("tampered ciphertext", tampered), ("retry after abort", protected)):
            try:
                card.unprotect_command(command)
            except Scp03Error as error:
                expect(f"SCP03 S16 rejects {label}", error.status, INVALID)
            else:
                raise AssertionError(f"SCP03 S16 accepted {label}")


def check_scp11_certificates(library):
    from tiny_crypto import Digest, WorkBudget
    from tiny_crypto_scp11 import AidRule, CertificateFormat, Curve, GpUsage, Scp11Error

    option = library.parse_implementation(bytes.fromhex("fb07"))
    expect("SCP11 variants and width", (option.variants, option.capabilities, option.mode), (7, 46, 16))
    rejects(Scp11Error, library.parse_implementation, b"\xfb")
    chain = bytes.fromhex("bf2106300100300101")
    store = library.parse_certificate_store(chain, 2)
    expect("SCP11 format", store.format, CertificateFormat.X509)
    expect("SCP11 intermediates", store.intermediates, chain[3:6])
    expect("SCP11 wire order", store.chain(), (chain[3:6], chain[6:]))
    rejects(Scp11Error, library.parse_certificate_store, chain, 1)
    rejects(Scp11Error, library.parse_certificate_store, bytes.fromhex("bf21073001007f210100"), 2)
    oid = bytes.fromhex("2a864886fc6b64000a020002")
    subject = bytes.fromhex("0403112233")
    expect("SCP11 subject ID", library.parse_x509_extension(oid, True, subject), subject[2:])
    rejects(Scp11Error, library.parse_x509_extension, oid, False, subject)
    auth = bytes.fromhex("0409e3079005a000000151")
    rules = library.parse_x509_extension(oid[:-1] + b"\x01", True, auth)
    rules.check_aid(AidRule.APPLICATION, bytes.fromhex("a000000151"))

    # Synthetic LibreSSL-signed GP certificate and separately supplied issuer key.
    encoded, issuer = map(bytes.fromhex, (CLIENTS / "scp11-gp.hex").read_text().splitlines())
    certificate = library.parse_gp_certificate(encoded)
    expect("SCP11 key usage", certificate.usage, GpUsage.KEY_AGREEMENT)
    expect("SCP11 signed span", certificate.signed_data, encoded[4:-67])
    expect("SCP11 optional effective date", certificate.effective_date, None)
    expect("SCP11 expiration", certificate.expiration_date, bytes.fromhex("20311231"))
    rejects(Scp11Error, library.parse_gp_certificate, encoded[:-1])
    work = WorkBudget(0xffffffff)
    certificate.verify_signature(Curve.P256, Digest.SHA256, issuer, work)
    expect("SCP11 work charged", work.remaining < 0xffffffff, True)
    rejects(Scp11Error, certificate.verify_signature, Curve.P256, Digest.SHA256, issuer, WorkBudget(0))
    store = library.parse_certificate_store(bytes.fromhex("bf2181a5") + encoded, 1)
    leaf = store.authorize_gp(Curve.P256, b"\x02", issuer, b"\x03", 20311231, work)
    expect("SCP11 authorized subject", leaf.subject, b"\x03")
    expect("SCP11 authorized point", leaf.public_key, issuer)
    rejects(Scp11Error, store.authorize_gp, Curve.P256, b"\x02", issuer, b"\x03", 20320101, work)
    rejects(Scp11Error, store.authorize_gp, Curve.P256, b"\x02", issuer, b"\x04", 20311231, work)


def check_scp11_python(path, enabled):
    from tiny_crypto_scp11 import Command, Curve, Parameters, Scp11, Scp11Error, Variant
    from tiny_crypto_scp11 import AidRule, MemoryKind, StoreDataFormat

    library = Scp11(path)
    one = bytes(31) + b"\x01"
    two = bytes(31) + b"\x02"
    generator = bytes.fromhex(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    )
    doubled = bytes.fromhex(
        "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
    )
    parameters = Parameters(Variant.C, 0x11, 0x3c, 16)
    transcript = library.transcript(Curve.P256, 0x11, b"")
    if not enabled:
        for operation, args in (
                (library.parse_authorizations, (b"",)),
                (library.parse_implementation, (b"\x02",)),
                (library.parse_certificate_store, (b"", 1)),
                (library.parse_gp_certificate, (b"",)),
                (library.parse_x509_extension, (b"", True, b"")),
                (library.encode_response, (Curve.P256, generator, bytes(16))),
                (library.parse_response, (Curve.P256, b"")),
                (library.x963_sha256_into, (one, b"", bytearray(16))),
                (transcript.shared_info, ()),
                (transcript.receipt, (bytes(16), generator)),
                (transcript.verify_receipt, (bytes(16), b""))):
            try:
                operation(*args)
            except Scp11Error as error:
                expect("disabled transcript helper", error.status, UNSUPPORTED)
            else:
                raise AssertionError("disabled transcript helper succeeded")
        try:
            library.prepare_host(Curve.P256, parameters, generator)
        except Scp11Error as error:
            expect("Python disabled SCP11", error.status, UNSUPPORTED)
        else:
            raise AssertionError("disabled Python SCP11 prepared a command")
        return

    check_scp11_certificates(library)
    value = bytes.fromhex("e30c9005a000000151c503800000ef0b820201008b0200de8c0153")
    rules = library.parse_authorizations(value)
    rejects(Scp11Error, library.parse_authorizations, value[:-1])
    rejects(Scp11Error, library.parse_authorizations, value + bytes.fromhex("e300"))
    aid = bytes.fromhex("a00000015142")
    rules.check_aid(AidRule.APPLICATION, aid)
    rejects(Scp11Error, rules.check_aid, AidRule.DELETE, aid)
    rules.check_privileges(bytes.fromhex("800000"))
    rejects(Scp11Error, rules.check_privileges, bytes.fromhex("800001"))
    rules.check_memory(MemoryKind.VOLATILE, 256)
    rules.check_memory(MemoryKind.NONVOLATILE, None)
    rejects(Scp11Error, rules.check_memory, MemoryKind.VOLATILE, 257)
    rejects(Scp11Error, rules.check_memory, MemoryKind.VOLATILE, None)
    rejects(ValueError, rules.check_memory, MemoryKind.VOLATILE, 1 << 32)
    rules.check_store_data(StoreDataFormat.DGI, bytes.fromhex("00de0101"))
    rules.check_store_data(StoreDataFormat.TLV, bytes.fromhex("530100"))
    rejects(Scp11Error, rules.check_store_data, StoreDataFormat.TLV, bytes.fromhex("5301005400"))

    try:
        library.prepare_host(Curve.P384, parameters, generator)
    except Scp11Error as error:
        expect("Python SCP11 preparation rejects a mismatched point width", error.status, INVALID)
    else:
        raise AssertionError("Python SCP11 prepared a command using a mismatched point width")

    calls = []
    def authorize(command):
        calls.append(command)
        if command.data == b"deny":
            card.close()
        return True

    pending = library.prepare_host(Curve.P256, parameters, generator)
    transcript = library.transcript(Curve.P256, 0x11, pending.command_data)
    info = transcript.shared_info()
    expect("SCP11 SharedInfo", info, bytes.fromhex("3c8810"))
    from tiny_crypto import WorkBudget
    from tiny_crypto_scp11 import Role
    material = bytearray(80)
    work = WorkBudget(0xffffffff)
    library.derive_keys_into(Curve.P256, Variant.C, Role.HOST, info, material, work,
                             static_private=two, ephemeral_private=one, peer_static=generator)
    expect("SCP11 derivation consumes work", work.remaining < 0xffffffff, True)
    expected = bytearray(80)
    library.x963_sha256_into(generator[1:33] + doubled[1:33], info, expected)
    expect("SCP11 key order", material, expected)
    receipt = transcript.receipt(bytes(material[:16]), generator)
    rejects(Scp11Error, transcript.messaging, Role.CARD, material, receipt)
    with transcript.messaging(Role.CARD, material, receipt, authorize=lambda cmd: cmd.data == b"ok") as peer:
        with transcript.messaging(Role.HOST, material, receipt) as sender:
            clear = Command(0x80, 0xca, 1, 2, b"ok")
            expect("SCP11 detached messaging", peer.unprotect_command(sender.protect_command(clear)), clear)
    material[:] = expected[:] = bytes(80)
    rejects(Scp11Error, transcript.shared_info, sin_or_group=b"group")
    identified = library.prepare_host(
        Curve.P256, Parameters(Variant.C, 0x11, 0x3c, 16, b"id"), generator)
    selected = library.transcript(Curve.P256, 0x11, identified.command_data)
    expect("SCP11c identifiers", selected.shared_info(sin_or_group=b"group"),
           info + b"\x02id\x05group")
    rejects(Scp11Error, selected.shared_info, sin_or_group=b"group", sdin=b"extra")
    import hashlib
    derived = bytearray(47)
    library.x963_sha256_into(one, info, derived)
    expected = b"".join(hashlib.sha256(one + n.to_bytes(4, "big") + info).digest()
                        for n in (1, 2))
    expect("SCP11 partial KDF block", derived, expected[:47])
    oversized = bytearray(b"x" * 161)
    rejects(Scp11Error, library.x963_sha256_into, one, info, oversized)
    expect("SCP11 derivation limit preserves output", oversized, b"x" * 161)
    receipt_key = bytes(derived[:16])
    receipt = transcript.receipt(receipt_key, generator)
    encoded = library.encode_response(Curve.P256, generator, receipt)
    fields = library.parse_response(Curve.P256, encoded)
    expect("SCP11 point slice", fields.sd_public, generator)
    expect("SCP11 receipt slice", fields.receipt, receipt)
    expect("SCP11 borrowed receipt", fields.receipt.obj is encoded, True)
    expect("SCP11 receipt verification", transcript.verify_receipt(receipt_key, encoded), True)
    expect("SCP11 changed receipt", transcript.verify_receipt(bytes(16), encoded), False)
    rejects(Scp11Error, library.parse_response, Curve.P256, encoded + b"\x90\x00")
    rejects(Scp11Error, library.encode_response, Curve.P256, generator, receipt[:-1])
    rejects(Scp11Error, transcript.receipt, bytes(24), generator)
    rejects(Scp11Error, library.transcript(Curve.P256, 0x11, b"").shared_info)
    rejects(ValueError, library.transcript, Curve.P256, 128, pending.command_data)
    card, reply = library.card_reply(
        Curve.P256, parameters.key_version, pending.command_data,
        trusted_host=doubled, static_private=one, ephemeral_private=b"", public_point=generator,
        authorize=authorize,
    )
    with card, pending.confirm(
        reply, 0x9000, trusted_card=generator, static_private=two, ephemeral_private=one,
    ) as host:
        command = Command(0x80, 0xca, 1, 2, b"query")
        expect("Python SCP11 recovered command", card.unprotect_command(host.protect_command(command)),
               command)
        expect("SCP11 protected Ne", host.response_ne(256), 256)
        expect("Python SCP11 recovered response",
               host.unprotect_response(0x9000, card.protect_response(0x9000, b"answer")), b"answer")
        try:
            card.unprotect_command(host.protect_command(Command(0x80, 0xca, 1, 2, b"deny")))
        except Scp11Error as error:
            expect("Python SCP11 policy aborts command", error.status, INVALID)
            expect("Python SCP11 rejects callback reentry",
                   isinstance(error.__cause__, RuntimeError), True)
        else:
            raise AssertionError("denied Python SCP11 command was dispatched")
        host.abort()
        try:
            host.protect_command(command)
        except Scp11Error as error:
            expect("Python SCP11 aborted session", error.status, INVALID)
        else:
            raise AssertionError("aborted Python SCP11 session was usable")
    expect("Python SCP11 callback requests", [command.data for command in calls],
           [b"query", b"deny"])
    try:
        host.protect_command(command)
    except RuntimeError:
        pass
    else:
        raise AssertionError("closed Python SCP11 session was usable")


def rejects(error, operation, *args, **kwargs):
    try:
        operation(*args, **kwargs)
    except error:
        return
    raise AssertionError(f"{operation.__name__} should raise {error.__name__}")


def check_key_wrap(crypto, full):
    from tiny_crypto import KeyWrap

    for mode, name in ((KeyWrap.KW, "aes_wrap"), (KeyWrap.KWP, "aes_kwp")):
        if not full:
            rejects(NotImplementedError, crypto.wrap_key, mode, bytes(16), bytes(16))
            rejects(NotImplementedError, crypto.unwrap_key, mode, bytes(16), bytes(24))
            continue
        vector = CLIENTS.parent / "vectors" / "wycheproof" / "testvectors_v1" / f"{name}_test.json"
        groups = json.loads(vector.read_bytes())["testGroups"]
        for group in groups:
            for test in group["tests"]:
                if test["result"] != "valid" or len(test["key"]) != 32:
                    continue
                key, message, wrapped = (bytes.fromhex(test[k]) for k in ("key", "msg", "ct"))
                expect(name, crypto.wrap_key(mode, key, message), wrapped)
                expect(name, crypto.unwrap_key(mode, key, wrapped), message)
        for n in ([16, 24] if mode == KeyWrap.KW else [1, 7, 8, 9, 15, 16, 17]):
            key = bytes(range(16))
            wrapped = crypto.wrap_key(mode, key, bytes(range(n)))
            expect(name, crypto.unwrap_key(mode, key, wrapped), bytes(range(n)))
            rejects(ValueError, crypto.unwrap_key, mode, key, bytes([wrapped[0] ^ 1]) + wrapped[1:])
        rejects(ValueError, crypto.wrap_key, mode, key, b"")
        rejects(ValueError, crypto.unwrap_key, mode, key, bytes(15))


def check_kbkdf(crypto, full):
    import hmac
    from tiny_crypto import Mac, KbkdfMode, CounterLocation

    for algorithm in Mac:
        for mode in KbkdfMode:
            expect(f"{algorithm} {mode}", crypto.kbkdf_available(algorithm, mode),
                   full and algorithm != Mac.AES_DYNAMIC_CMAC)
    sha = Mac.HMAC_SHA256
    output = bytearray(33)
    rejects(TypeError, crypto.kbkdf_counter_into, sha.value, b"key", 8, b"", b"x", output)
    before = bytes(output)
    rejects(ValueError if full else NotImplementedError, crypto.kbkdf_counter_into,
            sha, b"", 8, b"", b"x", output)
    expect("empty KBKDF key preserves output", bytes(output), before)
    if not full:
        rejects(NotImplementedError, crypto.kbkdf_fixed_input, b"a", b"b", 33)
        rejects(NotImplementedError, crypto.kbkdf_fixed_input, b"a", b"b", 0)
        rejects(NotImplementedError, crypto.kbkdf_counter_into, sha, b"key", 8, b"", b"x", output)
        rejects(NotImplementedError, crypto.kbkdf_counter_into, sha, b"key", 8, b"", b"x", bytearray())
        return
    fixed = crypto.kbkdf_fixed_input(b"a", b"b", 33)
    expect("KBKDF fixed input", fixed, b"a\x00b\x00\x00\x01\x08")
    rejects(ValueError, crypto.kbkdf_fixed_input, b"a\x00", b"b", 33)
    rejects(ValueError, crypto.kbkdf_fixed_input, b"a", b"", 1 << 29)
    rejects(ValueError, crypto.kbkdf_fixed_input, b"a", b"", ctypes.c_size_t(-1).value + 2)
    for algorithm in Mac:
        if algorithm == Mac.AES_DYNAMIC_CMAC:
            continue
        key = bytes(range(1, 17))
        width = crypto.mac_generate_size(algorithm)
        def prf(data):
            if algorithm.name.startswith("HMAC_"):
                return hmac.digest(key, data, algorithm.name[5:].lower())
            return crypto.mac(algorithm, key, data, width)

        output = bytearray(width + 1)
        for bits in (8, 16, 24, 32):
            crypto.kbkdf_counter_into(algorithm, key, bits, b"prefix", fixed, output)
            blocks = b"".join(prf(b"prefix" + i.to_bytes(bits // 8, "big") + fixed)
                              for i in (1, 2))
            expect("KBKDF counter", bytes(output), blocks[:width + 1])
        for location in CounterLocation:
            bits = 0 if location == CounterLocation.NONE else 8
            for pipeline in (False, True):
                if pipeline:
                    crypto.kbkdf_pipeline_into(algorithm, key, fixed, output,
                                               bits=bits, location=location)
                else:
                    crypto.kbkdf_feedback_into(algorithm, key, b"iv", fixed, output,
                                               bits=bits, location=location)
                state = fixed if pipeline else b"iv"
                blocks = b""
                for i in (1, 2):
                    if pipeline:
                        state = prf(state)
                    inputs = [state, fixed]
                    if bits:
                        inputs.insert(location.value - 1, bytes([i]))
                    block = prf(b"".join(inputs))
                    blocks += block
                    if not pipeline:
                        state = block
                expect("KBKDF iterated", bytes(output), blocks[:width + 1])
    rejects(ValueError, crypto.kbkdf_counter_into, sha, b"key", 264, b"", fixed, output)
    rejects(ValueError, crypto.kbkdf_counter_into, sha, b"key", (1 << 32) + 8, b"", fixed, output)
    rejects(ValueError, crypto.kbkdf_counter_into, sha, b"key", 8, b"", fixed, bytearray())
    rejects(TypeError, crypto.kbkdf_counter_into, sha, b"key", True, b"", fixed, output)
    rejects(ValueError, lambda: crypto.kbkdf_feedback_into(sha, b"key", b"", fixed, output, bits=8))
    oversized = bytearray(b"x" * (255 * 32 + 1))
    # A native derivation failure is distinct from an invalid host selector.
    rejects(RuntimeError, crypto.kbkdf_counter_into, sha, b"key", 8, b"", fixed, oversized)
    expect("counter exhausted", bytes(oversized), b"x" * len(oversized))


def check_an10922(crypto, full):
    from tiny_crypto import An10922Algorithm as Algorithm

    # NXP AN10922 worked examples, including the TDEA key version bits.
    master = bytes.fromhex("00112233445566778899aabbccddeeff")
    data = bytes.fromhex("04782e21801d803042f54e585020416275")
    vectors = {
        Algorithm.AES128: (master, data, "a8dd63a3b89d54b37ca802473fda9175"),
        Algorithm.TDEA_2KEY: (master, data[:15], "16f9587d9e8910c96b9648d006107dd7"),
        Algorithm.TDEA_3KEY: (master + bytes.fromhex("0102030405060708"), data[:13],
                              "2e0dd03774d3fa9b5705ab0bda91ca0b55b8e07fcdbf10ec"),
    }
    derive = crypto.an10922_diversify_into
    rejects(TypeError, crypto.an10922_size, 1)
    rejects(TypeError, derive, 1, master, data, bytearray(16))
    for algorithm in Algorithm:
        key, value, answer = vectors[algorithm]
        size = len(key)
        expect("AN10922 size", crypto.an10922_size(algorithm), size if full else 0)
        output = bytearray(b"\xa5" * (size + 1))
        if not full:
            rejects(NotImplementedError, derive, algorithm, key, value, output)
            expect("disabled AN10922", output, b"\xa5" * (size + 1))
            continue
        expect("AN10922 written", derive(algorithm, key, value, output), size)
        expected = bytes.fromhex(answer) + b"\xa5"
        expect("AN10922 key", output, expected)
        rejects(TypeError, derive, algorithm, key, value, bytes(size))
        rejects(TypeError, derive, algorithm, key, bytearray(value), output)
        rejects(ValueError, derive, algorithm, key[:-1], value, output)
        rejects(ValueError, derive, algorithm, key, b"", output)
        rejects(ValueError, derive, algorithm, key, bytes(32 if algorithm == Algorithm.AES128 else 16),
                output)
        expect("AN10922 preserved", output, expected)
        short = output[:size - 1]
        rejects(ValueError, derive, algorithm, key, value, short)
        expect("short AN10922 preserved", short, expected[:size - 1])


def check_hkdf_python(crypto, full):
    import hashlib
    import hmac
    from tiny_crypto import Digest, HkdfOperation, KDF_MAX_PARTS

    salt, ikm, info = b"salt", b"input\x00key", b"context"
    for algorithm in Digest:
        supported = full and algorithm != Digest.MD5
        name = algorithm.name.lower()
        size = hashlib.new(name).digest_size if supported else 0
        expect(f"{name} PBKDF2", crypto.pbkdf2_size(algorithm), size)
        if supported:
            result = bytearray(size + 1)
            crypto.pbkdf2_into(algorithm, ikm, salt, 3, 6, result)
            reference = hashlib.pbkdf2_hmac(name, ikm, salt, 3, len(result))
            expect("PBKDF2 partial block", bytes(result), reference)
            for invalid in (0, -1, True, 1.5, 1 << 32):
                rejects(ValueError, crypto.pbkdf2_into, algorithm, ikm, salt, invalid, 6, result)
            for invalid in (-1, True, 1.5, 1 << 32):
                rejects(ValueError, crypto.pbkdf2_into, algorithm, ikm, salt, 3, invalid, result)
            for limit in (0, 5):
                rejects(OverflowError, crypto.pbkdf2_into, algorithm, ikm, salt, 3, limit, result)
            rejects(ValueError, crypto.pbkdf2_into, algorithm, ikm, salt, 1, 1, bytearray())
            rejects(TypeError, crypto.pbkdf2_into, algorithm, ikm, salt, 1, 1, bytes(size))
            expect("PBKDF2 preserved", bytes(result), reference)
        else:
            rejects(NotImplementedError, crypto.pbkdf2_into, algorithm, ikm, salt, 1, 1, bytearray(1))
        expect(f"{name} SSKDF", crypto.sskdf_size(algorithm), size)
        if supported:
            result = bytearray(size + 1)
            crypto.sskdf_into(algorithm, ikm, info, result)
            blocks = b"".join(hashlib.new(name, i.to_bytes(4, "big") + ikm + info).digest()
                              for i in (1, 2))
            expect("SSKDF partial block", bytes(result), blocks[:size + 1])
            split = bytearray(len(result))
            parts = [info[:2], b"", info[2:]]
            crypto.sskdf_parts_into(algorithm, ikm, parts, split)
            expect("SSKDF ordered fragments", split, result)
            empty = hashlib.new(name, (1).to_bytes(4, "big") + ikm).digest()
            digest = bytearray(size)
            crypto.sskdf_parts_into(algorithm, ikm, (), digest)
            expect("SSKDF empty list", bytes(digest), empty)
            limit = [b""] * (KDF_MAX_PARTS - 1) + [info]
            crypto.sskdf_parts_into(algorithm, ikm, limit, result)
            expect("SSKDF last fragment", bytes(result), blocks[:size + 1])
            rejects(ValueError, crypto.sskdf_parts_into, algorithm, ikm, limit + [b""], result)
            rejects(ValueError, crypto.sskdf_parts_into, algorithm, b"", parts, result)
            rejects(ValueError, crypto.sskdf_parts_into, algorithm, ikm, parts, bytearray())
            rejects(TypeError, crypto.sskdf_parts_into, algorithm, ikm, info, result)
            rejects(TypeError, crypto.sskdf_parts_into, algorithm, ikm, [result], result)
            rejects(TypeError, crypto.sskdf_parts_into, algorithm, ikm, parts, bytes(size))
            rejects(ValueError, crypto.sskdf_into, algorithm, b"", info, result)
            rejects(ValueError, crypto.sskdf_into, algorithm, ikm, info, bytearray())
            rejects(TypeError, crypto.sskdf_into, algorithm, ikm, info, bytes(size))
            expect("SSKDF preserved", bytes(result), blocks[:size + 1])
        else:
            rejects(NotImplementedError, crypto.sskdf_into, algorithm, ikm, info, bytearray(1))
            rejects(NotImplementedError, crypto.sskdf_parts_into, algorithm, ikm, [info], bytearray(1))
            rejects(NotImplementedError, crypto.sskdf_into, algorithm, b"", info, bytearray())
        for operation in HkdfOperation:
            expect(f"{name} {operation.name}", crypto.hkdf_size(algorithm, operation), size)
        if not supported:
            rejects(NotImplementedError, crypto.hkdf_extract_parts, algorithm, salt, [ikm])
            rejects(NotImplementedError, crypto.hkdf_derive_parts, algorithm, salt, [ikm], info, 1)
            rejects(NotImplementedError, crypto.hkdf_extract, algorithm, salt, ikm)
            rejects(NotImplementedError, crypto.hkdf_expand, algorithm, bytes(32), info, 1)
            rejects(NotImplementedError, crypto.hkdf_derive, algorithm, salt, ikm, info, 1)
            continue
        # RFC 5869 sections 2.2 and 2.3, one block against Python's HMAC.
        prk = hmac.digest(salt, ikm, name)
        block = hmac.digest(prk, info + b"\x01", name)
        parts = (ikm[:3], b"", ikm[3:])
        expect(name, crypto.hkdf_extract_parts(algorithm, salt, parts), prk)
        expect(name, crypto.hkdf_derive_parts(algorithm, salt, parts, info, size), block)
        expect(name, crypto.hkdf_extract_parts(algorithm, salt, ()), hmac.digest(salt, b"", name))
        expect(name, crypto.hkdf_extract(algorithm, salt, ikm), prk)
        expect(name, crypto.hkdf_expand(algorithm, prk, info, size), block)
        expect(name, crypto.hkdf_derive(algorithm, salt, ikm, info, 1), block[:1])

    rejects(TypeError, crypto.hkdf_size, Digest.SHA256, 1)
    if full:
        sha = Digest.SHA256
        rejects(TypeError, crypto.hkdf_extract_parts, sha, salt, ikm)
        rejects(TypeError, crypto.hkdf_extract_parts, sha, salt, [bytearray(ikm)])
        rejects(ValueError, crypto.hkdf_extract_parts, sha, salt, [ikm] * (KDF_MAX_PARTS + 1))
        rejects(ValueError, crypto.hkdf_derive_parts, sha, salt, [ikm], info, 0)
        # RFC 5869 Appendix A.3 exercises an omitted salt and a partial second block.
        expected = bytes.fromhex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                                 "9d201395faa4b61a96c8")
        expect("HKDF empty salt", crypto.hkdf_derive(sha, b"", b"\x0b" * 22, b"", 42), expected)
        expect("HKDF limit", len(crypto.hkdf_expand(sha, bytes(32), info, 255 * 32)), 255 * 32)
        rejects(TypeError, crypto.hkdf_extract, sha, bytearray(salt), ikm)
        rejects(TypeError, crypto.hkdf_expand, sha, bytes(32), info, True)
        rejects(ValueError, crypto.hkdf_expand, sha, bytes(31), info, 1)
        for length in (0, 255 * 32 + 1, 1 << 128):
            rejects(ValueError, crypto.hkdf_derive, sha, salt, ikm, info, length)


def ec_point_vectors():
    """Reuse the C suite's ICAO Doc 9303 Part 11 Appendix G.1 example."""
    root = CLIENTS.parent / "ec"
    source = (root / "points.c").read_text() + (root / "point_vectors.h").read_text()

    def array(name):
        body = re.search(rf"uint8_t {name}\[\]\s*=\s*\{{([^}}]+)\}}", source)
        if not body:
            raise ValueError(f"missing ICAO EC vector: {name}")
        return bytes(int(value, 16) for value in re.findall(r"0x([0-9a-fA-F]{2})", body[1]))

    return tuple(map(array, ("nonce", "generator", "mapping_shared", "mapped_generator")))


RSA_PSS_SHA256 = "rsa_pss_2048_sha256_mgf1_32_test.json"


def rsa_vectors(pss_file="rsa_pss_2048_sha256_mgf1sha1_20_test.json"):
    """Use the same Wycheproof key and message for the three host clients."""
    import hashlib

    vectors = CLIENTS.parent / "vectors" / "wycheproof" / "testvectors_v1"
    message = b"Test"
    signatures = []
    key = None
    for filename in ("rsa_signature_2048_sha256_test.json", pss_file):
        group = json.loads((vectors / filename).read_bytes())["testGroups"][0]
        public = group["publicKey"]
        components = (bytes.fromhex(public["modulus"]).lstrip(b"\0"),
                      bytes.fromhex(public["publicExponent"]))
        if key is not None:
            expect("RSA fixture key", components, key)
        key = components
        signatures.append(next(bytes.fromhex(test["sig"]) for test in group["tests"]
                               if test["msg"] == message.hex() and test["result"] == "valid"))
    return (*key, hashlib.sha256(message).digest(), *signatures)


def check_prepared_rsa(crypto, n, e, digest, v15, pss, mask, salt_length):
    from tiny_crypto import Digest

    rejects(ValueError, crypto.prepare_rsa_public_key, n, b"\x02")
    rejects(NotImplementedError, crypto.prepare_rsa_public_key, n[:-1], e)
    modulus, exponent = bytearray(n), bytearray(e)
    with crypto.prepare_rsa_public_key(modulus, exponent) as key:
        modulus.clear()
        exponent.clear()
        expect("prepared public work", key.public_work, 52)
        changed = bytes([digest[0] ^ 1]) + digest[1:]
        for message, expected in ((digest, True), (changed, False), (digest, True)):
            expect("prepared v1.5", key.verify_v15(Digest.SHA256, message, v15), expected)
            expect("prepared PSS", key.verify_pss(Digest.SHA256, message, pss,
                                                 mgf_hash=mask, salt_length=salt_length), expected)
        rejects(ValueError, key.verify_v15, Digest.SHA256, digest[:-1], v15)
        rejects(TypeError, key.verify_pss, Digest.SHA256, digest, pss,
                mgf_hash=mask, salt_length=True)
        rejects(ValueError, key.verify_pss, Digest.SHA256, digest, pss,
                mgf_hash=mask, salt_length=-1)
        expect("reuse after argument error", key.verify_v15(Digest.SHA256, digest, v15), True)
        storage = key._storage
    expect("prepared key cleared", any(storage), False)
    key.close()
    rejects(RuntimeError, lambda: key.public_work)
    rejects(RuntimeError, key.verify_v15, Digest.SHA256, digest, v15)
    rejects(RuntimeError, key.verify_pss, Digest.SHA256, digest, pss,
            mgf_hash=mask, salt_length=salt_length)


def check_generated_rsa(crypto):
    from tiny_crypto import Digest, RsaOperation, RsaOptions, WorkBudget
    import hashlib

    with crypto.begin_rsa_keygen(2048, candidates=10000, requests=50000) as job:
        for _ in range(2048):
            key = job.step(WorkBudget(job.step_work * 32))
            if key is not None:
                break
        else:
            raise AssertionError("RSA generation exhausted its step limit")

    def apply(options, components, data=b""):
        units = crypto.rsa_cost(options, components)
        return crypto.rsa_execute(options, components, data, WorkBudget(units))

    sha = Digest.SHA256
    apply(RsaOptions(RsaOperation.VALIDATE), key)
    parts = apply(RsaOptions(RsaOperation.DERIVE_CRT), key)
    crt = key + tuple(parts[i:i + 128] for i in range(0, 384, 128))
    apply(RsaOptions(RsaOperation.VALIDATE_CRT), crt)
    rejects(ValueError, apply, RsaOptions(RsaOperation.VALIDATE_CRT), crt[:-1] + (bytes(128),))
    digest = hashlib.sha256(b"test").digest()
    sig = apply(RsaOptions(RsaOperation.SIGN_V15, sha), crt, digest)
    expect("generated v1.5", crypto.verify_rsa_v15(sha, *key[:2], digest, sig), True)
    sig = apply(RsaOptions(RsaOperation.SIGN_PSS, sha, sha, 32), key, digest)
    expect("generated PSS", crypto.verify_rsa_pss(
        sha, *key[:2], digest, sig, mgf_hash=sha, salt_length=32), True)
    ciphertext = apply(RsaOptions(RsaOperation.ENCRYPT, sha, sha, label=b"test"), key[:2], digest)
    decrypt = RsaOptions(RsaOperation.DECRYPT, sha, sha, label=b"test")
    expect("generated OAEP", apply(decrypt, crt, ciphertext), digest)
    rejects(ValueError, apply, RsaOptions(RsaOperation.DECRYPT, sha, sha), crt, ciphertext)
    value = bytes(255) + b"\x03"
    encoded = crypto.rsa_raw_public(*key[:2], value)
    expect("generated raw", apply(RsaOptions(RsaOperation.PRIVATE), key[:3], encoded), value)


def check_rsa_python(crypto, full, *, card=False):
    from tiny_crypto import Digest

    # The card build provides SHA-256 for both the message and MGF1.
    n, e, digest, v15, pss = rsa_vectors(RSA_PSS_SHA256) if card else rsa_vectors()
    mask = Digest.SHA256 if card else Digest.SHA1
    salt_bytes = bytes.fromhex("9b0ed64f308ed97fc9f1456a17aacb2eedba98a6"
                               "ff721b4e8d504b0d0ad49a52")[:32 if card else 20]
    args = Digest.SHA256, n, e, digest
    from tiny_crypto import RsaOperation, RsaOptions, WorkBudget
    oaep = RsaOptions(RsaOperation.ENCRYPT, Digest.SHA256, Digest.SHA256)
    if full or card:
        with crypto.begin_rsa_keygen(2048, candidates=10, requests=10) as job:
            expect("RSA pending", job.step(WorkBudget(0)), None)
            rejects(RuntimeError, job.step, WorkBudget(job.step_work), entropy=lambda _: b"")
        units = crypto.rsa_cost(oaep, (n, e))
        rejects(OverflowError, crypto.rsa_execute, oaep, (n, e), b"test", WorkBudget(0))
        ciphertext = crypto.rsa_execute(oaep, (n, e), b"test", WorkBudget(units))
        expect("RSA OAEP width", len(ciphertext), len(n))
    else:
        rejects(NotImplementedError, crypto.begin_rsa_keygen, 2048, candidates=1, requests=1)
        rejects(NotImplementedError, crypto.rsa_cost, oaep, (n, e))
    if not (full or card):
        rejects(NotImplementedError, crypto.prepare_rsa_public_key, n, e)
        rejects(NotImplementedError, crypto.rsa_modulus_supported, 2048)
        rejects(NotImplementedError, crypto.rsa_exponent_in_fips_range, e)
        rejects(NotImplementedError, crypto.rsa_raw_public, n, e, v15)
        rejects(NotImplementedError, crypto.encode_rsa_v15, Digest.SHA256, digest, len(n))
        rejects(NotImplementedError, crypto.encode_rsa_pss, Digest.SHA256, digest, len(n),
                mgf_hash=mask, salt=salt_bytes)
        rejects(NotImplementedError, crypto.verify_rsa_v15, *args, v15)
        rejects(NotImplementedError, lambda: crypto.verify_rsa_pss(
            *args, pss, mgf_hash=Digest.SHA1, salt_length=20))
        return
    check_prepared_rsa(crypto, n, e, digest, v15, pss, mask, len(salt_bytes))
    if full:
        check_generated_rsa(crypto)
        check_prepared_rsa(crypto, *rsa_vectors(RSA_PSS_SHA256), Digest.SHA256, 32)
    expect("RSA-2048 available", crypto.rsa_modulus_supported(2048), True)
    expect("unsupported RSA width", crypto.rsa_modulus_supported(2047), False)
    for exp, wanted in ((e, True), (b"\x00" + e, True), (b"\x01\x00\x00", False),
                        (b"\x03", False), (b"\x01" + bytes(31) + b"\x01", False)):
        expect("RSA exponent range", crypto.rsa_exponent_in_fips_range(exp), wanted)
    expect("RSA v1.5 representative", crypto.rsa_raw_public(n, e, v15),
           crypto.encode_rsa_v15(Digest.SHA256, digest, len(n)))
    expect("RSA PSS representative", crypto.rsa_raw_public(n, e, pss),
           crypto.encode_rsa_pss(Digest.SHA256, digest, len(n), mgf_hash=mask, salt=salt_bytes))
    rejects(ValueError, crypto.rsa_raw_public, n, e, n)
    rejects(ValueError, crypto.rsa_raw_public, n, e, v15[:-1])
    rejects(TypeError, crypto.rsa_raw_public, n, bytearray(e), v15)
    rejects(ValueError, crypto.encode_rsa_v15, Digest.SHA256, digest[:-1], len(n))
    rejects(ValueError, crypto.encode_rsa_pss, Digest.SHA256, digest, len(n),
            mgf_hash=mask, salt=bytes(len(n)))
    rejects(TypeError, crypto.encode_rsa_pss, Digest.SHA256, digest, len(n),
            mgf_hash=3, salt=salt_bytes)
    rejects(ValueError, crypto.rsa_modulus_supported, 1 << 128)
    rejects(ValueError, crypto.encode_rsa_v15, Digest.SHA256, digest, 1 << 128)
    rejects(NotImplementedError, crypto.encode_rsa_v15, Digest.SHA256, digest, 1 << 24)
    expect("PKCS #1 v1.5", crypto.verify_rsa_v15(*args, v15), True)
    expect("truncated signature", crypto.verify_rsa_v15(*args, v15[:-1]), False)
    expect("invalid exponent", crypto.verify_rsa_v15(Digest.SHA256, n, b"\x02", digest, v15), False)
    if full:
        expect("wrong MGF hash", crypto.verify_rsa_pss(
            *args, pss, mgf_hash=Digest.SHA256, salt_length=20), False)
    for salt, ok in ((len(salt_bytes), True), (len(salt_bytes) + 1, False), (256, False)):
        expect("PSS", crypto.verify_rsa_pss(*args, pss, mgf_hash=mask, salt_length=salt), ok)
    rejects(ValueError, crypto.verify_rsa_v15, Digest.SHA256, n, e, digest[:-1], v15)
    rejects(NotImplementedError, crypto.verify_rsa_v15, Digest.MD5, n, e, bytes(16), v15)
    rejects(TypeError, crypto.verify_rsa_v15, 3, n, e, digest, v15)
    rejects(TypeError, crypto.verify_rsa_v15, Digest.SHA256, bytearray(n), e, digest, v15)
    for length, error in ((True, TypeError), (-1, ValueError), (1 << 128, ValueError)):
        rejects(error, lambda: crypto.verify_rsa_pss(
            *args, pss, mgf_hash=Digest.SHA1, salt_length=length))


def check_blake2(crypto, full):
    import hashlib
    from tiny_crypto import Blake2Algorithm, Digest

    rejects(TypeError, crypto.blake2_workspace_size, Digest.SHA256)
    for algorithm, begin, reference in (
            (Blake2Algorithm.BLAKE2B, crypto.blake2b, hashlib.blake2b),
            (Blake2Algorithm.BLAKE2S, crypto.blake2s, hashlib.blake2s)):
        expect("BLAKE2 availability", crypto.blake2_workspace_size(algorithm) > 0, full)
        if not full:
            rejects(NotImplementedError, begin)
            continue
        with begin() as stream:
            expect("empty BLAKE2", stream.digest(), reference().digest())
        with begin(digest_size=19, key=b"key") as stream:
            stream.update(b"a")
            stream.update(b"bc")
            output = bytearray(b"!" * 20)
            rejects(ValueError, stream.digest_into, bytearray(18))
            stream.digest_into(output)
            expected = reference(b"abc", digest_size=19, key=b"key").digest()
            expect("keyed BLAKE2", output, expected + b"!")
            rejects(RuntimeError, stream.digest)
        for size in (0, -1, True, reference().digest_size + 1, 1 << 64):
            rejects(ValueError, lambda: begin(digest_size=size))
        rejects(ValueError, lambda: begin(key=bytes(reference().digest_size + 1)))


def check_streaming_python(crypto, enabled, full):
    import copy
    import hashlib
    from tiny_crypto import Digest

    for operation in (crypto.hash_size, crypto.hash_workspace_size, crypto.hash):
        rejects(TypeError, operation, SHA256)
    chunks = (b"", bytes(range(127)), b"\0", b"next block", b"")
    for algorithm in Digest:
        supported = full or (enabled and algorithm == Digest.SHA256)
        name = algorithm.name.lower()
        size = hashlib.new(name).digest_size if supported else 0
        expect("streaming digest size", crypto.hash_size(algorithm), size)
        expect("hash workspace available", crypto.hash_workspace_size(algorithm) > 0, supported)
        if not supported:
            rejects(NotImplementedError, crypto.hash, algorithm)
            continue
        expected = hashlib.new(name, b"".join(chunks))
        with crypto.hash(algorithm) as stream, crypto.hash(algorithm) as empty:
            expect("digest name", stream.name, name)
            expect("digest size", stream.digest_size, size)
            rejects(TypeError, copy.copy, stream)
            rejects(TypeError, copy.deepcopy, stream)
            rejects(TypeError, stream.update, bytearray(1))
            for chunk in chunks:
                stream.update(chunk)
            expect("independent empty stream", empty.digest(), hashlib.new(name).digest())
            expect("streaming digest", stream.hexdigest(), expected.hexdigest())
            rejects(RuntimeError, stream.update, b"")
            rejects(RuntimeError, stream.digest)
        with crypto.hash(algorithm) as stream:
            stream.update(b"".join(chunks))
            rejects(TypeError, stream.digest_into, bytes(size))
            short = bytearray(b"!" * (size - 1))
            rejects(ValueError, stream.digest_into, short)
            expect("short destination untouched", short, b"!" * (size - 1))
            output = bytearray(b"!" * (size + 1))
            stream.digest_into(output)
            expect("retry into larger destination", output, expected.digest() + b"!")
            rejects(RuntimeError, stream.digest_into, output)
        with crypto.hash(algorithm) as cancelled:
            cancelled.update(b"partial")
        cancelled.close()
        rejects(RuntimeError, cancelled.digest)
        rejects(RuntimeError, cancelled.__enter__)


def mac_vector(algorithm):
    import hmac
    from tiny_crypto import Mac

    if algorithm in (Mac.AES_CMAC, Mac.AES_DYNAMIC_CMAC):
        # NIST SP 800-38B, example 1
        return (bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"), b"",
                bytes.fromhex("bb1d6929e95937287fa37d129b756746"))
    if algorithm == Mac.DES_CMAC:
        # NIST SP 800-38B, three-key TDEA, example 13
        return (bytes.fromhex("8aa83bf8cbda10620bc1bf19fbb6cd58bc313d4a371ca8b5"), b"",
                bytes.fromhex("b7a688e122ffaf95"))
    key, message = b"key", b"binary\x00message"
    return key, message, hmac.digest(key, message, algorithm.name[5:].lower())


def check_mac_streams(crypto, enabled, full):
    import hmac
    from tiny_crypto import Digest, Mac

    if full:
        # NIST SP 800-38B single-block examples, shared with tests/aes/dynamic_test.c.
        block = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
        for key_hex, tag_hex in (
            ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
             "9e99a7bf31e710900662f65e617c5184"),
            ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
             "28a7023f452e8f82bd4bf28d8c37c35c"),
        ):
            key, tag = bytes.fromhex(key_hex), bytes.fromhex(tag_hex)
            for algorithm in (Mac.AES_CMAC, Mac.AES_DYNAMIC_CMAC):
                with crypto.mac_stream(algorithm, key) as stream:
                    stream.update(block[:7])
                    stream.update(block[7:])
                    expect("wide AES-CMAC stream", stream.digest(), tag)
                expect("wide AES-CMAC verify", crypto.verify_mac(algorithm, key, block, tag), True)
            expect("wide AES-CMAC", crypto.mac(Mac.AES_CMAC, key, block, 16), tag)

    for operation in (crypto.mac_stream_size, crypto.mac_stream_workspace_size):
        rejects(TypeError, operation, Digest.SHA256)
    rejects(TypeError, crypto.mac_stream, Digest.SHA256, b"key")
    rejects(TypeError, crypto.mac_stream, Mac.HMAC_SHA256, bytearray(16))
    for algorithm in Mac:
        available = enabled if algorithm == Mac.AES_DYNAMIC_CMAC else full
        expect("MAC stream workspace", crypto.mac_stream_workspace_size(algorithm) > 0, available)
        if not available:
            expect("disabled MAC stream", crypto.mac_stream_size(algorithm), 0)
            rejects(NotImplementedError, crypto.mac_stream, algorithm, b"key")
            continue
        key, message, tag = mac_vector(algorithm)
        size = len(tag)
        expect("full MAC stream size", crypto.mac_stream_size(algorithm), size)
        with crypto.mac_stream(algorithm, key) as stream:
            expect("MAC tag size", stream.digest_size, size)
            stream.update(message[:1])
            stream.update(message[1:])
            short = bytearray(b"!" * (size - 1))
            rejects(ValueError, stream.digest_into, short)
            expect("short tag destination untouched", short, b"!" * (size - 1))
            expect("streaming tag", stream.digest(), tag)
            rejects(RuntimeError, stream.update, b"")
        data = bytes(range(137))
        if algorithm in (Mac.AES_CMAC, Mac.DES_CMAC):
            iv = bytes(range(1, size + 1))
            with crypto.mac_stream(algorithm, key) as stream:
                stream.update(b"")
                rejects(TypeError, stream.set_iv, bytearray(iv))
                stream.set_iv(iv)
                rejects(ValueError, stream.set_iv, iv[:-1])
                stream.update(data[:1])
                rejects(RuntimeError, stream.set_iv, bytes(size))
                stream.update(data[1:])
                # A nonzero CMAC IV is XORed into the first complete block.
                first = bytes(a ^ b for a, b in zip(data, iv))
                expected = crypto.mac(algorithm, key, first + data[size:], size)
                expect("CMAC retains the original IV", stream.digest(), expected)
            rejects(RuntimeError, stream.set_iv, iv)
        elif algorithm == Mac.AES_DYNAMIC_CMAC:
            rejects(ValueError, crypto.mac_stream, algorithm, key[:-1])
            with crypto.mac_stream(algorithm, key) as stream:
                rejects(NotImplementedError, stream.set_iv, bytes(16))
                expect("dynamic CMAC after rejected IV", stream.digest(), tag)
        else:
            for secret in (b"", bytes(range(140))):
                with crypto.mac_stream(algorithm, secret) as stream:
                    rejects(NotImplementedError, stream.set_iv, bytes(16))
                    stream.update(data)
                    expected = hmac.digest(secret, data, algorithm.name[5:].lower())
                    expect("empty or long HMAC key", stream.digest(), expected)
        with crypto.mac_stream(algorithm, key) as cancelled:
            cancelled.update(b"partial")
        cancelled.close()
        rejects(RuntimeError, cancelled.digest)


def check_kmac256(crypto, full):
    from tiny_crypto import MacOperation

    for operation in MacOperation:
        expect("KMAC256 availability", crypto.kmac256_available(operation), full)
    expect("KMAC256 workspace", crypto.kmac256_workspace_size() > 0, full)
    rejects(TypeError, crypto.kmac256_available, 1)
    rejects(TypeError, crypto.kmac256_stream, bytearray(32))
    if not full:
        rejects(NotImplementedError, crypto.kmac256, b"", b"", 8)
        rejects(NotImplementedError, crypto.verify_kmac256, b"", b"", bytes(8))
        rejects(NotImplementedError, crypto.kmac256_stream, b"")
        return

    # NIST SP 800-185, KMAC sample 4.
    key, message = bytes(range(0x40, 0x60)), bytes(range(4))
    custom = b"My Tagged Application"
    expected = bytes.fromhex(
        "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7"
        "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd")
    expect("KMAC256 custom", crypto.kmac256(key, message, 64, custom=custom), expected)
    expect("KMAC256 verify", crypto.verify_kmac256(key, message, expected, custom=custom), True)
    expect("KMAC256 wrong customization", crypto.verify_kmac256(key, message, expected), False)
    with crypto.kmac256_stream(key, custom=custom) as stream:
        stream.update(message[:1])
        stream.update(message[1:])
        rejects(TypeError, stream.digest, True)
        rejects(ValueError, stream.digest, 1 << 64)
        rejects(ValueError, stream.digest, 4)
        rejects(ValueError, lambda: stream.digest(8, short_tag=True))
        expect("KMAC256 retry", stream.digest(64), expected)
        rejects(RuntimeError, stream.__enter__)
    rejects(ValueError, crypto.kmac256, key, message, 4)
    rejects(ValueError, crypto.verify_kmac256, key, message, bytes(4))
    rejects(ValueError, lambda: crypto.kmac256(key, message, 3, short_tag=True))
    rejects(TypeError, lambda: crypto.kmac256(key, message, 8, short_tag=0))
    short = crypto.kmac256(key, message, 4, custom=custom, short_tag=True)
    expect("KMAC length is encoded", short != expected[:4], True)
    expect("KMAC short verify", crypto.verify_kmac256(
        key, message, short, custom=custom, short_tag=True), True)
    with crypto.kmac256_stream(key, custom=custom) as stream:
        stream.update(message)
        output = bytearray(b"!!!!")
        rejects(ValueError, stream.digest_into, output)
        expect("KMAC rejected output untouched", output, b"!!!!")
        stream.digest_into(output, short_tag=True)
        expect("short KMAC", output, short)
    with crypto.kmac256_stream(b"") as stream:
        expect("empty KMAC", stream.hexdigest(137), crypto.kmac256(b"", b"", 137).hex())


def check_iso9797(crypto, full):
    from tiny_crypto import Iso9797Algorithm as Algorithm, Iso9797Padding as Padding, MacOperation

    # ISO/IEC 9797-1:2011 Annex B.4 and the independent three-key
    # DES-CBC/ECB reference in tests/des/test.c.
    key = bytes.fromhex("0123456789abcdeffedcba98765432100011223344556677")
    message = b"Now is the time for all "
    retail = Algorithm.ALG3, Padding.NONE, key[:16]
    expect("ISO 9797 workspace", crypto.iso9797_workspace_size() > 0, full)
    for operation in MacOperation:
        expect("ISO key width", crypto.iso9797_available(operation, *retail[:2], 24), False)
    rejects(TypeError, crypto.iso9797_available, MacOperation.STREAM, 3, Padding.NONE, 16)
    rejects(TypeError, crypto.iso9797_stream, Algorithm.ALG3, 0, key[:16])
    rejects(ValueError, crypto.iso9797_available, MacOperation.STREAM, *retail[:2], -1)
    rejects(NotImplementedError, crypto.iso9797_stream, *retail[:2], key)
    cases = (
        (*retail, message, "a1c72e74ea3fa9b6"),
        (Algorithm.ALG1, Padding.PAD1, key, message[:-1], "4407a01fa87c18e2"),
        (Algorithm.ALG3_3KEY_EXTENSION, Padding.PAD2, key, message[:-1], "5ccd8f7a05c80522"),
    )
    for algorithm, padding, secret, data, expected in cases:
        args = algorithm, padding, secret
        for operation in MacOperation:
            expect("ISO 9797 availability",
                   crypto.iso9797_available(operation, algorithm, padding, len(secret)), full)
        tag = bytes.fromhex(expected)
        if not full:
            rejects(NotImplementedError, crypto.iso9797, *args, data)
            rejects(NotImplementedError, crypto.verify_iso9797, *args, data, tag)
            rejects(NotImplementedError, crypto.iso9797_stream, *args)
            continue
        for short, value in ((False, tag), (True, tag[:4])):
            expect("ISO 9797 tag", crypto.iso9797(*args, data, len(value), short_tag=short), value)
            expect("ISO 9797 verify",
                   crypto.verify_iso9797(*args, data, value, short_tag=short), True)
            expect("ISO 9797 mismatch",
                   crypto.verify_iso9797(*args, data, bytes(len(value)), short_tag=short), False)
        with crypto.iso9797_stream(*args) as stream:
            stream.update(data[:7])
            stream.update(data[7:])
            rejects(ValueError, stream.digest_into, bytearray(7))
            expect("ISO 9797 streaming", stream.digest(), tag)
    if full:
        rejects(ValueError, crypto.iso9797, *retail, message, 9)
        rejects(ValueError, crypto.verify_iso9797, *retail, message, bytes(7))
        for incomplete in (b"", b"x"):
            rejects(RuntimeError, crypto.verify_iso9797, *retail, incomplete, bytes(8))
            with crypto.iso9797_stream(*retail) as stream:
                stream.update(incomplete)
                rejects(RuntimeError, stream.digest)
                rejects(RuntimeError, stream.__enter__)
                rejects(RuntimeError, stream.update, message)


def check_cipher_vector(crypto, mode, key, iv, message, expected, *, bits=None, split=None):
    from tiny_crypto import CipherDirection, CipherMode

    with crypto.cipher(mode, CipherDirection.ENCRYPT, key, iv=iv) as cipher:
        if iv is None:
            rejects(ValueError, cipher.set_iv, bytes(len(message)))
            rejects(ValueError, cipher.update, message + message)
        else:
            rejects(ValueError, cipher.set_iv, iv[:-1])
            expect("empty cipher input", cipher.update(b""), b"")
        if split is None:
            actual = cipher.update(message, bit_length=bits)
        else:
            actual = cipher.update(message[:split]) + cipher.update(message[split:])
        expect(f"{mode.name} encrypt", actual, expected)
        if mode == CipherMode.DES_CFB64 and len(message) % 8:
            rejects(RuntimeError, cipher.update, b"x")
            cipher.set_iv(iv)
            expect("reset after short CFB64 segment", cipher.update(message), expected)
    cipher.close()
    rejects(RuntimeError, cipher.update, message)
    with crypto.cipher(mode, CipherDirection.DECRYPT, key, iv=iv) as cipher:
        output = bytearray(expected)
        cipher.update_in_place(output, bit_length=bits)
        expect(f"{mode.name} decrypt in place", output, message)


def check_des_modes(crypto):
    from tiny_crypto import CipherDirection as Direction, CipherMode as Mode

    vectors = CLIENTS.parent / "vectors" / "des" / "edge_cases.json"
    for group in json.loads(vectors.read_bytes())["testGroups"]:
        for case in group["tests"]:
            mode = Mode[f"DES_{case['mode']}"]
            key, iv, message, expected = (bytes.fromhex(case[name])
                                          for name in ("key", "iv", "msg", "ct"))
            # CFB1 vectors include spare storage after the last packed byte.
            expected += message[len(expected):]
            check_cipher_vector(crypto, mode, key, None if mode == Mode.DES_ECB else iv,
                                message, expected, bits=case.get("bitLength"),
                                split=8 if mode == Mode.DES_CFB64 else None)

    key = bytes.fromhex("0123456789abcdef")
    iv = bytes(range(0xf0, 0xf8))
    check_cipher_vector(crypto, Mode.DES_CTR, key, iv, bytes(range(13)),
                        bytes.fromhex("052bdbe1deebea7af95ddaca8e"), split=5)
    # Inverse CBC encrypts by applying the inverse block primitive.
    with crypto.cipher(Mode.DES_ECB, Direction.DECRYPT, key) as inverse:
        expected = inverse.update(iv)
    check_cipher_vector(crypto, Mode.DES_CBC_INVERSE, key, iv, bytes(8), expected)
    with crypto.cipher(Mode.DES_CFB1, Direction.ENCRYPT, key, iv=iv) as cipher:
        rejects(ValueError, lambda: cipher.update(b"x", bit_length=9))
        rejects(TypeError, lambda: cipher.update(b"x", bit_length=True))
        expected = cipher.update(b"abc", bit_length=24)
        cipher.set_iv(iv)
        expect("CFB1 all bits", cipher.update(b"abc"), expected)


def check_gcm_stream(crypto, full):
    from tiny_crypto import Aead

    key, nonce = bytes(16), bytes(12)
    create = crypto.gcm_sealer
    expect("GCM stream support", bool(crypto.gcm_workspace_size(len(key))), full)
    expect("invalid GCM key", crypto.gcm_workspace_size(15), 0)
    if not full:
        rejects(NotImplementedError, create, key, nonce)
        return
    rejects(TypeError, lambda: create(key, nonce, short_tag=1))
    rejects(ValueError, create, key, b"")
    rejects(ValueError, lambda: create(key, nonce, tag_length=8))
    rejects(ValueError, lambda: create(key, nonce, short_tag=True))
    for length in (4, 8, 12, 13, 14, 15, 16):
        iv = bytes([length]) * 12
        options = dict(short_tag=length < 12, tag_length=length)
        data = bytes(range(49))
        encrypted, tag = crypto.seal(Aead.GCM, key, iv, b"header", data, **options)
        with create(key, iv, **options) as stream:
            stream.update_aad(b"he")
            stream.update_aad(b"ader")
            first = stream.update(data[:3])
            rejects(ValueError, stream.update_aad, b"late")
            rest = bytearray(data[3:])
            stream.update_in_place(rest)
            expect("GCM stream ciphertext", first + rest, encrypted)
            rejects(ValueError, stream.finish_into, bytearray(length - 1))
            if length == 16:
                expect("GCM stream tag", stream.finish(), tag)
            else:
                output = bytearray(length + 1)
                stream.finish_into(output)
                expect("GCM stream tag", bytes(output), tag + b"\0")
            rejects(RuntimeError, stream.finish)
    with create(key, nonce, tag_length=4, short_tag=True) as stream:
        stream.update_aad(bytes(1024))
        blocked = bytearray(b"x")
        rejects(ValueError, stream.update_in_place, blocked)
        expect("short tag packet bound", blocked, bytearray(b"x"))
        expect("empty payload", stream.update(b""), b"")
        rejects(ValueError, stream.update_aad, b"")
        expect("short tag", len(stream.finish()), 4)


def check_stream_ciphers(crypto, full):
    from tiny_crypto import StreamCipherAlgorithm as Algorithm

    # RFC 8439 section 2.3.2 and the Salsa20 specification section 9.
    vectors = (
        (Algorithm.CHACHA20, bytes(range(32)), bytes.fromhex("000000090000004a00000000"),
         1, 32, "10f1e7e4d13b5915500fdd1fa32071c4"),
        (Algorithm.SALSA20, bytes(range(1, 17)) + bytes(range(201, 217)), bytes(range(101, 109)),
         0x74737271706f6e6d, 64, "45254427290f6bc1ff8b7a06aae9d962"),
    )
    create = crypto.stream_cipher
    rejects(TypeError, crypto.stream_cipher_workspace_size, 1)
    for algorithm, key, nonce, counter, bits, expected in vectors:
        expect("stream availability", crypto.stream_cipher_workspace_size(algorithm) > 0, full)
        if not full:
            rejects(NotImplementedError, create, algorithm, key, nonce, counter)
            continue
        for invalid in (-1, True, 1 << bits):
            rejects(ValueError, create, algorithm, key, nonce, invalid)
        rejects(ValueError, create, algorithm, key[:-1], nonce, counter)
        rejects(ValueError, create, algorithm, key, nonce[:-1], counter)
        with create(algorithm, key, nonce, counter) as cipher:
            expect("empty stream", cipher.update(b""), b"")
            text = bytearray(cipher.update(bytes(81)))
            expect("stream vector", text[:16].hex(), expected)
        rejects(RuntimeError, cipher.update, b"")
        with create(algorithm, key, nonce, counter) as cipher:
            first = cipher.update(bytes(text[:61]))
            tail = text[61:]
            cipher.update_in_place(tail)
            expect("stream split", first + tail, bytes(81))
        with create(algorithm, key, nonce, (1 << bits) - 1) as cipher:
            cipher.update(b"a")
            tail = bytearray(64)
            rejects(OverflowError, cipher.update_in_place, tail)
            expect("counter limit preserved data", tail, bytes(64))
            cipher.update(bytes(63))
            rejects(OverflowError, cipher.update, b"a")


def check_ciphers(crypto, enabled, full):
    from tiny_crypto import CipherDirection as Direction, CipherMode as Mode

    query = crypto.cipher_workspace_size
    rejects(TypeError, query, 1, Direction.ENCRYPT, 16)
    rejects(TypeError, query, Mode.AES_CTR, 1, 16)
    rejects(ValueError, query, Mode.AES_CTR, Direction.ENCRYPT, 1 << 128)
    for mode in Mode:
        if mode.name.startswith("DES_"):
            widths = (8, 16, 24) if full else ()
        elif mode in (Mode.AES_DYNAMIC_BLOCK, Mode.AES_DYNAMIC_CBC):
            widths = (16, 24, 32) if enabled else ()
        elif mode == Mode.AES_CTR:
            widths = (16,) if enabled else ()
        else:
            widths = (16,) if full else ()
        for direction in Direction:
            for size in (8, 15, 16, 24, 32):
                expect(f"{mode.name} {direction.name} {size} bytes",
                       query(mode, direction, size) > 0, size in widths)
            if not widths:
                rejects(NotImplementedError, crypto.cipher, mode, direction, bytes(16))
    if not enabled:
        return

    # SP 800-38A Appendix F, first two blocks for message modes.
    message = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes(range(16))
    ctr = bytes(range(0xf0, 0x100))
    check_cipher_vector(crypto, Mode.AES_CTR, key, ctr, message, bytes.fromhex(
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"), split=3)
    block = bytes.fromhex("3ad77bb40d7a3660a89ecaf32466ef97")
    cbc = bytes.fromhex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2")
    check_cipher_vector(crypto, Mode.AES_DYNAMIC_BLOCK, key, None, message[:16], block)
    check_cipher_vector(crypto, Mode.AES_DYNAMIC_CBC, key, iv, message, cbc, split=16)
    key192 = bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b")
    key256 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    check_cipher_vector(crypto, Mode.AES_DYNAMIC_BLOCK, key192, None, message[:16],
                        bytes.fromhex("bd334f1d6e45f25ff712a214571fa5cc"))
    check_cipher_vector(crypto, Mode.AES_DYNAMIC_CBC, key256, iv, message, bytes.fromhex(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"), split=16)
    with crypto.cipher(Mode.AES_DYNAMIC_CBC, Direction.ENCRYPT, key) as cipher:
        rejects(RuntimeError, cipher.update, b"")
        cipher.set_iv(iv)
        rejects(ValueError, cipher.update, message[:-1])
        expect("retry CBC", cipher.update(message), cbc)
    with crypto.cipher(Mode.AES_CTR, Direction.ENCRYPT, key, iv=b"\xff" * 16) as cipher:
        rejects(TypeError, cipher.update_in_place, b"")
        rejects(TypeError, cipher.update, bytearray(1))
        rejects(ValueError, lambda: cipher.update(b"x", bit_length=8))
        output = bytearray(17)
        rejects(RuntimeError, cipher.update_in_place, output)
        expect("counter overrun leaves data intact", output, bytes(17))
        cipher.update(bytes(1))
        cipher.update(bytes(15))
        rejects(RuntimeError, cipher.update, b"x")
        cipher.set_iv(ctr)
        cipher.update_in_place(bytearray())
        expect("counter reset", cipher.update(message[:1]), b"\x87")
    if full:
        check_cipher_vector(crypto, Mode.AES_ECB, key, None, message[:16], block)
        check_cipher_vector(crypto, Mode.AES_CBC, key, iv, message, cbc, split=16)
        check_cipher_vector(crypto, Mode.AES_OFB, key, iv, message, bytes.fromhex(
            "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825"), split=7)
        check_des_modes(crypto)


def check_siv(crypto, full):
    # RFC 5297 Appendix A.2. The nonce is the last component.
    key = bytes.fromhex("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f")
    parts = [bytes.fromhex("00112233445566778899aabbccddeeffdeaddadadeaddada"
                           "ffeeddccbbaa99887766554433221100"),
             bytes.fromhex("102030405060708090a0"), bytes.fromhex("09f911029d74e35bd84156c5635688c0")]
    plain = b"this is some plaintext to encrypt using SIV-AES"
    cipher = bytes.fromhex("cb900f2fddbe404326601965c889bf17dba77ceb094fa663b7a3f748ba8af829"
                           "ea64ad544a272e9c485b62a3fd5c0d")
    tag = bytes.fromhex("7bdb6e3b432667eb06f4d14bff2fbd0f")
    seal, unseal = crypto.siv_seal, crypto.siv_open
    for available in (crypto.siv_can_seal, crypto.siv_can_open):
        for length in (0, 16, 31, 32, 33, 48, 64, 65):
            expect("SIV key width", available(length), full and length in (32, 48, 64))
        rejects(ValueError, available, -1)
    if not full:
        rejects(NotImplementedError, seal, key, parts, plain)
        rejects(NotImplementedError, unseal, key, parts, cipher, tag)
        return
    expect("SIV RFC 5297 seal", seal(key, parts, plain), (cipher, tag))
    expect("SIV RFC 5297 open", unseal(key, parts, cipher, tag), plain)
    for wrong in (parts[::-1], [b"".join(parts)], parts + [b""]):
        rejects(ValueError, unseal, key, wrong, cipher, tag)
    for invalid in (tag[:-1], tag + b"x", bytes(16)):
        rejects(ValueError, unseal, key, parts, cipher, invalid)
    rejects(TypeError, seal, key, b"bytes", plain)
    rejects(TypeError, seal, key, [bytearray()], plain)
    rejects(ValueError, seal, key, [b""] * 127, plain)
    rejects(ValueError, unseal, key, [b""] * 127, cipher, tag)
    for width in (32, 48, 64):
        key = bytes(range(width))
        packet = seal(key, (), b"")
        expect("empty SIV", unseal(key, [], *packet), b"")
        rejects(ValueError, unseal, key, [b""], *packet)
        parts = [b""] * 126
        expect("SIV maximum components", unseal(key, parts, *seal(key, parts, plain)), plain)


def check_busy_stream(stream, feed):
    """A visitor can wait for work on another thread without deadlocking the parser."""
    from threading import Thread

    failures = []

    def try_calls():
        try:
            rejects(RuntimeError, stream.finish)
            rejects(RuntimeError, feed, b"")
            rejects(RuntimeError, stream.close)
            rejects(RuntimeError, stream.__enter__)
        except BaseException as error:
            failures.append(error)

    worker = Thread(target=try_calls, daemon=True)
    worker.start()
    worker.join(timeout=3)
    if worker.is_alive():
        raise AssertionError("Concurrent call waited for its own visitor")
    if failures:
        raise failures[0]


def check_tlv_sequences(crypto, enabled, ber_enabled, stream_enabled):
    import copy
    import gc
    import weakref
    from tiny_crypto import ParseLimits, TlvEventKind, TlvProfile

    limits = ParseLimits(64, 32, 8, 4, 0)
    der, ber = TlvProfile.DER, TlvProfile.BER
    begin, value, close = TlvEventKind.BEGIN, TlvEventKind.VALUE, TlvEventKind.CLOSE
    data = bytes.fromhex("30 04 04 02 41 42 05 00")
    read, walk, open_stream = crypto.tlv_reader, crypto.tlv_walk, crypto.tlv_stream
    if not stream_enabled:
        rejects(NotImplementedError, open_stream, der, limits)
    if not enabled:
        rejects(NotImplementedError, list, read(der, data, limits))
        rejects(NotImplementedError, walk, der, data, limits)
        return

    roots = list(read(der, data, limits))
    expect("TLV roots", [item.encoded for item in roots], [data[:6], data[6:]])
    child, = crypto.tlv_children(der, roots[0], limits)
    expect("TLV child", child.value, b"AB")
    expect("TLV child borrows input", child.value.obj is data, True)
    rejects(ValueError, list, crypto.tlv_children(der, roots[1], limits))
    rejects(TypeError, crypto.tlv_children, der, data, limits)
    rejects(ValueError, list, read(der, data[:-1], limits))
    rejects(OverflowError, list, read(der, data, limits._replace(max_elements=1)))
    rejects(OverflowError, walk, der, data, limits._replace(max_elements=2))
    rejects(OverflowError, walk, der, data, limits._replace(max_depth=0))
    rejects(ValueError, walk, der, data[:-1], limits)
    rejects(TypeError, walk, der, data, limits, 42)
    rejects(TypeError, walk, der, bytearray(data), limits)
    rejects(TypeError, walk, 0, data, limits)
    walk(der, data, limits)
    if not ber_enabled:
        rejects(NotImplementedError, list, read(ber, data, limits))
        rejects(NotImplementedError, walk, ber, data, limits)
    padded = TlvProfile.ISO7816_PAD_ZERO
    template, = read(padded, b"\0\xe1\x03\0\x53\0\0", limits)
    expect("root skips padding", template.encoded, b"\xe1\x03\0\x53\0")
    rejects(ValueError, list, crypto.tlv_children(padded, template, limits))

    events = []
    walk(der, data, limits, events.append)
    expect("TLV walk offsets", [(e.kind, e.offset, e.depth, e.data) for e in events], [
        (begin, 0, 0, data[:2]), (begin, 2, 1, data[2:4]), (value, 4, 1, b"AB"),
        (close, 6, 1, b""), (close, 6, 0, b""), (begin, 6, 0, data[6:]), (close, 8, 0, b""),
    ])
    expect("TLV headers", [e.header.number if e.header else None for e in events],
           [16, 4, None, None, None, 5, None])
    expect("TLV walk borrows bytes", events[2].data.obj is data, True)
    failure = LookupError("visitor stopped")
    calls = []

    def stop(event):
        calls.append(event)
        raise failure

    rejects(LookupError, walk, der, data, limits, stop)
    expect("TLV stopped walking", calls, events[:1])
    if not stream_enabled:
        return

    pieces = []
    with open_stream(der, limits) as stream:
        for i, octet in enumerate(data, 1):
            expect("TLV between roots", stream.feed(bytes([octet]), pieces.append), i in (6, 8))
        stream.finish()
        rejects(ValueError, stream.feed, b"")
    expect("TLV stream chunks", [e.data for e in pieces if e.kind == value], [b"A", b"B"])
    expect("TLV split headers", [e for e in pieces if e.kind != value],
           [e for e in events if e.kind != value])
    rejects(RuntimeError, stream.finish)
    with open_stream(der, limits) as stream:
        expect("TLV incomplete", stream.feed(data[:-1]), False)
        rejects(ValueError, stream.finish)
        rejects(ValueError, stream.feed, data[-1:])
    with open_stream(der, limits._replace(max_input=4)) as stream:
        rejects(OverflowError, stream.feed, data)
        rejects(OverflowError, stream.finish)
    calls.clear()
    with open_stream(der, limits) as stream:
        rejects(LookupError, stream.feed, data, stop)
        expect("TLV stopped streaming", calls, events[:1])
        rejects(RuntimeError, stream.finish)
    with open_stream(der, limits) as stream:
        storage = stream._storage
        rejects(TypeError, copy.copy, stream)

        def check_reentry(event):
            if event.offset == 0:
                check_busy_stream(stream, stream.feed)
            rejects(RuntimeError, stream.feed, b"")
            rejects(RuntimeError, stream.finish)
            rejects(RuntimeError, stream.close)
            rejects(RuntimeError, stream.__init__, crypto, der, limits)

        rejects(TypeError, stream.feed, bytearray(data))
        rejects(TypeError, stream.feed, data, 42)
        ref = weakref.ref(check_reentry)
        stream.feed(data, check_reentry)
        del check_reentry
        gc.collect()
        expect("TLV visitor released after feed", ref(), None)
        stream.finish()
    expect("TLV storage wiped on close", any(storage), False)
    if ber_enabled:
        encoded = bytes.fromhex("30 80 04 01 41 00 00")
        indefinite = []
        with open_stream(ber, limits) as stream:
            stream.feed(encoded[:-1], indefinite.append)
            stream.feed(encoded[-1:], indefinite.append)
            stream.finish()
        expect("TLV indefinite header", indefinite[0].header.value_length, None)
        expect("TLV EOC split across chunks", indefinite[-1].data, b"\0\0")


def check_tlv_readers(crypto, enabled, ber_enabled):
    from tiny_crypto import ParseLimits, TlvProfile, TlvTagClass

    limits = ParseLimits(64, 32, 8, 4, 0)
    der, ber = TlvProfile.DER, TlvProfile.BER
    data = bytes.fromhex("7f 21 03 04 01 41 05 00")
    header, read, tree = crypto.tlv_header_read, crypto.tlv_read, crypto.tlv_read_tree
    for call in (header, read, tree):
        if not enabled:
            rejects(NotImplementedError, call, der, data, limits)
            continue
        rejects(TypeError, call, 0, data, limits)
        rejects(TypeError, call, der, bytearray(data), limits)
        rejects(ValueError, call, der, data[:2], limits)
        rejects(OverflowError, call, der, data, limits._replace(max_input=7))
        if not ber_enabled:
            rejects(NotImplementedError, call, ber, data, limits)
    if not enabled:
        return
    prefix = header(der, data[:3], limits)
    expect("application tag", prefix, (data[:2], 33, TlvTagClass.APPLICATION, True, False, 3, 3))
    first = tree(der, data, limits)
    expect("complete element", first, (prefix, data[:6], data[3:6]))
    expect("shallow element", read(der, data, limits), first)
    expect("borrowed value", first.value.obj is data, True)
    rest = memoryview(data)[len(first.encoded):]
    expect("sibling", read(der, rest, limits).header.number, 5)
    bad = bytes.fromhex("30 03 04 02 41")
    expect("outer only", read(der, bad, limits).value, bad[2:])
    rejects(ValueError, tree, der, bad, limits)
    rejects(OverflowError, tree, der, data, limits._replace(max_elements=1))
    if ber_enabled:
        indefinite = bytes.fromhex("30 80 04 01 41 00 00")
        expect("indefinite header", header(ber, indefinite[:2], limits).value_length, None)
        rejects(NotImplementedError, read, ber, indefinite, limits)
        obj = tree(ber, indefinite, limits)
        expect("exclude terminator", obj.value, indefinite[2:-2])
        expect("include terminator", obj.encoded, indefinite)
        rejects(ValueError, tree, ber, indefinite[:-1], limits)


def check_tlv(crypto, enabled, full):
    from tiny_crypto import TlvProfile

    size, encode, write = crypto.tlv_encoded_size, crypto.tlv_encode, crypto.tlv_encode_into
    iso, tag = TlvProfile.ISO7816, b"\x5f\x20"
    output = bytearray(b".....")
    rejects(TypeError, size, 1, tag, 0)
    rejects(TypeError, encode, iso, tag, bytearray())
    rejects(TypeError, write, iso, tag, b"", b"")
    for invalid in (-1, True, 1 << (8 * ctypes.sizeof(ctypes.c_size_t))):
        rejects(ValueError, size, iso, tag, invalid)
    for profile in TlvProfile:
        if full or (enabled and profile == iso):
            expect("TLV size", size(profile, tag, 0), 3)
            expect("TLV empty", encode(profile, tag, b""), tag + b"\0")
        else:
            rejects(NotImplementedError, size, profile, tag, 0)
            rejects(NotImplementedError, write, profile, tag, b"", output)
    expect("disabled TLV preserves destination", output, b".....")
    if not enabled:
        return
    for invalid in (b"", b"\x00", b"\x5f", b"\x04\x01", b"\xff\x20"):
        rejects(ValueError, size, iso, invalid, 1)
        rejects(ValueError, write, iso, invalid, b"x", output)
    rejects(OverflowError, size, iso, tag, 1 << 24)
    rejects(OverflowError, write, iso, tag, b"abc", output)
    expect("rejected TLV preserves destination", output, b".....")
    expect("TLV written", write(iso, tag, b"x", output), 4)
    expect("TLV destination tail", output, tag + b"\x01x.")
    for length, field in ((127, b"\x7f"), (128, b"\x81\x80"), (256, b"\x82\x01\0")):
        value = bytes(length)
        expect("TLV minimal length", encode(iso, tag, value), tag + field + value)
    if full:
        expect("DER long tag", encode(TlvProfile.DER, b"\xff\x20", b""), b"\xff\x20\0")


def check_aamva(crypto, full):
    subfile = crypto.aamva_find_subfile
    field = crypto.aamva_find_field
    data = b"IDDAA\nDABVALUE\r"
    encoded = b"@\n\x1e\rANSI 999999100001ID00310015" + data
    if not full:
        rejects(NotImplementedError, subfile, encoded, b"ID")
        rejects(NotImplementedError, field, data, b"DAA")
        return
    found = subfile(encoded, b"ID")
    expect("AAMVA subfile", found, data)
    expect("AAMVA missing subfile", subfile(encoded, b"DL"), None)
    value = field(found, b"DAB")
    expect("AAMVA field", value, b"VALUE")
    empty = field(found, b"DAA")
    expect("AAMVA empty field", empty, b"")
    expect("AAMVA missing field", field(found, b"DAC"), None)
    for result in (found, value, empty):
        expect("AAMVA borrowed bytes", result.obj is encoded and result.readonly, True)
    rejects(ValueError, subfile, encoded[:-1], b"ID")
    rejects(ValueError, subfile, encoded, b"I")
    rejects(NotImplementedError, subfile, encoded[:15] + b"00" + encoded[17:], b"ID")
    rejects(ValueError, field, b"IDDAA\nDAA\r", b"DAA")
    rejects(ValueError, field, data, b"daa")
    rejects(ValueError, field, data, b"DAAX")
    rejects(TypeError, field, memoryview(bytearray(data)), b"DAA")
    rejects(TypeError, field, data, "DAA")


def check_piv_secure(crypto):
    from tiny_crypto import ParseLimits, PivApplication, PivObjectProfile, PivSmSuite, PivPinPolicy

    apt = bytes.fromhex("612A4F0BA00000030800001000010079074F05A000000308500A49442D4F6E6520504956"
                        "AC068001270601007F6608020203F802027FFF9000")
    discovery = bytes.fromhex("7E124F0BA0000003080000100001005F2F024C009000")
    root = CLIENTS.parent / "vectors/piv"
    records = (root / "synthetic/sm/p256.txt").read_text().splitlines()
    cvc, nonce, tag = map(bytes.fromhex, records[1:4])
    value = bytes(1) + nonce + tag + cvc
    response = bytes((0x7c, 0x81, len(value) + 3, 0x82, 0x81, len(value))) + value + bytes.fromhex("9000")
    answers = iter((apt, discovery, bytes.fromhex("9000"), response))

    with crypto.piv_link(lambda command, capacity: next(answers), exchanges=10, contactless=True) as link:
        link.select(PivApplication.PIV)
        policy = link.discovery_get(PivObjectProfile.PIV)
        expect("discovery AID", policy.aid, discovery[4:15])
        expect("plain policy", policy.secured, False)
        expect("VCI advertised", bool(policy.policy & PivPinPolicy.VCI), True)
        rejects(RuntimeError, link.vci_establish)
        expect("no bound peer", link.sm_peer_matches(b"unbound"), False)
        rejects(ValueError, link.sm_key_request, PivSmSuite.CS2, bytes(8),
                entropy=lambda n: (1).to_bytes(n, "big"))
        peer = link.sm_key_request(PivSmSuite.CS2, bytes(8), entropy=lambda n: (1).to_bytes(n, "big"))
        expect("link key response", peer, (cvc, nonce, tag, 0))
        limits = ParseLimits(8192, 8192, 4096, 32, 200_000_000)
        unrelated = (root / "vci_trust_anchors/card-2-direct/content-signing-certificate.der").read_bytes()
        rejects(ValueError, link.sm_authenticate_response, unrelated, limits)
        rejects(ValueError, link.secure)
        link.unsecure()


def check_piv_sm(crypto, enabled):
    import copy
    from tiny_crypto import PivSmState, PivSmSuite, PivSmAuthenticationError

    if not enabled:
        rejects(NotImplementedError, crypto.piv_sm)
        return
    fixtures = CLIENTS.parent / "vectors/piv/synthetic/sm"
    for suite, bits in ((PivSmSuite.CS2, 256), (PivSmSuite.CS7, 384)):
        lines = (fixtures / f"p{bits}.txt").read_text().splitlines()
        point, cvc, nonce, confirm, mac, reply, command, tag, answer, rmac = map(bytes.fromhex, lines)

        def synthetic(length):
            return (1).to_bytes(length, "big")

        with crypto.piv_sm() as sm:
            rejects(TypeError, copy.copy, sm)
            rejects(RuntimeError, sm.begin, suite, bytes(8), entropy=lambda n: b"")
            rejects(RuntimeError, sm.begin, suite, bytes(8), entropy=lambda n: sm.state)
            expect("failed entropy", sm.state, PivSmState.IDLE)
            rejects(ValueError, sm.begin, suite, b"short")
            rejects(RuntimeError, sm.protect, b"", prefix=b"", suffix=b"")
            for error in ("confirmation", "response", None):
                key = sm.begin(suite, bytes(8), entropy=synthetic)
                expect("ephemeral point", key, point)
                expect("begin", sm.state, PivSmState.ESTABLISHING)
                if error == "confirmation":
                    rejects(PivSmAuthenticationError, sm.finish, cvc, nonce, bytes(16),
                            card_control=0, authenticated_key=point)
                    expect("confirmation failure", sm.state, PivSmState.IDLE)
                    continue
                sm.finish(cvc, nonce, confirm, card_control=0, authenticated_key=point)
                expect("bound peer", sm.peer_matches(cvc), True)
                expect("different peer", sm.peer_matches(point), False)
                expect("empty size", sm.ciphertext_size(0), 0)
                expect("full block", sm.ciphertext_size(16), 32)
                header = bytes.fromhex("0c20008080") + bytes(11)
                status = bytes.fromhex("99029000")
                expect("first command", sm.protect(b"", prefix=header, suffix=b""), (b"", mac))
                expect("pending", sm.state, PivSmState.PENDING)
                expect("empty reply", sm.unprotect(b"", reply, prefix=b"", suffix=status), b"")
                prefix = bytes.fromhex("0ccb3fff80") + bytes(11) + bytes.fromhex("871101")
                result = sm.protect(bytes.fromhex("5c035fc102"), prefix=prefix,
                                    suffix=bytes.fromhex("970100"))
                expect("protected command", result, (command, tag))
                if error == "response":
                    rejects(PivSmAuthenticationError, sm.unprotect, answer, bytes(8),
                            prefix=prefix[-3:], suffix=status)
                    expect("lost session", sm.state, PivSmState.IDLE)
                    continue
                expect("reply", sm.unprotect(answer, rmac, prefix=prefix[-3:], suffix=status),
                       b"PIV response")
                expect("ready", sm.state, PivSmState.READY)
                sm.clear()
                expect("cleared", sm.state, PivSmState.IDLE)
        rejects(RuntimeError, sm.clear)


def check_drbg(crypto, enabled):
    from tiny_crypto import DrbgMechanism, Status

    if not enabled:
        rejects(NotImplementedError, crypto.drbg)
        return
    # NIST CAVP HMAC_DRBG, SHA-256, no reseed, first COUNT = 0.
    seed = bytes.fromhex("ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488")
    nonce = bytes.fromhex("659ba96c601dc69fc902940805ec0ca8")
    expected = bytes.fromhex(
        "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89"
        "d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc1"
        "07694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668"
        "961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8")
    requests = []

    def entropy(n):
        requests.append(n)
        return seed if len(requests) <= 2 else b""

    with crypto.drbg(nonce=nonce, entropy=entropy, prediction_resistance=True) as rng:
        out = bytearray(128)
        rng.generate_into(out)
        rng.fill(out)
        expect("HMAC DRBG", bytes(out), expected)
        rejects(OverflowError, rng.generate_into, bytearray(65537))
        rng.reseed(b"refresh")
        try:
            rng.generate_into(out, prediction_resistance=True)
        except RuntimeError:
            pass
        else:
            raise AssertionError("short entropy accepted")
        expect("failed reseed clears output", bytes(out), bytes(128))
        expect("entropy requests", requests, [32, 32, 32])
    rejects(RuntimeError, rng.fill, out)
    for mechanism in DrbgMechanism:
        with crypto.drbg(mechanism, reseed_interval=1) as rng:
            rng.fill(bytearray(65537))
            rng.reseed()
    rejects(RuntimeError, lambda: crypto.drbg(entropy=lambda _: b""))
    rejects(ValueError, lambda: crypto.drbg(entropy_bytes=1))
    rejects(ValueError, lambda: crypto.drbg(aes_key_bytes=32))
    rejects(ValueError, lambda: crypto.drbg(DrbgMechanism.CTR, aes_key_bytes=48))

    # Refuse reentrancy while the native reseed is in progress.
    def reenter(n):
        if active:
            rng.close()
        return bytes(n)

    active = False
    with crypto.drbg(entropy=reenter) as rng:
        active = True
        rejects(RuntimeError, rng.reseed)
        active = False
        rng.reseed()
        rejects(ValueError, lambda: rng.generate_into(out, prediction_resistance=True))
        storage = rng._storage
        state = rng._workspace
        short = Workspace(state.data, state.capacity - 1)
        shifted = Workspace(state.data + 1, state.capacity)
        expect("DRBG short storage", crypto._ops["drbg_clear"](short), Status.ARGUMENT)
        expect("DRBG alignment", crypto._ops["drbg_clear"](shifted), Status.ARGUMENT)
        expect("DRBG state overlaps output", crypto._ops["drbg_random"](
            state, rng._entropy, state), Status.ARGUMENT)
        expect("DRBG missing entropy", crypto._ops["drbg_reseed"](state, None, ByteSpan()), Status.ARGUMENT)
    expect("DRBG state wiped", bytes(storage), bytes(len(storage)))


def check_gzip(crypto, enabled):
    import gzip
    from tiny_crypto import GzipBudget, WorkBudget

    decode = crypto.gzip_decode_into
    budget = GzipBudget(100_000)
    member = gzip.compress(b"abc", mtime=0)
    output = bytearray(b"!" * 7)
    for invalid in (True, -1, 1 << (8 * ctypes.sizeof(ctypes.c_size_t))):
        rejects(ValueError, GzipBudget, invalid)
    rejects(TypeError, decode, member, bytes(7), budget)
    rejects(TypeError, decode, member, output, WorkBudget(100_000))
    if not enabled:
        rejects(NotImplementedError, decode, member, output, budget)
        expect("disabled GZIP output", output, b"!" * 7)
        expect("disabled GZIP work", budget.remaining, 100_000)
        return
    alias = bytearray(member)
    rejects(ValueError, decode, alias, alias, budget)
    expect("GZIP alias preserved", alias, member)
    expect("GZIP alias work", budget.remaining, 100_000)

    encoded = bytearray(member + gzip.compress(b"def", mtime=0))
    expect("GZIP count", decode(encoded, output, budget), 6)
    expect("GZIP tail", output, b"abcdef!")
    cost = 100_000 - budget.remaining
    expect("GZIP positive work", cost > 0, True)
    short = GzipBudget(cost - 1)
    rejects(OverflowError, decode, encoded, output, short)
    expect("GZIP unspent work", short.remaining < cost - 1, True)
    expect("GZIP work failure wipe", output, bytes(7))
    expect("GZIP exact work", decode(encoded, output, GzipBudget(cost)), 6)
    rejects(OverflowError, decode, encoded, bytearray(5), budget)
    expect("GZIP empty result", decode(gzip.compress(b"", mtime=0), bytearray(), budget), 0)
    maximum = ctypes.c_size_t(-1).value
    large = GzipBudget(maximum)
    expect("GZIP native-width count", decode(encoded, output, large), 6)
    expect("GZIP native-width balance", large.remaining, maximum - cost)
    for position in (-8, -4):
        corrupt = encoded.copy()
        corrupt[position] ^= 1
        output[:] = b"!" * 7
        rejects(ValueError, decode, corrupt, output, budget)
        expect("GZIP rejected trailer wipe", output, bytes(7))
    for invalid in (b"", member[:-1], member + b"!"):
        rejects(ValueError, decode, invalid, output, budget)
    encoded[2] = 7
    rejects(NotImplementedError, decode, encoded, output, budget)


def check_apdu(crypto, enabled):
    from tiny_crypto import ApduCommand, ApduFormat, ApduKind, ApduStatusClass

    standard = ApduCommand(0, 0xa4, 4, 0, bytes.fromhex("1234"))
    size = crypto.apdu_command_size
    encode = crypto.apdu_command_encode
    into = crypto.apdu_command_encode_into
    read = crypto.apdu_response_read
    classify = crypto.apdu_status_classify
    output = bytearray(b"!" * 7)
    rejects(TypeError, size, standard, kind=0)
    rejects(TypeError, size, standard, format=True)
    rejects(ValueError, classify, 0x10000)
    rejects(ValueError, size, standard, ne=-1)
    if not enabled:
        rejects(NotImplementedError, crypto.apdu_channel, 2)
        rejects(NotImplementedError, size, standard)
        rejects(NotImplementedError, into, standard, output)
        rejects(NotImplementedError, read, b"\x90\x00")
        rejects(NotImplementedError, classify, 0x9000)
        expect("disabled APDU destination", output, b"!" * 7)
        return

    expect("APDU size", size(standard, ne=256), 8)
    with crypto.apdu_channel(3) as channel:
        channel.restrict(max_response_bytes=4)
        step = channel.begin(standard, ne=256)
        expect("channel Le", step.command, bytes.fromhex("00a4040002123402"))
        rejects(RuntimeError, channel.begin, standard)
        step = channel.resume(bytes.fromhex("aa6101"))
        expect("GET RESPONSE", step.command, bytes.fromhex("00c0000001"))
        result = channel.resume(bytes.fromhex("bb9000"))
        expect("combined response", (result.data, result.status_word), (b"\xaa\xbb", 0x9000))
        expect("channel budget", channel.exchanges_left, 1)
        custom = ApduCommand(0x90, 1, 2, 3)
        result = channel.transceive(custom, lambda cmd, capacity: b"\x61\x01",
                                    kind=ApduKind.PROPRIETARY)
        expect("proprietary status", result.status_word, 0x6101)
        rejects(OverflowError, channel.begin, standard)
    rejects(RuntimeError, channel.begin, standard)
    with crypto.apdu_channel(2) as channel:
        channel.begin(standard)
        channel.abort()
        rejects(RuntimeError, channel.begin, standard)
    with crypto.apdu_channel(2) as channel:
        rejects(RuntimeError, channel.transceive, standard, lambda *args: bytes(259))
        rejects(RuntimeError, channel.begin, standard)
    expect("APDU shortest form", encode(standard, ne=256, format=ApduFormat.EXTENDED),
           bytes.fromhex("00a4040002123400"))
    rejects(ValueError, into, standard, output, ne=256)
    expect("short APDU destination", output, b"!" * 7)
    rejects(ValueError, size, standard, ne=257)
    rejects(ValueError, size, ApduCommand(0x10, 0, 0, 0))
    proprietary = ApduCommand(0x90, 1, 2, 3, standard.data)
    rejects(NotImplementedError, encode, proprietary)
    options = dict(ne=65536, format=ApduFormat.EXTENDED, kind=ApduKind.PROPRIETARY)
    output = bytearray(size(proprietary, **options))
    expect("APDU extended length", into(proprietary, output, **options), 11)
    expect("APDU extended", output, bytes.fromhex("9001020300000212340000"))
    frame = bytes.fromhex("deadbeef9000")
    response = read(frame)
    expect("APDU borrowed payload", response.data.obj is frame, True)
    expect("APDU data", response.data, frame[:-2])
    expect("APDU status", response.status_word, 0x9000)
    for sw, expected in zip((0x9000, 0x6102, 0x6282, 0x6500, 0x6c10, 0x6a82, 0x9100, 0x6000),
                            ApduStatusClass):
        expect("APDU status class", classify(sw), expected)
    for bad in ("90", "6000", "016a82"):
        rejects(ValueError, read, bytes.fromhex(bad))


def check_twic_privacy(crypto, enabled):
    from tiny_crypto import TWIC_TPK_BYTES, TwicTpkEncoding as Encoding

    read = crypto.twic_tpk_read_into
    encrypt = crypto.twic_object_encrypt_in_place
    decrypt = crypto.twic_object_decrypt_in_place
    expected = bytes(range(16))
    contents = bytes.fromhex("c010") + expected + bytes.fromhex("c10108c20100")
    card = bytes.fromhex("dfc10118") + contents
    key = bytearray(b"!" * TWIC_TPK_BYTES)
    expect("TWIC TPK width", len(key), 16)
    rejects(TypeError, read, card, 0, key)
    rejects(TypeError, read, card, Encoding.CARD, bytes(16))
    rejects(TypeError, encrypt, expected, bytes(16), 0)
    rejects(TypeError, decrypt, expected, bytes(16))
    for invalid in (True, -1, 1 << (8 * ctypes.sizeof(ctypes.c_size_t))):
        rejects(ValueError, encrypt, expected, bytearray(16), invalid)
    if not enabled:
        storage = bytearray(b"." * 16)
        rejects(NotImplementedError, read, card, Encoding.CARD, key)
        rejects(NotImplementedError, encrypt, expected, storage, 0)
        rejects(NotImplementedError, decrypt, expected, storage)
        expect("disabled TPK output", key, b"!" * 16)
        expect("disabled TWIC object", storage, b"." * 16)
        return

    for encoding, data in ((Encoding.CARD, card),
                           (Encoding.BARCODE_HEX, card.hex().encode("ascii")),
                           (Encoding.CONTENTS, bytearray(contents))):
        out = bytearray(b"!" * 17)
        expect("TWIC TPK written", read(data, encoding, out), 16)
        expect("TWIC TPK and tail", out, expected + b"!")
    rejects(OverflowError, read, card, Encoding.CARD, bytearray(15))
    rejects(ValueError, read, card[:-1], Encoding.CARD, key)
    rejects(ValueError, read, contents[:-1] + b"\x01", Encoding.CONTENTS, key)
    alias = bytearray(card)
    rejects(ValueError, read, alias, Encoding.CARD, alias)
    expect("overlapping TPK preserved", alias, card)
    expect("failed TPK output", key, b"!" * 16)
    read(card, Encoding.CARD, key)

    # OpenSSL enc -aes-128-ecb, key 00..0f, plaintext 00..(n-1), PKCS#7 padding.
    for length, answer in (
        (0, "954f64f2e4e86e9eee82d20216684899"),
        (16, "0a940bb5416ef045f1c39458c653ea5a954f64f2e4e86e9eee82d20216684899"),
        (17, "0a940bb5416ef045f1c39458c653ea5a840766b749c09b4974288c10b9c20970"),
    ):
        plaintext = bytes(range(length))
        ciphertext = bytes.fromhex(answer)
        storage = bytearray(plaintext + b"." * (len(ciphertext) + 1 - length))
        written = encrypt(key, storage, length)
        expect("TWIC ciphertext length", written, len(ciphertext))
        expect("TWIC ciphertext and tail", storage, ciphertext + b".")
        del storage[written:]
        expect("TWIC recovered length", decrypt(key, storage), length)
        expect("TWIC cleared padding", storage, plaintext + bytes(written - length))

    storage = bytearray(b"!" * 16)
    rejects(ValueError, encrypt, key, storage, 16)
    rejects(ValueError, encrypt, key[:-1], storage, 0)
    rejects(ValueError, encrypt, key, key, 0)
    rejects(ValueError, decrypt, key, key)
    rejects(ValueError, decrypt, key, bytearray())
    rejects(ValueError, decrypt, key, storage[:-1])
    expect("TWIC argument error preserves key", key, expected)
    expect("TWIC argument error preserves object", storage, b"!" * 16)
    # The first plaintext block ends in 0x0f without the required 14 preceding copies.
    malformed = bytearray(ciphertext[:16])
    rejects(RuntimeError, decrypt, key, malformed)
    expect("TWIC invalid padding clears ciphertext", malformed, bytes(16))


def check_twic_uuid(crypto, enabled):
    from unittest.mock import patch
    from tiny_crypto import Fascn, TWIC_UUID_BYTES

    read, write, match = crypto.twic_uuid_read, crypto.twic_uuid_write, crypto.twic_uuid_match
    # TWIC Part 2 v5, Appendix D.
    number = 70_991_055_048_796
    encoded = bytes.fromhex("91be2094f6dc534980004090e49e505c")
    expect("TWIC UUID width", TWIC_UUID_BYTES, len(encoded))
    if not enabled:
        rejects(NotImplementedError, read, encoded)
        rejects(NotImplementedError, write, number)
        rejects(NotImplementedError, match, encoded, bytes(25))
        return
    expect("TWIC UUID decode", read(encoded), number)
    expect("TWIC UUID encode", write(number), encoded)
    for value in (0, 99_999_999_999_999):
        expect("TWIC UUID limit", read(write(value)), value)
    for invalid in (True, -1, 100_000_000_000_000, 1 << 64):
        rejects(ValueError, write, invalid)
    fields = Fascn(7099, 1055, 48796, 0, 0, 0, 0, 0, 0)
    fascn = crypto.fascn_write(fields)
    expect("TWIC UUID match", match(encoded, fascn), True)
    expect("TWIC UUID mismatch", match(write(number + 1), fascn), False)
    rejected = fascn[:-1] + bytes([fascn[-1] ^ 1])
    rejects(ValueError, match, encoded, rejected)
    rejects(ValueError, match, encoded[:-1], fascn)
    rejects(ValueError, read, bytes(TWIC_UUID_BYTES))
    rejects(TypeError, match, encoded, fields)
    rejects(TypeError, read, memoryview(bytearray(encoded)).toreadonly())
    rejects(TypeError, match, encoded, memoryview(fascn)[::2])

    def invalid_match(uuid, identifier, matched):
        ctypes.cast(matched, ctypes.POINTER(ctypes.c_uint32))[0] = 2
        return OK

    with patch.dict(crypto._ops, twic_uuid_match=invalid_match):
        rejects(RuntimeError, match, encoded, fascn)


def check_identity(crypto, full):
    from tiny_crypto import ChuidProfile as Profile, Fascn

    read, write, parse = crypto.fascn_read, crypto.fascn_write, crypto.chuid
    fields = Fascn(1, 22, 333, 4, 5, 9999999999, 6, 7777, 8)
    if not full:
        rejects(NotImplementedError, read, bytes(25))
        rejects(NotImplementedError, write, fields)
        rejects(NotImplementedError, parse, b"", Profile.PIV)
        return
    encoded = write(fields)
    expect("FASC-N encoded width", len(encoded), 25)
    expect("FASC-N high person number", read(encoded), fields)
    rejects(ValueError, read, encoded[:-1])
    rejects(ValueError, read, encoded[:-1] + bytes([encoded[-1] ^ 1]))
    for name, limit in zip(fields._fields, (10000, 10000, 1000000, 10, 10, 10**10, 10, 10000, 10)):
        rejects(ValueError, write, fields._replace(**{name: limit}))
    for value in (True, -1, 1 << 16, 1 << 64):
        rejects(ValueError, write, fields._replace(agency=value))
    rejects(TypeError, write, tuple(fields))
    rejects(TypeError, parse, b"", 0)
    rejects(TypeError, parse, b"", Profile.PIV, wrapped=1)

    guid = bytes.fromhex("00000000000040008000000000000000")
    fields = b"\x30\x19" + encoded + b"\x34\x10" + guid + b"\x35\x08" + b"20360229"
    signature, end = b"\x3e\x01x", b"\xfe\x00"
    contents = fields + b"\x36\x10" + guid + signature + end
    wrapped = bytes((0x53, len(contents))) + contents
    piv = parse(wrapped, Profile.PIV)
    expect("PIV original FASC-N", piv.fascn, encoded)
    expect("PIV borrowed FASC-N", piv.fascn.obj is wrapped, True)
    expect("PIV holder UUID", piv.cardholder_uuid, guid)
    expect("PIV expiration", piv.expiration, b"20360229")
    expect("PIV signature", piv.signature, b"x")
    expect("PIV detached content", piv.signed_content, (contents[:-5], end))
    rejects(ValueError, parse, wrapped[:-1], Profile.PIV)
    rejects(ValueError, parse, contents, Profile.PIV)
    rejects(ValueError, parse, contents, Profile.TWIC_SIGNED, wrapped=False)
    twic = fields.replace(guid, bytes(16))
    signed = parse(twic + signature + end, Profile.TWIC_SIGNED, wrapped=False)
    expect("TWIC opaque GUID", signed.card_uuid, bytes(16))
    expect("TWIC absent holder UUID", signed.cardholder_uuid, None)
    unsigned = parse(twic + end, Profile.TWIC_UNSIGNED, wrapped=False)
    expect("TWIC unsigned", (unsigned.signature, unsigned.signed_content), (None, ()))
    rejects(ValueError, parse, twic + signature + end, Profile.TWIC_UNSIGNED, wrapped=False)
    rejects(ValueError, parse, twic + signature + end, Profile.PIV, wrapped=False)
    legacy = b"\xee\x02\0\0" + fields + b"\x3d\0" + signature + end
    old = parse(legacy, Profile.PIV_SP800_73_4, wrapped=False)
    expect("legacy empty key map", old.authentication_key_map, b"")
    expect("PIV absent key map", piv.authentication_key_map, None)
    expect("legacy detached bytes", old.signed_content, (fields + b"\x3d\0", end))


def check_captured_lds(crypto):
    from tiny_crypto import (ChuidProfile, CmsAttributeEncoding, CmsAttributeOids,
                             CmsOtherAttributes, Digest, ParseLimits)

    limits = ParseLimits(32768, 32768, 4096, 32, 2000000)
    captures = CLIENTS.parent / "vectors" / "twic" / "scqtl" / "captures"
    for card in (39, 40):
        directory = captures / f"TC-{card}-all-9e-le-00"
        for prefix, profile in (("", ChuidProfile.TWIC_SIGNED), ("piv-", ChuidProfile.PIV_SP800_73_4)):
            data = (directory / f"{prefix}security.bin").read_bytes()
            security = crypto.piv_security(data)
            group = crypto.piv_security_group(data, 0x3000)
            expect("CHUID group number", group, 2)
            cms = crypto.cms_signed_data(bytes(security.cms), limits)
            signer, = crypto.cms_signers(bytes(cms.signers), limits, 1)
            content = bytes(cms.content)
            algorithm = crypto.cms_digest_algorithms_check(
                bytes(cms.digest_algorithms), signer.digest_algorithm, limits)
            expect("Captured signer digest", algorithm, Digest.SHA1 if card == 39 else Digest.SHA256)
            encoded_attrs = bytes(signer.signed_attributes)
            attrs = crypto.cms_signed_attributes(
                encoded_attrs, limits, encoding=CmsAttributeEncoding.DER, oids=CmsAttributeOids.PIV_TWIC,
                other=CmsOtherAttributes.REJECT)
            expect("PIV signer name", attrs.signer_name is not None, True)
            expect("Captured signature input", attrs.signature_input == (b"\x31", encoded_attrs[1:]), True)
            digest = crypto.cms_content_digest(content, algorithm, limits)
            expect("Captured content digest", crypto.cms_content_digest_check(
                attrs, bytes(cms.content_type), algorithm, digest, limits.work), True)
            if card == 39:
                expect("Golden SHA-1 signer", signer.digest_algorithm.oid.hex(), "2b0e03021a")
                rejects(ValueError, lambda: crypto.lds_read(content, limits, content=True))
                continue
            lds = crypto.lds_read(content, limits, content=True)
            expect("LDS digest", lds.algorithm, Digest.SHA256)
            expect("Mapped groups", lds.groups, security.groups)
            encoded = (directory / f"{prefix}signed-chuid.bin").read_bytes()
            identity = crypto.chuid(encoded, profile)
            fascn = bytes(identity.fascn)
            if crypto.fascn_write(crypto.fascn_read(fascn)) != fascn:
                raise AssertionError("Captured FASC-N round trip")
            # Both TC-40 CHUIDs use the two-octet long length form.
            expect("Container header", encoded[:4], b"\x53\x82" + (len(encoded)-4).to_bytes(2, "big"))
            der = bytes(lds.encoded)
            expect("CHUID value", crypto.lds_hash_check(der, group, [encoded[4:]], limits), True)
            expect("Outer TLV excluded", crypto.lds_hash_check(der, group, [encoded], limits), False)


def check_lds(crypto, full):
    from tiny_crypto import Digest, ParseLimits

    limits = ParseLimits(512, 512, 100, 10, 10000)
    der = bytes.fromhex(
        "3060020100300b0609608648016503040201304e30250201010420ba7816bf8f01cfea414140de5dae2223b00361a39617"
        "7a9cb410ff61f20015ad30250201100420e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    read = crypto.lds_read
    find = crypto.lds_hash
    check = crypto.lds_hash_check
    if not full:
        rejects(NotImplementedError, read, der, limits)
        rejects(NotImplementedError, find, der, 1, limits)
        rejects(NotImplementedError, check, der, 1, [], limits)
        rejects(NotImplementedError, find, der, 17, limits)
        rejects(NotImplementedError, check, der, 17, [], limits)
        return
    primitive = bytes([4, len(der)]) + der
    chunks = bytes([0x24, 0x80, 4, 3]) + der[:3] + bytes([4, len(der)-3]) + der[3:] + bytes(2)
    for data in (der, primitive, chunks):
        obj = read(data, limits, content=data is not der)
        expect("LDS DER", obj.encoded, der)
        expect("LDS algorithm", obj.algorithm, Digest.SHA256)
        expect("LDS groups", obj.groups, 0x8001)
        expect("LDS version", obj.version, 0)
        expect("LDS hash sequence", obj.hashes, der[18:])
        expect("LDS version absent", obj.lds_version, None)
    version = bytes.fromhex("3070020101") + der[5:] + bytes.fromhex("300e1304") + b"0108" + bytes([19, 6]) + b"040000"
    obj = read(version, limits)
    expect("Version one", obj.lds_version, b"0108")
    expect("Unicode", obj.unicode_version, b"040000")
    expect("Digest", find(der, 1, limits), der[27:59])
    expect("Group absent", find(der, 2, limits), None)
    expect("Hash absent", check(der, 2, [], limits), None)
    expect("Empty group", check(der, 16, [], limits), True)
    expect("Ordered parts", check(der, 1, [b"a", b"", b"bc"], limits), True)
    expect("Wrong order", check(der, 1, [b"bc", b"a"], limits), False)
    rejects(ValueError, find, der, 0, limits)
    rejects(ValueError, check, der, 17, [], limits)
    rejects(ValueError, find, der, (1 << 32) + 1, limits)
    rejects(ValueError, check, der, (1 << 32) + 1, [], limits)
    rejects(ValueError, read, der[:-1], limits)
    rejects(ValueError, read, der.replace(bytes.fromhex("020110"), bytes.fromhex("020101")), limits)
    rejects(TypeError, check, der, 1, b"abc", limits)
    rejects(OverflowError, read, der, limits._replace(work=1))
    parts_limit = limits._replace(max_elements=256, work=1000000)
    expect("LDS descriptor capacity", check(der, 16, [b""] * 128, parts_limit), True)
    rejects(OverflowError, check, der, 1, [b""] * 129, parts_limit)
    rejects(OverflowError, check, der, 1, [b""] * 101, limits)
    rejects(OverflowError, find, der, 1, limits._replace(max_depth=0))


def check_x509_checks(crypto, enabled):
    from datetime import datetime, timedelta, timezone
    from tiny_crypto import ParseLimits

    der = bytes.fromhex
    card = (CLIENTS.parent / "vectors/twic/synthetic/nexgen/card.der").read_bytes()
    limits = ParseLimits(4096, 4096, 1024, 16, 2_000_000)
    name = der("300c310a300806035504030c0141")
    lower = der("300c310a300806035504030c0161")
    longer = der("3018310a300806035504030c0141310a300806035504030c0142")
    www = der("820c7777772e746573742e6f7267")
    domain = der("8208746573742e6f7267")
    subtree = der("300b82092e746573742e6f7267")
    permit = der("300fa00d300b82092e746573742e6f7267")
    exclude = der("3028a1263024a4223020311e301c06035504030c1553796e746865746963204e455847454e2063617264")
    cases = (
        (crypto.x509_name_equal, name, lower, longer),
        (crypto.x509_name_within, longer, name, name[:-1] + b"B"),
        (crypto.x509_general_name_within, www, subtree, subtree[:-1] + b"x"),
        (crypto.x509_name_permitted, www, permit, permit[:-1] + b"x"),
        (crypto.x509_certificate_names_permitted, card, permit, exclude),
    )
    for check, subject, rule, denied in cases:
        if not enabled:
            rejects(NotImplementedError, check, subject, rule, limits)
            continue
        expect(check.__name__, check(subject, rule, limits) is True, True)
        expect(check.__name__, check(subject, denied, limits) is False, True)
        expect("custom workspace", check(subject, rule, limits,
                                          scalar_capacity=128, attribute_capacity=15), True)
        rejects(ValueError, check, subject + b"\0", rule, limits)
        rejects(ValueError, check, subject, rule + b"\0", limits)
        rejects(ValueError, check, subject, rule[:-1], limits)
        rejects(OverflowError, check, subject, rule, limits._replace(work=0))
        rejects(OverflowError, check, subject, rule, limits._replace(max_input=1))
        rejects(ValueError, check, subject, rule, limits, scalar_capacity=-1)
        rejects(ValueError, check, subject, rule, limits, attribute_capacity=1 << 64)
        rejects(ValueError, check, subject, rule, limits, scalar_capacity=1 << 63)
        rejects(TypeError, check, bytearray(subject), rule, limits)
    start = datetime(2024, 1, 1, tzinfo=timezone.utc)
    last = datetime(2028, 1, 1, tzinfo=timezone.utc)
    later = last + timedelta(seconds=1)
    compare = crypto.x509_time_compare
    unix = crypto.x509_time_to_unix
    valid = crypto.x509_valid_at
    for invalid in (last.replace(tzinfo=None), last.replace(microsecond=1)):
        rejects(ValueError, compare, last, invalid)
        rejects(ValueError, unix, invalid)
        rejects(ValueError, valid, card, invalid, limits)
    if not enabled:
        rejects(NotImplementedError, compare, last, later)
        rejects(NotImplementedError, unix, last)
        rejects(NotImplementedError, valid, card, last, limits)
        return
    rejects(OverflowError, crypto.x509_name_equal, name, lower, limits, scalar_capacity=0)
    rejects(OverflowError, crypto.x509_name_equal, name, lower, limits, attribute_capacity=0)
    expect("bare domain", crypto.x509_general_name_within(domain, subtree, limits), False)
    expect("permitted DNS", crypto.x509_name_permitted(domain, permit, limits), False)
    expect("same prefix", crypto.x509_name_within(name, longer, limits), False)
    expect("distinct CN", crypto.x509_name_equal(name, lower[:-1] + b"b", limits), False)
    rejects(ValueError, crypto.x509_name_permitted, www, der("3011a00f") + subtree + der("3000"), limits)
    local = last.astimezone(timezone(timedelta(hours=-7)))
    expect("time order", (compare(last, later), compare(last, local), compare(later, last)), (-1, 0, 1))
    expect("signed seconds", unix(datetime(1969, 12, 31, 23, 59, 59, tzinfo=timezone.utc)), -1)
    expect("offset to UTC", unix(local), 1830297600)
    expect("before validity", valid(card, start - timedelta(seconds=1), limits), False)
    expect("notBefore inclusive", valid(card, start, limits), True)
    expect("notAfter inclusive", valid(card, local, limits), True)
    expect("expired", valid(card, later, limits), False)
    rejects(ValueError, valid, card + b"\0", last, limits)
    rejects(ValueError, valid, card[:-1], last, limits)
    rejects(OverflowError, valid, card, last, limits._replace(work=0))
    rejects(OverflowError, valid, card, last, limits._replace(max_input=1))


def check_x509_lists(crypto, enabled):
    from tiny_crypto import ParseLimits, X509GeneralNameType

    limits = ParseLimits(128, 128, 32, 8, 0)
    der = bytes.fromhex
    name = der("300c310a300806035504030c0141")
    extensions = der("3011300f0603551d130101ff040530030101ff")
    policies = der("300f300d06022a033007300506012a0500")
    mappings = der("300a300806022a0306022a04")
    names = der("30088206612e74657374")
    subtree = der("300b82092e746573742e6f7267")
    cases = (
        (crypto.x509_rdns, name),
        (crypto.x509_rdn_attributes, name[4:]),
        (crypto.x509_extensions, extensions),
        (crypto.x509_policies, policies),
        (crypto.x509_policy_qualifiers, policies[8:]),
        (crypto.x509_policy_mappings, mappings),
        (crypto.x509_general_names, names),
        (crypto.x509_general_names_contents, names[2:]),
        (crypto.x509_general_subtrees, subtree),
    )
    for read, encoded in cases:
        if not enabled:
            rejects(NotImplementedError, read, encoded, limits)
            continue
        expect(read.__name__, len(read(encoded, limits, max_items=1)), 1)
        rejects(OverflowError, read, encoded, limits, max_items=0)
        rejects(OverflowError, read, encoded, limits._replace(max_input=len(encoded) - 1))
        rejects(OverflowError, read, encoded, limits._replace(max_elements=0))
        rejects(ValueError, read, encoded, limits, max_items=-1)
        rejects(ValueError, read, encoded[:-1], limits)
        rejects(TypeError, read, bytearray(encoded), limits)
    if not enabled:
        return

    contents, = crypto.x509_rdns(name, limits)
    expect("RDN SET contents", contents, name[4:])
    attribute, = crypto.x509_rdn_attributes(contents, limits)
    expect("RDN attribute", attribute, (name[4:], der("550403"), der("0c0141")))
    expect("borrow original Name", attribute.value.obj is name, True)
    expect("empty Name", crypto.x509_rdns(der("3000"), limits), ())
    rejects(ValueError, crypto.x509_rdns, der("30023100"), limits)

    ext, = crypto.x509_extensions(extensions, limits)
    expect("critical extension", ext, (der("551d13"), der("30030101ff"), True))
    expect("inner value", crypto.x509_basic_constraints(ext.value, limits), (True, None))
    for absent in (None, b"", memoryview(b"")):
        expect("absent Extensions", crypto.x509_extensions(absent, limits), ())
        expect("absent qualifiers", crypto.x509_policy_qualifiers(absent, limits), ())
    rejects(ValueError, crypto.x509_extensions, der("3000"), limits)
    rejects(ValueError, crypto.x509_policy_qualifiers, der("3000"), limits)
    policy, = crypto.x509_policies(policies, limits)
    expect("qualifiers retain header", policy.qualifiers, policies[8:])
    qualifier, = crypto.x509_policy_qualifiers(policy.qualifiers, limits)
    expect("policy qualifier", qualifier, (der("2a"), der("0500")))
    expect("borrow policy input", qualifier.value.obj is policies, True)
    simple, = crypto.x509_policies(der("3006300406022a03"), limits)
    expect("absent qualifier list", simple, (der("2a03"), None))
    rejects(ValueError, crypto.x509_policies, der("300c300406022a03300406022a03"), limits)
    mapping, = crypto.x509_policy_mappings(mappings, limits)
    expect("policy mapping", mapping, (policy.oid, der("2a04")))

    dns, = crypto.x509_general_names(names, limits)
    expect("DNS choice", dns.type is X509GeneralNameType.DNS_NAME, True)
    expect("DNS name", dns, (names[2:], b"a.test", X509GeneralNameType.DNS_NAME))
    expect("bare names", crypto.x509_general_names_contents(names[2:], limits), (dns,))
    expect("empty contents", crypto.x509_general_names_contents(b"", limits), ())
    rejects(ValueError, crypto.x509_general_names, der("3000"), limits)
    # A malformed second name invalidates the complete result.
    rejects(ValueError, crypto.x509_general_names, der("300782016182026220"), limits)
    tree, = crypto.x509_general_subtrees(subtree, limits)
    expect("subtree", tree, ((subtree[2:], b".test.org", X509GeneralNameType.DNS_NAME), 0, None))
    bounded, = crypto.x509_general_subtrees(der("3006820161810100"), limits)
    expect("explicit maximum", bounded.maximum, 0)
    rejects(ValueError, crypto.x509_general_subtrees, der("3006820161800100"), limits)

    many = b"\x82\x01a" * 129
    budget = ParseLimits(len(many), len(many), 129, 1, 0)
    expect("variable list capacity", len(crypto.x509_general_names_contents(many, budget)), 129)
    rejects(OverflowError, crypto.x509_general_names_contents, many, budget, max_items=128)


def check_x509_trust_anchors(crypto, full):
    from tiny_crypto import ParseLimits, VALIDATION_MAX_ANCHORS
    from tiny_crypto_constants import Native

    read = crypto.x509_trust_anchors
    encoded = bytes.fromhex("3015a2133011300c300506032a03040303000102040101")
    limits = ParseLimits(256, 256, 128, 16, 0)
    rejects(TypeError, read, memoryview(bytearray(encoded)), limits, max_anchors=1)
    rejects(TypeError, read, encoded, None, max_anchors=1)
    for count in (0, -1, True, 1 << 65):
        rejects(ValueError, read, encoded, limits, max_anchors=count)
    if not full:
        rejects(NotImplementedError, read, encoded, limits, max_anchors=1)
        return

    source = b"prefix" + encoded
    with memoryview(source)[6:] as data:
        anchor, = read(data, limits, max_anchors=1)
    expect("anchor without path controls", (anchor.name, anchor.path_len, anchor.x509_unusable),
           (None, None, True))
    key = anchor.public_key
    expect("anchor key type", (key.type, key.curve, key.bits), (Native.KEY_UNKNOWN, Native.EC_UNKNOWN, 0))
    for view, expected in ((key.algorithm.oid, encoded[12:15]), (key.key, encoded[18:20]),
                           (anchor.key_id, b"\x01")):
        expect("borrowed anchor field", view.obj is source and view == expected, True)
    expect("absent key fields", (key.algorithm.parameters, key.modulus, key.exponent, key.curve_oid),
           (None,) * 4)
    expect("absent anchor fields", (anchor.title, anchor.title_language, anchor.policy_set,
                                    anchor.extensions, anchor.certificate_extensions), (None,) * 5)
    expect("absent anchor constraints", anchor.names, (None, None))
    expect("anchor flags", (anchor.policy_flags, anchor.usage, anchor.replaced_controls), (0, 0, 0))
    pair = b"\x30\x2a" + encoded[2:] * 2
    # A list can supply more roots than one validation operation accepts.
    large = bytes.fromhex("308202b5") + encoded[2:] * 33
    many = read(large, ParseLimits(1024, 1024, 512, 16, 0), max_anchors=33)
    expect("large list", len(many), 33)
    expect("two anchors", read(pair, limits, max_anchors=2), (anchor, anchor))
    first, second = read(pair[:-1] + b"\x02", limits, max_anchors=2)
    expect("anchor order", (first.key_id, second.key_id), (b"\x01", b"\x02"))
    constrained = bytes.fromhex("3028a2263024300c300506032a03040303000102040101"
                                "3011300c310a300806035504030c0141840100")
    limited, = read(constrained, limits, max_anchors=1)
    expect("explicit zero path length", limited.path_len, 0)
    expect("replaced path length", limited.replaced_controls, Native.X509_ANCHOR_REPLACED_PATH_LEN)
    rejects(OverflowError, read, pair, limits, max_anchors=1)
    rejects(OverflowError, read, encoded, limits._replace(max_depth=1), max_anchors=1)
    for invalid in (b"\x30\x00", encoded[:-1], encoded + b"x", pair[:-1]):
        rejects(ValueError, read, invalid, limits, max_anchors=2)

    fixtures = CLIENTS.parent / "vectors/twic/synthetic/nexgen"
    root = (fixtures / "root.der").read_bytes()
    certificate = b"\x30\x82" + len(root).to_bytes(2, "big") + root
    info = (fixtures / "trust-anchors.der").read_bytes()
    for data in (certificate, info):
        record, = read(data, ParseLimits(8192, 8192, 128, 16, 0), max_anchors=VALIDATION_MAX_ANCHORS)
        expect("anchor controls", (record.path_len, record.x509_unusable), (2, False))
        expect("anchor name", record.name.obj is data and
               bytes(record.name).endswith(b"Synthetic NEXGEN root"), True)
        expect("anchor CRL signing", record.usage, Native.X509_ANCHOR_USAGE_CRL_SIGN)
        expect("anchor certificate extensions borrowed", record.certificate_extensions.obj is data, True)
        public = record.public_key
        expect("anchor RSA key", (public.type, public.bits), (Native.KEY_RSA, 2048))
        expect("anchor RSA exponent", public.exponent, b"\x01\x00\x01")
        expect("anchor RSA modulus", public.modulus.obj is data and len(public.modulus) == 256, True)


def check_x509_ocsp(crypto, full):
    from datetime import datetime, timezone
    from tiny_crypto import Digest, ParseLimits
    from tiny_crypto_constants import Native

    write = crypto.x509_ocsp_request_write
    read = crypto.x509_ocsp_response
    name_hash, key_hash = b"\x11" * 32, b"\x22" * 32
    serial = b"\x07"
    later = bytes.fromhex("30030a0103")
    limits = ParseLimits(256, 256, 128, 16, 10_000)
    rejects(TypeError, write, 3, name_hash, key_hash, serial)
    rejects(TypeError, write, Digest.SHA256, bytearray(name_hash), key_hash, serial)
    rejects(TypeError, read, bytearray(later), limits, max_responses=1)
    rejects(TypeError, read, later, None, max_responses=1)
    for count in (0, -1, True, 1 << (8 * ctypes.sizeof(ctypes.c_size_t))):
        rejects(ValueError, read, later, limits, max_responses=count)
    if not full:
        rejects(NotImplementedError, write, Digest.SHA256, name_hash, key_hash, serial)
        rejects(NotImplementedError, read, later, limits, max_responses=1)
        return

    request = write(Digest.SHA256, name_hash, memoryview(key_hash), serial)
    prefix = bytes.fromhex("305e305c305a30583056300d060960864801650304020105000420")
    expect("OCSP request", request, prefix + name_hash + b"\x04\x20" + key_hash + b"\x02\x01\x07")
    for width in (32, 128):
        nonce = bytes(range(width))
        with_nonce = write(Digest.SHA256, name_hash, key_hash, b"\x00\x80", nonce=nonce)
        expect("OCSP nonce", with_nonce[-width:], nonce)
    for width in (31, 129):
        rejects(ValueError, write, Digest.SHA256, name_hash, key_hash, serial, nonce=bytes(width))
    for invalid in (b"", b"\x00", b"\x80", b"\x00\x07"):
        rejects(ValueError, write, Digest.SHA256, name_hash, key_hash, invalid)
    rejects(ValueError, write, Digest.SHA256, name_hash[:-1], key_hash, serial)
    rejects(ValueError, write, Digest.SHA256, name_hash, key_hash[:-1], serial)

    status = read(later, limits, max_responses=1)
    expect("OCSP retry", status.code, Native.X509_OCSP_TRY_LATER)
    expect("OCSP retry work", 0 < status.remaining < limits.work, True)
    expect("OCSP status only", (status.signed_bytes, status.signature, status.signature_algorithm,
                               status.responder, status.responses, status.certificates, status.extensions,
                               status.produced_at, status.responder_by_key, status.response_count), (None,) * 10)
    for malformed in (later[:-1], later + b"x", bytes.fromhex("30030a0100")):
        rejects(ValueError, read, malformed, limits, max_responses=1)
    rejects(OverflowError, read, later, limits._replace(work=0), max_responses=1)

    good = (CLIENTS.parent / "vectors/twic/synthetic/nexgen/card-ocsp-good.der").read_bytes()
    rejects(OverflowError, read, good, limits, max_responses=1)
    source = b"prefix" + good
    with memoryview(source)[6:] as value:
        reply = read(value, ParseLimits(512, 512, 128, 16, 10_000), max_responses=1)
    expect("OCSP successful", reply.code, Native.X509_OCSP_SUCCESSFUL)
    expect("OCSP producedAt", reply.produced_at, datetime(2026, 1, 1, tzinfo=timezone.utc))
    expect("OCSP responder by name", reply.responder_by_key, False)
    expect("OCSP response count", reply.response_count, 1)
    expect("OCSP optional fields", (reply.certificates, reply.extensions), (None, None))
    for field, expected in ((reply.signed_bytes, good[34:223]), (reply.signature, good[243:]),
                            (reply.signature_algorithm.oid, good[227:236]),
                            (reply.signature_algorithm.parameters, b"\x05\x00"),
                            (reply.responder, good[39:75]), (reply.responses, good[92:223])):
        expect("borrowed OCSP field", field.obj is source and field == expected, True)


def check_piv_proofs(crypto, enabled):
    """Replay only the synthetic selection and proof exchanges."""
    from datetime import datetime, timezone
    from tiny_crypto import (CardProfile, ChallengeScheme, Digest, NexgenProofAlgorithm,
                             NexgenProofRoute, ParseLimits, PivApplication, PivKeyPolicy,
                             PivProofKey, PivRsaPadding)

    directory = CLIENTS.parent / "vectors/twic/synthetic/nexgen"
    cert = (directory / "card.der").read_bytes()
    limits = ParseLimits(4096, 4096, 1024, 16, 2_000_000)
    at = datetime(2026, 9, 9, tzinfo=timezone.utc)
    policy = PivKeyPolicy(at, CardProfile.TWIC_NEXGEN)
    if not enabled:
        rejects(NotImplementedError, crypto.piv_key_parameters, cert, policy, limits)
        return
    params = crypto.piv_key_parameters(cert, policy, limits)
    assert params.scheme == ChallengeScheme.RSA_V15 and params.digest == Digest.SHA256
    assert params.mgf_hash is None and params.salt_length == 0
    pss = crypto.piv_key_parameters(cert, PivKeyPolicy(at, policy.profile, PivRsaPadding.PSS), limits)
    assert pss.scheme == ChallengeScheme.RSA_PSS and pss.mgf_hash == Digest.SHA256 and pss.salt_length == 32
    rejects(NotImplementedError, crypto.piv_key_parameters, cert,
            PivKeyPolicy(at.replace(year=2031), CardProfile.PIV), limits)
    rejects(OverflowError, crypto.piv_key_parameters, cert, policy, limits._replace(work=0))
    lines = (directory / "apdu-contact.txt").read_text().splitlines()
    transcript = [tuple(map(bytes.fromhex, lines[i].split())) for i in (91, 106, 107, 108)]

    def exchange(command, capacity):
        expected, reply = transcript.pop(0)
        assert command == expected and len(reply) <= capacity
        return reply

    with crypto.piv_link(exchange, exchanges=16) as link:
        link.select(PivApplication.PIV)
        assert link.prove_key(cert, policy, PivProofKey.CARD_AUTHENTICATION, limits,
                              entropy=lambda n: bytes(0x5a ^ i for i in range(n)))
        assert not transcript
        for source, algorithm in (("pkcs1v15", NexgenProofAlgorithm.RSA_2048_PKCS1_V15),
                                  ("pss", NexgenProofAlgorithm.RSA_2048_PSS)):
            fixture = (directory / f"key-proof-{source}.txt").read_text().splitlines()
            seed, salt, _, first, last, reply, tail = map(bytes.fromhex, fixture)
            transcript.extend([(first, b"\x90\x00"), (last, reply), (bytes.fromhex("00c0000008"), tail)])
            random = [seed, salt] if salt else [seed]
            assert link.prove_nexgen_key(cert, NexgenProofRoute.PIV_ALTERNATE, algorithm,
                                         limits, entropy=lambda _: random.pop(0))
            assert not transcript and not random


def check_path_workspace(crypto, enabled, full):
    from dataclasses import replace
    from datetime import datetime, timezone
    from tiny_crypto import PathCapacity, PathPolicy, ParseLimits, ValidationError

    if not enabled:
        rejects(NotImplementedError, crypto.path_workspace)
        return
    directory = CLIENTS.parent / "vectors/twic/synthetic/nexgen"
    root, issuer, card = ((directory / name).read_bytes()
                          for name in ("root.der", "issuer.der", "card.der"))
    limits = ParseLimits(4096, 4096, 1024, 16, 200_000_000)
    policy = PathPolicy(datetime(2026, 9, 29, tzinfo=timezone.utc), limits)
    job = crypto.path_workspace()
    report = job.build(card, [root], [issuer], policy)
    assert job.size > 0 and report.work_used > 0 and report.anchor_index == 0
    assert report.intermediate_indices == (0,)
    assert job.validate(card, root, [issuer], policy).intermediate_indices == (0,)
    bare = job.validate_bare(card, issuer[97:133], issuer[133:427], [], policy)
    assert bare.policies == (bytes.fromhex("2b0601040181e35202010311"),)
    rejects(ValidationError, job.validate, card, root, [], policy)
    rejects(OverflowError, job.validate, card, root, [issuer],
            replace(policy, limits=limits._replace(work=0)))
    reply = (directory / "card-ocsp-good.der").read_bytes()
    at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    if full:
        from hashlib import sha256
        from tiny_crypto import Digest
        expected = crypto.x509_ocsp_request_write(
            Digest.SHA256, sha256(issuer[97:133]).digest(), sha256(issuer[157:427]).digest(), bytes([1]))
        assert job.ocsp_request(card, issuer, limits) == expected
        result = job.verify_ocsp(reply, card, issuer, at, limits, max_responses=1)
        assert not result.revoked and result.produced_at == at and result.responder is None
        revoked = (directory / "card-ocsp-revoked.der").read_bytes()
        status = job.verify_ocsp(revoked, card, issuer, at, limits, max_responses=1)
        assert status.revoked and status.revoked_at.year == 2025 and status.reason == 0
        rejects(ValidationError, lambda: job.verify_ocsp(
            reply, card, issuer, at, limits, max_responses=1, nonce=bytes(32)))
        rejects(ValidationError, lambda: job.verify_ocsp(
            reply, card, issuer, policy.at, limits, max_responses=1))
        rejects(OverflowError, job.ocsp_request, card, issuer, limits._replace(work=0))
    else:
        rejects(NotImplementedError, job.ocsp_request, card, issuer, limits)
        rejects(ValidationError, lambda: job.verify_ocsp(reply, card, issuer, at, limits, max_responses=1))
    small = crypto.path_workspace(PathCapacity(path=1))
    rejects(OverflowError, small.validate, card, root, [issuer], policy)


def check_prepared_crl(crypto, enabled, full):
    from hashlib import sha256
    from tiny_crypto import CrlScanLimits, CrlTarget, ParseLimits

    directory = CLIENTS.parent / "vectors/twic/synthetic/nexgen"
    encoded = (directory / "issuer-crl.der").read_bytes()
    spki = (directory / "issuer.der").read_bytes()[133:427]
    targets = [CrlTarget(b"\x01", encoded[24:60])]
    limits = CrlScanLimits(ParseLimits(4096, 4096, 1024, 16, 200000), 8192, 512, 32)

    def read(offset, count):
        return encoded[offset:offset + count]

    if not full:
        rejects(NotImplementedError, crypto.prepare_crl, encoded, targets, limits)
    if not enabled:
        rejects(NotImplementedError, crypto.begin_crl, read, len(encoded), targets, limits)
        return
    rejects(OSError, crypto.begin_crl, lambda *_: b"", len(encoded), targets, limits)
    with crypto.begin_crl(read, len(encoded), targets, limits) as job:
        rejects(RuntimeError, job.finish)
        rejects(RuntimeError, job.info)
        for _ in range(len(encoded)):
            if job.step(1, 16, 200000):
                break
        job.finish()
        info = job.info()
        assert info.digest == sha256(encoded[4:106]).digest()
        assert info.issuer == targets[0].issuer
        assert job.match_target(0) is None
        rejects(NotImplementedError, job.match_target, 1)
        if full:
            assert job.verify_signature(spki)
        else:
            rejects(NotImplementedError, job.verify_signature, spki)
    rejects(RuntimeError, job.info)
    if full:
        with crypto.prepare_crl(encoded, targets, limits) as job:
            assert info == job.info() and job.verify_signature(spki)
        changed = encoded[:-1] + bytes([encoded[-1] ^ 1])
        with crypto.prepare_crl(changed, targets, limits) as job:
            assert not job.verify_signature(spki)
        pkits = (CLIENTS.parent / "vectors/x509/nist/pkits/crls/GoodCACRL.crl").read_bytes()
        selected = [CrlTarget(b"\x0e", pkits[25:91])]
        rejects(OverflowError, crypto.prepare_crl, pkits, selected, limits._replace(max_entries=1))
        with crypto.prepare_crl(pkits, selected, limits) as job:
            match = job.match_target(0)
            assert match.reason == 1 and match.revoked_at.year == 2010
            assert match.invalidity_date is None


def check_x509_crl(crypto, enabled):
    from datetime import datetime, timezone
    from tiny_crypto import ParseLimits
    from tiny_crypto_constants import Native

    encoded = bytes.fromhex(
        "30753069020101300406022a03300c310a300806035504030c0141170d323630"
        "3130313030303030305a170d3236303230313030303030305a30143012020101"
        "170d3236303130313030303030305aa01c301a300a0603551d14040302010730"
        "0c0603551d2304053003800142300406022a0303020007"
    )
    limits = ParseLimits(256, 256, 128, 16, 10_000)
    read, decode = crypto.x509_crl, crypto.x509_crl_extensions
    for reader, data in ((read, encoded), (decode, encoded[81:109])):
        rejects(TypeError, reader, memoryview(bytearray(data)), limits)
        rejects(TypeError, reader, data, None)
        if not enabled:
            rejects(NotImplementedError, reader, data, limits)
            continue
        rejects(ValueError, reader, data[:-1], limits)
        rejects(ValueError, reader, data + b"x", limits)
        rejects(OverflowError, reader, data, limits._replace(work=0))
        rejects(OverflowError, reader, data, limits._replace(max_input=len(data) - 1))
    if not enabled:
        return

    source = b"prefix" + encoded
    with memoryview(source)[6:] as data:
        crl = read(data, limits)
    expect("CRL version", crl.version, 2)
    expect("CRL thisUpdate", crl.this_update, datetime(2026, 1, 1, tzinfo=timezone.utc))
    expect("CRL nextUpdate", crl.next_update, datetime(2026, 2, 1, tzinfo=timezone.utc))
    expect("CRL parameters", crl.signature_algorithm.parameters, None)
    expect("CRL work", 0 < crl.remaining < limits.work, True)
    fields = decode(crl.extensions, limits._replace(work=crl.remaining))
    expect("extension work", 0 < fields.remaining < crl.remaining, True)
    for view, expected in ((crl.encoded, encoded), (crl.tbs, encoded[2:109]),
                           (crl.issuer, encoded[13:27]), (crl.signature, b"\x07"),
                           (crl.revoked, encoded[57:79]), (crl.extensions, encoded[81:109]),
                           (crl.signature_algorithm.oid, b"\x2a\x03"),
                           (fields.number, b"\x07"), (fields.authority.key_identifier, b"B")):
        expect("borrowed CRL field", view.obj is source and view == expected, True)
    expect("CRL fields", fields.present, Native.X509_CRL_EXT_NUMBER | Native.X509_CRL_EXT_AUTHORITY)
    expect("CRL critical", fields.critical, 0)
    expect("CRL unknown critical", fields.unknown_critical_oid, None)
    expect("CRL authority", fields.authority, (b"B", None, None, False))

    # Omit the version, nextUpdate, revoked list and extensions from a v1 CRL.
    v1 = read(bytes.fromhex("302f3023") + encoded[7:42] + encoded[109:], limits)
    expect("CRL v1", (v1.version, v1.next_update, v1.revoked, v1.extensions), (1, None, None, None))
    for absent in (v1.extensions, b""):
        empty = decode(absent, limits)
        expect("empty CRL extensions", (empty.present, empty.critical), (0, 0))
        expect("empty CRL fields", (empty.number, empty.base_number, empty.distribution_encoded,
                                   empty.freshest, empty.issuer_alt, empty.unknown_critical_oid), (None,) * 6)
        expect("empty CRL authority", empty.authority, (None, None, None, False))
        expect("empty CRL name", empty.distribution.name, (None, None, False))

    rejects(ValueError, decode, b"\x30\x18" + encoded[83:95] * 2, limits)
    unknown = decode(bytes.fromhex("300d300b06022a030101ff04020500"), limits)
    expect("unrecognized critical OID", unknown.unknown_critical_oid, bytes.fromhex("2a03"))
    distribution = bytes.fromhex("301f301d0603551d1c0101ff04133011a005a0038201618101ff830206408401ff")
    restricted = decode(distribution, limits)
    expect("critical distribution", restricted.critical, Native.X509_CRL_EXT_DISTRIBUTION)
    expect("distribution encoding", restricted.distribution_encoded, distribution[14:])
    scope = restricted.distribution
    expect("distribution name", scope.name, (distribution[18:23], distribution[20:23], False))
    expect("indirect CRL", (scope.user_only, scope.ca_only, scope.indirect, scope.attribute_only),
           (True, False, True, False))
    expect("CRL reasons", (scope.has_reasons, scope.reasons), (True, 2))
    key = decode(bytes.fromhex("301330110603551d23040a3008a1038201618201ff"), limits).authority
    expect("issuer and signed serial", key, (None, b"\x82\x01a", b"\xff", True))
    delta = decode(bytes.fromhex("301d300d0603551d1b0101ff0403020104300c0603551d1204053003820161"), limits)
    expect("delta base and issuer name", (delta.base_number, delta.issuer_alt), (b"\x04", b"\x82\x01a"))
    expect("delta critical", delta.critical, Native.X509_CRL_EXT_DELTA)


def check_x509_extensions(crypto, enabled):
    from tiny_crypto import CertificateKeyUsage, ParseLimits

    limits = ParseLimits(64, 48, 8, 4, 0)
    der = bytes.fromhex
    basic = crypto.x509_basic_constraints
    usage = crypto.x509_key_usage
    subject = crypto.x509_subject_key_identifier
    authority = crypto.x509_authority_key_identifier
    policy = crypto.x509_policy_constraints
    names = crypto.x509_name_constraints
    extended = crypto.x509_extended_key_usage
    constrained = der("30060101ff020100")
    identifier = der("0403aabbcc")
    issuer_key = der("30058003aabbcc")
    permitted = der("300fa00d300b82092e746573742e6f7267")
    purposes = der("300f06082b0601050507030106032a0304")
    readers = (
        (basic, constrained), (usage, der("03020106")), (subject, identifier),
        (authority, issuer_key), (policy, der("3003800100")), (names, permitted),
        (extended, purposes),
    )
    for read, encoded in readers:
        if not enabled:
            rejects(NotImplementedError, read, encoded, limits)
            continue
        rejects(TypeError, read, bytearray(encoded), limits)
        rejects(TypeError, read, encoded, None)
        rejects(ValueError, read, encoded[:-1], limits)
        rejects(OverflowError, read, encoded, limits._replace(max_elements=0))
        rejects(OverflowError, read, encoded, limits._replace(max_input=len(encoded) - 1))
    if not enabled:
        return

    expect("CA with zero path", basic(constrained, limits), (True, 0))
    expect("CA with no path bound", basic(der("30030101ff"), limits), (True, None))
    expect("leaf", basic(der("3000"), limits), (False, None))
    rejects(ValueError, basic, der("3003020100"), limits)
    rejects(OverflowError, basic, der("300a0101ff02050100000000"), limits)
    expect("no required key usage", int(CertificateKeyUsage.NONE), 0)
    expect("signing usage", usage(der("03020106"), limits),
           CertificateKeyUsage.CERT_SIGN | CertificateKeyUsage.CRL_SIGN)
    expect("ninth bit", usage(der("0303070880"), limits),
           CertificateKeyUsage.KEY_AGREEMENT | CertificateKeyUsage.DECIPHER_ONLY)
    rejects(ValueError, usage, der("03020000"), limits)
    ski = subject(memoryview(identifier), limits)
    expect("SKI contents", ski, b"\xaa\xbb\xcc")
    expect("SKI borrowed", ski.obj is identifier, True)
    expect("empty SKI", subject(der("0400"), limits), b"")
    aki = authority(issuer_key, limits)
    expect("AKI and SKI", aki.key_identifier, ski)
    expect("AKI borrowed", aki.key_identifier.obj is issuer_key, True)
    expect("AKI without issuer", (aki.issuer, aki.serial, aki.serial_negative), (None, None, False))
    expect("absent identifier", authority(der("3000"), limits).key_identifier, None)
    expect("empty identifier", authority(der("30028000"), limits).key_identifier, b"")
    signed = authority(der("3008a1038201618201ff"), limits)
    expect("signed serial", (signed.issuer, signed.serial, signed.serial_negative),
           (der("820161"), der("ff"), True))
    rejects(ValueError, authority, der("3003820101"), limits)

    expect("explicit policy now", policy(der("3003800100"), limits), (0, None))
    expect("inhibit only", policy(der("3003810102"), limits), (None, 2))
    rejects(ValueError, policy, der("3000"), limits)
    subtrees = names(permitted, limits)
    expect("permitted contents", subtrees, (permitted[4:], None))
    expect("names borrowed", subtrees.permitted.obj is permitted, True)
    expect("excluded contents", names(der("300fa10d") + permitted[4:], limits),
           (None, permitted[4:]))
    rejects(ValueError, names, der("3000"), limits)

    wrapped = b"x" + purposes + b"y"
    oids = extended(memoryview(wrapped)[1:-1], limits, max_purposes=2)
    expect("EKU order", oids, (der("2b06010505070301"), der("2a0304")))
    expect("EKU borrowed", all(oid.obj is wrapped for oid in oids), True)
    for capacity in (0, 1):
        rejects(OverflowError, extended, purposes, limits, max_purposes=capacity)
    for invalid in (-1, True, 1 << 64):
        rejects(ValueError, extended, purposes, limits, max_purposes=invalid)
    rejects(ValueError, extended, der("3000"), limits)
    rejects(ValueError, extended, purposes[:-1] + b"\x80", limits)
    rejects(OverflowError, extended, purposes, limits._replace(max_elements=2))
    # More than 128 unique purposes exercises a caller-sized scratch array.
    many = [bytes((42 + i // 128, i % 128)) for i in range(132)]
    body = b"".join(b"\x06\x02" + oid for oid in many)
    sequence = b"\x30\x82" + len(body).to_bytes(2, "big") + body
    bounds = ParseLimits(len(sequence), len(body), len(many) + 1, 1, 0)
    expect("EKU dynamic capacity", extended(sequence, bounds), tuple(many))


def check_x509_signature(crypto, enabled, *, digest_enabled=False):
    import hashlib
    from tiny_crypto import ParseLimits

    fixtures = CLIENTS.parent / "vectors/twic/synthetic/nexgen"
    card = (fixtures / "card.der").read_bytes()
    issuer = (fixtures / "issuer.der").read_bytes()
    limits = ParseLimits(4096, 4096, 1024, 16, 2_000_000)
    # DER boundaries in the synthetic NEXGEN card and issuer.
    spki, algorithm, signature = issuer[133:427], card[744:759], card[764:]
    parts = (card[4:80], b"", card[80:744])
    digest = hashlib.sha256(card[4:744]).digest()
    from tiny_crypto import ChallengeScheme, Digest, WorkBudget
    budget = WorkBudget(2_000_000)
    parameters = (spki, ChallengeScheme.RSA_V15, Digest.SHA256, budget)
    if digest_enabled:
        # Recreate the signed TBSCertificate digest with a deterministic test source.
        with crypto.key_challenge(*parameters, entropy=lambda _: digest) as proof:
            assert len(proof.challenge) == 256 and proof.challenge.endswith(digest)
            assert proof.verify(signature, budget)
            rejects(RuntimeError, proof.verify, signature, budget)
        with crypto.key_challenge(*parameters, entropy=bytes) as proof:
            assert not proof.verify(signature, budget)
        rejects(RuntimeError, lambda: crypto.key_challenge(*parameters, entropy=lambda _: b""))
        rejects(OverflowError, crypto.key_challenge, *parameters[:3], WorkBudget(0))
    else:
        rejects(NotImplementedError, crypto.key_challenge, *parameters)
    message_check = crypto.x509_verify_message
    digest_check = crypto.x509_verify_digest
    args = (algorithm, signature, spki)
    if enabled:
        key = crypto.x509_subject_public_key(spki)
        expect("issuer RSA bits", key.bits, 2048)
        expect("issuer exponent", bytes(key.exponent), b"\x01\x00\x01")
        rejects(ValueError, crypto.x509_subject_public_key, spki[:-1])
        expect("message signature", message_check(parts, *args), True)
        expect("reordered message", message_check(parts[::-1], *args), False)
        expect("empty message", message_check((), *args), False)
        rejects(OverflowError, message_check, parts, *args, work=0)
        rejects(ValueError, message_check, (b"",) * 129, *args)
    else:
        rejects(NotImplementedError, crypto.x509_subject_public_key, spki)
        rejects(NotImplementedError, message_check, parts, *args)
    if digest_enabled:
        expect("prehashed signature", digest_check(digest, *args), True)
        expect("changed digest", digest_check(bytes(32), *args), False)
        rejects(OverflowError, digest_check, digest, *args, work=0)
    else:
        rejects(NotImplementedError, digest_check, digest, *args)
    check = crypto.x509_check_issuer
    if enabled:
        expect("issuer link", check(card, issuer[97:133], spki, limits), True)
        expect("other name, same key", check(card, issuer[31:65], spki, limits), False)
        rejects(OverflowError, check, card, issuer[97:133], spki, limits._replace(work=0))
    else:
        rejects(NotImplementedError, check, card, issuer[97:133], spki, limits)
    verify = crypto.x509_verify_signature
    rejects(TypeError, verify, card, issuer, tuple(limits))
    rejects(TypeError, verify, bytearray(card), issuer, limits)
    rejects(ValueError, verify, card, issuer, limits._replace(work=-1))
    if not enabled:
        rejects(NotImplementedError, verify, card, issuer, limits)
        return
    expect("X.509 signature", verify(card, issuer, limits), True)
    changed = card[:-1] + bytes([card[-1] ^ 1])
    expect("X.509 altered signature", verify(changed, issuer, limits), False)
    expect("X.509 truncated certificate", verify(card[:-1], issuer, limits), False)
    expect("X.509 truncated issuer", verify(card, issuer[:-1], limits), False)
    rejects(OverflowError, verify, card, issuer, limits._replace(work=len(card) + len(issuer) - 1))
    rejects(OverflowError, verify, card, issuer, limits._replace(work=len(card) + len(issuer)))
    rejects(OverflowError, verify, card, issuer, limits._replace(max_depth=33))
    rejects(OverflowError, verify, card, issuer, limits._replace(max_input=128))


def check_x509_store(crypto, trust, certificate, at, full, *, card_only=False):
    from copy import copy
    from tiny_crypto import StaleRevisionError, Trust, TrustRecords

    capacity = sum(map(len, (*trust.anchors, *trust.candidates, *trust.crls)))
    size = crypto.x509_store_size(2, capacity)
    expect("X.509 store availability", bool(size), full or card_only)
    if not size:
        rejects(NotImplementedError, crypto.x509_store, 2, capacity)
        return
    rejects(ValueError, crypto.x509_store, 0, capacity)
    rejects(ValueError, crypto.x509_store, 2, 0)
    rejects(ValueError, crypto.x509_store, 2, -1)
    store = crypto.x509_store(2, capacity)
    rejects(TypeError, copy, store)
    with store.acquire() as reader:
        expect("store before publication", reader, None)

    def prepare(records):
        with store.prepare(records):
            pass

    rejects(TypeError, prepare, ())
    rejects(OverflowError, prepare, Trust(trust.anchors, trust.candidates, (*trust.crls, b"!")))
    with store.prepare(trust) as update:
        rejects(TypeError, copy, update)
        rejects(RuntimeError, type(update)(store).publish, 0)
        rejects(ValueError, update.publish, -1)
        rejects(StaleRevisionError, update.publish, 1)
        update.publish(expected_revision=0)
        rejects(RuntimeError, update.publish, 1)
    with store.prepare(None) as abandoned:
        rejects(StaleRevisionError, abandoned.publish, 0)
    rejects(RuntimeError, abandoned.publish, 1)

    with store.acquire() as old:
        expect("first revision", old.revision, 1)
        rejects(TypeError, copy, old)
        rejects(RuntimeError, store.__init__, crypto, 2, capacity)
        with store.prepare(None) as clear:
            clear.publish(old.revision)
        with store.acquire() as empty:
            expect("empty revision", empty.revision, 2)
            expect("removed trust", empty.trust, None)
            expect("empty records", empty.records, TrustRecords())
            rejects(TypeError, crypto.validate_certificate, certificate, empty.trust, at)
        # The retired slot stays pinned until its final reader exits.
        rejects(OverflowError, prepare, trust)
        saved = old.trust
        expect("retired records", saved, trust)
        expect("reused owned copy", old.trust is saved, True)
        expect("DER copied once", saved.anchors[0] is old.records.anchors[0], True)
        rejects(TypeError, crypto.validate_certificate, certificate, old.records, at)
        if full:
            report = crypto.validate_certificate(certificate, saved, at)
            expect("retired reader checked revocation", report.revocation_checked, True)
    rejects(RuntimeError, getattr, old, "trust")
    rejects(RuntimeError, getattr, old, "records")
    with store.prepare(None) as replacement:
        replacement.publish(2)
    expect("owned records after reuse", saved, trust)
    with store.acquire() as latest:
        expect("reused slot revision", latest.revision, 3)

    def interrupted():
        with store.acquire(), store.prepare(trust):
            raise InterruptedError

    rejects(InterruptedError, interrupted)
    with store.prepare(trust) as restore:
        restore.publish(3)
    prepare(None)  # Both slots must be available for rotation after an exception.

    candidates = list(trust.candidates)
    records = TrustRecords(candidates=candidates)
    candidates.clear()
    expect("immutable candidate snapshot", records.candidates, trust.candidates)
    rejects(TypeError, TrustRecords, candidates=[bytearray(b"x")])
    rejects(OverflowError, TrustRecords, candidates=[b"x"] * 129)
    rejects(ValueError, Trust, (), trust.candidates, trust.crls)
    with store.prepare(records) as update:
        update.publish(4)
    with store.acquire() as untrusted:
        copied = untrusted.records
        expect("candidate-only publication", copied, records)
        expect("cached records", copied is untrusted.records, True)
        expect("candidate-only trust", untrusted.trust, None)
    with store.prepare(copied) as retry:
        retry.publish(5)
    with store.acquire() as latest:
        expect("re-staged records", latest.records, records)
        expect("re-staged trust", latest.trust, None)
        expect("re-staged revision", latest.revision, 6)
    with store.prepare(TrustRecords(crls=trust.crls)) as lists:
        lists.publish(6)
    with store.acquire() as evidence:
        expect("CRL-only publication", evidence.records, TrustRecords(crls=trust.crls))
        expect("CRLs cannot grant trust", evidence.trust, None)


def check_validation(crypto, full):
    from datetime import datetime, timezone
    from tiny_crypto import CardProfile, CardKey, Revocation, Trust, ValidationError
    from tiny_crypto import ValidationCompatibility as Compat

    pkits = CLIENTS.parent / "vectors/x509/nist/pkits"

    def cert(name):
        return (pkits / "certs" / (name + ".crt")).read_bytes()

    at = datetime(2026, 9, 29, 18, tzinfo=timezone.utc)
    root = cert("TrustAnchorRootCertificate")
    issuer = cert("GoodCACert")
    good = cert("ValidCertificatePathTest1EE")
    revoked = cert("InvalidRevokedEETest3EE")
    crls = tuple((pkits / "crls" / (name + ".crl")).read_bytes()
                 for name in ("TrustAnchorRootCRL", "GoodCACRL"))
    verify = crypto.validate_certificate
    rejects(ValueError, Trust, ())
    roots = [root]
    trust = Trust(roots, (issuer, root), crls)
    check_x509_store(crypto, trust, good, at, full)
    roots.clear()
    expect("trust anchor snapshot", trust.anchors, (root,))
    rejects(ValueError, Compat, -1)
    for invalid in (True, 1, Revocation.WHEN_AVAILABLE):
        rejects(TypeError, verify, good, trust, at, compatibility=invalid)
    for invalid in (Compat.CMS_BER_ENVELOPE, Compat.CRL_THIS_UPDATE | Compat.CMS_BER_ATTRIBUTES,
                    Compat.CMS_ABSENT_RSA_PARAMETERS, Compat(16), Compat(1 << 32)):
        rejects(ValueError, verify, good, trust, at, compatibility=invalid)
        rejects(ValueError, crypto.validate_card_certificate, good, trust, at,
                profile=CardProfile.PIV, key_reference=CardKey.CARD_AUTHENTICATION, compatibility=invalid)
    rejects(ValueError, crypto.validate_cms, good, b"*", trust, at, compatibility=Compat(16))
    if not full:
        rejects(NotImplementedError, crypto.validate_cms, good, b"*", trust, at)
        rejects(NotImplementedError, verify, good, trust, at)
        rejects(NotImplementedError, crypto.validate_card_certificate, good, trust, at,
                profile=CardProfile.PIV, key_reference=CardKey.CARD_AUTHENTICATION)
        return
    rejects(OverflowError, Trust, (root,) * 33)
    evidence = crypto.check_path_revocation([issuer, good], 0, trust, at)
    assert not evidence.revoked and evidence.certificate_index is None
    rejected = crypto.check_path_revocation([issuer, revoked], 0, trust, at)
    assert rejected.revoked and rejected.certificate_index == 1
    assert rejected.match.revoked_at.year == 2010
    rejects(ValueError, lambda: crypto.check_path_revocation([issuer, good], 1, trust, at))
    rejects(OverflowError, lambda: crypto.check_path_revocation([issuer, good], 0, trust, at, work=0))
    rejects(ValidationError, lambda: crypto.check_path_revocation(
        [issuer, good], 0, Trust([root], [issuer, root]), at))
    report = verify(good, trust, at)
    expect("trusted root", report.anchor_index, 0)
    expect("explicit CRL order", verify(good, trust, at, compatibility=Compat.CRL_THIS_UPDATE).anchor_index, 0)
    expect("revocation coverage", report.revocation_checked, True)
    bare = Trust((root,), (issuer, root))
    partial = verify(good, bare, at, revocation=Revocation.WHEN_AVAILABLE)
    expect("missing evidence", partial.revocation_checked, False)
    for certificate, store, status in ((good, bare, 17), (revoked, trust, 16),
                                       (good[:-1] + bytes([good[-1] ^ 1]), trust, 4)):
        try:
            verify(certificate, store, at)
        except ValidationError as error:
            expect("validation status", error.status, status)
        else:
            raise AssertionError("accepted an invalid or unverified path")
    rejects(ValueError, verify, good, trust, at.replace(tzinfo=None))
    rejects(ValueError, verify, good, trust, at.replace(microsecond=1))
    rejects(TypeError, lambda: verify(good, trust, at, revocation=True))
    rejects(OverflowError, lambda: verify(good, trust, at, work=0))

    check_nexgen_validation(crypto, card_only=False)


def check_piv_inventory(crypto, fixtures, trust, at):
    from tiny_crypto import (CardProfile, PivApplication, PivCheckKind, PivCheckOutcome,
                             PivKeyPolicy, PivObjectState, PivProofKeys, PivRequirementCheck)

    lines = (fixtures / "apdu-contact.txt").read_text().splitlines()
    # Only the synthetic SELECT, catalog reads and 9E challenge exchange.
    def replay(rows):
        pairs = iter(tuple(map(bytes.fromhex, line.split())) for line in rows)
        def transport(command, capacity):
            expected, response = next(pairs)
            assert expected == command and len(response) <= capacity
            return response
        return pairs, transport

    pairs, transport = replay(lines[3:77])
    with crypto.piv_link(transport, exchanges=100) as link:
        link.select(PivApplication.TWIC)
        with link.inventory() as inventory:
            expect("TWIC inventory count", len(inventory.entries), 12)
            entry = inventory.find(0x3000)
            expect("signed CHUID present", entry.state, PivObjectState.PRESENT)
            expect("signed CHUID bytes", entry.encoded, (fixtures / "signed-chuid.bin").read_bytes())
            expect("CHUID value", entry.value, entry.encoded[4:])
            expect("unknown container", inventory.find(0xffff), None)
        expect("inventory wiped", entry.encoded, bytes(len(entry.encoded)))
        assert next(pairs, None) is None

    for changed in (False, True):
        rows = lines[3:77] + lines[106:109]
        if changed:
            command, tail = rows[-1].split()
            damaged = bytearray.fromhex(tail)
            damaged[0] ^= 1
            rows[-1] = command + " " + damaged.hex()
        pairs, transport = replay(rows)
        with crypto.piv_link(transport, exchanges=100) as link:
            link.select(PivApplication.TWIC)
            report = link.prove_keys(
                PivProofKeys.CARD_AUTHENTICATION, PivKeyPolicy(at, CardProfile.TWIC_NEXGEN),
                [PivRequirementCheck(PivCheckKind.KEY_PROOF, 0x9e)], trust,
                entropy=lambda n: bytes(0x5a ^ i for i in range(n)))
            expect("9E proof accepted", report.accepted, not changed)
            expect("9E proof outcome", report.first_matches[0].outcome,
                   PivCheckOutcome.FAILED if changed else PivCheckOutcome.PASSED)
            assert next(pairs, None) is None


def check_nexgen_validation(crypto, *, card_only):
    from datetime import datetime, timezone
    from tiny_crypto import CardKey, CardProfile, Trust, ValidationError
    from tiny_crypto import ChuidProfile, CmsAttributeOids, ValidationCompatibility as Compat
    fixtures = CLIENTS.parent / "vectors/twic/synthetic/nexgen"
    root, issuer, signer, root_crl, issuer_crl = (
        (fixtures / (name + ".der")).read_bytes()
        for name in ("root", "issuer", "signer", "root-crl", "issuer-crl")
    )
    store = Trust((root,), (signer, issuer, root), (root_crl, issuer_crl))
    when = datetime(2026, 1, 1, tzinfo=timezone.utc)
    chuid = crypto.chuid((fixtures / "signed-chuid.bin").read_bytes(), ChuidProfile.TWIC_SIGNED)
    card = (fixtures / "card.der").read_bytes()
    good_ocsp = (fixtures / "card-ocsp-good.der").read_bytes()
    if card_only:
        check_x509_store(crypto, store, card, when, False, card_only=True)
    revoked_ocsp = (fixtures / "card-ocsp-revoked.der").read_bytes()
    verify_card = crypto.validate_card_certificate
    policy = dict(profile=CardProfile.TWIC_NEXGEN, key_reference=CardKey.CARD_AUTHENTICATION)
    from tiny_crypto import ParseLimits
    limits = ParseLimits(65536, 65536, 1024, 32, 1000000)
    parsed = crypto.piv_certificate_identity(card, limits, **policy)
    expect("identity FASC-N", parsed.identifiers.fascn, chuid.fascn)
    expect("identity borrowed EKU", parsed.extended_key_usage.obj is card, True)
    rejects(OverflowError, crypto.piv_certificate_identity, card, limits._replace(work=0), **policy)
    only_fascn = bytes.fromhex("302ba029060a2b0601040181e3520606a01b0419") + bytes(chuid.fascn)
    rejects(ValueError, crypto.piv_card_identifiers, only_fascn, CardProfile.TWIC_NEXGEN, limits)
    ids = crypto.piv_card_identifiers(only_fascn, CardProfile.TWIC_NEXGEN, limits, twic_reader_policy=True)
    expect("optional UUID", ids.uuid_urn, None)
    expect("strict missing UUID", crypto.piv_identifiers_match(ids, chuid.fascn, chuid.card_uuid, 1000), False)
    expect("TWIC absent UUID", crypto.piv_identifiers_match(ids, chuid.fascn, chuid.card_uuid, 1000,
                                                            twic_reader_policy=True), True)
    auth_ids = crypto.piv_authentication_identifiers(only_fascn, chuid.card_uuid, limits,
                                                     twic_reader_policy=True)
    expect("TWIC authentication identifiers", auth_ids, ids)
    rejects(ValueError, crypto.piv_authentication_identifiers, only_fascn, chuid.card_uuid, limits)
    result = verify_card(card, store, when, **policy)
    expect("card trust", result.validation.anchor_index, 0)
    expect("borrowed FASC-N", result.fascn.obj is card, True)
    expect("card identifier", result.fascn, chuid.fascn)
    expect("borrowed TWIC UUID", crypto.twic_uuid_write(crypto.twic_uuid_read(chuid.card_uuid)),
           chuid.card_uuid)
    expect("card UUID and FASC-N", crypto.twic_uuid_match(chuid.card_uuid, result.fascn), True)
    expect("TWIC OID", result.fascn_oid, bytes.fromhex("2b0601040181e3520606"))
    root_only = Trust((root,), (issuer, root), (root_crl,))
    failures = [(root_only, b"", 17)]
    if card_only:
        # Explicit OCSP must report unsupported even with complete CRLs.
        failures.append((store, revoked_ocsp, 3))
    else:
        result = verify_card(card, root_only, when, **policy, ocsp=good_ocsp, max_responses=1,
                             compatibility=Compat.CRL_THIS_UPDATE)
        expect("OCSP and issuer CRL", result.validation.revocation_checked, True)
        failures.extend([(store, revoked_ocsp, 16), (Trust((root,), (issuer, root)), good_ocsp, 17)])
    for source, evidence, status in failures:
        try:
            verify_card(card, source, when, **policy, ocsp=evidence, max_responses=int(bool(evidence)))
        except ValidationError as error:
            expect("card evidence", error.status, status)
        else:
            raise AssertionError("accepted an unverified card certificate")
    rejects(ValueError, verify_card, card, store, when, **policy, ocsp=good_ocsp)
    rejects(ValueError, verify_card, card, store, when, **policy, max_certificates=1)
    rejects(ValueError, verify_card, card, store, when, **policy, card_guid=bytes(chuid.card_uuid))
    rejects(ValueError, verify_card, card, store, when, profile=CardProfile.PIV,
            key_reference=CardKey.CARD_AUTHENTICATION)
    auth = (fixtures / "piv-auth.der").read_bytes()
    piv = dict(profile=CardProfile.PIV, key_reference=CardKey.PIV_AUTHENTICATION,
               twic_reader_policy=True)
    verify_card(auth, store, when, **piv, card_guid=bytes(chuid.card_uuid))
    rejects(ValueError, verify_card, auth, store, when, **piv, card_guid=bytes(16))
    for options in (dict(**piv, card_guid=b"1"), dict(**policy, twic_reader_policy=True, work=0)):
        try:
            verify_card(auth, store, when, **options)
        except ValueError as error:
            expect("card argument exception", type(error), ValueError)
        else:
            raise AssertionError("accepted an invalid card request")
    if card_only:
        return

    check_piv_inventory(crypto, fixtures, store, when)
    from tiny_crypto import PivApplication, PivCbeffFormat
    def read(name):
        return (fixtures / (name + ".bin")).read_bytes()

    from tiny_crypto import PivCheckKind, PivCheckOutcome, PivRequirementCheck, PivResponse
    capture = (PivResponse(0x500, read("card-auth-cert")), PivResponse(0x3000, read("signed-chuid")))
    app = PivApplication.TWIC
    profile = CardProfile.TWIC_NEXGEN
    rules = (PivRequirementCheck(PivCheckKind.CHUID),
             PivRequirementCheck(PivCheckKind.CERTIFICATE_IDENTIFIERS, 0x9e))
    targets = crypto.piv_card_crl_targets(app, profile, capture, limits)
    expect("deduplicated CRL targets", [target.serial for target in targets], [b"\x01"])
    report = crypto.check_piv_card(app, profile, capture, rules, store, when)
    expect("selected checks", report.accepted, True)
    expect("first matching checks", [item.kind for item in report.first_matches], [r.kind for r in rules])
    expect("empty policy", crypto.check_piv_card(app, profile, capture, (), store, when).accepted, False)
    missing = crypto.check_piv_card(app, profile, capture[:1], rules, store, when)
    expect("missing CHUID", missing.accepted, False)
    expect("unavailable CHUID", missing.first_matches[0].outcome, PivCheckOutcome.NOT_CHECKABLE)
    rejects(ValueError, crypto.piv_card_crl_targets, app, profile, capture * 2, limits)
    rejects(OverflowError, crypto.piv_card_crl_targets, app, profile, capture, limits, capacity=1)
    schema = crypto.piv_card_chuid_profile(PivApplication.TWIC, CardProfile.TWIC_NEXGEN)
    expect("TWIC schema", schema, ChuidProfile.TWIC_SIGNED)
    expect("TWIC PIV schema", crypto.piv_card_chuid_profile(
        PivApplication.PIV, CardProfile.TWIC_NEXGEN), ChuidProfile.PIV_SP800_73_4)
    def credential(**kwargs):
        return crypto.validate_piv_credential(card, read("signed-chuid"), store, when,
                                              profile=CardProfile.TWIC_NEXGEN, schema=schema, **kwargs)

    expect("signed CHUID", credential().revocation_checked, True)
    security_bytes = read("piv-security")
    inventory = [(0x3000, read("piv-signed-chuid")[4:]), (0x6010, read("piv-fingerprint")[4:]),
                 (0xdb00, read("piv-discovery")[2:]), (0x6030, read("piv-face")[4:]),
                 (0x3001, read("piv-printed")[2:])]
    expect("signed security map", credential(security=security_bytes).revocation_checked, True)
    expect("single digest", credential(security=security_bytes, objects=inventory[:1],
                                       single_digest=True).revocation_checked, True)
    expect("complete inventory", credential(security=security_bytes, objects=inventory,
           biometric=read("piv-fingerprint")[8:-2],
           biometric_format=PivCbeffFormat.FINGERPRINT_TEMPLATE).revocation_checked, True)
    rejects(ValidationError, credential, security=security_bytes, objects=inventory[:-1])
    rejects(ValidationError, credential, security=security_bytes, objects=inventory, unsigned_chuid=True)
    rejects(ValidationError, credential, security=security_bytes, objects=[(0x3000, b"changed")], single_digest=True)
    rejects(ValueError, credential, security=security_bytes, objects=[])
    security = crypto.piv_security((fixtures / "piv-security.bin").read_bytes())
    options = dict(trust=store, at=when, attribute_oids=CmsAttributeOids.PIV_TWIC)
    attached = bytes(security.cms)
    from tiny_crypto import PivCmsKind
    signed = bytes(chuid.signature)
    cms_options = dict(oids=CmsAttributeOids.PIV_TWIC)
    parsed_cms = crypto.piv_cms(signed, PivCmsKind.CHUID, limits,
                                identifiers=(chuid.fascn, chuid.card_uuid), **cms_options)
    expect("CMS certificate", parsed_cms.certificate, signer)
    expect("CMS comparison", parsed_cms.identifiers_match, True)
    expect("CMS signature input", parsed_cms.attributes.signature_input[1],
           parsed_cms.signer.signed_attributes[1:])
    expect("CMS borrowed input", parsed_cms.attributes.message_digest.obj is signed, True)
    security_cms = crypto.piv_cms(attached, PivCmsKind.SECURITY, limits, **cms_options)
    expect("CMS absent certificate", security_cms.certificate, None)
    expect("CMS no comparison", security_cms.identifiers_match, None)
    rejects(ValueError, crypto.piv_cms, attached, PivCmsKind.CHUID, limits, **cms_options)
    rejects(OverflowError, crypto.piv_cms, signed, PivCmsKind.CHUID, limits._replace(work=0), **cms_options)
    oid = bytes.fromhex("2b1b010101")
    from tiny_crypto import CmsInput
    encoded_signer = bytes(security_cms.signer.encoded)
    octets = bytes(security_cms.envelope.content)
    digest = bytes(security_cms.attributes.message_digest)
    key = signer[143:437]  # SubjectPublicKeyInfo in the synthetic signer.
    def verify_signer(value, kind, budget=200_000_000):
        return crypto.cms_signer_verify(encoded_signer, oid, key, value, kind, limits._replace(work=budget),
                                        attribute_oids=CmsAttributeOids.PIV_TWIC)
    expect("CMS signer content", verify_signer(octets, CmsInput.OCTETS), True)
    expect("CMS signer digest", verify_signer(digest, CmsInput.DIGEST), True)
    expect("CMS wrong signer digest", verify_signer(bytes(len(digest)), CmsInput.DIGEST), False)
    expect("CMS different raw content", verify_signer(b"bad", CmsInput.RAW), False)
    rejects(OverflowError, verify_signer, octets, CmsInput.OCTETS, 0)
    envelope_path = crypto.build_cms_path(attached, oid, signer=signer, **options)
    signer_path = crypto.build_cms_path(encoded_signer, oid, signer=signer, digest=digest, **options)
    expect("CMS trust anchor", envelope_path.anchor_index, 0)
    expect("CMS path order", envelope_path.certificates, (issuer, signer))
    expect("CMS signer path", signer_path.certificates, envelope_path.certificates)
    rejects(ValidationError, lambda: crypto.build_cms_path(
        encoded_signer, oid, signer=signer, digest=bytes(len(digest)), **options))
    expect("attached CMS", crypto.validate_cms(attached, oid, signer=signer, **options).revocation_checked, True)
    # Change only the outer SEQUENCE length. Signed bytes stay intact.
    expect("CMS header", attached[:2], b"\x30\x82")
    ber = b"\x30\x80" + attached[4:] + b"\0\0"
    compatible = (Compat.CRL_THIS_UPDATE | Compat.CMS_BER_ENVELOPE
                  | Compat.CMS_BER_ATTRIBUTES | Compat.CMS_ABSENT_RSA_PARAMETERS)
    accepted = crypto.validate_cms(ber, oid, compatibility=compatible, **options)
    expect("BER envelope", accepted.revocation_checked, True)
    rejects(ValidationError, crypto.validate_cms, ber, oid, **options)
    rejects(ValidationError, lambda: crypto.validate_cms(attached, oid + b"\x00", **options))
    detached = tuple(map(bytes, chuid.signed_content))
    expected = bytes.fromhex("6086480165030601")
    def verify(parts):
        return crypto.validate_cms(bytes(chuid.signature), expected, detached=parts, **options)

    rejects(OverflowError, verify, (b"",) * 129)
    expect("detached CMS", verify(detached).revocation_checked, True)
    rejects(ValidationError, verify, (b"changed", *detached[1:]))


def check_eac_cvc(crypto, full):
    from datetime import date
    from tiny_crypto import EacAlgorithm, EacRole, EacTerminalType, ParseLimits

    encoded = bytes.fromhex(
        "7f21637f4e5b5f2901004207444530303030317f4913060a04007f0007020202"
        "010181020ca18201115f2007444530303030327f4c0e060904007f0007030102"
        "015301005f25060204000202095f24060209000100016509730706022a038001"
        "2a5f37027878"
    )
    key = bytes.fromhex("7f4913060a04007f0007020202010181020ca1820111")
    extensions = bytes.fromhex("6509730706022a0380012a")
    limits = ParseLimits(256, 256, 64, 8, 0)
    tight = limits._replace(max_elements=2)
    rejects(TypeError, crypto.eac_cvc, bytearray(encoded), limits)
    rejects(TypeError, crypto.eac_cvc_public_key, key, None)
    rejects(TypeError, crypto.eac_cvc_extensions, memoryview(bytearray(extensions)), limits)
    if not full:
        from tiny_crypto import Status, _Span
        rejects(NotImplementedError, crypto.eac_cvc, encoded, limits)
        rejects(NotImplementedError, crypto.eac_cvc_public_key, key, limits)
        rejects(NotImplementedError, crypto.eac_cvc_extensions, extensions, limits)
        # Disabled readers cannot supply parsed objects for the width check.
        empty = _Span.borrow(b"")
        status = crypto._ops["eac_cvc_check_encoding"](
            EacAlgorithm.RSA_V15, empty, empty, _Span.borrow(b"xx"),
            EacAlgorithm.RSA_V15, _Span.borrow(key[17:19]), empty, empty)
        expect("disabled EAC widths", status, Status.UNSUPPORTED)
        return

    source = b"prefix" + encoded
    with memoryview(source)[6:] as data:
        cert = crypto.eac_cvc(data, limits)
    for view, expected in ((cert.encoded, encoded), (cert.signed_data, encoded[3:97]),
                           (cert.issuer, b"DE00001"), (cert.holder, b"DE00002"),
                           (cert.authorization_oid, bytes.fromhex("04007f000703010201")),
                           (cert.authorization, bytes(1)), (cert.extensions, extensions),
                           (cert.signature, b"xx")):
        expect("borrowed EAC field", view.obj is source and view == expected, True)
    expect("EAC dates", (cert.effective, cert.expiration), (date(2024, 2, 29), date(2029, 1, 1)))
    expect("EAC role", (cert.role, cert.terminal_type), (EacRole.TERMINAL, EacTerminalType.IS))
    issuer = crypto.eac_cvc_public_key(key, limits)
    expect("EAC subject key", cert.public_key, issuer)
    for public_key, original in ((cert.public_key, source), (issuer, key)):
        expect("EAC algorithm", (public_key.algorithm, public_key.hash_bits, public_key.has_domain),
               (EacAlgorithm.RSA_V15, 160, False))
        for field, expected in ((public_key.oid, key[5:15]), (public_key.modulus, key[17:19]),
                                (public_key.exponent, key[21:])):
            expect("borrowed EAC key field", field.obj is original and field == expected, True)
        expect("absent EC parameters", public_key[3:10], (None,) * 7)
    crypto.eac_cvc_check_encoding(cert, issuer)
    shorter = cert._replace(signature=cert.signature[:-1])
    rejects(ValueError, crypto.eac_cvc_check_encoding, shorter, issuer)
    rejects(TypeError, crypto.eac_cvc_check_encoding, cert, key)
    # An inherited prime applies only to an EC subject with omitted parameters.
    crypto.eac_cvc_check_encoding(cert, issuer, inherited_prime=b"\x11")

    # Same template length as the RSA key, with a five-byte EC point and no domain.
    ec_key = bytes.fromhex("7f4913060a04007f0007020202020386050401020304")
    ec_cert = crypto.eac_cvc(encoded.replace(key, ec_key), limits)
    expect("inherited domain", ec_cert.public_key.algorithm, EacAlgorithm.ECDSA)
    expect("borrowed EC point", ec_cert.public_key.point, ec_key[-5:])
    rejects(ValueError, crypto.eac_cvc_check_encoding, ec_cert, issuer)
    rejects(ValueError, crypto.eac_cvc_check_encoding, ec_cert, issuer, inherited_prime=b"\x11")
    crypto.eac_cvc_check_encoding(ec_cert, issuer, inherited_prime=b"\x01\x01")

    extension, = crypto.eac_cvc_extensions(cert.extensions, limits)
    expect("EAC extension OID", extension.oid.obj is source and extension.oid == extensions[6:8], True)
    expect("EAC extension fields", extension.fields.obj is source and extension.fields == extensions[8:], True)
    expect("absent EAC extensions", crypto.eac_cvc_extensions(None, limits), ())
    expect("empty EAC extensions", crypto.eac_cvc_extensions(b"", limits), ())
    pair = b"\x65\x12" + extensions[2:] + extensions[2:-1] + b"\x2b"
    first, second = crypto.eac_cvc_extensions(pair, limits)
    expect("first EAC extension", first, extension)
    expect("second EAC field", second.fields, b"\x80\x01\x2b")
    for reader, data in ((crypto.eac_cvc, encoded), (crypto.eac_cvc_public_key, key),
                         (crypto.eac_cvc_extensions, extensions)):
        rejects(ValueError, reader, data[:-1], limits)
        rejects(ValueError, reader, data + b"x", limits)
        rejects(OverflowError, reader, data, tight)


def check_piv_cvc(crypto, full):
    from datetime import datetime, timezone
    from tiny_crypto import CardProfile, Curve, ParseLimits, PivCvcRole, Revocation, Trust, ValidationError

    vectors = CLIENTS.parent / "vectors"
    captures = vectors / "piv/cvc"
    chains = vectors / "piv/vci_trust_anchors"
    card = (captures / "sd33_card01_sm_cvc_7f21.bin").read_bytes()
    signer = (chains / "card-2-direct/content-signing-certificate.der").read_bytes()
    issuer = (vectors / "x509/ocsp/sd33/card04_issuer.der").read_bytes()
    at = datetime(2026, 9, 29, 18, tzinfo=timezone.utc)
    trust = Trust((issuer,))
    limits = ParseLimits(8192, 8192, 4096, 32, 200_000_000)
    check = crypto.verify_piv_cvc_chain
    validate = crypto.validate_piv_cvc
    validate_signer = crypto.validate_piv_content_signer
    options = dict(profile=CardProfile.PIV)
    if not full:
        rejects(NotImplementedError, crypto.piv_cvc, card)
        rejects(NotImplementedError, check, card, signer, Curve.P384, limits)
        rejects(NotImplementedError, validate_signer, signer, trust, at, **options)
        rejects(NotImplementedError, validate, card, signer, Curve.P384, trust, at, **options)
        return

    row = (ctypes.c_size_t * 22)(*range(22))
    original = bytes(row)
    read = crypto._ops["piv_cvc_read"]
    expect("short CVC layout", read(ByteSpan.borrow(card), row, 21), LIMIT)
    expect("invalid CVC layout", read(ByteSpan.borrow(card[:-1]), row, 22), INVALID)
    overlapping = ByteSpan(ctypes.cast(row, ctypes.POINTER(ctypes.c_uint8)), ctypes.sizeof(row))
    expect("CVC input overlaps output", read(overlapping, row, 22), ARGUMENT)
    bounds, _ = limits._native()
    status = crypto._ops["piv_cvc_chain_verify"](
        ByteSpan.borrow(card), ByteSpan(), ByteSpan(), ByteSpan.borrow(signer),
        Curve.P384, bounds, row, row, 22)
    expect("CVC work overlaps output", status, ARGUMENT)
    expect("CVC failure preserves output", bytes(row), original)

    files = sorted(captures.glob("*.bin"))
    expect("PIV CVC count", len(files), 10)
    for path in files:
        data = path.read_bytes()
        meta = path.with_suffix(".json")
        if not meta.exists():
            meta = path.with_suffix(".metadata.json")
        record = json.loads(meta.read_bytes())
        record = record.get("secure_cvc", record)
        view = crypto.piv_cvc(data)
        expect("CVC issuer", view.issuer, bytes.fromhex(record["iin"]))
        expect("CVC subject", view.subject, bytes.fromhex(record.get("guid") or record["subject_identifier"]))
        expect("CVC role", view.role, PivCvcRole.CARD_APPLICATION)
        expect("CVC borrows signed bytes", view.signed_data.obj is data, True)
        expect("CVC point size", len(view.public_key), 1 + view.key_bits // 4)
        if not view.ecdsa.r or not view.ecdsa.s or not view.signature_algorithm.oid:
            raise AssertionError("missing CVC signature fields")
        rejects(ValueError, crypto.piv_cvc, data[:-1])
        rejects(ValueError, crypto.piv_cvc, data + b"x")

    reports = sorted(chains.glob("*/validation-report.json"))
    expect("PIV CVC chains", len(reports), 5)
    accepted = 0
    for path in reports:
        data = (path.parent / "secure-messaging-cvc-7f21.bin").read_bytes()
        certificate = (path.parent / "content-signing-certificate.der").read_bytes()
        view = crypto.piv_cvc(data)
        args = data, certificate, Curve(view.key_bits), limits
        if json.loads(path.read_bytes())["intermediate_cvc"]:
            # These two captures fail the intermediate subject hash check.
            intermediate = (path.parent / "intermediate-cvc-7f21.bin").read_bytes()
            expect("intermediate role", crypto.piv_cvc(intermediate).role, PivCvcRole.INTERMEDIATE)
            expect("intermediate subject", check(*args, intermediate=intermediate), None)
        else:
            verified = check(*args, expected_uuid=bytes(view.subject))
            expect("direct CVC", verified.card, view)
            expect("chain charged work", 0 < verified.remaining < limits.work, True)
            accepted += 1
    expect("direct CVC count", accepted, 3)
    uuid = bytes.fromhex("44be53852e86434db45eb3e09fcc0dca")
    expect("wrong UUID", check(card, signer, Curve.P384, limits, expected_uuid=bytes(16)), None)
    rejects(ValueError, check, card, signer, Curve.P384, limits, expected_uuid=b"x")
    rejects(OverflowError, check, card, signer, Curve.P384, limits._replace(work=1))
    rejects(TypeError, crypto.piv_cvc, bytearray(card))
    rejects(ValidationError, validate_signer, signer, trust, at, **options)
    rejects(ValidationError, validate, card, signer, Curve.P384, trust, at, **options)
    options["revocation"] = Revocation.WHEN_AVAILABLE
    rejects(ValueError, validate_signer, signer, trust, at, purpose=b"\x2a\x03", **options)
    rejects(ValueError, validate, card, signer, Curve.P384, trust, at, purpose=b"\x2a\x03", **options)
    rejects(ValueError, validate, card, signer, Curve.P384, trust, at, key_usage=512, **options)
    report = validate_signer(signer, trust, at, **options)
    expect("signer without CRLs", report.revocation_checked, False)
    result = validate(card, signer, Curve.P384, trust, at, expected_uuid=uuid, **options)
    expect("validated CVC", result.card.subject, uuid)
    expect("charged chain", 0 < result.remaining < report.remaining, True)
    rejects(OverflowError, validate, card, signer, Curve.P384, trust, at, work=1, **options)
    altered = card[:-1] + bytes([card[-1] ^ 1])
    rejects(ValidationError, validate, altered, signer, Curve.P384, trust, at, **options)


def check_piv_discovery_and_printed(crypto, full):
    from datetime import date, datetime, timedelta, timezone
    from tiny_crypto import PivObjectProfile, PivPinPolicy, PivPinPreference, PivPinReference

    piv, twic = PivObjectProfile.PIV, PivObjectProfile.TWIC
    discovery = bytes.fromhex("7e124f0ba0000003080000100001005f2f026020")
    other = bytes.fromhex("7e124f0ba0000003672000000101035f2f020000")
    printed = bytes.fromhex("532901045445535402000409323032365345503130050131"
                            "060f313233343536373839303132333435fe00")
    contents = bytes.fromhex("0104544553540200040931305345503230323605083132333435363738"
                             "0608373039393132333407000800")
    expiration = date(2026, 9, 10)
    last = datetime(2026, 9, 10, 23, 59, 59, tzinfo=timezone.utc)
    check = crypto.piv_printed_expiration_check
    rejects(TypeError, crypto.piv_discovery, discovery, False)
    rejects(TypeError, crypto.piv_printed, printed, 0)
    rejects(TypeError, crypto.piv_printed, printed, piv, wrapped=1)
    rejects(TypeError, check, last, b"20260910", last)
    rejects(ValueError, check, expiration, b"20260910", last.replace(tzinfo=None))
    rejects(ValueError, check, expiration, b"20260910", last.replace(microsecond=1))
    if not full:
        rejects(NotImplementedError, crypto.piv_discovery, discovery, piv)
        rejects(NotImplementedError, crypto.piv_printed, printed, piv)
        rejects(NotImplementedError, check, expiration, b"20260910", last)
        return

    first = crypto.piv_discovery(memoryview(discovery), piv)
    expect("PIV AID", first.aid, discovery[4:15])
    expect("borrowed AID", first.aid.obj is discovery, True)
    expect("PIV policy", first.policy, PivPinPolicy.PIV_PIN | PivPinPolicy.GLOBAL_PIN)
    expect("PIV preference", first.preference, PivPinPreference.GLOBAL)
    expect("global reference", first.pin_reference, PivPinReference.GLOBAL)
    local = crypto.piv_discovery(discovery[:-2] + b"\x40\x00", piv)
    expect("PIV reference", local.pin_reference, PivPinReference.PIV)
    second = crypto.piv_discovery(other, twic)
    expect("TWIC AID", second.aid, other[4:15])
    expect("TWIC preference", second.preference, PivPinPreference.NONE)
    rejects(ValueError, crypto.piv_discovery, discovery[:-1], piv)
    rejects(ValueError, crypto.piv_discovery, other, piv)
    rejects(TypeError, crypto.piv_discovery, bytearray(discovery), piv)

    first = crypto.piv_printed(printed, piv)
    second = crypto.piv_printed(contents, twic, wrapped=False)
    expect("PIV printed", first, (b"TEST", b"", b"2026SEP10", b"1", b"123456789012345",
                                  None, None, expiration))
    expect("TWIC printed", second, (b"TEST", b"", b"10SEP2026", b"12345678", b"70991234",
                                    b"", b"", expiration))
    bare = crypto.piv_printed(memoryview(printed)[2:], piv, wrapped=False)
    expect("PIV printed contents", bare, first)
    expect("borrowed date text", bare.expiration_text.obj is printed, True)
    rejects(ValueError, crypto.piv_printed, printed[:-1], piv)
    rejects(ValueError, crypto.piv_printed, contents, piv, wrapped=False)
    rejects(ValueError, crypto.piv_printed, printed.replace(b"SEP10", b"SEP31"), piv)
    for record in (first, second):
        end = record.expiration
        expect("last second", check(end, memoryview(b"20260910"), last), True)
        local_time = last.astimezone(timezone(timedelta(hours=2)))
        expect("local next day", check(end, b"20260910", local_time), True)
        expect("expired", check(end, b"20260910", last + timedelta(seconds=1)), False)
        expect("date mismatch", check(end, b"20260911", last), False)
    rejects(ValueError, check, expiration, b"20260931", last)
    rejects(ValueError, check, expiration, b"2026091", last)


def check_piv_biometric_records(crypto, full):
    from datetime import datetime, timezone
    from tiny_crypto import PivCbeffFormat, PivFace, PivObjectProfile

    piv, twic = PivObjectProfile.PIV, PivObjectProfile.TWIC
    identifiers = (0x1B, 0x0201, 8, 0x80)
    bc = bytes.fromhex(
        "030d0000002c0002001b02011418021d0c1e005a1418021d0c1e005a1418021d"
        "0c1e005a00000880fe5445535400000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000464d520020323000"
        "002c0001000280010100010000c500c5020002006401400a00145a5000000702"
        "640000007878"
    )
    frontal = bytes.fromhex(
        "4641430030313000000000320001000000240000000000000000000100000000"
        "0000010001a50258010200000000ffd8ffd9"
    )
    basic = bytes.fromhex(
        "4641430030313000000000320001000000240000000000000000000000000000"
        "0000000001120258010200000000ffd8ffd9"
    )
    rejects(TypeError, crypto.piv_face, frontal, 0)
    rejects(TypeError, crypto.piv_cbeff, memoryview(bytearray(bc)))
    rejects(ValueError, crypto.piv_cbeff_format, 1 << 32, *identifiers[1:])
    if not full:
        rejects(NotImplementedError, crypto.piv_cbeff, bc)
        rejects(NotImplementedError, crypto.piv_cbeff_metadata, bc)
        rejects(NotImplementedError, crypto.piv_cbeff_format, *identifiers)
        rejects(NotImplementedError, crypto.piv_fingerprint, bc[88:132])
        rejects(NotImplementedError, crypto.piv_face, frontal, piv)
        rejects(NotImplementedError, crypto.piv_face, basic, twic)
        # Exercise the image entry point even when the record reader is disabled.
        rejects(NotImplementedError, PivFace(crypto, memoryview(frontal), piv, 1).image, 0)
        return

    source = b"prefix" + bc
    with memoryview(source)[6:] as value:
        parts = crypto.piv_cbeff(value)
        info = crypto.piv_cbeff_metadata(value)
    for view, expected in ((parts.signed_content, bc[:132]), (parts.signature, bc[132:]),
                           (parts.record, bc[88:132]), (parts.fascn, bc[59:84]),
                           (info.creator, b"TEST")):
        expect("borrowed BC field", view.obj is source and view == expected, True)
    rejects(ValueError, crypto.piv_cbeff, bc[:-1])
    moment = datetime(2024, 2, 29, 12, 30, tzinfo=timezone.utc)
    expect("BC dates", (info.created, info.valid_from, info.valid_until), (moment,) * 3)
    expect("BC quality", (info.quality, info.encrypted), (-2, False))
    altered = bytearray(bc)
    altered[40] = 101
    rejects(ValueError, crypto.piv_cbeff_metadata, bytes(altered))
    altered[40], altered[1] = 100, 0x0F
    changed = crypto.piv_cbeff_metadata(bytes(altered))
    expect("encrypted BC", (changed.quality, changed.encrypted), (100, True))
    fields = (info.format_owner, info.format_type, info.biometric_type, info.data_type)
    expect("BC format fields", fields, identifiers)
    expect("BC format", crypto.piv_cbeff_format(*fields), PivCbeffFormat.FINGERPRINT_TEMPLATE)
    expect("unknown owner", crypto.piv_cbeff_format(0, *fields[1:]), PivCbeffFormat.UNKNOWN)

    record = crypto.piv_fingerprint(parts.record)
    expect("borrowed template", record.encoded.obj is source and record.encoded == parts.record, True)
    expect("equipment", (record.product_owner, record.product_type, record.capture_equipment),
           (1, 2, 0x8001))
    expect("fingerprint views", (record.width, record.height, record.view_count), (256, 256, 2))
    rejects(ValueError, crypto.piv_fingerprint, parts.record[:-1])
    rejects(ValueError, crypto.piv_face, basic, piv)
    for encoded, profile, width, kind in ((frontal, piv, 421, 1), (basic, twic, 274, 0)):
        with memoryview(encoded) as data:
            face = crypto.piv_face(data, profile)
        expect("face record", (face.image_count, face.profile), (1, profile))
        image = face.image(0)
        expect("borrowed image", image.image.obj is encoded and image.image == encoded[46:], True)
        expect("face dimensions", (image.width, image.height, image.image_type), (width, 600, kind))
        expect("face encoding", (image.encoding, image.color_space, image.source_type), (0, 1, 2))
        expect("face details", (image.quality, image.device_type, image.feature_count), (0, 0, 0))
        rejects(IndexError, face.image, 1)
        rejects(IndexError, face.image, -1)
        rejects(IndexError, face.image, 1 << 80)


def check_piv_oids(crypto, supported):
    from tiny_crypto import PivObjectProfile, PivOid, PivOidProfile

    identify = crypto.piv_oid_identify
    policy = crypto.piv_civ_content_signing_policy
    piv = PivOidProfile.ONLY
    fascn = bytes.fromhex("6086480165030606")
    rejects(TypeError, identify, fascn, 0)
    rejects(TypeError, identify, fascn, PivObjectProfile.PIV)
    rejects(TypeError, identify, memoryview(bytearray(fascn)), piv)
    if not supported:
        rejects(NotImplementedError, identify, fascn, piv)
        rejects(NotImplementedError, policy)
        return

    civ = policy()
    expect("CIV content signing OID", civ, bytes.fromhex("2b0601040181bb5301010204"))
    expect("CIV policy role", identify(civ, PivOidProfile.CIV), PivOid.POLICY_CONTENT_SIGNING)
    expect("CIV policy under PIV", identify(civ, piv), PivOid.UNKNOWN)
    wrapped = bytes.fromhex("0608") + fascn
    expect("PIV FASC-N", identify(memoryview(wrapped)[2:], piv), PivOid.FASCN)
    for unknown in (wrapped, b"", fascn[:-1], fascn + b"\x00", b"\x80"):
        expect("unregistered PIV identifier", identify(unknown, piv), PivOid.UNKNOWN)
    twic = bytes.fromhex("2b0601040181e3520606")
    expect("TWIC FASC-N", identify(twic, PivOidProfile.TWIC_COMPATIBLE), PivOid.FASCN)
    expect("TWIC FASC-N under PIV", identify(twic, piv), PivOid.UNKNOWN)
    pivi = bytes.fromhex("6086480165030807")
    expect("PIV-I extended key usage", identify(pivi, PivOidProfile.PIVI), PivOid.CONTENT_SIGNING)
    expect("PIV-I extended key usage under CIV", identify(pivi, PivOidProfile.CIV), PivOid.UNKNOWN)


def check_piv_certificates(crypto, full):
    from tiny_crypto import GzipBudget, PivCertificateCompression, PivCertificateProfile

    slot = bytes.fromhex("530f70053003020105710100720142fe00")
    twic = bytes.fromhex("531e70191f8b08000000000002ff33606662640500d5f1431f05000000710101")
    sm = bytes.fromhex("5310700530030201057101007f210142fe00")
    der = bytes.fromhex("3003020105")
    read = crypto.piv_certificate
    decode = crypto.piv_certificate_decode_into
    profile = PivCertificateProfile
    work = GzipBudget(100_000)
    output = bytearray(b"!!!!!")
    rejects(TypeError, read, slot, 0)
    rejects(TypeError, read, memoryview(bytearray(slot)), profile.SLOT)
    rejects(TypeError, decode, twic, profile.TWIC, bytes(5), work)
    rejects(TypeError, decode, twic, profile.TWIC, output, 100_000)
    for invalid in (True, 0, -1, 1 << (ctypes.sizeof(ctypes.c_size_t) * 8)):
        rejects(ValueError, read, slot, profile.SLOT, max_certificate_bytes=invalid)
        rejects(ValueError, decode, twic, profile.TWIC, output, work, max_certificate_bytes=invalid)
    if not full:
        rejects(NotImplementedError, read, slot, profile.SLOT)
        rejects(NotImplementedError, decode, twic, profile.TWIC, output, work)
        expect("disabled certificate output", output, b"!!!!!")
        expect("disabled certificate budget", work.remaining, 100_000)
        return

    source = b"prefix" + slot
    with memoryview(source)[6:] as container:
        raw = read(container, profile.SLOT, max_certificate_bytes=5)
        plain = decode(container, profile.SLOT, output, work)
    expect("plain certificate", plain, raw)
    expect("plain compression", plain.compression, PivCertificateCompression.PLAIN)
    expect("borrowed DER", plain.certificate.obj is source and plain.certificate == der, True)
    expect("borrowed MSCUID", plain.mscuid.obj is source and plain.mscuid == b"B", True)
    expect("slot intermediate", plain.intermediate_cvc, None)
    expect("plain output untouched", output, b"!!!!!")
    expect("plain work unchanged", work.remaining, 100_000)
    signer = decode(sm, profile.SM_SIGNER, bytearray(), GzipBudget(0))
    expect("SM signer fields", signer, read(sm, profile.SM_SIGNER))
    expect("borrowed intermediate", signer.intermediate_cvc.obj is sm, True)
    expect("whole intermediate", signer.intermediate_cvc, bytes.fromhex("7f210142"))
    expect("SM signer MSCUID", signer.mscuid, None)

    compressed = read(twic, profile.TWIC, max_certificate_bytes=25)
    expect("compressed field", compressed.certificate.obj is twic and
           compressed.certificate == twic[4:29], True)
    decoded = decode(twic, profile.TWIC, output, work, max_certificate_bytes=25)
    for item in (compressed, decoded):
        expect("TWIC compression", item.compression, PivCertificateCompression.GZIP)
        expect("TWIC optional fields", (item.intermediate_cvc, item.mscuid), (None, None))
    expect("borrowed GZIP output", decoded.certificate.obj is output and decoded.certificate.readonly, True)
    expect("decoded DER", decoded.certificate, der)
    expect("GZIP work charged", work.remaining < 100_000, True)
    # A compressed slot draws the DER and optional metadata from different buffers.
    compressed_slot = b"\x53\x23" + twic[2:] + slot[-5:]
    larger = bytearray(8)
    mixed = decode(compressed_slot, profile.SLOT, larger, work)
    expect("exact decoded view", mixed.certificate.obj is larger and mixed.certificate == der, True)
    expect("original slot metadata", mixed.mscuid.obj is compressed_slot and mixed.mscuid == b"B", True)
    rejects(ValueError, read, slot, profile.SM_SIGNER)
    rejects(ValueError, read, sm, profile.SLOT)
    rejects(ValueError, read, twic, profile.SLOT)
    rejects(ValueError, read, slot[:-1], profile.SLOT)
    rejects(OverflowError, read, twic, profile.TWIC, max_certificate_bytes=24)
    rejects(OverflowError, decode, twic, profile.TWIC, bytearray(5), work, max_certificate_bytes=24)
    for size, budget in ((4, 100_000), (5, 0)):
        short = bytearray(b"!" * size)
        rejects(OverflowError, decode, twic, profile.TWIC, short, GzipBudget(budget))
        expect("failed certificate decode wiped output", short, bytes(size))
    malformed = slot[:4] + b"\x31" + slot[5:]
    expect("read preserves malformed DER", read(malformed, profile.SLOT).certificate, malformed[4:9])
    rejects(ValueError, decode, malformed, profile.SLOT, bytearray(5), work)


def check_piv_application(crypto, full):
    from tiny_crypto import CardProfile, PivApplication, PivCommand, PivStatus
    template = bytes.fromhex("61154f0ba00000030800001000010079064f04a0000003")
    pairing = b"\x53\x0c\x99\x08" + b"0" * 8 + b"\xfe\x00"
    if not full:
        rejects(NotImplementedError, crypto.piv_application, template, PivApplication.PIV)
        rejects(NotImplementedError, crypto.piv_status, 0x9000, PivCommand.SELECT, PivApplication.PIV)
        rejects(NotImplementedError, crypto.piv_pairing_code, pairing)
        return
    replies = iter([template + b"\x90\0", b"\x53\x01X\x90\0", b"\x90\0"])
    with crypto.piv_link(lambda command, capacity: next(replies), exchanges=3) as link:
        selected = link.select(PivApplication.PIV)
        expect("selected PIV", selected.version, b"\x01\0")
        expect("PIV object", link.get_data(bytes.fromhex("5fc102")), b"\x53\x01X")
        expect("PIV reference state", link.verify_status(0x80).verified, True)
        expect("PIV link application", link.info.application, PivApplication.PIV)
    info = crypto.piv_application(template, PivApplication.PIV)
    expect("application version", info.version, b"\x01\x00")
    expect("application profile", info.profile, CardProfile.PIV)
    expect("borrowed AID", info.aid.obj is template, True)
    rejects(ValueError, crypto.piv_application, template, PivApplication.TWIC)
    expect("pairing container", crypto.piv_pairing_code(pairing).obj is pairing, True)
    expect("pairing contents", crypto.piv_pairing_code(pairing[2:], wrapped=False), pairing[4:12])
    rejects(ValueError, crypto.piv_pairing_code, pairing[:-1])
    for app, status in ((PivApplication.PIV, PivStatus.REFERENCE_NOT_FOUND),
                        (PivApplication.TWIC, PivStatus.NOT_FOUND)):
        expect("GET DATA status", crypto.piv_status(0x6a88, PivCommand.GET_DATA, app), (status, None))
    for word, count in ((0x6300, None), (0x63c0, 0), (0x63c2, 2)):
        expect("VERIFY status", crypto.piv_status(word, PivCommand.VERIFY, PivApplication.PIV),
               (PivStatus.VERIFY_FAILED, count))


def check_piv_objects(crypto, full):
    from tiny_crypto import CardProfile, PivAccess, PivApplication, PivObjectKind, PivRequirement

    check_piv_application(crypto, full)
    check_piv_discovery_and_printed(crypto, full)
    check_piv_biometric_records(crypto, full)
    check_piv_certificates(crypto, full)
    catalog = crypto.piv_catalog
    piv = catalog(PivApplication.PIV, CardProfile.PIV)
    legacy = catalog(PivApplication.TWIC, CardProfile.TWIC_LEGACY)
    nexgen = catalog(PivApplication.TWIC, CardProfile.TWIC_NEXGEN)
    chuid = bytes.fromhex("5fc102")
    ccc = bytes.fromhex("f000f100f200f300f400f50110f600f700fa00fb00fc00fd00fe00")
    history = bytes.fromhex("5308c10102c20100fe00")
    group = bytes.fromhex("7f6103020100")
    rejects(TypeError, catalog, 1, CardProfile.PIV)
    rejects(TypeError, catalog, PivApplication.PIV, 0)
    rejects(TypeError, piv.find, bytearray(chuid))
    rejects(TypeError, piv.find, memoryview(chuid)[::2])
    rejects(TypeError, crypto.piv_ccc, ccc, wrapped=0)
    rejects(TypeError, crypto.piv_key_history, history, wrapped=1)
    rejects(TypeError, crypto.piv_bit_group, bytearray(group))
    if not full:
        expect("disabled catalog count", len(piv), 0)
        rejects(NotImplementedError, piv.find, chuid)
        rejects(NotImplementedError, piv.__getitem__, 0)
        rejects(NotImplementedError, crypto.piv_ccc, ccc, wrapped=False)
        rejects(NotImplementedError, crypto.piv_key_history, history)
        rejects(NotImplementedError, crypto.piv_bit_group, group)
        return

    for entries, count in ((piv, 36), (legacy, 5), (nexgen, 12)):
        expect("catalog size", len(entries), count)
        expect("unique catalog tags", len({item.tag for item in entries}), count)
        expect("catalog index and tag", [entries.find(item.tag) for item in entries], list(entries))
        expect("CHUID container", entries.find(chuid).container, 0x3000)
        expect("CHUID kind", entries.find(chuid).kind, PivObjectKind.CHUID)
        expect("absent key", entries.find(chuid).key_reference, None)
        expect("last object", entries[-1], entries[count - 1])
        expect("catalog slice", entries[:2], (entries[0], entries[1]))
        rejects(IndexError, entries.__getitem__, count)
        rejects(IndexError, entries.__getitem__, -count - 1)
    for profile in (CardProfile.PIVI, CardProfile.CIV):
        expect("PIV family catalog", list(catalog(PivApplication.PIV, profile)), list(piv))
    missing = catalog(PivApplication.PIV, CardProfile.TWIC_NEXGEN)
    expect("no catalog", list(missing), [])
    expect("no object", missing.find(chuid), None)
    expect("first entry", piv[0].kind, PivObjectKind.CCC)
    expect("borrowed tag", piv.find(memoryview(chuid)), piv[1])
    expect("certificate key", piv[2].key_reference, 0x9a)
    expect("certificate capacity", piv[2].minimum_capacity, 1857)
    expect("pairing metadata", (piv[-1].secret, piv[-1].contact, piv[-1].contactless),
           (True, PivAccess.PIN_OR_OCC, PivAccess.VCI_PIN_OR_OCC))
    personal = bytes.fromhex("dfc001")
    expect("Legacy catalog", legacy.find(personal), None)
    expect("NEXGEN requirement", nexgen.find(personal).requirement, PivRequirement.OPTIONAL)

    parsed = crypto.piv_ccc(ccc, wrapped=False)
    expect("CCC empty fields", parsed, (b"", b"", b"", None, None, None, 0x10))
    identifier, rules = bytes(range(21)), bytes(range(17))
    body = (b"\xf0\x15" + identifier + bytes.fromhex("f10101f20102f303") + b"url" +
            bytes.fromhex("f40100f50110f611") + rules + ccc[15:])
    wrapped = bytes((0x53, len(body))) + body
    parsed = crypto.piv_ccc(wrapped)
    expect("CCC values", parsed, (identifier, b"url", rules, 1, 2, 0, 0x10))
    expect("CCC input retained", parsed.card_identifier.obj is wrapped, True)
    bare = crypto.piv_ccc(memoryview(wrapped)[2:], wrapped=False)
    expect("CCC slice", bare, parsed)
    expect("CCC original buffer", bare.card_url.obj is wrapped, True)
    rejects(ValueError, crypto.piv_ccc, wrapped[:-1])
    rejects(ValueError, crypto.piv_ccc, ccc[:-2], wrapped=False)

    expect("history", crypto.piv_key_history(history), (2, 0, None))
    expect("history slice", crypto.piv_key_history(memoryview(history)[2:], wrapped=False),
           (2, 0, None))
    url = b"http://test.example/" + b"0" * 64
    body = bytes.fromhex("c10102c20101f3") + bytes([len(url)]) + url + b"\xfe\0"
    parsed = crypto.piv_key_history(body, wrapped=False)
    expect("history URL", parsed, (2, 1, url))
    expect("history input retained", parsed.url.obj is body, True)
    rejects(ValueError, crypto.piv_key_history, bytes.fromhex("5308c10102c20101fe00"))
    rejects(ValueError, crypto.piv_key_history, bytes.fromhex("c10115c20100fe00"), wrapped=False)

    expect("empty BIT group", crypto.piv_bit_group(group).templates, ())
    pair = bytes.fromhex("7f610c0201027f6001417f60024243")
    parsed = crypto.piv_bit_group(memoryview(pair))
    expect("BIT count", parsed.fingers, 2)
    expect("BIT templates", parsed.templates, (b"A", b"BC"))
    expect("BIT input retained", parsed.templates[1].obj is pair, True)
    rejects(ValueError, crypto.piv_bit_group, pair[:-1])
    rejects(ValueError, crypto.piv_bit_group, bytes.fromhex("7f6103020101"))


def check_piv_security(crypto, full):
    data = bytes.fromhex("530d ba06 013000 102003 bb0100 fe00")
    read = crypto.piv_security
    find = crypto.piv_security_group
    rejects(TypeError, read, bytearray(data))
    rejects(TypeError, lambda: read(data, wrapped=1))
    rejects(TypeError, lambda: find(data, 0x3000, wrapped=0))
    for invalid in (-1, True, 65536):
        rejects(ValueError, find, data, invalid)
    if not full:
        rejects(NotImplementedError, read, data)
        rejects(NotImplementedError, find, data, 0x3000)
        return
    for wrapped, encoded in ((True, data), (False, data[2:])):
        obj = read(encoded, wrapped=wrapped)
        expect("mapping", obj.mapping, data[4:10])
        expect("CMS", obj.cms, data[12:13])
        expect("group mask", obj.groups, 0x8001)
        expect("first", find(encoded, 0x3000, wrapped=wrapped), 1)
        expect("last", find(encoded, 0x2003, wrapped=wrapped), 16)
        expect("absent", find(encoded, 0x3002, wrapped=wrapped), None)
    rejects(ValueError, read, data[:-1])
    rejects(ValueError, find, data[2:], 0x3000)
    rejects(ValueError, read, data.replace(b"\x10", b"\x01"))


def check_der(crypto, full):
    from tiny_crypto import Digest
    from tiny_crypto import DerAlgorithmIdentifier

    encoded_algorithm = bytes.fromhex("300606022a030500")
    integer = b"\x02\x02\0\x80"
    sequence = b"\x30\x06\x02\x01\x01\x02\x01\x02"
    version = b"\x02\x01\0"
    private = b"\x30\x0e" + version + encoded_algorithm + b"\x04\x01X"
    rsa = b"\x30\x1b" + version + b"".join(bytes((2, 1, i)) for i in range(1, 9))
    spki = b"\x30\x0c" + encoded_algorithm + b"\x03\x02\0K"
    if not full:
        for name in ("integer", "positive_integer", "integer_contents", "uint32", "uint32_contents",
                     "bit_string", "oid", "oid_contents", "boolean", "null", "sequence", "set",
                     "algorithm_identifier", "subject_public_key", "private_key_info", "rsa_public",
                     "rsa_private", "rsa_pkcs8", "ecdsa_signature"):
            rejects(NotImplementedError, getattr(crypto, "der_" + name), b"")
        return

    expect("DER negative", crypto.der_integer(b"\x02\x01\x80"), (b"\x80", True))
    expect("DER sign preserved", crypto.der_integer(integer), (integer[2:], False))
    expect("DER magnitude", crypto.der_positive_integer(integer), b"\x80")
    expect("DER implicit integer", crypto.der_integer_contents(b"\xff"), None)
    expect("DER unsigned", crypto.der_uint32(integer), 128)
    expect("DER maximum", crypto.der_uint32_contents(b"\0" + b"\xff"*4), (1 << 32)-1)
    expect("DER unused bits", crypto.der_bit_string(b"\x03\x02\x03\x80"), (b"\x80", 3))
    expect("DER empty bits", crypto.der_bit_string(b"\x03\x01\0"), (b"", 0))
    expect("DER OID", crypto.der_oid(b"\x06\x02\x2a\x03"), b"\x2a\x03")
    expect("DER implicit OID", crypto.der_oid_contents(b"\x2a\x03"), None)
    expect("DER true", crypto.der_boolean(b"\x01\x01\xff"), True)
    expect("DER NULL", crypto.der_null(b"\x05\0"), None)
    expect("DER sequence", crypto.der_sequence(sequence), sequence[2:])
    expect("DER empty SET", crypto.der_set(b"\x31\0"), b"")
    algorithm = crypto.der_algorithm_identifier(encoded_algorithm)
    expect("DER identifier", isinstance(algorithm, DerAlgorithmIdentifier), True)
    expect("DER NULL parameters", algorithm, (b"\x2a\x03", b"\x05\0"))
    expect("DER absent parameters", crypto.der_algorithm_identifier(bytes.fromhex("300406022a03")).parameters, None)
    public = crypto.der_subject_public_key(spki)
    expect("DER SPKI", (public.algorithm, public.key), (algorithm, b"K"))
    expect("DER SPKI borrowed", public.key.obj is spki, True)
    info = crypto.der_private_key_info(private)
    expect("DER PKCS #8", (info.algorithm, info.key, info.attributes, info.public_key),
           (algorithm, b"X", None, None))
    extras = b"\x30\x14\x02\x01\x01" + private[5:] + b"\xa0\0\x81\x02\x02\x80"
    info = crypto.der_private_key_info(extras)
    expect("DER empty attributes", info.attributes, b"")
    expect("DER public bits", info.public_key, (b"\x80", 2))
    expect("DER RSA public", crypto.der_rsa_public(sequence), (b"\x01", b"\x02"))
    pair = crypto.der_ecdsa_signature(sequence)
    expect("DER signature", (pair.r, pair.s), (b"\x01", b"\x02"))
    pkcs8 = bytes.fromhex("3031020100300d06092a864886f70d0101010500041d") + rsa
    restricted = bytes.fromhex("302f020100300b06092a864886f70d01010a041d") + rsa
    expect("PKCS #8 coefficient", crypto.der_rsa_pkcs8(pkcs8).coefficient, b"\x08")
    crypto.check_rsa_signature_scheme(pkcs8, Digest.SHA256)
    crypto.check_rsa_signature_scheme(restricted, Digest.SHA256, mgf_hash=Digest.SHA256, salt_length=32)
    rejects(ValueError, crypto.check_rsa_signature_scheme, restricted, Digest.SHA256)
    rejects(ValueError, crypto.der_rsa_pkcs8, pkcs8[:-1])
    fields = crypto.der_rsa_private(rsa)
    for i, name in enumerate(("modulus", "public_exponent", "private_exponent", "prime1", "prime2",
                              "exponent1", "exponent2", "coefficient"), 1):
        field = getattr(fields, name)
        expect("DER borrowed RSA field", field.obj is rsa and field == bytes([i]), True)
    rejects(ValueError, crypto.der_integer_contents, b"\0\x01")
    rejects(ValueError, crypto.der_positive_integer, b"\x02\x01\0")
    rejects(ValueError, crypto.der_oid_contents, b"\x80\0")
    rejects(ValueError, crypto.der_boolean, b"\x01\x01\x01")
    rejects(ValueError, crypto.der_bit_string, b"\x03\x02\x03\x01")
    rejects(ValueError, crypto.der_private_key_info, private[:-1])
    rejects(ValueError, crypto.der_rsa_private, rsa + b"\0")
    rejects(NotImplementedError, crypto.der_rsa_private, rsa[:4] + b"\x01" + rsa[5:])
    rejects(OverflowError, crypto.der_uint32_contents, b"\x01" + bytes(4))
    rejects(TypeError, crypto.der_sequence, bytearray(sequence))


def check_cms_attributes(crypto, full):
    import hashlib
    from datetime import datetime, timezone
    from tiny_crypto import (CmsAttributeEncoding, CmsAttributeOids, CmsOtherAttributes,
                             CmsSignedAttributes, DerAlgorithmIdentifier, Digest, ParseLimits)

    limits = ParseLimits(512, 512, 64, 16, 100000)
    exhausted = limits._replace(work=0)
    select = crypto.cms_digest_algorithms_check
    read = crypto.cms_signed_attributes
    compute = crypto.cms_content_digest
    compare = crypto.cms_content_digest_check
    strict = dict(encoding=CmsAttributeEncoding.DER, oids=CmsAttributeOids.CMS,
                  other=CmsOtherAttributes.REJECT)
    oid = bytes.fromhex("608648016503040201")
    selected = DerAlgorithmIdentifier(memoryview(oid), None)
    algorithms = bytes.fromhex("310f300d0609") + oid + b"\x05\0"
    kind = bytes.fromhex("2a864886f70d010701")
    content = b"\x04\x03abc"
    digest = hashlib.sha256(b"abc").digest()
    content_type = bytes.fromhex("301806092a864886f70d010903310b0609") + kind
    message_digest = bytes.fromhex("302f06092a864886f70d01090431220420") + digest
    signing_time = bytes.fromhex("301c06092a864886f70d010905310f170d") + b"240229120345Z"

    def attributes(*members):
        value = b"".join(members)
        return bytes((0xa0, len(value))) + value

    encoded = attributes(content_type, signing_time, message_digest)
    sha = Digest.SHA256
    if not full:
        attrs = CmsSignedAttributes(memoryview(kind), memoryview(digest), (b"\x31", memoryview(encoded)[1:]))
        rejects(NotImplementedError, select, algorithms, selected, limits)
        rejects(NotImplementedError, read, encoded, limits, **strict)
        rejects(NotImplementedError, compute, content, sha, limits)
        rejects(NotImplementedError, compare, attrs, kind, sha, digest, limits.work)
        return

    expect("CMS absent vs NULL parameters", select(algorithms, selected, limits), sha)
    explicit_null = selected._replace(parameters=memoryview(b"\x05\0"))
    expect("CMS encoded parameters", select(algorithms, explicit_null, limits), sha)
    rejects(ValueError, select, b"\x31\0", selected, limits)
    rejects(TypeError, select, algorithms, oid, limits)
    rejects(ValueError, select, algorithms, selected._replace(parameters=memoryview(b"\x05\x01\0")), limits)
    rejects(OverflowError, select, algorithms, selected, exhausted)
    attrs = read(encoded, limits, **strict)
    expect("CMS signed time", attrs.signing_time, datetime(2024, 2, 29, 12, 3, 45, tzinfo=timezone.utc))
    expect("CMS borrowed suffix", attrs.signature_input[1].obj is encoded, True)
    expect("CMS declared content", (attrs.content_type, attrs.message_digest), (kind, digest))
    expect("CMS absent fields", (attrs.smime_capabilities, attrs.signer_name, attrs.fascn_oid,
                                  attrs.fascn_octets, attrs.entry_uuid_octets), (None,) * 5)
    rejects(ValueError, read, encoded[:-1], limits, **strict)
    rejects(TypeError, read, encoded, limits)
    rejects(TypeError, read, encoded, limits, **dict(strict, encoding=CmsAttributeOids.CMS))
    rejects(OverflowError, read, encoded, exhausted, **strict)
    for field in strict:
        rejects(TypeError, read, encoded, limits, **dict(strict, **{field: 0}))
    unordered = attributes(message_digest, content_type)
    rejects(ValueError, read, unordered, limits, **strict)
    ber = b"\xa0\x81" + unordered[1:]
    unsorted = read(ber, limits, **dict(strict, encoding=CmsAttributeEncoding.BER_DEFINITE_ORDER))
    expect("CMS original order and length", unsorted.signature_input, (b"\x31", ber[1:]))
    expect("CMS no signing time", unsorted.signing_time, None)
    unknown = attributes(bytes.fromhex("300806022a0331020500"), content_type, message_digest)
    rejects(NotImplementedError, read, unknown, limits, **strict)
    rejects(NotImplementedError, read, unknown, limits, **dict(strict, other=CmsOtherAttributes.SKIP_LISTED))
    skipped = read(unknown, limits, **dict(strict, other=CmsOtherAttributes.SKIP_ALL))
    expect("CMS skip unknown", skipped.message_digest, digest)

    # TWIC Part 2 v5 section 6. Preserve the original twicFASC-N OID and encoded value.
    twic_oid = bytes.fromhex("2b0601040181e3520606")
    octets = b"\x04\x19" + bytes(25)
    twic = bytes.fromhex("3029060a") + twic_oid + b"\x31\x1b" + octets
    credential = attributes(content_type, twic, message_digest)
    rejects(NotImplementedError, read, credential, limits, **dict(strict, oids=CmsAttributeOids.PIV))
    parsed = read(credential, limits, **dict(strict, oids=CmsAttributeOids.PIV_TWIC))
    expect("CMS TWIC identifier", (parsed.fascn_oid, parsed.fascn_octets), (twic_oid, octets))
    expect("CMS borrowed TWIC value", parsed.fascn_octets.obj is credential, True)
    capabilities = bytes.fromhex("3006300406022a03")
    smime = bytes.fromhex("301506092a864886f70d01090f3108") + capabilities
    uuid = b"\x04\x10" + bytes(range(16))
    entry = bytes.fromhex("301c06062b06010110043112") + uuid
    mail = read(attributes(smime, content_type, message_digest), limits, **strict)
    directory = read(attributes(content_type, entry, message_digest), limits, **strict)
    expect("CMS advertised capabilities", mail.smime_capabilities, capabilities)
    expect("CMS entryUUID encoding", directory.entry_uuid_octets, uuid)

    for encoded in (content, bytes.fromhex("2480040161040262630000")):
        expect("CMS content value bytes", compute(encoded, sha, limits), digest)
    expect("CMS empty SHA-512", compute(b"\x04\0", Digest.SHA512, limits), hashlib.sha512(b"").digest())
    rejects(ValueError, compute, content[:-1], sha, limits)
    rejects(TypeError, compute, content, int(sha), limits)
    rejects(NotImplementedError, compute, content, Digest.MD5, limits)
    rejects(OverflowError, compute, content, sha, exhausted)
    expect("CMS digest match", compare(attrs, kind, sha, digest, limits.work), True)
    expect("CMS type mismatch", compare(attrs, kind[:-1], sha, digest, limits.work), False)
    expect("CMS digest mismatch", compare(attrs, kind, sha, bytes(32), limits.work), False)
    rejects(ValueError, compare, attrs, kind, sha, digest[:-1], limits.work)
    rejects(TypeError, compare, encoded, kind, sha, digest, limits.work)
    rejects(TypeError, compare, attrs, kind, int(sha), digest, limits.work)
    rejects(OverflowError, compare, attrs, kind, sha, digest, 0)
    rejects(ValueError, compare, attrs, kind, sha, digest, -1)


def check_cms(crypto, full):
    from tiny_crypto import ParseLimits, TlvProfile

    limits = ParseLimits(512, 512, 64, 16, 100000)
    read = crypto.cms_signed_data
    info = crypto.cms_signer_info
    signers = crypto.cms_signers
    if not full:
        rejects(NotImplementedError, read, b"", limits)
        rejects(NotImplementedError, info, b"", limits)
        rejects(NotImplementedError, signers, b"", limits, 1)
        return

    def fixture(name):
        text = (CLIENTS.parent / "cms" / name).read_text().split("*/", 1)[1]
        return bytes(int(token, 0) for token in text.split(",") if token.strip())

    detached = read(fixture("signed_data_detached.inc"), limits)
    expect("CMS detached", detached.content, None)
    expect("CMS empty SET", signers(bytes(detached.signers), limits, 0), ())
    source = fixture("signed_data_issuer.inc")
    issuer = read(source, limits)
    expect("CMS borrowed SET", issuer.signers.obj is source, True)
    signer, = signers(bytes(issuer.signers), limits, 1)
    expect("CMS issuer", signer.issuer, source[57:81])
    expect("CMS serial", signer.serial, b"\x01")
    expect("CMS serial sign", signer.serial_negative, False)
    expect("CMS missing key id", signer.subject_key_id, None)
    expect("CMS issuer signer", info(bytes(signer.encoded), limits), signer)
    expect("CMS absent parameters", signer.digest_algorithm.parameters, None)
    expect("CMS missing certificates", issuer.certificates, None)
    expect("CMS missing revocations", issuer.revocations, None)

    def field(tag, value):
        return bytes((tag, len(value))) + value

    algorithm = bytes.fromhex("300406022a03")

    def member(key):
        return field(48, b"\x02\x01\x03" + field(128, key) + algorithm * 2 + field(4, key))

    members = field(49, member(b"a") + member(b"b"))

    def envelope(octets):
        kind = bytes.fromhex("06092a864886f70d0107")
        data = field(48, kind + b"\x01" + field(160, octets))
        body = field(48, b"\x02\x01\x03" + field(49, algorithm) + data + members)
        return field(48, kind + b"\x02" + field(160, body))

    empty = read(envelope(b"\x04\x00"), limits)
    expect("CMS empty content", empty.content, b"\x04\x00")
    chunks = bytes.fromhex("2480040161040262630000")
    ber = envelope(chunks)
    rejects(ValueError, read, ber, limits)
    parsed = read(ber, limits, TlvProfile.BER)
    expect("CMS original constructed content", parsed.content, chunks)
    expect("CMS original storage", parsed.content.obj is ber, True)
    expect("CMS version", parsed.version, 3)
    expect("CMS content type", parsed.content_type, bytes.fromhex("2a864886f70d010701"))
    expect("CMS digest set", parsed.digest_algorithms, field(49, algorithm))
    a, b = signers(members, limits, 2)
    expect("CMS original signer bytes", b.signature.obj is members, True)
    expect("CMS key ID", a.subject_key_id, field(128, b"a"))
    expect("CMS second signature", b.signature, field(4, b"b"))
    expect("CMS algorithm", a.signature_algorithm.oid, b"\x2a\x03")
    rejects(OverflowError, signers, members, limits, 1)
    rejects(OverflowError, signers, members, limits._replace(work=10), 2)
    rejects(ValueError, signers, field(49, member(b"a") + field(48, b"")), limits, 2)
    rejects(ValueError, signers, members, limits, -1)
    rejects(ValueError, read, source, limits, TlvProfile.ISO7816)
    rejects(ValueError, info, b"\x30\x00", limits)
    rejects(ValueError, read, source + b"\x00", limits)
    for name in limits._fields:
        rejects(OverflowError, read, source, limits._replace(**{name: 0}))


def check_ccl_storage(crypto, full):
    from datetime import date
    import copy
    import gc
    import weakref
    from tiny_crypto import StaleRevisionError, StaleCclError, TwicCclReader, PreparedCcl

    a, b = bytes([17]) * 25, bytes([34]) * 25
    line = a.hex().encode() + b",29Feb2024"
    csv = line + b"\r\n" + b.hex().encode() + b",01Mar2024\n"
    if not full:
        rejects(NotImplementedError, crypto.twic_ccl_read, line)
        rejects(NotImplementedError, crypto.twic_ccl_stream, len(csv), 2, print)
        rejects(NotImplementedError, crypto.twic_ccl_index, a, 1)
        rejects(NotImplementedError, crypto.twic_ccl_index_from_source, 1, 1, lambda i: a)
        rejects(NotImplementedError, crypto.twic_ccl_store, 2, 2)
        return
    expect("CCL row", crypto.twic_ccl_read(line), (a, date(2024, 2, 29)))
    rejects(ValueError, crypto.twic_ccl_read, line[:-1] + b"3")
    rows = []
    def visit(row):
        rows.append(row)

    ref = weakref.ref(visit)
    with crypto.twic_ccl_stream(len(csv), 2, visit) as stream:
        del visit
        for offset in range(0, len(csv), 7):
            stream.update(csv[offset:offset + 7])
        stream.finish()
        stream.finish()
    gc.collect()
    expect("released CCL callback", ref(), None)
    expect("CCL rows", rows, [(a, date(2024, 2, 29)), (b, date(2024, 3, 1))])
    def check_reentry(row):
        check_busy_stream(stream, stream.update)

    with crypto.twic_ccl_stream(len(csv), 2, check_reentry) as stream:
        stream.update(csv)
        stream.finish()
    with crypto.twic_ccl_stream(len(csv), 2, lambda row: stream.close()) as stream:
        rejects(RuntimeError, stream.update, csv)
        rejects(RuntimeError, stream.finish)
    with crypto.twic_ccl_stream(len(csv), 1, rows.append) as stream:
        rejects(OverflowError, stream.update, csv)
        rejects(OverflowError, stream.finish)
    def visit(row):
        rows.append(row)

    ref = weakref.ref(visit)
    with crypto.twic_ccl_stream(len(csv), 2, visit) as stream:
        del visit
        stream.update(line)
        rejects(ValueError, stream.finish)
    rejects(ValueError, crypto.twic_ccl_index, b + a, 2)
    rejects(OverflowError, crypto.twic_ccl_index, a + b, 1)
    rejects(ValueError, crypto.twic_ccl_index_from_source, 2, 2, lambda n: b if n == 0 else a)
    rejects(RuntimeError, crypto.twic_ccl_index_from_source, 2, 2, lambda n: b"bad")
    calls = []

    def source(position):
        calls.append(position)
        return (a, b)[position]

    for index in (crypto.twic_ccl_index(a + b, 2), crypto.twic_ccl_index_from_source(2, 2, source)):
        with index:
            expect("CCL index", index.contains(a, 2), True)
            expect("CCL index miss", index.contains(bytes(25), 2), False)
            rejects(OverflowError, index.contains, b, 0)
        rejects(RuntimeError, index.contains, b, 2)
    expect("source read once", calls, [0, 1])
    with crypto.twic_ccl_store(2, 2) as store:
        rejects(TypeError, PreparedCcl, store, 0)
        rejects(TypeError, TwicCclReader, store)
        with store.acquire() as missing:
            expect("empty store", missing, None)
        with store.prepare(0, a + b, published_at=100, received_at=101) as update:
            rejects(StaleRevisionError, update.publish, 1)
            update.publish(0)
        rejects(RuntimeError, update.publish, 1)
        with store.acquire() as held:
            rejects(TypeError, copy.copy, held)
            rejects(TypeError, held.__init__, store)
            expect("CCL active slot", held.slot, 0)
            expect("CCL metadata", (held.revision, held.published_at, held.received_at), (1, 100, 101))
            expect("CCL held", held.contains(a, 2), True)
            rejects(RuntimeError, store.close)
            with store.prepare(1, b, published_at=99, received_at=102) as update:
                rejects(StaleCclError, update.publish, held.revision)
            with store.prepare(1, b, published_at=102, received_at=103) as update:
                update.publish(held.revision)
            rejects(StaleCclError, held.contains, a, 2)
        rejects(RuntimeError, held.contains, a, 2)
        with store.acquire() as current:
            expect("CCL replacement", (current.revision, current.contains(a, 2)), (2, False))
        with store.prepare(0, a, published_at=103, received_at=104):
            pass


def check_twic_ccl(crypto, full):
    fascn = bytes(range(25))
    row = fascn.hex().encode() + b",29Feb2024\r\n"
    listed = crypto.twic_ccl_contains
    fresh = crypto.twic_ccl_is_fresh
    times = dict(published_at=100, received_at=102, now=105, max_age=5, minimum_publication=100)
    for invalid in (-1, True, 1 << (8 * ctypes.sizeof(ctypes.c_size_t))):
        rejects(ValueError, listed, row, fascn, invalid)
    for field in times:
        for invalid in (-1, True, 1 << 64):
            rejects(ValueError, lambda: fresh(**{**times, field: invalid}))
    rejects(TypeError, listed, bytearray(row), fascn, 1)
    if not full:
        rejects(NotImplementedError, listed, row, fascn, 1)
        rejects(NotImplementedError, lambda: fresh(**times))
        return

    expect("CCL listed", listed(row, fascn, 1), True)
    expect("CCL absent", listed(row, bytes(25), 1), False)
    rejects(ValueError, listed, row, fascn[:-1], 1)
    rejects(ValueError, listed, b"", fascn, 1)
    rejects(ValueError, listed, row + row.replace(b"2024", b"2023"), fascn, 2)
    rejects(OverflowError, listed, row + row, fascn, 1)
    rejects(OverflowError, listed, row, fascn, 0)
    expect("inclusive CCL age and floor", fresh(**times), True)
    expect("over-age CCL", fresh(**dict(times, max_age=4)), False)
    expect("CCL rollback", fresh(**dict(times, minimum_publication=101)), False)
    for received in (99, 106):
        rejects(ValueError, lambda: fresh(**dict(times, received_at=received)))
    last = (1 << 64) - 1
    expect("64-bit CCL policy", fresh(published_at=last, received_at=last, now=last,
                                      max_age=0, minimum_publication=last), True)
    expect("CCL high word", fresh(published_at=0, received_at=0, now=1 << 32,
                                  max_age=0, minimum_publication=0), False)


def check_ec_signing(crypto, enabled, full):
    from tiny_crypto import Curve, Digest, WorkBudget

    # RFC 6979 Appendix A.2.5, P-256, SHA-256, "sample".
    curve = Curve.P256
    scalar = bytes.fromhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
    nonce = bytes.fromhex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60")
    public, digest, signature = map(bytes.fromhex, (PUBLIC_KEY, DIGEST, SIGNATURE))
    work = WorkBudget(0xffffffff)
    private = bytearray(32)
    point = bytearray(65)
    if full or not enabled:
        crypto.ec_generate_key_pair_into(curve, private, point, work=work, entropy=lambda n: scalar)
        expect("generated scalar", private, scalar)
        expect("generated public key", point, public)
        expect("generation charged work", work.remaining < 0xffffffff, True)
        rejects(RuntimeError, lambda: crypto.ec_generate_key_pair_into(
            curve, private, point, work=work, entropy=lambda n: b""))
        expect("entropy failure preserves scalar", private, scalar)
        expect("entropy failure preserves point", point, public)
        def reenter(length):
            rejects(RuntimeError, lambda: work.remaining)
            return scalar
        crypto.ec_generate_key_pair_into(curve, private, point, work=work, entropy=reenter)
    else:
        rejects(NotImplementedError, lambda: crypto.ec_generate_key_pair_into(
            curve, private, point, work=work))
    if enabled:
        expect("RFC 6979 deterministic ECDSA", crypto.sign_ecdsa(
            curve, Digest.SHA256, scalar, public, digest, work=work), signature)
        expect("external nonce ECDSA", crypto.sign_ecdsa_random(
            curve, scalar, public, digest, work=work, entropy=lambda n: nonce), signature)
        draws = []
        rejects(OverflowError, lambda: crypto.sign_ecdsa_random(
            curve, scalar, public, digest, work=WorkBudget(0), entropy=draws.append))
        expect("budget preflight precedes entropy", draws, [])
    else:
        rejects(NotImplementedError, lambda: crypto.sign_ecdsa(
            curve, Digest.SHA256, scalar, public, digest, work=work))
        rejects(NotImplementedError, lambda: crypto.sign_ecdsa_random(
            curve, scalar, public, digest, work=work))


def check_ec_keys(crypto, enabled, full):
    from tiny_crypto import Curve, EcPointOperation, WorkBudget

    curve = Curve.P256
    one = bytearray((1).to_bytes(32, "big"))
    two = (2).to_bytes(32, "big")
    generator = bytes.fromhex(
        "04"
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    doubled = bytes.fromhex(
        "04"
        "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1")
    public = crypto.ec_point_work(curve, EcPointOperation.PUBLIC_KEY)
    validate = crypto.ec_point_work(curve, EcPointOperation.VALIDATE)
    ecdh = crypto.ec_point_work(curve, EcPointOperation.ECDH)
    if not enabled:
        expect("EC key operations disabled", (public, validate, ecdh), (0, 0, 0))
        rejects(NotImplementedError, crypto.ec_public_key, curve, one)
        rejects(NotImplementedError, crypto.ec_public_key_into, curve, one, bytearray(65))
        rejects(NotImplementedError, crypto.ec_validate_public_key, curve, generator)
        rejects(NotImplementedError, crypto.ecdh, curve, one, doubled)
        rejects(NotImplementedError, crypto.ecdh_into, curve, one, doubled, bytearray(32))
        return

    expect("P-256 key operation costs", (public, validate, ecdh), (512, 1, 513))
    expect("P-256 public key width", crypto.ec_point_size(curve), 65)
    if not full:
        rejects(NotImplementedError, crypto.ec_point_add, curve, generator, generator)
        rejects(NotImplementedError, crypto.ec_point_multiply, curve, two, generator)
    work = WorkBudget(2 * public + validate + 2 * ecdh)
    alice = crypto.ec_public_key(curve, one, work=work)
    bob = bytearray(65)
    crypto.ec_public_key_into(curve, two, bob, work=work)
    expect("P-256 generator", alice, generator)
    expect("P-256 double", bob, doubled)
    expect("valid peer", crypto.ec_validate_public_key(curve, bob, work=work), True)
    expect("ECDH X coordinate", crypto.ecdh(curve, one, bob, work=work), doubled[1:33])
    shared = bytearray(b"!" * 33)
    crypto.ecdh_into(curve, two, alice, shared, work=work)
    expect("ECDH output extent", shared, doubled[1:33] + b"!")
    expect("EC key budget", work.remaining, 0)
    rejects(OverflowError, crypto.ec_validate_public_key, curve, bob, work=work)
    rejects(OverflowError, crypto.ecdh_into, curve, one, bob, shared, work=work)
    rejects(OverflowError, crypto.ec_public_key, curve, one, work=work)
    bad = b"\x04" + bytes(64)
    expect("off-curve point", crypto.ec_validate_public_key(curve, bad), False)
    expect("empty point", crypto.ec_validate_public_key(curve, b""), False)
    rejects(ValueError, crypto.ec_public_key_into, curve, bytes(32), bob)
    rejects(ValueError, crypto.ec_public_key_into, curve, one, bytearray(64))
    rejects(ValueError, crypto.ecdh_into, curve, one, bad, shared)
    rejects(ValueError, crypto.ecdh_into, curve, one, bob, bytearray(31))
    rejects(ValueError, crypto.ecdh_into, curve, one, bob, one)
    rejects(TypeError, crypto.ecdh_into, curve, one, bob, bytes(32))
    rejects(TypeError, crypto.ec_validate_public_key, curve, bob, work=validate)
    expect("failed public key preserves output", bob, doubled)
    expect("failed ECDH preserves output", shared, doubled[1:33] + b"!")


def check_ec_points(crypto, full):
    from tiny_crypto import Curve, EcPointOperation, WorkBudget

    curve = Curve.BRAINPOOL_P256
    nonce, generator, shared, mapped = ec_point_vectors()
    add, multiply = EcPointOperation.ADD, EcPointOperation.MULTIPLY
    rejects(TypeError, crypto.ec_point_size, int(curve))
    rejects(TypeError, crypto.ec_point_work, curve, int(add))
    rejects(ValueError, WorkBudget, 1 << 32)
    expect("EC point size", crypto.ec_point_size(curve), 65 if full else 0)
    expect("EC point work", crypto.ec_point_work(curve, multiply), 513 if full else 0)
    if not full:
        rejects(NotImplementedError, crypto.ec_point_add, curve, generator, shared)
        rejects(NotImplementedError, crypto.ec_point_multiply, curve, nonce, generator)
        rejects(NotImplementedError, crypto.ec_point_add_into, curve, generator, shared, bytearray(65))
        rejects(NotImplementedError, crypto.ec_point_multiply_into, curve, nonce, generator, bytearray(65))
        return
    rejects(TypeError, crypto.ec_point_add, curve, generator, shared, work=1000)
    rejects(TypeError, crypto.ec_point_multiply, curve, memoryview(nonce), generator)
    expect("EC point addition cost", crypto.ec_point_work(curve, add), 258)
    work = WorkBudget(513 + 258)
    product = crypto.ec_point_multiply(curve, nonce, generator, work=work)
    expect("ICAO mapped generator", crypto.ec_point_add(curve, product, shared, work=work), mapped)
    expect("combined EC cost", work.remaining, 0)
    rejects(OverflowError, crypto.ec_point_multiply, curve, nonce, generator, work=work)
    work = WorkBudget(513)
    rejects(ValueError, crypto.ec_point_multiply, curve, nonce, generator[1:], work=work)
    expect("bad encoding costs zero", work.remaining, 513)
    rejects(ValueError, crypto.ec_point_multiply, curve, bytes(32), generator, work=work)
    expect("invalid scalar charged", work.remaining, 0)
    rejects(ValueError, crypto.ec_point_add, curve, generator, b"\x04" + bytes(64))
    expect("EC automatic budget", crypto.ec_point_add(curve, product, shared), mapped)

    budget = WorkBudget(513 + 258)
    scalar, base = bytearray(nonce), bytearray(generator)
    scaled, output = bytearray(65), bytearray(b"!" * 66)
    rejects(TypeError, crypto.ec_point_add_into, curve, generator, shared, bytes(65))
    rejects(ValueError, crypto.ec_point_multiply_into, curve, scalar, base, bytearray(64), work=budget)
    rejects(ValueError, crypto.ec_point_multiply_into, curve, scalar, base, base, work=budget)
    expect("overlap preserves base", base, generator)
    expect("rejected destinations preserve work", budget.remaining, 513 + 258)
    crypto.ec_point_multiply_into(curve, scalar, base, scaled, work=budget)
    expect("mutable EC product", scaled, product)
    expect("preserved scalar", scalar, nonce)
    rejects(ValueError, crypto.ec_point_add_into, curve, scaled, shared, scaled, work=budget)
    crypto.ec_point_add_into(curve, scaled, bytearray(shared), output, work=budget)
    expect("mutable ICAO result and guard", output, mapped + b"!")
    expect("mutable combined EC cost", budget.remaining, 0)
    rejects(OverflowError, crypto.ec_point_add_into, curve, scaled, shared, output, work=budget)
    rejects(ValueError, crypto.ec_point_multiply_into, curve, bytearray(32), base, output)
    expect("failed arithmetic preserves destination", output, mapped + b"!")
    expect("mutable inputs", crypto.ec_point_add(curve, scaled, shared), mapped)
    for value in (scalar, base, scaled, output):
        value.clear()  # No borrowed buffer survives the call.


def check_crypto_python(path, enabled, full):
    import hashlib
    from tiny_crypto import Aead, Crypto, Curve, Digest, Mac

    crypto = Crypto(path)
    check_siv(crypto, full)
    check_tlv_readers(crypto, enabled, full)
    check_tlv_sequences(crypto, enabled, full, full)
    check_tlv(crypto, enabled, full)
    check_aamva(crypto, full)
    check_twic_uuid(crypto, full)
    check_x509_checks(crypto, full)
    check_x509_lists(crypto, full)
    check_piv_proofs(crypto, full)
    check_path_workspace(crypto, full, full)
    check_prepared_crl(crypto, full, full)
    check_x509_crl(crypto, full)
    check_x509_ocsp(crypto, full)
    check_x509_trust_anchors(crypto, full)
    check_x509_extensions(crypto, full)
    check_x509_signature(crypto, full, digest_enabled=full)
    check_apdu(crypto, full)
    check_twic_privacy(crypto, full)
    check_piv_oids(crypto, full)
    check_piv_objects(crypto, full)
    check_piv_sm(crypto, full)
    if full:
        check_piv_secure(crypto)
    check_drbg(crypto, full)
    check_gzip(crypto, full)
    check_identity(crypto, full)
    if full:
        check_captured_lds(crypto)
    check_lds(crypto, full)
    check_validation(crypto, full)
    check_eac_cvc(crypto, full)
    check_piv_cvc(crypto, full)
    check_piv_security(crypto, full)
    check_der(crypto, full)
    check_cms(crypto, full)
    check_cms_attributes(crypto, full)
    check_ccl_storage(crypto, full)
    check_twic_ccl(crypto, full)
    check_streaming_python(crypto, enabled, full)
    check_blake2(crypto, full)
    check_ec_points(crypto, full)
    check_ec_signing(crypto, enabled, full)
    check_ec_keys(crypto, enabled, full)
    check_mac_streams(crypto, enabled, full)
    check_kmac256(crypto, full)
    check_iso9797(crypto, full)
    check_gcm_stream(crypto, full)
    check_stream_ciphers(crypto, full)
    check_ciphers(crypto, enabled, full)
    check_rsa_python(crypto, full)
    key = bytes.fromhex(PUBLIC_KEY)
    signature = bytes.fromhex(SIGNATURE)
    digest = bytes.fromhex(DIGEST)

    for update, seed, expected in ((crypto.crc16_update, 0x6363, 0xbf05),
                                   (crypto.crc32_update, 0xffffffff, 0x340bc6d9)):
        if full:
            expect("empty CRC", update(seed, b""), seed)
            expect("split CRC", update(update(seed, b"123"), b"456789"), expected)
        else:
            rejects(NotImplementedError, update, seed, b"")
        rejects(TypeError, update, True, b"")
        rejects(ValueError, update, -1, b"")
        rejects(ValueError, update, seed << 8, b"")
    check_kbkdf(crypto, full)
    check_an10922(crypto, full)
    check_hkdf_python(crypto, full)
    check_key_wrap(crypto, full)
    prime = Aead.EAX_PRIME
    expect("EAX-prime seal", crypto.can_seal(prime, 16), full)
    expect("EAX-prime open", crypto.can_open(prime, 16), full)
    if full:
        # Second C12.22 worked example in tests/aes/eax_test.c.
        args = prime, bytes(range(16, 32)), b"\x10", b""
        ct, tag = crypto.seal(*args, b"\xef", tag_length=4, short_tag=True)
        expect("EAX-prime vector", (ct, tag), (b"\x88", bytes.fromhex("5915dfb3")))
        expect("EAX-prime plaintext", crypto.open(*args, ct, tag, short_tag=True), b"\xef")
        rejects(ValueError, crypto.open, prime, args[1], b"\x11", b"", ct, tag, short_tag=True)
        rejects(ValueError, crypto.open, *args, ct, tag)
        rejects(ValueError, crypto.open, *args, ct, tag[:3], short_tag=True)
        rejects(ValueError, crypto.seal, *args, b"", tag_length=4)
        rejects(ValueError, crypto.seal, *args[:3], b"aad", b"", tag_length=4, short_tag=True)
    expect("GCM seal support", crypto.can_seal(Aead.GCM, 16), full)
    expect("GCM open support", crypto.can_open(Aead.GCM, 16), full)
    expect("invalid AES key size", crypto.can_open(Aead.GCM, 17), False)
    rejects(TypeError, crypto.can_open, Aead.GCM, True)
    rejects(ValueError, crypto.can_open, Aead.GCM, 1 << 128)
    expect("digest availability", crypto.digest_size(Digest.SHA256), 32 if enabled else 0)
    expect("KMAC minimum", crypto.kmac256_minimum_size(), 8 if full else 0)
    expect("short KMAC minimum", crypto.kmac256_minimum_size(short_tag=True), 4 if full else 0)
    rejects(TypeError, lambda: crypto.mac_minimum_size(Mac.HMAC_SHA256, short_tag=1))
    rejects(TypeError, lambda: crypto.kmac256_minimum_size(short_tag=1))
    for algorithm, minimum in ((Mac.HMAC_SHA1, 16), (Mac.HMAC_SHA224, 16),
                               (Mac.HMAC_SHA256, 16), (Mac.HMAC_SHA384, 24),
                               (Mac.HMAC_SHA512, 32), (Mac.AES_CMAC, 8), (Mac.DES_CMAC, 8)):
        floor = crypto.mac_minimum_size(algorithm)
        available = crypto.mac_generate_size(algorithm) or crypto.mac_verify_size(algorithm)
        expect("MAC minimum", floor, minimum if available else 0)
        expect("short MAC minimum", crypto.mac_minimum_size(algorithm, short_tag=True),
               (4 if algorithm.name.startswith("HMAC") else 1) if available else 0)
        if crypto.mac_generate_size(algorithm):
            tag = crypto.mac(algorithm, bytes(16), b"data", floor)
            expect("accepted minimum", len(tag), floor)
            rejects(ValueError, crypto.mac, algorithm, bytes(16), b"data", floor - 1)
    if full:
        expect("HMAC generate size", crypto.mac_generate_size(Mac.HMAC_SHA256), 32)
        expect("HMAC verify size", crypto.mac_verify_size(Mac.HMAC_SHA256), 32)
        rejects(TypeError, lambda: crypto.seal(Aead.GCM, bytes(16), bytes(12), b"", b"",
                                              tag_length=True))
    rejects(TypeError, crypto.digest, SHA256, b"sample")
    rejects(TypeError, crypto.digest, Digest.SHA256, bytearray(b"sample"))
    rejects(TypeError, crypto.verify_ecdsa, P256, key, digest, signature)
    if not enabled:
        rejects(NotImplementedError, crypto.seal, Aead.GCM, bytes(16), bytes(12), b"", b"")
        rejects(NotImplementedError, crypto.digest, Digest.SHA256, b"sample")
        rejects(NotImplementedError, crypto.verify_ecdsa, Curve.P256, key, digest, signature)
        rejects(NotImplementedError, crypto.verify_ecdsa, Curve.P256, b"", b"", b"")
        return
    if full:
        for mac in Mac:
            secret, message, expected = mac_vector(mac)
            if mac == Mac.AES_DYNAMIC_CMAC:
                expect("dynamic CMAC generates incrementally", crypto.mac_generate_size(mac), 0)
                expect("dynamic CMAC verify", crypto.verify_mac(mac, secret, message, expected), True)
                expect("dynamic CMAC mismatch", crypto.verify_mac(mac, secret, b"x", expected), False)
                rejects(ValueError, crypto.verify_mac, mac, secret[:-1], message, expected)
                rejects(ValueError, crypto.verify_mac, mac, secret, message, expected[:-1])
                rejects(ValueError, lambda: crypto.verify_mac(mac, secret, message, expected[:4], short_tag=True))
                continue
            for short, tag in ((False, expected), (True, expected[:4])):
                actual = crypto.mac(mac, secret, message, len(tag), short_tag=short)
                expect(mac.name, actual, tag)
                expect(mac.name, crypto.verify_mac(mac, secret, message, tag, short_tag=short), True)
                expect(mac.name, crypto.verify_mac(mac, secret, message + b"x", tag,
                                                   short_tag=short), False)
            rejects(ValueError, crypto.mac, mac, secret, message, 4)
            rejects(ValueError, crypto.verify_mac, mac, secret, message, expected[:4])
        vectors = CLIENTS.parent / "vectors" / "wycheproof" / "testvectors_v1"
        for mode in (Aead.GCM, Aead.CCM, Aead.EAX):
            corpus = vectors / f"aes_{mode.name.lower()}_test.json"
            groups = json.loads(corpus.read_bytes())["testGroups"]
            test = next(t for group in groups for t in group["tests"]
                        if t["result"] == "valid" and t["msg"] and t["aad"]
                        and len(t["key"]) == 32 and len(t["tag"]) == 32)
            secret, nonce, aad, message, encrypted, tag = (
                bytes.fromhex(test[field]) for field in ("key", "iv", "aad", "msg", "ct", "tag"))
            args = mode, secret, nonce, aad
            expect(mode.name, crypto.seal(*args, message), (encrypted, tag))
            expect(mode.name, crypto.open(*args, encrypted, tag), message)
            rejects(ValueError, crypto.open, *args, encrypted, tag[:-1] + bytes([tag[-1] ^ 1]))
            for text in (message, b""):
                ct, short = crypto.seal(*args, text, tag_length=4, short_tag=True)
                expect(mode.name, crypto.open(*args, ct, short, short_tag=True), text)
                rejects(RuntimeError, crypto.open, *args, ct, short)
        for curve, name, hash_name in (
            (Curve.P192, "secp192r1", "sha256"),
            (Curve.P256, "secp256r1", "sha256"),
            (Curve.P384, "secp384r1", "sha384"),
            (Curve.P521, "secp521r1", "sha512"),
            (Curve.BRAINPOOL_P256, "brainpoolP256r1", "sha256"),
            (Curve.BRAINPOOL_P384, "brainpoolP384r1", "sha384"),
            (Curve.BRAINPOOL_P512, "brainpoolP512r1", "sha512"),
        ):
            vector = vectors / f"ecdsa_{name}_{hash_name}_p1363_test.json"
            group = json.loads(vector.read_bytes())["testGroups"][0]
            point = bytes.fromhex(group["publicKey"]["uncompressed"])
            width = (len(point) - 1) // 2
            one = (1).to_bytes(width, "big")
            expect(f"{name} point validity", crypto.ec_validate_public_key(curve, point), True)
            expect(f"{name} public key width", len(crypto.ec_public_key(curve, one)), len(point))
            expect(f"{name} ECDH by one", crypto.ecdh(curve, one, point), point[1:1 + width])
            test = next(t for t in group["tests"] if t["result"] == "valid")
            hashed = hashlib.new(hash_name, bytes.fromhex(test["msg"])).digest()
            sig = bytes.fromhex(test["sig"])
            expect(name, crypto.verify_ecdsa(curve, point, hashed, sig), True)
            expect(name, crypto.verify_ecdsa(curve, point, hashed, sig[:-1]), False)
    expect("Python empty digest", crypto.digest(Digest.SHA256, b""), EMPTY_DIGEST)
    expect("Python sample digest", crypto.digest(Digest.SHA256, b"sample"), digest)
    for algorithm in Digest:
        try:
            actual = crypto.digest(algorithm, b"binary\0message")
        except NotImplementedError:
            continue
        expect(algorithm.name, actual, hashlib.new(algorithm.name.lower(), b"binary\0message").digest())
    expect("Python RFC 6979", crypto.verify_ecdsa(Curve.P256, key, digest, signature), True)
    rejects(ValueError, crypto.verify_ecdsa, Curve.P256, key, b"", signature)
    expect("Python empty key", crypto.verify_ecdsa(Curve.P256, b"", digest, signature), False)
    expect("Python empty signature", crypto.verify_ecdsa(Curve.P256, key, digest, b""), False)
    expect("Python malformed key", crypto.verify_ecdsa(Curve.P256, key[1:], digest, signature), False)
    expect("Python wrong digest", crypto.verify_ecdsa(Curve.P256, key, EMPTY_DIGEST, signature), False)


def check_digest(library, enabled):
    sample = (ctypes.c_uint8 * 6).from_buffer_copy(b"sample")
    sentinel = b"\xa5" * 32
    output = (ctypes.c_uint8 * len(sentinel)).from_buffer_copy(sentinel)
    digest = library.TC_FFI_digest
    expect("unknown digest size", library.TC_FFI_digest_size(0), 0)
    expect("unknown digest", digest(0, sample, len(sample), output, len(output)), UNSUPPORTED)
    expect("unknown digest output unchanged", bytes(output), sentinel)
    expect("SHA-256 digest size", library.TC_FFI_digest_size(SHA256), 32 if enabled else 0)
    if not enabled:
        expect("disabled SHA-256", digest(SHA256, sample, len(sample), output, len(output)),
               UNSUPPORTED)
        expect("disabled digest output unchanged", bytes(output), sentinel)
        return

    expect("short digest output", digest(SHA256, sample, len(sample), output, len(output) - 1),
           LIMIT)
    expect("short digest output unchanged", bytes(output), sentinel)
    expect("NULL digest input with nonzero length",
           digest(SHA256, None, 1, output, len(output)), ARGUMENT)
    expect("bad digest input leaves output unchanged", bytes(output), sentinel)
    expect("sample SHA-256", digest(SHA256, sample, len(sample), output, len(output)), OK)
    expect("sample digest", bytes(output), bytes.fromhex(DIGEST))
    expect("empty SHA-256", digest(SHA256, None, 0, output, len(output)), OK)
    expect("empty digest", bytes(output), EMPTY_DIGEST)


def check_streaming(library, enabled):
    expect("unknown hash", library.TC_FFI_hash_size(0), 0)
    expect("unknown hash workspace", library.TC_FFI_hash_workspace_size(0), 0)
    size = library.TC_FFI_hash_workspace_size(SHA256)
    expect("SHA-256 hash workspace", size > 0, enabled)
    storage = (ctypes.c_uint8 * (size + 2))()
    workspace = Workspace(ctypes.addressof(storage) + 1, size + 1)
    init = library.TC_FFI_hash_init
    if not enabled:
        expect("disabled hash init", init(SHA256, workspace), UNSUPPORTED)
        return
    storage[0] = storage[-1] = 0xff
    expect("byte aligned workspace", init(SHA256, workspace), OK)
    update = library.TC_FFI_hash_update
    expect("discardable message", update(workspace, b"old", 3), OK)
    expect("restart hash", init(SHA256, workspace), OK)
    expect("hash data", update(workspace, b"sample", 6), OK)
    expect("unsupported restart", init(0, workspace), UNSUPPORTED)
    result = (ctypes.c_uint8 * 32)()
    expect("finish preserved stream", library.TC_FFI_hash_final(workspace, result, 32), OK)
    expect("streamed SHA256", bytes(result), bytes.fromhex(DIGEST))
    expect("hash final wipe scope", bytes(storage), b"\xff" + bytes(size + 1))


def check_ec_point_storage(library):
    from tiny_crypto import Curve, EcPointOperation
    from _tiny_crypto_session import _aligned_workspace

    curve = Curve.BRAINPOOL_P256
    operation = EcPointOperation.MULTIPLY
    size = library.TC_FFI_ec_point_workspace_size(curve)
    alignment = library.TC_FFI_ec_point_workspace_alignment(curve)
    expect("unknown curve", library.TC_FFI_ec_point_size(0), 0)
    expect("unknown operation", library.TC_FFI_ec_point_work(curve, 0), 0)
    nonce, generator, _, _ = ec_point_vectors()
    scalar, base = ByteSpan.borrow(nonce), ByteSpan.borrow(generator)
    output = (ctypes.c_uint8 * 65)(*([0xa5] * 65))
    destination = workspace_view(output)
    budget = ctypes.c_uint32(513)

    def multiply(workspace, result=destination, work=budget):
        return library.TC_FFI_ec_point(curve, operation, scalar, base, result, workspace, work)

    if not size:
        expect("disabled EC alignment", alignment, 0)
        expect("disabled EC arithmetic", multiply(None), UNSUPPORTED)
        return
    storage, scratch = _aligned_workspace(size, alignment)
    expect("short EC scratch", multiply(Workspace(scratch.data, size - 1)), LIMIT)
    if alignment > 1:
        expect("misaligned EC scratch", multiply(Workspace(scratch.data + 1, size - 1)), ARGUMENT)
    expect("overlapping output and EC scratch", multiply(scratch, scratch), ARGUMENT)
    expect("missing budget", multiply(scratch, work=None), ARGUMENT)
    counter = ctypes.cast(scratch.data, ctypes.POINTER(ctypes.c_uint32))
    expect("overlapping budget and EC scratch", multiply(scratch, work=counter), ARGUMENT)
    expect("short point output", multiply(scratch, Workspace(destination.data, 64)), LIMIT)
    expect("preserved output", bytes(output), b"\xa5" * 65)
    expect("preserved work", budget.value, 513)
    ctypes.memset(scratch.data, 0xa5, size)
    expect("full EC arithmetic", multiply(scratch), OK)
    expect("EC arithmetic charged", budget.value, 0)
    expect("wiped EC scratch", ctypes.string_at(scratch.data, size), bytes(size))
    budget.value = 513
    scalar = ByteSpan.borrow(bytes(32))
    ctypes.memset(scratch.data, 0xa5, size)
    previous = bytes(output)
    expect("zero scalar", multiply(scratch), INVALID)
    expect("failure preserves point", bytes(output), previous)
    expect("arithmetic failure charged", budget.value, 0)
    expect("wiped scratch after failure", ctypes.string_at(scratch.data, size), bytes(size))
    del storage


def check_ecdsa(library, enabled):
    key = (ctypes.c_uint8 * 65).from_buffer_copy(bytes.fromhex(PUBLIC_KEY))
    digest = (ctypes.c_uint8 * 32).from_buffer_copy(bytes.fromhex(DIGEST))
    signature = (ctypes.c_uint8 * 64).from_buffer_copy(bytes.fromhex(SIGNATURE))
    size = library.TC_FFI_ecdsa_workspace_size(P256)
    alignment = library.TC_FFI_ecdsa_workspace_alignment(P256)

    def verify(workspace, curve=P256, key_length=len(key)):
        return library.TC_FFI_ecdsa_verify(
            curve, key, key_length, digest, len(digest), signature, len(signature),
            ctypes.byref(workspace) if workspace is not None else None,
        )

    expect("unknown EC workspace size", library.TC_FFI_ecdsa_workspace_size(0), 0)
    expect("unknown EC workspace alignment", library.TC_FFI_ecdsa_workspace_alignment(0), 0)
    if not enabled:
        expect("disabled EC workspace", (size, alignment), (0, 0))
        scratch = (ctypes.c_uint8 * 1)(0xa5)
        expect("disabled ECDSA", verify(Workspace(ctypes.addressof(scratch), 1)), UNSUPPORTED)
        expect("disabled EC workspace unchanged", bytes(scratch), b"\xa5")
        return

    expect("EC workspace size is positive", size > 0, True)
    expect("EC workspace alignment is a power of two",
           alignment > 0 and (alignment & (alignment - 1)) == 0, True)
    scratch = ctypes.create_string_buffer(size + alignment)
    address = (ctypes.addressof(scratch) + alignment - 1) // alignment * alignment
    workspace = Workspace(address, size)
    ctypes.memset(address, 0xa5, size)
    expect("unknown curve", verify(workspace, curve=0), UNSUPPORTED)
    expect("NULL EC workspace", verify(None), ARGUMENT)
    expect("short EC workspace", verify(Workspace(address, size - 1)), LIMIT)
    if alignment > 1:
        expect("misaligned EC workspace", verify(Workspace(address + 1, size)), ARGUMENT)
    expect("rejected EC work leaves workspace unchanged", ctypes.string_at(address, size),
           b"\xa5" * size)
    expect("short EC point", verify(workspace, key_length=len(key) - 1), INVALID)
    key[0] = 0x02
    expect("malformed SEC 1 point", verify(workspace), INVALID)
    key[0] = 0x04
    expect("RFC 6979 P-256 signature", verify(workspace), OK)
    signature[-1] ^= 1
    expect("wrong P-256 signature", verify(workspace), INVALID)


def check_osdp_python(path, full):
    from tiny_crypto_osdp import KeySource, Osdp, OsdpError

    library = Osdp(path)
    controller_random = bytes.fromhex("b0b1b2b3b4b5b6b7")
    peripheral_random = bytes.fromhex("a0a1a2a3a4a5a6a7")

    def rejected(call, status):
        try:
            call()
        except OsdpError as error:
            expect("Python OSDP rejection", error.status, status)
        else:
            raise AssertionError("OSDP operation unexpectedly succeeded")

    if not full:
        rejected(lambda: library.ciphertext_size(1), UNSUPPORTED)
        rejected(lambda: library.start_controller(KeySource.INSTALLATION, b"", controller_random),
                 UNSUPPORTED)
        return

    expect("Python OSDP extra block", library.ciphertext_size(16), 32)
    for invalid in (-1, True, 1 << (8 * ctypes.sizeof(ctypes.c_size_t))):
        try:
            library.ciphertext_size(invalid)
        except ValueError:
            continue
        raise AssertionError("invalid Python OSDP length accepted")
    rejected(lambda: library.start_controller(KeySource.PROVISIONED, bytes(16), controller_random),
             ARGUMENT)
    # The installation handshake and protected frames match the C fixtures.
    for source, key in ((KeySource.INSTALLATION, b""),
                        (KeySource.PROVISIONED, bytes(range(16, 32)))):
        with library.start_controller(source, key, controller_random) as acu, \
                library.start_peripheral(source, key, controller_random, peripheral_random) as pd:
            proof = acu.verify_peripheral(peripheral_random, pd.proof)
            initial = pd.complete(proof)
            acu.complete(initial)
            installation = source == KeySource.INSTALLATION
            expect("Python OSDP key source", (acu.uses_installation_key, pd.uses_installation_key),
                   (installation, installation))
            if installation:
                expect("Python OSDP peripheral proof", pd.proof.hex(), "fde5d2f428ec16312471ea3c02bd7796")
                expect("Python OSDP controller proof", proof.hex(), "26d3356e07762d262801fc8e6665a891")
                expect("Python OSDP initial MAC", initial.hex(), "b2a30057eb98ba2229ec1f875662b524")
            for sender, receiver, header, message, expected in (
                (acu, pd, "53000e000f021560", b"", "69bdc654"),
                (pd, acu, "53800e000f021640", b"", "f9baff9d"),
                (acu, pd, "53001e000d021780", b"\x10", "41ac490dd74f6f4a50cc614ac56cde7dda472956"),
            ):
                prefix = bytes.fromhex(header)
                encrypted, tag = sender.seal(prefix, message)
                if installation:
                    expect("Python OSDP wire data", (encrypted + tag).hex(), expected)
                expect("Python OSDP open", receiver.open(prefix, encrypted, tag), message)
            prefix = bytes.fromhex("53801e000d021890")
            encrypted, tag = pd.seal(prefix, b"\0")
            changed = bytes([tag[0] ^ 1]) + tag[1:]
            rejected(lambda: acu.open(prefix, encrypted, changed), 7)
            expect("Python OSDP failed authentication clears session", acu.uses_installation_key, False)
            rejected(lambda: acu.open(prefix, encrypted, tag), 6)
        pd.close()
        try:
            _ = pd.uses_installation_key
        except RuntimeError as error:
            expect("closed Python OSDP session", str(error), "OSDP session is closed")
        else:
            raise AssertionError("closed OSDP session is usable")


def check_osdp_storage(library):
    size = library.TC_FFI_osdp_sc_session_size()
    alignment = library.TC_FFI_osdp_sc_session_alignment()
    output = ctypes.c_size_t(99)
    if not size:
        expect("disabled OSDP alignment", alignment, 0)
        expect("disabled OSDP clear", library.TC_FFI_osdp_sc_clear(None), UNSUPPORTED)
        expect("disabled OSDP length", library.TC_FFI_osdp_sc_ciphertext_size(1, output),
               UNSUPPORTED)
        expect("disabled OSDP leaves length unchanged", output.value, 99)
        return

    expect("native OSDP ciphertext size", library.TC_FFI_osdp_sc_ciphertext_size(16, output), OK)
    expect("OSDP aligned plaintext takes an extra block", output.value, 32)
    backing = ctypes.create_string_buffer(size + alignment)
    address = (ctypes.addressof(backing) + alignment - 1) // alignment * alignment
    workspace = Workspace(address, size)
    ctypes.memset(address, 0x5a, size)
    expect("short OSDP storage", library.TC_FFI_osdp_sc_clear(Workspace(address, size - 1)),
           ARGUMENT)
    expect("short storage remains untouched", ctypes.string_at(address, size), b"\x5a" * size)
    expect("clear OSDP storage", library.TC_FFI_osdp_sc_clear(workspace), OK)
    expect("cleared OSDP storage", ctypes.string_at(address, size), bytes(size))


TDEA_VECTORS = (
    (1, 0x15, "aabbccddee112233", "d9060a3c0d229b55", "059649b49ddcea9728a6820ff9c447e4"),
    (2, 0x35, "aabbccddee11", "9fb4a9227081e1d0", "774051b32e61e04622bf4e93d8c18334"),
)


def check_tdea_python(path, full):
    from tiny_crypto_scp_tdea import (
        Challenges, Command, Configuration, Proof, Protocol, ScpTdea, ScpTdeaError,
    )

    library = ScpTdea(path)
    key = bytes.fromhex("404142434445464748494a4b4c4d4e4f")
    counter = b"\0\1"
    payload = bytes.fromhex("dead00beef")
    command = Command(0x80, 0xca, 0, 0, payload)

    def rejected(call, status):
        try:
            call()
        except ScpTdeaError as error:
            expect("Python TDEA rejection", error.status, status)
        else:
            raise AssertionError("TDEA operation unexpectedly succeeded")

    for protocol, implementation, nonce, expected_card, expected_auth in TDEA_VECTORS:
        config = Configuration(Protocol(protocol), implementation, key, key, key if protocol == 2 else b"")
        expect("TDEA keys excluded from repr", repr(key) in repr(config), False)
        challenges = Challenges(bytes.fromhex("1122334455667788"), bytes.fromhex(nonce),
                                counter if protocol == 2 else b"")
        expect("Python TDEA protocol selection", library.supports(config.protocol), full)
        expect("TDEA option", library.supports_implementation(config.protocol, implementation), full)
        expect("TDEA reserved option", library.supports_implementation(config.protocol, 0x80), False)
        if not full:
            rejected(lambda: library.begin_card(config, challenges), UNSUPPORTED)
            continue
        with library.derive_keys(config, challenges) as keys:
            for peer, expected in ((Proof.CARD, expected_card), (Proof.HOST, expected_auth[:16])):
                proof = keys.cryptogram(peer, challenges)
                expect("TDEA independent cryptogram", proof.hex(), expected)
                expect("TDEA matching proof", keys.verify(peer, challenges, proof), True)
                changed = bytes([proof[0] ^ 1]) + proof[1:]
                expect("TDEA altered proof", keys.verify(peer, challenges, changed), False)
        card, proof = library.begin_card(config, challenges)
        with card:
            expect("Python TDEA card proof", proof.hex(), expected_card)
            rejected(lambda: library.begin_host(config, challenges, bytes(8)), INVALID)
            with library.begin_host(config, challenges, proof) as host:
                external = host.external_authenticate(0x84, 3)
                expect("Python TDEA EXTERNAL AUTHENTICATE", external.data.hex(), expected_auth)
                card.accept_external_authentication(external)
                host.finish_external_authentication(0x9000)
                try:
                    host.finish_external_authentication(0x10000)
                except ValueError:
                    pass
                else:
                    raise AssertionError("oversize TDEA status word was truncated")
                expect("Python TDEA command", card.unprotect_command(host.protect_command(command)),
                       command)
                if protocol == 2:
                    begin = Command(0x80, 0x7a, 0x10, 1, b"\0")
                    decoded = card.unprotect_command(host.protect_command(begin))
                    host.begin_rmac(begin)
                    card.begin_rmac(decoded)
                    response = card.protect_response(decoded, 0x9000, payload)
                    expect("Python SCP02 response", host.unprotect_response(begin, response),
                           (payload, 0x9000))
                    end = Command(0x80, 0x78, 0, 3)
                    decoded = card.unprotect_command(host.protect_command(end))
                    host.finish_rmac(end, 0x9000, card.end_rmac(decoded))
                protected = host.protect_command(command)
                changed = protected[:-1] + bytes([protected[-1] ^ 1])
                rejected(lambda: card.unprotect_command(changed), INVALID)
                host.abort()
                rejected(lambda: host.protect_command(command), ARGUMENT)
        host.close()
        try:
            host.protect_command(command)
        except RuntimeError as error:
            expect("Python TDEA session closed", "closed" in str(error), True)
        else:
            raise AssertionError("closed TDEA session is usable")
    aid = bytes.fromhex("a000000003000000")
    if not full:
        rejected(lambda: library.derive_card_challenge(key, aid), UNSUPPORTED)
        return
    expect("Python SCP02 pseudorandom challenge", library.derive_card_challenge(key, aid).hex(),
           "b6ad9a63972f")
    config = Configuration(Protocol.SCP02, 0x1a, key, key, key)
    with library.begin_implicit_host(config, counter, aid) as host, \
            library.begin_implicit_card(config, counter, aid) as card:
        expect("Python SCP02 implicit", card.unprotect_command(host.protect_command(command)), command)


def check_tdea_sessions(library):
    def data(hex_value):
        value = bytes.fromhex(hex_value)
        return (ctypes.c_uint8 * len(value)).from_buffer_copy(value)

    def allocate(size, alignment):
        backing = ctypes.create_string_buffer(size + alignment - 1)
        address = (ctypes.addressof(backing) + alignment - 1) // alignment * alignment
        return backing, Workspace(address, size)

    key = data("404142434445464748494a4b4c4d4e4f")
    host_nonce = data("1122334455667788")
    for protocol, implementation, card_nonce, expected_card, expected_auth in TDEA_VECTORS:
        size = library.TC_FFI_scp_tdea_session_size(protocol)
        alignment = library.TC_FFI_scp_tdea_session_alignment(protocol)
        if size == 0:
            expect("disabled TDEA alignment", alignment, 0)
            if protocol == 2:
                expect("disabled SCP02 card challenge", library.TC_FFI_scp02_derive_card_challenge(
                    Workspace(), ByteSpan(), ByteSpan(), Workspace()), UNSUPPORTED)
            continue
        host_backing, host = allocate(size, alignment)
        card_backing, card = allocate(size, alignment)
        if protocol == 2:
            aid = data("a000000003000000")
            challenge = data("a5a5a5a5a5a5")
            derive = library.TC_FFI_scp02_derive_card_challenge
            expect("short SCP02 challenge buffer", derive(
                card, span(key), span(aid), Workspace(ctypes.addressof(challenge), 5)), LIMIT)
            expect("short SCP02 challenge remains untouched", bytes(challenge), b"\xa5" * 6)
            expect("derive SCP02 card challenge", derive(
                card, span(key), span(aid), workspace_view(challenge)), OK)
            expect("SCP02 card challenge bytes", bytes(challenge), bytes.fromhex("b6ad9a63972f"))
        card_random = data(card_nonce)
        counter = data("0001")
        extra_key = span(key) if protocol == 2 else ByteSpan()
        sequence = span(counter) if protocol == 2 else ByteSpan()
        nonces = TdeaChallenges(span(host_nonce), span(card_random), sequence, ByteSpan())
        for role, workspace in ((1, host), (2, card)):
            config = TdeaConfiguration(protocol, role, implementation, span(key), span(key), extra_key)
            expect("init TDEA session", library.TC_FFI_scp_tdea_session_init(
                workspace, config, nonces), OK)
        proof = (ctypes.c_uint8 * 8)()
        expect("read TDEA card cryptogram", library.TC_FFI_scp_tdea_card_cryptogram(
            card, workspace_view(proof)), OK)
        expect("TDEA card cryptogram bytes", bytes(proof), bytes.fromhex(expected_card))
        expect("verify TDEA card cryptogram", library.TC_FFI_scp_tdea_host_verify(host, span(proof)), OK)
        auth = (ctypes.c_uint8 * 16)()
        external = TdeaCommand()
        expect("short external authenticate output", library.TC_FFI_scp_tdea_host_external_command(
            host, 0x84, 3, Workspace(ctypes.addressof(auth), 15), external), LIMIT)
        expect("build TDEA EXTERNAL AUTHENTICATE", library.TC_FFI_scp_tdea_host_external_command(
            host, 0x84, 3, workspace_view(auth), external), OK)
        expect("TDEA EXTERNAL AUTHENTICATE bytes", bytes(auth), bytes.fromhex(expected_auth))
        expect("accept TDEA EXTERNAL AUTHENTICATE",
               library.TC_FFI_scp_tdea_card_external_accept(card, external), OK)
        expect("finish TDEA authentication", library.TC_FFI_scp_tdea_host_external_finish(host, 0x9000), OK)

        wire = (ctypes.c_uint8 * 64)()
        clear = (ctypes.c_uint8 * 32)()
        length = ctypes.c_size_t()
        decoded = TdeaCommand()

        def exchange(command):
            expect("protect TDEA command", library.TC_FFI_scp_tdea_command_protect(
                host, command, workspace_view(wire), length), OK)
            expect("unprotect TDEA command", library.TC_FFI_scp_tdea_command_unprotect(
                card, ByteSpan(wire, length.value), workspace_view(clear), decoded), OK)
            expect("TDEA command data", ctypes.string_at(decoded.data.data, decoded.data.length),
                   ctypes.string_at(command.data.data, command.data.length))

        payload = data("deadbeef")
        exchange(TdeaCommand(0x80, 0xCA, 0, 0, span(payload)))
        if protocol == 2:
            rmac_data = data("00")
            begin = TdeaCommand(0x80, 0x7A, 0x10, 1, span(rmac_data))
            exchange(begin)
            expect("begin host R-MAC", library.TC_FFI_scp02_begin_rmac(host, begin), OK)
            expect("begin card R-MAC", library.TC_FFI_scp02_begin_rmac(card, decoded), OK)
            expect("protect SCP02 R-MAC response", library.TC_FFI_scp02_response_protect(
                card, decoded, span(payload), 0x9000, workspace_view(wire), length), OK)
            received = ByteSpan(wire, length.value)
            status_word = ctypes.c_uint16()
            expect("verify SCP02 R-MAC response", library.TC_FFI_scp02_response_unprotect(
                host, begin, received, workspace_view(clear), length, status_word), OK)
            expect("SCP02 response status", status_word.value, 0x9000)
            expect("SCP02 response bytes", bytes(clear[:length.value]), bytes(payload))
            end = TdeaCommand(0x80, 0x78, 0, 3, ByteSpan())
            exchange(end)
            card_mac = (ctypes.c_uint8 * 8)()
            expect("end card R-MAC", library.TC_FFI_scp02_card_end_rmac(
                card, decoded, workspace_view(card_mac)), OK)
            expect("verify and end host R-MAC", library.TC_FFI_scp02_host_end_rmac(
                host, end, 0x9000, ByteSpan(card_mac, len(card_mac))), OK)
        for workspace in (host, card):
            expect("clear TDEA session", library.TC_FFI_scp_tdea_session_clear(workspace), OK)
            expect("TDEA session wiped", ctypes.string_at(workspace.data, size), bytes(size))
        del host_backing, card_backing


def check_ctypes(path, enabled):
    library = ctypes.CDLL(str(path))
    check_exports(library, path, configure_abi(library))
    expect("ABI version", library.TC_FFI_abi_version(), 3)
    check_layouts(library)
    check_scp11_storage(library, enabled)
    check_scp11_host(library, enabled)
    check_scp11_card(library, enabled)
    check_scp03_storage(library, enabled)
    check_digest(library, enabled)
    check_streaming(library, enabled)
    check_ecdsa(library, enabled)
    check_ec_point_storage(library)
    check_osdp_storage(library)
    check_tdea_sessions(library)


def installed_file(prefix, name):
    paths = sorted(path for path in prefix.rglob(name) if path.is_file())
    if len(paths) != 1:
        raise ValueError(f"expected one {name} below {prefix}, found {paths}")
    return paths[0]


def select_dotnet_sdk(scratch, environment):
    installed = subprocess.run(
        ["dotnet", "--list-sdks"], cwd=scratch, env=environment, check=True,
        capture_output=True, text=True,
    ).stdout
    patches = re.findall(r"^8\.0\.([0-9]+) \[", installed, flags=re.MULTILINE)
    if not patches:
        raise RuntimeError("The .NET 8 SDK must be installed for the FFI smoke client")
    # The offline restore uses the SDK's bundled .NET 8 targeting packs.
    version = f"8.0.{max(map(int, patches))}"
    config = {"sdk": {"version": version, "rollForward": "disable"}}
    (scratch / "global.json").write_text(json.dumps(config) + "\n", encoding="utf-8")


def check_external_clients(path, link_dir, mode, loader_variable, dotnet_output):
    environment = dict(os.environ)
    environment["TC_VALIDATION_VECTORS"] = str(CLIENTS.parent / "vectors")
    existing = environment.get(loader_variable)
    paths = [str(path.parent)]
    if existing:
        paths.append(existing)
    environment[loader_variable] = os.pathsep.join(paths)
    arguments = [str(path), mode, PUBLIC_KEY, DIGEST, SIGNATURE,
                 *(part.hex() for part in rsa_vectors()),
                 *(part.hex() for part in ec_point_vectors()),
                 rsa_vectors(RSA_PSS_SHA256)[-1].hex()]

    with tempfile.TemporaryDirectory(prefix="tc-ffi-smoke-") as directory:
        scratch = Path(directory)
        rust = scratch / ("rust-smoke.exe" if sys.platform == "win32" else "rust-smoke")
        subprocess.run(
            ["rustc", "--edition=2021", "-D", "warnings", "-L", f"native={link_dir}",
             "-l", f"dylib={LIBRARY_NAME}", "-o", str(rust), str(CLIENTS / "smoke.rs")],
            cwd=scratch, check=True,
        )
        subprocess.run([str(rust), *arguments], cwd=scratch, env=environment, check=True)

        if mode == "full":
            host = CLIENTS.parents[1] / "bindings" / "rust" / "host.rs"
            archive = scratch / "libtiny_crypto_host.rlib"
            options = ["--edition=2021", "--crate-name", "tiny_crypto_host", "-D", "warnings",
                       "-L", f"native={link_dir}"]
            subprocess.run(["rustc", *options, "--crate-type=rlib", "-l", f"dylib={LIBRARY_NAME}",
                            "-o", archive, host], cwd=scratch, check=True)
            subprocess.run(["rustdoc", *options, "--test", host, "--extern",
                            f"tiny_crypto_host={archive}"], cwd=scratch, env=environment, check=True)

        dotnet_source = scratch / "tests" / "ffi" / "dotnet"
        ignore_build = shutil.ignore_patterns("bin", "obj")
        shutil.copytree(CLIENTS / "dotnet", dotnet_source, ignore=ignore_build)
        root = CLIENTS.parents[1]
        shutil.copytree(root / "bindings" / "dotnet", scratch / "bindings" / "dotnet",
                        ignore=ignore_build)
        project = dotnet_source / "FfiSmoke.csproj"
        packages = scratch / "packages"
        packages.mkdir()
        select_dotnet_sdk(scratch, environment)
        subprocess.run(
            ["dotnet", "restore", str(project), "--source", str(packages)],
            cwd=scratch, env=environment, check=True,
        )
        output = scratch / "dotnet-out"
        subprocess.run(
            ["dotnet", "build", str(project), "--no-restore", "--configuration", "Release",
             "-p:UseSharedCompilation=false",
             "--output", str(output)],
            cwd=scratch, env=environment, check=True,
        )
        # Exercise default native-library resolution from the app directory.
        native = output / path.name
        shutil.copy2(path, native)
        subprocess.run(
            ["dotnet", str(output / "FfiSmoke.dll"), str(native), *arguments[1:]],
            cwd=scratch, check=True,
            env={**os.environ, "TC_VALIDATION_VECTORS": environment["TC_VALIDATION_VECTORS"]},
        )
        if dotnet_output is None:
            return
        dotnet_output.mkdir(parents=True, exist_ok=True)
        for extension in ("dll", "xml"):
            shutil.copy2(output / f"OpenPhysical.TinyCryptoNet.{extension}", dotnet_output)
        shutil.copy2(native, dotnet_output)
        shutil.copy2(root / "bindings/dotnet/README.md", dotnet_output)
        for license_file in ("LICENSE", "LICENSES/Unicode-3.0.txt"):
            shutil.copy2(root / license_file, dotnet_output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--mode", choices=("enabled", "disabled", "card", "full"), required=True)
    parser.add_argument("--dotnet-output", type=Path,
                        help="test and stage assemblies for a full-profile native install")
    parser.add_argument("--vectors", action="store_true", help="run full-profile Wycheproof cases")
    args = parser.parse_args()
    if args.dotnet_output is not None:
        if args.mode in ("disabled", "card"):
            parser.error("--dotnet-output requires the full native profile")
        args.mode = "full"
    if args.vectors and args.mode != "full":
        parser.error("--vectors requires --mode full")
    prefix = args.prefix.resolve(strict=True)
    if sys.platform == "win32":
        path = installed_file(prefix, f"{LIBRARY_NAME}.dll")
        link_dir = installed_file(prefix, f"{LIBRARY_NAME}.lib").parent
        loader_variable = "PATH"
    elif sys.platform == "darwin":
        path = installed_file(prefix, f"lib{LIBRARY_NAME}.dylib")
        versioned = installed_file(prefix, f"lib{LIBRARY_NAME}.{ABI_VERSION}.dylib")
        if not path.samefile(versioned):
            raise RuntimeError("macOS library links disagree on the host ABI")
        link_dir = path.parent
        loader_variable = "DYLD_LIBRARY_PATH"
    elif sys.platform.startswith("linux"):
        path = installed_file(prefix, f"lib{LIBRARY_NAME}.so")
        versioned = installed_file(prefix, f"lib{LIBRARY_NAME}.so.{ABI_VERSION}")
        if not path.samefile(versioned):
            raise RuntimeError("Linux library links disagree on the host ABI")
        link_dir = path.parent
        loader_variable = "LD_LIBRARY_PATH"
    else:
        parser.error(f"unsupported smoke-test platform: {sys.platform}")

    if args.mode == "card":
        from tiny_crypto import Crypto
        crypto = Crypto(path)
        check_tlv_readers(crypto, True, True)
        check_tlv_sequences(crypto, True, True, False)
        check_nexgen_validation(crypto, card_only=True)
        check_rsa_python(crypto, False, card=True)
        check_an10922(crypto, False)
        check_aamva(crypto, False)
        check_ccl_storage(crypto, False)
        check_twic_ccl(crypto, False)
        check_twic_uuid(crypto, True)
        check_x509_checks(crypto, True)
        check_x509_lists(crypto, True)
        check_piv_proofs(crypto, False)
        check_path_workspace(crypto, True, False)
        check_prepared_crl(crypto, True, False)
        check_x509_crl(crypto, True)
        check_x509_ocsp(crypto, False)
        check_x509_trust_anchors(crypto, False)
        check_x509_extensions(crypto, True)
        check_x509_signature(crypto, True)
        check_apdu(crypto, False)
        check_twic_privacy(crypto, False)
        check_eac_cvc(crypto, False)
        check_piv_oids(crypto, True)
        check_piv_objects(crypto, False)
        check_piv_sm(crypto, False)
        check_drbg(crypto, False)
        check_gzip(crypto, False)
    else:
        enabled = args.mode != "disabled"
        check_ctypes(path, enabled)
        check_crypto_python(path, enabled, args.mode == "full")
        if args.vectors:
            from full_vectors import replay
            from tiny_crypto import Crypto
            replay(Crypto(path))
        check_osdp_python(path, args.mode == "full")
        check_tdea_python(path, args.mode == "full")
        check_scp03_python(path, enabled)
        check_python_buffers()
        check_scp11_python(path, enabled)
    check_external_clients(path, link_dir, args.mode, loader_variable, args.dotnet_output)
    print(f"Python, Rust, and .NET passed the {args.mode} installed ABI smoke test")


if __name__ == "__main__":
    main()
