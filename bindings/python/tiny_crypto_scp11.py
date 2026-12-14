# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Process GlobalPlatform SCP11 certificates, handshakes and protected messages.

Use Scp11 to parse the peer's advertised capabilities. Validate the peer
identity and public key under the intended trust policy before using them
for key agreement. Keep the exact command data until receipt verification.
"""

from __future__ import annotations

import ctypes as ffi
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from threading import Lock
from tiny_crypto import Digest, WorkBudget, _borrowed_fields, _field_span
from tiny_crypto_constants import Host, Native

from _tiny_crypto_session import (
    Status,
    Command, _SecureSession, _Span, _Workspace, _aligned_workspace, _bind_library, _buffer_view,
    _bytes, _check_layouts, _messaging_operations, _unsigned,
)


class Curve(IntEnum):
    """Curve of the authenticated static and ephemeral SCP11 keys."""

    P256 = 256
    P384 = 384
    P521 = 521
    BRAINPOOL_P256 = 1256
    BRAINPOOL_P384 = 1384
    BRAINPOOL_P512 = 1512


class Role(IntEnum):
    """Endpoint whose private inputs are supplied for session key derivation."""

    HOST = Native.SCP_ROLE_HOST
    CARD = Native.SCP_ROLE_CARD


class Variant(IntEnum):
    """Single SCP11 variant selected for an authentication exchange."""

    A = 0x11
    B = 0x12
    C = 0x13


class SupportedVariant(IntFlag):
    """Supported variant flags from the implementation OID. Combine flags with |."""

    A = Native.SCP11_SUPPORT_A
    B = Native.SCP11_SUPPORT_B
    C = Native.SCP11_SUPPORT_C


class Capability(IntFlag):
    """Implementation options advertised by a peer. Test individual flags with &."""

    PERSISTENT_OCE_KEY = Native.SCP11_PERSISTENT_OCE_KEY
    CERTIFICATE_CHAIN = Native.SCP11_CERTIFICATE_CHAIN
    BF20_A = Native.SCP11_BF20_A
    BF20_C = Native.SCP11_BF20_C
    GP_CERTIFICATES = Native.SCP11_GP_CERTIFICATES
    X509_CERTIFICATES = Native.SCP11_X509_CERTIFICATES


class CertificateFormat(IntEnum):
    """Select the GlobalPlatform or X.509 certificate encoding carried by the store."""

    GP = Native.SCP11_CERTIFICATE_GP
    X509 = Native.SCP11_CERTIFICATE_X509


class GpUsage(IntEnum):
    """Intended use of a GP certificate's public key during chain verification."""

    KEY_AGREEMENT = Native.SCP11_GP_KEY_AGREEMENT
    SIGNATURE_VERIFICATION = Native.SCP11_GP_SIGNATURE_VERIFICATION


class AidRule(IntEnum):
    """Operation for which to evaluate the authorized application identifier prefixes."""

    LEGACY_INSTALL = Native.SCP11_AID_LEGACY_INSTALL
    DELETE = Native.SCP11_AID_DELETE
    UPGRADE = Native.SCP11_AID_UPGRADE
    APPLICATION = Native.SCP11_AID_APPLICATION
    LOAD_FILE = Native.SCP11_AID_LOAD_FILE


class MemoryKind(IntEnum):
    """Choose the volatile or nonvolatile allocation limit for the cumulative grant."""

    VOLATILE = Native.SCP11_MEMORY_VOLATILE
    NONVOLATILE = Native.SCP11_MEMORY_NONVOLATILE


class StoreDataFormat(IntEnum):
    """Encoding to parse when checking a complete STORE DATA field against authorizations."""

    DGI = Native.SCP11_STORE_DATA_DGI
    TLV = Native.SCP11_STORE_DATA_TLV


@dataclass(frozen=True)
class Parameters:
    """SCP11 request parameters.

    Supply the session key length in bytes (16, 24 or 32) and a key version
    in the range 0 through 127. The optional identifiers are binary fields.
    """

    variant: Variant
    key_version: int
    """Version of the selected key, from 0 through 127."""
    key_usage: int
    key_length: int
    """Width in bytes of each derived AES key."""
    host_id: bytes = b""
    """Binary HostID included in the authentication command when supplied."""
    ca_klcc_id: bytes = b""

    def __post_init__(self):
        object.__setattr__(self, "variant", Variant(self.variant))
        _unsigned(self.key_version, 127)
        _unsigned(self.key_usage, 255)
        if self.key_length not in (16, 24, 32):
            raise ValueError("SCP11 key length must be 16, 24, or 32 bytes")
        _bytes(self.host_id)
        _bytes(self.ca_klcc_id)


class Scp11Error(RuntimeError):
    """A status reported by the native SCP11 implementation."""

    def __init__(self, operation, status):
        self.operation = operation
        self.status = status
        super().__init__(f"SCP11 {operation} failed with ABI status {status}")


def _check(operation, status):
    if status:
        raise Scp11Error(operation, status)


@dataclass(frozen=True)
class AuthenticationResponse:
    """Unverified response fields borrowing the exact response body."""

    sd_public: memoryview
    """Borrowed public point from the security domain's response."""
    receipt: memoryview
    """Check the receipt against the original command before opening a session."""


_TRANSCRIPT = (ffi.c_uint32, ffi.c_uint8, _Span)
_COUNT = ffi.POINTER(ffi.c_size_t)
_LAYOUT = (_COUNT, ffi.c_size_t)
_WORK = ffi.POINTER(ffi.c_uint32)
_TRANSCRIPT_SIGNATURES = {
    "derive_keys": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, _Span, _Span,
                                  _Span, _Span, _Span, _Workspace, _WORK)),
    "implementation_parse": (ffi.c_int32, (_Span, *_LAYOUT)),
    "certificate_store_parse": (ffi.c_int32, (_Span, ffi.c_size_t, *_LAYOUT)),
    "certificate_store_chain": (ffi.c_int32, (_Span, *_LAYOUT)),
    "gp_certificate_parse": (ffi.c_int32, (_Span, *_LAYOUT)),
    "x509_extension_parse": (ffi.c_int32, (_Span, ffi.c_uint8, _Span, *_LAYOUT)),
    "gp_certificate_verify_signature": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, _Span, _WORK)),
    "gp_store_authorize": (ffi.c_int32, (_Span, ffi.c_size_t, ffi.c_uint32, _Span, _Span,
                                        _Span, ffi.c_uint32, _WORK, *_LAYOUT)),
    "authorizations_parse": (ffi.c_int32, (_Span, _COUNT, ffi.c_size_t)),
    "authorizations_match_aid": (ffi.c_int32, (_Span, _Span, ffi.c_uint8, _Span)),
    "authorizations_check_privileges": (ffi.c_int32, (_Span, _Span)),
    "authorizations_check_memory": (ffi.c_int32, (_Span, ffi.c_uint8, ffi.POINTER(ffi.c_uint32))),
    "authorizations_store_data": (ffi.c_int32, (_Span, ffi.c_uint8, _Span)),
    "auth_response_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "auth_response": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, _Workspace, _COUNT)),
    "auth_response_parse": (ffi.c_int32, (ffi.c_uint32, _Span, _COUNT, _COUNT, _COUNT)),
    "shared_info": (ffi.c_int32, (*_TRANSCRIPT, _Span, _Span, _Workspace, _COUNT)),
    "x963_sha256": (ffi.c_int32, (_Span, _Span, _Workspace)),
    "receipt": (ffi.c_int32, (*_TRANSCRIPT, _Span, _Span, _Workspace)),
    "receipt_verify": (ffi.c_int32, (*_TRANSCRIPT, _Span, _Span)),
}


class Authorizations:
    """BF20 template checks. Authenticate the certificate before applying its rules."""

    def __init__(self, library, value: bytes):
        self._library = library
        row = (ffi.c_size_t * 4)()
        _check("parse BF20", library._transcript["authorizations_parse"](
            _Span.borrow(value), row, len(row)))
        self._templates(value, row)

    def _templates(self, value, row):
        registry, system = _borrowed_fields(value, row[:4])
        self._registry = _field_span(registry or b"")
        self._system = _field_span(system or b"")

    def check_aid(self, rule: AidRule, aid: bytes) -> None:
        """Require the selected prefix rule to cover the application identifier."""
        _check("AID", self._library._transcript["authorizations_match_aid"](
            self._registry, self._system, AidRule(rule), _Span.borrow(aid)))

    def check_privileges(self, requested: bytes) -> None:
        """Check the three-byte privilege field against the registry template."""
        _check("privileges", self._library._transcript["authorizations_check_privileges"](
            self._registry, _Span.borrow(requested)))

    def check_memory(self, kind: MemoryKind, effective_grant: int | None) -> None:
        """Pass the cumulative grant in bytes or None when no grant applies."""
        grant = None if effective_grant is None else ffi.c_uint32(_unsigned(effective_grant, 0xffffffff))
        _check("memory", self._library._transcript["authorizations_check_memory"](
            self._system, MemoryKind(kind), grant))

    def check_store_data(self, encoding: StoreDataFormat, data: bytes) -> None:
        """Check every item in a reassembled STORE DATA field."""
        _check("STORE DATA", self._library._transcript["authorizations_store_data"](
            self._system, StoreDataFormat(encoding), _Span.borrow(data)))


@dataclass(frozen=True)
class Implementation:
    """Advertised SCP11 variants, capability flags and messaging mode parsed from the OID."""

    variants: SupportedVariant
    """Test support using the individual SupportedVariant bits."""
    capabilities: Capability
    mode: int


@dataclass(frozen=True)
class AuthorizedGpPeer:
    """Key-agreement leaf. Apply deployment revocation policy before using it."""

    public_key: memoryview
    subject: memoryview
    serial: memoryview
    authorizations: memoryview | None


@dataclass(frozen=True)
class GpCertificate:
    """The signed bytes and fields borrow the original 7F21 certificate."""

    _library: Scp11
    encoded: bytes
    usage: GpUsage
    serial: memoryview
    issuer: memoryview
    subject: memoryview
    effective_date: memoryview | None
    expiration_date: memoryview
    authorizations: memoryview | None
    """Borrowed authorization data. Authenticate the chain before applying it."""
    public_key: memoryview
    key_parameter_reference: memoryview
    signature: memoryview
    signed_data: memoryview
    """Exact certificate body covered by the issuer signature."""

    def verify_signature(self, curve: Curve, digest: Digest, issuer: bytes, work: WorkBudget):
        """Check the signature with an independently trusted issuer point."""
        args = (_field_span(self.encoded), Curve(curve), Digest(digest), _field_span(issuer))
        if not isinstance(work, WorkBudget):
            raise TypeError("expected WorkBudget")
        with work._lock:
            _check("GP signature", self._library._transcript["gp_certificate_verify_signature"](
                *args, ffi.byref(work._counter)))


@dataclass(frozen=True)
class CertificateStore:
    """Borrowed BF21 framing. The leaf is the last certificate on the wire."""

    _library: Scp11
    encoded: bytes
    format: CertificateFormat
    count: int
    intermediates: memoryview
    leaf: memoryview
    """Borrowed leaf certificate. Parsing alone leaves the issuer unverified."""

    def chain(self) -> tuple[memoryview, ...]:
        """Return complete certificates in wire order, starting nearest the anchor."""
        entries = 1 + 2 * min(self.count, Host.VALIDATION_MAX_CANDIDATES)
        row = (ffi.c_size_t * entries)()
        _check("BF21 chain", self._library._transcript["certificate_store_chain"](
            _Span.borrow(self.encoded), row, entries))
        if row[0] != self.count:
            raise RuntimeError("inconsistent native certificate count")
        return tuple(_borrowed_fields(self.encoded, row, 1))

    def authorize_gp(self, curve: Curve, identifier: bytes, issuer: bytes,
                     expected_subject: bytes, today: int, work: WorkBudget) -> AuthorizedGpPeer:
        """Check the GP chain, provisioned anchor, expected subject and YYYYMMDD date."""
        row = (ffi.c_size_t * 8)()
        args = (_Span.borrow(self.encoded), self.count, Curve(curve), _field_span(identifier),
                _field_span(issuer), _field_span(expected_subject), _unsigned(today, 0xffffffff))
        if not isinstance(work, WorkBudget):
            raise TypeError("expected WorkBudget")
        with work._lock:
            _check("GP chain", self._library._transcript["gp_store_authorize"](
                *args, ffi.byref(work._counter), row, len(row)))
        return AuthorizedGpPeer(*_borrowed_fields(self.encoded, row))


class Transcript:
    """Stateless operations on the exact command body and key version from P1."""

    def __init__(self, library, curve, key_version, command):
        self._library = library
        self._curve = Curve(curve)
        self._key_version = _unsigned(key_version, 127)
        self._command = _bytes(command)

    def _inputs(self):
        return self._curve, self._key_version, _Span.borrow(self._command)

    def messaging(self, role: Role, material: bytearray, receipt: bytes, *, mode=8, authorize=None):
        """Return a Session from confirmed keys and a verified receipt.

        Use this only after authenticating the transcript. Close the session or
        use it as a context manager to release its native workspace.
        """
        if type(material) is not bytearray or len(material) not in (80, 120, 160):
            raise ValueError("expected five equal-width AES keys in a bytearray")
        if authorize is not None and not callable(authorize):
            raise TypeError("authorize must be a callable")
        keys = (ffi.c_uint8 * len(material)).from_buffer(material)
        session = Session(self._library, len(material) // 5)
        try:
            session._call("messaging_init", *self._inputs(), Role(role), _unsigned(mode, 16),
                          _Span(keys, len(keys)), _field_span(receipt), session._policy(authorize))
            return session
        except BaseException:
            session.close()
            raise

    def shared_info(self, *, sin_or_group=b"", sdin=b"") -> bytes:
        """Encode the KDF identifiers selected by the command's HostID and variant."""
        args = (*self._inputs(), _Span.borrow(sin_or_group), _Span.borrow(sdin))
        written = ffi.c_size_t()
        encode = self._library._transcript["shared_info"]
        _check("shared_info", encode(*args, _Workspace(), ffi.byref(written)))
        output = ffi.create_string_buffer(written.value)
        _check("shared_info", encode(*args, _buffer_view(output), ffi.byref(written)))
        return output[:written.value]

    def receipt(self, receipt_key: bytes, sd_public: bytes) -> bytes:
        """Compute the complete 16-byte receipt for a card point."""
        output = ffi.create_string_buffer(16)
        _check("receipt", self._library._transcript["receipt"](
            *self._inputs(), _Span.borrow(receipt_key), _Span.borrow(sd_public), _buffer_view(output)))
        return output.raw

    def verify_receipt(self, receipt_key: bytes, response: bytes) -> bool:
        """Return false for an invalid transcript or mismatched receipt."""
        status = self._library._transcript["receipt_verify"](
            *self._inputs(), _Span.borrow(receipt_key), _Span.borrow(response))
        if status == Status.INVALID:
            return False
        _check("receipt_verify", status)
        return True


_Authorize = ffi.CFUNCTYPE(
    ffi.c_int32, ffi.c_void_p, ffi.c_uint8, ffi.c_uint8, ffi.c_uint8, ffi.c_uint8,
    ffi.c_void_p, ffi.c_size_t,
)


class _Policy(ffi.Structure):
    _fields_ = [("authorize", _Authorize), ("context", ffi.c_void_p)]


class _AuthCommandRequest(ffi.Structure):
    _fields_ = [
        ("curve", ffi.c_uint32), ("variant", ffi.c_uint32), ("key_version", ffi.c_uint8),
        ("key_usage", ffi.c_uint8), ("key_length", ffi.c_uint8), ("host_id", _Span),
        ("ca_klcc_id", _Span), ("ephemeral_public", _Span),
    ]


class _Configuration(ffi.Structure):
    _fields_ = [
        ("curve", ffi.c_uint32), ("mode", ffi.c_uint32), ("work_units", ffi.c_uint32),
        ("key_version", ffi.c_uint8), ("sin_or_group", _Span), ("sdin", _Span),
    ]


class _HostRequest(ffi.Structure):
    _fields_ = [
        ("status_word", ffi.c_uint16), ("command", _Span), ("response", _Span),
        ("trusted_card", _Span), ("static_private", _Span), ("ephemeral_private", _Span),
    ]


class _CardRequest(ffi.Structure):
    _fields_ = [
        ("command", _Span), ("trusted_host", _Span), ("static_private", _Span),
        ("ephemeral_private", _Span), ("card_public", _Span),
    ]


class Scp11:
    """Load one installed host library for SCP11 authentication and messaging."""

    def __init__(self, library_path):
        bind = _bind_library(library_path)
        size, identifier, status = ffi.c_size_t, ffi.c_uint32, ffi.c_int32
        workspace, count = ffi.POINTER(_Workspace), ffi.POINTER(size)
        layouts = (_AuthCommandRequest, _Configuration, _HostRequest, _CardRequest, _Policy)
        _check_layouts(bind, enumerate(layouts, start=2))
        self._size = bind("scp11_session_size", size, size)
        self._alignment = bind("scp11_session_alignment", size, size)
        self._ec_size = bind("scp11_ec_workspace_size", size, identifier)
        self._ec_alignment = bind("scp11_ec_workspace_alignment", size, identifier)
        self._measure = bind(
            "scp11_handshake_requirements", status, ffi.POINTER(_Configuration),
            ffi.POINTER(_Span), count, count, count,
        )
        self._encode = bind(
            "scp11_auth_command", status, ffi.POINTER(_AuthCommandRequest), workspace, count,
        )
        self._transcript = {name: bind("scp11_" + name, result, *args)
                            for name, (result, args) in _TRANSCRIPT_SIGNATURES.items()}
        self._operations = _messaging_operations(bind, "scp11")
        self._operations.update(
            session_clear=bind("scp11_session_clear", status, workspace),
            messaging_init=bind("scp11_messaging_init", status, workspace, *_TRANSCRIPT,
                                identifier, identifier, _Span, _Span, ffi.POINTER(_Policy)),
            session_abort=bind("scp11_session_abort", status, workspace),
            host_confirm=bind(
                "scp11_host_confirm", status, workspace, workspace, ffi.POINTER(_Configuration),
                ffi.POINTER(_HostRequest), workspace,
            ),
            card_reply=bind(
                "scp11_card_reply", status, workspace, workspace, ffi.POINTER(_Configuration),
                ffi.POINTER(_CardRequest), ffi.POINTER(_Policy), workspace, workspace, count,
            ),
        )

    def parse_implementation(self, option: bytes) -> Implementation:
        """Parse only the implementation option octets from the SCP11 OID."""
        row = (ffi.c_size_t * 3)()
        _check("implementation", self._transcript["implementation_parse"](
            _Span.borrow(option), row, len(row)))
        return Implementation(SupportedVariant(row[0]), Capability(row[1]), row[2])

    def parse_certificate_store(self, encoded: bytes, max_certificates: int) -> CertificateStore:
        """Read one BF21 field without the APDU status."""
        row = (ffi.c_size_t * 6)()
        _check("BF21", self._transcript["certificate_store_parse"](
            _Span.borrow(encoded), _unsigned(max_certificates, ffi.c_size_t(-1).value), row, len(row)))
        return CertificateStore(self, encoded, CertificateFormat(row[4]), row[5],
                                *_borrowed_fields(encoded, row[:4]))

    def parse_gp_certificate(self, encoded: bytes) -> GpCertificate:
        """Read an unverified GP certificate and preserve its signed encoding."""
        row = (ffi.c_size_t * 21)()
        _check("GP certificate", self._transcript["gp_certificate_parse"](
            _field_span(encoded), row, len(row)))
        return GpCertificate(self, encoded, GpUsage(row[20]), *_borrowed_fields(encoded, row))

    def parse_x509_extension(self, oid: bytes, critical: bool, value: bytes) -> Authorizations | memoryview:
        """Decode OID and extnValue contents before applying X.509 path policy."""
        if not isinstance(critical, bool):
            raise TypeError("expected bool for critical")
        row = (ffi.c_size_t * 7)()
        _check("X.509 extension", self._transcript["x509_extension_parse"](
            _field_span(oid), critical, _field_span(value), row, len(row)))
        if row[6] == Native.SCP11_X509_SUBJECT_ID:
            return next(_borrowed_fields(value, row, 4))
        if row[6] != Native.SCP11_X509_AUTHORIZATION:
            raise RuntimeError("invalid native extension kind")
        rules = Authorizations.__new__(Authorizations)
        rules._library = self
        rules._templates(value, row)
        return rules

    def parse_authorizations(self, value: bytes) -> Authorizations:
        """Decode BF20 contents, excluding the outer tag and length."""
        return Authorizations(self, value)

    def transcript(self, curve, key_version, command: bytes) -> Transcript:
        """Retain the exact sent command. The native operation parses it on use."""
        return Transcript(self, curve, key_version, command)

    def encode_response(self, curve, sd_public: bytes, receipt: bytes) -> bytes:
        """Encode response data without the APDU status word."""
        curve = Curve(curve)
        size = self._transcript["auth_response_size"](curve)
        if not size:
            raise Scp11Error("auth_response_size", Status.UNSUPPORTED)
        output = ffi.create_string_buffer(size)
        written = ffi.c_size_t()
        _check("auth_response", self._transcript["auth_response"](
            curve, _Span.borrow(sd_public), _Span.borrow(receipt), _buffer_view(output),
            ffi.byref(written)))
        return output[:written.value]

    def parse_response(self, curve, response: bytes) -> AuthenticationResponse:
        """Borrow unverified fields from a complete response body without status bytes."""
        start, length, receipt = (ffi.c_size_t() for _ in range(3))
        _check("auth_response_parse", self._transcript["auth_response_parse"](
            Curve(curve), _Span.borrow(response), ffi.byref(start), ffi.byref(length),
            ffi.byref(receipt)))
        wire = memoryview(response)
        return AuthenticationResponse(wire[start.value:start.value + length.value],
                                      wire[receipt.value:])

    def x963_sha256_into(self, shared_secret: bytes, shared_info: bytes, output: bytearray):
        """Fill caller-owned key material. Clear the destination after use."""
        if type(output) is not bytearray:
            raise TypeError("expected a bytearray destination")
        destination = (ffi.c_uint8 * len(output)).from_buffer(output)
        _check("x963_sha256", self._transcript["x963_sha256"](
            _Span.borrow(shared_secret), _Span.borrow(shared_info), _buffer_view(destination)))

    def derive_keys_into(self, curve: Curve, variant: Variant, role: Role, shared_info: bytes,
                         output: bytearray, work: WorkBudget, *, static_private=b"",
                         ephemeral_private=b"", peer_static=b"", peer_ephemeral=b""):
        """Write five equal-width AES keys into the caller's bytearray.

        The order is receipt, ENC, MAC, RMAC and DEK. Match the private keys and
        peer public points to the chosen role and variant. Work is charged to the
        shared budget. Clear output when the keys are no longer needed.
        """
        if type(output) is not bytearray or not isinstance(work, WorkBudget):
            raise TypeError("expected a bytearray destination and WorkBudget")
        destination = (ffi.c_uint8 * len(output)).from_buffer(output)
        args = (Curve(curve), Variant(variant), Role(role), _Span.borrow(static_private),
                _Span.borrow(ephemeral_private), _Span.borrow(peer_static),
                _Span.borrow(peer_ephemeral), _Span.borrow(shared_info), _buffer_view(destination))
        with work._lock:
            _check("derive_keys", self._transcript["derive_keys"](*args, ffi.byref(work._counter)))

    def _handshake_requirements(self, configuration, command):
        key, scratch, reply = (ffi.c_size_t() for _ in range(3))
        status = self._measure(
            ffi.byref(configuration), ffi.byref(command), ffi.byref(key),
            ffi.byref(scratch), ffi.byref(reply),
        )
        if status:
            raise Scp11Error("handshake_requirements", status)
        return key.value, scratch.value, reply.value

    def _workspaces(self, curve, scratch_bytes):
        size, alignment = self._ec_size(curve), self._ec_alignment(curve)
        if not size or not alignment:
            raise Scp11Error("ec_workspace", Status.UNSUPPORTED)
        owner, ec = _aligned_workspace(size, alignment)
        scratch = ffi.create_string_buffer(scratch_bytes)
        return owner, ec, scratch

    def prepare_host(self, curve, parameters, ephemeral_point):
        """Return a HostHandshake for the supplied ephemeral public point.

        Transmit its command_data unchanged. Retain the matching ephemeral private
        key for confirm() and use this handshake for only one response.
        """
        curve = Curve(curve)
        written = ffi.c_size_t()
        request = _AuthCommandRequest(
            curve, parameters.variant, parameters.key_version, parameters.key_usage,
            parameters.key_length, _Span.borrow(parameters.host_id),
            _Span.borrow(parameters.ca_klcc_id), _Span.borrow(ephemeral_point),
        )
        status = self._encode(ffi.byref(request), None, ffi.byref(written))
        if status:
            raise Scp11Error("auth_command", status)
        output = ffi.create_string_buffer(written.value)
        status = self._encode(
            ffi.byref(request), ffi.byref(_buffer_view(output)), ffi.byref(written),
        )
        if status:
            raise Scp11Error("auth_command", status)
        return HostHandshake(self, curve, parameters, bytes(output[:written.value]))

    def card_reply(self, curve, key_version, command_data, *, trusted_host, static_private,
                   ephemeral_private, public_point, authorize=None, mode=8,
                   sin_or_group=b"", sdin=b"", work_units=0xffffffff):
        """Return a provisional session and its reply body to send with status 9000.

        Supply the authorized host point for SCP11a/c and empty bytes for SCP11b.
        SCP11c requires an authorization callback. It receives each verified
        Command and returns True to accept it.
        """
        curve = Curve(curve)
        configuration = _Configuration(
            curve, _unsigned(mode, 16), _unsigned(work_units, 0xffffffff),
            _unsigned(key_version, 127), _Span.borrow(sin_or_group), _Span.borrow(sdin),
        )
        request = _CardRequest(
            *map(_Span.borrow, (command_data, trusted_host, static_private, ephemeral_private,
                               public_point)),
        )
        if authorize is not None and not callable(authorize):
            raise TypeError("authorize must be a callable")
        width, scratch_bytes, reply_bytes = self._handshake_requirements(
            configuration, request.command,
        )
        owner, ec, scratch = self._workspaces(curve, scratch_bytes)
        session = Session(self, width)
        output = ffi.create_string_buffer(reply_bytes)
        written = ffi.c_size_t()
        try:
            policy = session._policy(authorize)
            session._call(
                "card_reply", ffi.byref(ec), ffi.byref(configuration), ffi.byref(request), policy,
                ffi.byref(_buffer_view(scratch)), ffi.byref(_buffer_view(output)),
                ffi.byref(written),
            )
        except BaseException:
            session.close()
            raise
        return session, bytes(output[:written.value])


class HostHandshake:
    """One prepared SCP11 command. Confirm it once after the card responds."""

    def __init__(self, library, curve, parameters, command):
        self._library, self._curve, self._parameters = library, curve, parameters
        self._command = command
        self._used = False
        self._lock = Lock()

    @property
    def command_data(self):
        """Return the exact command data bytes to transmit. Keep the response status separate."""
        return self._command

    def confirm(self, response, status_word, *, trusted_card, static_private, ephemeral_private,
                mode=8, sin_or_group=b"", sdin=b"", work_units=0xffffffff):
        """Verify the card receipt and return an open Session.

        Supply the response data and integer status word separately. trusted_card
        is the previously authorized card public point. This consumes the handshake
        even on failure. A second call raises RuntimeError.
        """
        with self._lock:
            if self._used:
                raise RuntimeError("SCP11 host handshake was already used")
            self._used = True
        configuration = _Configuration(
            self._curve, _unsigned(mode, 16), _unsigned(work_units, 0xffffffff),
            self._parameters.key_version, _Span.borrow(sin_or_group), _Span.borrow(sdin),
        )
        request = _HostRequest(
            _unsigned(status_word, 65535),
            *map(_Span.borrow, (self._command, response, trusted_card, static_private,
                               ephemeral_private)),
        )
        width, scratch_bytes, _ = self._library._handshake_requirements(
            configuration, request.command,
        )
        owner, ec, scratch = self._library._workspaces(self._curve, scratch_bytes)
        session = Session(self._library, width)
        try:
            session._call(
                "host_confirm", ffi.byref(ec), ffi.byref(configuration), ffi.byref(request),
                ffi.byref(_buffer_view(scratch)),
            )
        except BaseException:
            session.close()
            raise
        return session


class Session(_SecureSession):
    """An SCP11 session. Use a with block to wipe its aligned storage on exit."""

    _protocol = "SCP11"
    _error = Scp11Error

    def __init__(self, library, key_length):
        self._open(library, key_length)

    def _policy(self, authorize):
        if authorize is None:
            return None

        @_Authorize
        def callback(_context, cla, instruction, p1, p2, data, length):
            try:
                command = Command(cla, instruction, p1, p2, ffi.string_at(data, length))
                return Status.OK if authorize(command) is True else Status.INVALID
            except BaseException as error:
                self._callback_error = error
                return Status.INVALID

        descriptor = _Policy(callback, None)
        self._keepalive = (callback, descriptor)
        return ffi.byref(descriptor)
