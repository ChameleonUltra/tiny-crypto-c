# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared native storage and SCP messaging for the Python bindings."""

import ctypes as ffi
from contextlib import contextmanager
from dataclasses import dataclass
from enum import IntEnum
from os import fspath
from threading import RLock


ABI_VERSION = 3
"""Native ABI version checked before resolving protocol operations."""


class Proof(IntEnum):
    """The party that produced the cryptogram."""

    HOST = 1
    CARD = 2


class Status(IntEnum):
    """Native operation results from tiny_crypto/ffi.h, including OSDP session outcomes."""

    OK = 0
    ARGUMENT = 1
    LIMIT = 2
    """The operation could not complete within its resource allowance."""
    UNSUPPORTED = 3
    """The native build or selected profile lacks this operation."""
    INVALID = 4
    """An encoding or verification result failed the operation's checks."""
    ERROR = 5
    STATE = 6
    """The current session phase does not allow this operation."""
    AUTH = 7
    IO = 8
    END = 9
    MORE = 10
    """More input is needed to finish the current object."""
    IN_PROGRESS = 11
    """A resumable operation needs another step."""
    CANCELLED = 12
    CARD_STATUS = 13
    REFUSED = 14
    ENTROPY = 15
    REVOKED = 16
    """The applicable evidence reports a revoked certificate."""
    UNAVAILABLE = 17
    """Required evidence is unavailable for this decision."""
    STALE = 18
    """The selected publication is out of date."""
    CHECKSUM_MISMATCH = 19
    SINK_ERROR = 20
    SOURCE_ERROR = 21


def _unsigned(value, maximum):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= maximum:
        raise ValueError(f"expected an integer from 0 through {maximum}")
    return value


def _bytes(value):
    if not isinstance(value, bytes):
        raise TypeError("expected bytes")
    return value


@dataclass(frozen=True)
class Command:
    """APDU header and command data.

    Supply one byte each for cla, instruction, p1 and p2. Keep Le separate
    from data. The encoder or secure channel adds the length fields.
    """

    cla: int
    """Class byte. Keep the logical channel and messaging bits required by the session."""
    instruction: int
    """Instruction byte (INS), excluding the class and parameters."""
    p1: int
    p2: int
    data: bytes = b""
    """Command payload, excluding Lc and Le."""

    def __post_init__(self):
        for byte in (self.cla, self.instruction, self.p1, self.p2):
            _unsigned(byte, 255)
        _bytes(self.data)


class _Limits(ffi.Structure):
    _fields_ = [(field, ffi.c_size_t)
                for field in ("max_input", "max_value", "max_elements", "max_depth")]


class _Workspace(ffi.Structure):
    _fields_ = [("data", ffi.c_void_p), ("capacity", ffi.c_size_t)]


class _Span(ffi.Structure):
    # Reading a c_char_p field would scan binary command data for a terminator.
    _fields_ = [("data", ffi.POINTER(ffi.c_uint8)), ("length", ffi.c_size_t)]

    @classmethod
    def borrow(cls, data):
        data = _bytes(data)
        pointer = ffi.cast(ffi.c_char_p(data), ffi.POINTER(ffi.c_uint8))
        return cls(pointer, bytes.__len__(data))


_EntropyFill = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.POINTER(ffi.c_uint8), ffi.c_size_t)


class _Entropy(ffi.Structure):
    _fields_ = [("fill", _EntropyFill), ("context", ffi.c_void_p)]


class _CmsRequest(ffi.Structure):
    _fields_ = [("expected_type", _Span), ("signer", _Span),
                ("detached", ffi.POINTER(_Span)), ("detached_count", ffi.c_size_t),
                ("signer_index", ffi.c_size_t)] + [
        (name, ffi.c_uint32) for name in
        ("attribute_oids", "other_attributes")
    ]


class _Trust(ffi.Structure):
    _fields_ = [("anchors", ffi.POINTER(_Span)), ("anchor_count", ffi.c_size_t),
                ("candidates", ffi.POINTER(_Span)), ("candidate_count", ffi.c_size_t),
                ("crls", ffi.POINTER(_Span)), ("crl_count", ffi.c_size_t),
                ("purpose", _Span)] + [
        (name, ffi.c_uint32) for name in
        ("key_usage", "year", "month", "day", "hour", "minute", "second", "revocation", "compatibility")
    ]


class _CardCertificateRequest(ffi.Structure):
    _fields_ = [("card_guid", _Span), ("ocsp", _Span), ("max_responses", ffi.c_size_t),
                ("max_certificates", ffi.c_size_t), ("profile", ffi.c_uint32),
                ("key_reference", ffi.c_uint32), ("twic_reader_policy", ffi.c_uint32)]


class _ValidationReport(ffi.Structure):
    _fields_ = [("anchor_index", ffi.c_size_t), ("remaining", ffi.c_size_t),
                ("revocation_checked", ffi.c_uint32)]


def _buffer_view(buffer):
    return _Workspace(ffi.addressof(buffer), ffi.sizeof(buffer))


@contextmanager
def _temporary_output(capacity):
    output = (ffi.c_uint8 * capacity)()
    try:
        yield output
    finally:
        ffi.memset(output, 0, capacity)


def _output_bytes(output, length):
    if length > len(output):
        raise RuntimeError("native output length exceeds its buffer")
    return ffi.string_at(output, length)


def _aligned_workspace(size, alignment):
    storage = (ffi.c_uint8 * (size + alignment - 1))()
    address = ffi.addressof(storage)
    return storage, _Workspace(address + (-address % alignment), size)


def _bind_library(path):
    library = ffi.CDLL(fspath(path))

    def bind(name, result, *args):
        function = getattr(library, f"TC_FFI_{name}")
        function.restype = result
        function.argtypes = args
        return function

    version = bind("abi_version", ffi.c_uint32)
    if version() != ABI_VERSION:
        raise RuntimeError("incompatible tiny-crypto-c host ABI")
    _check_layouts(bind, ((1, _Span), (12, _Workspace), (13, _Limits), (14, _Trust),
                          (15, _ValidationReport), (16, _CardCertificateRequest), (17, _CmsRequest),
                          (18, _Entropy)))
    return bind


def _check_layouts(bind, records):
    size, identifier = ffi.c_size_t, ffi.c_uint32
    layout = bind("layout_matches", identifier, identifier, size, size, ffi.POINTER(size), size)
    for record, struct in records:
        offsets = (size * len(struct._fields_))(
            *(getattr(struct, field).offset for field, _ in struct._fields_)
        )
        if not layout(record, ffi.sizeof(struct), ffi.alignment(struct), offsets, len(offsets)):
            raise RuntimeError(f"incompatible {struct.__name__} layout")


def _messaging_operations(bind, prefix):
    size = ffi.c_size_t
    workspace, count = ffi.POINTER(_Workspace), ffi.POINTER(size)
    status, byte = ffi.c_int32, ffi.c_uint8
    payload = (ffi.c_void_p, size, ffi.POINTER(byte), size, count)
    operations = {
        "session_response_ne": bind(
            f"{prefix}_session_response_ne", status, workspace, ffi.c_uint32, ffi.POINTER(ffi.c_uint32),
        ),
        "message_capacity": bind(
            f"{prefix}_message_capacity", status, workspace, ffi.c_uint32,
            ffi.c_uint16, size, count,
        ),
    }
    for operation in ("command_protect", "command_unprotect"):
        operations[operation] = bind(
            f"{prefix}_{operation}", status, workspace, ffi.POINTER(byte), byte, byte, byte,
            *payload,
        )
    for operation in ("response_protect", "response_unprotect"):
        operations[operation] = bind(
            f"{prefix}_{operation}", status, workspace, ffi.c_uint16, *payload,
        )
    return operations


class _CallbackStreamGuard:
    """A visitor may wait for another thread. That thread must never wait on the visitor."""

    def __init__(self):
        # close() can call _call() while holding the guard. _require_available
        # separately rejects reentry from a callback on the owning thread.
        self._lock = RLock()

    def __enter__(self):
        if not self._lock.acquire(blocking=False):
            raise RuntimeError("stream is busy on another thread")
        return self

    def __exit__(self, *_):
        self._lock.release()


class _NativeSession:
    """Owns and wipes one aligned ABI session workspace."""

    _clear_operation = "session_clear"
    _callback_stream = False

    def _open(self, library, *dimensions):
        size = library._size(*dimensions)
        alignment = library._alignment(*dimensions)
        if not size or not alignment:
            raise self._error("session_init", Status.UNSUPPORTED)
        self._allocate(library._operations, size, alignment)

    def _allocate(self, operations, size, alignment):
        self._lock = _CallbackStreamGuard() if self._callback_stream else RLock()
        self._workspace = None
        self._operations = operations
        self._calling = False
        self._callback_error = None
        self._keepalive = ()
        self._storage, self._workspace = _aligned_workspace(size, alignment)

    def __reduce_ex__(self, protocol):
        raise TypeError("native workspaces cannot be copied or serialized")

    def _require_available(self):
        if self._workspace is None:
            raise RuntimeError(f"{self._protocol} session is closed")
        if self._calling:
            raise RuntimeError(f"cannot reenter a {self._protocol} session during a native call")

    def _call(self, operation, *args, allow_invalid=False):
        with self._lock:
            self._require_available()
            self._calling = True
            try:
                status = self._operations[operation](ffi.byref(self._workspace), *args)
            finally:
                self._calling = False
            error, self._callback_error = self._callback_error, None
            if allow_invalid and status == Status.INVALID:
                return False
            if status:
                raise self._error(operation, status) from error
            if allow_invalid:
                return True

    def __enter__(self):
        with self._lock:
            self._require_available()
        return self

    def __exit__(self, *_):
        self.close()

    def _release(self):
        ffi.memset(self._storage, 0, ffi.sizeof(self._storage))
        self._workspace = None
        self._storage = None
        self._keepalive = ()

    def close(self):
        """Clear the native workspace and release the session.

        A with block calls close() on exit, including on exceptions. Repeated
        calls are harmless. Python-owned copies remain the caller's responsibility.
        """
        with self._lock:
            if self._workspace is None:
                return
            self._require_available()
            try:
                self._call(self._clear_operation)
            finally:
                self._release()

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


class _SecureSession(_NativeSession):
    """Shared SCP command and response operations."""

    def abort(self):
        """Clear keys and mark the session unusable."""
        self._call("session_abort")

    def response_ne(self, clear_ne: int) -> int:
        """Size the protected short response after protecting a command.

        Check the clear limit separately after verifying the response.
        """
        result = ffi.c_uint32()
        self._call("session_response_ne", _unsigned(clear_ne, 256), ffi.byref(result))
        return result.value

    def _message_capacity(self, operation, status_word, length):
        actions = ("command_protect", "command_unprotect", "response_protect", "response_unprotect")
        required = ffi.c_size_t()
        self._call("message_capacity", actions.index(operation) + 1, status_word, length,
                   ffi.byref(required))
        return required.value

    def _command(self, operation, command):
        cla, written = ffi.c_uint8(command.cla), ffi.c_size_t()
        with self._lock:
            capacity = self._message_capacity(operation, 0, len(command.data))
            with _temporary_output(capacity) as output:
                self._call(
                    operation, ffi.byref(cla), command.instruction, command.p1, command.p2,
                    command.data, len(command.data), output, len(output), ffi.byref(written),
                )
                return Command(cla.value, command.instruction, command.p1, command.p2,
                               _output_bytes(output, written.value))

    def protect_command(self, command):
        """Return a protected Command and enter the pending-response state.

        Serialize the result once. If delivery becomes uncertain, abort the
        session rather than advancing its counters a second time.
        """
        if len(command.data) > 255:
            raise ValueError(f"{self._protocol} command data exceeds a short APDU")
        return self._command("command_protect", command)

    def unprotect_command(self, command):
        """Return the decoded Command for dispatch after checking its protection.

        Pass the received header and data together. The data must fit a short APDU.
        """
        if len(command.data) > 255:
            raise ValueError(f"{self._protocol} command data exceeds a short APDU")
        return self._command("command_unprotect", command)

    def _response(self, operation, status_word, data):
        status_word, data = _unsigned(status_word, 65535), _bytes(data)
        written = ffi.c_size_t()
        with self._lock:
            capacity = self._message_capacity(operation, status_word, len(data))
            with _temporary_output(capacity) as output:
                self._call(operation, status_word, data, len(data), output, len(output),
                           ffi.byref(written))
                return _output_bytes(output, written.value)

    def protect_response(self, status_word, data):
        """Return protected response bytes for the current command.

        Pass the integer status word separately. Append SW1 and SW2 to the returned
        data when constructing the response APDU.
        """
        return self._response("response_protect", status_word, data)

    def unprotect_response(self, status_word, data):
        """Check the response to the pending host command and return the clear bytes.

        Split SW1 and SW2 from the received data and pass them as one status_word.
        """
        return self._response("response_unprotect", status_word, data)
