# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Manage OSDP Secure Channel handshakes and message protection.

Create Osdp with the path to a trusted ABI 3 library. The application
constructs frame headers, checks transport framing and exchanges messages.
Use a separate controller or peripheral context for each connection.
"""
import ctypes as ffi
from contextlib import contextmanager
from enum import IntEnum

from _tiny_crypto_session import (
    _NativeSession, _Span, _Workspace, _bind_library, _buffer_view,
    _output_bytes, _temporary_output, _unsigned,
)


class KeySource(IntEnum):
    """Select the key explicitly. Installation mode takes an empty key."""

    PROVISIONED = 1
    """Use the configured secure channel base key."""
    INSTALLATION = 2
    """Select the installation key explicitly and pass an empty key argument."""


class OsdpError(RuntimeError):
    """OSDP operation failure. Inspect operation and status for the native result."""

    def __init__(self, operation, status):
        self.operation = operation
        self.status = status
        super().__init__(f"OSDP {operation} failed with ABI status {status}")


_Session = ffi.POINTER(_Workspace)
_Size = ffi.c_size_t
_Count = ffi.POINTER(_Size)
_Status = ffi.c_int32
_SIGNATURES = {
    "session_size": (_Size, ()),
    "session_alignment": (_Size, ()),
    "ciphertext_size": (_Status, (_Size, _Count)),
    "clear": (_Status, (_Session,)),
    "uses_installation_key": (_Status, (_Session, ffi.POINTER(ffi.c_uint8))),
    "acu_start": (_Status, (_Session, ffi.c_uint32, _Span, _Span)),
    "pd_start": (_Status, (_Session, ffi.c_uint32, _Span, _Span, _Span, _Workspace)),
    "acu_verify": (_Status, (_Session, _Span, _Span, _Workspace)),
    "pd_complete": (_Status, (_Session, _Span, _Workspace)),
    "acu_complete": (_Status, (_Session, _Span)),
    "seal": (_Status, (_Session, _Span, _Span, _Workspace, _Workspace)),
    "open": (_Status, (_Session, _Span, _Span, _Span, _Workspace, _Count)),
}


class Osdp:
    """Load one trusted ABI 3 library. The application owns framing and transport."""

    def __init__(self, path):
        bind = _bind_library(path)
        self._operations = {name: bind(f"osdp_sc_{name}", result, *args)
                            for name, (result, args) in _SIGNATURES.items()}
        self._size = self._operations.pop("session_size")
        self._alignment = self._operations.pop("session_alignment")
        self._operations["session_clear"] = self._operations.pop("clear")

    def ciphertext_size(self, length: int) -> int:
        """Return the padded ciphertext length in bytes for prefix construction."""
        length = _unsigned(length, _Size(-1).value)
        result = _Size()
        status = self._operations["ciphertext_size"](length, ffi.byref(result))
        if status:
            raise OsdpError("ciphertext_size", status)
        return result.value

    def start_controller(self, source: KeySource, key: bytes, controller_random: bytes):
        """Return a Controller using a fresh eight-byte controller_random.

        Send that same value to the peripheral. Call verify_peripheral() on its
        reply and complete() on the initial response MAC before sending commands.
        """
        return Controller(self, source, key, controller_random)

    def start_peripheral(self, source: KeySource, key: bytes, controller_random: bytes,
                         peripheral_random: bytes):
        """Return a Peripheral using the received challenge and a fresh eight-byte nonce.

        Send peripheral_random and the new session's proof to the controller.
        Call complete() with its reply to produce the initial response MAC.
        """
        return Peripheral(self, source, key, controller_random, peripheral_random)


class _Channel(_NativeSession):
    _protocol = "OSDP"
    _error = OsdpError

    @contextmanager
    def _start(self, library, source, key, controller_random):
        if not isinstance(source, KeySource):
            raise TypeError("expected a KeySource")
        args = (source, _Span.borrow(key), _Span.borrow(controller_random))
        self._library = library
        self._open(library)
        try:
            yield args
        except BaseException:
            self.close()
            raise

    def _proof(self, operation, *args):
        with _temporary_output(16) as output:
            self._call(operation, *args, _buffer_view(output))
            return bytes(output)

    @property
    def uses_installation_key(self) -> bool:
        """True for an established session using the installation key."""
        active = ffi.c_uint8()
        self._call("uses_installation_key", ffi.byref(active))
        return bool(active.value)

    def seal(self, prefix: bytes, plaintext: bytes):
        """Return (ciphertext, tag) as bytes, with a detached four-byte tag.

        Construct the authenticated prefix with the padded length from
        ciphertext_size(). Transmit the same prefix with this ciphertext and tag.
        """
        prefix, data = _Span.borrow(prefix), _Span.borrow(plaintext)
        size = self._library.ciphertext_size(data.length)
        with _temporary_output(size) as encrypted, _temporary_output(4) as tag:
            self._call("seal", prefix, data, _buffer_view(encrypted), _buffer_view(tag))
            return bytes(encrypted), bytes(tag)

    def open(self, prefix: bytes, ciphertext: bytes, tag: bytes) -> bytes:
        """Return verified plaintext using the exact received prefix and four-byte tag.

        Authentication failure raises OsdpError and clears the session. Start
        a fresh handshake before sending or accepting more messages.
        """
        data = _Span.borrow(ciphertext)
        written = _Size()
        with _temporary_output(data.length) as output:
            self._call("open", _Span.borrow(prefix), data, _Span.borrow(tag),
                       _buffer_view(output), ffi.byref(written))
            return _output_bytes(output, written.value)


class Controller(_Channel):
    """Controller session. Use a with block to wipe the storage on exit."""

    def __init__(self, library, source, key, controller_random):
        with self._start(library, source, key, controller_random) as args:
            self._call("acu_start", *args)

    def verify_peripheral(self, peripheral_random: bytes, proof: bytes) -> bytes:
        """Verify the peripheral and return the controller proof."""
        return self._proof("acu_verify", _Span.borrow(peripheral_random), _Span.borrow(proof))

    def complete(self, initial_rmac: bytes):
        """Verify the initial response MAC before sending commands."""
        self._call("acu_complete", _Span.borrow(initial_rmac))


class Peripheral(_Channel):
    """Peripheral session. Send proof to the controller before calling complete."""

    def __init__(self, library, source, key, controller_random, peripheral_random):
        with self._start(library, source, key, controller_random) as args:
            self.proof = self._proof("pd_start", *args, _Span.borrow(peripheral_random))

    def complete(self, controller_proof: bytes) -> bytes:
        """Verify the controller proof and return the initial response MAC."""
        return self._proof("pd_complete", _Span.borrow(controller_proof))
