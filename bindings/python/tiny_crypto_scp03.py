# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run GlobalPlatform SCP03 through a trusted ABI 3 library.

Use Scp03.begin_host() or begin_card() for a stateful exchange. The
application transports each command and response. For protocols that
already maintain their own counters and chaining values, derive_keys()
provides individual cryptogram, MAC and encryption operations.
"""

import ctypes as ffi
from dataclasses import dataclass

from _tiny_crypto_session import (
    Command, Proof, Status, _NativeSession, _SecureSession, _temporary_output, _output_bytes,
    _Span, _Workspace, _bind_library, _buffer_view, _bytes, _check_layouts,
    _messaging_operations, _unsigned,
)


@dataclass(frozen=True)
class Configuration:
    """Provisioned SCP03 key pair and implementation option byte.

    Use separate encryption and MAC keys of equal length. Protect the
    configuration itself because its Python bytes survive session closure.
    """

    implementation: int
    """SCP03 implementation option selected for this exchange."""
    encryption: bytes
    """Static AES key used for session encryption key derivation."""
    mac: bytes
    """Static MAC key. Match the width of the encryption key."""

    def __post_init__(self):
        _unsigned(self.implementation, 255)
        if len(_bytes(self.encryption)) != len(_bytes(self.mac)):
            raise ValueError("SCP03 keys must have matching widths")


class _Configuration(ffi.Structure):
    _fields_ = [
        ("implementation", ffi.c_uint8), ("static_encryption", _Span), ("static_mac", _Span),
    ]


class _Challenges(ffi.Structure):
    _fields_ = [("host", _Span), ("card", _Span)]


class Scp03Error(RuntimeError):
    """A status returned by the native SCP03 implementation."""

    def __init__(self, operation, status):
        self.operation = operation
        self.status = status
        super().__init__(f"SCP03 {operation} failed with ABI status {status}")


def _key_signatures():
    w, size, word = ffi.POINTER(_Workspace), ffi.c_size_t, ffi.c_uint32
    status, count = ffi.c_int32, ffi.POINTER(size)
    return {
        "keys_size": (size, []),
        "keys_clear": (status, [w]),
        "derive_keys": (status, [w, ffi.POINTER(_Configuration), ffi.POINTER(_Challenges)]),
        "derive_card_challenge": (status, [_Span, _Span, _Span, _Workspace]),
        "cryptogram": (status, [w, word, _Workspace]),
        "verify_cryptogram": (status, [w, word, _Span]),
        "command_mac": (status, [w, _Span, _Span, _Span, _Workspace, _Workspace]),
        "response_mac": (status, [w, _Span, _Span, ffi.c_uint16, _Workspace]),
        "encrypt": (status, [w, word, word, _Span, _Workspace, count]),
        "decrypt": (status, [w, word, word, _Workspace, count]),
    }


class Scp03:
    """Load one installed host library for use by SCP03 sessions."""

    def __init__(self, library_path):
        bind = _bind_library(library_path)
        size, pointer = ffi.c_size_t, ffi.c_void_p
        status, byte, short = ffi.c_int32, ffi.c_uint8, ffi.c_uint16
        workspace, count = ffi.POINTER(_Workspace), ffi.POINTER(size)
        configuration, challenges = ffi.POINTER(_Configuration), ffi.POINTER(_Challenges)
        _check_layouts(bind, ((7, _Configuration), (8, _Challenges)))

        self._size = bind("scp03_session_size", size, size)
        self._alignment = bind("scp03_session_alignment", size, size)
        self._operations = {
            "implementation_check": bind("scp03_implementation_check", status, byte),
            "host_begin": bind(
                "scp03_host_begin", status, workspace, configuration, challenges, ffi.POINTER(_Span),
            ),
            "card_begin": bind(
                "scp03_card_begin", status, workspace, configuration, challenges, workspace, count,
            ),
            "session_clear": bind("scp03_session_clear", status, workspace),
            "session_abort": bind("scp03_session_abort", status, workspace),
            "begin_rmac": bind("scp03_session_begin_rmac", status, workspace, byte),
            "end_rmac": bind("scp03_session_end_rmac", status, workspace),
            "external_command": bind(
                "scp03_host_external_command", status, workspace, byte, byte, workspace, count,
            ),
            "external_accept": bind(
                "scp03_card_external_accept", status, workspace, byte, byte, byte, byte,
                pointer, size,
            ),
            "external_finish": bind("scp03_host_external_finish", status, workspace, short),
        }
        self._operations.update(_messaging_operations(bind, "scp03"))
        for name, (result, args) in _key_signatures().items():
            self._operations[name] = bind("scp03_" + name, result, *args)

    def derive_card_challenge(self, encryption: bytes, counter: bytes, aid: bytes, width: int) -> bytes:
        """Use the incremented three-byte sequence counter and the invoking application AID."""
        if width not in (8, 16):
            raise ValueError("expected an 8- or 16-byte challenge")
        with _temporary_output(width) as output:
            status = self._operations["derive_card_challenge"](
                _Span.borrow(encryption), _Span.borrow(counter), _Span.borrow(aid), _buffer_view(output))
            if status:
                raise Scp03Error("derive_card_challenge", status)
            return bytes(output)

    def derive_keys(self, configuration, host_challenge: bytes, card_challenge: bytes):
        """Return SessionKeys for one host and card challenge pair.

        This lower-level interface leaves command counters and MAC chaining
        values to the caller. Use a with block to clear derived keys on exit.
        """
        return SessionKeys(self, *self._inputs(configuration, host_challenge, card_challenge))

    def supports_implementation(self, implementation: int) -> bool:
        """Check the implementation byte against the enabled SCP03 modes."""
        return not self._operations["implementation_check"](_unsigned(implementation, 255))

    @staticmethod
    def _inputs(configuration, host, card):
        native = _Configuration(configuration.implementation, _Span.borrow(configuration.encryption),
                                _Span.borrow(configuration.mac))
        challenges = _Challenges(_Span.borrow(host), _Span.borrow(card))
        if len(host) != len(card) or len(host) not in (8, 16):
            raise ValueError("SCP03 challenges must have matching widths of 8 or 16 bytes")
        return native, challenges

    def begin_host(self, configuration, host_challenge, card_challenge, card_cryptogram):
        """Verify the card cryptogram from INITIALIZE UPDATE and return a Session.

        Take both challenges and the cryptogram from the same exchange. A failed
        native check raises Scp03Error. On success call external_authenticate()
        then pass the card's status to finish_external_authentication().
        """
        native, challenges = self._inputs(configuration, host_challenge, card_challenge)
        peer = _Span.borrow(card_cryptogram)
        return Session(self, "host_begin", native, challenges, ffi.byref(peer))

    def begin_card(self, configuration, host_challenge, card_challenge):
        """Return (session, cryptogram) for INITIALIZE UPDATE.

        Include the cryptogram in the response. Pass the following command to
        session.accept_external_authentication() before processing protected data.
        """
        configuration, challenges = self._inputs(configuration, host_challenge, card_challenge)
        output = ffi.create_string_buffer(challenges.card.length)
        written = ffi.c_size_t()
        session = Session(self, "card_begin", configuration, challenges,
                          ffi.byref(_buffer_view(output)), ffi.byref(written))
        return session, bytes(output[:written.value])


class SessionKeys(_NativeSession):
    """Low-level operations for callers that manage counters and MAC chaining."""

    _protocol = "SCP03"
    _error = Scp03Error
    _clear_operation = "keys_clear"

    def __init__(self, library, config, challenges):
        size = library._operations["keys_size"]()
        if not size:
            raise Scp03Error("keys_size", Status.UNSUPPORTED)
        self._width = challenges.host.length
        self._allocate(library._operations, size, 1)
        try:
            self._call("derive_keys", ffi.byref(config), ffi.byref(challenges))
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _sender(sender):
        if not isinstance(sender, Proof):
            raise TypeError("expected a Proof sender")
        return sender

    def cryptogram(self, sender: Proof) -> bytes:
        """Generate the sender's proof for the original challenge pair."""
        with _temporary_output(self._width) as output:
            self._call("cryptogram", self._sender(sender), _buffer_view(output))
            return bytes(output)

    def verify(self, sender: Proof, proof: bytes) -> bool:
        """Check the sender's cryptogram against the original challenge pair in constant time.

        Return False for a mismatch. A native operation error raises Scp03Error.
        """
        return self._call("verify_cryptogram", self._sender(sender), _Span.borrow(proof),
                          allow_invalid=True)

    def command_mac(self, chain: bytes, command: Command) -> tuple[bytes, bytes]:
        """Return the wire MAC and the full 16-byte chain for the next calculation."""
        header = bytes((command.cla, command.instruction, command.p1, command.p2))
        with _temporary_output(self._width) as mac, _temporary_output(16) as next_chain:
            self._call("command_mac", _Span.borrow(chain), _Span.borrow(header),
                       _Span.borrow(command.data), _buffer_view(mac), _buffer_view(next_chain))
            return bytes(mac), bytes(next_chain)

    def response_mac(self, chain: bytes, data: bytes, status_word: int) -> bytes:
        """Compute the response MAC including both status bytes."""
        with _temporary_output(self._width) as output:
            self._call("response_mac", _Span.borrow(chain), _Span.borrow(data),
                       _unsigned(status_word, 65535), _buffer_view(output))
            return bytes(output)

    def encrypt(self, sender: Proof, counter: int, data: bytes) -> bytes:
        """Encrypt one data field. Start the command counter at one."""
        source = _Span.borrow(data)
        written = ffi.c_size_t()
        with _temporary_output((len(data) // 16 + 1) * 16) as output:
            self._call("encrypt", self._sender(sender), _unsigned(counter, 0xffffffff), source,
                       _buffer_view(output), ffi.byref(written))
            return _output_bytes(output, written.value)

    def decrypt(self, sender: Proof, counter: int, data: bytes) -> bytes:
        """Decrypt a data field after verifying its MAC."""
        _bytes(data)
        written = ffi.c_size_t()
        with _temporary_output(len(data)) as output:
            output[:] = data
            self._call("decrypt", self._sender(sender), _unsigned(counter, 0xffffffff),
                       _buffer_view(output), ffi.byref(written))
            return _output_bytes(output, written.value)


class Session(_SecureSession):
    """An SCP03 session. Use a with block to wipe its storage on exit."""

    _protocol = "SCP03"
    _error = Scp03Error

    def __init__(self, library, operation, configuration, challenges, *args):
        self._challenge_length = challenges.host.length
        self._open(library, configuration.static_encryption.length)
        try:
            self._call(operation, ffi.byref(configuration), ffi.byref(challenges), *args)
        except BaseException:
            self.close()
            raise

    def external_authenticate(self, cla, security_level):
        """Return the host's EXTERNAL AUTHENTICATE Command for the requested security level.

        Send the command once and finish the host handshake with the response
        status word. Discard the session if the transport outcome is uncertain.
        """
        cla, security_level = _unsigned(cla, 255), _unsigned(security_level, 255)
        output = ffi.create_string_buffer(2 * self._challenge_length)
        written = ffi.c_size_t()
        self._call("external_command", cla, security_level, ffi.byref(_buffer_view(output)),
                   ffi.byref(written))
        return Command(cla, 0x82, security_level, 0, bytes(output[:written.value]))

    def accept_external_authentication(self, command):
        """Verify EXTERNAL AUTHENTICATE and activate the card session."""
        self._call("external_accept", command.cla, command.instruction, command.p1, command.p2,
                   command.data, len(command.data))

    def finish_external_authentication(self, status_word):
        """Activate the host session after the card's empty response."""
        self._call("external_finish", _unsigned(status_word, 65535))


    def begin_rmac(self, response_security):
        """Enable local response MAC (0x10) or response encryption and MAC (0x30)."""
        self._call("begin_rmac", _unsigned(response_security, 255))

    def end_rmac(self):
        """Restore the response security from EXTERNAL AUTHENTICATE."""
        self._call("end_rmac")
