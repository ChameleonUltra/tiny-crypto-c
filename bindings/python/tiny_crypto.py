# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Use Tiny-Crypto-Python with a separately installed ABI 3 native library.

Start with Crypto and the path to the trusted library. Algorithms are selected
when building that library. Check the appropriate size or capability method
before offering an operation to callers.

Pass bytes for encoded inputs and exclusive bytearray objects for destinations.
A memoryview into a message keeps the message alive. Copy a field with bytes()
if you need it after a context manager releases its native storage.
"""

import ctypes as ffi
import operator
import os
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from enum import IntEnum, IntFlag
from itertools import islice
from threading import Lock, get_ident
from typing import NamedTuple, Optional, Union

from tiny_crypto_constants import Host as _Host, Native as _Native
from _tiny_crypto_session import (
    Command as ApduCommand,
    Status,
    _CardCertificateRequest, _CmsRequest, _Entropy, _EntropyFill, _Limits, _Trust, _ValidationReport,
    _NativeSession, _Span, _Workspace, _aligned_workspace, _bind_library, _buffer_view,
    _bytes, _output_bytes, _temporary_output, _unsigned,
)


class ParseLimits(NamedTuple):
    """Bound input bytes, value bytes, elements, nesting depth and work per call.

    Choose limits from the largest message your application accepts.
    Work is measured in native operation units. Each call starts with
    the supplied allowance.
    """

    max_input: int
    """Maximum total input length in bytes."""
    max_value: int
    """Maximum length in bytes of a single encoded value."""
    max_elements: int
    """Upper bound on the number of elements inspected."""
    max_depth: int
    """Maximum nesting depth of constructed values."""
    work: int
    """Per-call allowance for the parser's native work counter."""

    def _native(self):
        values = [_unsigned(n, ffi.c_size_t(-1).value) for n in self]
        return _Limits(*values[:4]), ffi.c_size_t(values[4])


class TlvProfile(IntEnum):
    """Tag and length rules. Padding profiles add no padding when encoding."""

    DER = _Host.TLV_DER
    ISO7816 = _Host.TLV_ISO7816
    BER = _Host.TLV_BER
    ISO7816_PAD_ZERO = _Host.TLV_ISO7816_PAD_ZERO
    """Accept zero-byte padding when reading ISO 7816 data."""
    ISO7816_PAD_ZERO_FF = _Host.TLV_ISO7816_PAD_ZERO_FF
    """Accept 00 and FF padding when reading ISO 7816 data."""


class TlvTagClass(IntEnum):
    """Meaning of the tag's class bits. Interpret the tag number within this class."""

    UNIVERSAL = _Host.TLV_CLASS_UNIVERSAL
    APPLICATION = _Host.TLV_CLASS_APPLICATION
    CONTEXT_SPECIFIC = _Host.TLV_CLASS_CONTEXT_SPECIFIC
    PRIVATE = _Host.TLV_CLASS_PRIVATE


class TlvHeader(NamedTuple):
    """The tag borrows the input. Indefinite BER declares no value length."""

    tag: memoryview
    """Original tag octets, including any high-tag-number continuations."""
    number: int
    """Decoded numeric part of the tag, interpreted within tag_class."""
    tag_class: TlvTagClass
    constructed: bool
    indefinite: bool
    header_length: int
    """Length of the tag and length fields together, in bytes."""
    value_length: Optional[int]
    """Declared byte count or None for an indefinite BER length."""


class TlvElement(NamedTuple):
    """Views of one element. Only encoded includes the BER end marker."""

    header: TlvHeader
    encoded: memoryview
    """The complete element, including its tag, length and any end marker."""
    value: memoryview
    """Only the payload bytes, excluding any BER end-of-contents marker."""


class TlvEventKind(IntEnum):
    """BEGIN supplies the header, VALUE delivers a chunk, and CLOSE ends the element."""

    BEGIN = _Host.TLV_BEGIN
    VALUE = _Host.TLV_VALUE
    CLOSE = _Host.TLV_CLOSE


class TlvEvent(NamedTuple):
    """Offset in the whole message and zero-based depth. Only BEGIN has a header."""

    kind: TlvEventKind
    offset: int
    """Byte position in the entire input, including earlier chunks."""
    depth: int
    """Number of enclosing elements. Root elements have depth zero."""
    data: memoryview
    header: Optional[TlvHeader]
    """Available on BEGIN only."""


class DrbgMechanism(IntEnum):
    """Generator construction. HASH and HMAC take a digest. CTR takes an AES key size."""

    HASH = 1
    HMAC = 2
    CTR = 3


class Digest(IntEnum):
    """Digest selector. Check support for each operation. Reserve MD5 and SHA-1 for legacy uses."""

    SHA1 = 1
    SHA224 = 2
    SHA256 = 3
    """SHA-256 with a 32-byte digest."""
    SHA384 = 4
    """SHA-384 with a 48-byte digest."""
    SHA512 = 5
    """SHA-512 with a 64-byte digest."""
    MD5 = 6  # Legacy checksums only.


class Blake2Algorithm(IntEnum):
    """BLAKE2b permits up to 64 output bytes and BLAKE2s up to 32."""

    BLAKE2B = 7
    BLAKE2S = 8


def _digest_id(algorithm):
    if not isinstance(algorithm, Digest):
        raise TypeError("expected a Digest")
    return algorithm


class KeyWrap(IntEnum):
    """KW takes at least two 64-bit blocks. KWP accepts arbitrary nonempty key material."""

    KW = 1
    """RFC 3394 key wrap for multiples of eight bytes, with a minimum of 16 bytes."""
    KWP = 2
    """RFC 5649 padded key wrap for nonempty inputs."""


class An10922Algorithm(IntEnum):
    """Cipher shared by the master key and the diversified card key."""

    AES128 = 1
    TDEA_2KEY = 2
    TDEA_3KEY = 3


class HkdfOperation(IntEnum):
    """HKDF stage to query. DERIVE combines extraction and expansion."""

    EXTRACT = 1
    EXPAND = 2
    DERIVE = 3


class Aead(IntEnum):
    """Authenticated encryption mode agreed by both peers. EAX_PRIME is a separate profile."""

    GCM = 1
    CCM = 2
    EAX = 3
    EAX_PRIME = 4
    """EAX prime profile with a four-byte tag. Distinct from conventional EAX."""


class StreamCipherAlgorithm(IntEnum):
    """Select ChaCha20 or Salsa20/20. These streams supply confidentiality only."""

    CHACHA20 = 1
    SALSA20 = 2


class CipherMode(IntEnum):
    """Block operation, chaining mode and feedback width. CFB suffixes count bits."""

    AES_ECB = 1
    AES_CBC = 2
    AES_CTR = 3
    AES_OFB = 4
    AES_DYNAMIC_BLOCK = 5
    """Encrypt or decrypt a single block with the selected runtime key width."""
    AES_DYNAMIC_CBC = 6
    DES_ECB = 7
    DES_CBC = 8
    DES_CBC_INVERSE = 9
    """CBC with the underlying block operation reversed."""
    DES_CTR = 10
    DES_OFB = 11
    DES_CFB1 = 12
    """One-bit feedback. Pass bit_length for an incomplete final byte."""
    DES_CFB8 = 13
    DES_CFB64 = 14


class CipherDirection(IntEnum):
    """Select the operation on the message, including for modes that reuse one block primitive."""

    ENCRYPT = 1
    DECRYPT = 2


class KbkdfMode(IntEnum):
    """SP 800-108 iteration rule. Select the mode required by the consuming protocol."""

    COUNTER = 1
    FEEDBACK = 2
    PIPELINE = 3


class CounterLocation(IntEnum):
    """Position of the optional counter relative to the iteration value and fixed input."""

    NONE = 0
    BEFORE_ITERATION = 1
    AFTER_ITERATION = 2
    AFTER_FIXED = 3


class Mac(IntEnum):
    """MAC primitive and key family. Query generation and verification support separately."""

    HMAC_SHA1 = 1
    HMAC_SHA224 = 2
    HMAC_SHA256 = 3
    HMAC_SHA384 = 4
    HMAC_SHA512 = 5
    AES_CMAC = 6
    DES_CMAC = 7
    AES_DYNAMIC_CMAC = 8  # Stream generation and one-shot verification of full tags.


def _mac_id(algorithm):
    if not isinstance(algorithm, Mac):
        raise TypeError("expected a Mac")
    return algorithm


class MacOperation(IntEnum):
    """Select one-shot generation, one-shot verification or incremental processing."""

    GENERATE = 1
    VERIFY = 2
    STREAM = 3


class Iso9797Algorithm(IntEnum):
    """Choose CBC-MAC, retail MAC or its three-key extension as specified by the protocol."""

    ALG1 = 1
    ALG3 = 3
    ALG3_3KEY_EXTENSION = 0x103


class Iso9797Padding(IntEnum):
    """Block completion rule. PAD1 uses zero bits. PAD2 starts with a set bit."""

    NONE = 0
    PAD1 = 1
    PAD2 = 2


class Curve(IntEnum):
    """Named curve for point arithmetic, ECDSA or ECDH. Use ec_point_size() to size outputs."""

    P192 = 192
    P256 = 256
    P384 = 384
    P521 = 521
    BRAINPOOL_P256 = 1256
    BRAINPOOL_P384 = 1384
    BRAINPOOL_P512 = 1512


_BytesInput = Union[bytes, bytearray]


def _input_span(value: _BytesInput) -> _Span:
    if type(value) is bytearray:
        # Keep the buffer pinned for the native call without copying sensitive data.
        data = _destination(value, allow_empty=True)
        return _Span(data, ffi.sizeof(data))
    return _Span.borrow(value)


class EcPointOperation(IntEnum):
    """Select a point operation for Crypto.ec_point_work() before allocating a WorkBudget."""

    ADD = _Host.EC_POINT_ADD
    MULTIPLY = _Host.EC_POINT_MULTIPLY
    PUBLIC_KEY = _Host.EC_PUBLIC_KEY
    VALIDATE = _Host.EC_VALIDATE
    ECDH = _Host.EC_ECDH


class _WorkCounter:
    def __init__(self, remaining: int, counter):
        self._counter = counter(_unsigned(remaining, counter(-1).value))
        self._guard = Lock()
        self._owner = None

    @property
    @contextmanager
    def _lock(self):
        # Native callbacks must never wait on or spend their own in-flight budget.
        caller = get_ident()
        if self._owner == caller:
            raise RuntimeError("cannot reenter a work budget from its callback")
        with self._guard:
            self._owner = caller
            try:
                yield
            finally:
                self._owner = None

    @property
    def remaining(self) -> int:
        """Read the remaining work after the current native operation returns."""
        with self._lock:
            return self._counter.value


class WorkBudget(_WorkCounter):
    """Share a 32-bit work allowance across operations.

    Read remaining after the call returns. A callback must not inspect or reuse
    the same in-flight budget. Reentry raises RuntimeError.
    """

    def __init__(self, remaining: int):
        super().__init__(remaining, ffi.c_uint32)


class GzipBudget(_WorkCounter):
    """Remaining size_t allowance shared across GZIP members and calls."""

    def __init__(self, remaining: int):
        super().__init__(remaining, ffi.c_size_t)


GZIP_CODE_BITS = 15
"""Maximum DEFLATE Huffman code length in bits."""
GZIP_LITERAL_CODES = 288
"""Number of slots for DEFLATE literal and length symbols."""
GZIP_DISTANCE_CODES = 32
"""Number of slots for DEFLATE distance symbols."""


_INPUT = (ffi.c_void_p, ffi.c_size_t)
_RSA_OPTIONS = (ffi.c_uint32, ffi.POINTER(_Span), ffi.c_size_t, ffi.c_uint32, ffi.c_uint32,
                ffi.c_uint32, _Span, ffi.c_uint32)
_TLV_INPUT = (ffi.c_uint32, *_INPUT)
_KDF_INPUT = (ffi.c_uint32, *_INPUT, *_INPUT)
_KDF_PARTS = (ffi.c_uint32, *_INPUT, ffi.POINTER(_Span), ffi.c_size_t)
KDF_MAX_PARTS = _Host.KDF_MAX_PARTS
"""Maximum number of ordered fragments accepted by the KDF parts methods."""
_MAC_INPUT = (ffi.c_uint32, ffi.c_uint32, *_INPUT, *_INPUT)
_KMAC_INPUT = (ffi.c_uint32, *_INPUT, *_INPUT, *_INPUT)
_ISO9797_INPUT = (ffi.c_uint32, *_MAC_INPUT)
_KMAC_MAX_BYTES = min(sys.maxsize, ((1 << 64) - 1) // 8)
_AEAD_INPUT = (*_MAC_INPUT, *_INPUT, *_INPUT)
_PARSE_LIMITS = (_Limits, ffi.POINTER(ffi.c_size_t))
_PARSE_LAYOUT = (ffi.POINTER(ffi.c_size_t), ffi.c_size_t)
_TLV_READ = (ffi.c_uint32, _Span, _Limits, *_PARSE_LAYOUT)
_AAMVA_LOOKUP = (ffi.c_int32, (_Span, _Span, ffi.POINTER(ffi.c_size_t), ffi.POINTER(ffi.c_size_t)))
_BOUNDED_LAYOUT = (_Span, _Limits, *_PARSE_LAYOUT)
_X509_CRL_LAYOUT = (_Span, *_PARSE_LIMITS, *_PARSE_LAYOUT)
_PIV_CATALOG = (ffi.c_uint32, ffi.c_uint32)
_PIV_CONTAINER = (_Span, ffi.c_uint32, *_PARSE_LAYOUT)
_CVC_CHAIN = (_Span, _Span, _Span, _Span, ffi.c_uint32)
_CVC_LAYOUT = ffi.c_size_t * 22
_DER_LAYOUT_ENTRIES = 17
_CMS_INPUT = (*_INPUT, ffi.c_uint32, *_PARSE_LIMITS, *_PARSE_LAYOUT)
_CMS_SIGNED_DATA_ENTRIES = 14
_CMS_SIGNER_ENTRIES = 24
_CMS_ATTRIBUTE_ENTRIES = 24
_CMS_MAX_DIGEST = 64
_SIV_INPUT = (*_INPUT, ffi.POINTER(_Span), ffi.c_size_t, *_INPUT)
_SIV_TAG_LENGTH = 16
_SIV_MAX_AD = 126
_OUTPUT = (ffi.POINTER(ffi.c_uint8), ffi.c_size_t)
_CIPHER = (ffi.c_uint32, ffi.c_uint32)
_WRAP = (ffi.c_uint32, *_INPUT, *_INPUT, *_OUTPUT)


def _stream_signatures(prefix, *init_args):
    workspace = ffi.POINTER(_Workspace)
    return {
        f"{prefix}_size": (ffi.c_size_t, (ffi.c_uint32,)),
        f"{prefix}_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
        f"{prefix}_init": (ffi.c_int32, (ffi.c_uint32, *init_args, workspace)),
        f"{prefix}_update": (ffi.c_int32, (workspace, *_INPUT)),
        f"{prefix}_final": (ffi.c_int32, (workspace, *_OUTPUT)),
        f"{prefix}_clear": (ffi.c_int32, (workspace,)),
    }


_DRBG_ARGS = (ffi.POINTER(_Workspace), ffi.POINTER(_Entropy))
_STORE = ffi.POINTER(_Workspace)
_TIME_FIELDS = ffi.POINTER(ffi.c_uint32)
_X509_ROWS = (_Span, _Limits, _STORE, *_PARSE_LAYOUT)
_SIZE_OUT = ffi.POINTER(ffi.c_size_t)
_TlvVisit = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.c_uint32, ffi.c_size_t, ffi.c_size_t,
                          ffi.POINTER(ffi.c_uint8), ffi.c_size_t, ffi.POINTER(ffi.c_size_t))
_CclVisit = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.POINTER(ffi.c_uint8))
_PivTransmit = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.POINTER(ffi.c_uint8), ffi.c_size_t,
                             ffi.POINTER(ffi.c_uint8), ffi.c_size_t, _SIZE_OUT)
_CrlReadAt = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.c_uint64,
                           ffi.POINTER(ffi.c_uint8), ffi.c_size_t)
_CRL_PREPARE = (ffi.POINTER(_Span), ffi.c_size_t, _Limits, ffi.c_uint64, ffi.c_uint64,
                ffi.c_uint64, _SIZE_OUT)
_CclSource = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.c_size_t, ffi.POINTER(ffi.c_uint8))
_U64_OUT = ffi.POINTER(ffi.c_uint64)
_SIGNATURES = {
    "piv_link_size": (ffi.c_size_t, ()),
    "piv_link_alignment": (ffi.c_size_t, ()),
    "piv_link_init": (ffi.c_int32, (_STORE, _PivTransmit, ffi.c_void_p, ffi.c_uint32, ffi.c_uint32,
                                  ffi.c_uint32, ffi.c_size_t, ffi.c_size_t, ffi.c_size_t, ffi.c_uint32)),
    "piv_link_clear": (ffi.c_int32, (_STORE,)),
    "piv_link_info": (ffi.c_int32, (_STORE, _SIZE_OUT, ffi.c_size_t)),
    "piv_select": (ffi.c_int32, (_STORE, ffi.c_uint32, ffi.c_uint32, _Workspace, _SIZE_OUT, ffi.c_size_t)),
    "piv_get_data": (ffi.c_int32, (_STORE, _Span, _Workspace, _SIZE_OUT)),
    "piv_reference": (ffi.c_int32, (_STORE, ffi.c_uint32, ffi.c_uint32, _Span, ffi.c_uint32,
                                  _SIZE_OUT, ffi.c_size_t)),
    "piv_sm_workspace_size": (ffi.c_size_t, ()),
    "piv_sm_workspace_alignment": (ffi.c_size_t, ()),
    "piv_sm_get_state": (ffi.c_int32, (_STORE, ffi.POINTER(ffi.c_uint32))),
    "piv_sm_key_request": (ffi.c_int32, (_STORE, ffi.c_uint32, _Span, ffi.POINTER(_Entropy),
                                        _Workspace, _SIZE_OUT)),
    "piv_sm_authenticate_response": (ffi.c_int32, (_STORE, _Span, _Span, _Span, *_PARSE_LIMITS)),
    "piv_link_secure": (ffi.c_int32, (_STORE,)),
    "piv_link_unsecure": (ffi.c_int32, (_STORE,)),
    "piv_link_sm_peer_matches": (ffi.c_int32, (_STORE, _Span)),
    "piv_discovery_get": (ffi.c_int32, (_STORE, ffi.c_uint32, _Workspace)),
    "piv_vci_establish": (ffi.c_int32, (_STORE, _Span, ffi.POINTER(ffi.c_uint32))),
    "piv_sm_clear": (ffi.c_int32, (_STORE,)),
    "piv_sm_begin": (ffi.c_int32, (_STORE, ffi.c_uint32, _Span, ffi.POINTER(_Entropy), _Workspace)),
    "piv_sm_finish": (ffi.c_int32, (_STORE, _Span, _Span, _Span, ffi.c_uint32, _Span)),
    "piv_sm_peer_matches": (ffi.c_int32, (_STORE, _Span)),
    "piv_sm_ciphertext_size": (ffi.c_int32, (ffi.c_size_t, _SIZE_OUT)),
    "piv_sm_protect": (ffi.c_int32, (_STORE, _Span, _Span, _Span, _Workspace, _Workspace)),
    "piv_sm_unprotect": (ffi.c_int32, (_STORE, _Span, _Span, _Span, _Span, _Workspace, _SIZE_OUT)),
    "drbg_size": (ffi.c_size_t, ()),
    "drbg_alignment": (ffi.c_size_t, ()),
    "drbg_instantiate": (ffi.c_int32, (*_DRBG_ARGS, ffi.c_uint32, ffi.c_uint32, ffi.c_uint8,
                                     ffi.c_uint8, ffi.c_uint8, ffi.c_size_t, ffi.c_uint64, _Span, _Span)),
    "drbg_reseed": (ffi.c_int32, (*_DRBG_ARGS, _Span)),
    "drbg_generate": (ffi.c_int32, (*_DRBG_ARGS, _Workspace, ffi.c_uint8, _Span)),
    "drbg_random": (ffi.c_int32, (*_DRBG_ARGS, _Workspace)),
    "drbg_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "gzip_decode": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_size_t), _Workspace, ffi.POINTER(ffi.c_size_t))),
    "crc16_update": (ffi.c_int32, (ffi.POINTER(ffi.c_uint16), *_INPUT)),
    "crc32_update": (ffi.c_int32, (ffi.POINTER(ffi.c_uint32), *_INPUT)),
    "tlv_header_read": (ffi.c_int32, _TLV_READ),
    "tlv_read": (ffi.c_int32, _TLV_READ),
    "tlv_read_tree": (ffi.c_int32, _TLV_READ),
    "tlv_next": (ffi.c_int32, (ffi.c_uint32, _Span, _Limits, ffi.c_uint32, *_PARSE_LAYOUT)),
    "tlv_walk": (ffi.c_int32, (ffi.c_uint32, _Span, _Limits, _TlvVisit, ffi.c_void_p)),
    "tlv_stream_size": (ffi.c_size_t, ()),
    "tlv_stream_init": (ffi.c_int32, (_STORE, ffi.c_uint32, _Limits)),
    "tlv_stream_feed": (ffi.c_int32, (_STORE, _Span, _TlvVisit, ffi.c_void_p)),
    "tlv_stream_finish": (ffi.c_int32, (_STORE,)),
    "tlv_encoded_size": (ffi.c_int32, (*_TLV_INPUT, ffi.c_size_t, ffi.POINTER(ffi.c_size_t))),
    "tlv_encode": (ffi.c_int32, (*_TLV_INPUT, *_INPUT, *_OUTPUT, ffi.POINTER(ffi.c_size_t))),
    "rsa_pkcs8_check": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32)),
    "der_read": (ffi.c_int32, (ffi.c_uint32, _Span, *_PARSE_LAYOUT)),
    "twic_uuid_read": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_uint64))),
    "twic_uuid_write": (ffi.c_int32, (ffi.c_uint64, _Workspace)),
    "twic_uuid_match": (ffi.c_int32, (_Span, _Span, ffi.POINTER(ffi.c_uint32))),
    "apdu_command_size": (ffi.c_int32, (ffi.c_uint8, _Span, ffi.c_uint32, ffi.c_uint32,
                                        ffi.c_uint32, ffi.POINTER(ffi.c_size_t))),
    "apdu_command_encode": (ffi.c_int32, (ffi.c_uint8, ffi.c_uint8, ffi.c_uint8, ffi.c_uint8,
                                          _Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                          _Workspace, ffi.POINTER(ffi.c_size_t))),
    "apdu_response_read": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_uint16))),
    "apdu_status_classify": (ffi.c_int32, (ffi.c_uint16, ffi.POINTER(ffi.c_uint32))),
    "apdu_channel_alignment": (ffi.c_size_t, ()),
    "apdu_channel_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t, ffi.c_size_t)),
    "apdu_channel_init": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint32, ffi.c_size_t,
                                       ffi.c_size_t, ffi.c_size_t)),
    "apdu_channel_restrict": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_size_t,
                                           ffi.c_size_t, ffi.c_uint32)),
    "apdu_channel_exchanges_left": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.POINTER(ffi.c_size_t))),
    "apdu_exchange_begin": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint8, ffi.c_uint8,
                                         ffi.c_uint8, ffi.c_uint8, _Span, ffi.c_uint32, ffi.c_uint32,
                                         ffi.POINTER(_Span), ffi.POINTER(ffi.c_size_t))),
    "apdu_exchange_resume": (ffi.c_int32, (ffi.POINTER(_Workspace), _Span, ffi.POINTER(_Span),
                                          ffi.POINTER(ffi.c_size_t), ffi.POINTER(ffi.c_uint16))),
    "apdu_exchange_abort": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "apdu_channel_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "twic_tpk_read": (ffi.c_int32, (_Span, ffi.c_uint32, _Workspace)),
    "twic_object_encrypt": (ffi.c_int32, (_Span, _Workspace, ffi.c_size_t, ffi.POINTER(ffi.c_size_t))),
    "twic_object_decrypt": (ffi.c_int32, (_Span, _Workspace, ffi.POINTER(ffi.c_size_t))),
    "aamva_subfile_find": _AAMVA_LOOKUP,
    "aamva_field_find": _AAMVA_LOOKUP,
    "fascn_read": (ffi.c_int32, (*_INPUT, ffi.POINTER(ffi.c_uint64), ffi.c_size_t)),
    "fascn_write": (ffi.c_int32, (ffi.POINTER(ffi.c_uint64), ffi.c_size_t, *_OUTPUT)),
    "piv_chuid_read": (ffi.c_int32, (*_INPUT, ffi.c_uint32, ffi.c_uint32,
                                     ffi.POINTER(ffi.c_size_t), ffi.c_size_t)),
    "x509_store_size": (ffi.c_size_t, (ffi.c_size_t, ffi.c_size_t)),
    "x509_store_alignment": (ffi.c_size_t, ()),
    "x509_store_init": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "x509_store_prepare": (ffi.c_int32, (_STORE, ffi.POINTER(_Trust), _SIZE_OUT)),
    "x509_store_discard": (ffi.c_int32, (_STORE, ffi.c_size_t)),
    "x509_store_publish": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "x509_store_acquire": (ffi.c_int32, (_STORE, _SIZE_OUT, _SIZE_OUT, ffi.POINTER(_Trust))),
    "x509_store_release": (ffi.c_int32, (_STORE, ffi.c_size_t)),
    "validation_size": (ffi.c_size_t, ()),
    "validation_alignment": (ffi.c_size_t, ()),
    "cms_path_build": (ffi.c_int32, (_Span, ffi.POINTER(_CmsRequest), _Span, _Span, ffi.POINTER(_Trust),
                                     ffi.c_size_t, ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport),
                                     ffi.POINTER(_Span), ffi.c_size_t)),
    "cms_signer_verify": (ffi.c_int32, (_Span, _Span, _Span, _Span, ffi.c_uint32, ffi.c_uint32,
                                        ffi.c_uint32, ffi.c_uint32, _Limits, ffi.POINTER(ffi.c_size_t))),
    "cms_validate": (ffi.c_int32, (_Span, ffi.POINTER(_CmsRequest), ffi.POINTER(_Trust), ffi.c_size_t,
                                    ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport))),
    "piv_card_certificate_validate": (ffi.c_int32, (
        _Span, ffi.POINTER(_CardCertificateRequest), ffi.POINTER(ffi.c_size_t), ffi.c_size_t,
        ffi.POINTER(_Trust), ffi.c_size_t, ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport))),
    "x509_ocsp_request_encode": (ffi.c_int32, (_STORE, ffi.c_uint32, _Span, _Span, _Span,
                                                _Limits, ffi.c_size_t, _Workspace, _SIZE_OUT)),
    "x509_ocsp_response_verify": (ffi.c_int32, (_STORE, _Span, _Span, ffi.POINTER(_Trust),
                                                 _Span, ffi.c_uint32, ffi.c_uint32, ffi.c_size_t,
                                                 ffi.c_size_t, _Limits, ffi.c_size_t, _SIZE_OUT,
                                                 ffi.c_size_t, ffi.POINTER(_Span))),
    "x509_path_check_revocation": (ffi.c_int32, (ffi.POINTER(_Span), ffi.c_size_t, ffi.c_size_t,
                                                ffi.POINTER(_Trust), ffi.POINTER(_Span), ffi.c_size_t,
                                                ffi.c_size_t, ffi.c_size_t, ffi.c_uint32, ffi.c_uint32,
                                                ffi.c_uint32, ffi.c_size_t, _STORE, *_PARSE_LAYOUT)),
    "piv_key_parameters_select": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_uint32), *_PARSE_LIMITS,
                                               ffi.POINTER(ffi.c_uint32), ffi.c_size_t)),
    "piv_key_prove": (ffi.c_int32, (_STORE, _Span, ffi.POINTER(ffi.c_uint32), ffi.c_uint32,
                                    _Limits, ffi.POINTER(_Entropy), ffi.POINTER(ffi.c_uint32))),
    "twic_nexgen_key_prove": (ffi.c_int32, (_STORE, _Span, ffi.c_uint32, ffi.c_uint32,
                                            _Limits, ffi.POINTER(_Entropy), ffi.POINTER(ffi.c_uint32))),
    "key_challenge_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "key_challenge_alignment": (ffi.c_size_t, ()),
    "key_challenge_prepare": (ffi.c_int32, (_STORE, _Span, ffi.c_uint32, ffi.c_uint32,
                                            ffi.c_uint32, ffi.c_uint32, ffi.POINTER(_Entropy),
                                            ffi.POINTER(ffi.c_uint32), ffi.POINTER(_Span))),
    "key_challenge_verify": (ffi.c_int32, (_STORE, _Span, ffi.POINTER(ffi.c_uint32))),
    "key_challenge_clear": (ffi.c_int32, (_STORE,)),
    "x509_path_workspace_alignment": (ffi.c_size_t, ()),
    "x509_path_workspace_size": (ffi.c_int32, (_SIZE_OUT, ffi.c_size_t, _SIZE_OUT)),
    "x509_path_workspace_init": (ffi.c_int32, (_STORE, _SIZE_OUT, ffi.c_size_t)),
    "x509_path_check": (ffi.c_int32, (_STORE, ffi.c_uint32, _Span, ffi.POINTER(_Trust),
                                     _Span, ffi.POINTER(_Span), ffi.c_size_t, ffi.c_uint32,
                                     ffi.c_uint32, _Limits, ffi.c_size_t, _SIZE_OUT, ffi.c_size_t,
                                     ffi.POINTER(_Span), ffi.c_size_t)),
    "x509_crl_prepare_size": (ffi.c_size_t, ()),
    "x509_crl_prepare_alignment": (ffi.c_size_t, ()),
    "x509_crl_prepare_clear": (ffi.c_int32, (_STORE,)),
    "x509_crl_prepare_memory": (ffi.c_int32, (_STORE, _Span, *_CRL_PREPARE)),
    "x509_crl_prepare_begin": (ffi.c_int32, (_STORE, _CrlReadAt, ffi.c_void_p,
                                             ffi.c_uint64, *_CRL_PREPARE)),
    "x509_crl_prepare_step": (ffi.c_int32, (_STORE, _CrlReadAt, ffi.c_void_p, ffi.c_size_t,
                                            ffi.c_size_t, _SIZE_OUT, ffi.POINTER(ffi.c_uint32))),
    "x509_crl_prepare_finish": (ffi.c_int32, (_STORE,)),
    "x509_crl_prepared_info": (ffi.c_int32, (_STORE, *_PARSE_LAYOUT)),
    "x509_crl_prepared_match": (ffi.c_int32, (_STORE, ffi.c_size_t, *_PARSE_LAYOUT)),
    "x509_crl_verify_prepared": (ffi.c_int32, (_STORE, _Span, _SIZE_OUT)),
    "x509_crl_read": (ffi.c_int32, _X509_CRL_LAYOUT),
    "x509_trust_anchors_read": (ffi.c_int32, (*_BOUNDED_LAYOUT, ffi.POINTER(ffi.c_size_t))),
    "x509_crl_extensions_read": (ffi.c_int32, _X509_CRL_LAYOUT),
    "x509_ocsp_request_write": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, _Span, _Span,
                                             _Workspace, ffi.POINTER(ffi.c_size_t))),
    "x509_ocsp_response_read": (ffi.c_int32, (_Span, _Limits, ffi.c_size_t,
                                              ffi.POINTER(ffi.c_size_t), *_PARSE_LAYOUT)),
    "x509_basic_constraints_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_key_usage_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_subject_key_identifier_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_authority_key_identifier_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_policy_constraints_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_name_constraints_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_list_capacity": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t, _Limits)),
    "x509_list_read": (ffi.c_int32, (ffi.c_uint32, *_X509_ROWS)),
    "x509_name_match": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, *_PARSE_LIMITS, _STORE,
                                      ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "x509_time_compare": (ffi.c_int32, (_TIME_FIELDS, _TIME_FIELDS, ffi.c_size_t,
                                        ffi.POINTER(ffi.c_int32))),
    "x509_time_to_unix": (ffi.c_int32, (_TIME_FIELDS, ffi.c_size_t, ffi.POINTER(ffi.c_int64))),
    "x509_valid_at": (ffi.c_int32, (_Span, _TIME_FIELDS, ffi.c_size_t, *_PARSE_LIMITS,
                                    ffi.POINTER(ffi.c_uint32))),
    "x509_subject_public_key": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "x509_verify_message": (ffi.c_int32, (ffi.POINTER(_Span), ffi.c_size_t, _Span, _Span,
                                         _Span, ffi.POINTER(ffi.c_size_t))),
    "x509_verify_digest": (ffi.c_int32, (_Span, _Span, _Span, _Span, ffi.POINTER(ffi.c_size_t))),
    "x509_issuer_check": (ffi.c_int32, (_Span, _Span, _Span, *_PARSE_LIMITS)),
    "x509_verify_signature": (ffi.c_int32, (_Span, _Span, *_PARSE_LIMITS)),
    "x509_validate": (ffi.c_int32, (_Span, ffi.POINTER(_Trust), ffi.c_size_t,
                                     ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport))),
    "piv_catalog_count": (ffi.c_size_t, _PIV_CATALOG),
    "piv_catalog_at": (ffi.c_int32, (*_PIV_CATALOG, ffi.c_size_t, *_PARSE_LAYOUT)),
    "piv_catalog_find": (ffi.c_int32, (*_PIV_CATALOG, _Span, *_PARSE_LAYOUT)),
    "piv_oid_identify": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.POINTER(ffi.c_size_t))),
    "piv_civ_content_signing_policy": (ffi.c_int32, _OUTPUT),
    "piv_certificate_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_size_t, *_PARSE_LAYOUT)),
    "piv_certificate_decode": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_size_t,
                                            ffi.POINTER(ffi.c_size_t), _Workspace, *_PARSE_LAYOUT)),
    "piv_cbeff_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "piv_cbeff_metadata_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "piv_cbeff_format_identify": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                               ffi.c_uint32, ffi.POINTER(ffi.c_uint32))),
    "piv_fingerprint_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "piv_face_read": (ffi.c_int32, (_Span, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_face_image_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_size_t, *_PARSE_LAYOUT)),
    "piv_discovery_read": (ffi.c_int32, (_Span, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_status_classify": (ffi.c_int32, (ffi.c_uint16, ffi.c_uint32, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_application_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_pairing_code_read": (ffi.c_int32, (_Span, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_card_identifiers_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, _Limits,
                                              ffi.POINTER(ffi.c_size_t), *_PARSE_LAYOUT)),
    "piv_authentication_identifiers_read": (ffi.c_int32, (_Span, _Span, ffi.c_uint32, _Limits,
                                                        ffi.POINTER(ffi.c_size_t), *_PARSE_LAYOUT)),
    "piv_card_identifiers_match": (ffi.c_int32, (_Span, _Span, _Span, _Span, ffi.c_uint32,
                                                ffi.POINTER(ffi.c_size_t), ffi.POINTER(ffi.c_uint32))),
    "piv_certificate_identity_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, _Span, _Limits,
                                                  ffi.POINTER(ffi.c_size_t), *_PARSE_LAYOUT)),
    "piv_printed_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_printed_expiration_check": (ffi.c_int32, (ffi.c_uint32, _Span, ffi.POINTER(ffi.c_uint32),
                                                   ffi.c_size_t, ffi.POINTER(ffi.c_int32))),
    "piv_ccc_read": (ffi.c_int32, _PIV_CONTAINER),
    "piv_key_history_read": (ffi.c_int32, _PIV_CONTAINER),
    "piv_bit_group_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "eac_cvc_public_key_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "eac_cvc_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "eac_cvc_extensions": (ffi.c_int32, (*_BOUNDED_LAYOUT, ffi.POINTER(ffi.c_size_t))),
    "eac_cvc_check_encoding": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, _Span,
                                             ffi.c_uint32, _Span, _Span, _Span)),
    "piv_cvc_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "piv_cvc_chain_verify": (ffi.c_int32, (*_CVC_CHAIN, *_PARSE_LIMITS, *_PARSE_LAYOUT)),
    "piv_cvc_validate": (ffi.c_int32, (*_CVC_CHAIN, ffi.c_uint32, ffi.POINTER(_Trust),
                                        ffi.POINTER(ffi.c_size_t), ffi.POINTER(_Workspace), *_PARSE_LAYOUT)),
    "piv_inventory_read": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint32, ffi.c_size_t,
                                           ffi.c_size_t, _Workspace, *_PARSE_LAYOUT)),
    "piv_inventory_prove": (ffi.c_int32, (
        ffi.POINTER(_Workspace), ffi.POINTER(ffi.c_uint32), ffi.c_uint32, ffi.POINTER(_Entropy),
        ffi.c_uint32, ffi.c_uint32, ffi.POINTER(ffi.c_uint16), ffi.c_size_t, ffi.POINTER(_Trust),
        ffi.c_size_t, ffi.POINTER(_Workspace), _Workspace, *_PARSE_LAYOUT)),
    "piv_inventory_size": (ffi.c_size_t, ()),
    "piv_inventory_alignment": (ffi.c_size_t, ()),
    "piv_card_check": (ffi.c_int32, (
        ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.POINTER(ffi.c_uint16),
        ffi.POINTER(_Span), ffi.c_size_t, ffi.POINTER(ffi.c_uint16), ffi.c_size_t,
        ffi.POINTER(_Trust), ffi.c_size_t, ffi.POINTER(_Workspace), _Workspace, *_PARSE_LAYOUT)),
    "piv_card_crl_targets": (ffi.c_int32, (
        ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.POINTER(ffi.c_uint16), ffi.POINTER(_Span),
        ffi.c_size_t, _Limits, ffi.c_size_t, _Workspace, _Workspace, *_PARSE_LAYOUT)),
    "piv_card_chuid_profile": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                               ffi.POINTER(ffi.c_uint32))),
    "piv_credential_validate": (ffi.c_int32, (
        _Span, ffi.c_uint32, _Span, ffi.c_uint32, ffi.c_uint32, _Span, ffi.c_uint32, ffi.c_uint32,
        ffi.c_uint32, _Span, ffi.POINTER(ffi.c_uint16), ffi.POINTER(_Span), ffi.c_size_t,
        ffi.c_uint32, ffi.c_uint32, ffi.POINTER(_Trust), ffi.c_size_t, ffi.POINTER(_Workspace),
        ffi.POINTER(_ValidationReport))),
    "piv_content_signer_validate": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.POINTER(_Trust), ffi.c_size_t,
                                                   ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport))),
    "piv_security_read": (ffi.c_int32, (*_INPUT, ffi.c_uint32, ffi.POINTER(ffi.c_size_t), ffi.c_size_t)),
    "piv_security_group_find": (ffi.c_int32, (*_INPUT, ffi.c_uint32, ffi.c_uint32, ffi.POINTER(ffi.c_uint32))),
    "cms_signed_data_read": (ffi.c_int32, _CMS_INPUT),
    "cms_signer_info_read": (ffi.c_int32, _CMS_INPUT),
    "cms_signers_read": (ffi.c_int32, (*_CMS_INPUT, ffi.POINTER(ffi.c_size_t))),
    "cms_digest_algorithms_check": (ffi.c_int32, (_Span, _Span, _Span, *_PARSE_LIMITS,
                                                 ffi.POINTER(ffi.c_uint32))),
    "piv_cms_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                     ffi.c_uint32, _Span, _Span, *_PARSE_LIMITS, *_PARSE_LAYOUT)),
    "cms_signed_attributes_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                                *_PARSE_LIMITS, *_PARSE_LAYOUT)),
    "cms_content_digest": (ffi.c_int32, (_Span, ffi.c_uint32, *_PARSE_LIMITS, *_OUTPUT,
                                        ffi.POINTER(ffi.c_size_t))),
    "cms_content_digest_check": (ffi.c_int32, (_Span, _Span, _Span, ffi.c_uint32, _Span,
                                              ffi.POINTER(ffi.c_size_t), ffi.POINTER(ffi.c_uint32))),
    "twic_ccl_read": (ffi.c_int32, (_Span, _Workspace)),
    "twic_ccl_stream_size": (ffi.c_size_t, ()),
    "twic_ccl_stream_alignment": (ffi.c_size_t, ()),
    "twic_ccl_stream_init": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "twic_ccl_stream_update": (ffi.c_int32, (_STORE, _Span, _CclVisit, ffi.c_void_p)),
    "twic_ccl_stream_finish": (ffi.c_int32, (_STORE,)),
    "twic_ccl_index_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "twic_ccl_index_alignment": (ffi.c_size_t, ()),
    "twic_ccl_index_from_memory": (ffi.c_int32, (_STORE, _Span, ffi.c_size_t)),
    "twic_ccl_index_prepare": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t, _CclSource, ffi.c_void_p)),
    "twic_ccl_index_contains": (ffi.c_int32, (_STORE, _Span, ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "twic_ccl_store_size": (ffi.c_size_t, (ffi.c_size_t, ffi.c_size_t)),
    "twic_ccl_store_alignment": (ffi.c_size_t, ()),
    "twic_ccl_store_init": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "twic_ccl_store_prepare": (ffi.c_int32, (_STORE, ffi.c_size_t, _Span, ffi.c_uint64, ffi.c_uint64)),
    "twic_ccl_store_discard": (ffi.c_int32, (_STORE, ffi.c_size_t)),
    "twic_ccl_store_publish": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "twic_ccl_store_acquire": (ffi.c_int32, (_STORE, _SIZE_OUT, _SIZE_OUT, _U64_OUT, _U64_OUT)),
    "twic_ccl_store_release": (ffi.c_int32, (_STORE, ffi.c_size_t)),
    "twic_ccl_snapshot_contains": (ffi.c_int32,
        (_STORE, ffi.c_size_t, _Span, ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "twic_ccl_clear": (ffi.c_int32, (_STORE,)),
    "twic_ccl_contains": (ffi.c_int32, (*_INPUT, *_INPUT, ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "twic_ccl_check_freshness": (ffi.c_int32, (ffi.c_uint64,) * 5),
    "key_can_wrap": (ffi.c_uint32, (ffi.c_uint32, ffi.c_size_t)),
    "key_can_unwrap": (ffi.c_uint32, (ffi.c_uint32, ffi.c_size_t)),
    "key_wrap_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t)),
    "key_unwrap_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t)),
    "key_wrap": (ffi.c_int32, _WRAP),
    "key_unwrap": (ffi.c_int32, (*_WRAP, ffi.POINTER(ffi.c_size_t))),
    "gcm_workspace_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "gcm_init": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, ffi.c_size_t, ffi.POINTER(_Workspace))),
    "gcm_aad_update": (ffi.c_int32, (ffi.POINTER(_Workspace), *_INPUT)),
    "gcm_update": (ffi.c_int32, (ffi.POINTER(_Workspace), *_OUTPUT)),
    "gcm_finish": (ffi.c_int32, (ffi.POINTER(_Workspace), *_OUTPUT)),
    "gcm_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "stream_cipher_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "stream_cipher_init": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, ffi.c_uint64,
                                        ffi.POINTER(_Workspace))),
    "cipher_workspace_size": (ffi.c_size_t, (*_CIPHER, ffi.c_size_t)),
    "cipher_init": (ffi.c_int32, (*_CIPHER, *_INPUT, ffi.POINTER(_Workspace))),
    "cipher_set_iv": (ffi.c_int32, (ffi.POINTER(_Workspace), *_INPUT)),
    "cipher_update": (ffi.c_int32, (ffi.POINTER(_Workspace), *_OUTPUT)),
    "cipher_update_bits": (ffi.c_int32, (ffi.POINTER(_Workspace), *_OUTPUT, ffi.c_size_t)),
    "cipher_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "an10922_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "an10922_diversify": (ffi.c_int32, (*_KDF_INPUT, *_OUTPUT)),
    "pbkdf2_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "pbkdf2_derive_bounded": (ffi.c_int32, (*_KDF_INPUT, ffi.c_uint32, ffi.c_uint32, *_OUTPUT)),
    "sskdf_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "sskdf_derive": (ffi.c_int32, (*_KDF_INPUT, *_OUTPUT)),
    "sskdf_derive_parts": (ffi.c_int32, (*_KDF_PARTS, *_OUTPUT)),
    "hkdf_extract_parts": (ffi.c_int32, (*_KDF_PARTS, *_OUTPUT)),
    "hkdf_derive_parts": (ffi.c_int32, (*_KDF_PARTS, *_INPUT, *_OUTPUT)),
    "hkdf_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_uint32)),
    "hkdf_extract": (ffi.c_int32, (*_KDF_INPUT, *_OUTPUT)),
    "hkdf_expand": (ffi.c_int32, (*_KDF_INPUT, *_OUTPUT)),
    "hkdf_derive": (ffi.c_int32, (*_KDF_INPUT, *_INPUT, *_OUTPUT)),
    "aead_can_seal": (ffi.c_uint32, (ffi.c_uint32, ffi.c_size_t)),
    "aead_can_open": (ffi.c_uint32, (ffi.c_uint32, ffi.c_size_t)),
    "aead_seal": (ffi.c_int32, (*_AEAD_INPUT, *_OUTPUT, *_OUTPUT)),
    "aead_open": (ffi.c_int32, (*_AEAD_INPUT, *_INPUT, *_OUTPUT)),
    "siv_can_seal": (ffi.c_uint32, (ffi.c_size_t,)),
    "siv_can_open": (ffi.c_uint32, (ffi.c_size_t,)),
    "lds_read": (ffi.c_int32, (*_INPUT, ffi.c_uint32, *_PARSE_LIMITS, *_OUTPUT, *_PARSE_LAYOUT)),
    "lds_hash_find": (ffi.c_int32, (*_INPUT, ffi.c_uint32, *_PARSE_LIMITS, *_PARSE_LAYOUT)),
    "lds_hash_check": (ffi.c_int32, (*_INPUT, ffi.c_uint32, ffi.POINTER(_Span), ffi.c_size_t,
                                    *_PARSE_LIMITS, ffi.POINTER(ffi.c_uint32))),
    "siv_seal": (ffi.c_int32, (*_SIV_INPUT, *_OUTPUT, *_OUTPUT)),
    "siv_open": (ffi.c_int32, (*_SIV_INPUT, *_INPUT, *_OUTPUT)),
    "kbkdf_available": (ffi.c_uint32, (ffi.c_uint32, ffi.c_uint32)),
    "kbkdf_derive": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, *_MAC_INPUT, *_INPUT, *_OUTPUT)),
    "kbkdf_fixed_input": (ffi.c_int32, (*_INPUT, *_INPUT, ffi.c_size_t, *_OUTPUT)),
    "mac_minimum_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_uint32)),
    "kmac256_minimum_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "mac_generate_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "mac_verify_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "mac_generate": (ffi.c_int32, (*_MAC_INPUT, *_OUTPUT)),
    "mac_verify": (ffi.c_int32, (*_MAC_INPUT, *_INPUT)),
    **_stream_signatures("mac_stream", *_INPUT),
    "mac_stream_set_iv": (ffi.c_int32, (ffi.POINTER(_Workspace), *_INPUT)),
    "kmac256_available": (ffi.c_uint32, (ffi.c_uint32,)),
    "kmac256_generate": (ffi.c_int32, (*_KMAC_INPUT, *_OUTPUT)),
    "kmac256_verify": (ffi.c_int32, (*_KMAC_INPUT, *_INPUT)),
    "kmac256_workspace_size": (ffi.c_size_t, ()),
    "kmac256_init": (ffi.c_int32, (*_INPUT, *_INPUT, ffi.POINTER(_Workspace))),
    "kmac256_final": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint32, *_OUTPUT)),
    "iso9797_available": (ffi.c_uint32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_size_t)),
    "iso9797_generate": (ffi.c_int32, (*_ISO9797_INPUT, *_OUTPUT)),
    "iso9797_verify": (ffi.c_int32, (*_ISO9797_INPUT, *_INPUT)),
    "iso9797_workspace_size": (ffi.c_size_t, ()),
    "iso9797_init": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, *_INPUT, ffi.POINTER(_Workspace))),
    "digest_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "digest": (ffi.c_int32, (ffi.c_uint32, *_INPUT, *_OUTPUT)),
    **_stream_signatures("hash"),
    "blake2_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "blake2_init": (ffi.c_int32, (ffi.c_uint32, ffi.c_size_t, *_INPUT, ffi.POINTER(_Workspace))),
    "ec_generate_key_pair": (ffi.c_int32, (ffi.c_uint32, _Workspace, _Workspace,
                                           ffi.POINTER(_Entropy), ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "ecdsa_sign_digest": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, _Span, _Span, _Span, _Workspace,
                                       ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "ecdsa_sign_digest_external_random": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, _Span,
                                                       _Workspace, ffi.POINTER(_Entropy),
                                                       ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "ec_point_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "ec_point_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "ec_point_workspace_alignment": (ffi.c_size_t, (ffi.c_uint32,)),
    "ec_point_work": (ffi.c_uint32, (ffi.c_uint32, ffi.c_uint32)),
    "ec_point": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, _Span, _Span, _Workspace,
                              ffi.POINTER(_Workspace), ffi.POINTER(ffi.c_uint32))),
    "ecdsa_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "ecdsa_workspace_alignment": (ffi.c_size_t, (ffi.c_uint32,)),
    "rsa_modulus_supported": (ffi.c_int32, (ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "rsa_exponent_in_fips_range": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_uint32))),
    "rsa_public_workspace_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "rsa_public_workspace_alignment": (ffi.c_size_t, (ffi.c_size_t,)),
    "rsa_raw_public": (ffi.c_int32, (_Span, _Span, _Span, *_OUTPUT, ffi.POINTER(_Workspace))),
    "rsa_cost": (ffi.c_int32, (*_RSA_OPTIONS, ffi.POINTER(ffi.c_uint32))),
    "rsa_execute": (ffi.c_int32, (*_RSA_OPTIONS, ffi.c_uint32, _Span, _Workspace,
                                  ffi.POINTER(ffi.c_size_t), ffi.POINTER(_Entropy),
                                  ffi.POINTER(ffi.c_uint32))),
    "rsa_encode_digest": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                        _Span, _Span, *_OUTPUT)),
    "rsa_workspace_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t)),
    "rsa_workspace_alignment": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t)),
    "rsa_keygen_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "rsa_keygen_step_work": (ffi.c_uint32, (ffi.c_size_t,)),
    "rsa_keygen_init": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_uint32, ffi.c_uint32)),
    "rsa_keygen_step": (ffi.c_int32, (_STORE, ffi.POINTER(_Entropy), _Workspace, ffi.POINTER(ffi.c_uint32))),
    "rsa_keygen_clear": (ffi.c_int32, (_STORE,)),
    "rsa_prepared_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "rsa_prepared_alignment": (ffi.c_size_t, (ffi.c_size_t,)),
    "rsa_prepare_public_key": (ffi.c_int32, (ffi.POINTER(_Workspace), _Span, _Span)),
    "rsa_prepared_public_work": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.POINTER(ffi.c_uint32))),
    "rsa_verify_prepared": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint32, ffi.c_uint32,
                                          ffi.c_uint32, ffi.c_size_t, _Span, _Span)),
    "rsa_prepared_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "rsa_verify_digest": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_size_t,
                                        *_INPUT, *_INPUT, *_INPUT, *_INPUT,
                                        ffi.POINTER(_Workspace))),
    "ecdsa_verify": (ffi.c_int32, (ffi.c_uint32, *_INPUT, *_INPUT, *_INPUT,
                                   ffi.POINTER(_Workspace))),
}


def _destination(output, *, allow_empty=False):
    if type(output) is not bytearray:
        raise TypeError("expected a bytearray destination")
    if not output and not allow_empty:
        raise ValueError("expected a nonempty destination")
    return (ffi.c_uint8 * len(output)).from_buffer(output)


def _native_error(status, operation="native operation", *, output_limit=False):
    if status == Status.ARGUMENT:
        return ValueError(f"invalid {operation} arguments")
    if status == Status.LIMIT:
        if output_limit:
            return ValueError(f"destination too small for {operation}")
        return OverflowError(f"{operation} resource limit exceeded")
    if status == Status.UNSUPPORTED:
        return NotImplementedError(f"{operation} unavailable in this build")
    return RuntimeError(f"{operation} failed with status {status}")


def _check(status, operation="native operation"):
    if status:
        raise _native_error(status, operation)


def _verified(status, operation):
    if status == Status.INVALID:
        return False
    _check(status, operation)
    return True


def _check_encoding(status, operation):
    if status in (Status.INVALID, Status.MORE):
        raise ValueError(f"invalid or incomplete {operation} encoding")
    _check(status, operation)


def _span(value):
    return _bytes(value), bytes.__len__(value)


def _uint32(value):
    return _unsigned(value, ffi.c_uint32(-1).value)


def _tlv_bounds(profile, limits):
    if not isinstance(profile, TlvProfile):
        raise TypeError("expected a TlvProfile")
    bounds, _ = _parse_limits(limits)
    return bounds


def _tlv_header(view, layout):
    tag, start, number, kind, constructed, indefinite, length, _ = layout
    if not 0 < tag < start <= len(view):
        raise RuntimeError("invalid TLV header bounds")
    return TlvHeader(view[:tag], number, TlvTagClass(kind), bool(constructed),
                     bool(indefinite), start, None if indefinite else length)


def _tlv_element(view, layout):
    header = _tlv_header(view, layout)
    start, length, end = header.header_length, layout[6], layout[7]
    if end != start + length + (2 if header.indefinite else 0) or end > len(view):
        raise RuntimeError("invalid TLV element bounds")
    return TlvElement(header, view[:end], view[start:start + length])


def _read_tlv(operation, profile, data, limits, *, header_only=False):
    bounds = _tlv_bounds(profile, limits)
    layout = (ffi.c_size_t * _Host.TLV_LAYOUT_ENTRIES)()
    _check_encoding(operation(profile, _field_span(data), bounds, layout, len(layout)), "TLV")
    view = memoryview(data)
    return _tlv_header(view, layout) if header_only else _tlv_element(view, layout)


def _tlv_elements(operation, profile, data, limits, *, child):
    bounds = _tlv_bounds(profile, limits)
    span, view = _field_span(data), memoryview(data)
    cursor = (ffi.c_size_t * _Host.TLV_CURSOR_ENTRIES)()
    while True:
        previous = cursor[0]
        status = operation(profile, span, bounds, child, cursor, len(cursor))
        if status == Status.END:
            return
        _check_encoding(status, "TLV")
        end = cursor[0]
        start = end - cursor[-1]
        if not previous <= start < end <= len(view):
            raise RuntimeError("invalid TLV cursor bounds")
        yield _tlv_element(view[start:end], cursor[2:])


def _visit_tlv(operation, args, visit, view=None):
    if visit is None:
        return operation(*args, _TlvVisit(), None)
    if not callable(visit):
        raise TypeError("expected a TLV visitor")
    failure = None

    @_TlvVisit
    def deliver(_, kind, offset, depth, data, length, layout):
        nonlocal failure
        try:
            # Stream headers can straddle chunks. Their native storage expires
            # when this callback returns. Whole-buffer walks borrow the input.
            if view is None:
                chunk = memoryview(ffi.string_at(data, length) if length else b"")
            elif offset + length <= len(view):
                chunk = view[offset:offset + length]
            else:
                raise RuntimeError("invalid TLV event bounds")
            header = _tlv_header(chunk, layout[:_Host.TLV_LAYOUT_ENTRIES]) if layout else None
            visit(TlvEvent(TlvEventKind(kind), offset, depth, chunk, header))
            return Status.OK
        except BaseException as error:
            failure = error
            return Status.SINK_ERROR

    status = operation(*args, deliver, None)
    if failure is not None:
        raise failure
    return status


class TlvStream(_NativeSession):
    """Validate TLV roots across chunks. Require finish before accepting events.

    Reentrant or concurrent calls during a visit raise RuntimeError.
    """

    _callback_stream = True
    _protocol = "TLV"

    def __init__(self, crypto, profile, limits):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace TLV stream storage")
        bounds = _tlv_bounds(profile, limits)
        size = crypto._ops["tlv_stream_size"]()
        if not size:
            raise NotImplementedError("TLV streams unavailable in this build")
        self._allocate(crypto._ops, size, 1)
        self._call("tlv_stream_init", profile, bounds)

    def _error(self, operation, status):
        if status == Status.INVALID:
            return ValueError("invalid or incomplete TLV encoding")
        return _native_error(status, operation)

    def feed(self, chunk: Union[bytes, memoryview],
             visit: Optional[Callable[[TlvEvent], None]] = None) -> bool:
        """Consume the chunk. Return True between objects or False inside one.

        Each event owns a copy of its bytes. Raise in the visitor to stop delivery.
        Discard all events if any feed or finish fails.
        """
        with self._lock:
            self._require_available()
            self._calling = True
            try:
                args = (ffi.byref(self._workspace), _field_span(chunk))
                status = _visit_tlv(self._operations["tlv_stream_feed"], args, visit)
            finally:
                self._calling = False
            if status == Status.MORE:
                return False
            _check_encoding(status, "TLV")
            return True

    def finish(self) -> None:
        """End the message. An unfinished header, value or container raises ValueError."""
        self._call("tlv_stream_finish")

    def close(self) -> None:
        """Wipe the workspace. Call finish separately to check for truncation."""
        with self._lock:
            if self._workspace is not None:
                self._require_available()
                self._release()


def _tlv_count(operation, profile, tag, *args):
    if not isinstance(profile, TlvProfile):
        raise TypeError("expected a TlvProfile")
    count = ffi.c_size_t()
    status = operation(profile, *_span(tag), *args, ffi.byref(count))
    if status == Status.LIMIT:
        raise OverflowError("TLV exceeds a profile limit or the output capacity")
    if status == Status.INVALID:
        raise ValueError("expected a complete encoded TLV tag")
    _check(status)
    return count.value


def _tag_length(length, short_tag, maximum):
    if type(short_tag) is not bool or type(length) is not int:
        raise TypeError("expected boolean short_tag and integer tag length")
    if not 1 <= length <= maximum:
        raise ValueError("invalid tag length")


def _tag_inputs(selection, short_tag, inputs):
    args = [*selection, short_tag]
    for value in inputs:
        args.extend(_span(value))
    return args


def _iso9797_selection(algorithm, padding):
    if not isinstance(algorithm, Iso9797Algorithm) or not isinstance(padding, Iso9797Padding):
        raise TypeError("expected an Iso9797Algorithm and Iso9797Padding")
    return algorithm, padding


class _NativeContext(_NativeSession):
    """Own a byte-aligned cipher, digest or MAC workspace."""

    def _begin(self, crypto, name, workspace_size, init_operation, *init_args):
        if not workspace_size:
            raise NotImplementedError(f"{name} unavailable in this build")
        self._name = name.lower()
        self._clear_operation = f"{self._prefix}_clear"
        self._allocate(crypto._ops, workspace_size, 1)
        try:
            initialize = self._operations[init_operation]
            status = initialize(*init_args, ffi.byref(self._workspace))
            if status:
                raise self._error(init_operation, status)
        except BaseException:
            self._release()
            raise

    @property
    def name(self) -> str:
        """Return the lowercase algorithm name."""
        return self._name

    def _finish(self, output, *args):
        with self._lock:
            self._call(self._final_operation, *args, output, ffi.sizeof(output))
            self._release()

    def _finish_bytes(self, size, *args):
        with _temporary_output(size) as output:
            self._finish(output, *args)
            return bytes(output)


class _Cipher(_NativeContext):
    _protocol = _prefix = "cipher"

    def _transform(self, buffer, bit_length):
        size = ffi.sizeof(buffer)
        if bit_length is None:
            self._call(f"{self._prefix}_update", buffer, size)
            return
        if type(bit_length) is not int:
            raise TypeError("expected an integer bit length")
        if not 0 <= bit_length <= min(size * 8, ffi.c_size_t(-1).value):
            raise ValueError("invalid bit length for buffer")
        self._call("cipher_update_bits", buffer, size, bit_length)

    def _updated(self, data, bit_length):
        data, length = _span(data)
        with _temporary_output(length) as output:
            ffi.memmove(output, data, length)
            self._transform(output, bit_length)
            return bytes(output)


class GcmSealer(_Cipher):
    """Encrypt one GCM message with a fresh nonce.

    Supply all associated data with update_aad() before encrypting plaintext
    with update() or update_in_place(). Call finish() for the detached tag.
    Discard partial ciphertext if the operation fails. A with block releases
    the native workspace even when processing stops early.
    """

    _prefix = "gcm"
    _protocol = "AES-GCM"
    _final_operation = "gcm_finish"

    def __init__(self, crypto, key: bytes, nonce: bytes, *, tag_length: int = 16,
                 short_tag: bool = False):
        _tag_length(tag_length, short_tag, 16)
        secret = _Span.borrow(key)
        self._tag_length = tag_length
        self._begin(crypto, "GCM", crypto.gcm_workspace_size(secret.length), "gcm_init",
                    short_tag, secret, _Span.borrow(nonce), tag_length)

    def _error(self, operation, status):
        if status == Status.ERROR and operation != "gcm_init":
            self._release()
        return _native_error(status, operation, output_limit=operation == self._final_operation)

    def update_aad(self, aad: bytes) -> None:
        """Authenticate associated data before the first plaintext update."""
        self._call("gcm_aad_update", *_span(aad))

    def update(self, data: bytes) -> bytes:
        """Encrypt a plaintext chunk and return its ciphertext."""
        return self._updated(data, None)

    def update_in_place(self, data: bytearray) -> None:
        """Encrypt an exclusive plaintext buffer in place."""
        self._transform(_destination(data, allow_empty=True), None)

    def finish(self) -> bytes:
        """Return the authentication tag and consume the stream."""
        return self._finish_bytes(self._tag_length)

    def finish_into(self, output: bytearray) -> None:
        """Write the configured tag at the start of output and consume the stream."""
        self._finish(_destination(output))


class StreamCipher(_Cipher):
    """Use one unique nonce per key and message. This stream provides no authentication."""

    def __init__(self, crypto, algorithm: StreamCipherAlgorithm, key: bytes, nonce: bytes,
                 counter: int):
        size = crypto.stream_cipher_workspace_size(algorithm)
        self._begin(crypto, algorithm.name, size, "stream_cipher_init", algorithm,
                    _Span.borrow(key), _Span.borrow(nonce), _unsigned(counter, (1 << 64) - 1))

    @staticmethod
    def _error(operation, status):
        if operation == "cipher_update" and status == Status.LIMIT:
            return OverflowError("stream cipher counter exhausted")
        return _native_error(status, operation)

    def update_in_place(self, data: bytearray) -> None:
        """XOR in place. OverflowError leaves both the buffer and stream unchanged."""
        self._transform(_destination(data, allow_empty=True), None)

    def update(self, data: bytes) -> bytes:
        """Return transformed bytes, retaining unused keystream for the next call."""
        return self._updated(data, None)


class Cipher(_Cipher):
    """One cipher mode and direction. These operations provide no authentication."""

    def __init__(self, crypto, mode: CipherMode, direction: CipherDirection, key: bytes, *,
                 iv: Optional[bytes] = None):
        key, length = _span(key)
        size = crypto.cipher_workspace_size(mode, direction, length)
        self._begin(crypto, mode.name, size, "cipher_init", mode, direction, key, length)
        if iv is not None:
            try:
                self.set_iv(iv)
            except BaseException:
                self.close()
                raise

    @staticmethod
    def _error(operation, status):
        return _native_error(status, operation)

    def set_iv(self, iv: bytes) -> None:
        """Start another message and reset chaining or counter state."""
        self._call("cipher_set_iv", *_span(iv))

    def update_in_place(self, data: bytearray, *, bit_length: Optional[int] = None) -> None:
        """Transform an exclusive bytearray. CFB1 accepts an optional MSB-first bit count."""
        self._transform(_destination(data, allow_empty=True), bit_length)

    def update(self, data: bytes, *, bit_length: Optional[int] = None) -> bytes:
        """Return transformed bytes, preserving unused bits and bytes for CFB1."""
        return self._updated(data, bit_length)


class _Stream(_NativeContext):
    """Shared consuming finalization for hashes and MACs."""

    _prefix = "mac_stream"
    _final_operation = "mac_stream_final"

    def _error(self, operation, status):
        # Native processing errors consume the state, including ISO 9797
        # finalization with incomplete, unpadded input. Preflight errors allow retry.
        if status == Status.ERROR and operation in (self._final_operation, f"{self._prefix}_update"):
            self._release()
        return _native_error(status, operation, output_limit=operation == self._final_operation)

    def update(self, data: bytes) -> None:
        """Append one chunk. Empty chunks are allowed."""
        self._call(f"{self._prefix}_update", *_span(data))


class _DigestStream(_Stream):
    """A stream with fixed-size output."""

    @property
    def digest_size(self) -> int:
        """Return the required output size in bytes."""
        return self._digest_size

    def digest(self) -> bytes:
        """Finish the stream and return its digest."""
        return self._finish_bytes(self.digest_size)

    def hexdigest(self) -> str:
        """Finish the stream and return its digest in lowercase hexadecimal."""
        return self.digest().hex()

    def digest_into(self, output: bytearray) -> None:
        """Finish into the first digest_size bytes. A short buffer permits retry."""
        self._finish(_destination(output))


class Hash(_DigestStream):
    """An incremental digest. Finalizing consumes the stream and wipes its workspace."""

    _protocol = _prefix = "hash"
    _final_operation = "hash_final"

    def __init__(self, crypto, algorithm: Digest):
        self._digest_size = crypto.hash_size(algorithm)
        self._begin(crypto, algorithm.name, crypto.hash_workspace_size(algorithm),
                    "hash_init", algorithm)


class Blake2Hash(Hash):
    """A consuming BLAKE2 stream. The digest length is part of the computation."""

    def __init__(self, crypto, algorithm: Blake2Algorithm, digest_size: int, key: bytes):
        size = crypto.blake2_workspace_size(algorithm)
        maximum = 64 if algorithm is Blake2Algorithm.BLAKE2B else 32
        data, length = _span(key)
        if type(digest_size) is not int or not 1 <= digest_size <= maximum or length > maximum:
            raise ValueError(f"expected 1..{maximum} digest bytes and 0..{maximum} key bytes")
        self._digest_size = digest_size
        self._begin(crypto, algorithm.name, size, "blake2_init", algorithm, digest_size, data, length)


class MacStream(_DigestStream):
    """Generate a full MAC tag. Finalizing consumes the stream and wipes its workspace."""

    _protocol = "MAC"

    def __init__(self, crypto, algorithm: Mac, key: bytes):
        self._digest_size = crypto.mac_stream_size(algorithm)
        self._begin(crypto, algorithm.name, crypto.mac_stream_workspace_size(algorithm),
                    "mac_stream_init", algorithm, *_span(key))

    def _error(self, operation, status):
        if operation == "mac_stream_init" and status == Status.ARGUMENT:
            return ValueError("invalid MAC key length for this build")
        if operation == "mac_stream_set_iv":
            if status == Status.ARGUMENT:
                return ValueError("CMAC IV must be one complete block")
            if status == Status.ERROR:
                return RuntimeError("cannot set a CMAC IV after processing input")
        return super()._error(operation, status)

    def set_iv(self, iv: bytes) -> None:
        """Set an AES_CMAC (16 bytes) or DES_CMAC (8 bytes) IV before the first nonempty update."""
        self._call("mac_stream_set_iv", *_span(iv))


class Iso9797Stream(_DigestStream):
    """An eight-byte MAC. Invalid unpadded input consumes the stream at finalization."""

    _protocol = "ISO 9797"
    _digest_size = 8

    def __init__(self, crypto, algorithm: Iso9797Algorithm, padding: Iso9797Padding, key: bytes):
        selection = _iso9797_selection(algorithm, padding)
        self._begin(crypto, f"iso9797_{algorithm.name}", crypto.iso9797_workspace_size(),
                    "iso9797_init", *selection, *_span(key))


class Kmac256Stream(_Stream):
    """KMAC256 incorporates the requested byte length into the tag."""

    _protocol = "KMAC256"
    _final_operation = "kmac256_final"

    def __init__(self, crypto, key: bytes, *, custom: bytes = b""):
        self._begin(crypto, "kmac256", crypto.kmac256_workspace_size(),
                    "kmac256_init", *_span(key), *_span(custom))

    def _error(self, operation, status):
        if operation == self._final_operation and status == Status.ARGUMENT:
            return ValueError("tag length outside selected policy")
        return super()._error(operation, status)

    def digest(self, length: int, *, short_tag: bool = False) -> bytes:
        """Finish with the protocol's exact tag length in bytes."""
        _tag_length(length, short_tag, _KMAC_MAX_BYTES)
        return self._finish_bytes(length, short_tag)

    def hexdigest(self, length: int, *, short_tag: bool = False) -> str:
        """Finish with a tag of length bytes and return lowercase hexadecimal."""
        return self.digest(length, short_tag=short_tag).hex()

    def digest_into(self, output: bytearray, *, short_tag: bool = False) -> None:
        """Finish using the entire destination. A rejected length permits retry."""
        buffer = _destination(output)
        _tag_length(ffi.sizeof(buffer), short_tag, _KMAC_MAX_BYTES)
        self._finish(buffer, short_tag)


FASCN_BYTES = 25
"""Encoded FASC-N length, including parity and check bits."""
TWIC_UUID_BYTES = 16
"""Storage required for a binary TWIC NEXGEN UUID."""
TWIC_TPK_BYTES = 16
"""Length in bytes of a decoded TWIC privacy key."""
_CHUID_LAYOUT_ENTRIES = 16


class TwicTpkEncoding(IntEnum):
    """Complete DFC101 object, hexadecimal ZTA field or unwrapped C0/C1/C2 fields."""

    CARD = 0
    BARCODE_HEX = 1
    CONTENTS = 2


class Fascn(NamedTuple):
    """Numeric fields in PACS order. Encoding restores the fixed decimal widths."""

    agency: int
    system: int
    credential: int
    series: int
    issue: int
    person: int
    category: int
    organization: int
    association: int

    def __repr__(self):
        return "Fascn(...)"


class ChuidProfile(IntEnum):
    """Select an explicit CHUID schema at the application boundary."""

    PIV = 0
    TWIC_SIGNED = 1
    TWIC_UNSIGNED = 2
    PIV_SP800_73_4 = 3


class Chuid(NamedTuple):
    """Unverified fields borrowed from the encoded bytes. None indicates absence."""

    fascn: memoryview
    card_uuid: memoryview
    cardholder_uuid: Optional[memoryview]
    expiration: memoryview
    signature: Optional[memoryview]
    authentication_key_map: Optional[memoryview]
    signed_content: tuple[memoryview, ...]


class PivSecurity(NamedTuple):
    """Borrowed mapping and CMS views, plus the group mask. Authenticate separately."""

    mapping: memoryview
    cms: memoryview
    groups: int


def _piv_wrapped(wrapped):
    if type(wrapped) is not bool:
        raise TypeError("wrapped must be a bool")
    return int(wrapped)


def _piv_input(encoded, wrapped):
    return (*_span(encoded), _piv_wrapped(wrapped))


def _security_check(status):
    _check_encoding(status, "Security Object")


def _ordered_parts(values, maximum):
    if not isinstance(values, Sequence) or isinstance(values, (bytes, bytearray, memoryview, str)):
        raise TypeError("expected an ordered sequence of bytes objects")
    count = len(values)
    if count > maximum:
        raise ValueError("too many components")
    return (_Span * count)(*(_Span.borrow(values[i]) for i in range(count)))


_LDS_LAYOUT_ENTRIES = 10
LDS_MAX_PARTS = 128
"""Maximum number of segments for one logical data group digest check."""


class LdsSecurityObject(NamedTuple):
    """Unauthenticated LDS fields. The group mask uses bit n-1 for group n."""

    encoded: memoryview
    hashes: memoryview
    lds_version: Optional[memoryview]
    unicode_version: Optional[memoryview]
    algorithm: Digest
    groups: int
    version: int


def _parse_limits(limits):
    if not isinstance(limits, ParseLimits):
        raise TypeError("expected ParseLimits")
    return limits._native()


def _lds_status(status):
    _check_encoding(status, "LDS")


class ApduFormat(IntEnum):
    """Select short or extended command length fields supported by the card and transport."""

    SHORT = 0
    EXTENDED = 1


class ApduKind(IntEnum):
    """Select the command framing rules for standard or proprietary APDUs."""

    STANDARD = 0
    PROPRIETARY = 1


class ApduStatusClass(IntEnum):
    """Response category for deciding whether to finish, request more bytes or correct Le."""

    SUCCESS = 0
    MORE_DATA = 1
    WARNING = 2
    EXECUTION = 3
    WRONG_LE = 4
    CHECKING = 5
    PROPRIETARY = 6
    INVALID = 7


class ApduResponse(NamedTuple):
    """Response data view and integer status word (SW1 followed by SW2)."""

    data: memoryview
    status_word: int
    """Integer formed from SW1 in the high byte and SW2 in the low byte."""


def _apdu_args(command, ne, format, kind):
    if (type(command) is not ApduCommand or type(format) is not ApduFormat
            or type(kind) is not ApduKind):
        raise TypeError("expected ApduCommand, ApduFormat and ApduKind")
    return _Span.borrow(command.data), _uint32(ne), format, kind


class ApduTransmission(NamedTuple):
    """Send command once and return up to capacity bytes including SW1 SW2."""
    command: bytes
    capacity: int
    """Maximum complete response length in bytes, including SW1 and SW2."""


class ApduChannel(_NativeSession):
    """Manage one command and its follow-up exchanges at a time.

    Pass the first transmission from begin() to the card. Supply the response
    including SW1 and SW2 to resume(). Repeat while it returns ApduTransmission.
    Call abort() on transport failure and use a with block to clear storage.
    """

    _protocol = "APDU"
    _clear_operation = "apdu_channel_clear"
    _callback_stream = True

    def __init__(self, crypto, exchanges, format, max_data, response_bytes):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace APDU storage")
        if type(format) is not ApduFormat:
            raise TypeError("expected ApduFormat")
        self._format = format
        alignment = crypto._ops["apdu_channel_alignment"]()
        if not alignment:
            raise NotImplementedError("APDU channel unavailable in this build")
        size = crypto._ops["apdu_channel_size"](format, _unsigned(max_data, _Native.APDU_MAX_NC),
                                                _unsigned(response_bytes, sys.maxsize))
        if not size or size > sys.maxsize - alignment + 1:
            raise ValueError("invalid APDU channel capacity")
        self._allocate(crypto._ops, size, alignment)
        self._call("apdu_channel_init", format, _unsigned(exchanges, ffi.c_size_t(-1).value),
                   max_data, response_bytes)

    @staticmethod
    def _error(operation, status):
        if status == Status.INVALID:
            return ValueError("invalid APDU response")
        return _native_error(status, operation)

    @property
    def exchanges_left(self) -> int:
        """Return the remaining transmission budget, including any follow-up commands."""
        left = ffi.c_size_t()
        self._call("apdu_channel_exchanges_left", ffi.byref(left))
        return left.value

    def restrict(self, *, max_command_bytes: int = 0, max_response_bytes: int = 0,
                 plain_cla: bool = False) -> None:
        """Tighten card limits and select the GET RESPONSE class byte."""
        if type(plain_cla) is not bool:
            raise TypeError("expected bool")
        self._call("apdu_channel_restrict", _unsigned(max_command_bytes, sys.maxsize),
                   _unsigned(max_response_bytes, sys.maxsize), plain_cla)

    def begin(self, command: ApduCommand, *, ne: int = 0,
              kind: ApduKind = ApduKind.STANDARD) -> ApduTransmission:
        """Start an exchange. Call abort if the transport fails."""
        data, ne, _, kind = _apdu_args(command, ne, self._format, kind)
        frame, offered = _Span(), ffi.c_size_t()
        with self._lock:
            self._call("apdu_exchange_begin", command.cla, command.instruction, command.p1,
                       command.p2, data, ne, kind, ffi.byref(frame), ffi.byref(offered))
            return ApduTransmission(ffi.string_at(frame.data, frame.length), offered.value)

    def resume(self, answer: bytes) -> Union[ApduTransmission, ApduResponse]:
        """Report one complete wire response, including both status bytes."""
        frame, offered, sw = _Span(), ffi.c_size_t(), ffi.c_uint16()
        with self._lock:
            self._call("apdu_exchange_resume", _Span.borrow(answer), ffi.byref(frame),
                       ffi.byref(offered), ffi.byref(sw))
            data = ffi.string_at(frame.data, frame.length)
            if offered.value:
                return ApduTransmission(data, offered.value)
            return ApduResponse(memoryview(data), sw.value)

    def abort(self) -> None:
        """Stop a pending exchange after uncertain delivery."""
        self._call("apdu_exchange_abort")

    def transceive(self, command: ApduCommand, transmit: Callable[[bytes, int], bytes], *,
                   ne: int = 0, kind: ApduKind = ApduKind.STANDARD) -> ApduResponse:
        """Run a complete command exchange over a synchronous transport.

        For each frame, transmit(command_bytes, response_capacity) must return
        bytes including the status word, within the requested capacity. If the
        transport raises, this method aborts the exchange and propagates the error.
        """
        with self._lock:
            step = self.begin(command, ne=ne, kind=kind)
            try:
                while isinstance(step, ApduTransmission):
                    self._calling = True
                    try:
                        answer = transmit(step.command, step.capacity)
                    finally:
                        self._calling = False
                    step = self.resume(answer)
                return step
            except BaseException:
                self.abort()
                raise


class _DerOperation(IntEnum):
    INTEGER = 1
    POSITIVE_INTEGER = 2
    INTEGER_CONTENTS = 3
    UINT32 = 4
    UINT32_CONTENTS = 5
    BIT_STRING = 6
    OID = 7
    OID_CONTENTS = 8
    BOOLEAN = 9
    NULL = 10
    SEQUENCE = 11
    SET = 12
    ALGORITHM_IDENTIFIER = 13
    SUBJECT_PUBLIC_KEY = 14
    PRIVATE_KEY_INFO = 15
    RSA_PUBLIC = 16
    RSA_PRIVATE = 17
    ECDSA_SIGNATURE = 18
    RSA_PKCS8 = _Host.DER_RSA_PKCS8


class DerInteger(NamedTuple):
    """Borrowed two's-complement bytes including any sign octet, with the decoded sign."""

    twos_complement: memoryview
    negative: bool


class DerBitString(NamedTuple):
    """Borrowed payload and the count of unused low bits in its final byte."""

    bits: memoryview
    unused: int
    """Count of low-order padding bits in the final byte of bits."""


class DerAlgorithmIdentifier(NamedTuple):
    """OID contents and the complete encoded parameters, if present.

    An omitted parameter gives None. An explicit ASN.1 NULL gives a two-byte
    view equal to bytes.fromhex("05 00"). Keep this distinction when applying
    an algorithm profile or checking a signature.
    """

    oid: memoryview
    parameters: Optional[memoryview]
    """Complete parameter encoding, or None if the parameters were omitted."""


class DerSubjectPublicKey(NamedTuple):
    """Parsed SubjectPublicKeyInfo with a borrowed, byte-aligned BIT STRING payload."""

    algorithm: DerAlgorithmIdentifier
    key: memoryview


@dataclass(frozen=True, repr=False)
class DerPrivateKeyInfo:
    """Borrowed PKCS #8 fields. The original immutable input retains the private key."""

    algorithm: DerAlgorithmIdentifier
    key: memoryview
    attributes: Optional[memoryview]
    public_key: Optional[DerBitString]


class DerRsaPublicKey(NamedTuple):
    """Unsigned big-endian modulus and exponent borrowed from a PKCS #1 public key."""

    modulus: memoryview
    exponent: memoryview


@dataclass(frozen=True, repr=False)
class DerRsaPrivateKey:
    """Borrowed PKCS #1 magnitudes. The original immutable input retains the private key."""

    modulus: memoryview
    public_exponent: memoryview
    private_exponent: memoryview
    prime1: memoryview
    prime2: memoryview
    exponent1: memoryview
    exponent2: memoryview
    coefficient: memoryview
    pss_only: bool = False
    """True when the enclosing algorithm restricts use to RSASSA-PSS."""


class DerSignaturePair(NamedTuple):
    """Borrowed unsigned r and s magnitudes. Left-pad each to the curve width for P1363."""

    r: memoryview
    s: memoryview


class CmsSignedData(NamedTuple):
    """Borrowed CMS encodings. Content is the complete OCTET STRING, or None when detached."""

    version: int
    digest_algorithms: memoryview
    content_type: memoryview
    """Object identifier contents, excluding the ASN.1 tag and length."""
    content: Optional[memoryview]
    """Complete OCTET STRING or None when content must be supplied separately."""
    certificates: Optional[memoryview]
    revocations: Optional[memoryview]
    signers: memoryview


class CmsSignerInfo(NamedTuple):
    """Borrowed SignerInfo fields. The signature and key identifier retain their tags."""

    version: int
    serial_negative: bool
    encoded: memoryview
    issuer: Optional[memoryview]
    serial: Optional[memoryview]
    subject_key_id: Optional[memoryview]
    digest_algorithm: DerAlgorithmIdentifier
    signature_algorithm: DerAlgorithmIdentifier
    signed_attributes: Optional[memoryview]
    unsigned_attributes: Optional[memoryview]
    signature: memoryview
    """Encoded OCTET STRING, including its tag and length."""


class CmsAttributeEncoding(IntEnum):
    """BER accepts unsorted members and preserves their definite lengths."""

    DER = 0
    BER_DEFINITE_ORDER = 1


class CmsInput(IntEnum):
    """Supply original content, a complete encoded OCTET STRING or a precomputed digest."""

    RAW = _Host.CMS_INPUT_RAW
    """Original content bytes, such as a detached payload."""
    OCTETS = _Host.CMS_INPUT_OCTETS
    """Complete encoded OCTET STRING, including the tag and length."""
    DIGEST = _Host.CMS_INPUT_DIGEST
    """Precomputed digest of the content bytes."""


class CmsPath(NamedTuple):
    """Verified signer path before revocation checks, with the leaf last."""

    certificates: tuple[bytes, ...]
    anchor_index: int
    remaining: int


class CmsAttributeOids(IntEnum):
    """Select which attribute OIDs to recognize when processing signed CMS attributes."""

    CMS = 0
    PIV = 1
    PIV_TWIC = 2


class CmsOtherAttributes(IntEnum):
    """Reject additional attributes, skip a listed subset or skip all unhandled attributes."""

    SKIP_LISTED = 0
    REJECT = 1
    SKIP_ALL = 2


class CmsSignedAttributes(NamedTuple):
    """Borrowed fields. The signature covers both parts of signature_input in order.

    Signing time is a signer assertion expressed in UTC.
    """

    content_type: memoryview
    message_digest: memoryview
    signature_input: tuple[bytes, memoryview]
    """Hash both fragments in order to preserve the bytes covered by the signature."""
    signing_time: Optional[datetime] = None
    """Time claimed by the signer, independent of the validation clock."""
    smime_capabilities: Optional[memoryview] = None
    signer_name: Optional[memoryview] = None
    fascn_oid: Optional[memoryview] = None
    fascn_octets: Optional[memoryview] = None
    entry_uuid_octets: Optional[memoryview] = None


def _cms_status(status):
    _check_encoding(status, "CMS")


def _field_span(field):
    if isinstance(field, memoryview):
        if (not isinstance(field.obj, bytes) or field.ndim != 1 or field.format != "B"
                or not field.c_contiguous):
            raise TypeError("expected a contiguous view of immutable bytes")
        # ctypes needs immutable bytes for read-only slices of the original encoding.
        field = field.tobytes()
    return _Span.borrow(field)


def _cms_read(operation, encoded, limits, profile, entries, *, max_signers=None):
    if not isinstance(profile, TlvProfile):
        raise TypeError("expected a TlvProfile")
    bounds, work = _parse_limits(limits)
    data, length = _span(encoded)
    tail = ()
    if max_signers is not None:
        # Each member needs at least a tag and a length. Respect the caller's
        # byte and element limits before reserving storage for the SET.
        slots = min(max_signers, bounds.max_elements, length // 2)
        entries = slots * entries if length <= bounds.max_input else 0
        count = ffi.c_size_t()
        tail = (ffi.byref(count),)
    layout = (ffi.c_size_t * entries)()
    _cms_status(operation(data, length, profile, bounds, ffi.byref(work), layout, entries, *tail))
    if max_signers is not None:
        return layout, count.value
    return layout


def _borrowed_fields(encoded, row, offset=0):
    view = memoryview(encoded)
    absent = ffi.c_size_t(-1).value
    for i in range(offset, len(row) - 1, 2):
        start, length = row[i], row[i + 1]
        if start == absent and length == 0:
            yield None
        elif start + length <= len(view):
            yield view[start:start + length]
        else:
            raise RuntimeError("invalid native field range")


class PivCmsKind(IntEnum):
    """Signed object profile that determines the required CMS attributes and identifiers."""

    CHUID = _Native.PIV_CMS_CHUID
    BIOMETRIC = _Native.PIV_CMS_BIOMETRIC
    BIOMETRIC_FIPS201_1 = _Native.PIV_CMS_BIOMETRIC_FIPS201_1
    SECURITY = _Native.PIV_CMS_SECURITY


class PivCms(NamedTuple):
    """Borrowed CMS fields. Verify the signature and signer trust separately."""

    envelope: CmsSignedData
    signer: CmsSignerInfo
    attributes: CmsSignedAttributes
    certificate: Optional[memoryview]
    identifiers_match: Optional[bool]


def _cms_attributes(encoded, row):
    signing_time = datetime(*row[1:7], tzinfo=timezone.utc) if row[0] else None
    content_type, message_digest, suffix, *optional = _borrowed_fields(encoded, row, 8)
    return CmsSignedAttributes(content_type, message_digest, (bytes((row[7],)), suffix),
                               signing_time, *optional)


def _cms_signer(encoded, row):
    fields = tuple(_borrowed_fields(encoded, row, 2))
    return CmsSignerInfo(row[0], bool(row[1]), *fields[:4], DerAlgorithmIdentifier(*fields[4:6]),
                         DerAlgorithmIdentifier(*fields[6:8]), *fields[8:])


VALIDATION_MAX_ANCHORS = _Host.VALIDATION_MAX_ANCHORS
"""Maximum number of supplied trust anchors."""
VALIDATION_MAX_CANDIDATES = _Host.VALIDATION_MAX_CANDIDATES
"""Maximum number of candidate certificates supplied for path discovery."""
VALIDATION_MAX_CRLS = _Host.VALIDATION_MAX_CRLS
"""Maximum number of CRLs in one set of trust records."""
VALIDATION_MAX_PARTS = _Host.VALIDATION_MAX_PARTS
"""Upper bound on a validation input sequence, including path members."""


def _validation_inputs(values, maximum):
    # Bound the snapshot even when a caller passes a lazy iterable.
    records = tuple(islice(values, maximum + 1))
    if len(records) > maximum:
        raise OverflowError("too many validation inputs")
    return records


def _validation_spans(values):
    return (_Span * len(values))(*(_Span.borrow(value) for value in values))


class CertificateKeyUsage(IntFlag):
    """X.509 KeyUsage flags in ASN.1 bit order. Combine with | and test with &."""

    NONE = 0
    DIGITAL_SIGNATURE = _Native.KEY_USAGE_DIGITAL_SIGNATURE
    CONTENT_COMMITMENT = _Native.KEY_USAGE_CONTENT_COMMITMENT
    KEY_ENCIPHERMENT = _Native.KEY_USAGE_KEY_ENCIPHERMENT
    DATA_ENCIPHERMENT = _Native.KEY_USAGE_DATA_ENCIPHERMENT
    KEY_AGREEMENT = _Native.KEY_USAGE_KEY_AGREEMENT
    CERT_SIGN = _Native.KEY_USAGE_CERT_SIGN
    CRL_SIGN = _Native.KEY_USAGE_CRL_SIGN
    ENCIPHER_ONLY = _Native.KEY_USAGE_ENCIPHER_ONLY
    DECIPHER_ONLY = _Native.KEY_USAGE_DECIPHER_ONLY
    ALL = _Native.KEY_USAGE_ALL


class X509BasicConstraints(NamedTuple):
    """A missing path length is None. Zero is an explicit bound."""

    ca: bool
    path_length: Optional[int]


class X509AuthorityKeyIdentifier(NamedTuple):
    """Borrowed identifier, GeneralNames contents and signed INTEGER contents."""

    key_identifier: Optional[memoryview]
    issuer: Optional[memoryview]
    serial: Optional[memoryview]
    serial_negative: bool

    @property
    def has_key_identifier(self) -> bool:
        """Return True when the field was encoded, including an explicitly empty identifier."""
        return self.key_identifier is not None

    @classmethod
    def _from_layout(cls, encoded, row):
        identifier, issuer, serial = _borrowed_fields(encoded, row[:6])
        if bool(row[6]) != (identifier is not None):
            raise RuntimeError("inconsistent native authority key identifier")
        return cls(identifier, issuer, serial, bool(row[7]))


class X509OcspResponseCode(IntEnum):
    """The responder's protocol status. A successful reply carries a signed body."""

    SUCCESSFUL = _Native.X509_OCSP_SUCCESSFUL
    MALFORMED_REQUEST = _Native.X509_OCSP_MALFORMED_REQUEST
    INTERNAL_ERROR = _Native.X509_OCSP_INTERNAL_ERROR
    TRY_LATER = _Native.X509_OCSP_TRY_LATER
    SIG_REQUIRED = _Native.X509_OCSP_SIG_REQUIRED
    UNAUTHORIZED = _Native.X509_OCSP_UNAUTHORIZED


class X509OcspResponse(NamedTuple):
    """Parsed OCSP response. Only successful responses carry signed fields."""

    code: X509OcspResponseCode
    remaining: int
    signed_bytes: Optional[memoryview] = None
    signature: Optional[memoryview] = None
    signature_algorithm: Optional[DerAlgorithmIdentifier] = None
    responder: Optional[memoryview] = None
    responses: Optional[memoryview] = None
    certificates: Optional[memoryview] = None
    extensions: Optional[memoryview] = None
    produced_at: Optional[datetime] = None
    responder_by_key: Optional[bool] = None
    response_count: Optional[int] = None


class CrlScanLimits(NamedTuple):
    """Bound each object and the total source I/O and entry count for one CRL."""

    parsing: ParseLimits
    max_read_bytes: int
    """Total source byte allowance across all reads, including repeated reads."""
    max_reads: int
    """Maximum number of source callback invocations during preparation."""
    max_entries: int
    """Maximum number of revoked certificate entries to inspect."""


class CrlTarget(NamedTuple):
    """A certificate serial (INTEGER contents) and complete issuer Name DER."""

    serial: bytes
    """Complete INTEGER contents, including any sign octet."""
    issuer: bytes
    """Complete DER Name from the certificate's issuer field."""


class CrlMatch(NamedTuple):
    """Revocation reason and time, plus the optional date when the certificate became invalid."""

    reason: int
    revoked_at: datetime
    invalidity_date: Optional[datetime]


class PreparedCrlInfo(NamedTuple):
    """Copied CRL metadata and signed-data digest. Verify the signature before using matches."""

    issuer: bytes
    signature: bytes
    algorithm_oid: bytes
    parameters: Optional[bytes]
    digest: bytes
    extensions: Optional[bytes]
    this_update: datetime
    next_update: Optional[datetime]
    hash_algorithm: int
    extension_policy: Status


class PreparedCrl(_NativeSession):
    """Scan a stable CRL and retain selected entries. Use as a context manager."""

    _clear_operation = "x509_crl_prepare_clear"
    _callback_stream = True
    _protocol = "CRL preparation"

    def __init__(self, crypto, targets, limits, encoded=None, read_at=None, length=0):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace CRL storage")
        if not isinstance(limits, CrlScanLimits):
            raise TypeError("expected CrlScanLimits")
        bounds, work = _parse_limits(limits.parsing)
        targets = _validation_inputs(targets, VALIDATION_MAX_PARTS)
        if not all(isinstance(t, CrlTarget) for t in targets):
            raise TypeError("expected CrlTarget records")
        fields = _validation_spans([value for t in targets for value in t])
        maximum = ffi.c_uint64(-1).value
        args = (fields, len(targets), bounds, *(_unsigned(v, maximum) for v in limits[1:]),
                ffi.byref(work))
        size = crypto._ops["x509_crl_prepare_size"]()
        alignment = crypto._ops["x509_crl_prepare_alignment"]()
        if not size or not alignment:
            raise NotImplementedError("CRL preparation unavailable")
        self._allocate(crypto._ops, size, alignment)
        try:
            if read_at is None:
                self._reader = None
                self._call("x509_crl_prepare_memory", _Span.borrow(encoded), *args)
            else:
                @_CrlReadAt
                def read(_, offset, destination, count):
                    try:
                        block = read_at(offset, count)
                        if type(block) is not bytes or len(block) != count:
                            return Status.IO
                        ffi.memmove(destination, block, count)
                        return Status.OK
                    except BaseException as error:
                        self._callback_error = error
                        return Status.IO
                self._reader = read
                self._call("x509_crl_prepare_begin", read, None, _unsigned(length, maximum), *args)
            self.remaining = work.value
        except BaseException:
            self.close()
            raise

    def _release(self):
        self._reader = None
        super()._release()

    @staticmethod
    def _error(operation, status):
        if status == Status.IO:
            return OSError("CRL source read failed")
        if status == Status.INVALID:
            return ValueError("invalid CRL")
        return _native_error(status, operation)

    def step(self, entries: int, byte_count: int, work: int) -> bool:
        """Return True when finish can publish the record. Refill work per step."""
        with self._lock:
            self._require_available()
            if self._reader is None:
                raise RuntimeError("CRL has no active reader")
            maximum = ffi.c_size_t(-1).value
            budget = ffi.c_size_t(_unsigned(work, maximum))
            complete = ffi.c_uint32()
            self._call("x509_crl_prepare_step", self._reader, None, _unsigned(entries, maximum),
                       _unsigned(byte_count, maximum), ffi.byref(budget), ffi.byref(complete))
            self.remaining = budget.value
            return bool(complete.value)

    def finish(self) -> None:
        """Complete a source scan and release the reader."""
        with self._lock:
            self._call("x509_crl_prepare_finish")
            self._reader = None

    def info(self) -> PreparedCrlInfo:
        """Copy the retained fields so they survive closing this job."""
        with self._lock:
            row = (ffi.c_size_t * 27)()
            self._call("x509_crl_prepared_info", row, len(row))
            workspace = self._workspace
            fields = []
            for offset, length in zip(row[:12:2], row[1:12:2]):
                if offset == ffi.c_size_t(-1).value and not length:
                    fields.append(None)
                elif offset + length <= workspace.capacity:
                    fields.append(ffi.string_at(workspace.data + offset, length))
                else:
                    raise RuntimeError("invalid CRL field range")
            return PreparedCrlInfo(*fields, datetime(*row[12:18], tzinfo=timezone.utc),
                                   datetime(*row[18:24], tzinfo=timezone.utc) if row[24] else None,
                                   row[25], Status(row[26]))

    def match_target(self, index: int) -> Optional[CrlMatch]:
        """Look up a supplied target. Check signature, scope and freshness separately."""
        row = (ffi.c_size_t * 15)()
        self._call("x509_crl_prepared_match", _unsigned(index, sys.maxsize), row, len(row))
        if not row[0]:
            return None
        return CrlMatch(row[1], datetime(*row[3:9], tzinfo=timezone.utc),
                        datetime(*row[9:15], tzinfo=timezone.utc) if row[2] else None)

    def verify_signature(self, spki: bytes, *, work: int = 2_000_000) -> bool:
        """Verify the retained signature under a DER SubjectPublicKeyInfo."""
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        return self._call("x509_crl_verify_prepared", _Span.borrow(spki), ffi.byref(budget),
                          allow_invalid=True)


class X509Crl(NamedTuple):
    """Borrowed CertificateList fields, UTC update times and remaining work."""

    encoded: memoryview
    tbs: memoryview
    """Exact signed TBSCertList bytes. Preserve the original encoding."""
    issuer: memoryview
    signature: memoryview
    revoked: Optional[memoryview]
    extensions: Optional[memoryview]
    signature_algorithm: DerAlgorithmIdentifier
    this_update: datetime
    next_update: Optional[datetime]
    """UTC date of the expected next issue or None if omitted."""
    version: int
    remaining: int

    @property
    def has_next_update(self) -> bool:
        """Return True when the issuer included a nextUpdate time in this CRL."""
        return self.next_update is not None


class X509DistributionName(NamedTuple):
    """The encoded point name, its contents and whether the name is issuer-relative."""

    encoded: Optional[memoryview]
    contents: Optional[memoryview]
    relative: bool


class X509CrlDistribution(NamedTuple):
    """Scope and reason flags of an issuing distribution point."""

    name: X509DistributionName
    reasons: int
    has_reasons: bool
    user_only: bool
    ca_only: bool
    indirect: bool
    attribute_only: bool


class X509CrlExtensions(NamedTuple):
    """Borrowed CRL extensions. Use Native.X509_CRL_EXT_* masks with present and critical."""

    number: Optional[memoryview]
    base_number: Optional[memoryview]
    distribution_encoded: Optional[memoryview]
    freshest: Optional[memoryview]
    issuer_alt: Optional[memoryview]
    unknown_critical_oid: Optional[memoryview]
    """Check for unsupported critical extensions before relying on the list."""
    authority: X509AuthorityKeyIdentifier
    distribution: X509CrlDistribution
    present: int
    critical: int
    remaining: int


class X509PolicyConstraints(NamedTuple):
    """An absent skip count is None. Zero applies immediately."""

    require_explicit_policy: Optional[int]
    inhibit_policy_mapping: Optional[int]


class X509NameConstraints(NamedTuple):
    """Optional GeneralSubtrees contents, borrowed from the extension."""

    permitted: Optional[memoryview]
    excluded: Optional[memoryview]


class X509PublicKey(NamedTuple):
    """Borrowed key material. Type and curve use Native.KEY_* and Native.EC_* identifiers."""

    algorithm: DerAlgorithmIdentifier
    key: memoryview
    modulus: Optional[memoryview]
    exponent: Optional[memoryview]
    curve_oid: Optional[memoryview]
    type: int
    curve: int
    bits: int

    @classmethod
    def _from_fields(cls, fields, metadata):
        algorithm = DerAlgorithmIdentifier(*islice(fields, 2))
        return cls(algorithm, *islice(fields, 4), *metadata)


class X509TrustAnchor(NamedTuple):
    """An RFC 5914 record with normalized path controls. Parsing leaves local trust unchanged."""

    name: Optional[memoryview]
    public_key: X509PublicKey
    names: X509NameConstraints
    key_id: Optional[memoryview]
    title: Optional[memoryview]
    title_language: Optional[memoryview]
    policy_set: Optional[memoryview]
    extensions: Optional[memoryview]
    certificate_extensions: Optional[memoryview]
    policy_flags: int
    usage: int
    replaced_controls: int
    path_len: Optional[int]
    x509_unusable: bool
    """A parsed key can lack the information required to anchor an X.509 path."""

    @classmethod
    def _from_layout(cls, encoded, row):
        fields = _borrowed_fields(encoded, row[:30])
        name = next(fields)
        key = X509PublicKey._from_fields(fields, row[30:33])
        names = X509NameConstraints(*islice(fields, 2))
        return cls(name, key, names, *fields, *row[33:36], row[36] if row[37] else None, bool(row[38]))


class X509NameAttribute(NamedTuple):
    """One AttributeTypeAndValue, with the complete DER value and OID contents."""

    encoded: memoryview
    oid: memoryview
    value: memoryview


class X509Extension(NamedTuple):
    """The value is the contents of extnValue, ready for the selected extension decoder."""

    oid: memoryview
    value: memoryview
    critical: bool


class X509Policy(NamedTuple):
    """The qualifiers, when present, include the SEQUENCE header."""

    oid: memoryview
    qualifiers: Optional[memoryview]


class X509PolicyQualifier(NamedTuple):
    """The qualifier value includes its DER tag and length."""

    oid: memoryview
    value: memoryview


class X509PolicyMapping(NamedTuple):
    """Borrowed policy OID contents, in issuer and subject order."""

    issuer_policy: memoryview
    subject_policy: memoryview


class X509GeneralNameType(IntEnum):
    """GeneralName choice. Interpret the encoded value according to its tag."""

    OTHER_NAME = _Host.X509_NAME_OTHER_NAME
    RFC822_NAME = _Host.X509_NAME_RFC822_NAME
    DNS_NAME = _Host.X509_NAME_DNS_NAME
    X400_ADDRESS = _Host.X509_NAME_X400_ADDRESS
    DIRECTORY_NAME = _Host.X509_NAME_DIRECTORY_NAME
    EDI_PARTY_NAME = _Host.X509_NAME_EDI_PARTY_NAME
    URI = _Host.X509_NAME_URI
    IP_ADDRESS = _Host.X509_NAME_IP_ADDRESS
    REGISTERED_ID = _Host.X509_NAME_REGISTERED_ID


class X509GeneralName(NamedTuple):
    """One GeneralName with its ASN.1 choice number, such as 2 for a DNS name."""

    encoded: memoryview
    value: memoryview
    type: X509GeneralNameType


class X509GeneralSubtree(NamedTuple):
    """A subtree base and its distances. An absent maximum is None."""

    base: X509GeneralName
    minimum: int
    maximum: Optional[int]


class _X509Match(IntEnum):
    EQUAL = _Host.X509_MATCH_EQUAL
    WITHIN = _Host.X509_MATCH_WITHIN
    GENERAL_WITHIN = _Host.X509_MATCH_GENERAL_WITHIN
    CONSTRAINTS = _Host.X509_MATCH_CONSTRAINTS
    CERTIFICATE = _Host.X509_MATCH_CERTIFICATE


def _utc_fields(at):
    if not isinstance(at, datetime) or at.utcoffset() is None:
        raise ValueError("expected a timezone-aware evaluation time")
    utc = at.astimezone(timezone.utc)
    if at.microsecond or utc.microsecond:
        raise ValueError("evaluation time requires whole seconds")
    return utc.year, utc.month, utc.day, utc.hour, utc.minute, utc.second


def _utc_time(at):
    return (ffi.c_uint32 * _Host.X509_TIME_FIELDS)(*_utc_fields(at))


def _read_decision(status, result, operation):
    _check_encoding(status, operation)
    if result.value not in (0, 1):
        raise RuntimeError(f"invalid native {operation} result")
    return bool(result.value)


class _X509List(IntEnum):
    RDNS = _Host.X509_LIST_RDNS
    ATTRIBUTES = _Host.X509_LIST_ATTRIBUTES
    EXTENSIONS = _Host.X509_LIST_EXTENSIONS
    POLICIES = _Host.X509_LIST_POLICIES
    QUALIFIERS = _Host.X509_LIST_QUALIFIERS
    MAPPINGS = _Host.X509_LIST_MAPPINGS
    GENERAL_NAMES = _Host.X509_LIST_GENERAL_NAMES
    GENERAL_NAMES_CONTENTS = _Host.X509_LIST_GENERAL_NAMES_CONTENTS
    SUBTREES = _Host.X509_LIST_SUBTREES
    KEY_PURPOSES = _Host.X509_LIST_KEY_PURPOSES


def _x509_item(kind, encoded, row):
    fields = _borrowed_fields(encoded, row)
    if kind == _X509List.RDNS:
        return next(fields)
    if kind == _X509List.ATTRIBUTES:
        return X509NameAttribute(*islice(fields, 3))
    first, second = islice(fields, 2)
    if kind == _X509List.EXTENSIONS:
        return X509Extension(first, second, bool(row[4]))
    if kind == _X509List.POLICIES:
        return X509Policy(first, second)
    if kind == _X509List.QUALIFIERS:
        return X509PolicyQualifier(first, second)
    if kind == _X509List.MAPPINGS:
        return X509PolicyMapping(first, second)
    name = X509GeneralName(first, second, X509GeneralNameType(row[4]))
    if kind == _X509List.SUBTREES:
        return X509GeneralSubtree(name, row[5], row[7] if row[6] else None)
    return name


def _bounded_layout(operation, encoded, limits, entries, label):
    bounds, _ = _parse_limits(limits)
    row = (ffi.c_size_t * entries)()
    _check_encoding(operation(_field_span(encoded), bounds, row, len(row)), label)
    return row


def _extension_layout(operation, encoded, limits, entries):
    return _bounded_layout(operation, encoded, limits, entries, "X.509 extension")


def _revocation_layout(operation, encoded, limits, entries, *options):
    bounds, work = _parse_limits(limits)
    row = (ffi.c_size_t * entries)()
    _check_encoding(operation(_field_span(encoded), bounds, *options, ffi.byref(work), row, len(row)),
                    "X.509 revocation evidence")
    return row, work.value


class Revocation(IntEnum):
    """Require status evidence or check it when available. Inspect revocation_checked on success."""

    REQUIRED = 0
    """Require applicable revocation evidence for validation."""
    WHEN_AVAILABLE = 1
    """Check evidence when supplied and inspect revocation_checked in the report."""


class ValidationCompatibility(IntFlag):
    """Opt in to individual compatibility rules for a single validation call.

    STRICT is zero. Combine flags with |. CRL_THIS_UPDATE orders unnumbered
    CRLs by timestamp. CMS_BER_ENVELOPE and CMS_BER_ATTRIBUTES apply separately
    to framing and signed attributes. CMS_ABSENT_RSA_PARAMETERS permits absent
    rsaEncryption parameters. Only CRL_THIS_UPDATE applies outside CMS.
    """

    STRICT = 0
    """Require standard encodings and CRL numbering."""
    CRL_THIS_UPDATE = 1
    """Permit ordering unnumbered CRLs by their thisUpdate times."""
    CMS_BER_ENVELOPE = 2
    """Accept BER framing for the outer CMS message."""
    CMS_BER_ATTRIBUTES = 4
    """Allow definite-length signed attributes in their received order."""
    CMS_ABSENT_RSA_PARAMETERS = 8
    """Allow omission of the rsaEncryption NULL parameters in CMS."""

    @classmethod
    def _missing_(cls, value):
        # IntFlag normally maps -1 to every exception.
        if isinstance(value, int) and value < 0:
            raise ValueError("negative compatibility mask")
        return super()._missing_(value)


_CMS_COMPATIBILITY = (ValidationCompatibility.CRL_THIS_UPDATE
                      | ValidationCompatibility.CMS_BER_ENVELOPE
                      | ValidationCompatibility.CMS_BER_ATTRIBUTES
                      | ValidationCompatibility.CMS_ABSENT_RSA_PARAMETERS)


class ValidationError(ValueError):
    """Validation failed. Inspect status to distinguish rejection from missing evidence.

    Compare the numeric result with Status.REVOKED or Status.UNAVAILABLE.
    A lack of evidence cannot establish that a certificate is unrevoked.
    """

    def __init__(self, status: int):
        self.status = status
        super().__init__(f"credential validation failed with status {status}")


@dataclass(frozen=True)
class TrustRecords:
    """Immutable DER inputs for a trust publication.

    Use anchors for locally trusted roots, candidates for untrusted issuers
    and CRL signers, and crls for revocation evidence. Construction copies each
    sequence into a tuple. Empty sequences are allowed when staging a store.
    """

    anchors: Sequence[bytes] = ()
    """DER roots explicitly selected by the local trust policy."""
    candidates: Sequence[bytes] = ()
    """Untrusted DER path-building candidates, including potential CRL signers."""
    crls: Sequence[bytes] = ()
    """DER revocation lists to check against the selected issuers."""

    def __post_init__(self):
        for name, limit in (("anchors", VALIDATION_MAX_ANCHORS),
                            ("candidates", VALIDATION_MAX_CANDIDATES),
                            ("crls", VALIDATION_MAX_CRLS)):
            values = _validation_inputs(getattr(self, name), limit)
            for value in values:
                _bytes(value)
            object.__setattr__(self, name, values)

    def _records(self):
        roots = _validation_spans(self.anchors)
        issuers = _validation_spans(self.candidates)
        crls = _validation_spans(self.crls)
        return _Trust(roots, len(roots), issuers, len(issuers), crls, len(crls))


@dataclass(frozen=True)
class Trust(TrustRecords):
    """Configure certificate validation with at least one locally trusted anchor.

    Supply DER certificates and CRLs as bytes. Place supporting certificates,
    including CRL signers, in candidates. An empty anchor list raises ValueError.
    """

    anchors: Sequence[bytes] = field()

    def __post_init__(self):
        super().__post_init__()
        if not self.anchors:
            raise ValueError("at least one trust anchor is required")

    def _native(self, at, revocation, purpose, key_usage, compatibility):
        fields = _utc_fields(at)
        if not isinstance(revocation, Revocation):
            raise TypeError("expected a Revocation policy")

        records = self._records()
        records.purpose = _Span.borrow(purpose)
        records.key_usage = _unsigned(key_usage, _Native.KEY_USAGE_ALL)
        (records.year, records.month, records.day,
         records.hour, records.minute, records.second) = fields
        records.revocation, records.compatibility = revocation, compatibility
        return records


class DeltaPolicy(IntEnum):
    """Control whether a complete CRL stands alone or must be combined with a delta CRL."""

    COMPLETE_ONLY = _Native.X509_CRL_COMPLETE_ONLY
    IF_AVAILABLE = _Native.X509_CRL_DELTA_IF_AVAILABLE
    REQUIRED = _Native.X509_CRL_DELTA_REQUIRED


class RevocationReport(NamedTuple):
    """A determined status for a previously validated path."""

    revoked: bool
    certificate_index: Optional[int]
    reasons: int
    match: Optional[CrlMatch]
    remaining: int


class PathCapacity(NamedTuple):
    """Maximum working set for a single certificate path."""

    frames: int = 32
    oids: int = 128
    name_scalars: int = 1024
    name_attributes: int = 128
    policy_nodes: int = 256
    policy_edges: int = 512
    policy_expected: int = 512
    policy_mappings: int = 128
    policies: int = 128
    path: int = 16


@dataclass(frozen=True)
class PathPolicy:
    """Require the given usage and purpose. Zero skew means exact validation time."""

    at: datetime
    """Timezone-aware validation time with no fractional seconds."""
    limits: ParseLimits
    purpose: bytes = b""
    """Required extended key usage OID contents, excluding tag and length."""
    key_usage: int = 0
    flags: int = 0
    skew_seconds: int = 0
    """Allowed clock difference in seconds. Zero uses the exact time."""
    initial_policies: Sequence[bytes] = ()


class PathReport(NamedTuple):
    """Selected path in anchor-to-target order. Check revocation separately."""

    anchor_index: int
    intermediate_indices: tuple[int, ...]
    """Indices into the provided candidates, ordered from the anchor toward the target."""
    policies: tuple[bytes, ...]
    work_used: int


class VerifiedOcsp(NamedTuple):
    """Authenticated status. Check responder revocation for delegates without nocheck."""

    revoked: bool
    produced_at: datetime
    this_update: datetime
    next_update: Optional[datetime]
    revoked_at: Optional[datetime]
    reason: Optional[int]
    responder: Optional[bytes]
    responder_nocheck: bool
    """Inspect this flag before deciding whether to check a delegate's revocation."""
    remaining: int


class PathWorkspace:
    """Reuse scratch across independent path checks. Results own their policy OIDs."""

    def __init__(self, crypto, capacity=PathCapacity()):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace path storage")
        if not isinstance(capacity, PathCapacity):
            raise TypeError("expected PathCapacity")
        counts = (ffi.c_size_t * 10)(*(_unsigned(v, sys.maxsize) for v in capacity))
        self._ops = crypto._ops
        self._lock = Lock()
        size = ffi.c_size_t()
        status = self._ops["x509_path_workspace_size"](counts, len(counts), ffi.byref(size))
        if status:
            raise _native_error(status, "X.509 path size")
        alignment = self._ops["x509_path_workspace_alignment"]()
        self._storage, self._workspace = _aligned_workspace(size.value, alignment)
        status = self._ops["x509_path_workspace_init"](ffi.byref(self._workspace), counts, len(counts))
        if status:
            raise _native_error(status, "X.509 path workspace")
        self._policies = counts[8]

    def __reduce_ex__(self, protocol):
        raise TypeError("native workspaces cannot be copied or serialized")

    @property
    def size(self):
        """Allocated native scratch bytes."""
        return self._workspace.capacity

    def build(self, target: bytes, anchors: Sequence[bytes], candidates: Sequence[bytes],
              policy: PathPolicy) -> PathReport:
        """Discover and verify a path from an explicit set of root certificates."""
        return self._check(True, target, Trust(anchors, candidates), b"", policy)

    def validate(self, target: bytes, anchor: bytes, intermediates: Sequence[bytes],
                 policy: PathPolicy) -> PathReport:
        """Apply the root certificate's controls. Put the root-issued intermediate first."""
        return self._check(False, target, Trust([anchor], intermediates), b"", policy)

    def validate_bare(self, target: bytes, name: bytes, spki: bytes, intermediates: Sequence[bytes],
                      policy: PathPolicy) -> PathReport:
        """Validate against a trusted DER Name and key with no certificate-derived controls."""
        if not spki:
            raise ValueError("expected DER SubjectPublicKeyInfo")
        return self._check(False, target, Trust([name], intermediates), spki, policy)

    def ocsp_request(self, certificate: bytes, issuer: bytes, limits: ParseLimits, *,
                     algorithm: Digest = Digest.SHA256, nonce: bytes = b"") -> bytes:
        """Encode a request for one DER certificate under its validated issuer."""
        bounds, work = _parse_limits(limits)
        args = (ffi.byref(self._workspace), _digest_id(algorithm), _Span.borrow(certificate),
                _Span.borrow(issuer), _Span.borrow(nonce), bounds, work)
        length = ffi.c_size_t()
        encode = self._ops["x509_ocsp_request_encode"]
        with self._lock:
            status = encode(*args, _Workspace(), ffi.byref(length))
            if status != Status.LIMIT or not length.value:
                _check_encoding(status, "OCSP request")
                raise RuntimeError("unexpected OCSP sizing result")
            with _temporary_output(length.value) as output:
                _check_encoding(encode(*args, _buffer_view(output), ffi.byref(length)), "OCSP request")
                return _output_bytes(output, length.value)

    def verify_ocsp(self, response: bytes, certificate: bytes, issuer: bytes, at: datetime,
                    limits: ParseLimits, *, max_responses: int, max_certificates: int = 0,
                    candidates: Sequence[bytes] = (), nonce: bytes = b"",
                    skew_seconds: int = 0, max_age_seconds: int = 0) -> VerifiedOcsp:
        """Verify identity, signature and freshness using the issuer from the validated path."""
        trust = Trust([issuer], candidates)._native(at, Revocation.REQUIRED, b"", 0,
                                                    ValidationCompatibility.STRICT)
        bounds, work = _parse_limits(limits)
        row = (ffi.c_size_t * 30)()
        delegate = _Span()
        args = (ffi.byref(self._workspace), _Span.borrow(response), _Span.borrow(certificate),
                ffi.byref(trust), _Span.borrow(nonce), _unsigned(skew_seconds, 0xffffffff),
                _unsigned(max_age_seconds, 0xffffffff), _unsigned(max_responses, sys.maxsize),
                _unsigned(max_certificates, sys.maxsize), bounds, work, row, len(row), ffi.byref(delegate))
        with self._lock:
            _check_validation(self._ops["x509_ocsp_response_verify"](*args))
            signer = ffi.string_at(delegate.data, delegate.length) if delegate.length else None
        if row[0] not in (_Native.X509_REVOCATION_REVOKED, _Native.X509_REVOCATION_GOOD):
            raise RuntimeError("invalid OCSP status")
        revoked = row[0] == _Native.X509_REVOCATION_REVOKED
        return VerifiedOcsp(revoked, datetime(*row[1:7], tzinfo=timezone.utc),
                            datetime(*row[7:13], tzinfo=timezone.utc),
                            datetime(*row[13:19], tzinfo=timezone.utc) if row[25] else None,
                            datetime(*row[19:25], tzinfo=timezone.utc) if revoked else None,
                            row[26] if row[27] else None, signer, bool(row[28]), row[29])

    def _check(self, build, target, records, spki, policy):
        if not isinstance(policy, PathPolicy):
            raise TypeError("expected PathPolicy")
        trust = records._native(policy.at, Revocation.REQUIRED, policy.purpose,
                                policy.key_usage, ValidationCompatibility.STRICT)
        limits, work = _parse_limits(policy.limits)
        oids = _validation_inputs(policy.initial_policies, VALIDATION_MAX_PARTS)
        initial = _validation_spans(oids)
        output = (ffi.c_size_t * (4 + len(records.candidates)))()
        accepted = (_Span * self._policies)()
        args = (ffi.byref(self._workspace), build, _Span.borrow(target), ffi.byref(trust),
                _Span.borrow(spki), initial, len(initial), _unsigned(policy.flags, 0xffffffff),
                _unsigned(policy.skew_seconds, 0xffffffff), limits, work, output, len(output),
                accepted, len(accepted))
        with self._lock:
            _check_validation(self._ops["x509_path_check"](*args))
            if output[2] > len(accepted) or output[3] > len(records.candidates):
                raise RuntimeError("invalid path report")
            policies = tuple(ffi.string_at(oid.data, oid.length) for oid in accepted[:output[2]])
            return PathReport(output[1], tuple(output[4:4 + output[3]]), policies, output[0])


class StaleRevisionError(RuntimeError):
    """The active publication no longer has the expected revision."""


class _StoreBound:
    def __reduce_ex__(self, protocol):
        raise TypeError("native store handles cannot be copied or serialized")


class StaleCclError(RuntimeError):
    """Publication would roll back the list, or a newer list superseded this reader."""


class TwicCclRecord(NamedTuple):
    """A binary FASC-N and its listing date from one TWIC cancellation record."""

    fascn: bytes
    listed_on: date

    @classmethod
    def _decode(cls, packed):
        end = _Native.TWIC_CCL_FASCN_BYTES
        year = int.from_bytes(packed[end:end + 2], "big")
        return cls(packed[:end], date(year, packed[end + 2], packed[end + 3]))


def _ccl_size(value):
    return _unsigned(value, ffi.c_size_t(-1).value)


class _CclWorkspace(_NativeSession):
    _protocol = "TWIC CCL"
    _clear_operation = "twic_ccl_clear"

    def _create(self, crypto, size, alignment):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace CCL storage")
        if not alignment:
            raise NotImplementedError("CCL operation unavailable in this build")
        if not size or size > sys.maxsize - alignment + 1:
            raise ValueError("invalid CCL capacity")
        self._allocate(crypto._ops, size, alignment)

    def _error(self, operation, status):
        if status == Status.STALE:
            return StaleCclError("CCL superseded by a newer publication")
        if status == Status.INVALID:
            if operation == "twic_ccl_store_publish":
                return StaleRevisionError("CCL store revision changed")
            return ValueError(f"invalid data for {operation}")
        if status == Status.UNAVAILABLE:
            return _EmptyCclStore()
        if status in (Status.SOURCE_ERROR, Status.SINK_ERROR):
            return RuntimeError(f"callback failed in {operation}")
        return _native_error(status, operation)

    def _contains(self, operation, fascn, max_reads, *args):
        listed = ffi.c_uint32()
        self._call(operation, *args, _Span.borrow(fascn), _ccl_size(max_reads), ffi.byref(listed))
        return bool(listed.value)


class TwicCclStream(_CclWorkspace):
    """Deliver records to a staging callback. Discard all staged rows after any error.

    Reentrant or concurrent calls during a visit raise RuntimeError.
    """

    _callback_stream = True

    def __init__(self, crypto, max_bytes, max_records, visit):
        if not callable(visit):
            raise TypeError("expected a record visitor")
        self._create(crypto, crypto._ops["twic_ccl_stream_size"](),
                     crypto._ops["twic_ccl_stream_alignment"]())
        self._call("twic_ccl_stream_init", _ccl_size(max_bytes), _ccl_size(max_records))
        self._keepalive = (visit,)

    def update(self, chunk: bytes) -> None:
        """Accept partial records. Raising from the visitor aborts the import."""
        @_CclVisit
        def deliver(_, record):
            try:
                self._keepalive[0](TwicCclRecord._decode(ffi.string_at(record, _Host.TWIC_CCL_RECORD_BYTES)))
                return Status.OK
            except BaseException as error:
                self._callback_error = error
                return Status.SINK_ERROR

        self._call("twic_ccl_stream_update", _Span.borrow(chunk), deliver, None)

    def finish(self) -> None:
        """Require a nonempty list ending on a complete line."""
        self._call("twic_ccl_stream_finish")


class TwicCclIndex(_CclWorkspace):
    """An owned, sorted set of 25-byte keys. Duplicate entries are permitted."""

    def __init__(self, crypto, count, max_records, *, image=None, source=None):
        count, limit = _ccl_size(count), _ccl_size(max_records)
        if count > limit:
            raise OverflowError("CCL exceeds max_records")
        self._create(crypto, crypto._ops["twic_ccl_index_size"](count),
                     crypto._ops["twic_ccl_index_alignment"]())
        if image is not None:
            self._call("twic_ccl_index_from_memory", _Span.borrow(image), limit)
            return
        if not callable(source):
            raise TypeError("expected an indexed source")

        @_CclSource
        def fetch(_, position, key):
            try:
                data = source(position)
                if type(data) is not bytes or len(data) != _Native.TWIC_CCL_FASCN_BYTES:
                    raise ValueError("expected a 25-byte FASC-N")
                ffi.memmove(key, data, len(data))
                return Status.OK
            except BaseException as error:
                self._callback_error = error
                return Status.SOURCE_ERROR

        self._call("twic_ccl_index_prepare", count, limit, fetch, None)

    def contains(self, fascn: bytes, max_reads: int) -> bool:
        """Bound the number of keys inspected by binary search."""
        return self._contains("twic_ccl_index_contains", fascn, max_reads)


class _EmptyCclStore(RuntimeError):
    pass


class _CclLease(_StoreBound):
    def __init__(self, *args):
        raise TypeError("obtain CCL handles through store.prepare() or store.acquire()")


class PreparedCcl(_CclLease):
    """Publish once. Leaving the block discards an unpublished update."""

    def publish(self, expected_revision: int) -> None:
        """Activate this update at the expected revision. A stale revision raises StaleCclError."""
        with self._store._lock:
            if self._slot is None:
                raise RuntimeError("CCL update already published or discarded")
            self._store._call("twic_ccl_store_publish", self._slot, _ccl_size(expected_revision))
            self._slot = None


class TwicCclReader(_CclLease):
    """The metadata belongs to this revision. Repeat a stale lookup on a new reader."""

    @property
    def slot(self) -> int:
        """Return the pinned storage slot. Access after release raises RuntimeError."""
        with self._store._lock:
            if self._slot is None:
                raise RuntimeError("CCL reader released")
            return self._slot.value

    @property
    def revision(self) -> int:
        """Return the publication revision to compare when replacing this list."""
        return self._revision.value

    @property
    def published_at(self) -> int:
        """Return the publication time supplied with this image, in Unix seconds."""
        return self._published.value

    @property
    def received_at(self) -> int:
        """Return the local receipt time supplied with this image, in Unix seconds."""
        return self._received.value

    def contains(self, fascn: bytes, max_reads: int) -> bool:
        """Look up a binary FASC-N within max_reads. Reacquire on StaleCclError."""
        with self._store._lock:
            if self._slot is None:
                raise RuntimeError("CCL reader released")
            return self._store._contains("twic_ccl_snapshot_contains", fascn, max_reads, self._slot)


class TwicCclStore(_CclWorkspace):
    """Bounded publication storage. Serialize transitions while allowing overlapping readers."""

    def __init__(self, crypto, slots, records_per_slot):
        slots, capacity = _ccl_size(slots), _ccl_size(records_per_slot)
        self._create(crypto, crypto._ops["twic_ccl_store_size"](slots, capacity),
                     crypto._ops["twic_ccl_store_alignment"]())
        self._active = 0
        self._call("twic_ccl_store_init", slots, capacity)

    def close(self) -> None:
        """Clear the store. Release all readers and prepared updates first or RuntimeError is
        raised.
        """
        with self._lock:
            if self._active:
                raise RuntimeError("release CCL readers and updates before closing")
            super().close()

    @contextmanager
    def prepare(self, slot: int, image: bytes, *, published_at: int,
                received_at: int) -> Iterator[PreparedCcl]:
        """Stage a sorted image and the trusted Unix timestamps bound to that image."""
        update = object.__new__(PreparedCcl)
        update._store, update._slot = self, _ccl_size(slot)
        with self._lock:
            self._call("twic_ccl_store_prepare", update._slot, _Span.borrow(image),
                       _unsigned(published_at, (1 << 64) - 1), _unsigned(received_at, (1 << 64) - 1))
            self._active += 1
        try:
            yield update
        finally:
            with self._lock:
                if update._slot is not None:
                    self._call("twic_ccl_store_discard", update._slot)
                    update._slot = None
                self._active -= 1

    @contextmanager
    def acquire(self) -> Iterator[Optional[TwicCclReader]]:
        """Yield None before the first publication. Release the reader on block exit."""
        reader = object.__new__(TwicCclReader)
        reader._store = self
        reader._slot, reader._revision = ffi.c_size_t(), ffi.c_size_t()
        reader._published, reader._received = ffi.c_uint64(), ffi.c_uint64()
        try:
            with self._lock:
                self._call("twic_ccl_store_acquire", ffi.byref(reader._slot),
                           ffi.byref(reader._revision), ffi.byref(reader._published),
                           ffi.byref(reader._received))
                self._active += 1
        except _EmptyCclStore:
            yield None
            return
        try:
            yield reader
        finally:
            with self._lock:
                self._call("twic_ccl_store_release", reader._slot)
                reader._slot = None
                self._active -= 1


class PreparedTrust(_StoreBound):
    """A single update. Leaving the prepare block discards unpublished records."""

    def __init__(self, store):
        self._store = store
        self._slot = None

    def publish(self, expected_revision: int) -> None:
        """Publish at revision zero initially. A stale revision leaves the update pending."""
        expected = _unsigned(expected_revision, ffi.c_size_t(-1).value)
        with self._store._lock:
            if self._slot is None:
                raise RuntimeError("trust update already published or discarded")
            status = self._store._store_call("publish", self._slot, expected)
            if status == Status.STALE:
                raise StaleRevisionError("trust store revision changed")
            _check(status, "trust publication")
            self._slot = None


class TrustReader(_StoreBound):
    """One pinned publication. Access the records inside the acquire block."""

    def __init__(self, store):
        self._store = store
        self._revision = ffi.c_size_t()
        self._records = _Trust()
        self._owned = None
        self._trust = None

    @property
    def revision(self) -> int:
        """Return the revision pinned by acquire(), for use as the next expected_revision."""
        return self._revision.value

    def _owned_records(self) -> TrustRecords:
        # Call under the store lock so release cannot invalidate a span mid-copy.
        def copy_records(spans, count):
            return tuple(ffi.string_at(spans[i].data, spans[i].length) for i in range(count))

        records = self._records
        if records is None:
            raise RuntimeError("trust reader released")
        if self._owned is None:
            self._owned = TrustRecords(copy_records(records.anchors, records.anchor_count),
                                       copy_records(records.candidates, records.candidate_count),
                                       copy_records(records.crls, records.crl_count))
        return self._owned

    @property
    def records(self) -> TrustRecords:
        """Copy every list on first access, including candidates and CRLs without anchors."""
        with self._store._lock:
            return self._owned_records()

    @property
    def trust(self) -> Optional[Trust]:
        """Return validation inputs sharing the copied DER, or None when no anchors remain."""
        with self._store._lock:
            records = self._owned_records()
            if self._trust is None and records.anchors:
                self._trust = Trust(records.anchors, records.candidates, records.crls)
            return self._trust


class X509Store(_StoreBound):
    """Thread-safe, bounded publications. Only the application can authorize trust changes."""

    def __init__(self, crypto, slots: int, bytes_per_slot: int):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace storage used by trust readers")
        size = crypto.x509_store_size(slots, bytes_per_slot)
        self._ops = crypto._ops
        alignment = self._ops["x509_store_alignment"]()
        if not alignment:
            raise NotImplementedError("X.509 store unavailable in this build")
        if not size or size > sys.maxsize - alignment + 1:
            raise ValueError("invalid X.509 store capacity")
        self._lock = Lock()
        self._storage, self._workspace = _aligned_workspace(size, alignment)
        _check(self._store_call("init", slots, bytes_per_slot), "trust store initialization")

    def _store_call(self, name, *args):
        return self._ops[f"x509_store_{name}"](ffi.byref(self._workspace), *args)

    @contextmanager
    def prepare(self, trust: Optional[TrustRecords]) -> Iterator[PreparedTrust]:
        """Stage a copy of the records, or None to remove trust. Discard on exit unless published."""
        if trust is not None and not isinstance(trust, TrustRecords):
            raise TypeError("expected TrustRecords, Trust or None")
        records = None if trust is None else trust._records()
        update = PreparedTrust(self)
        slot = ffi.c_size_t()
        with self._lock:
            _check(self._store_call("prepare", records, ffi.byref(slot)), "trust preparation")
            update._slot = slot
        try:
            yield update
        finally:
            with self._lock:
                if update._slot is not None:
                    _check(self._store_call("discard", update._slot), "trust discard")
                    update._slot = None

    @contextmanager
    def acquire(self) -> Iterator[Optional[TrustReader]]:
        """Pin the current revision until block exit. Yield None before the first publication."""
        slot = ffi.c_size_t()
        reader = TrustReader(self)
        with self._lock:
            status = self._store_call("acquire", ffi.byref(slot), ffi.byref(reader._revision),
                                ffi.byref(reader._records))
        if status == Status.END:
            yield None
            return
        _check(status, "trust acquisition")
        try:
            yield reader
        finally:
            with self._lock:
                reader._records = None
                reader._owned = None
                reader._trust = None
                _check(self._store_call("release", slot), "trust release")


class CmsReport(NamedTuple):
    """CMS validation result. Check revocation_checked when policy allows missing evidence."""

    revocation_checked: bool
    remaining: int


class CertificateReport(NamedTuple):
    """Trust anchor index, revocation coverage and work left after path validation."""

    anchor_index: int
    revocation_checked: bool
    remaining: int


class CardProfile(IntEnum):
    """Select PIV, TWIC, PIV-I or CIV object and authentication rules for this card."""

    PIV = _Host.CARD_PIV
    TWIC_LEGACY = _Host.CARD_TWIC_LEGACY
    TWIC_NEXGEN = _Host.CARD_TWIC_NEXGEN
    PIVI = _Host.CARD_PIVI
    CIV = _Host.CARD_CIV


class PivRsaPadding(IntEnum):
    """RSA signature encoding used for a card proof. Select it from the card's profile."""

    PKCS1_V15 = _Native.PIV_RSA_PKCS1_V15
    PSS = _Native.PIV_RSA_PSS


@dataclass(frozen=True)
class PivKeyPolicy:
    """RSA-1024 requires explicit selection and a legacy TWIC profile."""

    at: datetime
    profile: CardProfile
    rsa_padding: PivRsaPadding = PivRsaPadding.PKCS1_V15
    allow_rsa1024: bool = False

    def _fields(self):
        if not isinstance(self.profile, CardProfile) or not isinstance(self.rsa_padding, PivRsaPadding):
            raise TypeError("expected CardProfile and PivRsaPadding")
        if not isinstance(self.allow_rsa1024, bool):
            raise TypeError("expected a boolean for allow_rsa1024")
        return (ffi.c_uint32 * 9)(*_utc_fields(self.at), self.profile, self.rsa_padding, self.allow_rsa1024)


class PivProofKey(IntEnum):
    """Single key slot whose possession the live card will prove."""

    PIV_AUTHENTICATION = _Native.PIV_KEY_PIV_AUTHENTICATION
    DIGITAL_SIGNATURE = _Native.PIV_KEY_DIGITAL_SIGNATURE
    CARD_AUTHENTICATION = _Native.PIV_KEY_CARD_AUTHENTICATION


class NexgenProofRoute(IntEnum):
    """Select the TWIC application or the PIV alternate after validating the TWIC identity."""

    TWIC_APPLICATION = _Native.TWIC_NEXGEN_PROOF_TWIC_APPLICATION
    PIV_ALTERNATE = _Native.TWIC_NEXGEN_PROOF_PIV_ALTERNATE


class NexgenProofAlgorithm(IntEnum):
    """Card Authentication signature scheme agreed for a TWIC NEXGEN proof."""

    ECDSA_P384 = _Native.TWIC_NEXGEN_PROOF_ECDSA_P384
    RSA_2048_PKCS1_V15 = _Native.TWIC_NEXGEN_PROOF_RSA_2048_PKCS1_V15
    RSA_2048_PSS = _Native.TWIC_NEXGEN_PROOF_RSA_2048_PSS


class PivKeyParameters(NamedTuple):
    """Selected proof scheme and digest. For PSS, salt_length is in bytes."""

    algorithm: int
    scheme: "ChallengeScheme"
    digest: Digest
    mgf_hash: Optional[Digest]
    salt_length: int
    remaining: int


class _PivProofMixin:
    def prove_key(self, certificate: bytes, policy: PivKeyPolicy, key: PivProofKey,
                  limits: ParseLimits, *, entropy=os.urandom) -> bool:
        """Verify a fresh signature with the validated certificate for the selected key."""
        if not isinstance(policy, PivKeyPolicy) or not isinstance(key, PivProofKey):
            raise TypeError("expected PivKeyPolicy and PivProofKey")
        bounds, _ = _parse_limits(limits)
        budget = ffi.c_uint32(_uint32(limits.work))
        source = _entropy_source(entropy)
        return self._call("piv_key_prove", _Span.borrow(certificate), policy._fields(), key,
                          bounds, ffi.byref(source), ffi.byref(budget), allow_invalid=True)

    def prove_nexgen_key(self, certificate: bytes, route: NexgenProofRoute,
                         algorithm: NexgenProofAlgorithm, limits: ParseLimits, *,
                         entropy=os.urandom) -> bool:
        """Verify NEXGEN card authentication. The alternate route requires validated TWIC identity."""
        if not isinstance(route, NexgenProofRoute) or not isinstance(algorithm, NexgenProofAlgorithm):
            raise TypeError("expected NexgenProofRoute and NexgenProofAlgorithm")
        bounds, _ = _parse_limits(limits)
        budget = ffi.c_uint32(_uint32(limits.work))
        source = _entropy_source(entropy)
        return self._call("twic_nexgen_key_prove", _Span.borrow(certificate), route, algorithm,
                          bounds, ffi.byref(source), ffi.byref(budget), allow_invalid=True)


class PivApplication(IntEnum):
    """Application selected on the current link. NONE means no application is selected."""

    NONE = _Native.PIV_APPLICATION_NONE
    PIV = _Native.PIV_APPLICATION_PIV
    TWIC = _Native.PIV_APPLICATION_TWIC


class PivCheckKind(IntEnum):
    """Check performed on a card or object."""

    MANDATORY_OBJECT = _Native.PIV_CHECK_MANDATORY_OBJECT
    CERTIFICATE_PATH = _Native.PIV_CHECK_CERTIFICATE_PATH
    REVOCATION = _Native.PIV_CHECK_REVOCATION
    """Determine certificate status from the configured evidence."""
    CERTIFICATE_IDENTIFIERS = _Native.PIV_CHECK_CERTIFICATE_IDENTIFIERS
    CHUID = _Native.PIV_CHECK_CHUID
    SECURITY_SIGNATURE = _Native.PIV_CHECK_SECURITY_SIGNATURE
    SECURITY_DIGEST = _Native.PIV_CHECK_SECURITY_DIGEST
    BIOMETRIC = _Native.PIV_CHECK_BIOMETRIC
    PRINTED_EXPIRATION = _Native.PIV_CHECK_PRINTED_EXPIRATION
    DISCOVERY_CONSISTENCY = _Native.PIV_CHECK_DISCOVERY_CONSISTENCY
    SM_SIGNER = _Native.PIV_CHECK_SM_SIGNER
    SM_CVC = _Native.PIV_CHECK_SM_CVC
    KEY_PROOF = _Native.PIV_CHECK_KEY_PROOF
    COPY_MATCH = _Native.PIV_CHECK_COPY_MATCH


class PivCheckOutcome(IntEnum):
    """Result of one check. Only Passed satisfies a requirement."""

    PASSED = _Native.PIV_CHECK_PASSED
    FAILED = _Native.PIV_CHECK_FAILED
    NOT_CHECKABLE = _Native.PIV_CHECK_NOT_CHECKABLE


class PivCheckReason(IntEnum):
    """Reason a check was unavailable or failed."""

    NONE = _Native.PIV_REASON_NONE
    ABSENT = _Native.PIV_REASON_ABSENT
    EMPTY = _Native.PIV_REASON_EMPTY
    RESTRICTED = _Native.PIV_REASON_RESTRICTED
    DENIED = _Native.PIV_REASON_DENIED
    NO_EVIDENCE = _Native.PIV_REASON_NO_EVIDENCE
    UNSUPPORTED = _Native.PIV_REASON_UNSUPPORTED
    DEPENDENCY = _Native.PIV_REASON_DEPENDENCY
    NOT_REQUESTED = _Native.PIV_REASON_NOT_REQUESTED
    LIMIT = _Native.PIV_REASON_LIMIT
    CARD_STATUS = _Native.PIV_REASON_CARD_STATUS
    OVERSIZED = _Native.PIV_REASON_OVERSIZED


class PivResponse(NamedTuple):
    """A captured GET DATA result. Omit the trailing status from data."""

    container: int
    data: bytes
    """Captured GET DATA response bytes with SW1 and SW2 removed."""
    status: int = 0x9000
    """Combined status word from the same response."""


class PivRequirementCheck(NamedTuple):
    """A zero key or container selects every matching entry."""

    kind: PivCheckKind
    key_reference: int = 0
    container: int = 0


class PivCheck(NamedTuple):
    """Result for one requirement. Use PivCardReport.accepted for the overall decision."""

    kind: PivCheckKind
    key_reference: int
    container: int
    outcome: PivCheckOutcome
    reason: PivCheckReason
    status: Status
    """Native operation status, separate from the card's status word."""
    card_status: int
    """Status word reported by the card for this check."""


class PivCardReport(NamedTuple):
    """First matches follow requirement order. Only accepted is the policy decision."""

    accepted: bool
    """Overall result of applying the requested policy to this inventory."""
    remaining: int
    checks: tuple[PivCheck, ...]
    first_matches: tuple[Optional[PivCheck], ...]
    """One result per requested requirement, or None where no entry matched."""


class PivCommand(IntEnum):
    """Command context for interpreting the card's status word."""

    SELECT = _Native.PIV_COMMAND_SELECT
    GET_DATA = _Native.PIV_COMMAND_GET_DATA
    VERIFY = _Native.PIV_COMMAND_VERIFY
    GENERAL_AUTHENTICATE = _Native.PIV_COMMAND_GENERAL_AUTHENTICATE


class PivStatus(IntEnum):
    """Decoded card status. OTHER preserves the distinction from a known success or failure."""

    SUCCESS = _Native.PIV_SW_SUCCESS
    END_OF_OBJECT = _Native.PIV_SW_END_OF_OBJECT
    VERIFY_FAILED = _Native.PIV_SW_VERIFY_FAILED
    SM_UNSUPPORTED = _Native.PIV_SW_SM_UNSUPPORTED
    SECURITY_STATUS = _Native.PIV_SW_SECURITY_STATUS
    BLOCKED = _Native.PIV_SW_BLOCKED
    SM_MISSING = _Native.PIV_SW_SM_MISSING
    SM_INCORRECT = _Native.PIV_SW_SM_INCORRECT
    WRONG_DATA = _Native.PIV_SW_WRONG_DATA
    NOT_SUPPORTED = _Native.PIV_SW_NOT_SUPPORTED
    NOT_FOUND = _Native.PIV_SW_NOT_FOUND
    NO_MEMORY = _Native.PIV_SW_NO_MEMORY
    WRONG_P1P2 = _Native.PIV_SW_WRONG_P1P2
    REFERENCE_NOT_FOUND = _Native.PIV_SW_REFERENCE_NOT_FOUND
    OTHER = _Native.PIV_SW_OTHER


class PivCommandStatus(NamedTuple):
    """Decoded status with optional retries. None means no count was reported, zero means none left."""

    status: PivStatus
    retries: Optional[int]


class PivApplicationInfo(NamedTuple):
    """Borrowed SELECT fields, command and response byte limits, and the advertised card profile."""

    aid: memoryview
    label: Optional[memoryview]
    url: Optional[memoryview]
    algorithms: Optional[memoryview]
    max_command_bytes: int
    max_response_bytes: int
    profile: CardProfile
    sm_suite: Optional[int]

    @property
    def version(self) -> memoryview:
        """The encoded version and subversion bytes from the selected AID."""
        return self.aid[-2:]


class PivIdentifiers(NamedTuple):
    """Fields borrowed from DER GeneralNames or the source certificate."""
    fascn: Optional[memoryview]
    fascn_oid: Optional[memoryview]
    uuid_urn: Optional[memoryview]
    cardholder_uuid_urn: Optional[memoryview]


class PivCertificateIdentity(NamedTuple):
    """Parsed profile fields. Check signature and trust separately."""
    identifiers: PivIdentifiers
    extended_key_usage: Optional[memoryview]
    not_after: datetime
    required_key_usage: CertificateKeyUsage


def _twic_reader_flag(value):
    if type(value) is not bool:
        raise TypeError("expected a boolean TWIC policy")
    return int(value)


class PivObjectKind(IntEnum):
    """Catalog object category. Several key slots can have the same certificate object kind."""

    CCC = _Native.PIV_KIND_CCC
    CHUID = _Native.PIV_KIND_CHUID
    UNSIGNED_CHUID = _Native.PIV_KIND_UNSIGNED_CHUID
    CERTIFICATE = _Native.PIV_KIND_CERTIFICATE
    FINGERPRINTS = _Native.PIV_KIND_FINGERPRINTS
    FACE = _Native.PIV_KIND_FACE
    IRIS = _Native.PIV_KIND_IRIS
    SECURITY = _Native.PIV_KIND_SECURITY
    PRINTED = _Native.PIV_KIND_PRINTED
    DISCOVERY = _Native.PIV_KIND_DISCOVERY
    KEY_HISTORY = _Native.PIV_KIND_KEY_HISTORY
    BIT_GROUP = _Native.PIV_KIND_BIT_GROUP
    SM_SIGNER = _Native.PIV_KIND_SM_SIGNER
    PAIRING_CODE = _Native.PIV_KIND_PAIRING_CODE
    TWIC_PRIVACY_KEY = _Native.PIV_KIND_TWIC_PRIVACY_KEY
    TWIC_PERSONAL = _Native.PIV_KIND_TWIC_PERSONAL
    TWIC_SIGNATURE_IMAGE = _Native.PIV_KIND_TWIC_SIGNATURE_IMAGE


class PivAccess(IntEnum):
    """Access condition for a card object, including PIN, biometric and virtual contact rules."""

    ALWAYS = _Native.PIV_ACCESS_ALWAYS
    PIN = _Native.PIV_ACCESS_PIN
    PIN_OR_OCC = _Native.PIV_ACCESS_PIN_OR_OCC
    VCI = _Native.PIV_ACCESS_VCI
    VCI_PIN = _Native.PIV_ACCESS_VCI_PIN
    VCI_PIN_OR_OCC = _Native.PIV_ACCESS_VCI_PIN_OR_OCC
    NEVER = _Native.PIV_ACCESS_NEVER


class PivRequirement(IntEnum):
    """Presence requirement for this object within the selected card profile."""

    MANDATORY = _Native.PIV_MANDATORY
    CONDITIONAL = _Native.PIV_CONDITIONAL
    OPTIONAL = _Native.PIV_OPTIONAL


class PivObjectInfo(NamedTuple):
    """Catalog metadata. The tag is encoded for GET DATA. Capacity is in bytes."""

    tag: bytes
    kind: PivObjectKind
    contact: PivAccess
    contactless: PivAccess
    requirement: PivRequirement
    key_reference: Optional[int]
    flags: int
    container: int
    minimum_capacity: int

    @property
    def secret(self) -> bool:
        """The object contains secret material."""
        return bool(self.flags & _Native.PIV_OBJECT_SECRET)


@dataclass(frozen=True)
class PivCatalog(Sequence[PivObjectInfo]):
    """Readable object definitions in native table order. No card access occurs."""

    _crypto: "Crypto" = field(repr=False)
    application: PivApplication
    profile: CardProfile

    def __post_init__(self):
        if not isinstance(self.application, PivApplication) or not isinstance(self.profile, CardProfile):
            raise TypeError("expected PivApplication and CardProfile")

    def __len__(self) -> int:
        return self._crypto._ops["piv_catalog_count"](self.application, self.profile)

    def _lookup(self, operation, selector) -> Optional[PivObjectInfo]:
        row = (ffi.c_size_t * _Host.PIV_CATALOG_ENTRIES)()
        status = operation(self.application, self.profile, selector, row, len(row))
        if status == Status.END:
            return None
        _check(status, "PIV catalog")
        if not 1 <= row[0] <= 3:
            raise RuntimeError("invalid native catalog tag length")
        return PivObjectInfo(bytes(row[1:1 + row[0]]), PivObjectKind(row[4]), PivAccess(row[5]),
                             PivAccess(row[6]), PivRequirement(row[7]), row[8] or None, *row[9:])

    def __getitem__(self, index):
        if isinstance(index, slice):
            return tuple(self[i] for i in range(*index.indices(len(self))))
        position = operator.index(index)
        if position < 0:
            position += len(self)
        if not 0 <= position <= sys.maxsize:
            raise IndexError(index)
        entry = self._lookup(self._crypto._ops["piv_catalog_at"], position)
        if entry is None:
            raise IndexError(index)
        return entry

    def find(self, tag: Union[bytes, memoryview]) -> Optional[PivObjectInfo]:
        """Find an encoded tag or return None. Disabled catalogs raise NotImplementedError."""
        return self._lookup(self._crypto._ops["piv_catalog_find"], _field_span(tag))


class PivOidProfile(IntEnum):
    """The credential profile that determines which identifiers are recognized."""

    ONLY = _Native.PIV_OIDS_ONLY
    TWIC_COMPATIBLE = _Native.PIV_OIDS_TWIC_COMPATIBLE
    PIVI = _Native.PIV_OIDS_PIVI
    CIV = _Native.PIV_OIDS_CIV


class PivOid(IntEnum):
    """Registered identifier roles. Several identifiers may share a role."""

    UNKNOWN = _Native.PIV_OID_UNKNOWN
    POLICY_DIGITAL_SIGNATURE = _Native.PIV_OID_POLICY_DIGITAL_SIGNATURE
    POLICY_COMMON = _Native.PIV_OID_POLICY_COMMON
    POLICY_DEVICES = _Native.PIV_OID_POLICY_DEVICES
    POLICY_AUTHENTICATION = _Native.PIV_OID_POLICY_AUTHENTICATION
    POLICY_CARD_AUTHENTICATION = _Native.PIV_OID_POLICY_CARD_AUTHENTICATION
    CHUID_CONTENT = _Native.PIV_OID_CHUID_CONTENT
    BIOMETRIC_CONTENT = _Native.PIV_OID_BIOMETRIC_CONTENT
    SIGNER_NAME = _Native.PIV_OID_SIGNER_NAME
    FASCN = _Native.PIV_OID_FASCN
    CONTENT_SIGNING = _Native.PIV_OID_CONTENT_SIGNING
    CARD_AUTHENTICATION = _Native.PIV_OID_CARD_AUTHENTICATION
    BACKGROUND_CHECK = _Native.PIV_OID_BACKGROUND_CHECK
    POLICY_CONTENT_SIGNING = _Native.PIV_OID_POLICY_CONTENT_SIGNING
    POLICY_SOFTWARE = _Native.PIV_OID_POLICY_SOFTWARE


class PivCertificateProfile(IntEnum):
    """Select the certificate container rules for a slot, TWIC object or secure messaging signer."""

    SLOT = _Native.PIV_CERTIFICATE_SLOT
    TWIC = _Native.PIV_CERTIFICATE_TWIC
    SM_SIGNER = _Native.PIV_CERTIFICATE_SM_SIGNER


class PivCertificateCompression(IntEnum):
    """Indicates whether the certificate bytes need GZIP decoding before X.509 parsing."""

    PLAIN = _Native.PIV_CERTIFICATE_PLAIN
    GZIP = _Native.PIV_CERTIFICATE_GZIP


class PivCertificate(NamedTuple):
    """Borrowed fields. Compression describes the original certificate value."""

    certificate: memoryview
    intermediate_cvc: Optional[memoryview]
    mscuid: Optional[memoryview]
    compression: PivCertificateCompression

    @classmethod
    def _from_layout(cls, container, row, output=None):
        compression = PivCertificateCompression(row[6])
        source = container
        if output is not None and compression == PivCertificateCompression.GZIP:
            source = memoryview(output).toreadonly()
        certificate, = _borrowed_fields(source, row[:2])
        return cls(certificate, *_borrowed_fields(container, row[2:6]), compression)


def _piv_certificate_options(profile, maximum):
    if not isinstance(profile, PivCertificateProfile):
        raise TypeError("expected a PivCertificateProfile")
    if not _unsigned(maximum, ffi.c_size_t(-1).value):
        raise ValueError("expected a positive certificate size limit")
    return profile, maximum


class PivObjectProfile(IntEnum):
    """Rules for interpreting Discovery, Printed Information and facial records."""

    PIV = _Native.PIV_DISCOVERY_PIV
    TWIC = _Native.PIV_DISCOVERY_TWIC


class PivPinPolicy(IntFlag):
    """Card-advertised verification options. Authenticate the discovery object before relying on
    them.
    """

    PIV_PIN = _Native.PIV_POLICY_PIV_PIN
    GLOBAL_PIN = _Native.PIV_POLICY_GLOBAL_PIN
    OCC = _Native.PIV_POLICY_OCC
    VCI = _Native.PIV_POLICY_VCI
    VCI_WITHOUT_PAIRING = _Native.PIV_POLICY_VCI_WITHOUT_PAIRING


class PivPinPreference(IntEnum):
    """Preferred PIN reference advertised by the discovery object, if any."""

    NONE = _Native.PIV_PREFERENCE_NONE
    PIV = _Native.PIV_PREFERENCE_PIV_PIN
    GLOBAL = _Native.PIV_PREFERENCE_GLOBAL_PIN


class PivPinReference(IntEnum):
    """Key references from SP 800-73-5 Part 1, Table 4."""

    GLOBAL = _Native.PIV_REFERENCE_GLOBAL
    PIV = _Native.PIV_REFERENCE_PIV


class PivDiscovery(NamedTuple):
    """Unauthenticated policy. The reference is None when selection is disabled."""

    aid: memoryview
    policy: PivPinPolicy
    preference: PivPinPreference
    pin_reference: Optional[PivPinReference]


class PivPrinted(NamedTuple):
    """Borrowed text fields and their parsed date. None marks an absent organization line."""

    name: memoryview
    employee_affiliation: memoryview
    expiration_text: memoryview
    card_serial_number: memoryview
    issuer_identification: memoryview
    organization_1: Optional[memoryview]
    organization_2: Optional[memoryview]
    expiration: date


def _piv_object_profile(profile):
    if not isinstance(profile, PivObjectProfile):
        raise TypeError("expected a PivObjectProfile")
    return profile


class PivCbeffFormat(IntEnum):
    """Biometric record format inferred from CBEFF identifiers. UNKNOWN requires separate handling."""

    UNKNOWN = _Native.PIV_CBEFF_FORMAT_UNKNOWN
    FINGERPRINT_IMAGE = _Native.PIV_CBEFF_FINGERPRINT_IMAGE
    FINGERPRINT_TEMPLATE = _Native.PIV_CBEFF_FINGERPRINT_TEMPLATE
    IRIS_IMAGE = _Native.PIV_CBEFF_IRIS_IMAGE
    FACE_IMAGE = _Native.PIV_CBEFF_FACE_IMAGE


@dataclass(frozen=True, repr=False)
class PivCbeff:
    """Borrowed fields of a BC value. The signed bytes include the 88-byte header."""

    signed_content: memoryview
    record: memoryview
    signature: memoryview
    fascn: memoryview


@dataclass(frozen=True, repr=False)
class PivCbeffMetadata:
    """Header fields with UTC timestamps and quality in the range -2 through 100."""

    creator: memoryview
    format_owner: int
    format_type: int
    biometric_type: int
    data_type: int
    quality: int
    encrypted: bool
    created: datetime
    valid_from: datetime
    valid_until: datetime


@dataclass(frozen=True)
class PivFingerprint:
    """Dimensions and product information from an INCITS 378 template."""

    encoded: memoryview = field(repr=False)
    product_owner: int
    product_type: int
    capture_equipment: int
    width: int
    height: int
    view_count: int


@dataclass(frozen=True)
class PivFaceImage:
    """A borrowed image and its INCITS 385 block fields."""

    image: memoryview = field(repr=False)
    feature_count: int
    width: int
    height: int
    device_type: int
    quality: int
    image_type: int
    encoding: int
    color_space: int
    source_type: int


@dataclass(frozen=True)
class PivFace:
    """An INCITS 385 record checked under the selected card profile."""

    _crypto: "Crypto" = field(repr=False)
    encoded: memoryview = field(repr=False)
    profile: PivObjectProfile
    image_count: int

    def image(self, index: int) -> PivFaceImage:
        """Recheck the record and read a zero-based image. Out-of-range indices raise IndexError."""
        position = operator.index(index)
        if not 0 <= position < self.image_count or position > sys.maxsize:
            raise IndexError(index)
        row = _piv_object(self._crypto._ops["piv_face_image_read"], self.encoded,
                          _Host.PIV_FACE_IMAGE_ENTRIES, _piv_object_profile(self.profile), position)
        return PivFaceImage(*_borrowed_fields(self.encoded, row[:2]), *row[2:])


class PivCcc(NamedTuple):
    """Card Capability Container fields. Empty one-byte fields become None."""

    card_identifier: memoryview
    card_url: memoryview
    access_control_rules: memoryview
    container_version: Optional[int]
    grammar_version: Optional[int]
    pkcs15: Optional[int]
    data_model: int


class PivKeyHistory(NamedTuple):
    """Retired key counts by certificate location and an optional borrowed URL."""

    on_card: int
    off_card: int
    url: Optional[memoryview]


class PivBitGroup(NamedTuple):
    """Borrowed 7F60 contents in card order."""

    templates: tuple[memoryview, ...]

    @property
    def fingers(self) -> int:
        """Count the biometric information templates present in the group."""
        return len(self.templates)


def _piv_object(operation, encoded, entries, *options):
    row = (ffi.c_size_t * entries)()
    _check_encoding(operation(_field_span(encoded), *options, row, len(row)), "PIV object")
    return row


class EacAlgorithm(IntEnum):
    """Interpret an EAC public key as a signature or key agreement key according to its OID."""

    RSA_V15 = _Native.EAC_RSA_V15
    RSA_PSS = _Native.EAC_RSA_PSS
    ECDSA = _Native.EAC_ECDSA
    ECDH = _Native.EAC_ECDH


class EacRole(IntEnum):
    """Position in the EAC chain, from the country authority through a verifier to a terminal."""

    TERMINAL = _Native.EAC_TERMINAL
    DV_FOREIGN = _Native.EAC_DV_FOREIGN
    DV_DOMESTIC = _Native.EAC_DV_DOMESTIC
    CVCA = _Native.EAC_CVCA


class EacTerminalType(IntEnum):
    """Terminal category that determines how to interpret the certificate's access rights."""

    IS = _Native.EAC_IS
    AT = _Native.EAC_AT
    ST = _Native.EAC_ST


class EacCvcPublicKey(NamedTuple):
    """Borrowed key components. Absent fields, including omitted EC parameters, are None."""

    oid: memoryview
    modulus: Optional[memoryview]
    exponent: Optional[memoryview]
    p: Optional[memoryview]
    a: Optional[memoryview]
    b: Optional[memoryview]
    generator: Optional[memoryview]
    order: Optional[memoryview]
    point: Optional[memoryview]
    cofactor: Optional[memoryview]
    algorithm: EacAlgorithm
    hash_bits: int
    has_domain: bool

    @classmethod
    def _from_layout(cls, encoded, row):
        return cls(*_borrowed_fields(encoded, row[:-3]), EacAlgorithm(row[-3]), row[-2], bool(row[-1]))


class EacCvc(NamedTuple):
    """One EAC certificate, including the exact encoded body covered by the signature."""

    encoded: memoryview
    signed_data: memoryview
    issuer: memoryview
    holder: memoryview
    authorization_oid: memoryview
    authorization: memoryview
    extensions: Optional[memoryview]
    signature: memoryview
    effective: date
    expiration: date
    role: EacRole
    terminal_type: EacTerminalType
    public_key: EacCvcPublicKey


class EacCvcExtension(NamedTuple):
    """Borrowed OID contents and the encoded fields following the OID."""

    oid: memoryview
    fields: memoryview


class PivCvcRole(IntEnum):
    """Identify the card application certificate or its intermediate in the PIV CVC chain."""

    CARD_APPLICATION = _Native.PIV_CVC_CARD_APPLICATION
    INTERMEDIATE = _Native.PIV_CVC_INTERMEDIATE


class PivCvc(NamedTuple):
    """Fields borrow the original 7F21 certificate, including the exact signed bytes."""

    signed_data: memoryview
    issuer: memoryview
    subject: memoryview
    curve_oid: memoryview
    public_key: memoryview
    signature_algorithm: DerAlgorithmIdentifier
    signature: memoryview
    ecdsa: DerSignaturePair
    key_bits: int
    role: PivCvcRole

    @classmethod
    def _from_layout(cls, encoded, layout):
        signed, issuer, subject, curve, key, oid, params, signature, r, s = _borrowed_fields(encoded, layout[:-2])
        return cls(signed, issuer, subject, curve, key, DerAlgorithmIdentifier(oid, params),
                   signature, DerSignaturePair(r, s), layout[-2], PivCvcRole(layout[-1]))


class PivCvcReport(NamedTuple):
    """Validated card certificate and remaining work units. Keep the original certificate bytes
    stable.
    """

    card: PivCvc
    remaining: int


def _cvc_chain(card, signer, curve, intermediate, expected_uuid):
    if not isinstance(curve, Curve):
        raise TypeError("expected a Curve")
    return (_Span.borrow(card), _Span.borrow(intermediate), _Span.borrow(expected_uuid),
            _Span.borrow(signer), curve)


def _check_validation(status):
    if status in (Status.ARGUMENT, Status.LIMIT):
        raise _native_error(status, "validation")
    if status:
        raise ValidationError(status)


class CardKey(IntEnum):
    """PIV certificate slot to validate. Use 9A for PIV Authentication and 9E for Card
    Authentication.
    """

    PIV_AUTHENTICATION = 0x9a
    CARD_AUTHENTICATION = 0x9e


class CardCertificateReport(NamedTuple):
    """Authenticated identifiers borrow the original DER certificate."""
    validation: CertificateReport
    fascn: Optional[memoryview]
    fascn_oid: Optional[memoryview]
    uuid_urn: Optional[memoryview]
    cardholder_uuid_urn: Optional[memoryview]


def _entropy_source(source):
    @_EntropyFill
    def fill(_, output, length):
        try:
            data = source(length)
            if type(data) is not bytes or len(data) != length:
                return Status.ENTROPY
            ffi.memmove(output, data, length)
            return Status.OK
        except BaseException:
            return Status.ENTROPY

    return _Entropy(fill, None)


def _piv_requirements(required):
    rules = _validation_inputs(required, _Host.PIV_REQUIREMENTS_MAX)
    if not all(isinstance(r, PivRequirementCheck) and isinstance(r.kind, PivCheckKind) for r in rules):
        raise TypeError("expected PivRequirementCheck records")
    policy = (ffi.c_uint16 * (3 * len(rules)))(
        *(_unsigned(int(v) if isinstance(v, PivCheckKind) else v, 65535) for r in rules for v in r))
    width = _Host.PIV_CHECK_FIELDS
    start = 3 + len(rules)
    row = (ffi.c_size_t * (start + width * _Host.PIV_REQUIREMENTS_MAX))()
    return policy, len(rules), row


def _piv_report(row, count):
    start = 3 + count
    width = _Host.PIV_CHECK_FIELDS
    if row[2] > _Host.PIV_REQUIREMENTS_MAX:
        raise RuntimeError("invalid check count")
    checks = tuple(PivCheck(PivCheckKind(row[i]), row[i + 1], row[i + 2],
                           PivCheckOutcome(row[i + 3]), PivCheckReason(row[i + 4]),
                           Status(row[i + 5]), row[i + 6])
                   for i in range(start, start + row[2] * width, width))
    matches = tuple(None if i == ffi.c_size_t(-1).value else checks[i] for i in row[3:start])
    return PivCardReport(bool(row[0]), row[1], checks, matches)


class PivObjectState(IntEnum):
    """Read outcome for one container. Distinguish an empty object from a denied or absent object."""

    PRESENT = _Native.PIV_OBJECT_PRESENT
    EMPTY = _Native.PIV_OBJECT_EMPTY
    """The card returned an object with no payload."""
    ABSENT = _Native.PIV_OBJECT_ABSENT
    """The requested object was missing."""
    RESTRICTED = _Native.PIV_OBJECT_RESTRICTED
    DENIED = _Native.PIV_OBJECT_DENIED
    OVERSIZED = _Native.PIV_OBJECT_OVERSIZED
    """The object exceeded the inventory's configured capacity."""
    SKIPPED = _Native.PIV_OBJECT_SKIPPED


class PivProofKeys(IntFlag):
    """Combine flags with | to request proofs for multiple card keys."""

    DIGITAL_SIGNATURE = _Native.PIV_CARD_PROVE_DIGITAL_SIGNATURE
    PIV_AUTHENTICATION = _Native.PIV_CARD_PROVE_PIV_AUTHENTICATION
    CARD_AUTHENTICATION = _Native.PIV_CARD_PROVE_CARD_AUTHENTICATION


class PivInventoryEntry(NamedTuple):
    """Borrowed bytes expire when the inventory context closes."""

    container: int
    state: PivObjectState
    """Check this before attempting to read the borrowed buffers."""
    status: int
    secured: bool
    encoded: Optional[memoryview]
    """View of the object in the temporary inventory pool."""
    value: Optional[memoryview]


class PivInventory(NamedTuple):
    """Entries, remaining work and pool bytes used. Borrowed views expire on leaving the
    inventory block.
    """

    entries: tuple[PivInventoryEntry, ...]
    remaining: int
    used: int
    """Number of bytes occupied in the inventory pool."""

    def find(self, container: int) -> Optional[PivInventoryEntry]:
        """Return the first entry for this container ID, or None if the catalog has no entry.

        Check the entry's state before reading value. Copy any bytes needed later
        before leaving the inventory context.
        """
        return next((entry for entry in self.entries if entry.container == container), None)


class _PivInventoryMixin:
    @contextmanager
    def inventory(self, *, pool_bytes: int = _Native.PIV_INVENTORY_POOL_BYTES,
                  max_object_bytes: int = 0, include_pairing_code: bool = False,
                  work: int = 200_000_000) -> Iterator[PivInventory]:
        """Read the selected application and wipe the pool when the context closes."""
        if type(include_pairing_code) is not bool:
            raise TypeError("expected a boolean pairing-code selection")
        maximum = ffi.c_size_t(-1).value
        flags = _Native.PIV_INVENTORY_PAIRING_CODE if include_pairing_code else 0
        width = _Host.PIV_OBJECT_FIELDS
        row = (ffi.c_size_t * (3 + width * _Host.PIV_INVENTORY_MAX))()
        with _temporary_output(_unsigned(pool_bytes, maximum)) as output:
            self._call("piv_inventory_read", flags, _unsigned(max_object_bytes, maximum),
                       _unsigned(work, maximum), _buffer_view(output), row, len(row))
            if row[0] > _Host.PIV_INVENTORY_MAX or row[2] > pool_bytes:
                raise RuntimeError("invalid inventory size")
            pool = memoryview(output).cast("B")[:row[2]].toreadonly()
            entries = tuple(PivInventoryEntry(
                row[i], PivObjectState(row[i + 1]), row[i + 2], bool(row[i + 3]),
                *_borrowed_fields(pool, row[i + 4:i + width]))
                for i in range(3, 3 + width * row[0], width))
            yield PivInventory(entries, row[1], row[2])

    def prove_keys(
        self, keys: PivProofKeys, policy: PivKeyPolicy, required: Sequence[PivRequirementCheck],
        trust: Trust, *, piv_legacy: bool = False, pool_bytes: int = _Native.PIV_INVENTORY_POOL_BYTES,
        revocation: Revocation = Revocation.REQUIRED, work: int = 200_000_000,
        proof_work: int = 0xffffffff, entropy=os.urandom,
        compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
    ) -> PivCardReport:
        """Read, validate and prove the selected keys on this link. Inspect accepted."""
        if not isinstance(keys, PivProofKeys) or not isinstance(policy, PivKeyPolicy):
            raise TypeError("expected PivProofKeys and PivKeyPolicy")
        if type(piv_legacy) is not bool:
            raise TypeError("expected a boolean legacy selection")
        rules, count, row = _piv_requirements(required)
        crypto = self._crypto
        inputs, budget, _state, workspace = crypto._prepare_validation(
            "piv_card_check", trust, policy.at, revocation, b"", 0, work, compatibility)
        size = crypto._ops["piv_inventory_size"]()
        if not size:
            raise NotImplementedError("PIV inventory unavailable")
        extra = _unsigned(pool_bytes, ffi.c_size_t(-1).value - size)
        _buffer, scratch = _aligned_workspace(size + extra, crypto._ops["piv_inventory_alignment"]())
        source = _entropy_source(entropy)
        self._call("piv_inventory_prove", policy._fields(), _unsigned(int(keys), 0xffffffff),
                   ffi.byref(source), _unsigned(proof_work, 0xffffffff), piv_legacy, rules, count,
                   ffi.byref(inputs), budget, ffi.byref(workspace), scratch, row, len(row))
        return _piv_report(row, count)


class PivSmSuite(IntEnum):
    """Secure messaging cipher suite negotiated for this PIV connection."""

    CS2 = _Host.PIV_SM_CS2
    CS7 = _Host.PIV_SM_CS7


class PivSmState(IntEnum):
    """Session phase. A PENDING session expects a response to its last protected command."""

    IDLE = _Host.PIV_SM_IDLE
    ESTABLISHING = _Host.PIV_SM_ESTABLISHING
    READY = _Host.PIV_SM_READY
    PENDING = _Host.PIV_SM_PENDING
    """Complete the outstanding protected exchange before starting another command."""


class PivSmAuthenticationError(ValueError):
    """Key confirmation or response authentication failed. Start a new session."""


class PivSmPeer(NamedTuple):
    """Original card response. Authenticate it before trusting the certificate."""

    certificate: bytes
    nonce: bytes
    cryptogram: bytes
    card_control: int


class PivLinkDiscovery(NamedTuple):
    """Discovery fields and whether the exchange used secure messaging."""

    aid: bytes
    policy: PivPinPolicy
    preference: PivPinPreference
    secured: bool


class PivVciMode(IntEnum):
    """Select paired access or the card's explicitly supported pairing-free virtual contact mode."""

    PAIRED = _Native.PIV_VCI_PAIRED
    WITHOUT_PAIRING = _Native.PIV_VCI_WITHOUT_PAIRING


class _PivSecureMixin:
    def sm_key_request(self, suite: PivSmSuite, host_id: bytes, *, entropy=os.urandom) -> PivSmPeer:
        """Send the host point. The link retains the response for authentication."""
        if not isinstance(suite, PivSmSuite) or not callable(entropy):
            raise TypeError("expected a PivSmSuite and a callable entropy source")
        source = _entropy_source(entropy)
        written = ffi.c_size_t()
        peer = (ffi.c_ubyte * _Host.PIV_PEER_BYTES)()
        self._call("piv_sm_key_request", suite, _Span.borrow(host_id), ffi.byref(source),
                   _sm_output(peer), ffi.byref(written))
        data = bytes(peer[:written.value])
        tag = 17 if suite == PivSmSuite.CS2 else 25
        return PivSmPeer(data[tag + 16:], data[1:tag], data[tag:tag + 16], data[0])

    def sm_authenticate_response(self, signer: bytes, limits: ParseLimits, *,
                                 intermediate: bytes = b"", expected_uuid: bytes = b"") -> int:
        """Confirm the retained peer under a validated signing certificate. Return remaining work."""
        bounds, work = _parse_limits(limits)
        self._call("piv_sm_authenticate_response", _Span.borrow(signer), _Span.borrow(intermediate),
                   _Span.borrow(expected_uuid), bounds, ffi.byref(work))
        return work.value

    def secure(self) -> None:
        """Enable protected commands after successful key confirmation."""
        self._call("piv_link_secure")

    def unsecure(self) -> None:
        """End the session and explicitly return to plain commands."""
        self._call("piv_link_unsecure")

    def sm_peer_matches(self, certificate: bytes) -> bool:
        """Check the complete card CVC against the secured link."""
        return self._call("piv_link_sm_peer_matches", _Span.borrow(certificate), allow_invalid=True)

    def discovery_get(self, profile: PivObjectProfile) -> PivLinkDiscovery:
        """Read policy on the selected application. Check secured before relying on it."""
        if not isinstance(profile, PivObjectProfile):
            raise TypeError("expected a PivObjectProfile")
        row = (ffi.c_ubyte * _Host.PIV_POLICY_BYTES)()
        self._call("piv_discovery_get", profile, _sm_output(row))
        return PivLinkDiscovery(bytes(row[:11]), PivPinPolicy(row[11]),
                                PivPinPreference(row[12]), bool(row[13]))

    def vci_establish(self, pairing_code: bytes = b"") -> PivVciMode:
        """Use the secured Discovery Object from this session. Supply eight digits if required."""
        mode = ffi.c_uint32()
        self._call("piv_vci_establish", _Span.borrow(pairing_code), ffi.byref(mode))
        return PivVciMode(mode.value)



class PivSmMessage(NamedTuple):
    """Protected data and its detached authentication tag for one secure messaging exchange."""

    ciphertext: bytes
    tag: bytes


def _sm_output(buffer):
    return _Workspace(ffi.addressof(buffer), len(buffer))


class PivSmSession(_NativeSession):
    """Own one PIV session. The caller supplies authenticated keys and protocol framing."""

    _protocol = "PIV secure messaging"
    _clear_operation = "piv_sm_clear"

    def __init__(self, crypto):
        size = crypto._ops["piv_sm_workspace_size"]()
        alignment = crypto._ops["piv_sm_workspace_alignment"]()
        if not size or not alignment:
            raise NotImplementedError("PIV secure messaging unavailable in this build")
        self._allocate(crypto._ops, size, alignment)

    def _error(self, operation, status):
        if status == Status.AUTH:
            return PivSmAuthenticationError("PIV authentication failed")
        if status == Status.INVALID:
            return ValueError("invalid PIV secure messaging data")
        if status == Status.ENTROPY:
            return RuntimeError("PIV entropy source failed")
        if status == Status.STATE:
            return RuntimeError(f"wrong session state for {operation}")
        return _native_error(status, operation)

    @property
    def state(self) -> PivSmState:
        """Read the current session phase before continuing the exchange."""
        value = ffi.c_uint32()
        self._call("piv_sm_get_state", ffi.byref(value))
        return PivSmState(value.value)

    def clear(self) -> None:
        """Wipe keys and return to IDLE, retaining storage for a new exchange."""
        self._call("piv_sm_clear")

    def begin(self, suite: PivSmSuite, host_id: bytes, *, entropy=os.urandom) -> bytes:
        """Generate a fresh ephemeral public point for this eight-byte host ID."""
        if not isinstance(suite, PivSmSuite) or not callable(entropy):
            raise TypeError("expected a PivSmSuite and a callable entropy source")
        source = _entropy_source(entropy)
        with _temporary_output(65 if suite == PivSmSuite.CS2 else 97) as output:
            self._call("piv_sm_begin", suite, _Span.borrow(host_id), ffi.byref(source),
                       _sm_output(output))
            return bytes(output)

    def finish(self, certificate: bytes, nonce: bytes, cryptogram: bytes, *,
               card_control: int, authenticated_key: bytes) -> None:
        """Confirm the received fields using the public key already verified for this CVC."""
        self._call("piv_sm_finish", _Span.borrow(certificate), _Span.borrow(nonce),
                   _Span.borrow(cryptogram), _unsigned(card_control, 255),
                   _Span.borrow(authenticated_key))

    def peer_matches(self, certificate: bytes) -> bool:
        """Check for the exact CVC bound into a live exchange."""
        return self._call("piv_sm_peer_matches", _Span.borrow(certificate), allow_invalid=True)

    def ciphertext_size(self, length: int) -> int:
        """Return the padded length, including a full padding block for nonempty aligned data."""
        size = ffi.c_size_t()
        length = _unsigned(length, ffi.c_size_t(-1).value)
        _check(self._operations["piv_sm_ciphertext_size"](length, ffi.byref(size)), "PIV ciphertext")
        return size.value

    def protect(self, plaintext: bytes, *, prefix: bytes, suffix: bytes) -> PivSmMessage:
        """Authenticate prefix, generated ciphertext and suffix in that order."""
        data = _Span.borrow(plaintext)
        with _temporary_output(self.ciphertext_size(data.length)) as output, _temporary_output(8) as tag:
            self._call("piv_sm_protect", data, _Span.borrow(prefix), _Span.borrow(suffix),
                       _sm_output(output), _sm_output(tag))
            return PivSmMessage(bytes(output), bytes(tag))

    def unprotect(self, ciphertext: bytes, tag: bytes, *, prefix: bytes, suffix: bytes) -> bytes:
        """Verify the protected response and return only authenticated plaintext."""
        data = _Span.borrow(ciphertext)
        written = ffi.c_size_t()
        with _temporary_output(data.length) as output:
            self._call("piv_sm_unprotect", data, _Span.borrow(prefix), _Span.borrow(suffix),
                       _Span.borrow(tag), _sm_output(output), ffi.byref(written))
            return _output_bytes(output, written.value)


class Drbg(_NativeSession):
    """Create with Crypto.drbg(). Close the generator before releasing its entropy source."""

    _protocol = "DRBG"
    _clear_operation = "drbg_clear"

    def __init__(self, crypto, source, *config):
        if not callable(source):
            raise TypeError("expected an entropy source")
        size = crypto._ops["drbg_size"]()
        alignment = crypto._ops["drbg_alignment"]()
        if not size or not alignment:
            raise NotImplementedError("DRBG is unavailable in this build")
        self._allocate(crypto._ops, size, alignment)

        self._entropy = _entropy_source(source)
        try:
            self._call("drbg_instantiate", ffi.byref(self._entropy), *config)
        except BaseException:
            self._release()
            raise

    def _error(self, operation, status):
        if status == Status.ENTROPY:
            return RuntimeError("DRBG entropy source failed")
        return _native_error(status, operation)

    def reseed(self, additional: bytes = b"") -> None:
        """Request fresh entropy and mix in optional additional input."""
        self._call("drbg_reseed", ffi.byref(self._entropy), _Span.borrow(additional))

    def generate_into(self, output: bytearray, *, prediction_resistance: bool = False,
                      additional: bytes = b"") -> None:
        """Generate at most 65536 bytes, requesting fresh entropy only if enabled at creation."""
        if type(prediction_resistance) is not bool:
            raise TypeError("expected a boolean prediction_resistance")
        buf = _destination(output, allow_empty=True)
        self._call("drbg_generate", ffi.byref(self._entropy), _Workspace(ffi.addressof(buf), len(buf)),
                   prediction_resistance, _Span.borrow(additional))

    def fill(self, output: bytearray) -> None:
        """Fill a buffer in bounded requests without forcing a reseed or adding input."""
        buf = _destination(output, allow_empty=True)
        self._call("drbg_random", ffi.byref(self._entropy), _Workspace(ffi.addressof(buf), len(buf)))


def _pss_options(mgf_hash, salt_length):
    if not isinstance(mgf_hash, Digest) or type(salt_length) is not int:
        raise TypeError("expected a Digest and an integer salt length")
    if not 0 <= salt_length <= sys.maxsize:
        raise ValueError("invalid salt length")
    return mgf_hash, salt_length


class RsaOperation(IntEnum):
    """RSA operation for rsa_cost() and rsa_execute(). Use the same options for both calls."""

    VALIDATE = _Host.RSA_VALIDATE
    VALIDATE_CRT = _Host.RSA_VALIDATE_CRT
    DERIVE_CRT = _Host.RSA_DERIVE_CRT
    PRIVATE = _Host.RSA_PRIVATE
    SIGN_V15 = _Host.RSA_SIGN_V15
    SIGN_PSS = _Host.RSA_SIGN_PSS
    ENCRYPT = _Host.RSA_ENCRYPT
    DECRYPT = _Host.RSA_DECRYPT
    PADDING = _Host.RSA_PADDING


@dataclass(frozen=True)
class RsaOptions:
    """Use PADDING for the OAEP padding cost alone. Salt length is in bytes."""

    operation: RsaOperation
    hash: Optional[Digest] = None
    mgf: Optional[Digest] = None
    """Digest used by MGF1, which can differ from the message digest."""
    salt_length: int = 0
    """Exact salt length in bytes for PSS."""
    label: bytes = b""
    """OAEP label bytes. Use the same label during encryption and decryption."""
    attempts: int = 256
    any_odd: bool = False

    def _arguments(self, key):
        if not isinstance(self.operation, RsaOperation) or type(self.any_odd) is not bool:
            raise TypeError("expected an RSA operation and exponent policy")
        parts = _ordered_parts(key, 8)
        return (self.operation, parts, len(parts), 0 if self.hash is None else _digest_id(self.hash),
                0 if self.mgf is None else _digest_id(self.mgf), _uint32(self.salt_length),
                _Span.borrow(self.label), _uint32(self.attempts))


class RsaKeyGeneration(_NativeSession):
    """Resumable RSA generation. Close the job to discard unfinished candidates."""

    _protocol = "RSA key generation"
    _clear_operation = "rsa_keygen_clear"
    _callback_stream = True

    def __init__(self, crypto, bits: int, candidates: int, requests: int):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace an RSA generation job")
        bits = _uint32(bits)
        size = crypto._ops["rsa_keygen_size"](bits)
        if not size:
            raise NotImplementedError("unsupported RSA generation width")
        self._width = bits // 8
        self.step_work = crypto._ops["rsa_keygen_step_work"](bits)
        self._allocate(crypto._ops, size, 1)
        try:
            self._call("rsa_keygen_init", bits, _uint32(candidates), _uint32(requests))
        except BaseException:
            self._release()
            raise

    @staticmethod
    def _error(operation, status):
        return _native_error(status, operation)

    def step(self, work: WorkBudget, *, entropy=os.urandom) -> Optional[tuple[bytes, ...]]:
        """Return n,e,d,p,q on completion or None when another step is needed."""
        k = self._width
        source = _entropy_source(entropy)
        with self._lock, work._lock, _temporary_output(3 * k + 3) as output:
            self._require_available()
            self._calling = True
            try:
                status = self._operations["rsa_keygen_step"](
                    ffi.byref(self._workspace), ffi.byref(source),
                    _Workspace(ffi.addressof(output), len(output)), ffi.byref(work._counter))
            finally:
                self._calling = False
            if status == Status.IN_PROGRESS:
                return None
            _check(status, "RSA key generation")
            offsets = (0, k, k + 3, 2 * k + 3, 2 * k + 3 + k // 2, len(output))
            return tuple(ffi.string_at(ffi.addressof(output) + a, b - a)
                         for a, b in zip(offsets, offsets[1:]))


class PreparedRsaPublicKey(_NativeSession):
    """Reuse a key and scratch across checks. Use a context manager or call close() to release them."""

    _protocol = "prepared RSA public key"
    _clear_operation = "rsa_prepared_clear"

    def __init__(self, crypto, modulus: _BytesInput, exponent: _BytesInput):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace a prepared RSA key")
        n, e = _input_span(modulus), _input_span(exponent)
        size = crypto._ops["rsa_prepared_size"](n.length)
        alignment = crypto._ops["rsa_prepared_alignment"](n.length)
        if not size or not alignment:
            raise NotImplementedError("RSA preparation unavailable for this width")
        self._allocate(crypto._ops, size, alignment)
        try:
            self._call("rsa_prepare_public_key", n, e)
        except BaseException:
            self._release()
            raise

    def _error(self, operation, status):
        if status == Status.INVALID:
            return ValueError("invalid RSA public key")
        return _native_error(status, operation)

    @property
    def public_work(self) -> int:
        """Return public arithmetic work units per check. Padding costs are additional."""
        work = ffi.c_uint32()
        self._call("rsa_prepared_public_work", ffi.byref(work))
        return work.value

    def verify_v15(self, algorithm: Digest, digest: bytes, signature: bytes) -> bool:
        """Check a PKCS #1 v1.5 signature over a precomputed digest."""
        return self._call("rsa_verify_prepared", _Host.RSA_V15, _digest_id(algorithm), 0, 0,
                          _Span.borrow(digest), _Span.borrow(signature), allow_invalid=True)

    def verify_pss(self, algorithm: Digest, digest: bytes, signature: bytes, *,
                   mgf_hash: Digest, salt_length: int) -> bool:
        """Check a PSS signature with the protocol's MGF1 hash and salt length in bytes."""
        return self._call("rsa_verify_prepared", _Host.RSA_PSS, _digest_id(algorithm),
                          *_pss_options(mgf_hash, salt_length), _Span.borrow(digest),
                          _Span.borrow(signature), allow_invalid=True)


class ChallengeScheme(IntEnum):
    """Signature encoding expected for the proof of key possession."""

    ECDSA = _Native.SIGNATURE_ECDSA
    RSA_V15 = _Native.SIGNATURE_RSA_V15
    RSA_PSS = _Native.SIGNATURE_RSA_PSS


class KeyChallenge(_NativeSession):
    """One attempt to verify a proof under an already validated public key."""

    _clear_operation = "key_challenge_clear"
    _protocol = "key challenge"
    _callback_stream = True

    def __init__(self, crypto, spki, scheme, digest, work, mgf_hash, salt_length, entropy):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace challenge storage")
        if not isinstance(scheme, ChallengeScheme) or not isinstance(work, WorkBudget):
            raise TypeError("expected ChallengeScheme and WorkBudget")
        if not callable(entropy):
            raise TypeError("expected a cryptographic entropy source")
        key = _Span.borrow(spki)
        if not key.length:
            raise ValueError("expected SubjectPublicKeyInfo")
        size = crypto._ops["key_challenge_size"](key.length)
        alignment = crypto._ops["key_challenge_alignment"]()
        if not size or not alignment:
            raise NotImplementedError("key challenges unavailable")
        self._allocate(crypto._ops, size, alignment)
        try:
            source = _entropy_source(entropy)
            output = _Span()
            mask = 0 if mgf_hash is None else _digest_id(mgf_hash)
            with work._lock:
                self._call("key_challenge_prepare", key, scheme, _digest_id(digest), mask,
                           _uint32(salt_length), ffi.byref(source), ffi.byref(work._counter),
                           ffi.byref(output))
            self._challenge = ffi.string_at(output.data, output.length)
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _error(operation, status):
        if status == Status.INVALID:
            return ValueError("invalid challenge public key")
        return _native_error(status, operation)

    @property
    def challenge(self) -> bytes:
        """RSA encoded message or ECDSA digest for the signing operation."""
        with self._lock:
            self._require_available()
            return self._challenge

    def _release(self):
        self._challenge = b""
        super()._release()

    def verify(self, signature: bytes, work: WorkBudget) -> bool:
        """Consume one RSA or DER ECDSA signature and release this challenge."""
        with self._lock:
            self._require_available()
            try:
                if not isinstance(work, WorkBudget):
                    raise TypeError("expected WorkBudget")
                with work._lock:
                    return self._call("key_challenge_verify", _Span.borrow(signature),
                                      ffi.byref(work._counter), allow_invalid=True)
            finally:
                self.close()


def _application_info(encoded, row):
    return PivApplicationInfo(*_borrowed_fields(encoded, row[:8]), row[8], row[9],
                              CardProfile(row[10]), row[11] or None)


class PivLinkInfo(NamedTuple):
    """Snapshot of the selected application, last status and security state on a PIV link."""

    contactless: bool
    application: PivApplication
    profile: CardProfile
    secured: bool
    lost: bool
    vci: bool
    pin_verified: bool
    suite: Optional[int]
    status: int


class PivReference(NamedTuple):
    """Verification outcome. Check submitted before interpreting retries as a result of this
    attempt.
    """

    verified: bool
    submitted: bool
    retries: Optional[int]
    """None if the card supplied no count. Zero means the count is exhausted."""


class PivLink(_PivSecureMixin, _PivInventoryMixin, _PivProofMixin, _NativeSession):
    """One serial transport. Close the link before releasing the transport."""

    _protocol = "PIV link"
    _clear_operation = "piv_link_clear"
    _callback_stream = True

    def __init__(self, crypto, transmit, exchanges, format, contactless, plain_cla,
                 command_max, response_max, ne):
        if hasattr(self, "_storage"):
            raise RuntimeError("cannot replace a PIV link")
        if not callable(transmit) or not isinstance(format, ApduFormat):
            raise TypeError("expected a synchronous transport and APDU format")
        if type(contactless) is not bool or type(plain_cla) is not bool:
            raise TypeError("expected boolean contactless and plain_cla options")
        size = crypto._ops["piv_link_size"]()
        if not size:
            raise NotImplementedError("PIV links unavailable")
        self._crypto = crypto
        self._allocate(crypto._ops, size, crypto._ops["piv_link_alignment"]())

        @_PivTransmit
        def send(_, command, length, response, capacity, written):
            try:
                data = transmit(ffi.string_at(command, length), capacity)
                if type(data) is not bytes or len(data) > capacity:
                    raise ValueError("expected response bytes within capacity")
                ffi.memmove(response, data, len(data))
                written[0] = len(data)
                return Status.OK
            except BaseException as exc:
                self._callback_error = exc
                return Status.ERROR

        self._keepalive = (send,)
        try:
            self._call("piv_link_init", send, None, format, contactless, plain_cla,
                       _unsigned(exchanges, sys.maxsize), _unsigned(command_max, sys.maxsize),
                       _unsigned(response_max, sys.maxsize), _uint32(ne))
        except BaseException:
            self._release()
            raise

    @staticmethod
    def _error(operation, status):
        if status == Status.INVALID:
            return ValueError("invalid PIV response")
        return _native_error(status, operation)

    @property
    def info(self) -> PivLinkInfo:
        """Read the link's current state, including loss of the connection and PIN verification."""
        row = (ffi.c_size_t * 9)()
        self._call("piv_link_info", row, len(row))
        return PivLinkInfo(bool(row[0]), PivApplication(row[1]), CardProfile(row[2]),
                           *map(bool, row[3:7]), row[7] or None, row[8])

    def select(self, application: PivApplication, *, allow_twic_subversion: bool = False,
               capacity: int = 4096) -> PivApplicationInfo:
        """Select the application and return its validated property template."""
        if not isinstance(application, PivApplication):
            raise TypeError("expected PivApplication")
        row = (ffi.c_size_t * _Host.PIV_APPLICATION_ENTRIES)()
        with _temporary_output(_unsigned(capacity, sys.maxsize)) as output:
            self._call("piv_select", application, _twic_reader_flag(allow_twic_subversion),
                       _Workspace(ffi.addressof(output), len(output)), row, len(row))
            end = max(offset + length for offset, length in zip(row[:8:2], row[1:8:2])
                      if offset != ffi.c_size_t(-1).value)
            return _application_info(_output_bytes(output, end), row)

    def get_data(self, tag: bytes, *, capacity: int = 65538) -> bytes:
        """Read a complete encoded data object, including its tag and length."""
        length = ffi.c_size_t()
        with _temporary_output(_unsigned(capacity, sys.maxsize)) as output:
            self._call("piv_get_data", _Span.borrow(tag), _Workspace(ffi.addressof(output), len(output)),
                       ffi.byref(length))
            return _output_bytes(output, length.value)

    def _reference(self, reference, submit, pin, minimum):
        row = (ffi.c_size_t * 4)()
        self._call("piv_reference", _unsigned(reference, 255), submit, _input_span(pin),
                   _uint32(minimum), row, len(row))
        return PivReference(bool(row[0]), bool(row[1]), row[3] if row[2] else None)

    def verify_status(self, reference: int) -> PivReference:
        """Query the current reference state without submitting a PIN."""
        return self._reference(reference, False, b"", 0)

    def verify_pin(self, reference: int, pin: _BytesInput, *, minimum_retries: int) -> PivReference:
        """Request one verification subject to the native retry floor."""
        return self._reference(reference, True, pin, minimum_retries)


class Crypto:
    """Open the native library and check the ABI version and shared record layouts.

    Args:
        path: Absolute path to the trusted shared library, as a string or path-like object.

    Raises:
        OSError: The dynamic loader cannot open the library or a dependency.
        RuntimeError: The ABI version or a record layout is incompatible.

    Example:
        With SHA-256 enabled, hash the exact bytes of a message::

            crypto = Crypto(library_path)
            fingerprint = crypto.digest(Digest.SHA256, b"sample")
            assert len(fingerprint) == 32

    Use each stateful object in a with block to release its workspace on error.
    Closing a native workspace leaves Python-owned copies of keys intact.
    """

    def __init__(self, path):
        bind = _bind_library(path)
        self._ops = {name: bind(name, result, *args)
                     for name, (result, args) in _SIGNATURES.items()}

    def piv_key_parameters(self, certificate: bytes, policy: PivKeyPolicy,
                           limits: ParseLimits) -> PivKeyParameters:
        """Select proof parameters from certificate usage, key type and policy time."""
        if not isinstance(policy, PivKeyPolicy):
            raise TypeError("expected PivKeyPolicy")
        bounds, work = _parse_limits(limits)
        row = (ffi.c_uint32 * 5)()
        status = self._ops["piv_key_parameters_select"](
            _Span.borrow(certificate), policy._fields(), bounds, ffi.byref(work), row, len(row))
        _check_encoding(status, "PIV key parameters")
        return PivKeyParameters(row[0], ChallengeScheme(row[1]), Digest(row[2]),
                                Digest(row[3]) if row[3] else None, row[4], work.value)

    def key_challenge(self, spki: bytes, scheme: ChallengeScheme, digest: Digest,
                      work: WorkBudget, *, mgf_hash: Optional[Digest] = None,
                      salt_length: int = 0, entropy=os.urandom) -> KeyChallenge:
        """Generate a fresh proof challenge. Use a context manager to clear abandoned attempts."""
        return KeyChallenge(self, spki, scheme, digest, work, mgf_hash, salt_length, entropy)

    def piv_sm(self) -> PivSmSession:
        """Allocate a PIV secure messaging session. Use it as a context manager."""
        return PivSmSession(self)

    def drbg(self, mechanism: DrbgMechanism = DrbgMechanism.HMAC, *, digest: Optional[Digest] = None,
             aes_key_bytes: Optional[int] = None, derivation_function: Optional[bool] = None,
             prediction_resistance: bool = False, entropy_bytes: int = 0, reseed_interval: int = 0,
             nonce: bytes = b"", personalization: bytes = b"", entropy=os.urandom) -> Drbg:
        """Create a deterministic random bit generator seeded from the OS by default.

        HASH and HMAC default to SHA-256. CTR defaults to a 32-byte AES key with
        the derivation function enabled. Supplying AES settings for a hash
        construction or a digest for CTR raises ValueError.

        A custom entropy(count) provider must return exactly count fresh bytes.
        Keep the provider alive for reseeds and close the generator after use.
        """
        if not isinstance(mechanism, DrbgMechanism) or type(prediction_resistance) is not bool:
            raise TypeError("expected a DRBG mechanism and boolean prediction_resistance")
        if mechanism == DrbgMechanism.CTR:
            if digest is not None:
                raise ValueError("CTR uses AES")
            key = 32 if aes_key_bytes is None else _unsigned(aes_key_bytes, 255)
            df = True if derivation_function is None else derivation_function
            if type(df) is not bool:
                raise TypeError("expected a boolean derivation_function")
            algorithm = 0
        else:
            if aes_key_bytes is not None or derivation_function is not None:
                raise ValueError("AES options require CTR")
            key, df = 0, False
            algorithm = Digest.SHA256 if digest is None else digest
            if not isinstance(algorithm, Digest):
                raise TypeError("expected a Digest")
        return Drbg(self, entropy, mechanism, algorithm, key, df, prediction_resistance,
                    _unsigned(entropy_bytes, ffi.c_size_t(-1).value), _unsigned(reseed_interval, (1 << 48)),
                    _Span.borrow(nonce), _Span.borrow(personalization))

    def _crc(self, operation, register, value, data):
        _bytes(data)
        if type(value) is not int:
            raise TypeError("expected an integer CRC register")
        if not 0 <= value < 1 << (8 * ffi.sizeof(register)):
            raise ValueError("CRC register out of range")
        crc = register(value)
        _check(self._ops[operation](ffi.byref(crc), data, bytes.__len__(data)))
        return crc.value

    def crc16_update(self, crc: int, data: bytes) -> int:
        """Return the updated raw 16-bit CRC register."""
        return self._crc("crc16_update", ffi.c_uint16, crc, data)

    def crc32_update(self, crc: int, data: bytes) -> int:
        """Return the updated raw 32-bit CRC register."""
        return self._crc("crc32_update", ffi.c_uint32, crc, data)

    def gzip_decode_into(self, encoded: _BytesInput, output: bytearray, work: GzipBudget) -> int:
        """Decode complete GZIP members and return the total bytes written.

        Keep input and output separate and exclusive. A decode failure clears
        output. Invalid arguments or a disabled build leave output unchanged.
        Check work.remaining after either success or failure.
        """
        if not isinstance(work, GzipBudget):
            raise TypeError("expected a GzipBudget")
        source = _input_span(encoded)
        destination = _destination(output, allow_empty=True)
        written = ffi.c_size_t()
        with work._lock:
            status = self._ops["gzip_decode"](source, ffi.byref(work._counter),
                                              _buffer_view(destination), ffi.byref(written))
        if status == Status.UNSUPPORTED:
            raise NotImplementedError("GZIP decoding or the requested compression method is unavailable")
        _check_encoding(status, "GZIP")
        return written.value

    def lds_read(self, encoded: bytes, limits: ParseLimits, *, content: bool = False) -> LdsSecurityObject:
        """Read DER, or a complete CMS OCTET STRING with content=True."""
        data, length = _span(encoded)
        if type(content) is not bool:
            raise TypeError("content must be a bool")
        bounds, work = _parse_limits(limits)
        if length > limits.max_input:
            raise OverflowError("LDS input exceeds max_input")
        capacity = length if content and bytes.startswith(encoded, b"\x24") else 0
        joined = (ffi.c_uint8 * capacity)() if capacity else None
        layout = (ffi.c_size_t * _LDS_LAYOUT_ENTRIES)()
        _lds_status(self._ops["lds_read"](data, length, content, bounds, ffi.byref(work),
                                          joined, capacity, layout, len(layout)))
        copied, start, size, hashes, count, lds, unicode, algorithm, groups, version = layout
        der = memoryview(bytes(memoryview(joined)[:size])) if copied else memoryview(encoded)[start:start + size]
        return LdsSecurityObject(der, der[hashes:hashes + count], der[lds:lds + 4] if version else None,
                                 der[unicode:unicode + 6] if version else None, Digest(algorithm),
                                 groups, version)

    def lds_hash(self, der: bytes, group: int, limits: ParseLimits) -> Optional[memoryview]:
        """Find the digest for a group in DER. None means absent."""
        bounds, work = _parse_limits(limits)
        field = (ffi.c_size_t * 2)()
        status = self._ops["lds_hash_find"](*_span(der), _uint32(group), bounds,
                                            ffi.byref(work), field, len(field))
        if status == Status.END:
            return None
        _lds_status(status)
        return memoryview(der)[field[0]:field[0] + field[1]]

    def lds_hash_check(self, der: bytes, group: int, parts: Sequence[bytes],
                       limits: ParseLimits) -> Optional[bool]:
        """Compare ordered data against a group digest. None means absent."""
        bounds, work = _parse_limits(limits)
        if isinstance(parts, Sequence) and len(parts) > min(LDS_MAX_PARTS, limits.max_elements):
            raise OverflowError("LDS component limit exceeded")
        spans = _ordered_parts(parts, LDS_MAX_PARTS)
        matched = ffi.c_uint32()
        status = self._ops["lds_hash_check"](*_span(der), _uint32(group), spans, len(spans),
                                             bounds, ffi.byref(work), ffi.byref(matched))
        if status == Status.END:
            return None
        _lds_status(status)
        return bool(matched.value)

    def tlv_header_read(self, profile: TlvProfile, data: Union[bytes, memoryview],
                        limits: ParseLimits) -> TlvHeader:
        """Read the tag and declared length, even before the value arrives."""
        return _read_tlv(self._ops["tlv_header_read"], profile, data, limits, header_only=True)

    def tlv_read(self, profile: TlvProfile, data: Union[bytes, memoryview],
                 limits: ParseLimits) -> TlvElement:
        """Read the first definite element and leave its contents opaque."""
        return _read_tlv(self._ops["tlv_read"], profile, data, limits)

    def tlv_read_tree(self, profile: TlvProfile, data: Union[bytes, memoryview],
                      limits: ParseLimits) -> TlvElement:
        """Check nested framing up to 32 constructed levels, including indefinite BER."""
        return _read_tlv(self._ops["tlv_read_tree"], profile, data, limits)

    def tlv_reader(self, profile: TlvProfile, data: Union[bytes, memoryview],
                   limits: ParseLimits) -> Iterator[TlvElement]:
        """Iterate definite roots with one sibling count. Exhaust to check the full field."""
        return _tlv_elements(self._ops["tlv_next"], profile, data, limits, child=False)

    def tlv_children(self, profile: TlvProfile, parent: TlvElement,
                     limits: ParseLimits) -> Iterator[TlvElement]:
        """Iterate a definite template with a fresh sibling count. Reject inner padding."""
        if not isinstance(parent, TlvElement):
            raise TypeError("expected a TLV element")
        return _tlv_elements(self._ops["tlv_next"], profile, parent.encoded, limits, child=True)

    def tlv_walk(self, profile: TlvProfile, data: Union[bytes, memoryview],
                 limits: ParseLimits, visit: Optional[Callable[[TlvEvent], None]] = None) -> None:
        """Check all roots and descendants with one budget and up to 32 constructed levels.

        Optionally call visit(event) with views of the immutable input. Raise in the
        visitor to stop delivery. Discard earlier events if the walk fails.
        """
        args = (profile, _field_span(data), _tlv_bounds(profile, limits))
        _check_encoding(_visit_tlv(self._ops["tlv_walk"], args, visit, memoryview(data)), "TLV")

    def tlv_stream(self, profile: TlvProfile, limits: ParseLimits) -> TlvStream:
        """Open a bounded incremental TLV parser. Use as a context manager."""
        return TlvStream(self, profile, limits)

    def tlv_encoded_size(self, profile: TlvProfile, tag: bytes, value_length: int) -> int:
        """Return the complete encoded length in bytes for an opaque value."""
        length = _unsigned(value_length, ffi.c_size_t(-1).value)
        return _tlv_count(self._ops["tlv_encoded_size"], profile, tag, length)

    def tlv_encode_into(self, profile: TlvProfile, tag: bytes, value: bytes,
                        output: bytearray) -> int:
        """Write one element and return its byte count. Errors leave output unchanged."""
        dest = _destination(output, allow_empty=True)
        return _tlv_count(self._ops["tlv_encode"], profile, tag, *_span(value), dest, len(dest))

    def tlv_encode(self, profile: TlvProfile, tag: bytes, value: bytes) -> bytes:
        """Return the encoded tag, shortest definite length and unmodified value."""
        data, length = _span(value)
        size = self.tlv_encoded_size(profile, tag, length)
        with _temporary_output(size) as dest:
            count = _tlv_count(self._ops["tlv_encode"], profile, tag, data, length, dest, size)
            return _output_bytes(dest, count)

    def _aamva_find(self, operation, data, code):
        offset, length = ffi.c_size_t(), ffi.c_size_t()
        status = self._ops[operation](_field_span(data), _Span.borrow(code),
                                      ffi.byref(offset), ffi.byref(length))
        if status == Status.END:
            return None
        _check_encoding(status, "AAMVA")
        return next(_borrowed_fields(data, (offset.value, length.value)))

    def aamva_find_subfile(self, encoded: bytes, designator: bytes) -> Optional[memoryview]:
        """Borrow the full subfile for two uppercase ASCII letters, or None if absent."""
        return self._aamva_find("aamva_subfile_find", encoded, designator)

    def aamva_find_field(self, subfile: Union[bytes, memoryview],
                         identifier: bytes) -> Optional[memoryview]:
        """Borrow a field for three uppercase ASCII letters. Empty values have a zero-length view.

        Pass a complete subfile or its view from aamva_find_subfile. None means absent.
        """
        return self._aamva_find("aamva_field_find", subfile, identifier)

    def fascn_read(self, encoded: bytes) -> Fascn:
        """Decode a 25-byte FASC-N, checking delimiters, digits, parity and LRC."""
        fields = (ffi.c_uint64 * len(Fascn._fields))()
        status = self._ops["fascn_read"](*_span(encoded), fields, len(fields))
        if status == Status.INVALID:
            raise ValueError("invalid FASC-N")
        _check(status)
        return Fascn(*fields)

    def fascn_write(self, fields: Fascn) -> bytes:
        """Encode the nine numeric fields into a 25-byte FASC-N."""
        if type(fields) is not Fascn:
            raise TypeError("expected Fascn fields")
        values = (ffi.c_uint64 * len(fields))(*(_unsigned(v, (1 << 64) - 1) for v in fields))
        with _temporary_output(FASCN_BYTES) as result:
            status = self._ops["fascn_write"](values, len(values), result, len(result))
            if status == Status.ARGUMENT:
                raise ValueError("FASC-N field exceeds its decimal width")
            _check(status)
            return bytes(result)

    def apdu_channel(self, exchanges: int, *, format: ApduFormat = ApduFormat.SHORT,
                     max_data: int = 255, response_bytes: int = 258) -> ApduChannel:
        """Reserve command data and an aggregate response including SW1 SW2."""
        return ApduChannel(self, exchanges, format, max_data, response_bytes)

    def apdu_command_size(self, command: ApduCommand, *, ne: int = 0,
                          format: ApduFormat = ApduFormat.SHORT,
                          kind: ApduKind = ApduKind.STANDARD) -> int:
        """Return the exact encoded size. Zero ne omits Le."""
        args = _apdu_args(command, ne, format, kind)
        size = ffi.c_size_t()
        _check(self._ops["apdu_command_size"](command.cla, *args, ffi.byref(size)), "APDU size")
        return size.value

    def apdu_command_encode_into(self, command: ApduCommand, output: bytearray, *, ne: int = 0,
                                 format: ApduFormat = ApduFormat.SHORT,
                                 kind: ApduKind = ApduKind.STANDARD) -> int:
        """Write one command to output and return the number of bytes written."""
        args = _apdu_args(command, ne, format, kind)
        dest = _destination(output, allow_empty=True)
        written = ffi.c_size_t()
        status = self._ops["apdu_command_encode"](
            command.cla, command.instruction, command.p1, command.p2,
            *args, _buffer_view(dest), ffi.byref(written))
        if status:
            raise _native_error(status, "APDU command", output_limit=True)
        return written.value

    def apdu_command_encode(self, command: ApduCommand, *, ne: int = 0,
                            format: ApduFormat = ApduFormat.SHORT,
                            kind: ApduKind = ApduKind.STANDARD) -> bytes:
        """Encode one command using the shortest permitted length fields."""
        size = self.apdu_command_size(command, ne=ne, format=format, kind=kind)
        output = bytearray(size)
        count = self.apdu_command_encode_into(command, output, ne=ne, format=format, kind=kind)
        return bytes(memoryview(output)[:count])

    def apdu_response_read(self, encoded: bytes) -> ApduResponse:
        """Borrow the response data and decode the two-byte status word."""
        sw = ffi.c_uint16()
        _check_encoding(self._ops["apdu_response_read"](_Span.borrow(encoded), ffi.byref(sw)),
                        "APDU response")
        return ApduResponse(memoryview(encoded)[:-2], sw.value)

    def apdu_status_classify(self, status_word: int) -> ApduStatusClass:
        """Classify a raw status word, including invalid words."""
        result = ffi.c_uint32()
        _check(self._ops["apdu_status_classify"](_unsigned(status_word, 0xffff),
                                                 ffi.byref(result)), "APDU status")
        return ApduStatusClass(result.value)

    def twic_tpk_read_into(self, encoded: _BytesInput, encoding: TwicTpkEncoding,
                           output: bytearray) -> int:
        """Write a 16-byte TWIC privacy key. Failure preserves the destination.

        Keep the buffers separate and exclusive. Wipe the key and input after use.
        """
        if not isinstance(encoding, TwicTpkEncoding):
            raise TypeError("expected a TwicTpkEncoding")
        key = _destination(output, allow_empty=True)
        status = self._ops["twic_tpk_read"](_input_span(encoded), encoding, _buffer_view(key))
        _check_encoding(status, "TWIC privacy key")
        return TWIC_TPK_BYTES

    def _twic_object(self, operation, key, buffer, *args):
        storage = _destination(buffer, allow_empty=True)
        written = ffi.c_size_t()
        status = self._ops[operation](_input_span(key), _buffer_view(storage), *args, ffi.byref(written))
        _check(status, "TWIC object")
        return written.value

    def twic_object_encrypt_in_place(self, key: _BytesInput, buffer: bytearray,
                                     plaintext_length: int) -> int:
        """Encrypt the plaintext prefix and return the padded length.

        Allow 1 to 16 bytes for PKCS#7 padding. Keep the key separate from the buffer.
        """
        length = _unsigned(plaintext_length, ffi.c_size_t(-1).value)
        return self._twic_object("twic_object_encrypt", key, buffer, length)

    def twic_object_decrypt_in_place(self, key: _BytesInput, ciphertext: bytearray) -> int:
        """Decrypt exactly the supplied ciphertext and return the unpadded length.

        Bad padding or cipher failure wipes the buffer and raises RuntimeError.
        Authenticate the recovered object before using its contents.
        """
        return self._twic_object("twic_object_decrypt", key, ciphertext)

    def twic_uuid_read(self, encoded: Union[bytes, memoryview]) -> int:
        """Read the 14-digit agency, system and credential number from a NEXGEN UUID."""
        number = ffi.c_uint64()
        status = self._ops["twic_uuid_read"](_field_span(encoded), ffi.byref(number))
        _check_encoding(status, "TWIC UUID")
        return number.value

    def twic_uuid_write(self, number: int) -> bytes:
        """Encode a number from 0 through 99,999,999,999,999 as a 16-byte NEXGEN UUID."""
        with _temporary_output(TWIC_UUID_BYTES) as output:
            status = self._ops["twic_uuid_write"](_unsigned(number, (1 << 64) - 1),
                                                   _buffer_view(output))
            _check_encoding(status, "TWIC UUID")
            return bytes(output)

    def twic_uuid_match(self, encoded: Union[bytes, memoryview],
                        fascn: Union[bytes, memoryview]) -> bool:
        """Compare the UUID with the agency, system and credential of an encoded FASC-N.

        Accepts borrowed CHUID and card certificate fields directly.
        A different number returns False. Malformed encodings raise ValueError.
        """
        matched = ffi.c_uint32()
        status = self._ops["twic_uuid_match"](_field_span(encoded), _field_span(fascn),
                                               ffi.byref(matched))
        _check_encoding(status, "TWIC UUID or FASC-N")
        if matched.value not in (0, 1):
            raise RuntimeError("invalid native TWIC UUID match result")
        return bool(matched.value)

    def piv_catalog(self, application: PivApplication, profile: CardProfile) -> PivCatalog:
        """Select a read-only object catalog. Missing pairs have zero entries."""
        return PivCatalog(self, application, profile)

    def piv_oid_identify(self, oid: Union[bytes, memoryview], profile: PivOidProfile) -> PivOid:
        """Classify OID contents without the DER tag or length. Unrecognized values return UNKNOWN."""
        if not isinstance(profile, PivOidProfile):
            raise TypeError("expected a PivOidProfile")
        role = ffi.c_size_t()
        _check(self._ops["piv_oid_identify"](_field_span(oid), profile, ffi.byref(role)),
               "PIV OID classification")
        return PivOid(role.value)

    def piv_civ_content_signing_policy(self) -> bytes:
        """Return the OID contents for CertiPath's CIV content-signing certificate policy."""
        with _temporary_output(_Host.PIV_CIV_POLICY_BYTES) as output:
            _check(self._ops["piv_civ_content_signing_policy"](output, len(output)),
                   "CIV content-signing policy")
            return _output_bytes(output, len(output))

    def piv_certificate(
        self, container: Union[bytes, memoryview], profile: PivCertificateProfile, *,
        max_certificate_bytes: int = _Native.PIV_CERTIFICATE_RECOMMENDED_BYTES,
    ) -> PivCertificate:
        """Read tag 53 and borrow the encoded certificate value, even when compressed."""
        options = _piv_certificate_options(profile, max_certificate_bytes)
        row = _piv_object(self._ops["piv_certificate_read"], container,
                          _Host.PIV_CERTIFICATE_ENTRIES, *options)
        return PivCertificate._from_layout(container, row)

    def piv_certificate_decode_into(
        self, container: Union[bytes, memoryview], profile: PivCertificateProfile,
        output: bytearray, work: GzipBudget, *,
        max_certificate_bytes: int = _Native.PIV_CERTIFICATE_RECOMMENDED_BYTES,
    ) -> PivCertificate:
        """Return one DER sequence. Parse and authenticate the X.509 certificate separately.

        The size limit applies to the stored value. Plain certificates borrow the container.
        Only GZIP uses the budget and borrows output. Keep that bytearray unchanged while
        using the returned view. Optional fields always borrow the container.
        """
        options = _piv_certificate_options(profile, max_certificate_bytes)
        if not isinstance(work, GzipBudget):
            raise TypeError("expected a GzipBudget")
        destination = _destination(output, allow_empty=True)
        with work._lock:
            row = _piv_object(self._ops["piv_certificate_decode"], container,
                              _Host.PIV_CERTIFICATE_ENTRIES, *options, ffi.byref(work._counter),
                              _buffer_view(destination))
        return PivCertificate._from_layout(container, row, output)

    def piv_status(self, sw: int, command: PivCommand, application: PivApplication) -> PivCommandStatus:
        """Distinguish an absent retry count from a reported zero."""
        if not isinstance(command, PivCommand) or not isinstance(application, PivApplication):
            raise TypeError("expected PivCommand and PivApplication")
        row = (ffi.c_size_t * _Host.PIV_STATUS_ENTRIES)()
        _check(self._ops["piv_status_classify"](_unsigned(sw, 0xffff), command, application,
                                                row, len(row)), "PIV status")
        return PivCommandStatus(PivStatus(row[0]), None if row[1] == ffi.c_size_t(-1).value else row[1])

    def piv_link(self, transmit, *, exchanges: int, format: ApduFormat = ApduFormat.SHORT,
                 contactless: bool = False, plain_cla: bool = False, command_max: int = 0,
                 response_max: int = 0, ne: int = 0) -> PivLink:
        """Open a card link over a synchronous transmit(command, capacity) callback.

        Return response bytes including SW1 and SW2 within the supplied byte
        capacity. Keep the transport open for the entire with block. Let the
        link manage follow-up exchanges and its remaining command budget.
        """
        return PivLink(self, transmit, exchanges, format, contactless, plain_cla,
                       command_max, response_max, ne)

    def piv_application(self, encoded: bytes, application: PivApplication, *,
                        allow_twic_subversion: bool = False) -> PivApplicationInfo:
        """Read SELECT response data without its status bytes."""
        if not isinstance(application, PivApplication):
            raise TypeError("expected PivApplication")
        row = _piv_object(self._ops["piv_application_read"], encoded, _Host.PIV_APPLICATION_ENTRIES,
                          application, _twic_reader_flag(allow_twic_subversion))
        return _application_info(encoded, row)

    def piv_pairing_code(self, encoded: bytes, *, wrapped: bool = True) -> memoryview:
        """Borrow the eight ASCII digits without creating a text string."""
        offset, = _piv_object(self._ops["piv_pairing_code_read"], encoded, 1, _piv_wrapped(wrapped))
        return next(_borrowed_fields(encoded, (offset, _Native.PIV_PAIRING_CODE_BYTES)))

    def piv_card_identifiers(self, names: bytes, profile: CardProfile, limits: ParseLimits, *,
                             twic_reader_policy: bool = False) -> PivIdentifiers:
        """Read Card Authentication identifiers from DER GeneralNames."""
        if not isinstance(profile, CardProfile):
            raise TypeError("expected CardProfile")
        bounds, work = _parse_limits(limits)
        row = _piv_object(self._ops["piv_card_identifiers_read"], names, _Host.PIV_IDENTIFIERS_ENTRIES,
                          profile, _twic_reader_flag(twic_reader_policy), bounds, ffi.byref(work))
        return PivIdentifiers(*_borrowed_fields(names, row))

    def piv_authentication_identifiers(self, names: bytes, card_guid: bytes, limits: ParseLimits, *,
                                       twic_reader_policy: bool = False) -> PivIdentifiers:
        """Identify the card UUID using the GUID from an authenticated CHUID."""
        bounds, work = _parse_limits(limits)
        row = _piv_object(self._ops["piv_authentication_identifiers_read"], names,
                          _Host.PIV_IDENTIFIERS_ENTRIES, _field_span(card_guid),
                          _twic_reader_flag(twic_reader_policy), bounds, ffi.byref(work))
        return PivIdentifiers(*_borrowed_fields(names, row))

    def piv_identifiers_match(self, identifiers: PivIdentifiers, fascn: bytes, guid: bytes, work: int,
                              *, twic_reader_policy: bool = False) -> bool:
        """Compare parsed certificate identifiers against authenticated CHUID fields."""
        if not isinstance(identifiers, PivIdentifiers):
            raise TypeError("expected PivIdentifiers")
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        matched = ffi.c_uint32()
        status = self._ops["piv_card_identifiers_match"](
            _field_span(identifiers.fascn or b""), _field_span(identifiers.uuid_urn or b""),
            _field_span(fascn), _field_span(guid), _twic_reader_flag(twic_reader_policy),
            ffi.byref(budget), ffi.byref(matched))
        _check_encoding(status, "PIV identifier comparison")
        return bool(matched.value)

    def piv_certificate_identity(self, certificate: bytes, limits: ParseLimits, *,
                                 profile: CardProfile, key_reference: CardKey,
                                 card_guid: bytes = b"") -> PivCertificateIdentity:
        """Check slot usage and identifiers. Validate certificate trust separately."""
        if not isinstance(profile, CardProfile) or not isinstance(key_reference, CardKey):
            raise TypeError("expected CardProfile and CardKey")
        bounds, work = _parse_limits(limits)
        row = _piv_object(self._ops["piv_certificate_identity_read"], certificate,
                          _Host.PIV_CERTIFICATE_IDENTITY_ENTRIES, profile, key_reference,
                          _field_span(card_guid), bounds, ffi.byref(work))
        fields = _borrowed_fields(certificate, row[:10])
        return PivCertificateIdentity(PivIdentifiers(*islice(fields, 4)), next(fields),
                                      datetime(*row[10:16], tzinfo=timezone.utc),
                                      CertificateKeyUsage(row[16]))

    def piv_discovery(self, encoded: Union[bytes, memoryview], profile: PivObjectProfile) -> PivDiscovery:
        """Read a complete 7E object. Authenticate it before relying on the policy."""
        row = _piv_object(self._ops["piv_discovery_read"], encoded, _Host.PIV_DISCOVERY_ENTRIES,
                          _piv_object_profile(profile))
        aid, = _borrowed_fields(encoded, row[:2])
        reference = None if row[4] == ffi.c_size_t(-1).value else PivPinReference(row[4])
        return PivDiscovery(aid, PivPinPolicy(row[2]), PivPinPreference(row[3]), reference)

    def piv_printed(self, encoded: Union[bytes, memoryview], profile: PivObjectProfile, *,
                    wrapped: bool = True) -> PivPrinted:
        """Read Printed Information. Pass wrapped=False for the decrypted TWIC contents."""
        row = _piv_object(self._ops["piv_printed_read"], encoded, _Host.PIV_PRINTED_ENTRIES,
                          _piv_wrapped(wrapped), _piv_object_profile(profile))
        return PivPrinted(*_borrowed_fields(encoded, row[:-3]), date(*row[-3:]))

    def piv_printed_expiration_check(self, expiration: date, chuid_expiration: Union[bytes, memoryview],
                                     at: datetime) -> bool:
        """Require the authenticated CHUID date to match and include its final UTC second."""
        if type(expiration) is not date:
            raise TypeError("expected a printed expiration date")
        numeric = expiration.year * 10000 + expiration.month * 100 + expiration.day
        fields = _utc_time(at)
        valid = ffi.c_int32()
        status = self._ops["piv_printed_expiration_check"](
            numeric, _field_span(chuid_expiration), fields, len(fields), ffi.byref(valid))
        return _read_decision(status, valid, "PIV printed expiration")

    def piv_cbeff(self, encoded: Union[bytes, memoryview]) -> PivCbeff:
        """Split a complete BC value. Verify its signature separately."""
        row = _piv_object(self._ops["piv_cbeff_read"], encoded, _Host.PIV_CBEFF_ENTRIES)
        return PivCbeff(*_borrowed_fields(encoded, row))

    def piv_cbeff_metadata(self, encoded: Union[bytes, memoryview]) -> PivCbeffMetadata:
        """Read the creator, format identifiers, quality and dates from a complete BC value."""
        row = _piv_object(self._ops["piv_cbeff_metadata_read"], encoded,
                          _Host.PIV_CBEFF_METADATA_ENTRIES)
        # The unsigned layout stores quality shifted by two to preserve -2 and -1.
        if row[6] > 102 or row[7] > 1:
            raise RuntimeError("invalid native CBEFF quality or encryption flag")
        times = (datetime(*row[i:i + 6], tzinfo=timezone.utc) for i in (8, 14, 20))
        return PivCbeffMetadata(*_borrowed_fields(encoded, row[:2]), *row[2:6],
                                row[6] - 2, bool(row[7]), *times)

    def piv_cbeff_format(self, format_owner: int, format_type: int, biometric_type: int,
                         data_type: int) -> PivCbeffFormat:
        """Classify the four header identifiers. Unrecognized tuples return UNKNOWN."""
        result = ffi.c_uint32()
        status = self._ops["piv_cbeff_format_identify"](
            _uint32(format_owner), _uint32(format_type), _uint32(biometric_type),
            _uint32(data_type), ffi.byref(result))
        _check(status, "CBEFF format")
        return PivCbeffFormat(result.value)

    def piv_fingerprint(self, encoded: Union[bytes, memoryview]) -> PivFingerprint:
        """Check an unencrypted PIV fingerprint template and borrow its encoding."""
        row = _piv_object(self._ops["piv_fingerprint_read"], encoded, _Host.PIV_FINGERPRINT_ENTRIES)
        return PivFingerprint(memoryview(encoded), *row)

    def piv_face(self, encoded: Union[bytes, memoryview], profile: PivObjectProfile) -> PivFace:
        """Check every image block under the supplied profile and borrow the facial record."""
        row = _piv_object(self._ops["piv_face_read"], encoded, _Host.PIV_FACE_ENTRIES,
                          _piv_object_profile(profile))
        return PivFace(self, memoryview(encoded), profile, row[0])

    def piv_ccc(self, encoded: Union[bytes, memoryview], *, wrapped: bool = True) -> PivCcc:
        """Read the Card Capability Container. Set wrapped=False for the 53 contents."""
        row = _piv_object(self._ops["piv_ccc_read"], encoded, _Host.PIV_CCC_ENTRIES,
                          _piv_wrapped(wrapped))
        absent = ffi.c_size_t(-1).value
        scalars = tuple(None if value == absent else value for value in row[6:9])
        return PivCcc(*_borrowed_fields(encoded, row[:6]), *scalars, row[9])

    def piv_key_history(self, encoded: Union[bytes, memoryview], *,
                        wrapped: bool = True) -> PivKeyHistory:
        """Read the Key History object. Set wrapped=False for the 53 contents."""
        row = _piv_object(self._ops["piv_key_history_read"], encoded, _Host.PIV_KEY_HISTORY_ENTRIES,
                          _piv_wrapped(wrapped))
        return PivKeyHistory(row[0], row[1], *_borrowed_fields(encoded, row, 2))

    def piv_bit_group(self, encoded: Union[bytes, memoryview]) -> PivBitGroup:
        """Read the complete 7F61 BIT group. Template contents remain opaque."""
        row = _piv_object(self._ops["piv_bit_group_read"], encoded, _Host.PIV_BIT_GROUP_ENTRIES)
        templates = tuple(_borrowed_fields(encoded, row, 1))
        if row[0] > len(templates) or any((item is not None) != (i < row[0])
                                          for i, item in enumerate(templates)):
            raise RuntimeError("invalid native BIT count")
        return PivBitGroup(templates[:row[0]])

    def chuid(self, encoded: bytes, profile: ChuidProfile, *, wrapped: bool = True) -> Chuid:
        """Borrow CHUID fields and signed spans. Set wrapped=False for the 53 contents."""
        if not isinstance(profile, ChuidProfile):
            raise TypeError("expected a ChuidProfile")
        layout = (ffi.c_size_t * _CHUID_LAYOUT_ENTRIES)()
        status = self._ops["piv_chuid_read"](
            *_piv_input(encoded, wrapped), profile, layout, len(layout))
        _check_encoding(status, "CHUID")
        fields = tuple(_borrowed_fields(encoded, layout))
        return Chuid(*fields[:6], tuple(part for part in fields[6:] if part is not None))

    def x509_trust_anchors(self, encoded: Union[bytes, memoryview], limits: ParseLimits, *,
                           max_anchors: int) -> tuple[X509TrustAnchor, ...]:
        """Read a complete DER TrustAnchorList. Supply a positive record limit.

        Fields borrow the original bytes. A record without certPath can expose a key while
        remaining unusable for an X.509 path. Choose trusted roots independently.
        """
        maximum = _unsigned(max_anchors, ffi.c_size_t(-1).value)
        if not maximum:
            raise ValueError("expected a positive trust anchor limit")
        bounds, _ = _parse_limits(limits)
        stride = _Host.X509_TRUST_ANCHOR_ENTRIES
        # Each DER entry needs at least a tag and length. Keep one slot for input errors.
        source = _field_span(encoded)
        maximum = max(1, min(maximum, min(len(encoded), limits.max_input) // 2, limits.max_elements))
        rows = (ffi.c_size_t * (stride * maximum))()
        count = ffi.c_size_t()
        status = self._ops["x509_trust_anchors_read"](
            source, bounds, rows, len(rows), ffi.byref(count))
        _check_encoding(status, "X.509 trust anchor list")
        if not 1 <= count.value <= maximum:
            raise RuntimeError("invalid native trust anchor count")
        return tuple(X509TrustAnchor._from_layout(encoded, rows[i:i + stride])
                     for i in range(0, count.value * stride, stride))

    def x509_store_size(self, slots: int, bytes_per_slot: int) -> int:
        """Native storage in bytes, or zero for an invalid capacity or unavailable store."""
        return self._ops["x509_store_size"](_unsigned(slots, sys.maxsize),
                                            _unsigned(bytes_per_slot, sys.maxsize))

    def x509_store(self, slots: int, bytes_per_slot: int) -> X509Store:
        """Allocate a bounded trust store with independent publication slots.

        Stage a TrustRecords snapshot with prepare(), then publish it through
        the returned PreparedTrust handle. Each acquire() block pins one revision
        until the reader leaves its context.
        """
        return X509Store(self, slots, bytes_per_slot)

    def _prepare_validation(self, operation, trust, at, revocation, purpose, key_usage, work, compatibility):
        if not isinstance(trust, Trust):
            raise TypeError("expected Trust")
        if not isinstance(compatibility, ValidationCompatibility):
            raise TypeError("expected ValidationCompatibility flags")
        allowed = (_CMS_COMPATIBILITY if operation in ("cms_validate", "cms_path_build",
                                                       "piv_credential_validate", "piv_card_check")
                   else ValidationCompatibility.CRL_THIS_UPDATE)
        if int(compatibility) & ~int(allowed):
            raise ValueError("unsupported compatibility flags for this operation")
        inputs = trust._native(at, revocation, purpose, key_usage, compatibility)
        budget = _unsigned(work, ffi.c_size_t(-1).value)
        size = self._ops["validation_size"]()
        if not size:
            raise NotImplementedError("certificate validation unavailable in this build")
        storage, workspace = _aligned_workspace(size, self._ops["validation_alignment"]())
        return inputs, budget, storage, workspace

    def _validate(self, operation, args, trust, at, revocation, purpose, key_usage, work, compatibility):
        inputs, budget, _storage, workspace = self._prepare_validation(
            operation, trust, at, revocation, purpose, key_usage, work, compatibility)
        report = _ValidationReport()
        status = self._ops[operation](*args, ffi.byref(inputs), budget, ffi.byref(workspace), ffi.byref(report))
        _check_validation(status)
        return report

    def x509_ocsp_request_write(
        self, algorithm: Digest, issuer_name_hash: Union[bytes, memoryview],
        issuer_key_hash: Union[bytes, memoryview], serial: Union[bytes, memoryview], *,
        nonce: Union[bytes, memoryview] = b"",
    ) -> bytes:
        """Write one unsigned OCSP request. Preserve any leading DER serial sign byte.

        Supply the same digest algorithm for both hashes. Omit the nonce or provide
        32 to 128 fresh random bytes.
        """
        write = self._ops["x509_ocsp_request_write"]
        args = (_digest_id(algorithm), _field_span(issuer_name_hash), _field_span(issuer_key_hash),
                _field_span(serial), _field_span(nonce))
        length = ffi.c_size_t()
        status = write(*args, _Workspace(), ffi.byref(length))
        if status != Status.LIMIT:
            _check_encoding(status, "OCSP request")
            raise RuntimeError("unexpected OCSP request sizing result")
        with _temporary_output(length.value) as output:
            _check_encoding(write(*args, _buffer_view(output), ffi.byref(length)), "OCSP request")
            return _output_bytes(output, length.value)

    def x509_ocsp_response(self, encoded: Union[bytes, memoryview], limits: ParseLimits, *,
                           max_responses: int) -> X509OcspResponse:
        """Decode one complete OCSP response.

        Check code before reading optional fields. Even a SUCCESSFUL status
        requires verification of the signer, certificate ID and response times
        before the reply can establish certificate status.
        """
        if not _unsigned(max_responses, ffi.c_size_t(-1).value):
            raise ValueError("expected a positive response count limit")
        row, remaining = _revocation_layout(self._ops["x509_ocsp_response_read"], encoded, limits,
                                            _Host.X509_OCSP_RESPONSE_ENTRIES, max_responses)
        code = X509OcspResponseCode(row[22])
        if code != X509OcspResponseCode.SUCCESSFUL:
            return X509OcspResponse(code, remaining)
        signed, signature, oid, parameters, responder, responses, certificates, extensions = (
            _borrowed_fields(encoded, row[:16]))
        return X509OcspResponse(code, remaining, signed, signature, DerAlgorithmIdentifier(oid, parameters),
                                responder, responses, certificates, extensions,
                                datetime(*row[16:22], tzinfo=timezone.utc), bool(row[23]), row[24])

    def path_workspace(self, capacity: PathCapacity = PathCapacity()) -> PathWorkspace:
        """Allocate reusable scratch for certificate path discovery and ordered validation."""
        return PathWorkspace(self, capacity)

    def prepare_crl(self, encoded: bytes, targets: Sequence[CrlTarget],
                    limits: CrlScanLimits) -> PreparedCrl:
        """Prepare one DER CertificateList from memory in a single call."""
        return PreparedCrl(self, targets, limits, encoded=encoded)

    def begin_crl(self, read_at: Callable[[int, int], bytes], length: int,
                  targets: Sequence[CrlTarget], limits: CrlScanLimits) -> PreparedCrl:
        """Read exactly count bytes at each requested offset from a stable source."""
        if not callable(read_at):
            raise TypeError("expected a CRL read callback")
        return PreparedCrl(self, targets, limits, read_at=read_at, length=length)

    def x509_crl(self, encoded: Union[bytes, memoryview], limits: ParseLimits) -> X509Crl:
        """Read a DER CertificateList. Check issuer trust, signature and freshness separately."""
        row, remaining = _revocation_layout(self._ops["x509_crl_read"], encoded, limits,
                                            _Host.X509_CRL_ENTRIES)
        algorithm = DerAlgorithmIdentifier(*_borrowed_fields(encoded, row[10:14]))
        this_update = datetime(*row[14:20], tzinfo=timezone.utc)
        next_update = datetime(*row[20:26], tzinfo=timezone.utc) if row[27] else None
        return X509Crl(memoryview(encoded), *_borrowed_fields(encoded, row[:10]), algorithm,
                       this_update, next_update, row[26], remaining)

    def x509_crl_extensions(self, encoded: Optional[Union[bytes, memoryview]],
                            limits: ParseLimits) -> X509CrlExtensions:
        """Read the complete extensions sequence or None. Inspect unknown_critical_oid before use."""
        data = b"" if encoded is None else encoded
        row, remaining = _revocation_layout(self._ops["x509_crl_extensions_read"], data, limits,
                                            _Host.X509_CRL_EXTENSIONS_ENTRIES)
        authority = X509AuthorityKeyIdentifier._from_layout(data, row[12:18] + row[24:26])
        name = X509DistributionName(*_borrowed_fields(data, row[18:22]), bool(row[26]))
        distribution = X509CrlDistribution(name, row[27], *map(bool, row[28:33]))
        return X509CrlExtensions(*_borrowed_fields(data, row[:12]), authority, distribution,
                                 row[22], row[23], remaining)

    def x509_basic_constraints(self, encoded: Union[bytes, memoryview],
                               limits: ParseLimits) -> X509BasicConstraints:
        """Read the CA flag and optional path length from a DER BasicConstraints value."""
        ca, present, length = _extension_layout(self._ops["x509_basic_constraints_read"],
                                                encoded, limits, _Host.X509_BASIC_ENTRIES)
        return X509BasicConstraints(bool(ca), length if present else None)

    def x509_key_usage(self, encoded: Union[bytes, memoryview],
                       limits: ParseLimits) -> CertificateKeyUsage:
        """Decode the DER KeyUsage BIT STRING into flags suitable for key_usage."""
        mask, = _extension_layout(self._ops["x509_key_usage_read"], encoded, limits,
                                  _Host.X509_USAGE_ENTRIES)
        return CertificateKeyUsage(mask)

    def x509_subject_key_identifier(self, encoded: Union[bytes, memoryview],
                                   limits: ParseLimits) -> memoryview:
        """Borrow the identifier from the SubjectKeyIdentifier OCTET STRING."""
        row = _extension_layout(self._ops["x509_subject_key_identifier_read"], encoded,
                                limits, _Host.X509_SKI_ENTRIES)
        identifier, = _borrowed_fields(encoded, row)
        if identifier is None:
            raise RuntimeError("missing native subject key identifier")
        return identifier

    def x509_authority_key_identifier(self, encoded: Union[bytes, memoryview],
                                     limits: ParseLimits) -> X509AuthorityKeyIdentifier:
        """Read AuthorityKeyIdentifier. An absent identifier is None, distinct from empty."""
        row = _extension_layout(self._ops["x509_authority_key_identifier_read"], encoded,
                                limits, _Host.X509_AKI_ENTRIES)
        return X509AuthorityKeyIdentifier._from_layout(encoded, row)

    def x509_policy_constraints(self, encoded: Union[bytes, memoryview],
                                limits: ParseLimits) -> X509PolicyConstraints:
        """Read optional skip counts from a DER PolicyConstraints value."""
        row = _extension_layout(self._ops["x509_policy_constraints_read"], encoded,
                                limits, _Host.X509_POLICY_ENTRIES)
        return X509PolicyConstraints(row[1] if row[0] else None, row[3] if row[2] else None)

    def x509_name_constraints(self, encoded: Union[bytes, memoryview],
                              limits: ParseLimits) -> X509NameConstraints:
        """Borrow the encoded subtree lists. Path validation applies the constraints."""
        row = _extension_layout(self._ops["x509_name_constraints_read"], encoded,
                                limits, _Host.X509_NAMES_ENTRIES)
        return X509NameConstraints(*_borrowed_fields(encoded, row))

    def _x509_list_layout(self, encoded, limits, maximum, kind=_X509List.KEY_PURPOSES):
        bounds, _ = _parse_limits(limits)
        span = _field_span(encoded)
        eku = kind == _X509List.KEY_PURPOSES
        width = 2 if eku else _Host.X509_ROW_ENTRIES
        slots = self._ops["x509_list_capacity"](kind, span.length, bounds)
        if maximum is not None:
            slots = min(slots, _unsigned(maximum, ffi.c_size_t(-1).value))
        workspace = None
        if eku or kind == _X509List.POLICIES:
            scratch = (_Span * slots)()
            workspace = ffi.byref(_Workspace(ffi.addressof(scratch), ffi.sizeof(scratch)))
        layout = (ffi.c_size_t * (1 + slots * width))()
        status = self._ops["x509_list_read"](kind, span if span.length else _Span(), bounds,
                                            workspace, layout, len(layout))
        _check_encoding(status, "X.509 list")
        if layout[0] > slots or (eku and not layout[0]):
            raise RuntimeError("invalid native X.509 list count")
        return layout

    def x509_extended_key_usage(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                                *, max_purposes: Optional[int] = None) -> tuple[memoryview, ...]:
        """Borrow each purpose OID's contents in order, including unknown OIDs.

        max_purposes optionally caps temporary storage. Exceeding it raises OverflowError.
        """
        row = self._x509_list_layout(encoded, limits, max_purposes)
        return tuple(islice(_borrowed_fields(encoded, row, 1), row[0]))

    def _x509_list(self, kind, encoded, limits, max_items):
        rows = self._x509_list_layout(encoded, limits, max_items, kind)
        width = _Host.X509_ROW_ENTRIES
        return tuple(_x509_item(kind, encoded, rows[i:i + width])
                     for i in range(1, 1 + rows[0] * width, width))

    def x509_rdns(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                  *, max_items: Optional[int] = None) -> tuple[memoryview, ...]:
        """Read a full DER Name. Each returned view holds the contents of one RDN SET."""
        return self._x509_list(_X509List.RDNS, encoded, limits, max_items)

    def x509_rdn_attributes(self, contents: Union[bytes, memoryview], limits: ParseLimits,
                            *, max_items: Optional[int] = None) -> tuple[X509NameAttribute, ...]:
        """Read the SET contents of one relative distinguished name in encoded order."""
        return self._x509_list(_X509List.ATTRIBUTES, contents, limits, max_items)

    def x509_extensions(self, encoded: Optional[Union[bytes, memoryview]], limits: ParseLimits,
                        *, max_items: Optional[int] = None) -> tuple[X509Extension, ...]:
        """Read a complete Extensions SEQUENCE. None or empty input represents absence."""
        return self._x509_list(_X509List.EXTENSIONS, b"" if encoded is None else encoded,
                               limits, max_items)

    def x509_policies(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                      *, max_items: Optional[int] = None) -> tuple[X509Policy, ...]:
        """Read CertificatePolicies. A repeated policy identifier rejects the entire list."""
        return self._x509_list(_X509List.POLICIES, encoded, limits, max_items)

    def x509_policy_qualifiers(self, encoded: Optional[Union[bytes, memoryview]], limits: ParseLimits,
                               *, max_items: Optional[int] = None) -> tuple[X509PolicyQualifier, ...]:
        """Read a policy's qualifier SEQUENCE. None or empty input represents absence."""
        return self._x509_list(_X509List.QUALIFIERS, b"" if encoded is None else encoded,
                               limits, max_items)

    def x509_policy_mappings(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                             *, max_items: Optional[int] = None) -> tuple[X509PolicyMapping, ...]:
        """Read a PolicyMappings SEQUENCE. A mapping to or from anyPolicy is invalid."""
        return self._x509_list(_X509List.MAPPINGS, encoded, limits, max_items)

    def x509_general_names(self, encoded: Union[bytes, memoryview], limits: ParseLimits,
                           *, max_items: Optional[int] = None) -> tuple[X509GeneralName, ...]:
        """Read the complete nonempty GeneralNames SEQUENCE of an alternative name extension."""
        return self._x509_list(_X509List.GENERAL_NAMES, encoded, limits, max_items)

    def x509_general_names_contents(self, contents: Union[bytes, memoryview], limits: ParseLimits,
                                    *, max_items: Optional[int] = None) -> tuple[X509GeneralName, ...]:
        """Read GeneralNames without a SEQUENCE header, as in an authority key identifier."""
        return self._x509_list(_X509List.GENERAL_NAMES_CONTENTS, contents, limits, max_items)

    def x509_general_subtrees(self, contents: Union[bytes, memoryview], limits: ParseLimits,
                              *, max_items: Optional[int] = None) -> tuple[X509GeneralSubtree, ...]:
        """Read permitted or excluded contents from a name constraints extension."""
        return self._x509_list(_X509List.SUBTREES, contents, limits, max_items)

    def _x509_match(self, kind, subject, rule, limits, scalar_capacity, attribute_capacity):
        bounds, work = _parse_limits(limits)
        left, right = _field_span(subject), _field_span(rule)
        # Two Unicode scalar buffers followed by one flag byte per attribute.
        # Account for the extra alignment bytes allocated by _aligned_workspace.
        scalars = _unsigned(scalar_capacity, (sys.maxsize - 3) // 8)
        attributes = _unsigned(attribute_capacity, sys.maxsize - 3 - scalars * 8)
        storage, workspace = _aligned_workspace(scalars * 8 + attributes, 4)
        matched = ffi.c_uint32()
        status = self._ops["x509_name_match"](
            kind, left, right, bounds, ffi.byref(work), ffi.byref(workspace), scalars,
            ffi.byref(matched))
        return _read_decision(status, matched, "X.509")

    def x509_name_equal(
        self, left: Union[bytes, memoryview], right: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Compare two full DER Names using X.509 name matching rules."""
        return self._x509_match(_X509Match.EQUAL, left, right, limits,
                                scalar_capacity, attribute_capacity)

    def x509_name_within(
        self, name: Union[bytes, memoryview], subtree: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Check whether the directory Name starts with the subtree's RDN sequence."""
        return self._x509_match(_X509Match.WITHIN, name, subtree, limits,
                                scalar_capacity, attribute_capacity)

    def x509_general_name_within(
        self, name: Union[bytes, memoryview], subtree: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Check a tagged GeneralName against one complete GeneralSubtree sequence."""
        return self._x509_match(_X509Match.GENERAL_WITHIN, name, subtree, limits,
                                scalar_capacity, attribute_capacity)

    def x509_name_permitted(
        self, name: Union[bytes, memoryview], constraints: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Apply a NameConstraints sequence to a single encoded GeneralName."""
        return self._x509_match(_X509Match.CONSTRAINTS, name, constraints, limits,
                                scalar_capacity, attribute_capacity)

    def x509_certificate_names_permitted(
        self, certificate: Union[bytes, memoryview], constraints: Union[bytes, memoryview],
        limits: ParseLimits, *, scalar_capacity: int = 256, attribute_capacity: int = 32,
    ) -> bool:
        """Apply a NameConstraints sequence to a DER certificate's names."""
        return self._x509_match(_X509Match.CERTIFICATE, certificate, constraints, limits,
                                scalar_capacity, attribute_capacity)

    def x509_time_compare(self, left: datetime, right: datetime) -> int:
        """Compare aware whole-second times in UTC. Return -1, 0 or 1."""
        order = ffi.c_int32()
        status = self._ops["x509_time_compare"](
            _utc_time(left), _utc_time(right), _Host.X509_TIME_FIELDS, ffi.byref(order))
        _check_encoding(status, "X.509 time")
        return order.value

    def x509_time_to_unix(self, at: datetime) -> int:
        """Convert an aware whole-second time to signed seconds since the Unix epoch."""
        seconds = ffi.c_int64()
        fields = _utc_time(at)
        status = self._ops["x509_time_to_unix"](fields, len(fields), ffi.byref(seconds))
        _check_encoding(status, "X.509 time")
        return seconds.value

    def x509_valid_at(self, certificate: Union[bytes, memoryview], at: datetime,
                      limits: ParseLimits) -> bool:
        """Check only the inclusive validity interval at an aware whole-second time."""
        bounds, work = _parse_limits(limits)
        fields = _utc_time(at)
        valid = ffi.c_uint32()
        status = self._ops["x509_valid_at"](
            _field_span(certificate), fields, len(fields), bounds, ffi.byref(work), ffi.byref(valid))
        return _read_decision(status, valid, "X.509")

    def x509_subject_public_key(self, encoded: bytes) -> X509PublicKey:
        """Decode DER SubjectPublicKeyInfo. The returned fields borrow encoded."""
        row = (ffi.c_size_t * 15)()
        status = self._ops["x509_subject_public_key"](_Span.borrow(encoded), row, len(row))
        _check_encoding(status, "X.509 SubjectPublicKeyInfo")
        return X509PublicKey._from_fields(_borrowed_fields(encoded, row[:12]), row[12:])

    def x509_verify_message(self, parts: Sequence[bytes], algorithm: bytes, signature: bytes,
                            spki: bytes, *, work: int = 2_000_000) -> bool:
        """Verify up to 128 ordered segments with DER AlgorithmIdentifier and SubjectPublicKeyInfo."""
        segments = _ordered_parts(parts, VALIDATION_MAX_PARTS)
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        status = self._ops["x509_verify_message"](
            segments, len(segments), _Span.borrow(algorithm), _Span.borrow(signature),
            _Span.borrow(spki), ffi.byref(budget))
        return _verified(status, "X.509 message signature")

    def x509_verify_digest(self, digest: bytes, algorithm: bytes, signature: bytes,
                           spki: bytes, *, work: int = 2_000_000) -> bool:
        """Check a precomputed digest with DER AlgorithmIdentifier and SubjectPublicKeyInfo."""
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        status = self._ops["x509_verify_digest"](
            _Span.borrow(digest), _Span.borrow(algorithm), _Span.borrow(signature),
            _Span.borrow(spki), ffi.byref(budget))
        return _verified(status, "X.509 digest signature")

    def x509_check_issuer(self, certificate: bytes, issuer_name: bytes, spki: bytes,
                          limits: ParseLimits) -> bool:
        """Compare the DER issuer Name and verify the signature with a DER SubjectPublicKeyInfo."""
        bounds, work = _parse_limits(limits)
        status = self._ops["x509_issuer_check"](
            _Span.borrow(certificate), _Span.borrow(issuer_name), _Span.borrow(spki),
            bounds, ffi.byref(work))
        return _verified(status, "X.509 issuer link")

    def x509_verify_signature(self, certificate: bytes, issuer: bytes, limits: ParseLimits) -> bool:
        """Verify a DER certificate signature with the issuer certificate's public key.

        Malformed certificates and rejected signatures return False. Check trust,
        validity, usage and revocation separately with validate_certificate.
        """
        bounds, work = _parse_limits(limits)
        status = self._ops["x509_verify_signature"](
            _Span.borrow(certificate), _Span.borrow(issuer), bounds, ffi.byref(work))
        return _verified(status, "X.509 signature")

    def check_path_revocation(
        self, chain: Sequence[bytes], anchor_index: int, trust: Trust, at: datetime, *,
        responses: Sequence[bytes] = (), max_responses: int = 0, max_certificates: int = 0,
        delta: DeltaPolicy = DeltaPolicy.COMPLETE_ONLY, skew_seconds: int = 0,
        max_age_seconds: int = 0, signer_purpose: bytes = b"", signer_key_usage: int = 0,
        work: int = 200_000_000,
        compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
    ) -> RevocationReport:
        """Resolve revocation on a validated path, root-issued member first, anchor excluded."""
        if not isinstance(delta, DeltaPolicy):
            raise TypeError("expected DeltaPolicy")
        members = _validation_spans(_validation_inputs(chain, VALIDATION_MAX_PARTS))
        evidence = _validation_spans(_validation_inputs(responses, VALIDATION_MAX_PARTS))
        records, budget, _storage, workspace = self._prepare_validation(
            "x509_path_check_revocation", trust, at, Revocation.REQUIRED, signer_purpose,
            signer_key_usage, work, compatibility)
        row = (ffi.c_size_t * 19)()
        status = self._ops["x509_path_check_revocation"](
            members, len(members), _unsigned(anchor_index, sys.maxsize), ffi.byref(records),
            evidence, len(evidence), _unsigned(max_responses, sys.maxsize),
            _unsigned(max_certificates, sys.maxsize), delta, _unsigned(skew_seconds, 0xffffffff),
            _unsigned(max_age_seconds, 0xffffffff), budget, ffi.byref(workspace), row, len(row))
        _check_validation(status)
        if row[0] == _Native.X509_REVOCATION_GOOD and not row[18]:
            return RevocationReport(False, None, row[2], None, row[17])
        if row[0] != _Native.X509_REVOCATION_REVOKED or not row[18] or row[1] >= len(members):
            raise RuntimeError("invalid revocation report")
        match = CrlMatch(row[3], datetime(*row[5:11], tzinfo=timezone.utc),
                         datetime(*row[11:17], tzinfo=timezone.utc) if row[4] else None)
        return RevocationReport(True, row[1], row[2], match, row[17])

    def validate_certificate(self, encoded: bytes, trust: Trust, at: datetime, *,
                             revocation: Revocation = Revocation.REQUIRED,
                             purpose: bytes = b"", key_usage: int = 0,
                             compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                             work: int = 200_000_000) -> CertificateReport:
        """Validate the target DER certificate against trust at an explicit time.

        Pass a timezone-aware datetime with whole-second precision. Supply purpose
        as the required extended key usage OID contents, without its tag or length.
        The default policy requires revocation evidence. When using WHEN_AVAILABLE,
        inspect the returned CertificateReport.revocation_checked.

        Raises:
            ValidationError: Native validation rejected the path or its evidence.
            OverflowError: Validation exceeded the supplied work limit.
        """
        report = self._validate("x509_validate", (_Span.borrow(encoded),), trust, at,
                                revocation, purpose, key_usage, work, compatibility)
        return CertificateReport(report.anchor_index, bool(report.revocation_checked), report.remaining)

    def validate_card_certificate(self, encoded: bytes, trust: Trust, at: datetime, *,
                                  profile: CardProfile, key_reference: CardKey,
                                  card_guid: bytes = b"", twic_reader_policy: bool = False,
                                  ocsp: bytes = b"", max_responses: int = 0,
                                  max_certificates: int = 0,
                                  revocation: Revocation = Revocation.REQUIRED,
                                  purpose: bytes = b"", key_usage: int = 0,
                                  compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                                  work: int = 200_000_000) -> CardCertificateReport:
        """Validate a 9E or 9A certificate and its card identifiers.

        For 9A, pass the GUID from the authenticated CHUID as card_guid.
        To supply a leaf OCSP response, also bound the responses and delegated
        responder certificates with max_responses and max_certificates.
        Issuer revocation still uses CRLs. Native rejection raises ValidationError.
        """
        if not isinstance(profile, CardProfile) or not isinstance(key_reference, CardKey):
            raise TypeError("expected a CardProfile and CardKey")
        if not isinstance(twic_reader_policy, bool):
            raise TypeError("expected a boolean TWIC reader policy")
        maximum = ffi.c_size_t(-1).value
        request = _CardCertificateRequest(
            _Span.borrow(card_guid), _Span.borrow(ocsp), _unsigned(max_responses, maximum),
            _unsigned(max_certificates, maximum), profile, key_reference, twic_reader_policy)
        row = (ffi.c_size_t * 8)()
        args = (_Span.borrow(encoded), ffi.byref(request), row, len(row))
        report = self._validate("piv_card_certificate_validate", args, trust, at, revocation,
                                purpose, key_usage, work, compatibility)
        path = CertificateReport(report.anchor_index, bool(report.revocation_checked), report.remaining)
        return CardCertificateReport(path, *_borrowed_fields(encoded, row))

    @staticmethod
    def _cms_request(expected_type, signer, detached, signer_index, attribute_oids, other):
        if not isinstance(attribute_oids, CmsAttributeOids) or not isinstance(other, CmsOtherAttributes):
            raise TypeError("invalid CMS verification policy")
        parts = _validation_spans(_validation_inputs(detached, VALIDATION_MAX_PARTS))
        return _CmsRequest(_Span.borrow(expected_type), _Span.borrow(signer), parts, len(parts),
                           _unsigned(signer_index, ffi.c_size_t(-1).value), attribute_oids, other)

    def cms_signer_verify(self, encoded: bytes, content_type: bytes, spki: bytes, data: bytes,
                          kind: CmsInput, limits: ParseLimits, *,
                          compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                          attribute_oids: CmsAttributeOids = CmsAttributeOids.CMS,
                          other: CmsOtherAttributes = CmsOtherAttributes.SKIP_LISTED) -> bool:
        """Verify one SignerInfo under a supplied key. Check signer trust separately."""
        if (not isinstance(kind, CmsInput) or not isinstance(compatibility, ValidationCompatibility)
                or not isinstance(attribute_oids, CmsAttributeOids) or not isinstance(other, CmsOtherAttributes)):
            raise TypeError("invalid CMS input or policy")
        bounds, work = _parse_limits(limits)
        flags = _unsigned(int(compatibility), 0xffffffff)
        status = self._ops["cms_signer_verify"](
            _field_span(encoded), _field_span(content_type), _field_span(spki), _field_span(data),
            kind, flags, attribute_oids, other, bounds, ffi.byref(work))
        return _verified(status, "CMS signer verification")

    def build_cms_path(self, encoded: bytes, expected_type: bytes, trust: Trust, at: datetime, *,
                       signer: bytes = b"", signer_index: int = 0, detached: Sequence[bytes] = (),
                       digest: bytes = b"", certificates: bytes = b"", purpose: bytes = b"",
                       key_usage: int = 0, work: int = 200_000_000,
                       compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                       attribute_oids: CmsAttributeOids = CmsAttributeOids.CMS,
                       other: CmsOtherAttributes = CmsOtherAttributes.SKIP_LISTED) -> CmsPath:
        """Build the path before revocation checks. Pass ContentInfo, or SignerInfo with its digest."""
        request = self._cms_request(expected_type, signer, detached, signer_index, attribute_oids, other)
        sources, budget, _storage, workspace = self._prepare_validation(
            "cms_path_build", trust, at, Revocation.REQUIRED, purpose, key_usage, work, compatibility)
        message = _field_span(encoded)
        embedded = _field_span(certificates)
        path = (_Span * VALIDATION_MAX_CANDIDATES)()
        report = _ValidationReport()
        _check_validation(self._ops["cms_path_build"](
            message, ffi.byref(request), _field_span(digest), embedded, ffi.byref(sources),
            budget, ffi.byref(workspace), ffi.byref(report), path, len(path)))
        members = tuple(ffi.string_at(item.data, item.length) for item in path if item.length)
        return CmsPath(members, report.anchor_index, report.remaining)

    def validate_cms(self, encoded: bytes, expected_type: bytes, trust: Trust, at: datetime, *,
                     signer: bytes = b"", signer_index: int = 0, detached: Sequence[bytes] = (),
                     revocation: Revocation = Revocation.REQUIRED,
                     purpose: bytes = b"", key_usage: int = 0, work: int = 200_000_000,
                     compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                     attribute_oids: CmsAttributeOids = CmsAttributeOids.CMS,
                     other: CmsOtherAttributes = CmsOtherAttributes.SKIP_LISTED) -> CmsReport:
        """Verify a CMS signer, its certificate path and the expected content type.

        Pass only OID value bytes for expected_type. Supply detached content as
        an ordered sequence of byte strings. Give at as a timezone-aware datetime
        with whole-second precision. The default requires DER and revocation evidence.

        A rejected validation raises ValidationError. If revocation is optional,
        check the returned CmsReport.revocation_checked before relying on it.
        """
        request = self._cms_request(expected_type, signer, detached, signer_index, attribute_oids, other)
        report = self._validate("cms_validate", (_Span.borrow(encoded), ffi.byref(request)),
                                trust, at, revocation, purpose, key_usage, work, compatibility)
        return CmsReport(bool(report.revocation_checked), report.remaining)

    def eac_cvc_public_key(self, encoded: Union[bytes, memoryview],
                           limits: ParseLimits) -> EacCvcPublicKey:
        """Parse one standalone 7F49 key template, including EC key-agreement keys."""
        row = _bounded_layout(self._ops["eac_cvc_public_key_read"], encoded, limits,
                              _Host.EAC_CVC_KEY_ENTRIES, "EAC CVC public key")
        return EacCvcPublicKey._from_layout(encoded, row)

    def eac_cvc(self, encoded: Union[bytes, memoryview], limits: ParseLimits) -> EacCvc:
        """Parse one complete EAC 7F21 certificate. Check trust, dates and signature separately."""
        row = _bounded_layout(self._ops["eac_cvc_read"], encoded, limits, _Host.EAC_CVC_ENTRIES,
                              "EAC CVC")
        return EacCvc(memoryview(encoded), *_borrowed_fields(encoded, row[:14]),
                      date(*row[14:17]), date(*row[17:20]), EacRole(row[20]), EacTerminalType(row[21]),
                      EacCvcPublicKey._from_layout(encoded, row[22:]))

    def eac_cvc_extensions(self, encoded: Optional[Union[bytes, memoryview]],
                           limits: ParseLimits) -> tuple[EacCvcExtension, ...]:
        """Read all templates in tag 65. Absent extensions give an empty tuple."""
        bounds, _ = _parse_limits(limits)
        data = _field_span(b"" if encoded is None else encoded)
        read = self._ops["eac_cvc_extensions"]
        count = ffi.c_size_t()
        _check_encoding(read(data, bounds, None, 0, ffi.byref(count)), "EAC CVC extensions")
        if not count.value:
            return ()
        if count.value > min(bounds.max_elements, data.length):
            raise RuntimeError("invalid native EAC extension count")
        stride = _Host.EAC_CVC_EXTENSION_ENTRIES
        rows = (ffi.c_size_t * (stride * count.value))()
        _check_encoding(read(data, bounds, rows, len(rows), ffi.byref(count)), "EAC CVC extensions")
        if count.value * stride != len(rows):
            raise RuntimeError("inconsistent native EAC extension count")
        return tuple(EacCvcExtension(*_borrowed_fields(encoded, rows[i:i + stride]))
                     for i in range(0, len(rows), stride))

    def eac_cvc_check_encoding(self, certificate: EacCvc, issuer: EacCvcPublicKey, *,
                               inherited_prime: Optional[Union[bytes, memoryview]] = None) -> None:
        """Raise ValueError for inconsistent EC point or signature widths. Supply a resolved issuer key."""
        if not isinstance(certificate, EacCvc) or not isinstance(issuer, EacCvcPublicKey):
            raise TypeError("expected an EacCvc and an EacCvcPublicKey")
        subject = certificate.public_key

        def optional(value):
            return _field_span(b"" if value is None else value)

        status = self._ops["eac_cvc_check_encoding"](
            _uint32(subject.algorithm), optional(subject.point), optional(subject.p),
            _field_span(certificate.signature), _uint32(issuer.algorithm), optional(issuer.modulus),
            optional(issuer.order), optional(inherited_prime))
        _check_encoding(status, "EAC CVC field widths")

    def piv_cvc(self, encoded: bytes) -> PivCvc:
        """Read a complete 7F21 certificate. Use validate_piv_cvc to establish trust."""
        row = _CVC_LAYOUT()
        _check_encoding(self._ops["piv_cvc_read"](_Span.borrow(encoded), row, len(row)), "PIV CVC")
        return PivCvc._from_layout(encoded, row)

    def verify_piv_cvc_chain(self, card: bytes, signer: bytes, curve: Curve, limits: ParseLimits, *,
                             intermediate: bytes = b"", expected_uuid: bytes = b"") -> Optional[PivCvcReport]:
        """Check a chain under a previously validated signer. Return None on rejection."""
        args = _cvc_chain(card, signer, curve, intermediate, expected_uuid)
        bounds, work = _parse_limits(limits)
        row = _CVC_LAYOUT()
        status = self._ops["piv_cvc_chain_verify"](*args, bounds, ffi.byref(work), row, len(row))
        if not _verified(status, "PIV CVC chain"):
            return None
        return PivCvcReport(PivCvc._from_layout(card, row), work.value)

    def _piv_inventory(self, application, profile, responses):
        if not isinstance(application, PivApplication) or not isinstance(profile, CardProfile):
            raise TypeError("expected PivApplication and CardProfile")
        records = _validation_inputs(responses, _Host.PIV_INVENTORY_MAX)
        if not all(isinstance(record, PivResponse) for record in records):
            raise TypeError("expected PivResponse records")
        pairs = (ffi.c_uint16 * (2 * len(records)))(
            *(_unsigned(v, 65535) for r in records for v in (r.container, r.status)))
        data = _validation_spans(tuple(record.data for record in records))
        size = self._ops["piv_inventory_size"]()
        if not size:
            raise NotImplementedError("PIV inventory unavailable in this build")
        storage, scratch = _aligned_workspace(size, self._ops["piv_inventory_alignment"]())
        return pairs, data, storage, scratch

    def piv_card_crl_targets(self, application: PivApplication, profile: CardProfile,
                             responses: Sequence[PivResponse], limits: ParseLimits, *,
                             include_retired: bool = False, capacity: int = 65536) -> tuple[CrlTarget, ...]:
        """Collect issuer and serial pairs for CRL preparation before validating trust."""
        if type(include_retired) is not bool:
            raise TypeError("expected a boolean retired-certificate selection")
        pairs, data, _storage, scratch = self._piv_inventory(application, profile, responses)
        bounds, work = _parse_limits(limits)
        row = (ffi.c_size_t * (2 + 4 * _Host.PIV_TARGETS_MAX))()
        with _temporary_output(capacity) as buf:
            _check(self._ops["piv_card_crl_targets"](
                application, profile, include_retired, pairs, data, len(data), bounds,
                work.value, scratch, _buffer_view(buf), row, len(row)), "PIV CRL targets")
            if row[0] > _Host.PIV_TARGETS_MAX:
                raise RuntimeError("invalid target count")
            fields = _borrowed_fields(_output_bytes(buf, capacity), row[:2 + 4 * row[0]], 2)
            return tuple(CrlTarget(bytes(next(fields)), bytes(next(fields))) for _ in range(row[0]))

    def check_piv_card(
        self, application: PivApplication, profile: CardProfile, responses: Sequence[PivResponse],
        required: Sequence[PivRequirementCheck], trust: Trust, at: datetime, *,
        contactless: bool = False, piv_legacy: bool = False,
        revocation: Revocation = Revocation.REQUIRED, work: int = 200_000_000,
        compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
    ) -> PivCardReport:
        """Check a captured inventory against explicit card requirements.

        Select application and profile separately. Pass each GET DATA response
        with its status word separate from the payload. Inspect the report's
        accepted flag before relying on the card. Its first_matches tuple follows
        the order of required and can contain None for unmatched requirements.
        """
        if type(contactless) is not bool or type(piv_legacy) is not bool:
            raise TypeError("expected boolean interface and legacy selections")
        policy, count, row = _piv_requirements(required)
        pairs, data, _storage, scratch = self._piv_inventory(application, profile, responses)
        inputs, budget, _state, workspace = self._prepare_validation(
            "piv_card_check", trust, at, revocation, b"", 0, work, compatibility)
        _check_validation(self._ops["piv_card_check"](
            application, profile, contactless, piv_legacy, pairs, data, len(data), policy, count,
            ffi.byref(inputs), budget, ffi.byref(workspace), scratch, row, len(row)))
        return _piv_report(row, count)

    def piv_card_chuid_profile(self, application: PivApplication, profile: CardProfile, *,
                               piv_legacy: bool = False) -> ChuidProfile:
        """Select a signed CHUID schema for the card and selected application."""
        if not isinstance(application, PivApplication) or not isinstance(profile, CardProfile):
            raise TypeError("expected PivApplication and CardProfile")
        if type(piv_legacy) is not bool:
            raise TypeError("expected a boolean legacy selection")
        selected = ffi.c_uint32()
        _check(self._ops["piv_card_chuid_profile"](
            application, profile, piv_legacy, ffi.byref(selected)), "CHUID profile")
        return ChuidProfile(selected.value)

    def validate_piv_credential(
        self, card: bytes, chuid: bytes, trust: Trust, at: datetime, *,
        profile: CardProfile, schema: ChuidProfile, twic_reader_policy: bool = False,
        biometric: Optional[bytes] = None, biometric_format: PivCbeffFormat = PivCbeffFormat.UNKNOWN,
        signature_kind: PivCmsKind = PivCmsKind.BIOMETRIC, require_current: bool = True,
        security: Optional[bytes] = None, objects: Optional[Sequence[tuple[int, bytes]]] = None,
        single_digest: bool = False, unsigned_chuid: bool = False,
        revocation: Revocation = Revocation.REQUIRED, work: int = 200_000_000,
        compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
    ) -> CertificateReport:
        """Validate the 9E certificate and signed CHUID before dependent objects.

        Supply complete CHUID and security containers. Pass the BC value for a
        biometric. Each inventory pair holds a container ID and its hash input.
        Omitting objects authenticates only the map. single_digest selects one
        entry. unsigned_chuid checks TWIC container 3002 after the whole inventory.
        """
        for value, expected in ((profile, CardProfile), (schema, ChuidProfile),
                                (biometric_format, PivCbeffFormat), (signature_kind, PivCmsKind),
                                (require_current, bool), (single_digest, bool), (unsigned_chuid, bool)):
            if not isinstance(value, expected):
                raise TypeError(f"expected {expected.__name__}")
        if biometric == b"" or security == b"":
            raise ValueError("empty credential object")
        entries = () if objects is None else _validation_inputs(objects, _Native.LDS_MAX_GROUPS)
        if objects is not None and not entries:
            raise ValueError("empty inventory")
        ids = (ffi.c_uint16 * len(entries))(*(_unsigned(key, 65535) for key, _ in entries))
        values = _validation_spans(tuple(value for _, value in entries))
        args = (_Span.borrow(card), profile, _Span.borrow(chuid), schema,
                _twic_reader_flag(twic_reader_policy), _Span.borrow(b"" if biometric is None else biometric),
                biometric_format, signature_kind, require_current,
                _Span.borrow(b"" if security is None else security), ids, values, len(entries),
                single_digest, unsigned_chuid)
        report = self._validate("piv_credential_validate", args, trust, at, revocation,
                                b"", 0, work, compatibility)
        return CertificateReport(report.anchor_index, bool(report.revocation_checked), report.remaining)

    def validate_piv_content_signer(self, signer: bytes, trust: Trust, at: datetime, *,
                                    profile: CardProfile, revocation: Revocation = Revocation.REQUIRED,
                                    purpose: bytes = b"", key_usage: int = 0,
                                    compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                                    work: int = 200_000_000) -> CertificateReport:
        """Check the content-signing certificate and its path for this card profile."""
        if not isinstance(profile, CardProfile):
            raise TypeError("expected a CardProfile")
        report = self._validate("piv_content_signer_validate", (_Span.borrow(signer), profile), trust, at,
                                revocation, purpose, key_usage, work, compatibility)
        return CertificateReport(report.anchor_index, bool(report.revocation_checked), report.remaining)

    def validate_piv_cvc(self, card: bytes, signer: bytes, curve: Curve, trust: Trust, at: datetime, *,
                         profile: CardProfile, intermediate: bytes = b"", expected_uuid: bytes = b"",
                         revocation: Revocation = Revocation.REQUIRED,
                         purpose: bytes = b"", key_usage: int = 0,
                         compatibility: ValidationCompatibility = ValidationCompatibility.STRICT,
                         work: int = 200_000_000) -> PivCvcReport:
        """Validate the signer and card chain. Supply a 16-byte expected_uuid to bind the card."""
        if not isinstance(profile, CardProfile):
            raise TypeError("expected a CardProfile")
        args = _cvc_chain(card, signer, curve, intermediate, expected_uuid)
        inputs, budget, _storage, workspace = self._prepare_validation(
            "piv_cvc_validate", trust, at, revocation, purpose, key_usage, work, compatibility)
        remaining = ffi.c_size_t(budget)
        row = _CVC_LAYOUT()
        status = self._ops["piv_cvc_validate"](*args, profile, ffi.byref(inputs), ffi.byref(remaining),
                                               ffi.byref(workspace), row, len(row))
        _check_validation(status)
        return PivCvcReport(PivCvc._from_layout(card, row), remaining.value)

    def piv_security(self, encoded: bytes, *, wrapped: bool = True) -> PivSecurity:
        """Read a PIV or TWIC Security Object. Set wrapped=False for the 53 contents."""
        layout = (ffi.c_size_t * 5)()
        _security_check(self._ops["piv_security_read"](
            *_piv_input(encoded, wrapped), layout, len(layout)))
        start, length, cms, size, groups = layout
        view = memoryview(encoded)
        return PivSecurity(view[start:start + length], view[cms:cms + size], groups)

    def piv_security_group(self, encoded: bytes, container: int, *,
                           wrapped: bool = True) -> Optional[int]:
        """Return the group number for a container ID or None when absent."""
        group = ffi.c_uint32()
        status = self._ops["piv_security_group_find"](
            *_piv_input(encoded, wrapped), _unsigned(container, 65535), ffi.byref(group))
        if status == Status.END:
            return None
        _security_check(status)
        return group.value

    def _der_read(self, operation, encoded, fields=0):
        row = (ffi.c_size_t * _DER_LAYOUT_ENTRIES)()
        status = self._ops["der_read"](operation, _Span.borrow(encoded), row, len(row))
        _check_encoding(status, "DER")
        return row[0], tuple(_borrowed_fields(encoded, row[1:1 + 2 * fields])) if fields else ()

    def _der_span(self, operation, encoded):
        _, (value,) = self._der_read(operation, encoded, 1)
        return value

    def der_integer(self, encoded: bytes) -> DerInteger:
        """Retain the exact two's-complement contents, including a required sign octet."""
        negative, (value,) = self._der_read(_DerOperation.INTEGER, encoded, 1)
        return DerInteger(value, bool(negative))

    def der_positive_integer(self, encoded: bytes) -> memoryview:
        """Borrow the unsigned magnitude of a strictly positive INTEGER."""
        return self._der_span(_DerOperation.POSITIVE_INTEGER, encoded)

    def der_integer_contents(self, contents: bytes) -> None:
        """Check IMPLICIT INTEGER contents of any width or sign."""
        self._der_read(_DerOperation.INTEGER_CONTENTS, contents)

    def der_uint32(self, encoded: bytes) -> int:
        """Read a nonnegative INTEGER through UINT32_MAX."""
        return self._der_read(_DerOperation.UINT32, encoded)[0]

    def der_uint32_contents(self, contents: bytes) -> int:
        """Read IMPLICIT INTEGER contents through UINT32_MAX."""
        return self._der_read(_DerOperation.UINT32_CONTENTS, contents)[0]

    def der_bit_string(self, encoded: bytes) -> DerBitString:
        """Borrow the payload and return the number of unused low bits."""
        unused, (bits,) = self._der_read(_DerOperation.BIT_STRING, encoded, 1)
        return DerBitString(bits, unused)

    def der_oid(self, encoded: bytes) -> memoryview:
        """Borrow the encoded OID contents."""
        return self._der_span(_DerOperation.OID, encoded)

    def der_oid_contents(self, contents: bytes) -> None:
        """Check IMPLICIT OBJECT IDENTIFIER contents."""
        self._der_read(_DerOperation.OID_CONTENTS, contents)

    def der_boolean(self, encoded: bytes) -> bool:
        """Read a canonical BOOLEAN."""
        return bool(self._der_read(_DerOperation.BOOLEAN, encoded)[0])

    def der_null(self, encoded: bytes) -> None:
        """Check a complete NULL encoding."""
        self._der_read(_DerOperation.NULL, encoded)

    def der_sequence(self, encoded: bytes) -> memoryview:
        """Borrow the unparsed SEQUENCE contents."""
        return self._der_span(_DerOperation.SEQUENCE, encoded)

    def der_set(self, encoded: bytes) -> memoryview:
        """Borrow the unparsed SET contents. The caller checks member order."""
        return self._der_span(_DerOperation.SET, encoded)

    def der_algorithm_identifier(self, encoded: bytes) -> DerAlgorithmIdentifier:
        """Decode a complete DER AlgorithmIdentifier and borrow its fields.

        The oid contains only the OID value bytes. The parameters field retains
        its tag and length when present. An omitted field gives None.
        """
        return DerAlgorithmIdentifier(*self._der_read(_DerOperation.ALGORITHM_IDENTIFIER, encoded, 2)[1])

    def der_subject_public_key(self, encoded: bytes) -> DerSubjectPublicKey:
        """Read SubjectPublicKeyInfo and borrow the byte-aligned key payload."""
        _, (oid, parameters, key) = self._der_read(_DerOperation.SUBJECT_PUBLIC_KEY, encoded, 3)
        return DerSubjectPublicKey(DerAlgorithmIdentifier(oid, parameters), key)

    def der_private_key_info(self, encoded: bytes) -> DerPrivateKeyInfo:
        """Read PKCS #8 or OneAsymmetricKey. Check key consistency separately."""
        unused, fields = self._der_read(_DerOperation.PRIVATE_KEY_INFO, encoded, 5)
        oid, parameters, key, attributes, public = fields
        bits = None if public is None else DerBitString(public, unused)
        return DerPrivateKeyInfo(DerAlgorithmIdentifier(oid, parameters), key, attributes, bits)

    def der_rsa_public(self, encoded: bytes) -> DerRsaPublicKey:
        """Borrow positive modulus and exponent magnitudes from PKCS #1."""
        return DerRsaPublicKey(*self._der_read(_DerOperation.RSA_PUBLIC, encoded, 2)[1])

    def der_rsa_private(self, encoded: bytes) -> DerRsaPrivateKey:
        """Borrow two-prime PKCS #1 fields. Check key mathematics separately."""
        return DerRsaPrivateKey(*self._der_read(_DerOperation.RSA_PRIVATE, encoded, 8)[1])

    def der_rsa_pkcs8(self, encoded: bytes) -> DerRsaPrivateKey:
        """Borrow RSA components and identify PSS-only keys in PKCS #8."""
        pss_only, fields = self._der_read(_DerOperation.RSA_PKCS8, encoded, 8)
        return DerRsaPrivateKey(*fields, pss_only=bool(pss_only))

    def check_rsa_signature_scheme(self, encoded: bytes, algorithm: Digest, *,
                                   mgf_hash: Optional[Digest] = None, salt_length: int = 0) -> None:
        """Check PKCS #8 restrictions. Supply mgf_hash and salt_length for PSS."""
        scheme = _Host.RSA_V15 if mgf_hash is None else _Host.RSA_PSS
        mgf = 0 if mgf_hash is None else _digest_id(mgf_hash)
        status = self._ops["rsa_pkcs8_check"](_Span.borrow(encoded), scheme, _digest_id(algorithm),
                                              mgf, _uint32(salt_length))
        _check_encoding(status, "RSA signature scheme")

    def der_ecdsa_signature(self, encoded: bytes) -> DerSignaturePair:
        """Borrow positive r and s magnitudes. The verifier checks group bounds."""
        return DerSignaturePair(*self._der_read(_DerOperation.ECDSA_SIGNATURE, encoded, 2)[1])

    def cms_signed_data(self, encoded: bytes, limits: ParseLimits,
                        profile: TlvProfile = TlvProfile.DER) -> CmsSignedData:
        """Decode a CMS ContentInfo and borrow the original signed-data fields.

        Select BER only when the consuming profile allows it. A detached message
        has content set to None. Use validate_cms() with the required content type
        and trust records before accepting the message.
        """
        row = _cms_read(self._ops["cms_signed_data_read"], encoded, limits, profile,
                        _CMS_SIGNED_DATA_ENTRIES)
        return CmsSignedData(row[0], *_borrowed_fields(encoded, row, 2))

    def cms_signer_info(self, encoded: bytes, limits: ParseLimits,
                        profile: TlvProfile = TlvProfile.DER) -> CmsSignerInfo:
        """Parse one complete SignerInfo and borrow its original fields."""
        row = _cms_read(self._ops["cms_signer_info_read"], encoded, limits, profile,
                        _CMS_SIGNER_ENTRIES)
        return _cms_signer(encoded, row)

    def cms_signers(self, encoded: bytes, limits: ParseLimits, max_signers: int,
                    profile: TlvProfile = TlvProfile.DER) -> tuple[CmsSignerInfo, ...]:
        """Read an entire signerInfos SET in encoded order under a single work budget."""
        maximum = _unsigned(max_signers, ffi.c_size_t(-1).value)
        stride = _CMS_SIGNER_ENTRIES
        layout, count = _cms_read(self._ops["cms_signers_read"], encoded, limits, profile,
                                  stride, max_signers=maximum)
        return tuple(_cms_signer(encoded, layout[i:i + stride])
                     for i in range(0, count * stride, stride))

    def cms_digest_algorithms_check(self, algorithms: bytes, selected: DerAlgorithmIdentifier,
                                    limits: ParseLimits) -> Digest:
        """Check the signer's digest against the encoded digestAlgorithms SET."""
        if not isinstance(selected, DerAlgorithmIdentifier):
            raise TypeError("expected a DerAlgorithmIdentifier")
        bounds, work = _parse_limits(limits)
        parameters = _Span() if selected.parameters is None else _field_span(selected.parameters)
        algorithm = ffi.c_uint32()
        _cms_status(self._ops["cms_digest_algorithms_check"](
            _Span.borrow(algorithms), _field_span(selected.oid), parameters, bounds,
            ffi.byref(work), ffi.byref(algorithm)))
        return Digest(algorithm.value)

    def cms_signed_attributes(self, encoded: bytes, limits: ParseLimits, *,
                              encoding: CmsAttributeEncoding, oids: CmsAttributeOids,
                              other: CmsOtherAttributes) -> CmsSignedAttributes:
        """Read a complete [0] signedAttrs field under explicit encoding and OID policies."""
        for value, kind in ((encoding, CmsAttributeEncoding), (oids, CmsAttributeOids),
                            (other, CmsOtherAttributes)):
            if not isinstance(value, kind):
                raise TypeError(f"expected a {kind.__name__}")
        bounds, work = _parse_limits(limits)
        row = (ffi.c_size_t * _CMS_ATTRIBUTE_ENTRIES)()
        _cms_status(self._ops["cms_signed_attributes_read"](
            _Span.borrow(encoded), encoding, oids, other, bounds, ffi.byref(work), row, len(row)))
        return _cms_attributes(encoded, row)

    def piv_cms(self, encoded: bytes, kind: PivCmsKind, limits: ParseLimits, *,
                identifiers: Optional[tuple[bytes, bytes]] = None,
                profile: TlvProfile = TlvProfile.DER,
                encoding: CmsAttributeEncoding = CmsAttributeEncoding.DER,
                oids: CmsAttributeOids = CmsAttributeOids.PIV,
                other: CmsOtherAttributes = CmsOtherAttributes.SKIP_LISTED) -> PivCms:
        """Parse one signed object. Supply a FASC-N and GUID to compare signed attributes."""
        for value, expected in ((kind, PivCmsKind), (profile, TlvProfile),
                                (encoding, CmsAttributeEncoding), (oids, CmsAttributeOids),
                                (other, CmsOtherAttributes)):
            if not isinstance(value, expected):
                raise TypeError(f"expected a {expected.__name__}")
        fascn, guid = (b"", b"") if identifiers is None else identifiers
        if identifiers is not None and (len(fascn) != 25 or len(guid) != 16):
            raise ValueError("expected a 25-byte FASC-N and 16-byte GUID")
        bounds, work = _parse_limits(limits)
        row = (ffi.c_size_t * _Host.PIV_CMS_ENTRIES)()
        _cms_status(self._ops["piv_cms_read"](
            _Span.borrow(encoded), kind, profile, encoding, oids, other, _field_span(fascn),
            _field_span(guid), bounds, ffi.byref(work), row, len(row)))
        end = _CMS_SIGNED_DATA_ENTRIES
        envelope = CmsSignedData(row[0], *_borrowed_fields(encoded, row[:end], 2))
        signer = _cms_signer(encoded, row[end:end + _CMS_SIGNER_ENTRIES])
        end += _CMS_SIGNER_ENTRIES
        attrs = _cms_attributes(signer.signed_attributes, row[end:end + _CMS_ATTRIBUTE_ENTRIES])
        certificate, = _borrowed_fields(encoded, row[-3:-1])
        match = None if row[-1] == ffi.c_size_t(-1).value else bool(row[-1])
        return PivCms(envelope, signer, attrs, certificate, match)

    def cms_content_digest(self, encoded: bytes, algorithm: Digest, limits: ParseLimits) -> bytes:
        """Hash an encapsulated OCTET STRING's value. For detached content use digest()."""
        bounds, work = _parse_limits(limits)
        written = ffi.c_size_t()
        with _temporary_output(_CMS_MAX_DIGEST) as output:
            _cms_status(self._ops["cms_content_digest"](
                _Span.borrow(encoded), _digest_id(algorithm), bounds, ffi.byref(work),
                output, len(output), ffi.byref(written)))
            return _output_bytes(output, written.value)

    def cms_content_digest_check(self, attributes: CmsSignedAttributes, expected_type: bytes,
                                 algorithm: Digest, digest: bytes, work: int) -> bool:
        """Match the type OID contents and full digest. Verify the signature and trust separately."""
        if not isinstance(attributes, CmsSignedAttributes):
            raise TypeError("expected CmsSignedAttributes")
        budget = ffi.c_size_t(_unsigned(work, ffi.c_size_t(-1).value))
        matched = ffi.c_uint32()
        _cms_status(self._ops["cms_content_digest_check"](
            _field_span(attributes.content_type), _field_span(attributes.message_digest),
            _Span.borrow(expected_type), _digest_id(algorithm), _Span.borrow(digest),
            ffi.byref(budget), ffi.byref(matched)))
        return bool(matched.value)

    def twic_ccl_read(self, line: bytes) -> TwicCclRecord:
        """Decode one cancellation record without a line ending."""
        with _temporary_output(_Host.TWIC_CCL_RECORD_BYTES) as out:
            status = self._ops["twic_ccl_read"](_Span.borrow(line), _Workspace(ffi.addressof(out), len(out)))
            _check_encoding(status, "CCL record")
            return TwicCclRecord._decode(bytes(out))

    def twic_ccl_stream(self, max_bytes: int, max_records: int, visit) -> TwicCclStream:
        """Import bounded chunks. The visitor receives one TwicCclRecord per complete row."""
        return TwicCclStream(self, max_bytes, max_records, visit)

    def twic_ccl_index(self, image: bytes, max_records: int) -> TwicCclIndex:
        """Validate and own a packed image of sorted FASC-Ns."""
        length = bytes.__len__(_bytes(image))
        return TwicCclIndex(self, length // _Native.TWIC_CCL_FASCN_BYTES, max_records, image=image)

    def twic_ccl_index_from_source(self, count: int, max_records: int, source) -> TwicCclIndex:
        """Read each key once from source(position), starting at zero."""
        return TwicCclIndex(self, count, max_records, source=source)

    def twic_ccl_store(self, slots: int, records_per_slot: int) -> TwicCclStore:
        """Allocate fixed storage for a current list and staged replacements."""
        return TwicCclStore(self, slots, records_per_slot)

    def twic_ccl_contains(self, csv: bytes, fascn: bytes, max_records: int) -> bool:
        """Check a complete list for a binary FASC-N. False means absent from this list."""
        limit = _unsigned(max_records, ffi.c_size_t(-1).value)
        listed = ffi.c_uint32()
        status = self._ops["twic_ccl_contains"](
            *_span(csv), *_span(fascn), limit, ffi.byref(listed))
        if status == Status.ARGUMENT:
            raise ValueError("expected a 25-byte binary FASC-N")
        if status == Status.LIMIT:
            raise OverflowError("TWIC list exceeds max_records")
        if status == Status.INVALID:
            raise ValueError("invalid or incomplete TWIC canceled card list")
        _check(status)
        return bool(listed.value)

    def twic_ccl_is_fresh(self, *, published_at: int, received_at: int, now: int,
                          max_age: int, minimum_publication: int) -> bool:
        """Check trusted Unix timestamps against an inclusive age in seconds and a floor."""
        values = (published_at, received_at, now, max_age, minimum_publication)
        status = self._ops["twic_ccl_check_freshness"](
            *(_unsigned(value, (1 << 64) - 1) for value in values))
        if status == Status.STALE:
            return False
        if status == Status.INVALID:
            raise ValueError("expected published_at <= received_at <= now")
        _check(status)
        return True

    def _digest_size(self, operation, algorithm):
        return self._ops[operation](_digest_id(algorithm))

    def digest_size(self, algorithm: Digest) -> int:
        """Return the one-shot digest size in bytes, or zero when unavailable."""
        return self._digest_size("digest_size", algorithm)

    def digest(self, algorithm: Digest, data: bytes) -> bytes:
        """Return the complete digest of data, including for empty input.

        Use digest_size() to check availability. For chunked input, open a hash()
        stream instead of joining the chunks.
        """
        _bytes(data)
        size = self.digest_size(algorithm)
        if not size:
            raise NotImplementedError(f"{algorithm.name} unavailable in this build")
        with _temporary_output(size) as output:
            _check(self._ops["digest"](algorithm, data, bytes.__len__(data), output, size))
            return bytes(output)

    def hash_size(self, algorithm: Digest) -> int:
        """Return the streaming digest size in bytes, or zero when unavailable."""
        return self._digest_size("hash_size", algorithm)

    def hash_workspace_size(self, algorithm: Digest) -> int:
        """Return bytes needed by a stream, or zero when unavailable."""
        return self._digest_size("hash_workspace_size", algorithm)

    def hash(self, algorithm: Digest) -> Hash:
        """Start a digest stream. A with block clears its workspace on exit.

        Example:
            With a binary input stream named source::

                with crypto.hash(Digest.SHA256) as stream:
                    for chunk in iter(lambda: source.read(65536), b""):
                        stream.update(chunk)
                    fingerprint = stream.digest()

        Finalization consumes the stream. Start a new stream for the next message.
        """
        return Hash(self, algorithm)

    def blake2_workspace_size(self, algorithm: Blake2Algorithm) -> int:
        """Return workspace bytes for BLAKE2, or zero when unavailable."""
        if not isinstance(algorithm, Blake2Algorithm):
            raise TypeError("expected a Blake2Algorithm")
        return self._ops["blake2_workspace_size"](algorithm)

    def blake2b(self, *, digest_size: int = 64, key: bytes = b"") -> Blake2Hash:
        """Start BLAKE2b with 1..64 digest bytes. An empty key selects unkeyed hashing."""
        return Blake2Hash(self, Blake2Algorithm.BLAKE2B, digest_size, key)

    def blake2s(self, *, digest_size: int = 32, key: bytes = b"") -> Blake2Hash:
        """Start BLAKE2s with 1..32 digest bytes. An empty key selects unkeyed hashing."""
        return Blake2Hash(self, Blake2Algorithm.BLAKE2S, digest_size, key)

    def an10922_size(self, algorithm: An10922Algorithm) -> int:
        """Return the master and card key length in bytes, or zero when unavailable."""
        if not isinstance(algorithm, An10922Algorithm):
            raise TypeError("expected an An10922Algorithm")
        return self._ops["an10922_size"](algorithm)

    def an10922_diversify_into(self, algorithm: An10922Algorithm, master_key: bytes,
                               input_data: bytes, output: bytearray) -> int:
        """Write a card key and return its byte count. Keep output exclusive during use.

        Supply 1..31 input bytes for AES or 1..15 for TDEA. Failure leaves output unchanged.
        """
        size = self.an10922_size(algorithm)
        if not size:
            raise NotImplementedError(f"{algorithm.name} AN10922 unavailable")
        buffer = _destination(output, allow_empty=True)
        status = self._ops["an10922_diversify"](algorithm, *_span(master_key), *_span(input_data),
                                                buffer, ffi.sizeof(buffer))
        if status:
            raise _native_error(status, "AN10922", output_limit=True)
        return size

    def pbkdf2_size(self, algorithm: Digest) -> int:
        """Return the PBKDF2 digest length, or zero when unavailable."""
        return self._digest_size("pbkdf2_size", algorithm)

    def pbkdf2_into(self, algorithm: Digest, password: bytes, salt: bytes, iterations: int,
                    max_hmac_calls: int, output: bytearray) -> None:
        """Derive len(output) bytes using PBKDF2-HMAC.

        The cost is iterations times the number of digest-sized output blocks,
        rounded up to include a partial final block. For example, SHA-256 with
        a 48-byte output consumes two HMAC calls per iteration.

        Raises:
            OverflowError: The required work exceeds max_hmac_calls. Output is unchanged.
            ValueError: The iteration count or output length is invalid.
        """
        buffer = _destination(output, allow_empty=True)
        status = self._ops["pbkdf2_derive_bounded"](
            _digest_id(algorithm), *_span(password), *_span(salt), _uint32(iterations),
            _uint32(max_hmac_calls), buffer, ffi.sizeof(buffer))
        if status == Status.ARGUMENT:
            raise ValueError("invalid PBKDF2 iteration count or destination length")
        _check(status)

    def sskdf_size(self, algorithm: Digest) -> int:
        """Return the single-step digest length, or zero when unavailable."""
        return self._digest_size("sskdf_size", algorithm)

    def sskdf_into(self, algorithm: Digest, secret: bytes, info: bytes, output: bytearray) -> None:
        """Fill output from a shared secret and encoded FixedInfo. Keep it exclusive during use."""
        buffer = _destination(output, allow_empty=True)
        status = self._ops["sskdf_derive"](_digest_id(algorithm), *_span(secret), *_span(info),
                                           buffer, ffi.sizeof(buffer))
        _check(status, "SSKDF")

    def sskdf_parts_into(self, algorithm: Digest, secret: bytes, info: Sequence[bytes],
                         output: bytearray) -> None:
        """Derive into exclusive nonempty output using up to KDF_MAX_PARTS FixedInfo fragments.

        Each block reads the fragments in order without separators. An empty sequence
        supplies empty FixedInfo. The shared secret must be nonempty.
        """
        buffer = _destination(output, allow_empty=True)
        parts = _ordered_parts(info, KDF_MAX_PARTS)
        status = self._ops["sskdf_derive_parts"](_digest_id(algorithm), *_span(secret),
                                                parts, len(parts), buffer, ffi.sizeof(buffer))
        _check(status, "SSKDF")

    def hkdf_size(self, algorithm: Digest, operation: HkdfOperation) -> int:
        """Return the digest length in bytes, or zero when the operation is unavailable."""
        if not isinstance(algorithm, Digest) or not isinstance(operation, HkdfOperation):
            raise TypeError("expected a Digest and an HkdfOperation")
        return self._ops["hkdf_size"](algorithm, operation)

    def _hkdf(self, algorithm, operation, length, first, second, info=None, *, multipart=False):
        args = [algorithm, *_span(first)]
        if multipart:
            parts = _ordered_parts(second, KDF_MAX_PARTS)
            args.extend((parts, len(parts)))
        else:
            args.extend(_span(second))
        if operation == HkdfOperation.DERIVE:
            args.extend(_span(info))
        size = self.hkdf_size(algorithm, operation)
        if not size:
            raise NotImplementedError(f"{algorithm.name} HKDF {operation.name} unavailable")
        if operation == HkdfOperation.EXTRACT:
            length = size
        # Bound the allocation before entering ctypes (RFC 5869 section 2.3).
        if type(length) is not int:
            raise TypeError("expected an integer output length")
        if not 1 <= length <= 255 * size:
            raise ValueError("invalid HKDF output length")
        with _temporary_output(length) as output:
            if multipart:
                call = (self._ops["hkdf_extract_parts"] if operation == HkdfOperation.EXTRACT
                        else self._ops["hkdf_derive_parts"])
            else:
                call = self._ops[f"hkdf_{operation.name.lower()}"]
            status = call(*args, output, length)
            if status == Status.ARGUMENT:
                raise ValueError("invalid HKDF input length")
            _check(status)
            return bytes(output)

    def hkdf_extract(self, algorithm: Digest, salt: bytes, ikm: bytes) -> bytes:
        """Extract a digest-sized pseudorandom key. Use empty bytes for an omitted salt."""
        return self._hkdf(algorithm, HkdfOperation.EXTRACT, None, salt, ikm)

    def hkdf_extract_parts(self, algorithm: Digest, salt: bytes, ikm: Sequence[bytes]) -> bytes:
        """Extract from up to KDF_MAX_PARTS ordered fragments without joining them."""
        return self._hkdf(algorithm, HkdfOperation.EXTRACT, None, salt, ikm, multipart=True)

    def hkdf_derive_parts(self, algorithm: Digest, salt: bytes, ikm: Sequence[bytes],
                          info: bytes, length: int) -> bytes:
        """Derive from ordered fragments. An empty sequence supplies zero input bytes."""
        return self._hkdf(algorithm, HkdfOperation.DERIVE, length, salt, ikm, info, multipart=True)

    def hkdf_expand(self, algorithm: Digest, prk: bytes, info: bytes, length: int) -> bytes:
        """Expand a pseudorandom key at least one digest long to length bytes."""
        return self._hkdf(algorithm, HkdfOperation.EXPAND, length, prk, info)

    def hkdf_derive(self, algorithm: Digest, salt: bytes, ikm: bytes,
                    info: bytes, length: int) -> bytes:
        """Extract and expand in one call, keeping the intermediate key in native storage."""
        return self._hkdf(algorithm, HkdfOperation.DERIVE, length, salt, ikm, info)

    def _key_operation(self, mode, direction, kek, data):
        if not isinstance(mode, KeyWrap):
            raise TypeError("expected a KeyWrap mode")
        _bytes(kek)
        _bytes(data)
        width, length = bytes.__len__(kek), bytes.__len__(data)
        if not self._ops[f"key_can_{direction}"](mode, width):
            raise NotImplementedError(f"{mode.name} {direction} unavailable for this key length")
        capacity = self._ops[f"key_{direction}_size"](mode, length)
        if not capacity:
            raise ValueError("invalid key wrap input length")
        with _temporary_output(capacity) as output:
            args = mode, kek, width, data, length, output, capacity
            if direction == "wrap":
                _check(self._ops["key_wrap"](*args))
                return bytes(output)
            written = ffi.c_size_t()
            status = self._ops["key_unwrap"](*args, ffi.byref(written))
            if status == Status.INVALID:
                raise ValueError("key unwrap failed")
            _check(status)
            return _output_bytes(output, written.value)

    def wrap_key(self, mode: KeyWrap, kek: bytes, data: bytes) -> bytes:
        """Wrap key material with an AES key-encryption key.

        KW takes at least 16 bytes in multiples of eight. KWP accepts a nonempty
        input and includes padding. The receiving side must select the same mode.

        Raises:
            ValueError: The selected mode cannot wrap the input length.
            NotImplementedError: This build lacks the mode or key width.
        """
        return self._key_operation(mode, "wrap", kek, data)

    def unwrap_key(self, mode: KeyWrap, kek: bytes, wrapped: bytes) -> bytes:
        """Return key bytes only after the wrapper's integrity checks pass.

        Use the original wrapping mode and key-encryption key. Invalid lengths
        and failed integrity checks raise ValueError. The returned bytes are
        immutable and remain in Python-managed memory.
        """
        return self._key_operation(mode, "unwrap", kek, wrapped)

    def gcm_workspace_size(self, key_length: int) -> int:
        """Return streaming GCM workspace bytes or zero for an unsupported key width."""
        return self._ops["gcm_workspace_size"](_unsigned(key_length, sys.maxsize))

    def gcm_sealer(self, key: bytes, nonce: bytes, *, tag_length: int = 16,
                   short_tag: bool = False) -> GcmSealer:
        """Begin incremental GCM encryption with a fresh nonce.

        Choose a 12–16 byte tag. The shorter 4- and 8-byte tags require explicit
        short_tag selection and the packet and key-use limits of SP 800-38D
        Appendix C. Call finish() once after the final plaintext chunk.
        """
        return GcmSealer(self, key, nonce, tag_length=tag_length, short_tag=short_tag)

    def stream_cipher_workspace_size(self, algorithm: StreamCipherAlgorithm) -> int:
        """Return the byte count required for this stream, or zero if unavailable."""
        if not isinstance(algorithm, StreamCipherAlgorithm):
            raise TypeError("expected a StreamCipherAlgorithm")
        return self._ops["stream_cipher_workspace_size"](algorithm)

    def stream_cipher(self, algorithm: StreamCipherAlgorithm, key: bytes, nonce: bytes,
                      counter: int) -> StreamCipher:
        """Start a stream with a 32-byte key and an initial block counter.

        ChaCha20 takes a 12-byte nonce and a 32-bit counter. Salsa20/20 takes
        an 8-byte nonce and a 64-bit counter. Never reuse a nonce under the same key.
        """
        return StreamCipher(self, algorithm, key, nonce, counter)

    def cipher_workspace_size(self, mode: CipherMode, direction: CipherDirection,
                              key_length: int) -> int:
        """Return workspace bytes for this key width and direction, or zero if unavailable."""
        if not isinstance(mode, CipherMode) or not isinstance(direction, CipherDirection):
            raise TypeError("expected a CipherMode and CipherDirection")
        if type(key_length) is not int:
            raise TypeError("expected an integer key length")
        if not 0 <= key_length <= sys.maxsize:
            raise ValueError("invalid key length")
        return self._ops["cipher_workspace_size"](mode, direction, key_length)

    def cipher(self, mode: CipherMode, direction: CipherDirection, key: bytes, *,
               iv: Optional[bytes] = None) -> Cipher:
        """Create a stateful cipher for one direction and key.

        For IV modes, supply iv here or call set_iv() before processing data.
        Each update continues the current message. ECB and CBC require whole
        blocks. For authenticated messages use seal() and open() with an AEAD mode.
        """
        return Cipher(self, mode, direction, key, iv=iv)

    def _can(self, direction, mode, key_length):
        if not isinstance(mode, Aead) or type(key_length) is not int:
            raise TypeError("expected an Aead mode and integer key length")
        if not 0 <= key_length <= sys.maxsize:
            raise ValueError("invalid byte count")
        return bool(self._ops[f"aead_can_{direction}"](mode, key_length))

    def can_seal(self, mode: Aead, key_length: int) -> bool:
        """Check encryption support for a key length in bytes."""
        return self._can("seal", mode, key_length)

    def can_open(self, mode: Aead, key_length: int) -> bool:
        """Check decryption support for a key length in bytes."""
        return self._can("open", mode, key_length)

    def _packet(self, direction, mode, key, nonce, aad, text, short_tag):
        if type(short_tag) is not bool:
            raise TypeError("expected boolean short_tag")
        for value in (key, nonce, aad, text):
            _bytes(value)
        if not self._can(direction, mode, bytes.__len__(key)):
            raise NotImplementedError(f"{mode.name} {direction} unavailable for this key length")
        return (mode, short_tag, key, bytes.__len__(key), nonce, bytes.__len__(nonce),
                aad, bytes.__len__(aad), text, bytes.__len__(text))

    def seal(self, mode: Aead, key: bytes, nonce: bytes, aad: bytes, plaintext: bytes,
             *, tag_length: int = 16, short_tag: bool = False) -> tuple[bytes, bytes]:
        """Return a pair of bytes objects containing the ciphertext and detached tag.

        Use a unique nonce per message under the key. Additional authenticated
        data (aad) is authenticated but stays outside the ciphertext. Supply
        identical aad to open(). Tag length is in bytes and depends on the mode.

        Example:
            For a fresh AES-GCM key and an unused nonce::

                ciphertext, tag = crypto.seal(Aead.GCM, key, nonce, header, message)
                assert crypto.open(Aead.GCM, key, nonce, header, ciphertext, tag) == message
        """
        args = self._packet("seal", mode, key, nonce, aad, plaintext, short_tag)
        if type(tag_length) is not int:
            raise TypeError("expected an integer tag length")
        if not 1 <= tag_length <= 16:
            raise ValueError("invalid tag length")
        return self._seal_packet("aead_seal", args, tag_length)

    def open(self, mode: Aead, key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes,
             tag: bytes, *, short_tag: bool = False) -> bytes:
        """Authenticate the ciphertext and associated data, then return the plaintext.

        Enforce the protocol's expected tag length before this call. Pass the
        detached tag separately from ciphertext. A failed check raises ValueError.
        An unsupported mode or key width raises NotImplementedError.
        """
        args = self._packet("open", mode, key, nonce, aad, ciphertext, short_tag)
        return self._open_packet("aead_open", args, tag)

    def siv_can_seal(self, key_length: int) -> bool:
        """Check AES-SIV encryption support for a combined key length in bytes."""
        return bool(self._ops["siv_can_seal"](_unsigned(key_length, sys.maxsize)))

    def siv_can_open(self, key_length: int) -> bool:
        """Check AES-SIV decryption support for a combined key length in bytes."""
        return bool(self._ops["siv_can_open"](_unsigned(key_length, sys.maxsize)))

    def _siv_packet(self, direction, key, associated_data, text):
        key, length = _span(key)
        if not self._ops[f"siv_can_{direction}"](length):
            raise NotImplementedError("AES-SIV unavailable for this key length")
        parts = _ordered_parts(associated_data, _SIV_MAX_AD)
        count = len(parts)
        return key, length, parts, count, *_span(text)

    def siv_seal(self, key: bytes, associated_data: Sequence[bytes],
                 plaintext: bytes) -> tuple[bytes, bytes]:
        """Return ciphertext and the detached 16-byte IV. Empty components count."""
        args = self._siv_packet("seal", key, associated_data, plaintext)
        return self._seal_packet("siv_seal", args, _SIV_TAG_LENGTH)

    def siv_open(self, key: bytes, associated_data: Sequence[bytes], ciphertext: bytes,
                 tag: bytes) -> bytes:
        """Authenticate ordered components and ciphertext. A mismatch raises ValueError."""
        args = self._siv_packet("open", key, associated_data, ciphertext)
        if bytes.__len__(_bytes(tag)) != _SIV_TAG_LENGTH:
            raise ValueError("AES-SIV requires a 16-byte tag")
        return self._open_packet("siv_open", args, tag)

    def _seal_packet(self, operation, args, tag_length):
        size = args[-1]  # Both packet forms end in the text span.
        with _temporary_output(size) as output, _temporary_output(tag_length) as tag:
            _check(self._ops[operation](*args, output, size, tag, tag_length))
            return bytes(output), bytes(tag)

    def _open_packet(self, operation, args, tag):
        _bytes(tag)
        size = args[-1]
        with _temporary_output(size) as output:
            status = self._ops[operation](*args, tag, bytes.__len__(tag), output, size)
            if status == Status.INVALID:
                raise ValueError("authentication failed")
            _check(status)
            return bytes(output)

    def _mac_size(self, direction, algorithm):
        return self._ops[f"mac_{direction}_size"](_mac_id(algorithm))

    def kbkdf_available(self, algorithm: Mac, mode: KbkdfMode) -> bool:
        """Check the selected PRF and mode independently of one-shot MAC support."""
        if not isinstance(mode, KbkdfMode):
            raise TypeError("expected a KbkdfMode")
        return bool(self._ops["kbkdf_available"](_mac_id(algorithm), mode))

    def kbkdf_fixed_input(self, label: bytes, context: bytes, derived_bytes: int) -> bytes:
        """Encode Label, Context and the requested derived length for SP 800-108r1."""
        _bytes(label)
        _bytes(context)
        if type(derived_bytes) is not int:
            raise TypeError("expected a derived length in bytes")
        _unsigned(derived_bytes, ffi.c_size_t(-1).value)
        size = bytes.__len__(label) + bytes.__len__(context) + 5
        with _temporary_output(size) as output:
            status = self._ops["kbkdf_fixed_input"](label, bytes.__len__(label), context,
                                                     bytes.__len__(context), derived_bytes, output, size)
            if status == Status.ARGUMENT:
                raise ValueError("invalid fixed input label or derived length")
            _check(status)
            return bytes(output)

    def _kbkdf(self, algorithm, mode, bits, location, key, first, fixed, output):
        if type(bits) is not int or not isinstance(location, CounterLocation):
            raise TypeError("expected integer counter width and CounterLocation")
        destination = _destination(output, allow_empty=True)
        status = self._ops["kbkdf_derive"](
            _mac_id(algorithm), mode, _uint32(bits), location,
            *_span(key), *_span(first), *_span(fixed), destination, ffi.sizeof(destination))
        _check(status, "KBKDF derivation")

    def kbkdf_counter_into(self, algorithm: Mac, key: bytes, bits: int, before: bytes,
                           after: bytes, output: bytearray) -> None:
        """Fill output using before || counter || after. Keep output exclusive."""
        self._kbkdf(algorithm, KbkdfMode.COUNTER, bits, CounterLocation.NONE,
                    key, before, after, output)

    def kbkdf_feedback_into(self, algorithm: Mac, key: bytes, iv: bytes, fixed: bytes,
                            output: bytearray, *, bits: int = 0,
                            location: CounterLocation = CounterLocation.NONE) -> None:
        """Derive into exclusive output with feedback and an optional counter."""
        self._kbkdf(algorithm, KbkdfMode.FEEDBACK, bits, location, key, iv, fixed, output)

    def kbkdf_pipeline_into(self, algorithm: Mac, key: bytes, fixed: bytes,
                            output: bytearray, *, bits: int = 0,
                            location: CounterLocation = CounterLocation.NONE) -> None:
        """Derive into exclusive output with double-pipeline iteration."""
        self._kbkdf(algorithm, KbkdfMode.PIPELINE, bits, location, key, b"", fixed, output)

    def mac_minimum_size(self, algorithm: Mac, *, short_tag: bool = False) -> int:
        """Minimum one-shot tag bytes, or zero if neither direction supports this policy."""
        if type(short_tag) is not bool:
            raise TypeError("expected boolean short_tag")
        return self._ops["mac_minimum_size"](_mac_id(algorithm), short_tag)

    def mac_generate_size(self, algorithm: Mac) -> int:
        """Return the full tag size in bytes, or zero when generation is unavailable."""
        return self._mac_size("generate", algorithm)

    def mac_verify_size(self, algorithm: Mac) -> int:
        """Return the full tag size in bytes, or zero when verification is unavailable."""
        return self._mac_size("verify", algorithm)

    def mac_stream_size(self, algorithm: Mac) -> int:
        """Return the full streaming tag size in bytes, or zero when unavailable."""
        return self._mac_size("stream", algorithm)

    def mac_stream_workspace_size(self, algorithm: Mac) -> int:
        """Return bytes needed by a MAC stream, or zero when unavailable."""
        return self._mac_size("stream_workspace", algorithm)

    def mac_stream(self, algorithm: Mac, key: bytes) -> MacStream:
        """Start a full-tag MAC stream. Use a with block for cleanup on early exit."""
        return MacStream(self, algorithm, key)

    def _generate_tag(self, operation, length, short_tag, maximum, selection, *inputs):
        if not maximum:
            raise NotImplementedError("MAC generation unavailable in this build")
        _tag_length(length, short_tag, maximum)
        args = _tag_inputs(selection, short_tag, inputs)
        with _temporary_output(length) as output:
            status = self._ops[operation](*args, output, length)
            if status == Status.ARGUMENT:
                raise ValueError("tag length outside selected policy")
            _check(status)
            return bytes(output)

    def _verify_tag(self, operation, tag, short_tag, maximum, selection, *inputs):
        if not maximum:
            raise NotImplementedError("MAC verification unavailable in this build")
        tag, length = _span(tag)
        _tag_length(length, short_tag, maximum)
        args = _tag_inputs(selection, short_tag, inputs)
        status = self._ops[operation](*args, tag, length)
        if status == Status.ARGUMENT:
            raise ValueError("key or tag length outside selected policy")
        return _verified(status, operation)

    def mac(self, algorithm: Mac, key: bytes, data: bytes, length: int, *,
            short_tag: bool = False) -> bytes:
        """Compute the protocol's fixed-length tag. Short tags require explicit selection."""
        return self._generate_tag("mac_generate", length, short_tag,
                                  self.mac_generate_size(algorithm), (algorithm,), key, data)

    def verify_mac(self, algorithm: Mac, key: bytes, data: bytes, tag: bytes, *,
                   short_tag: bool = False) -> bool:
        """Check a tag after enforcing the protocol's fixed length. False means mismatch."""
        return self._verify_tag("mac_verify", tag, short_tag,
                                self.mac_verify_size(algorithm), (algorithm,), key, data)

    def kmac256_minimum_size(self, *, short_tag: bool = False) -> int:
        """Minimum KMAC256 tag bytes for the selected policy, or zero if disabled."""
        if type(short_tag) is not bool:
            raise TypeError("expected boolean short_tag")
        return self._ops["kmac256_minimum_size"](short_tag)

    def kmac256_available(self, operation: MacOperation) -> bool:
        """Check the selected KMAC256 operation independently."""
        if not isinstance(operation, MacOperation):
            raise TypeError("expected a MacOperation")
        return bool(self._ops["kmac256_available"](operation))

    def kmac256_workspace_size(self) -> int:
        """Return bytes needed by a KMAC256 stream, or zero when unavailable."""
        return self._ops["kmac256_workspace_size"]()

    def kmac256_stream(self, key: bytes, *, custom: bytes = b"") -> Kmac256Stream:
        """Start a KMAC256 stream with an optional customization string."""
        return Kmac256Stream(self, key, custom=custom)

    def kmac256(self, key: bytes, data: bytes, length: int, *, custom: bytes = b"",
                short_tag: bool = False) -> bytes:
        """Generate a KMAC256 tag with the exact requested length in bytes."""
        maximum = _KMAC_MAX_BYTES if self.kmac256_available(MacOperation.GENERATE) else 0
        return self._generate_tag("kmac256_generate", length, short_tag, maximum,
                                  (), key, data, custom)

    def verify_kmac256(self, key: bytes, data: bytes, tag: bytes, *, custom: bytes = b"",
                       short_tag: bool = False) -> bool:
        """Check a KMAC256 tag of the protocol's fixed length. False means mismatch."""
        return self._verify_tag("kmac256_verify", tag, short_tag, _KMAC_MAX_BYTES,
                                (), key, data, custom)

    def iso9797_available(self, operation: MacOperation, algorithm: Iso9797Algorithm,
                          padding: Iso9797Padding, key_length: int) -> bool:
        """Check the operation, algorithm, padding and key length in bytes."""
        if not isinstance(operation, MacOperation) or type(key_length) is not int:
            raise TypeError("expected a MacOperation and integer key length")
        if not 0 <= key_length <= sys.maxsize:
            raise ValueError("invalid key length")
        selection = _iso9797_selection(algorithm, padding)
        return bool(self._ops["iso9797_available"](operation, *selection, key_length))

    def iso9797_workspace_size(self) -> int:
        """Return bytes needed by an ISO 9797 stream, or zero when unavailable."""
        return self._ops["iso9797_workspace_size"]()

    def iso9797_stream(self, algorithm: Iso9797Algorithm, padding: Iso9797Padding,
                       key: bytes) -> Iso9797Stream:
        """Start an ISO 9797 stream for a full eight-byte tag."""
        return Iso9797Stream(self, algorithm, padding, key)

    def iso9797(self, algorithm: Iso9797Algorithm, padding: Iso9797Padding, key: bytes,
                data: bytes, length: int = 8, *, short_tag: bool = False) -> bytes:
        """Generate an ISO 9797 tag. A short tag requires explicit selection."""
        return self._generate_tag("iso9797_generate", length, short_tag, 8,
                                  _iso9797_selection(algorithm, padding), key, data)

    def verify_iso9797(self, algorithm: Iso9797Algorithm, padding: Iso9797Padding, key: bytes,
                       data: bytes, tag: bytes, *, short_tag: bool = False) -> bool:
        """Check an ISO 9797 tag of the protocol's fixed length. False means mismatch."""
        return self._verify_tag("iso9797_verify", tag, short_tag, 8,
                                _iso9797_selection(algorithm, padding), key, data)

    def _verify_digest(self, operation, size, alignment, parameters, *inputs):
        args = list(parameters)
        for value in inputs:
            _bytes(value)
            args.extend((value, bytes.__len__(value)))
        if not size or not alignment:
            raise NotImplementedError("verification unavailable in this build")
        storage, workspace = _aligned_workspace(size, alignment)
        try:
            status = self._ops[operation](*args, ffi.byref(workspace))
            # INVALID includes malformed keys and signatures.
            return _verified(status, operation)
        finally:
            ffi.memset(storage, 0, ffi.sizeof(storage))

    def _ec_private(self, operation, curve, args, attempts, work):
        if not isinstance(curve, Curve) or not isinstance(work, WorkBudget):
            raise TypeError("expected a Curve and WorkBudget")
        attempts = _unsigned(attempts, ffi.c_size_t(-1).value)
        with work._lock:
            status = self._ops[operation](curve, *args, attempts, ffi.byref(work._counter))
        if status == Status.INVALID:
            raise ValueError("invalid EC key")
        _check(status, operation)

    def ec_generate_key_pair_into(self, curve: Curve, private: bytearray, public: bytearray, *,
                                  work: WorkBudget, attempts: int = 64, entropy=os.urandom):
        """Write a big-endian private scalar and an uncompressed SEC 1 point.

        Use separate bytearrays for private and public. For an enabled curve,
        the point occupies ec_point_size(curve) bytes and the scalar occupies
        half that length rounded down. Keep both buffers exclusively owned
        during the call and clear the scalar after use.
        """
        if not callable(entropy):
            raise TypeError("expected a callable entropy source")
        scalar, point = _destination(private), _destination(public)
        args = (_buffer_view(scalar), _buffer_view(point), ffi.byref(_entropy_source(entropy)))
        self._ec_private("ec_generate_key_pair", curve, args, attempts, work)

    def _sign_ecdsa(self, curve, private, public, digest, work, attempts, algorithm, entropy):
        key = _input_span(private)
        if not 0 < key.length <= 66:
            raise ValueError("invalid EC private key length")
        output = (ffi.c_uint8 * (2 * key.length))()
        args = (key, _input_span(public), _input_span(digest), _buffer_view(output))
        if entropy is None:
            if not isinstance(algorithm, Digest):
                raise TypeError("expected a Digest")
            self._ec_private("ecdsa_sign_digest", curve, (algorithm, *args), attempts, work)
        else:
            source = _entropy_source(entropy)
            self._ec_private("ecdsa_sign_digest_external_random", curve, (*args, ffi.byref(source)),
                             attempts, work)
        return bytes(output)

    def sign_ecdsa(self, curve: Curve, algorithm: Digest, private: _BytesInput, public: _BytesInput,
                   digest: _BytesInput, *, work: WorkBudget, attempts: int = 64) -> bytes:
        """Sign the digest using RFC 6979 and return the fixed-width r and s concatenated."""
        return self._sign_ecdsa(curve, private, public, digest, work, attempts, algorithm, None)

    def sign_ecdsa_random(self, curve: Curve, private: _BytesInput, public: _BytesInput,
                          digest: _BytesInput, *, work: WorkBudget, attempts: int = 64,
                          entropy=os.urandom) -> bytes:
        """Sign with a fresh nonce. The entropy source must supply fresh cryptographic bytes."""
        if not callable(entropy):
            raise TypeError("expected a callable entropy source")
        return self._sign_ecdsa(curve, private, public, digest, work, attempts, None, entropy)

    def ec_point_size(self, curve: Curve) -> int:
        """Return the uncompressed point length in bytes, or zero when unavailable."""
        if not isinstance(curve, Curve):
            raise TypeError("expected a Curve")
        return self._ops["ec_point_size"](curve)

    def ec_point_work(self, curve: Curve, operation: EcPointOperation) -> int:
        """Return the operation cost, or zero when unavailable."""
        if not isinstance(curve, Curve) or not isinstance(operation, EcPointOperation):
            raise TypeError("expected a Curve and an EcPointOperation")
        return self._ops["ec_point_work"](curve, operation)

    def _ec_point(self, curve, operation, first, second, work, destination=None):
        cost = self.ec_point_work(curve, operation)
        if not cost:
            raise NotImplementedError(f"{operation.name} unavailable for this curve")
        length = self.ec_point_size(curve)
        if operation == EcPointOperation.VALIDATE:
            length = 0
        elif operation == EcPointOperation.ECDH:
            length = (length - 1) // 2
        if work is None:
            work = WorkBudget(cost)
        if not isinstance(work, WorkBudget):
            raise TypeError("expected a WorkBudget")
        if destination is not None and ffi.sizeof(destination) < length:
            raise ValueError("destination too small for EC result")
        left, right = _input_span(first), _input_span(second)
        storage, workspace = _aligned_workspace(self._ops["ec_point_workspace_size"](curve),
                                                self._ops["ec_point_workspace_alignment"](curve))
        try:
            target = _temporary_output(length) if destination is None else nullcontext(destination)
            with target as output:
                with work._lock:
                    status = self._ops["ec_point"](curve, operation, left, right,
                                                   _buffer_view(output), ffi.byref(workspace),
                                                   ffi.byref(work._counter))
                if operation == EcPointOperation.VALIDATE:
                    return _verified(status, "EC public key validation")
                if status == Status.ARGUMENT:
                    raise ValueError("EC output overlaps an input")
                if status == Status.INVALID:
                    raise ValueError("invalid EC input or infinite result")
                if status == Status.LIMIT:
                    raise OverflowError("insufficient EC work")
                _check(status)
                return bytes(output) if destination is None else None
        finally:
            ffi.memset(storage, 0, ffi.sizeof(storage))

    def ec_point_add(self, curve: Curve, left: _BytesInput, right: _BytesInput, *,
                     work: Optional[WorkBudget] = None) -> bytes:
        """Add uncompressed SEC 1 points. An optional budget tracks charged arithmetic,
        including invalid points and infinite results. By default fund one operation.
        """
        return self._ec_point(curve, EcPointOperation.ADD, left, right, work)

    def ec_point_add_into(self, curve: Curve, left: _BytesInput, right: _BytesInput, output: bytearray,
                          *, work: Optional[WorkBudget] = None) -> None:
        """Write the sum into the first ec_point_size(curve) bytes of a separate buffer."""
        self._ec_point(curve, EcPointOperation.ADD, left, right, work, _destination(output))

    def ec_point_multiply(self, curve: Curve, scalar: _BytesInput, base: _BytesInput, *,
                          work: Optional[WorkBudget] = None) -> bytes:
        """Multiply an uncompressed point by a fixed-width big-endian scalar.
        An optional budget tracks charged arithmetic, including invalid operands.
        """
        return self._ec_point(curve, EcPointOperation.MULTIPLY, scalar, base, work)

    def ec_point_multiply_into(self, curve: Curve, scalar: _BytesInput, base: _BytesInput,
                               output: bytearray, *, work: Optional[WorkBudget] = None) -> None:
        """Write the product into the first ec_point_size(curve) bytes of a separate buffer."""
        self._ec_point(curve, EcPointOperation.MULTIPLY, scalar, base, work, _destination(output))

    def ec_public_key(self, curve: Curve, scalar: _BytesInput, *,
                      work: Optional[WorkBudget] = None) -> bytes:
        """Derive an uncompressed SEC 1 public key from a fixed-width big-endian scalar."""
        return self._ec_point(curve, EcPointOperation.PUBLIC_KEY, scalar, b"", work)

    def ec_public_key_into(self, curve: Curve, scalar: _BytesInput, output: bytearray, *,
                           work: Optional[WorkBudget] = None) -> None:
        """Write ec_point_size(curve) bytes into a separate public key buffer."""
        self._ec_point(curve, EcPointOperation.PUBLIC_KEY, scalar, b"", work, _destination(output))

    def ec_validate_public_key(self, curve: Curve, public_key: _BytesInput, *,
                               work: Optional[WorkBudget] = None) -> bool:
        """Check the uncompressed encoding and curve membership. Authenticate the peer separately."""
        return self._ec_point(curve, EcPointOperation.VALIDATE, public_key, b"", work)

    def ecdh(self, curve: Curve, scalar: _BytesInput, peer_public_key: _BytesInput, *,
             work: Optional[WorkBudget] = None) -> bytes:
        """Return the fixed-width shared X coordinate for the protocol's key derivation step."""
        return self._ec_point(curve, EcPointOperation.ECDH, scalar, peer_public_key, work)

    def ecdh_into(self, curve: Curve, scalar: _BytesInput, peer_public_key: _BytesInput,
                  output: bytearray, *, work: Optional[WorkBudget] = None) -> None:
        """Write (ec_point_size(curve) - 1) // 2 shared secret bytes into a separate buffer."""
        self._ec_point(curve, EcPointOperation.ECDH, scalar, peer_public_key, work, _destination(output))

    def verify_ecdsa(self, curve: Curve, public_key: bytes, digest: bytes,
                     signature: bytes) -> bool:
        """Verify a precomputed digest against an uncompressed SEC 1 public key.

        Supply fixed-width big-endian r followed by s. For a DER signature,
        decode it with der_ecdsa_signature() and left-pad each magnitude to the
        curve width. An invalid key or signature returns False. Establish trust
        in the supplied public key separately.
        """
        if not isinstance(curve, Curve):
            raise TypeError("expected a Curve")
        return self._verify_digest("ecdsa_verify", self._ops["ecdsa_workspace_size"](curve),
                                   self._ops["ecdsa_workspace_alignment"](curve), (curve,),
                                   public_key, digest, signature)

    def begin_rsa_keygen(self, bits: int, *, candidates: int, requests: int) -> RsaKeyGeneration:
        """Start a resumable RSA generator for a modulus width in bits.

        The candidate and entropy request limits span the entire operation.
        Call step() with a work allowance and check for None before consuming the
        key components. Use a with block to clear unfinished state.
        """
        return RsaKeyGeneration(self, bits, candidates, requests)

    def rsa_cost(self, options: RsaOptions, key: Sequence[bytes]) -> int:
        """Work units for the key, scheme, label and randomness limits."""
        cost = ffi.c_uint32()
        _check(self._ops["rsa_cost"](*options._arguments(key), ffi.byref(cost)), "RSA cost")
        return cost.value

    def rsa_execute(self, options: RsaOptions, key: Sequence[bytes], data: bytes,
                    work: WorkBudget, *, entropy=os.urandom) -> bytes:
        """Run the selected RSA operation against a shared work allowance.

        Pass unsigned big-endian components in n, e order for public operations.
        For private keys append d, p, q and, when required, dP, dQ, qInv. Size
        the work allowance with rsa_cost() using the same options and components.

        Validation returns empty bytes on success. DERIVE_CRT returns the three
        fixed-width CRT components concatenated in order. Invalid encodings raise
        ValueError and a work limit raises OverflowError.
        """
        args = options._arguments(key)
        width = args[1][0].length if args[2] else 0
        if width > 512:
            raise NotImplementedError("RSA width exceeds 4096 bits")
        if options.operation in (RsaOperation.VALIDATE, RsaOperation.VALIDATE_CRT):
            width = 0
        elif options.operation == RsaOperation.DERIVE_CRT:
            width = 3 * (width // 2)
        length = ffi.c_size_t()
        source = _entropy_source(entropy)
        with _temporary_output(width) as output, work._lock:
            status = self._ops["rsa_execute"](
                *args, options.any_odd, _Span.borrow(data), _Workspace(ffi.addressof(output), width),
                ffi.byref(length), ffi.byref(source), ffi.byref(work._counter))
            _check_encoding(status, "RSA")
            return _output_bytes(output, length.value)

    def rsa_modulus_supported(self, bits: int) -> bool:
        """Check a modulus width in bits. Each operation also has its own build settings."""
        supported = ffi.c_uint32()
        _check(self._ops["rsa_modulus_supported"](_unsigned(bits, sys.maxsize),
                                                  ffi.byref(supported)), "RSA modulus check")
        return bool(supported.value)

    def rsa_exponent_in_fips_range(self, exponent: bytes) -> bool:
        """Check an unsigned big-endian exponent against FIPS 186-5 A.1.1."""
        accepted = ffi.c_uint32()
        _check(self._ops["rsa_exponent_in_fips_range"](_Span.borrow(exponent),
                                                       ffi.byref(accepted)), "RSA exponent check")
        return bool(accepted.value)

    def rsa_raw_public(self, modulus: bytes, exponent: bytes, representative: bytes) -> bytes:
        """Apply the public operation to a modulus-width integer. Use verify_rsa_* for signatures."""
        key = _Span.borrow(modulus)
        public_exponent = _Span.borrow(exponent)
        value = _Span.borrow(representative)
        size = self._ops["rsa_public_workspace_size"](key.length)
        alignment = self._ops["rsa_public_workspace_alignment"](key.length)
        if not size or not alignment:
            raise NotImplementedError("raw RSA public operation unavailable for this width")
        output = (ffi.c_uint8 * key.length)()
        storage, workspace = _aligned_workspace(size, alignment)
        try:
            status = self._ops["rsa_raw_public"](key, public_exponent, value, output, key.length,
                                                ffi.byref(workspace))
            if status == Status.INVALID:
                raise ValueError("invalid RSA key or representative")
            _check(status, "raw RSA public operation")
            return bytes(output)
        finally:
            ffi.memset(storage, 0, ffi.sizeof(storage))

    def _encode_rsa(self, scheme, algorithm, digest, modulus_length, mgf, salt):
        algorithm = _digest_id(algorithm)
        if type(modulus_length) is not int:
            raise TypeError("expected an integer modulus length")
        length = _unsigned(modulus_length, sys.maxsize // 8)
        if not self.rsa_modulus_supported(length * 8):
            raise NotImplementedError("unsupported RSA modulus length")
        output = (ffi.c_uint8 * length)()
        status = self._ops["rsa_encode_digest"](scheme, algorithm, mgf, _Span.borrow(digest),
                                                _Span.borrow(salt), output, length)
        _check_encoding(status, "RSA signature")
        return bytes(output)

    def encode_rsa_v15(self, algorithm: Digest, digest: bytes, modulus_length: int) -> bytes:
        """Encode a digest for PKCS #1 v1.5. Supply the modulus length in bytes."""
        return self._encode_rsa(_Host.RSA_V15, algorithm, digest, modulus_length, 0, b"")

    def encode_rsa_pss(self, algorithm: Digest, digest: bytes, modulus_length: int, *,
                       mgf_hash: Digest, salt: bytes) -> bytes:
        """Encode PSS with caller-supplied salt. Supply the modulus length in bytes."""
        return self._encode_rsa(_Host.RSA_PSS, algorithm, digest, modulus_length,
                                _digest_id(mgf_hash), salt)

    def prepare_rsa_public_key(self, modulus: _BytesInput, exponent: _BytesInput) -> PreparedRsaPublicKey:
        """Copy minimal unsigned big-endian key components. Keep both stable during this call."""
        return PreparedRsaPublicKey(self, modulus, exponent)

    def _verify_rsa(self, scheme, algorithm, modulus, exponent, digest, signature, mgf, salt):
        algorithm = _digest_id(algorithm)
        length = bytes.__len__(_bytes(modulus))
        size = self._ops["rsa_workspace_size"](scheme, length)
        alignment = self._ops["rsa_workspace_alignment"](scheme, length)
        return self._verify_digest("rsa_verify_digest", size, alignment,
                                   (scheme, algorithm, mgf, salt), modulus, exponent, digest, signature)

    def verify_rsa_v15(self, algorithm: Digest, modulus: bytes, exponent: bytes,
                       digest: bytes, signature: bytes) -> bool:
        """Verify a PKCS #1 v1.5 digest using minimal unsigned big-endian key components."""
        return self._verify_rsa(_Host.RSA_V15, algorithm, modulus, exponent, digest, signature, 0, 0)

    def verify_rsa_pss(self, algorithm: Digest, modulus: bytes, exponent: bytes, digest: bytes,
                       signature: bytes, *, mgf_hash: Digest, salt_length: int) -> bool:
        """Verify a PSS digest with the protocol's MGF1 hash and exact salt length in bytes."""
        return self._verify_rsa(_Host.RSA_PSS, algorithm, modulus, exponent, digest, signature,
                                *_pss_options(mgf_hash, salt_length))
