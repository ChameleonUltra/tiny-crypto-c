<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Tiny-Crypto-Python

Tiny-Crypto-Python lets Python 3.9+ scripts verify signatures, hash files and
exchange smart card commands using the Tiny-Crypto family's native library.
Install the `tiny-crypto-python` distribution and import `tiny_crypto`.

[Tiny-Crypto family](https://tiny-crypto.mistial.dev/#choose-a-language) ·
[Tiny-Crypto-C](https://tiny-crypto.mistial.dev/c/) ·
[Tiny-Crypto-Rust](https://tiny-crypto.mistial.dev/rust/) ·
[OpenPhysical.TinyCryptoNet](https://tiny-crypto.mistial.dev/dotnet/)

## Install

Activate a virtual environment and run these commands from the repository root.
Choose a C toolchain that targets the same architecture as your Python interpreter.
This build enables SHA-256 and P-256 verification.

```sh
cmake -S . -B build-ffi-python -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_ENABLE_SHA256=ON -DTINY_CRYPTO_ENABLE_EC=ON \
  -DTINY_CRYPTO_EC_ENABLE_KEYGEN=OFF -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build-ffi-python --config Release
cmake --install build-ffi-python --config Release --prefix build-ffi-python/install
python -m pip install ./bindings/python
```

The wheel contains the Python modules. Deploy the native library separately.
For additional features, see [host builds](ffi.md#build-and-install).

## Hash and verify

Save this as `verify.py` at the checkout root and run `python verify.py`. It verifies the
P-256 signature from RFC 6979, Appendix A.2.5. `Crypto` takes the absolute path of the
trusted library and checks ABI 3 and the workspace layout.

```python
import sys
from pathlib import Path
from tiny_crypto import Crypto, Curve, Digest

prefix = Path(__file__).resolve().parent / "build-ffi-python" / "install"
library = {
    "linux": "lib/libtiny-crypto-c-ffi.so",
    "darwin": "lib/libtiny-crypto-c-ffi.dylib",
    "win32": "bin/tiny-crypto-c-ffi.dll",
}[sys.platform]

key = bytes.fromhex(
    "04"
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
)
signature = bytes.fromhex(
    "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
)
try:
    crypto = Crypto(str(prefix / library))
    digest = crypto.digest(Digest.SHA256, b"sample")
    if not crypto.verify_ecdsa(Curve.P256, key, digest, signature):
        sys.exit("Invalid signature or key")
except (OSError, RuntimeError) as error:
    sys.exit(str(error))
print("Signature verified")
```

Use `bytes` for each input. `digest` returns the full hash. `verify_ecdsa` accepts an
uncompressed SEC 1 public key and a precomputed digest. Encode the signature as the
fixed-width big-endian integers `r` and `s` concatenated in that order. The result is
`False` for invalid signatures and malformed keys. Establish trust in the key separately.

## Validation compatibility

`Crypto.validate_certificate`, `validate_card_certificate` and `validate_cms`
use `ValidationCompatibility.STRICT` for each call. Strict validation requires
numbered CRLs. To order unnumbered CRLs by `thisUpdate`, pass
`compatibility=ValidationCompatibility.CRL_THIS_UPDATE`.

`validate_cms`, `build_cms_path` and `cms_signer_verify` accept additional
flags for CMS. Use `CMS_BER_ENVELOPE` for BER
framing, `CMS_BER_ATTRIBUTES` for definite-length signed attributes in received
order, and `CMS_ABSENT_RSA_PARAMETERS` for omitted `rsaEncryption` parameters.
Combine the required flags with `|`. The default requires DER framing, DER
attributes and explicit NULL parameters. Select revocation coverage and
attribute OIDs separately with `revocation` and `attribute_oids`.

## RSA verification

Use the [full host build](ffi.md#net) and import `Crypto` and `Digest` from `tiny_crypto`.
For a SHA-256 digest, call `crypto.verify_rsa_v15(Digest.SHA256, n, e, digest, signature)`.
For a PSS profile using MGF1-SHA-256 and a 32-byte salt, call
`crypto.verify_rsa_pss` with the same arguments and the keywords
`mgf_hash=Digest.SHA256` and `salt_length=32`. Supply `n`, `e`, `digest` and
`signature` as `bytes`. Both methods manage scratch storage and return
`False` for invalid keys or signatures. An unavailable operation raises
`NotImplementedError`. A wrong digest length raises `ValueError`.

## Generate a P-256 key and sign a digest

Use a separate writable buffer for each key. A P-256 scalar occupies 32
bytes. The public point contains a one-byte prefix and two 32-byte coordinates.
This example uses one work budget for both operations.

```python
from hashlib import sha256
from tiny_crypto import Curve, Digest, WorkBudget

private = bytearray(32)
public = bytearray(65)
budget = WorkBudget(10000)
try:
    crypto.ec_generate_key_pair_into(Curve.P256, private, public, work=budget)
    digest = sha256(b"sample").digest()
    signature = crypto.sign_ecdsa(
        Curve.P256, Digest.SHA256, private, public, digest, work=budget)
finally:
    private[:] = bytes(len(private))
```

`sign_ecdsa` uses RFC 6979 and returns the fixed-width scalars r and s
concatenated. `sign_ecdsa_random` generates a fresh nonce per attempt.
Key generation and randomized signing use `os.urandom` by default. A custom
entropy source must return exactly the requested number of fresh random bytes.
Keep mutable buffers exclusive and avoid reentering the active work budget
from a callback.

## Full-point arithmetic

Enable [EC point operations](ec.md#full-point-arithmetic). Pass uncompressed SEC 1
points and fixed-width big-endian scalars as `bytes` or `bytearray`.
`ec_point_add` and `ec_point_multiply` return immutable Python bytes.

Use `ec_point_multiply_into(curve, scalar, base, output)` and
`ec_point_add_into(curve, left, right, output)` for sensitive intermediates.
Allocate a separate `bytearray(crypto.ec_point_size(curve))` for each result.
Keep mutable buffers exclusive during each call. Pass a result directly into
the next operation and overwrite sensitive buffers in a `finally` block.

By default, each call has enough work units for one operation. To share a limit,
create `budget = WorkBudget(units)` once and pass `work=budget` to each call. Query costs with
`crypto.ec_point_work(curve, EcPointOperation.MULTIPLY)` or `EcPointOperation.ADD`.
Insufficient work raises `OverflowError`. Invalid inputs and overlapping output
raise `ValueError`. A failed call preserves the destination. Arithmetic consumes
work even when the resulting point is invalid.

## Hash a stream

Use the same `Crypto` instance to hash a file in bounded chunks. Check streaming
availability with `crypto.hash_size(Digest.SHA256)`. A zero result means the
library omits this streaming algorithm.

```python
from tiny_crypto import Crypto, Digest


def file_digest(crypto: Crypto, path: str) -> str:
    with open(path, "rb") as source, crypto.hash(Digest.SHA256) as stream:
        while chunk := source.read(65536):
            stream.update(chunk)
        return stream.hexdigest()
```

Choose `digest()` for bytes or `digest_into(destination)` for a caller-owned
`bytearray`. A short destination raises `ValueError` and allows retry. Each
successful result consumes the stream. Exiting the context clears unfinished state.

## HKDF key derivation

Use the [full host build](ffi.md#net) for [HKDF](hkdf.md). Import
`HkdfOperation` from `tiny_crypto` and call
`crypto.hkdf_size(Digest.SHA256, HkdfOperation.DERIVE)` to get the digest
length in bytes. A zero result means the selected operation is unavailable.
Check `EXTRACT` and `EXPAND` separately when using the two-step API.

Call `crypto.hkdf_derive(Digest.SHA256, salt, ikm, info, length)` to derive
key bytes from input key material `ikm` and protocol context `info`.
Pass `b""` when the protocol omits the salt. The native library clears
the intermediate pseudorandom key before returning.

For separate steps, `crypto.hkdf_extract(Digest.SHA256, salt, ikm)` returns
one digest-sized pseudorandom key. Pass that key as `prk` to
`crypto.hkdf_expand(Digest.SHA256, prk, info, length)`. A key shorter than
one digest raises `ValueError`. Both expansion and derivation require
`1 <= length <= 255 * digest_size` bytes. Python owns the immutable
key bytes returned to the caller.

## Key wrapping

Use `crypto.wrap_key(KeyWrap.KW, kek, data)` for keys of at least 16 bytes
in multiples of eight bytes. Use `KeyWrap.KWP` for padded wrapping of
arbitrary nonempty key data. Pass the same mode to
`crypto.unwrap_key(mode, kek, wrapped)`. Reject the operation on any exception.
The returned key is an immutable Python byte string.

## Block cipher modes

Use these [block cipher modes](api.md#block-cipher-modes) when a protocol
requires them. They provide no authentication. Verify the protocol's MAC
before using decrypted data. DES and TDEA are for legacy interoperability.

Call `crypto.cipher_workspace_size(mode, direction, len(key))` to check the
selected mode, direction and key width. A zero result means unavailable.
The cipher owns that storage and wipes it on context exit.

This AES-CTR example checks the first block of NIST SP 800-38A, Appendix F.5.1.
The key and initial counter are public test values.

```python
from tiny_crypto import CipherDirection, CipherMode, Crypto


def check_ctr(crypto: Crypto) -> None:
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    initial = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    block = bytearray.fromhex("6bc1bee22e409f96e93d7e117393172a")
    with crypto.cipher(CipherMode.AES_CTR, CipherDirection.ENCRYPT, key, iv=initial) as cipher:
        cipher.update_in_place(block)
    if block.hex() != "874d6191b620e3261bef6864990db6ce":
        raise RuntimeError("AES-CTR test vector mismatch")
```

`update(data)` takes and returns `bytes`. Give `update_in_place(data)` an
exclusive `bytearray`. Calls continue the same message. For ECB and
`AES_DYNAMIC_BLOCK`, omit the IV and process exactly one block per call.
Other modes require an IV at creation or via `cipher.set_iv(iv)`. Start each
new message with a fresh IV. Use 16 bytes for AES and 8 for DES or TDEA.
Use unpredictable CBC and CFB IVs, unique OFB IVs and disjoint CTR counter
ranges under each key. CBC takes whole blocks without padding.

`DES_CFB1` accepts `bit_length=` on either update method. It processes bits
most significant first and preserves the remaining bits and bytes. A short
`DES_CFB64` segment ends the message. Set a fresh IV before continuing
after a short segment or counter exhaustion. On a cipher backend failure,
discard the message and start a new context.

## Message authentication and packet encryption

Use the [full host build](ffi.md) and import `Aead` and `Mac` from `tiny_crypto`.
The full profile defaults to 128-bit keys for GCM, CCM and EAX. Select other widths
with the [mode and direction options](configuration.md).

Use `digest_size`, `mac_generate_size` and `mac_verify_size` for full output lengths
in bytes. A zero result indicates an unavailable operation. For packet modes,
`can_seal` and `can_open` take a mode and the key length in bytes.

For C12.22 EAX-prime, pass the authenticated header as the nonce and
empty AAD. Use the fixed four-byte tag in both directions.

```python
ciphertext, tag = crypto.seal(Aead.EAX_PRIME, key, header, b"", plaintext,
                              tag_length=4, short_tag=True)
plaintext = crypto.open(Aead.EAX_PRIME, key, header, b"", ciphertext, tag,
                        short_tag=True)
```

For AES-GCM, `crypto.seal(Aead.GCM, key, nonce, aad, plaintext)` returns ciphertext
and a 16-byte tag. For CCM or EAX, pass `Aead.CCM` or `Aead.EAX` instead.
Choose a unique nonce for every message under a key. Check the protocol tag
length before calling
`crypto.open(Aead.GCM, key, nonce, aad, ciphertext, tag)`. A mismatch raises
`ValueError`. The `tag_length` keyword selects the generation length.
Short tags require `short_tag=True` in both directions and the limits in the
[host API guide](ffi.md).

For incremental generation, query `crypto.mac_stream_size(algorithm)` for
the full tag size in bytes. A zero result means streaming is unavailable.

```python
from tiny_crypto import Crypto, Mac


def authenticate_file(crypto: Crypto, key: bytes, path: str) -> bytes:
    with open(path, "rb") as source, crypto.mac_stream(Mac.HMAC_SHA256, key) as mac:
        while chunk := source.read(65536):
            mac.update(chunk)
        return mac.digest()
```

The stream returns the full tag and clears its workspace on completion or
context exit. For CMAC protocols with a chaining value, call `mac.set_iv(iv)`
before the first nonempty update. A short `digest_into` destination raises
`ValueError` and preserves the pending message.

Use `crypto.mac(Mac.HMAC_SHA256, key, data, 32)` to generate a tag. Check its
protocol length before calling `crypto.verify_mac(Mac.HMAC_SHA256, key, data, tag)`.
A mismatched tag returns `False`. A length outside the selected range raises
`ValueError`. The same methods support AES-CMAC and legacy DES/TDEA-CMAC.
Use `short_tag=True` only for a protocol with an explicit short-tag length
and a limit on verification attempts per key.

`Digest` covers SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512. `Curve` covers P-192,
P-256, P-384, P-521 and Brainpool P256r1, P384r1 and P512r1. Use `Digest.MD5` only for
legacy checksums. Disabled operations raise `NotImplementedError`. Incorrect Python
types raise `TypeError`. Other native failures raise `RuntimeError`. The binding borrows
inputs for one call and clears temporary output and verification storage before return.

## KMAC256 and legacy ISO 9797-1

Select the KMAC256 customization and output length from the protocol. Output
length is part of the computation. For one-shot generation use
`crypto.kmac256(key, data, length, custom=label)`. Verify with
`crypto.verify_kmac256(key, data, tag, custom=label)` after checking the tag length.

```python
from tiny_crypto import Crypto, MacOperation


def file_tag(crypto: Crypto, path: str, key: bytes, label: bytes) -> bytes:
    if not crypto.kmac256_available(MacOperation.STREAM):
        raise NotImplementedError("KMAC256 streaming requires a matching host build")
    with open(path, "rb") as source, crypto.kmac256_stream(key, custom=label) as mac:
        while chunk := source.read(65536):
            mac.update(chunk)
        return mac.digest(32)
```

For ISO 9797-1, check `crypto.iso9797_available(operation, algorithm, padding, len(key))`.
Select an `Iso9797Algorithm` and `Iso9797Padding` explicitly. Use
`crypto.iso9797(algorithm, padding, key, data)` to generate eight bytes or
`crypto.verify_iso9797(algorithm, padding, key, data, tag)` to verify them.
Use `crypto.iso9797_stream(algorithm, padding, key)` as a context manager.
With `Iso9797Padding.NONE`, an empty or incomplete final block raises
`RuntimeError` and closes the stream. A short destination permits retry.

## SCP01 and SCP02

Use `tiny_crypto_scp_tdea` for existing cards that require TDEA. Select the
[implementation option](scp.md) and provisioned keys for the security domain.
This local SCP02 example uses the [full host build](ffi.md#net) and ephemeral
test keys. Both sessions close on exit, including after a native failure.

```sh
PYTHONPATH=bindings/python python3 - "$PWD/build-ffi-full/install/lib/libtiny-crypto-c-ffi.so" <<'PY'
import secrets
import sys
from tiny_crypto_scp_tdea import Challenges, Command, Configuration, Protocol, ScpTdea

keys = [secrets.token_bytes(16) for _ in range(3)]
config = Configuration(Protocol.SCP02, 0x35, *keys)
challenges = Challenges(secrets.token_bytes(8), secrets.token_bytes(6), b"\x00\x01")
try:
    library = ScpTdea(sys.argv[1])
    card, proof = library.begin_card(config, challenges)
    with card, library.begin_host(config, challenges, proof) as host:
        external = host.external_authenticate(0x84, 3)
        card.accept_external_authentication(external)
        host.finish_external_authentication(0x9000)
        request = Command(0x80, 0xca, 0, 0, b"example")
        decoded = card.unprotect_command(host.protect_command(request))
        if decoded != request:
            sys.exit("Unexpected decoded command")
except (OSError, RuntimeError) as error:
    sys.exit(str(error))
print("Command verified")
PY
```

SCP01 uses encryption and MAC keys and two eight-byte challenges. SCP02 adds the
data encryption key. Use `derive_card_challenge` when the SCP02 option requires a
pseudorandom challenge. For implicit SCP02 call `begin_implicit_host` or
`begin_implicit_card` with the configuration, sequence counter, and application AID.

`protect_command` returns the short APDU through the data field. Handle Le in the
transport. Pass the original unprotected command to SCP02 `protect_response` and
`unprotect_response`. The host receives `(data, status_word)`. Call `begin_rmac`
on both ends, then use `end_rmac` on the card and `finish_rmac` on the host.
[Exchange tests](../tests/ffi/smoke.py) show both modes and response authentication.

`ScpTdeaError.status` carries the [native ABI result](ffi.md#call-the-abi). The
binding wipes native session storage and temporary output. The caller owns the
immutable Python input and result bytes, including the static keys.

## SCP03

Import `Scp03` and `Configuration` from `tiny_crypto_scp03`. Load the native
library with `Scp03` and create a `Configuration` with the implementation option
and provisioned keys. On the card, `begin_card` takes the configuration
and challenges and returns the session and cryptogram. On the host,
`begin_host` also takes the received card cryptogram. Use each session in
a `with` block to wipe its native storage on exit.

The application exchanges challenges and sends and receives APDUs. Pass the
APDU header and body as a `Command`. Pass response data and the two-byte status
word separately. SCP03 sessions expose `begin_rmac` and `end_rmac` between
exchanges. Call `abort` to invalidate an open session.
See the host and card exchange in the [Python smoke client](../tests/ffi/smoke.py).

For independent SCP03 calculations, open a context manager with
`library.derive_keys(config, host_challenge, card_challenge)`.
Pass `Proof.CARD` or `Proof.HOST`
to `keys.cryptogram` and `keys.verify` to identify the sender. A rejected
proof returns `False`. Stop the exchange at that point. For SCP01 and SCP02,
`ScpTdea.derive_keys` takes a configuration and a `Challenges` record. Pass
the same record to each proof operation.

When managing SCP03 messages yourself, `keys.command_mac` returns two
values. Send the short tag with the command and keep the full 16-byte value
for `keys.response_mac` and the next command. Verify the MAC over the
ciphertext before calling `keys.decrypt`. Use the same counter for a
command and its response. Start with one after EXTERNAL AUTHENTICATE.

## SCP11

Load the native library with `tiny_crypto_scp11.Scp11`. On the host,
call `prepare_host`, send its `command_data`, and pass the response body
and status to `confirm` with the authorized card key.
On the card, `card_reply` returns the reply body and
the provisional session. Send the reply with status `9000` and verify the
first protected command before dispatch.

Both roles use context-managed sessions and the same command and response
methods as Python SCP03. The card retains its authorization callback until
cleanup. See the end-to-end exchange in the [Python smoke client](../tests/ffi/smoke.py).

Read the implementation options with `scp.parse_implementation(option)`.
Pass the complete BF21 field and your certificate count limit to
`scp.parse_certificate_store`. Inspect the entries with `store.chain()`.
For a GlobalPlatform chain, call `store.authorize_gp` with your trusted
issuer identifier and public point, curve, expected subject, today's date
as YYYYMMDD and a work budget. Check revocation before using the leaf key.
`scp.parse_gp_certificate(encoded).verify_signature` checks a single
signature. For X.509, use `scp.parse_x509_extension` to read the subject
or authorization rules and validate the path before using either.

Pass the BF20 value from an authenticated certificate to
`scp.parse_authorizations(value)`. The result keeps its own template bytes.
Select the command's `AidRule` for `check_aid`, check the three requested
privilege bytes with `check_privileges`, and pass the cumulative grant in
bytes or `None` to `check_memory`. Call `check_store_data` on the complete
reassembled field. A failed check raises `Scp11Error`. Apply the Security
Domain's own limits before dispatching the command.

For standalone checks, call `scp.transcript(curve, key_version, command_data)`.
The transcript exposes `shared_info`, `receipt` and `verify_receipt`. Verification
returns `False` for invalid framing or a mismatch. The library's `encode_response`
and `parse_response` handle response bodies. Parsed fields are read-only views
of the original bytes. Pass a separate `bytearray` to `x963_sha256_into`.

To replay the key agreement, use `scp.derive_keys_into` with the local
`Role` and a `WorkBudget`. Allocate a `bytearray` of five AES key lengths
for the receipt, encryption, command MAC, response MAC and data encryption
keys, in that order. Verify the receipt and peer identity before calling
`transcript.messaging`. The session copies the keys, so you can wipe the
array immediately. SCP11c card sessions require an authorization callback.

## OSDP Secure Channel

Use the [full host build](ffi.md#net) for this local exchange. Both roles use the same
temporary provisioned key and fresh eight-byte random values. A deployed application
supplies its device key and handles [framing and transport](osdp-sc.md).

```sh
PYTHONPATH=bindings/python python3 - "$PWD/build-ffi-full/install/lib/libtiny-crypto-c-ffi.so" <<'PY'
import secrets
import sys
from tiny_crypto_osdp import KeySource, Osdp

key = secrets.token_bytes(16)
a, b = secrets.token_bytes(8), secrets.token_bytes(8)
try:
    osdp = Osdp(sys.argv[1])
    with osdp.start_controller(KeySource.PROVISIONED, key, a) as controller:
        with osdp.start_peripheral(KeySource.PROVISIONED, key, a, b) as peripheral:
            proof = controller.verify_peripheral(b, peripheral.proof)
            controller.complete(peripheral.complete(proof))
            prefix = bytes.fromhex("53000e000f021560")
            ciphertext, tag = controller.seal(prefix, b"")
            data = peripheral.open(prefix, ciphertext, tag)
except (OSError, RuntimeError) as error:
    sys.exit(str(error))
print("Authenticated", len(data), "bytes of command data")
PY
```

`ciphertext_size(length)` gives the padded size for the prefix's length field. `seal`
returns ciphertext and a four-byte tag. `open` returns authenticated plaintext.
`OsdpError.status` is the [host ABI result](ffi.md#call-the-abi). Authentication failure
clears the session. Exit the context and start a fresh exchange after failure.

For explicit installation mode, pass `KeySource.INSTALLATION` and an empty key. Check
`uses_installation_key` on an established session. Closing wipes native session storage.
The caller owns all Python input and returned bytes, which are immutable and cannot be wiped.
