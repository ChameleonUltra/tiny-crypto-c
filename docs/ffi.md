<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Calling tiny-crypto-c from .NET, Python, or Rust

The Tiny-Crypto family shares one native library. Start with
[OpenPhysical.TinyCryptoNet](../bindings/dotnet/README.md),
[Tiny-Crypto-Python](python.md) or the [Rust host client](#rust-host-abi).

For a first call, [install the shared library](#build-and-install) and compare
`TC_FFI_abi_version()` with the version in your client before passing any records.
See [calling conventions](#call-the-abi) for layout checks and ownership.

## Scope

| Library | Host ABI | Python distribution      | .NET package and assembly        |
| ------- | -------- | ------------------------ | -------------------------------- |
| 3.0.0   | 3        | tiny-crypto-python 3.0.0 | OpenPhysical.TinyCryptoNet 3.0.0 |

The shared library exposes the operations in the [host header](../ffi/tiny_crypto/ffi.h).
The native build selects available operations. The [C API](api.md) and
[safe Rust crate](rust.md) also support direct embedded builds.

Choose the interface by the operation you need.

| Task         | Host ABI 3                                                                                                                                            | Direct native API                                                                                     |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| EC and RSA   | [Signature verification](#digests-and-signature-verification), EC key generation, ECDSA signing, point arithmetic, RSA encoding and public operations | [EC](ec.md) and [RSA](rsa.md)                                                                         |
| Data formats | [TLV readers](#tlv-readers), [encoding](#definite-length-tlv-encoding), [DER readers](#der-readers)                                                   | [TLV parsing and encoding](tlv.md)                                                                    |
| Credentials  | [Certificate, card certificate and CMS checks](#certificate-and-cms-trust-validation)                                                                 | [Whole-card reports](piv-card-check.md) and [composed credential decisions](credential-validation.md) |
| Key material | HKDF, SSKDF, KBKDF, PBKDF2, [AN10922](an10922.md) and [DRBG](#random-generation)                                                                      | [Random generation](drbg.md) with caller-owned state                                                  |

The [Rust host module](#rust-host-abi) declares the ABI directly. Its convenience wrappers
cover selected operations. The safe crate builds from source with its own Cargo features.

ABI version 3 exposes one-shot and streaming SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512 digests.

For [elliptic curves](ec.md#keys-and-ecdh), call `TC_FFI_ec_point_work` with the curve and
operation first. A zero cost means the selection is unavailable. A build can enable ECDH
independently of point addition and multiplication. Allocate aligned scratch using
`TC_FFI_ec_point_workspace_size` and `TC_FFI_ec_point_workspace_alignment`.

Let `n` be the result of `TC_FFI_ec_point_size` and `w = (n - 1) / 2`. Each point consists of
`04` followed by two big-endian coordinates of `w` bytes each. Pass an empty span for an unused
argument. Keep scratch, output and the remaining work counter separate from all inputs.

| Operation                  | First input | Second input | Output on success |
| -------------------------- | ----------- | ------------ | ----------------- |
| `TC_FFI_EC_PUBLIC_KEY`     | Scalar      | Empty        | Point             |
| `TC_FFI_EC_VALIDATE`       | Point       | Empty        | Empty             |
| `TC_FFI_EC_ECDH`           | Scalar      | Peer point   | X coordinate      |
| `TC_FFI_EC_POINT_ADD`      | Point       | Point        | Point             |
| `TC_FFI_EC_POINT_MULTIPLY` | Scalar      | Base point   | Point             |

ECDH validates the peer point and writes all `w` bytes of the shared X coordinate, including
leading zeros. Authenticate the peer key and use the protocol's key derivation function.

For `TC_FFI_ec_generate_key_pair`, reserve `w` bytes for the private scalar and
`1 + 2w` bytes for the uncompressed public point. Wipe the scalar after use.
`TC_FFI_ecdsa_sign_digest` uses RFC 6979. Pass the algorithm that produced
the digest. `TC_FFI_ecdsa_sign_digest_external_random` draws a fresh nonce
for each attempt. Both write the signature as two `w`-byte values, r then s.
Supply separate buffers and bound both the number of attempts and total work.
The entropy callback must fill every request with fresh cryptographic bytes.
Keep its state separate from the inputs, outputs and active work counter.

In .NET use `EcPoint.GenerateKeyPair` with mutable spans for the scalar and
point, then `Ecdsa.SignDigest` or `Ecdsa.SignDigestRandom`. The OS supplies
randomness by default. In Rust use `Curve::generate_key_pair` and borrow the
result in `asymmetric::SigningKey`. Call `sign_digest` for RFC 6979 or
`sign_digest_random` with a cryptographic random source.
Python offers `ecdh_into`, .NET offers `EcPoint.TryDeriveRawSecret` and the Rust host binding
returns a shared secret from `Points::agree`.

ECDSA verification covers P-192, P-256, P-384, P-521 and Brainpool P256r1, P384r1 and P512r1.
RSA verification accepts precomputed SHA digests for PKCS #1 v1.5 and PSS.

For RSA signing, OAEP and validation, query `TC_FFI_rsa_cost` with the same
parameters you plan to use in `TC_FFI_rsa_execute`. Each operation debits
the supplied work counter. Pass the modulus and public exponent first, then
the private exponent and both primes for validation. Keep the key unchanged
after validation. To use CRT, derive the three half-width fields with
`TC_FFI_RSA_DERIVE_CRT` or check supplied values with `TC_FFI_RSA_VALIDATE_CRT`.
Append them in dP, dQ, qInv order. Use fresh cryptographic randomness for
blinding, encryption, validation and PSS salt. Clear private outputs after use.
Validation needs at least 65 random draws per prime. The host clients allow
256 to cover rejected draws.

For key generation, allocate exactly `TC_FFI_rsa_keygen_size` bytes, initially
zero. Start with `TC_FFI_rsa_keygen_init`. Each `TC_FFI_rsa_keygen_step` uses
a fresh work allowance. `TC_FFI_rsa_keygen_step_work` gives enough units to
advance any phase. Continue on `TC_FFI_IN_PROGRESS` and use the output only
on success. Cancel by calling `TC_FFI_rsa_keygen_clear`. The output stores
n, e, d, p and q in order. For a 2048-bit key these fields occupy 256, 3,
256, 128 and 128 bytes. Python returns a tuple of immutable byte strings.
Rust and .NET write into your buffer so you can wipe it after use.

MD5 is available for legacy checksums. The host also supports HKDF, SSKDF, KBKDF, PBKDF2, AN10922,
HMAC, CMAC, KMAC256, ISO 9797-1, AES key wrapping and AES-GCM, CCM, EAX, EAX-prime and SIV packets.
The [PIV secure messaging](#piv-secure-messaging) interface protects commands and
authenticates responses with caller-supplied framing. The host also supports SCP01,
SCP02, SCP03 and SCP11 authentication and secure messaging, detached OSDP cryptography,
and TWIC canceled card list membership and freshness checks.
Each operation follows the native build's feature choices.
The one-shot and streaming selectors are independent.

### Publish certificate records

Use the [snapshot store](x509-store.md) when several checks need the same roots, issuer
certificates and revocation lists. Each reader pins one revision. Publishing a replacement
affects new readers immediately. To withdraw trust from work already in progress, cancel
that work or validate again against the new revision.

1. Choose the slot count and the total DER bytes per slot. Count repeated entries separately.
   Two slots let you replace a publication while a reader holds the old one. Allocate
   `TC_FFI_x509_store_size` bytes at `TC_FFI_x509_store_alignment`, then call
   `TC_FFI_x509_store_init`. Keep the allocation at the same address.
1. Pass the three record lists of a `TC_FFI_trust` to `TC_FFI_x509_store_prepare`. The
   store copies the DER. The application checks and authorizes each proposed change.
   Pass a null records pointer to remove all trust on the next publication.
1. Call `TC_FFI_x509_store_publish` with the revision you approved, starting at zero.
   On `TC_FFI_STALE`, review the newer publication. Use `TC_FFI_x509_store_discard`
   to free a pending slot. A successful publication consumes the prepared slot.
1. Call `TC_FFI_x509_store_acquire` for each reader. Before the first publication it
   returns `TC_FFI_END`. A published empty set returns `TC_FFI_OK` with zero anchors.
   Stop validation in that case. For a populated snapshot, set the evaluation time and
   policy on the returned descriptor before validation. The lists borrow store memory.
1. Call `TC_FFI_x509_store_release` once for each successful acquisition, after using
   the records. The last release of a retired revision frees its slot for reuse.

Serialize lifecycle calls. Published DER stays immutable through the reader's release.
A busy store or a proposed set larger than one slot returns `TC_FFI_LIMIT`.
Python and .NET copy records into an independent trust object on request. Rust borrows
the records for the reader's lifetime.

## Protocol values and host selectors

Use the enum expected by the operation when selecting a mode or profile.
Native status values and host statuses have separate number spaces.
For example, invalid input has native result `TC_RESULT_INVALID` (−1)
and ABI status `TC_FFI_INVALID` (4).

- Python exposes `Native` and `Host` in `tiny_crypto_constants`.
- .NET exposes `NativeConstants` and `HostConstants` in `OpenPhysical.TinyCryptoNet`.
- Safe Rust exposes `tiny_crypto_rust::constants`. The standalone host module
  provides `ffi::constants` for native values and `ffi::TC_FFI_*` for host values.

These constants describe fixed protocol values. Select operations through the
[build configuration](configuration.md) and query sizes for the active profile.

## Native enum width

The host ABI returns `int32_t` status values. Native C and C++ use `TC_result`, also
named `TC_status`. CMake measures its width with the target C compiler. Both the
CMake target and installed headers check that width when compiling clients.
Direct-source projects can set `TC_EXPECTED_RESULT_BYTES` in their shared
`TC_USER_CONFIG` header to enforce the same check across translation units.

Use matching enum flags for all objects sharing native types. The Rust sys crate
requires four-byte status values and checks the native compiler and generated
bindings at build time. Its bare-metal targets use `-fno-short-enums`. The
[Flipper SDK](flipper.md) uses short enums.

## Build and install

This host build enables SHA-256 and EC use with key generation compiled out.

```sh
cmake -S . -B build-ffi -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_ENABLE_SHA256=ON \
  -DTINY_CRYPTO_ENABLE_EC=ON -DTINY_CRYPTO_EC_ENABLE_KEYGEN=OFF \
  -DTINY_CRYPTO_ENABLE_SCP=ON -DTINY_CRYPTO_SCP_ENABLE_01=OFF \
  -DTINY_CRYPTO_SCP_ENABLE_02=OFF -DTINY_CRYPTO_SCP_ENABLE_03=ON \
  -DTINY_CRYPTO_SCP_ENABLE_11=ON -DTINY_CRYPTO_ENABLE_TLV=ON \
  -DTINY_CRYPTO_TLV_ENCODE_PROFILES=iso7816 \
  -DTINY_CRYPTO_AES_ENABLE_DYNAMIC=ON -DTINY_CRYPTO_AES_SBOX_MODE=runtime-words
cmake --build build-ffi --config Release
cmake --install build-ffi --config Release --prefix build-ffi/install
```

The shared library initializes its own AES tables at load time for the
`runtime` and `runtime-words` profiles. A separately linked static library
uses its own copy and requires the native initialization step.

The install adds `tiny_crypto/ffi.h` and the native shared library. Look for
`libtiny-crypto-c-ffi.so` on Linux, `libtiny-crypto-c-ffi.dylib` on macOS, or
`tiny-crypto-c-ffi.dll` and its linker import library on Windows. Load a library built for the
process architecture. The Linux and macOS linker names resolve to the installed library
with ABI major 3 (`libtiny-crypto-c-ffi.so.3` or `libtiny-crypto-c-ffi.3.dylib`).
The host shared library is opt-in. Firmware builds use the native C API.

## Call the ABI

The host ABI uses the release major as a 32-bit unsigned integer. A breaking ABI
change requires a new major release. Check that `TC_FFI_abi_version` returns 3
before making other calls. Use the C calling
convention, signed 32-bit results, unsigned 32-bit identifiers, and native-width `size_t`
lengths. Before passing a record, call `TC_FFI_layout_matches` with its
`TC_FFI_LAYOUT_*` identifier, byte size, alignment, field offsets in C declaration
order and field count. Stop on a zero result. The check covers each public record,
including spans, workspaces, entropy sources, parse limits and validation requests.

Python checks the common records when loading the library. .NET caches the common
checks on first use. Both check protocol records when opening the corresponding
session. In standalone Rust, call `ffi::layouts_match()` once after loading the
library to check the version and every record. Rebuild clients and the shared
library from the same ABI 3 source revision.

For standalone operations, Python and .NET translate `TC_FFI_ARGUMENT` to
`ValueError` and `ArgumentException`. Resource limits raise `OverflowError` or
`OverflowException`. Operations that identify an undersized destination separately
treat it as an argument error or allow a retry through a `Try` method.
Unavailable operations raise `NotImplementedError` or `NotSupportedException`.
Native processing failures raise `RuntimeError` or `InvalidOperationException`.
Signature and MAC verification return false for a mismatch. Validation and secure
channel APIs preserve their operation-specific results.

Query `TC_FFI_digest_size` before allocating the digest buffer. A zero result means the
algorithm is unavailable. Pass input as bytes and a length. A null input pointer is valid
with zero length. The output may overlap the input, and errors leave the output unchanged.

For incremental hashing, query `TC_FFI_hash_size` for the digest length and
`TC_FFI_hash_workspace_size` for storage. Both return zero for an unavailable stream.
Initialize a private byte buffer with `TC_FFI_hash_init`. The buffer may have any
alignment. Keep it separate from the descriptor, chunks and output. Serialize access
to each stream and leave its bytes and capacity unchanged between calls.

Call `TC_FFI_hash_update` for each chunk. A short destination in `TC_FFI_hash_final`
returns `TC_FFI_LIMIT` and preserves the stream for retry. Successful finalization
wipes the entire workspace. Use `TC_FFI_hash_clear` to abandon an unfinished message.
The [Rust FFI example](../tests/ffi/smoke.rs) exercises both paths.

For BLAKE2, query `TC_FFI_blake2_workspace_size` and call
`TC_FFI_blake2_init` with the desired digest length and optional key. Use
the same hash update, final and clear calls. Python exposes `blake2b` and
`blake2s` with keyword arguments `digest_size` and `key`. In .NET construct
an `IncrementalDigest` with the variant, length and optional key.

ECDSA verification takes a precomputed digest, a SEC 1 uncompressed public key, and a
fixed-width signature made by concatenating the big-endian `r` and `s` values. Query
`TC_FFI_ecdsa_workspace_size` and `TC_FFI_ecdsa_workspace_alignment` for the selected curve.
If either returns zero, verification is unavailable. Allocate at least the requested size
at the requested alignment and keep the scratch buffer separate from the inputs and the
workspace descriptor. Keep all buffers valid until the call returns. The library clears
the scratch it uses after the arithmetic, and the caller frees its own storage.

Both operations return `TC_FFI_OK` on success. `TC_FFI_UNSUPPORTED` means the requested
algorithm is unavailable. `TC_FFI_LIMIT` means the output or workspace is too small.
`TC_FFI_ARGUMENT` means a buffer argument is invalid. ECDSA returns `TC_FFI_INVALID` for an
invalid signature or malformed key. `TC_FFI_ERROR` reports a generic or unrecognized failure.

For [RSA verification](rsa.md), select `TC_FFI_RSA_V15` or `TC_FFI_RSA_PSS`.
Query `TC_FFI_rsa_workspace_size` and `TC_FFI_rsa_workspace_alignment` with
that scheme and the modulus length in bytes. A zero result means the build
omits the scheme at this width. Follow the same scratch rules as for ECDSA.
The adapter obtains the work budget from the native verifier for each call.

Pass `TC_FFI_rsa_verify_digest` minimal unsigned big-endian modulus and exponent
bytes, a complete SHA digest and a signature the same length as the modulus.
Omit a DER INTEGER sign octet from the modulus. For v1.5 pass zero for both
`mgf_hash` and `salt_length`. For PSS specify the protocol's MGF1 hash and
exact salt length in bytes. These values follow the signature profile.
The MGF1 hash may differ from the message hash.

For a batch of signatures from the same signer, query `TC_FFI_rsa_prepared_size`
and `TC_FFI_rsa_prepared_alignment` with the modulus length in bytes. Allocate
one aligned region and call `TC_FFI_rsa_prepare_public_key`. The region owns
a copy of both public integers, the arithmetic cache and verification scratch.
After preparation, you can release your input bytes.

Call `TC_FFI_rsa_verify_prepared` once per digest and signature. Select the
scheme and hash parameters for each message. An invalid signature leaves
the key ready for the next call. Serialize access to the region, including
`TC_FFI_rsa_prepared_clear`, which wipes its entire capacity. Each concurrent
worker needs its own region. `TC_FFI_rsa_prepared_public_work` measures the
public exponentiation alone. The verifier budgets padding checks separately.

For a hardware signer that accepts an encoded block, pass the digest to
`TC_FFI_rsa_encode_digest`. The output length equals the modulus length in bytes.
For v1.5 use zero for the MGF hash and an empty salt. For PSS supply fresh random
salt of the length your protocol requires. Verification takes only its length.

To inspect a test signature's encoded block, query `TC_FFI_rsa_public_workspace_size`
and `TC_FFI_rsa_public_workspace_alignment` with the modulus length in bytes.
`TC_FFI_rsa_raw_public` requires a full-width representative below the modulus.
It writes a modulus-sized result. Use the signature verifier for a validity decision.

`TC_FFI_rsa_modulus_supported` takes **bits**. Check the individual operation's
workspace query too. `TC_FFI_rsa_exponent_in_fips_range` checks an unsigned
big-endian exponent for oddness and the bounds in FIPS 186-5 section A.1.1.
This predicate requires the private key validation feature.

An unavailable hash selection returns `TC_FFI_UNSUPPORTED`. A digest of the
wrong length returns `TC_FFI_ARGUMENT`. Malformed keys, invalid salt lengths
and signature mismatches return `TC_FFI_INVALID`. Establish trust in the key
and enforce application policy separately.

The ABI gives each shared [native result](api.md#result-model) a distinct code. Use the
`TC_FFI_` constants in the standalone header. The numeric values differ from the native
enum. Only `TC_FFI_OK` means success. Each operation returns its documented subset.
OSDP also distinguishes `TC_FFI_STATE` from `TC_FFI_AUTH`.

### Transmission checksums

For transmission checksums, pass the raw register through each chunk with
`TC_FFI_crc16_update` or `TC_FFI_crc32_update`. Python returns the new register
from `Crypto.crc16_update` and `Crypto.crc32_update`, as do `Crc.Update16` and
`Crc.Update32` in .NET. Apply the [protocol finalization](crc.md) once at the end.

### APDU framing

Use [the APDU codec](apdu.md) to build one command and parse a complete
reply. For sizing and encoding, supply the same CLA, data, expected response
length in bytes (`ne`), length format and command kind. Set `ne` to zero
to omit Le. `TC_FFI_APDU_EXTENDED` permits longer fields and keeps the short
encoding when both lengths fit. Select `TC_FFI_APDU_PROPRIETARY` for a
class byte with its high bit set.

1. Call `TC_FFI_apdu_command_size` for the exact byte count.
1. Supply the remaining header fields to `TC_FFI_apdu_command_encode`.
   Keep the data, output and count disjoint. A short buffer returns
   `TC_FFI_LIMIT`. Errors leave the output and count untouched.
1. Pass the reply to `TC_FFI_apdu_response_read`. On success, the last
   two bytes encode the returned status word. The preceding bytes are the
   payload. A valid reply can report a failed command.
1. Use `TC_FFI_apdu_status_classify` for the status class. A raw word
   outside the allowed ranges maps to `TC_FFI_APDU_SW_INVALID`. The reply
   parser rejects a frame containing that word with `TC_FFI_INVALID`.

Python exposes these operations on `Crypto`, .NET on `Apdu` and the
[Rust host adapter](../bindings/rust/apdu.rs) on `Command`, `Response`
and `classify_status`. Each disabled operation returns `TC_FFI_UNSUPPORTED`.

### APDU channels

Use `Crypto.apdu_channel` in Python, `ApduChannel` in .NET or `apdu::Channel`
in Rust when a single command can take several transmissions. Set a total
transmission budget, the largest command data field and the combined response
capacity including both status bytes. For example, a 256-byte payload needs
258 bytes of response space. Use `restrict` (`Restrict` in .NET) between
commands to apply tighter card limits.

Give `transceive` (`Transceive` in .NET) a function that sends one frame and
returns one complete reply. The channel handles command fragments, GET
RESPONSE and length correction. Each transmission consumes one unit of the
budget. A proprietary command returns the first reply, including a 61xx or
6Cxx status. Check the final status word before using the payload.

For asynchronous transport, call `begin` and send its command once. Pass
the reply to `resume`. For example, a reply of `AA 61 01` asks for one more
byte. Send the returned GET RESPONSE command. A reply of `BB 90 00` completes
the exchange with payload `AA BB` and status `9000`. Call `abort` if delivery
is uncertain and open a new channel. In .NET the methods are `Begin`,
`Resume` and `Abort`.

Raw clients allocate a fixed workspace using `TC_FFI_apdu_channel_size` and
`TC_FFI_apdu_channel_alignment`. Keep it at the same address from
`TC_FFI_apdu_channel_init` through `TC_FFI_apdu_channel_clear`. The command
data is copied on begin. Each output frame borrows the workspace until the
next change to the channel. A zero offered capacity marks the final response.

### Random generation

Use a [deterministic random bit generator](drbg.md) when your protocol
specifies a mechanism, personalization string or reseeding schedule.
Python's `Crypto.drbg()` and .NET's `Drbg` draw fresh entropy from the
operating system by default. Rust's `drbg::Generator::new` takes a closure
that fills the requested slice and returns true on success.

Use `TC_FFI_drbg_size` and `TC_FFI_drbg_alignment` to allocate one zeroed
workspace per generator. Zero size means the build disabled DRBG. Pass
the same storage to each operation and serialize access.

1. Call `TC_FFI_drbg_instantiate` with a mechanism and a trusted entropy
   callback. For HMAC with SHA-256, choose `TC_FFI_DRBG_HMAC` and
   `TC_FFI_SHA256`, and set the AES fields to zero. An empty nonce asks
   the generator to draw one when required.
1. For a single request of up to 65,536 bytes, use `TC_FFI_drbg_generate`.
   Enable prediction resistance at instantiation to allow individual
   requests to force a reseed. Use `TC_FFI_drbg_random` for larger
   buffers. It splits the fill into bounded requests.
1. Call `TC_FFI_drbg_reseed` to refresh the generator explicitly. The
   generator also reseeds when it reaches the configured interval.
1. Call `TC_FFI_drbg_clear` before releasing storage, including after an
   error. In Python use a `with` block, in .NET use `using`, and in Rust
   let the generator drop.

Pass a live `TC_FFI_entropy` to each call that can request entropy. The
callback receives a temporary output buffer. Fill it completely before
returning `TC_FFI_OK`. Any other return value signals failure. Never
reenter the generator from the callback. Use output only after success.

### Bounded GZIP decoding

Enable `TINY_CRYPTO_ENABLE_GZIP` for `TC_FFI_gzip_decode`. Supply complete
[GZIP members](gzip.md), a remaining `size_t` work allowance, writable output
and a separate length pointer. All four ranges must be disjoint. The adapter
uses a native stack workspace. Work and output capacity apply across all
members. Only success sets the length. Work retains the unspent balance.

`TC_FFI_LIMIT` indicates insufficient capacity or work. `TC_FFI_INVALID`
covers malformed framing, invalid DEFLATE, bad checksums and size mismatches.
`TC_FFI_UNSUPPORTED` means the method or the decoder is unavailable.
Once decoding starts, any failure clears the entire destination. Bad
arguments and disabled builds preserve it.

In Python, call `Crypto.gzip_decode_into(encoded, output, work)` with a
`bytearray` and a `GzipBudget`. In .NET, use
`Gzip.Decode(encoded, output, ref remaining)` with a `Span<byte>` and a
`nuint`. Both return byte counts.
The [Rust host adapter](../bindings/rust/gzip.rs) uses the generated
`ffi` and shared `parse` modules and returns the decoded slice.

### AN10922 key diversification

For [AN10922 diversification](an10922.md), `TC_FFI_an10922_size` gives the
master and derived key length in bytes. Zero indicates an unavailable algorithm.
Use `TC_FFI_AN10922_AES128` or `TC_FFI_AN10922_TDEA_2KEY` for 16-byte keys
and `TC_FFI_AN10922_TDEA_3KEY` for 24-byte keys. Pass 1 to 31 diversification
bytes for AES or 1 to 15 for TDEA to `TC_FFI_an10922_diversify`. Supply a separate
output buffer. A short buffer returns `TC_FFI_LIMIT`. Invalid inputs or overlap
return `TC_FFI_ARGUMENT`. Any failure preserves the output.

Python exposes `Crypto.an10922_size` and `Crypto.an10922_diversify_into`.
.NET exposes `An10922.GetSize` and `An10922.Diversify`. Both clients use
`An10922Algorithm` and return the byte count written to the destination
on success. Extra capacity stays unchanged. Clear derived keys after use.

### Key derivation

For SP 800-56C Rev. 2 section 4.1 option 1, query `TC_FFI_sskdf_size` for the
chosen SHA. Pass the shared secret and encoded FixedInfo to `TC_FFI_sskdf_derive`,
Python `Crypto.sskdf_into` or .NET `Sskdf.Derive`. Supply a separate destination
of the required byte length. Clear it after use.

For SP 800-108r1 sections 4.1 to 4.3, query `TC_FFI_kbkdf_available` with the MAC and
mode. CMAC key widths depend on the native profile. `TC_FFI_kbkdf_fixed_input` builds
the conventional Label, separator, Context and bit length. Pass the derived length
in **bytes**. Use the resulting bytes as the fixed input to `TC_FFI_kbkdf_derive`.

- Counter mode takes the input before and after the counter. Set the location to zero.
- Feedback takes the IV and fixed input. Double-pipeline takes an empty IV.
  In these modes, set both the width and location to zero to omit the counter.
  Otherwise select 8, 16, 24 or 32 bits and the protocol's counter location.

Python provides `Crypto.kbkdf_counter_into`, `kbkdf_feedback_into` and
`kbkdf_pipeline_into`. Pass an exclusive, nonempty `bytearray` of the requested
size. In .NET use `Kbkdf.DeriveCounter`, `DeriveFeedback` or `DerivePipeline`
with a separate destination span. Clear the derived key after use.
The ABI checks availability first. An empty key or output, an invalid span or an
invalid counter selection returns `TC_FFI_ARGUMENT`. Overlap or a derived length
that exhausts the selected counter fails during derivation with `TC_FFI_ERROR`.
Discard the output on any failure.

PBKDF2 uses the SHA identifiers above. `TC_FFI_pbkdf2_size` returns the
digest size, or zero for an unavailable hash. `TC_FFI_pbkdf2_derive_bounded` fills
the entire nonempty destination. Keep it separate from the password and
salt. Pass a 32-bit maximum HMAC call count after the iteration count.
Each digest block, including a partial final block, costs the full iteration
count. Exceeding the limit leaves output unchanged and returns `TC_FFI_LIMIT`.
Python raises `OverflowError` from `pbkdf2_into` and .NET raises
`OverflowException` from `Pbkdf2.Derive`.

SSKDF uses a nonempty shared secret and the protocol's FixedInfo bytes.
Pass one buffer to `TC_FFI_sskdf_derive` or up to `TC_FFI_KDF_MAX_PARTS`
ordered spans to `TC_FFI_sskdf_derive_parts`. The function hashes them in
order without adding separators. For example, the spans `v`, empty and
`1` encode the same context as `v1`. Keep the secret, descriptors and
bytes stable and separate from the destination. Zero spans supply empty
FixedInfo. Too many spans return `TC_FFI_LIMIT` with output unchanged.

HKDF uses the SHA identifiers above. Query `TC_FFI_hkdf_size` for each of
`TC_FFI_HKDF_EXTRACT`, `TC_FFI_HKDF_EXPAND` and `TC_FFI_HKDF_DERIVE`.
The result is the digest size in bytes or zero when unavailable.
Supply one input buffer or pass up to
`TC_FFI_KDF_MAX_PARTS` ordered spans to `TC_FFI_hkdf_extract_parts` or
`TC_FFI_hkdf_derive_parts`. The library reads them as one byte string.
Zero spans supply empty input. Keep both the descriptors and their bytes
stable during the call. Extract writes a full pseudorandom key.
Expand requires at least that many key bytes. Expand and derive write
1 through `255 * HashLen` bytes, including partial final blocks.
Keep output disjoint from all inputs. Derive clears the intermediate key.
See [HKDF](hkdf.md) for salt and context selection.

For [AES key wrapping](aes-kw.md), select `TC_FFI_AES_KW` or `TC_FFI_AES_KWP`.
Check `TC_FFI_key_can_wrap` or `TC_FFI_key_can_unwrap` for the key encryption
key length. Call `TC_FFI_key_wrap_size` or `TC_FFI_key_unwrap_size` for the
output capacity in bytes. The latter includes the working area for padding.
Keep that area private until unwrap returns `TC_FFI_OK`, then consume only
the reported byte count. Keep the count separate from all buffers.

### ChaCha20 and Salsa20/20

Enable `TC_ENABLE_CHACHA20` or `TC_ENABLE_SALSA20` independently. Use a
unique nonce for each message under the same 32-byte key. These ciphers
provide confidentiality only. Authenticate the message separately.

1. Query `TC_FFI_stream_cipher_workspace_size(algorithm)` for the number of
   bytes to reserve. Zero means unavailable. Keep the byte-aligned storage
   private and disjoint from the workspace descriptor and all inputs and outputs.
1. Pass key and nonce spans to `TC_FFI_stream_cipher_init` with the initial
   block counter. `TC_FFI_CHACHA20` takes a 12-byte nonce and a
   32-bit counter. `TC_FFI_SALSA20` takes an 8-byte nonce and a 64-bit counter.
1. Call `TC_FFI_cipher_update` for in-place XOR in either direction. Unused
   keystream carries into the next call. `TC_FFI_LIMIT` preserves both data
   and stream position if the request would exceed the final counter.
1. Call `TC_FFI_cipher_clear` on every exit. Never copy a live workspace.

In Python, use `with crypto.stream_cipher(algorithm, key, nonce, counter) as cipher:`
and call `cipher.update(data)` or `cipher.update_in_place(buffer)`.
In .NET, use `using var cipher = new StreamCipher(algorithm, key, nonce, counter);`
and `cipher.Update(buffer)`. Both clients select a `StreamCipherAlgorithm`.
In Rust, declare `bindings/rust/stream_cipher.rs` beside `ffi.rs` and use
`stream_cipher::StreamCipher::new` with a `stream_cipher::Algorithm`, then
`apply_keystream(&mut data)`. Dropping the stream clears its storage.

### Block cipher modes

Use these primitives for protocols that provide their own authentication.
Reserve DES and TDEA for legacy interoperability. Select the fixed AES key
width with the build profile or use the dynamic block and CBC modes to
choose an enabled key width at initialization.

1. Query `TC_FFI_cipher_workspace_size(mode, direction, key_length)` in bytes.
   Zero means unavailable. Use `TC_FFI_ENCRYPT` or `TC_FFI_DECRYPT`.
1. Call `TC_FFI_cipher_init` with private, byte-aligned storage. Keep the
   descriptor, storage and input/output spans disjoint. Keep storage opaque
   and use one thread at a time.
1. ECB and dynamic block take one block per update. For other modes call
   `TC_FFI_cipher_set_iv` with a full block before each message. Follow the
   [native IV and counter rules](api.md).
1. Call `TC_FFI_cipher_update` in place. CBC accepts whole blocks without
   padding. A short CFB64 segment ends the message. For packed DES CFB1 use
   `TC_FFI_cipher_update_bits` to process the leading bits, most significant
   first. The remaining bits and bytes retain their values.
1. Check each result. Counter exhaustion and a completed CFB64 message
   require a new IV. Clear the storage with `TC_FFI_cipher_clear` on every exit.

### PIV secure messaging

#### Protect commands on a PIV link

Use a full build and one link per transport. Python and .NET expose `PivLink`.
Rust adds the protected operations to [`piv_link::Link`](../bindings/rust/piv_secure.rs).
Keep the link alive throughout the exchange. The transport callback must
return the complete response, including the two status bytes.

1. Select PIV. Pass the advertised suite, an eight-byte host identifier and
   fresh cryptographic randomness to `TC_FFI_piv_sm_key_request`. Reserve
   `TC_FFI_PIV_PEER_BYTES` for the returned copy. The card certificate in
   that copy is unverified. The link retains the original response.
1. Validate the content signer's path, usage, policy, time and revocation.
   Pass its DER certificate to `TC_FFI_piv_sm_authenticate_response`. Supply
   an intermediate CVC for a two-link chain and the expected 16-byte card
   UUID when binding the exchange to a known identity. The call verifies
   the retained CVC and confirms the session key.
1. Call `TC_FFI_piv_link_secure`. To check a particular card CVC against
   this session, use `TC_FFI_piv_link_sm_peer_matches`.
1. For a virtual contact interface, call `TC_FFI_piv_discovery_get` on the
   secured contactless link. Check the AID and policy. The link retains the
   authenticated policy for `TC_FFI_piv_vci_establish`. Supply the eight
   ASCII digits only when pairing is required. A plain Discovery read
   cannot authorize a virtual contact interface.
1. Treat session loss as a failed exchange. `TC_FFI_piv_link_unsecure`
   explicitly restores plain commands. Establish a fresh session and read
   Discovery again before resuming protected work.

#### Supply your own framing

Enable `TINY_CRYPTO_PIV_SM_ENABLE_RAW_CS2` or
`TINY_CRYPTO_PIV_SM_ENABLE_RAW_CS7` for applications that handle their own
[message framing](piv-sm.md). Allocate one zeroed workspace per session
using `TC_FFI_piv_sm_workspace_size` and `TC_FFI_piv_sm_workspace_alignment`.
Keep the workspace exclusive and stationary until you clear it.

1. Call `TC_FFI_piv_sm_begin` with fresh entropy and an eight-byte host ID.
   Send the public point and host ID in the key establishment request.
1. Authenticate the card certificate and its public point. Pass that point,
   the original certificate and the remaining response fields to
   `TC_FFI_piv_sm_finish`. After key confirmation, `TC_FFI_piv_sm_peer_matches`
   checks the certificate against the one bound into this session.
1. Reserve `TC_FFI_piv_sm_ciphertext_size` bytes and an eight-byte tag.
   Call `TC_FFI_piv_sm_protect` once. For each direction, supply the framed
   bytes before and after the ciphertext as separate spans. The library
   authenticates the ciphertext between them.
1. Reserve plaintext capacity equal to the received ciphertext length.
   Call `TC_FFI_piv_sm_unprotect` and use only the returned byte count on
   success. Authentication failure ends the session. Inspect
   `TC_FFI_piv_sm_get_state` after an error.
1. Call `TC_FFI_piv_sm_clear` on uncertain delivery, card removal or before
   releasing the workspace.

### TLV readers

Enable `TINY_CRYPTO_ENABLE_TLV` and select profiles independently with
`TINY_CRYPTO_TLV_HEADER_PROFILES`, `TINY_CRYPTO_TLV_READ_PROFILES` and
`TINY_CRYPTO_TLV_TREE_PROFILES`. The [profile names](#definite-length-tlv-encoding)
also apply to readers.

Use `TC_FFI_tlv_header_read` to inspect a prefix, `TC_FFI_tlv_read` for a
definite-length object, or `TC_FFI_tlv_read_tree` to check nested boundaries.
Tree reads stop at the caller's depth limit or 32 constructed levels,
whichever comes first. For indefinite BER, select the tree reader.

Supply a separate `size_t layout[TC_FFI_TLV_LAYOUT_ENTRIES]`. On success the
eight entries give tag length, header length, tag number, class, constructed
flag, indefinite flag, value length and encoded length. The value begins at
the header length. Advance by the encoded length to reach a sibling, including
any BER end marker in that step. A header alone reports zero encoded length.
`TC_FFI_MORE` means the input ended early. Preserve the prefix and retry with
more bytes. Failures leave the layout unchanged.

### TLV cursors, walks and streams

Choose a cursor to inspect a few fields in a complete message. Start
`TC_FFI_tlv_next` with a zeroed `size_t cursor[TC_FFI_TLV_CURSOR_ENTRIES]`.
Pass the same buffer on each call. Use `child=0` for roots. For children,
start a fresh cursor with `child=1` and pass the entire encoded parent.
The parent must be a single definite constructed object. Only a root
cursor skips padding permitted by the selected ISO 7816 profile.

On success, entry 0 gives the next offset, entry 1 the sibling count and
entries 2 through 9 the element layout. Subtract entry 9 from entry 0 to
find the tag even when padding precedes it. Stop at `TC_FFI_END`. Each
cursor counts its own siblings. Use `TC_FFI_tlv_walk` to check the whole
message against a single element and depth budget.

For input arriving in chunks, allocate `TC_FFI_tlv_stream_size()` bytes
and pass the workspace to `TC_FFI_tlv_stream_init`. A size of zero means
streaming is disabled. Call `TC_FFI_tlv_stream_feed` once per chunk.
Both `TC_FFI_OK` and `TC_FFI_MORE` consume every byte. At the end of the
message, require `TC_FFI_tlv_stream_finish` to succeed. A partial object
returns `TC_FFI_INVALID`. Erase the workspace after use.

Walk and stream accept a sequence of roots and up to 32 constructed
levels. Omit the visitor for framing checks alone. A visitor receives
the header on BEGIN, primitive data in one or more VALUE events, and
a CLOSE event that includes the end marker for indefinite BER. Borrow
event data only during the callback. Return a nonzero value to stop
notifications and report `TC_FFI_SINK_ERROR`. Commit application changes
only after successful completion. Check the expected number of roots
and field types separately.

Select builds with `TINY_CRYPTO_TLV_CURSOR_PROFILES`,
`TINY_CRYPTO_TLV_WALK_PROFILES` and `TINY_CRYPTO_TLV_STREAM_PROFILES`.
Streaming also requires `TINY_CRYPTO_TLV_ENABLE_STREAM=ON`.

### Definite-length TLV encoding

Enable `TINY_CRYPTO_ENABLE_TLV=ON` and select the encoder profiles with
`TINY_CRYPTO_TLV_ENCODE_PROFILES`. The default is `none`. Choose `der`,
`iso7816`, `ber`, `iso7816-zero`, `iso7816-zero-ff`, a combination joined
with `+`, or `all-enabled`. BER requires `TINY_CRYPTO_TLV_ENABLE_BER=ON`.
The [TLV guide](tlv.md) describes the tag rules for each profile.

Pass a complete encoded tag and the value length in bytes to
`TC_FFI_tlv_encoded_size`. Allocate the returned size and call
`TC_FFI_tlv_encode` with the same profile and tag. It writes the tag, the
shortest definite length and the opaque value. Even the padding profiles
emit a single element without padding. Validate constructed contents separately.

Keep the output buffer and count separate from each other and both inputs.
Only `TC_FFI_OK` changes the outputs. An invalid tag returns `TC_FFI_INVALID`.
A profile limit, a value longer than `0xFFFFFF` bytes or short capacity returns
`TC_FFI_LIMIT`. With valid buffers an omitted profile returns `TC_FFI_UNSUPPORTED`.

Python offers `crypto.tlv_encode(profile, tag, value)` for a new `bytes` result.
For caller-owned storage use a `bytearray` and consume only the written prefix.

```python
from tiny_crypto import Crypto, TlvProfile

def encode_name(library, value):
    crypto = Crypto(library)
    profile = TlvProfile.ISO7816
    tag = bytes.fromhex("5F20")
    output = bytearray(crypto.tlv_encoded_size(profile, tag, len(value)))
    written = crypto.tlv_encode_into(profile, tag, value, output)
    return memoryview(output)[:written]
```

Let `ValueError`, `OverflowError` or `NotImplementedError` propagate to the caller
for invalid tags, limit failures and unavailable profiles. In .NET use
`Tlv.GetEncodedSize(profile, tag, value.Length)` and
`Tlv.Encode(profile, tag, value, destination)`. The latter returns a byte count.
Invalid arguments raise `ArgumentException`. Profile and output capacity limits raise
`OverflowException`. Unavailable profiles raise `NotSupportedException`.

### LDS Security Objects

Pass an explicit `ParseLimits` budget for input bytes, value bytes, elements,
constructed depth and work. The host supplies 32 nesting frames. The raw ABI
decrements the caller's work counter. Managed clients and Rust start each call
with the specified budget. Treat exhausted work or storage as an incomplete check.

`TC_FFI_lds_read` accepts a DER LDSSecurityObject or the complete CMS eContent
OCTET STRING. A fragmented BER wrapper requires scratch storage to join the
original DER bytes. The wrapper length is a sufficient capacity. Keep the input
and joined bytes stable while reading the returned fields. Group n corresponds
to bit n-1 in the mask.

`TC_FFI_lds_hash_find` and `TC_FFI_lds_hash_check` reparse the DER, including
the declared digest lengths, before looking up a group. A missing group yields
`TC_FFI_END`. An unequal digest yields `TC_FFI_OK` with a zero match flag.
The comparison hashes up to 128 ordered parts, subject to the element and byte
limits. Zero parts represent empty data. Check the CMS signature, trust policy
and application mapping separately.

- Python provides `crypto.lds_read`, `crypto.lds_hash` and `crypto.lds_hash_check`.
  Pass `bytes(cms.content)` with `content=True` for attached content. Use
  `bytes(lds.encoded)` for digest operations. Missing groups yield `None`.
- .NET provides `LdsSecurityObject.Read` and `ReadContent`. `FindHash` returns
  an empty span for an absent group. `CheckHash` returns a nullable Boolean.
- Rust uses `parse.rs` and `lds.rs` beside `ffi.rs`. Use `lds::read` or
  `lds::read_content`, then `hash` or `check`. Both digest queries return
  `Ok(None)` for an absent group.

For builds selecting only digest lookup or comparison, pass DER to the static
.NET overloads or the Rust functions `lds::hash` and `lds::check`. Each operation
enforces its own selector and parser limits.

### AAMVA barcode fields

Enable `TINY_CRYPTO_ENABLE_AAMVA` and select `aamva-subfile` and `aamva-field`
independently in `TINY_CRYPTO_CREDENTIAL_FORMAT_OPERATIONS`. Start with the
[decoded barcode bytes](twic-barcode.md). Pass a two-letter designator to
`TC_FFI_aamva_subfile_find`. The returned subfile includes its designator and
final CR. Pass that entire subfile and a three-letter identifier to
`TC_FFI_aamva_field_find`. Both codes use uppercase ASCII without a terminator.

The code may point into the input. Keep the offset and length outputs
disjoint from each other and both inputs. Each offset counts from the
start of the input to that call. Only `TC_FFI_OK` writes both outputs.
A present empty field has length zero. An absent entry returns `TC_FFI_END`.
Invalid framing returns `TC_FFI_INVALID`. Version 00 and disabled operations
return `TC_FFI_UNSUPPORTED`.

Python exposes `Crypto.aamva_find_subfile` and `Crypto.aamva_find_field`.
.NET uses `Aamva.TryFindSubfile` and `Aamva.TryFindField`. In Rust declare
[aamva.rs](../bindings/rust/aamva.rs) beside `ffi.rs` and `parse.rs` and use
`aamva::find_subfile` and `aamva::find_field`. Keep the source bytes unchanged
while using a borrowed result.

### FASC-N and CHUID fields

Enable `TINY_CRYPTO_ENABLE_FASCN` for the 25-byte PACS encoding. Select
`fascn-read` and `fascn-write` independently in
`TINY_CRYPTO_CREDENTIAL_FORMAT_OPERATIONS`. The [FASC-N guide](fascn.md)
describes decimal widths and integrity checks.

`TC_FFI_fascn_read` writes nine `uint64_t` values in PACS order. They are
agency, system, credential, series, issue, person, category, organization
and association. `TC_FFI_fascn_write` takes those same nine fields and
restores leading zeros. The person field can hold ten decimal digits.
Keep buffers disjoint. Only successful calls change output.

Enable `TINY_CRYPTO_ENABLE_PIV_CHUID` for `TC_FFI_piv_chuid_read`. Select the
profile from application policy. The `TINY_CRYPTO_PIV_CHUID_ENABLE_*` switches
control PIV, signed TWIC, unsigned TWIC and legacy SP 800-73-4 separately.
A disabled profile returns `TC_FFI_UNSUPPORTED`. Pass 1 for a complete 53
container and 0 for its contents.

The 16-entry layout gives offset and length pairs into the original input.
The fields are FASC-N, card UUID, cardholder UUID, expiration, signature,
authentication key map and two ordered spans of signed content. An absent
field has offset `SIZE_MAX`. A present empty key map retains its offset.
Keep the input unchanged. For detached CMS verification, use the two spans
in order, including the trailing FE field. Unsigned TWIC has neither span.

The CHUID reader checks the selected schema. Decode the FASC-N separately
to check its integrity. Verify the signature and credential policy before
using any identifier or key map for access decisions.

Python exposes `crypto.fascn_read`, `crypto.fascn_write` and
`crypto.chuid(data, ChuidProfile.PIV)`. In .NET use `Fascn.Read`, `Fascn.Write`
and `Chuid.Read(data, ChuidProfile.Piv)`. Both clients default to wrapped input.
In Rust place [identity.rs](../bindings/rust/identity.rs) beside `ffi.rs`
and `parse.rs`. Declare all three modules. Use `Fascn::read`, `Fascn::encode` and
`ChuidProfile::Piv.read(data, Encoding::Container)`.

### TWIC privacy keys and objects

Enable `TINY_CRYPTO_ENABLE_TWIC_TPK` for `TC_FFI_twic_tpk_read`. Select
`TC_FFI_TWIC_TPK_CARD` for a binary DFC101 container, `TC_FFI_TWIC_TPK_BARCODE_HEX`
for a hexadecimal ZTA field or `TC_FFI_TWIC_TPK_CONTENTS` for the C0/C1/C2 fields.
Provide at least `TC_FFI_TWIC_TPK_BYTES` (16) writable bytes separate from
the input. Only success replaces the key. Wipe both the source and key after use.

Enable `TINY_CRYPTO_ENABLE_TWIC_OBJECT_CRYPTO` to process private objects in
place. Pass the plaintext length to `TC_FFI_twic_object_encrypt` and reserve
one to sixteen padding bytes. Give `TC_FFI_twic_object_decrypt` exactly the
ciphertext bytes. Keep the key, storage and length output disjoint.
`TC_FFI_ARGUMENT` preserves the buffer. A cipher or padding failure returns
`TC_FFI_ERROR` and clears the affected region. Only `TC_FFI_OK` updates the
length. Verify the signed object before using its fields.

### TWIC NEXGEN UUIDs

Enable `TINY_CRYPTO_ENABLE_TWIC_UUID`. The `twic-uuid-read`, `twic-uuid-write`
and `twic-uuid-match` selectors control separate operations. For matching,
also enable `TINY_CRYPTO_ENABLE_FASCN` with `fascn-read`.

`TC_FFI_twic_uuid_read` checks a 16-byte UUID and returns the number formed
by concatenating four agency, four system and six credential digits.
`TC_FFI_twic_uuid_write` accepts 0 through 99,999,999,999,999 and writes
exactly 16 bytes. A short destination, including `{NULL, 0}`, returns
`TC_FFI_LIMIT` for a valid number. NULL data with nonzero capacity returns
`TC_FFI_ARGUMENT`.
`TC_FFI_twic_uuid_match` takes a UUID and the 25-byte encoded FASC-N.
It checks both encodings and compares those three fields under TWIC Part 2
v5 Appendix D. A valid comparison writes 1 for equality or 0 for a mismatch.
Keep outputs separate from inputs. Only success changes output.

Python exposes `Crypto.twic_uuid_read`, `twic_uuid_write` and `twic_uuid_match`.
.NET uses `TwicUuid.Read`, `Write` and `Matches`. Rust exposes
`identity::NexgenUuid` with `decode`, `number`, `encode` and `matches_fascn`.

### X.509 name and time checks

Use `TC_FFI_x509_name_match` with complete DER inputs. For example, pass one
tagged DNS name and one GeneralSubtree to `TC_FFI_X509_MATCH_GENERAL_WITHIN`.
To apply an issuer's entire NameConstraints extension to a certificate,
use `TC_FFI_X509_MATCH_CERTIFICATE` with the certificate and the DER bytes
inside the extension's OCTET STRING. Check the status before reading the
boolean. An unsupported matching rule or exhausted work budget leaves it
unchanged.

Allocate two arrays of `scalar_capacity` 32-bit words in the workspace,
followed by one byte per attribute in the largest relative distinguished
name. For 256 scalars and 32 attributes, reserve 520 words. Keep the
remaining work counter separate and reuse it to bound a sequence of checks.

Pass UTC year, month, day, hour, minute and second to
`TC_FFI_x509_time_compare`, `TC_FFI_x509_time_to_unix` or
`TC_FFI_x509_valid_at`. The latter parses the certificate and checks the
inclusive interval. Use `TC_FFI_x509_validate` to evaluate the path against
the application's trust policy.

### X.509 lists

Call `TC_FFI_x509_list_capacity` to bound the item count before allocating.
Use `TC_FFI_x509_list_read` to consume a complete list. A successful call
writes the item count followed by `TC_FFI_X509_ROW_ENTRIES` values per item.
The compact `TC_FFI_X509_LIST_KEY_PURPOSES` layout uses two values per OID.
Reserve the layout separately from the input. Discard the entire layout on
error, including any rows written before a malformed item.

For example, read `TC_FFI_X509_LIST_EXTENSIONS` and inspect each OID before
decoding the corresponding value. For CertificatePolicies, supply scratch
for one span per policy so the reader can reject repeated identifiers.
Pass each present qualifier sequence to `TC_FFI_X509_LIST_QUALIFIERS`.

For a subject or issuer Name, read `TC_FFI_X509_LIST_RDNS` first. Each
returned span holds the SET contents for `TC_FFI_X509_LIST_ATTRIBUTES`.
Use `TC_FFI_X509_LIST_GENERAL_NAMES` for a complete alternative name
sequence and `TC_FFI_X509_LIST_GENERAL_NAMES_CONTENTS` for the implicit
issuer field of an authority key identifier.

### X.509 extension values

Pass the DER bytes inside the extension's OCTET STRING to the matching
`TC_FFI_x509_*_read` function. Use the presence flags when interpreting path
length and policy counters. A present zero imposes a constraint immediately.

For extended key usage, reserve raw scratch with the size and alignment of
one `TC_FFI_bytes` per purpose. For a limit of `n` purposes, pass a separate
layout of `1 + 2 * n` entries. On success, the first entry gives the count
and each pair identifies the contents of one OID in the input. Keep the input
stable until you finish comparing the OIDs. A capacity error applies to the
whole list.

### Inspect a trust anchor list

Pass a complete DER TrustAnchorList to `TC_FFI_x509_trust_anchors_read`.
Set capacity to the maximum number of records you accept multiplied by
`TC_FFI_X509_TRUST_ANCHOR_ENTRIES`. The unit is a `size_t` slot. The
reader has 32 nesting frames and scratch for 128 extension OIDs. Process
records only after the entire list succeeds. A malformed final entry
invalidates the batch.

Slot 38 marks a key that lacks the name needed for X.509 path validation.
For an eligible anchor, keep its path controls with the public key.
Establish the source of the list before granting trust.

### Request and inspect OCSP status

Call `TC_FFI_x509_ocsp_request_write` with the two issuer hashes and the
certificate serial number. Preserve any leading DER sign byte in the serial.
Pass an empty output buffer first. On `TC_FFI_LIMIT`, reserve the returned
length in bytes and repeat the call with the same inputs.

Give `TC_FFI_x509_ocsp_response_read` a positive response count limit and
`TC_FFI_X509_OCSP_RESPONSE_ENTRIES` slots of type `size_t`. After
`TC_FFI_OK`, inspect slot 22 first. A nonzero code describes the responder's
error. For example, 3 means try again later. A zero code means the response
contains a signed body. Keep the original bytes alive for all borrowed fields.
Check the signature, responder authorization, certificate ID, freshness and
any requested nonce before using the status.

When you have the target and validated issuer certificates, use the path
workspace to construct the request with `ocsp_request` in Python or Rust,
or `OcspRequest` in .NET. These wrappers call
`TC_FFI_x509_ocsp_request_encode` to derive the issuer hashes and serial
number from the certificates. Choose SHA-256 unless the responder needs
a SHA-1 CertID. Supply a fresh 32–128 byte nonce when the responder supports
it and pass that same nonce to the verification call.

Use `verify_ocsp` or .NET `VerifyOcsp` to verify the response. Provide a
trusted evaluation time, a positive response count limit and an explicit
delegate count limit if the issuer uses a delegated responder.
`TC_FFI_x509_ocsp_response_verify` authenticates both good and revoked
responses. Inspect the revocation flag before proceeding. If the result
contains a delegate certificate without the OCSP nocheck extension, check
that certificate's revocation status before relying on a good response.

### Read a certificate revocation list

Pass one DER CertificateList to `TC_FFI_x509_crl_read`. Reserve
`TC_FFI_X509_CRL_ENTRIES` elements of type `size_t` for the result.
The first seven offset and length pairs locate the signed sequence,
issuer, signature, revoked entries, extensions, signature algorithm OID
and encoded parameters. Entries 14 through 25 contain the two UTC times
in year, month, day, hour, minute and second order. Entry 26 is the version.
Read the second time only when entry 27 is set.

Use entries 8 and 9 to locate the complete extension sequence. Pass that
slice to `TC_FFI_x509_crl_extensions_read`, or an empty span if the offset
is `SIZE_MAX`. Reserve `TC_FFI_X509_CRL_EXTENSIONS_ENTRIES` elements.
The new offsets start at the beginning of the slice. The first pair
locates the CRL number, an INTEGER value that can span several bytes.
Entries 22 and 23 hold the present and critical masks. Check the unknown
critical OID at entries 10 and 11 separately.

Keep the DER stable while using these views. Both calls can share one
remaining work counter. Each reader has storage for 32 nesting levels.
The extension reader tracks up to 128 OIDs to reject duplicates.
Inspect the result only on success. A truncated outer sequence returns
`TC_FFI_MORE`. Use [path revocation checks](x509-revocation.md) to verify
the signer, scope and freshness before relying on a list.

### Scan a large CRL for selected certificates

A gateway that checks a handful of certificates can keep their revocation
entries and the signed digest in a fixed workspace. Supply each certificate's
serial number (INTEGER contents) followed by its issuer (the complete DER
Name). The job copies up to 128 pairs totaling at most 65,536 bytes. It also
reserves 65,536 bytes each for metadata, one entry and the running issuer.

Use `TC_FFI_x509_crl_prepare_memory` for a complete DER list. For a file,
call `TC_FFI_x509_crl_prepare_begin` and repeatedly call
`TC_FFI_x509_crl_prepare_step` with a positive entry count, byte count
and fresh work budget. The reader must return exactly the requested bytes
at each offset from the same immutable file. The read count, total bytes
read and entry limits apply across all calls. A read failure ends the scan.
Once a step reports completion, call `TC_FFI_x509_crl_prepare_finish`.

Python exposes `Crypto.prepare_crl` and `Crypto.begin_crl`, Rust exposes
`PreparedCrl::prepare` and `Scan::begin` in `x509_crl_prepare`, and .NET
exposes `PreparedCrl.Prepare` and `PreparedCrl.Begin`. Use a context manager
in Python or a `using` declaration in .NET. Rust borrows the fields from
the prepared job and clears it on drop.

Check the issuer's authority to sign this list, verify the signature with
`TC_FFI_x509_crl_verify_prepared` and the signer's DER SubjectPublicKeyInfo,
then use `TC_FFI_x509_crl_prepared_info` to check freshness and scope.
Check the extension policy status before using any result.
`TC_FFI_x509_crl_prepared_match` takes a zero-based index into the original
target list. A missing entry means only that the scan found no matching
revocation in this list. Clear the job with `TC_FFI_x509_crl_prepare_clear`
on every exit path.

### Classify credential object identifiers

Choose the expected OID profile before reading a certificate. Pass
`TC_PIV_OIDS_ONLY`, `TC_PIV_OIDS_TWIC_COMPATIBLE`, `TC_PIV_OIDS_PIVI`
or `TC_PIV_OIDS_CIV` to `TC_FFI_piv_oid_identify`. The catalog's
`TC_FFI_CARD_*` selectors have different numeric meanings.

For the field `06 08 60 86 48 01 65 03 06 06`, pass just the eight
contents bytes starting at `60`. With the federal PIV profile, the
function returns `TC_FFI_OK` and writes `TC_PIV_OID_FASCN` to a separate
`size_t`. An unknown identifier also returns `TC_FFI_OK` and writes
`TC_PIV_OID_UNKNOWN`. A disabled classifier or unavailable TWIC profile
returns `TC_FFI_UNSUPPORTED` and leaves the output unchanged.

To obtain the CIV content-signing policy, reserve
`TC_FFI_PIV_CIV_POLICY_BYTES` bytes and call
`TC_FFI_piv_civ_content_signing_policy`. The CIV profile classifies
these bytes as `TC_PIV_OID_POLICY_CONTENT_SIGNING`. The extended key
usage has its own role, `TC_PIV_OID_CONTENT_SIGNING`. Preserve the
original identifiers for signature and certificate policy checks.

### PIV and TWIC object catalogs

Split the reply into response data and its final two status bytes. Classify
the status with the command and application that produced it. Use
`PivApplication::classify` in Rust, `piv_status` in Python or
`PivCommandStatus.Classify` in .NET. A missing retry count and a reported
zero have different meanings. After a successful SELECT, pass just the data
to `PivApplication::read`, `piv_application` or `PivApplicationInfo.Read`.
The returned AID identifies the profile to use for subsequent objects.

Choose an application and a card profile. For example, pass
`TC_PIV_APPLICATION_TWIC` and `TC_FFI_CARD_TWIC_NEXGEN` to
`TC_FFI_piv_catalog_count`. Iterate from zero up to the count with
`TC_FFI_piv_catalog_at`, or pass tag bytes to `TC_FFI_piv_catalog_find`.
Both write `TC_FFI_PIV_CATALOG_ENTRIES` values. An optional entry describes
what a card may contain. Read the card separately to establish presence.

For captured bytes, use `TC_FFI_piv_ccc_read` for card capabilities,
`TC_FFI_piv_key_history_read` for retired certificate counts and
`TC_FFI_piv_bit_group_read` for biometric template offsets. Pass the complete
`7F61` group. The first two readers accept either a complete `53` object
(`wrapped = 1`) or its contents (`wrapped = 0`). Keep the encoded bytes
available while using returned offsets. Check for `SIZE_MAX` before slicing.

For a pairing code object, `TC_FFI_piv_pairing_code_read` returns the offset
of the eight digits. Rust's `pairing_code` and .NET's `PivPairingCode.Read`
borrow those bytes. Python's `piv_pairing_code` returns a byte string.
Keep the code out of logs.

For a DER certificate, start with Rust's `identifiers::CertificateIdentity::read`,
Python's `piv_certificate_identity` or .NET's `PivCertificateIdentity.Read`.
For a decoded subjectAltName extension, pass the inner DER GeneralNames
sequence to the identifier reader for the certificate slot. Card Authentication
(9E) uses the card profile. PIV Authentication (9A) uses the 16-byte GUID
from the CHUID to distinguish the card UUID from the cardholder UUID.
Compare the resulting identifiers with the authenticated CHUID. Use strict
matching by default. Select TWIC reader policy explicitly for TWIC cards
whose certificates omit the card UUID. A match establishes agreement between
identifiers. Check the certificate chain and revocation status separately.

### Certificate containers

Pass a complete tag `53` object to `TC_FFI_piv_certificate_read`. Choose
`TC_PIV_CERTIFICATE_SLOT`, `TC_PIV_CERTIFICATE_SM_SIGNER` or
`TC_PIV_CERTIFICATE_TWIC` according to the object you requested. The reader
checks the field order and returns the stored tag `70` value. The TWIC
profile accepts a missing final `FE` field.

Use `TC_FFI_piv_certificate_decode` to obtain one DER sequence. Limit the
stored certificate with `max_certificate_bytes` (recommended 1,856).
Use the capacity of `der` to limit the decompressed bytes. Give the decoder
a separate work counter. Plain certificates leave the counter and destination
untouched. GZIP decoding consumes work even if it fails.

Both calls use `TC_FFI_PIV_CERTIFICATE_ENTRIES` entries of type `size_t`.
Read them only on success.

| Entries | Meaning                                                                            |
| ------- | ---------------------------------------------------------------------------------- |
| 0, 1    | Certificate offset and length                                                      |
| 2, 3    | Complete intermediate CVC offset and length, including tag `7F21`                  |
| 4, 5    | MSCUID value offset and length, outside the signed certificate                     |
| 6       | Original compression flag, `TC_PIV_CERTIFICATE_PLAIN` or `TC_PIV_CERTIFICATE_GZIP` |

Absent fields use `SIZE_MAX` and length zero. Offsets refer to the original
container with one exception. After decoding GZIP, entries 0 and 1 select
bytes from the start of `der`. Keep both buffers stable while using those
views. Parse and validate the X.509 certificate before trusting its contents.

### Discovery and printed dates

Pass the entire `7E` Discovery Object to `TC_FFI_piv_discovery_read`.
Use `twic = 1` for TWIC policy and check which application the returned
AID identifies. The first two entries locate that AID. The next two hold
the policy and preference bytes. The last entry gives the PIV reference
or `SIZE_MAX` when the selector is unavailable. The TWIC application
advertises `00 00`. In that case the selector's default PIV reference
has no meaning for the application.

Pass a PIV `53` object with `wrapped = 1` or decrypted TWIC contents
with `wrapped = 0` to `TC_FFI_piv_printed_read`. Select the profile
separately with `twic`. The seven offset and length pairs include the
original date text. The last three entries give the year, month and day.

After authenticating the printed information and the Cardholder Unique
Identifier (CHUID), call `TC_FFI_piv_printed_expiration_check`. Pass
the printed date as `year * 10000 + month * 100 + day`, the eight ASCII
date bytes from the CHUID and the six UTC time fields. Check the status
first. On success, a zero result means the dates disagree or the last
second of the printed day has passed.

### Biometric record layouts

Pass the value of tag `BC` to `TC_FFI_piv_cbeff_read`. Its four ranges
locate the signed bytes, record, signature and FASC-N. Keep the 88-byte
header in the signed range when verifying the signature. Pass that same
complete BC value to `TC_FFI_piv_cbeff_metadata_read`. The metadata
layout stores quality as an unsigned value. Subtract two in a signed
type to recover the range from −2 to 100.

Use the four format fields with `TC_FFI_piv_cbeff_format_identify`.
A successful call can return `TC_PIV_CBEFF_FORMAT_UNKNOWN`. Select a
record reader only for a recognized format and a plaintext record.

- `TC_FFI_piv_fingerprint_read` checks the PIV minutiae template and
  returns its dimensions and view count.
- `TC_FFI_piv_face_read` checks every image block under the selected PIV
  or TWIC profile. `TC_FFI_piv_face_image_read` takes the original record,
  the same profile and a zero-based index. Each call checks the whole
  record again. Its first two outputs locate the encoded image.

These readers check structure. Verify the signature and signer separately.
Keep the original bytes stable while using the ranges and keep personal
data out of logs.

### Extended Access Control certificates

For a BSI TR-03110 card verifiable certificate, pass the complete `7F21`
object to `TC_FFI_eac_cvc_read`. Choose the EAC or PIV reader from the
application profile. Both formats use the same outer tag. Keep the
original signed body, including the `7F4E` tag and its length.

Use `TC_FFI_eac_cvc_public_key_read` for a separate `7F49` key. Key
offsets refer to the input of the call that produced them. For the key
inside a certificate, count from the start of the certificate.

Pass the `65` extension range to `TC_FFI_eac_cvc_extensions`. A null
layout and zero capacity return the number of templates. Allocate
`TC_FFI_EAC_CVC_EXTENSION_ENTRIES` slots per template and repeat the call
with the same bytes and limits. These offsets start at the `65` tag.

`TC_FFI_eac_cvc_check_encoding` checks signature width against the
issuer's RSA modulus or EC order. For an EC subject, it also checks
point width against the explicit or inherited prime. Verify curve
membership, signatures, dates and authorization separately.

### PIV card verifiable certificates

Use `TC_FFI_piv_cvc_read` to inspect a complete 7F21 certificate. Pass a
22-entry `size_t` array. The first ten offset and length pairs locate fields
in the original certificate. The last two entries give the key size in bits
and the role. Keep the input intact while using those ranges.

For a trust decision, use `TC_FFI_piv_cvc_validate` with the content signer,
card profile, validation workspace and trust sources. Pass the expected
16-byte UUID from an authenticated source to bind the result to a card.
An empty UUID omits this check. Pass an empty intermediate for a direct
signature. Require revocation evidence by default.

To inspect the signer's anchor and revocation result, call
`TC_FFI_piv_content_signer_validate` first. On success, supply that exact
signer to `TC_FFI_piv_cvc_chain_verify` with the remaining work budget.
Both routes require a separate key confirmation step for secure messaging.

See the [Python example](https://tiny-crypto.mistial.dev/python/piv-sm/),
[.NET example](https://tiny-crypto.mistial.dev/dotnet/piv-sm/) and
[Rust host module](../bindings/rust/piv_cvc.rs).

### PIV and TWIC Security Objects

With `TC_PIV_ENABLE_SECURITY`, `TC_FFI_piv_security_read` validates the mapping
and locates the CMS. Pass 1 for the outer 53 container or 0 for its contents.
The five output entries hold the mapping offset and length, CMS offset and
length, and the group mask. Bit n-1 represents group n. Keep the original
input unchanged for the lifetime of both views. Authenticate the CMS and
check the data-group hashes separately.

With `TC_ENABLE_PIV_OBJECTS` and `TC_PIV_ENABLE_SECURITY`,
`TC_FFI_piv_security_group_find` parses the same input and returns the group
number for a 16-bit container ID. An absent ID yields `TC_FFI_END`.

Python offers `crypto.piv_security(data)` and `crypto.piv_security_group(data, 0x3000)`.
.NET exposes `PivSecurity.Read(data)` and `PivSecurity.FindGroup(data, 0x3000)`.
Both accept a `wrapped` flag that defaults to true. In Rust, declare
`piv_security.rs` beside `ffi.rs` and call `read` or `find_group` on
`Encoding::Container` or `Encoding::Contents`. The clients represent an
absent container by Python or Rust `None` and .NET `null`.

### PIV and TWIC links

Use `Crypto.piv_link` in Python, `piv_link::Link::new` in Rust or
`new PivLink` in .NET. The transport receives one complete command and
returns the response including the two status bytes. Set the exchange
limit for the entire link. Include follow-up exchanges for long responses.

Select an application before reading its objects. Selection returns the
application version, card profile and advertised limits. GET DATA returns
the encoded object. Keep the response buffer stable while reading borrowed
fields. A transport failure leaves the command outcome uncertain. Close the
link and establish the card state again before continuing.

In C, use `TC_FFI_piv_link_size` and `TC_FFI_piv_link_alignment` to allocate
the job. Keep the job at a fixed address and the callback live from
`TC_FFI_piv_link_init` through `TC_FFI_piv_link_clear`. Serialize operations.
Commands and responses can contain private data. Keep them out of logs.

### DER readers

Build with `TINY_CRYPTO_ENABLE_DER` and select the required
[DER operations](der.md). `TC_FFI_der_read` accepts one complete encoding,
except for the three `_CONTENTS` selectors, which take an IMPLICIT value.
Supply a separate array of `TC_FFI_DER_LAYOUT_ENTRIES` sizes. Only success
writes the scalar and eight offset/length pairs. Keep the input stable.

Use `TC_FFI_DER_RSA_PKCS8` for an RSA key wrapped in PrivateKeyInfo or
OneAsymmetricKey. The eight fields borrow the PKCS #1 components. A scalar
of 1 means the key permits only PSS. Pass the original encoding and planned
signature parameters to `TC_FFI_rsa_pkcs8_check` to enforce the hash, MGF
and minimum salt restrictions. Validate the RSA components separately.
An absent optional field has offset `SIZE_MAX`. A present empty field
retains its offset. These operations require no scratch arena or work counter.

Python uses `crypto.der_algorithm_identifier(encoded)`, .NET uses
`Der.ReadAlgorithmIdentifier(encoded)`, and Rust uses
`der::algorithm_identifier(encoded)` with `der.rs`, `parse.rs` and `ffi.rs`.
The CMS readers share the same algorithm type. An absent parameter and
an encoded NULL remain distinct. Check parameters against the selected
algorithm. The key readers expose borrowed components. Protect the source
buffer throughout their lifetime and validate the key before use.

### CMS SignedData and SignerInfo

For a PIV or TWIC credential, select the object profile before interpreting
the CMS fields. Pass the CHUID's signature field to `TC_FFI_piv_cms_read`
with `TC_PIV_CMS_CHUID`. The security object uses `TC_PIV_CMS_SECURITY`
and carries its content inside CMS. Use `Encoding::read_piv` in Rust,
`piv_cms` in Python or `PivCms.Read` in .NET. Select PIV/TWIC attribute
OIDs explicitly when reading TWIC signatures.

Supply the FASC-N and GUID together to compare the signed identifiers.
The result is absent when you omit the pair. A CHUID may omit both signed
attributes, so a successful comparison alone cannot identify the card.
Verify the detached CHUID data, check signer trust, and compare the CHUID
identifiers with the validated card authentication certificate.

Enable `TINY_CRYPTO_ENABLE_CMS` for both readers, or select the standalone
`TINY_CRYPTO_ENABLE_CMS_SIGNED_DATA_DER`, `TINY_CRYPTO_ENABLE_CMS_SIGNED_DATA_BER`,
`TINY_CRYPTO_ENABLE_CMS_SIGNERS_DER` and `TINY_CRYPTO_ENABLE_CMS_SIGNERS_BER`
options individually. Standalone builds require TLV and DER helpers. Enable
BER framing for the BER selectors. Clients default to DER.

`TC_FFI_cms_signed_data_read` accepts a complete ContentInfo and returns
14 `size_t` entries. Its content field preserves the complete OCTET STRING,
including any constructed BER chunks. A detached message has no content field.
An attached empty value still has a tag and length. Keep the original bytes
stable while using the views. Parsing alone establishes no authenticity.

`TC_FFI_cms_signer_info_read` reads one SignerInfo.
`TC_FFI_cms_signers_read` walks the complete signerInfos SET once, in encoded
order. Reserve 24 `size_t` entries per signer. A short array returns
`TC_FFI_LIMIT`. Use the count and rows only on success. The C header lists
the offset and length pairs. Absent fields have offset `SIZE_MAX` and length
zero. The native readers charge the supplied work counter and use up to
32 frames. Each managed call starts with its own `ParseLimits` budget.

- Python returns views of immutable `bytes`. Call
  `cms = crypto.cms_signed_data(bytes(security.cms), limits)`, then
  `crypto.cms_signers(bytes(cms.signers), limits, max_signers=4)` or
  `crypto.cms_signer_info(encoded, limits)`. For attached LDS data, pass
  `bytes(cms.content)` to `crypto.lds_read` with `content=True`. Check for
  `None` before converting detached content.
- .NET exposes `CmsSignedData.Read`, `CmsSignerInfo.Read` and
  `CmsSigners.Read(cms.Signers, limits, maxSigners: 4)`. The collection
  supports indexing and `foreach`. Check `HasContent` before passing
  `Content` to `LdsSecurityObject.ReadContent`.
- In Rust, declare `cms.rs` and `parse.rs` beside `ffi.rs`. Use
  `cms::Encoding::Der` or `Ber` with `read_signed_data`, `read_signer_info`
  and `read_signers`. Supply a mutable slice of `cms::SignerSlot::EMPTY`
  values for the iterator. Each item checks the returned offsets. For an
  attached message, pass the original content slice to `lds::read_content`.

### CMS signed attributes and content digests

Use the original digestAlgorithms SET and the selected SignerInfo digest
identifier with `TC_FFI_cms_digest_algorithms_check`. A successful lookup
identifies the algorithm. The hashing step checks build availability.

`TC_FFI_cms_signed_attributes_read` takes the complete signedAttrs field and
24 `size_t` entries. Select encoding, recognized identifiers and handling of
other attributes independently. Start with DER. Select `BER_DEFINITE_ORDER`
only for a caller-approved profile that preserves unsorted members. For
signature verification use the returned SET tag followed by the original
length and contents, in order. Treat signing time as a signer assertion.

For attached content, pass the entire encoded OCTET STRING to
`TC_FFI_cms_content_digest`. It hashes the joined value bytes. Reserve
`TC_FFI_CMS_MAX_DIGEST` bytes and use the returned length. For detached
content, hash the original external bytes with the selected algorithm.
`TC_FFI_cms_content_digest_check` compares both content type and digest.
A mismatch returns success with a false result. Check the signature and
validate the signer separately. Keep the work counter and each output
disjoint from all other outputs and inputs.

- Python exposes `crypto.cms_digest_algorithms_check`,
  `crypto.cms_signed_attributes`, `crypto.cms_content_digest` and
  `crypto.cms_content_digest_check`. The capture test in
  `tests/ffi/smoke.py` exercises the sequence on both card applications.
- .NET uses `CmsSignedData.CheckDigestAlgorithm`, `CmsSignedAttributes.Read`,
  `CmsContent.ComputeDigest` and `CmsSignedAttributes.CheckContentDigest`.
- Rust uses `SignedData::check_digest_algorithm`, `read_signed_attributes`
  with an `AttributePolicy`, `content_digest` and
  `SignedAttributes::check_content_digest` in the `cms` module.

### Build or check a certificate path

Use `Crypto.path_workspace()` in Python, `x509_path::Workspace::new` in
Rust or `new PathWorkspace()` in .NET. The default workspace holds up to
16 path certificates. Supply a capacity record to change the number of
certificates, extension OIDs, name characters or policy entries. The native
size query includes aligned workspace metadata, policy arrays and search
scratch. Keep the initialized allocation at a fixed address and use it for
one call at a time.

Pass the target certificate separately. For discovery, call `build` with
trusted root certificates and a separate list of untrusted candidates. For
an ordered chain, call `validate` with a root certificate and intermediates
in root-to-target order. Both apply the root's path controls. The
`validate_bare` variant takes a trusted Name and SubjectPublicKeyInfo.
Choose it only when your trust configuration supplies a name and key
independently of a certificate. The .NET methods are `Build`, `Validate`
and `ValidateBare`.

Provide the validation time and parsing limits in the policy. A nonempty
purpose requires extended key usage, and a nonzero usage mask requires key
usage. Initial policy entries hold OID contents. The result identifies the
selected root, intermediate indices in chain order, accepted policy OIDs
and work used. Check revocation for this path before accepting a credential.

### Check revocation on the selected path

After validation, gather the selected intermediate certificates in the
reported order and append the target. Pass this chain, the selected anchor
index, the same trust snapshot and the same evaluation time to
`TC_FFI_x509_path_check_revocation`. Python calls this
`Crypto.check_path_revocation`, Rust uses `Trust::check_path_revocation`,
and .NET uses `Validation.CheckPathRevocation`.

Include CRL signers in the candidates. Any purpose or key usage supplied
to this operation applies to the CRL signer. Choose complete CRLs, optional
deltas or mandatory deltas to match your source. For OCSP, supply one
response per certificate in path order, using an empty entry where none
is available. Set positive limits on response counts and on any delegated
certificates the verifier should inspect.

A complete check can report **revoked**. Inspect the returned status and
the zero-based index of the affected certificate. The report includes the
revocation time and reason. Missing evidence raises an error. Repeat the
path and revocation checks together when the trust snapshot changes.

### Verify one proof of possession

Start with a public key from an authenticated credential. Supply the complete
DER SubjectPublicKeyInfo to Python `Crypto.key_challenge`, Rust
`key_challenge::Challenge::prepare` or .NET `KeyChallenge`. Select the
credential's signing scheme and hash. For RSA-PSS, also specify the mask
hash and salt length. Python and .NET use the operating system random
source by default. In Rust, supply a cryptographic random source that
fills the complete request or returns false.

The challenge is a digest for ECDSA or an already encoded RSA message.
Send those bytes unchanged to the signing operation. Verify the returned
DER ECDSA signature or modulus-length RSA signature once. A failed attempt
consumes the challenge. Generate a fresh one for each new attempt.

The C ABI copies the key into aligned scratch. Budget one unit per key
byte before the native challenge costs. Keep the returned input span
valid by holding the workspace at its original address until verification.
Use `TC_FFI_key_challenge_clear` to abandon the operation.

### Select and verify a card key proof

Use Python `Crypto.piv_key_parameters`, Rust `KeyPolicy::select` or .NET
`PivKeyParameters.Select` to check key usage, size and algorithm against
the card profile and policy time. Use the certificate that passed path,
revocation and identifier checks for the selected key. Specify RSA padding
explicitly when the profile calls for PSS.

On a selected link, use `prove_key` or `ProveKey` for PIV authentication,
digital signature or card authentication. Use `prove_nexgen_key` or
`ProveNexgenKey` for the TWIC NEXGEN card authentication procedure.
The route must match the selected application. The PIV alternate route
requires verified TSA issuance and TWIC identifiers. The link sends the
challenge and checks the response using the validated certificate.

The installed clients replay synthetic selection, challenge and response
exchanges from `tests/vectors/twic/synthetic/nexgen`. Their deterministic
random inputs reproduce those fixtures. Use fresh cryptographic randomness
for each application proof.

### Verify an issuer signature

Pass a DER certificate and its candidate issuer certificate to
`TC_FFI_x509_verify_signature`. Enable the X.509 certificate reader, the
certificate signature operation and the native message provider. The reader
has 32 nesting frames and 128 extension slots. Budget each certificate byte
plus the signature check. Inspect the remaining work after the call.

Only `TC_FFI_OK` establishes a signature under that key. A parse error or
signature mismatch rejects the input. Check issuer identity, a path to a
trusted anchor, application policy and revocation separately.

If you have a candidate issuer Name and public key, use
`TC_FFI_x509_issuer_check`, Python `x509_check_issuer`, Rust `check_issuer`
or .NET `X509.CheckIssuer`. Supply the complete DER Name and
SubjectPublicKeyInfo. This checks the name even when two candidates share
the same key. Use certificate validation to establish trust in the issuer.

### Verify a message with a public key

Use `TC_FFI_x509_subject_public_key` to inspect a DER SubjectPublicKeyInfo
record. Its spans borrow the input. Keep that buffer unchanged while reading
the algorithm, RSA modulus and exponent, or named curve and point.

For a detached signature, pass the complete DER AlgorithmIdentifier and
SubjectPublicKeyInfo to either verifier. Supply the signature bytes without
the BIT STRING tag, length or unused-bits byte. For ECDSA keep the DER
sequence containing both integers.

- `TC_FFI_x509_verify_message` hashes up to 128 byte spans in order. Split
  the signed bytes at any boundary. A count of zero selects the empty message.
- `TC_FFI_x509_verify_digest` accepts a digest computed over those same bytes.
  Match the digest length and hash to the signature algorithm.

Both calls charge one work unit per algorithm and key DER byte before
verification. A valid signature authenticates the bytes under the supplied
key. Establish trust in the key separately.

### Check an offline card inventory

Record each GET DATA reply as a container ID, data and status word. The
container ID comes from the catalog. For example, the Card Authentication
certificate uses container `0500` and tag `5FC101`. Keep the complete data
object and separate the final two status bytes. Omit objects you never read.
The checker treats them as skipped. A missing object reported by the card
instead has empty data and the status returned by the card.

Use `TC_FFI_piv_card_crl_targets` to collect issuer and serial pairs for
CRL preparation. A target identifies a certificate to look up. The card
check verifies the certificate and the revocation evidence.

Choose your required checks before interpreting the report. For example,
requiring a signed CHUID and a valid 9E path checks two specific properties.
Add revocation and identifier requirements when your decision depends on
them. For a check kind, a zero key or container matches every entry with
that kind. A missing match, a failed check or an unavailable check prevents
acceptance. An empty set of requirements always returns false.

Use `TC_FFI_piv_card_check`, Rust's `piv_objects::report::Inventory::check`,
Python's `check_piv_card` or .NET's `Validation.CheckPivCard`. Read the
acceptance flag, then use the matching entries to explain the decision.
The first match helps locate a check. Acceptance covers every match. A
captured inventory alone cannot establish that a card holds a private key.

### Read a catalog and check key possession

Select the application on your transport before reading its catalog. In
Python, use `with link.inventory() as inventory`. In .NET, use
`using var inventory = link.ReadInventory();`. In Rust, call
`link.inventory(Plan::default())` and keep the returned capture alive
while you borrow entries. The default plan skips the pairing code.

Look up container `0x3000` to inspect the CHUID. Check the entry state
first. A restricted object needs authorization, an oversized object needs
more space, and an absent object has no contents to parse. The encoded
view includes the outer tag and length. The value view starts at its payload.
Both refer to the same pool, which the binding wipes on close or drop.
If you use `TC_FFI_piv_inventory_read` directly, wipe the pool yourself
after releasing the last view.

To check key possession, call `link.prove_keys` in Python or Rust,
`link.ProveKeys` in .NET or `TC_FFI_piv_inventory_prove` in C. Each call
reads a fresh inventory, validates it and requests proofs on the same link.
Use the same UTC time for the key policy and trust settings. Supply fresh
cryptographic randomness for each challenge. The deterministic source in
the synthetic replay tests reproduces a recorded challenge.

For TWIC, choose the Card Authentication key and require a key proof for
`0x9E`. Add the certificate path and revocation checks your policy needs.
Read the report's acceptance flag. Acceptance requires all selected proofs
and every check in your nonempty requirements list to pass.

### Certificate and CMS trust validation

To check a captured credential, supply its DER Card Authentication (9E)
certificate, the signed CHUID container, trust records and an evaluation
time. Select the CHUID schema from the application and card profile with
`TC_FFI_piv_card_chuid_profile`. A TWIC card can expose both applications.
Its PIV application uses the older PIV schema and its TWIC application uses
the signed TWIC schema.

Call `TC_FFI_piv_credential_validate`, Rust's `Trust::validate_credential`,
Python's `validate_piv_credential` or .NET's `Validation.ValidatePivCredential`.
The same call verifies the certificate path, checks the signed CHUID and
binds their identifiers before checking any dependent object. The returned
anchor belongs to the card certificate. Revocation coverage includes every
path the call checked.

For a biometric, pass the BC value and the expected CBEFF format. For a
Security Object, pass the complete container. The Security Object alone
authenticates its signed map. Supply one container ID and its hash input
with the single-digest option to check that entry. Supply all container IDs
and values to check the exact inventory. A missing, duplicate or changed
entry fails the complete check. To validate a TWIC unsigned CHUID, request
that additional check and include the contents of container `3002` in the
complete inventory. All inventory values exclude their outer tag and length.

Use the full target for the installed validation clients. The shared library
needs CMS validation, array-backed certificate paths, CRL indexing, certificate
reading, calendar checks and the native signature provider. Certificate
validation uses message verification. CMS also requires digest verification.

Supply an explicit whole-second UTC evaluation time, locally trusted anchor
certificates, untrusted issuer candidates and CRLs. Use complete DER records.
Include every CRL signer in the candidates, even a trusted root. Keep these
buffers stable throughout the call. Set key usage bits in RFC 5280 section
4.2.1.3 order. A nonzero mask requires the extension. Supply an extended key
usage OID value to require that purpose. Check application identity and any
additional certificate policy before using the result.

Provide at least one trust anchor. Python snapshots the input sequences at construction.
Python and .NET report invalid arguments as `ValueError` and `ArgumentException`,
respectively. Resource exhaustion raises `OverflowError` or `OverflowException`.
Trust decisions retain their native validation status.

- Python uses `Trust`, `Crypto.validate_certificate` and `Crypto.validate_cms`.
  Pass a timezone-aware datetime. `ValidationError.status` preserves the result.
- .NET uses `ValidationTrust`, `Validation.ValidateCertificate` and
  `Validation.ValidateCms`. Pass a `DateTimeOffset`. Inspect `ValidationException.Status`.
- Rust uses [validation.rs](../bindings/rust/validation.rs) alongside `ffi`,
  `cms` and `parse`. Set `Trust::new` with anchor slices and a `UtcTime`, then
  pass the encoded bytes to `validate_certificate` or `validate_cms`.

The default requires complete revocation evidence. Missing coverage returns
`TC_FFI_UNAVAILABLE`. A revoked certificate returns `TC_FFI_REVOKED`.
Selecting `TC_FFI_REVOCATION_WHEN_AVAILABLE` still checks available CRLs.
Inspect `revocation_checked` on success before accepting incomplete coverage.

For `TC_FFI_cms_validate`, specify the expected content type OID value, signer
index and optional required signer certificate. Use an empty signer for
discovery. Attached content takes zero detached parts. For detached content
supply the original spans in order. The defaults select DER and CMS OIDs.
Select TWIC identifiers and BER compatibility independently at the
application boundary. The call authenticates the selected signer, content
and path. Apply object-specific checks such as Security Object mapping and
digest reconciliation separately.

`TC_FFI_cms_signer_verify` checks one SignerInfo against a supplied public
key (DER SubjectPublicKeyInfo). Select `TC_FFI_CMS_INPUT_RAW` for the original
bytes, `TC_FFI_CMS_INPUT_OCTETS` for a complete encoded OCTET STRING, or
`TC_FFI_CMS_INPUT_DIGEST` for the digest of those bytes. The caller establishes
trust in that key separately.

`TC_FFI_cms_path_build` authenticates the content and builds a certificate
path without checking revocation. The returned DER spans borrow the input
buffers. They run from the issuer nearest the anchor to the signer. Look up
the anchor separately by index. Use `TC_FFI_cms_validate` with required
revocation coverage for a credential decision.

Set `TC_FFI_trust.compatibility` to `TC_FFI_COMPAT_STRICT` (zero) or combine the
[compatibility options](validation.md#compatibility-options) with the `TC_FFI_COMPAT_` prefix.
Certificate and retained card certificate calls accept only the CRL ordering flag.
Unknown or inapplicable bits return `TC_FFI_ARGUMENT`. Python, .NET and Rust FFI expose
`ValidationCompatibility` with strict defaults.

#### Retained card certificates

Use `TC_FFI_piv_card_certificate_validate` for a retained DER certificate.
Select `TC_ENABLE_PIV_CARD_CERTIFICATE_VALIDATION` and
`TC_ENABLE_PIV_CERTIFICATE_IDENTITY` alongside the validation features above.
Add `TC_ENABLE_TWIC_CERTIFICATE_IDENTITY` for TWIC. The full card check
also enables retained certificate validation. The installed
[card profile](../tests/ffi/matrix.py) selects the message verifier,
RSA and SHA-256 for the synthetic NEXGEN fixtures.

Choose a profile and key reference explicitly. Card Authentication (9E)
requires a card authentication EKU. TWIC Legacy and NEXGEN profiles accept
the PIV and TWIC OIDs from TWIC Part 2 v5 section 6. PIV Authentication
(9A) takes the 16-byte GUID from the card's authenticated CHUID and an
empty trust purpose. Select the PIV profile with `twic_reader_policy`
for a TWIC reader checking 9A. Bind the validated identifiers to the
credential and verify possession of its private key separately.

Python uses `Crypto.validate_card_certificate`, .NET uses
`Validation.ValidateCardCertificate` and Rust uses
`Trust::validate_card_certificate`. Each returns a `CardCertificateReport`
with path results and identifiers borrowing the certificate. Keep the
certificate bytes stable for the lifetime of these views. Raw clients
provide eight separate `size_t` entries containing offset and length pairs
for FASC-N, its original OID value, card UUID URN and cardholder UUID URN.
Missing fields use `SIZE_MAX` and zero.

For leaf OCSP, enable SHA-1 and either `TC_ENABLE_X509_OCSP_VERIFY` or
`TC_ENABLE_X509_OCSP`. Supply a DER response, a positive limit on single
responses and a limit on delegate candidates from the response and trust
store combined. Zero delegates selects issuer-only verification. Rust
groups these inputs in `OcspEvidence`. OCSP supports paths of up to eight
non-anchor certificates. A verified
revocation takes precedence over a good CRL. The native policy checks
a CRL for unusable OCSP evidence. Issuer certificates still require CRL
coverage under the default policy. A build without OCSP verification
returns `TC_FFI_UNSUPPORTED` for supplied OCSP evidence.

#### Workspace and limits

The host clients allocate one workspace per call. Raw clients query
`TC_FFI_validation_size` and `TC_FFI_validation_alignment`. A zero result
means validation is unavailable. Keep the workspace and report separate from
all inputs and descriptors. Only a successful call publishes a report.
`TC_FFI_x509_validate` returns the anchor index. CMS uses `SIZE_MAX`.
The report includes unspent work. Exhausted budgets return `TC_FFI_LIMIT`.

The desktop workspace holds paths of 16 certificates and 512 bytes of signature
scratch. Trust accepts 1–32 anchors, up to 128 candidates, 128 CRLs and 128
detached parts. The parser allows 4 MiB per input, 65,536 elements and 32
levels. Candidate search allows 16 MiB. Each native signature attempt reserves
32,768 work units. Use the [native validation context](validation.md) for
custom capacities, policies and signature providers.

### TWIC canceled card lists

Build with `TINY_CRYPTO_ENABLE_TWIC_CCL=ON`. Choose `all-enabled` or combine
`row`, `stream`, `csv-lookup`, `index-source`, `index-memory`, `freshness` and
`snapshot` with `+` in `TINY_CRYPTO_TWIC_CCL_OPERATIONS`. An unavailable
operation returns `TC_FFI_UNSUPPORTED`. Its size and alignment queries return zero.

`TC_FFI_twic_ccl_read` accepts one row without a line ending. Its 29 output
bytes contain a 25-byte FASC-N, a two-byte big-endian year, month and day.
The stream visitor receives this same layout once per row.

For streams, indexes and stores, allocate exclusive, stationary, zeroed
storage using the corresponding size and alignment functions. Keep all
buffers separate. Call `TC_FFI_twic_ccl_clear` before release. Release
readers and discard pending updates before clearing a store.

- **Import chunks.** Initialize a stream with byte and record limits.
  Pass each chunk to `TC_FFI_twic_ccl_stream_update`. Copy records into
  staging storage during the callback and return `TC_FFI_OK`. Finish the
  stream before publishing. Discard staged records on any error. The
  stream preserves its first import error until reinitialization.
- **Search many times.** Pack sorted 25-byte FASC-Ns into an image for
  `TC_FFI_twic_ccl_index_from_memory` or provide an indexed callback to
  `TC_FFI_twic_ccl_index_prepare`. Bound the count before allocating.
  Both forms copy the keys during construction. Subsequent lookups
  search the owned copy. A budget of `ceil(log2(count + 1))` reads suffices.
- **Replace a list.** Prepare a free slot with the packed keys and their
  trusted timestamps. Serialize all store calls. Publish at revision zero
  initially, then use the revision returned by acquire. A revision conflict
  returns `TC_FFI_INVALID`. An older publication returns `TC_FFI_STALE`.
  A failed publish leaves the candidate prepared for retry or discard.
  Release each acquired reader exactly once. If a lookup returns
  `TC_FFI_STALE`, acquire the replacement and repeat the check.

Pass a complete, line-terminated CSV buffer and a binary 25-byte FASC-N to
`TC_FFI_twic_ccl_contains`. Keep both inputs stable and separate from the
`uint32_t` output. The scan checks every row, even after a match. The inclusive
`max_records` counts duplicates. Zero permits no rows. Exceeding the limit returns
`TC_FFI_LIMIT`, an empty or malformed list returns `TC_FFI_INVALID`, and a wrong
identifier length or overlapping output returns `TC_FFI_ARGUMENT`. Only
`TC_FFI_OK` writes the result, 1 for listed and 0 for absent.

Call `TC_FFI_twic_ccl_check_freshness` with trusted 64-bit Unix timestamps.
The order must be `published_at <= received_at <= now` or the check returns
`TC_FFI_INVALID`. A publication older than `max_age` seconds or below the persisted
`minimum_publication` floor returns `TC_FFI_STALE`. Both bounds are inclusive.

Python exposes `crypto.twic_ccl_contains(csv, fascn, max_records)` and
`crypto.twic_ccl_is_fresh` with keyword arguments `published_at`, `received_at`,
`now`, `max_age` and `minimum_publication`. In .NET use `TwicCcl.Contains` and
`TwicCcl.IsFresh`. Membership returns false for absence. Freshness returns false
for stale data. Both clients raise exceptions for invalid input, exceeded limits
and unavailable operations.

Verify origin and completeness separately. A download cut at a row boundary
can still parse. Keep the same trusted list and metadata for the whole decision.
See the [TWIC list guide](twic-ccl.md) for row format and credential policy.

### Authenticated encryption

For C12.22 EAX-prime, use `TC_FFI_AES_EAX_PRIME` (`AeadMode.EaxPrime` in .NET).
Pass the complete cleartext header as the nonce and an empty AAD span. Both
directions require a four-byte tag and `TC_FFI_AEAD_SHORT` (`shortTag: true`).

For AES-GCM, CCM and EAX, check `TC_FFI_aead_can_seal` and
`TC_FFI_aead_can_open` for each key length in bytes. Use a unique nonce for
each message under a key and fix the tag length per key. The default policy
uses the native [AEAD tag limits](api.md). Short tags require explicit
`TC_FFI_AEAD_SHORT` selection. Enforce the packet and invocation limits
in SP 800-38D Appendix C when using short GCM tags. Exact in-place text
operation is supported. A mismatch clears the affected plaintext bytes
and returns `TC_FFI_INVALID`. Check status before consuming any output.

### Streaming AES-GCM encryption

Allocate `TC_FFI_gcm_workspace_size(key_length)` private bytes per stream.
A zero size means the build omits that key width. Call `TC_FFI_gcm_init` with
the tag policy, key, nonce and tag length. Supply all associated data through
`TC_FFI_gcm_aad_update` before the first `TC_FFI_gcm_update`, even an empty
one. Each update encrypts its buffer in place. Keep the workspace separate
from all inputs and outputs. `TC_FFI_gcm_finish` writes the tag and wipes
the stream. Retry a short tag buffer with more space. A backend failure
consumes the stream. Call `TC_FFI_gcm_clear` on every exit.

Use Python's `with crypto.gcm_sealer(key, nonce) as sealer:`, a .NET
`using` declaration for `GcmSealer`, or the Rust
[`GcmSealer`](../bindings/rust/gcm.rs) beside `mod ffi;`. For decryption,
use `TC_FFI_aead_open` to authenticate the complete message.

### AES-SIV

Enable `TINY_CRYPTO_AES_ENABLE_SIV=ON`. The `TINY_CRYPTO_AES_SIV_SEAL_WIDTHS`
and `TINY_CRYPTO_AES_SIV_OPEN_WIDTHS` selectors specify the width of each half
of the key in bits. Pass the **combined** CMAC and CTR key length in bytes
(32, 48 or 64) to `TC_FFI_siv_can_seal` and `TC_FFI_siv_can_open`.

`TC_FFI_siv_seal` and `TC_FFI_siv_open` take an ordered array of up to 126
`TC_FFI_bytes` components. A zero-length component counts. Concatenating,
reordering or removing components changes the authenticated input. AES-SIV is
deterministic for a given key, message and set of ordered components. For a
nonce-based protocol, supply the nonce as the final component (RFC 5297 §3).

Use a separate 16-byte synthetic IV as the tag. Each input byte produces one
output byte. Text may share storage exactly. Keep the key, associated data and
descriptors stable and disjoint from outputs. Short text capacity or too many
components returns `TC_FFI_LIMIT`. A wrong tag length returns `TC_FFI_ARGUMENT`.
Opening writes candidate plaintext before checking the tag (RFC 5297 §2.7).
A mismatch clears those bytes and returns `TC_FFI_INVALID`. Keep the destination
private until success.

In Python use a sequence of `bytes` objects. A mismatch raises `ValueError`.
Use `siv_can_seal` and `siv_can_open` to check direction support before use.

```python
from tiny_crypto import Crypto

def open_packet(library, key, header, nonce, ciphertext, tag):
    crypto = Crypto(library)
    if not crypto.siv_can_open(len(key)):
        raise NotImplementedError("AES-SIV key width unavailable")
    return crypto.siv_open(key, [header, nonce], ciphertext, tag)
```

The matching `crypto.siv_seal(key, [header, nonce], plaintext)` returns
`(ciphertext, tag)`. In .NET, pass a span of `ReadOnlyMemory<byte>` components
to `AesSiv.Seal` or `AesSiv.TryOpen`. The latter returns false on mismatch.

### Message authentication codes

For incremental HMAC, AES-CMAC or DES/TDEA-CMAC, use `TC_FFI_mac_stream_size`
for the full tag length and `TC_FFI_mac_stream_workspace_size` for private
storage. Both return zero when the stream is unavailable. Pass a separate key
to `TC_FFI_mac_stream_init`. The workspace contains key material. Keep it
private and serialize calls as for a streaming digest.

Select `TC_FFI_AES_DYNAMIC_CMAC` (Python `Mac.AES_DYNAMIC_CMAC`, .NET
`MacAlgorithm.AesDynamicCmac`) for a full 16-byte tag with a runtime key
width. Query incremental generation (`TC_AES_DYNAMIC_CMAC_WIDTHS`) and
one-shot verification (`TC_AES_DYNAMIC_CMAC_VERIFY_WIDTHS`) independently.
Dynamic CMAC starts with the standard zero chaining value.

For protocols with a CMAC chaining value, call `TC_FFI_mac_stream_set_iv`
before the first nonempty update. Use exactly one block, 16 bytes for AES
or 8 bytes for DES. An empty update preserves this option. HMAC and dynamic CMAC return
`TC_FFI_UNSUPPORTED` for this operation. Call `TC_FFI_mac_stream_update`
for each chunk. `TC_FFI_mac_stream_final` writes a full tag and consumes
the stream. A short destination returns `TC_FFI_LIMIT` and permits retry.
Use `TC_FFI_mac_stream_clear` on every abandoned stream. Both successful
finalization and clear wipe the entire workspace. The caller owns the key.

For one-shot HMAC (SHA-1 or SHA-2), AES-CMAC and DES/TDEA-CMAC, query
`TC_FFI_mac_generate_size` and `TC_FFI_mac_verify_size` independently. Each
returns the full tag length or zero for an unavailable operation. Set the tag
length from the protocol before generation and check it before verification.
`TC_FFI_MAC_DEFAULT` enforces the native minimum. Select `TC_FFI_MAC_SHORT`
only for a protocol that specifies a shorter tag and limits failed attempts
per key. Query `TC_FFI_mac_minimum_size(algorithm, policy)` to check that
the build supports the protocol length. Zero means the policy is unavailable.
The short range ends one byte below the default minimum. For example,
a default HMAC-SHA-512 build accepts 32 through 64 bytes under the default
policy and 4 through 31 bytes under the short policy.

Keep generation output separate from the message and key. A tag
mismatch returns `TC_FFI_INVALID`. Invalid lengths return `TC_FFI_ARGUMENT`.

For KMAC256 and ISO 9797-1, check generation, verification and streaming
separately with `TC_FFI_MAC_GENERATE`, `TC_FFI_MAC_VERIFY` and `TC_FFI_MAC_STREAM`.
Both families use the same storage rules as incremental HMAC. After initialization,
use `TC_FFI_mac_stream_update` to supply chunks and `TC_FFI_mac_stream_clear` to
abandon a message.

- `TC_FFI_kmac256_available` takes the operation. KMAC256 binds the customization
  bytes and requested tag length into the result. Set the length from the protocol
  before calling `TC_FFI_kmac256_generate` or `TC_FFI_kmac256_verify`.
  For chunks, allocate `TC_FFI_kmac256_workspace_size()` bytes, pass the key and
  customization to `TC_FFI_kmac256_init`, then request the exact length from
  `TC_FFI_kmac256_final`. A rejected length preserves the stream. Explicit
  short tags start at four bytes and end below the configured minimum.
  Query `TC_FFI_kmac256_minimum_size(policy)` for the lower bound in bytes.
  Zero means KMAC256 or the policy is unavailable.
- `TC_FFI_iso9797_available` takes the operation, algorithm, padding and key
  length. Algorithm 1 accepts 16 or 24 bytes. Algorithm 3 accepts 16 bytes.
  Select `TC_FFI_ISO9797_ALG3_3KEY_EXTENSION` for the 24-byte extension.
  `TC_FFI_iso9797_generate` and `TC_FFI_iso9797_verify` accept eight-byte
  tags or four to seven leading bytes under the explicit short policy.
  For chunks, allocate `TC_FFI_iso9797_workspace_size()` bytes, start with
  `TC_FFI_iso9797_init` and use `TC_FFI_mac_stream_final` for all eight bytes.
  With `TC_FFI_ISO9797_PAD_NONE`, provide a positive multiple of eight bytes.
  Empty or unaligned input returns `TC_FFI_ERROR` and consumes the state.

For a standalone SCP01 or SCP02 proof, start with a fresh zeroed workspace.
Call `TC_FFI_scp_tdea_derive_keys` with the static keys. SCP01 derives the
keys from the host and card challenges. SCP02 uses the sequence counter
and also requires the static data encryption key. Keep the values from a
single exchange together. Pass the sender and the exchange challenges to
`TC_FFI_scp_tdea_cryptogram` to generate a proof or
`TC_FFI_scp_tdea_verify_cryptogram` to verify one. A mismatch returns
`TC_FFI_INVALID`. Clear the workspace after either outcome. Use the session
API below to establish a channel and protect messages.

For SCP01 and SCP02, query `TC_FFI_scp_tdea_session_size` and
`TC_FFI_scp_tdea_session_alignment` for the selected protocol. Keep the zeroed
storage at its original address until `TC_FFI_scp_tdea_session_clear` wipes it.
Pass the static keys, role, and implementation in the configuration and the
per-exchange values in the challenges record. Check those record layouts with
`TC_FFI_layout_matches` before the first call.

For SCP02 implementations that use a pseudorandom card challenge, derive it
before initializing the session with `TC_FFI_scp02_derive_card_challenge`.
Supply the command MAC key and the selected security domain's AID.

After initialization, the card writes its INITIALIZE UPDATE cryptogram.
The host verifies it before building EXTERNAL AUTHENTICATE. The card accepts
that command and the host finishes with the returned status word. The command
protection operations exchange a complete short APDU through its data field.
Supply and interpret Le through the transport. SCP02 also protects responses
and exposes the BEGIN and END R-MAC transitions. The card writes the current
MAC using `TC_FFI_scp02_card_end_rmac`. Pass the MAC and status word to
`TC_FFI_scp02_host_end_rmac`. It verifies the response before applying the
transition and wipes the session if verification fails.

For SCP03, query `TC_FFI_scp03_session_size` and
`TC_FFI_scp03_session_alignment` with the AES key length in bytes. A zero
result means that width is unavailable. Keep the aligned storage separate
from its descriptor, keys, and challenges. Call `TC_FFI_scp03_session_clear`
to wipe the storage before freeing it. Pass the reusable
`TC_FFI_scp03_configuration` and the exchanged challenges to
`TC_FFI_scp03_card_begin` to write the card cryptogram. After the transport
returns that cryptogram, call `TC_FFI_scp03_host_begin` to verify it and
prepare the host. The host builds EXTERNAL AUTHENTICATE with
`TC_FFI_scp03_host_external_command`, the card verifies it with
`TC_FFI_scp03_card_external_accept`, and the host confirms the returned
status word with `TC_FFI_scp03_host_external_finish`.

After SCP03 authentication succeeds, pass command headers and bodies to
the command protection functions. They update the class byte and output
length on success. Pass response data and the status word separately. Use
separate input and output buffers and process one response before the next
command.

Between exchanges, apply or restore local SCP03 response protection with
`TC_FFI_scp03_session_begin_rmac` and `TC_FFI_scp03_session_end_rmac`. The
application handles the corresponding commands with its peer.

After protecting a command, call `TC_FFI_scp03_session_response_ne` or
`TC_FFI_scp11_session_response_ne` with the maximum number of clear response
bytes (0 through 256). The result includes any padding and MAC and excludes
the two status bytes. It stops at 256. After verifying the response, enforce
the original clear limit separately.

Use `TC_FFI_scp_tdea_session_abort`, `TC_FFI_scp03_session_abort`, or
`TC_FFI_scp11_session_abort` to wipe keys and invalidate a session before
cleanup.

For SCP11 session storage, query the size and alignment by AES key length.
Query the EC workspace size and alignment by the SCP11 key-agreement curve.
Use `TC_FFI_scp11_handshake_requirements` with the encoded command and handshake
configuration to get the selected AES key width, exact scratch size, and exact
card reply size before allocating storage.
A zero result means the requested width or curve is unavailable.
`TC_FFI_scp11_session_clear` wipes the entire aligned session buffer.

Read the advertised variants, capabilities and MAC width with
`TC_FFI_scp11_implementation_parse`. Pass the complete BF21 field to
`TC_FFI_scp11_certificate_store_parse` with a certificate count limit.
`TC_FFI_scp11_certificate_store_chain` indexes the certificates in wire
order, leaf last. The offsets borrow the original field.

For a GlobalPlatform chain, call `TC_FFI_scp11_gp_store_authorize` with
your provisioned anchor identifier and point, expected subject, current
date as YYYYMMDD and work budget. Apply your revocation policy before using
the returned public key. To inspect one certificate,
`TC_FFI_scp11_gp_certificate_parse` exposes its fields and
`TC_FFI_scp11_gp_certificate_verify_signature` checks only its signature.
For X.509, decode each SCP11 extension with `TC_FFI_scp11_x509_extension_parse`
and validate the certificate path before relying on the decoded values.

For certificate policies, pass the contents of BF20 to
`TC_FFI_scp11_authorizations_parse`. Its four entries give the offset and
length of each template, registry first and system second. An offset of
`SIZE_MAX` marks an absent template. Keep the certificate bytes stable and
authenticate the certificate before applying the rules.

Use `TC_FFI_scp11_authorizations_match_aid` with the prefix rule for the
command. Check the three requested privilege bytes with
`TC_FFI_scp11_authorizations_check_privileges`. Pass the cumulative grant in
bytes to `TC_FFI_scp11_authorizations_check_memory`, or NULL when there is
no requested or inherited grant. A ceiling requires an explicit grant.
Reassemble the full STORE DATA field before calling
`TC_FFI_scp11_authorizations_store_data`. Require success from each applicable
check and enforce the Security Domain's own restrictions.

To start SCP11 on a host, select the curve and encode a
`TC_FFI_scp11_auth_command_request` with `TC_FFI_scp11_auth_command`. Pass a NULL
output descriptor first to measure the exact command length, then encode into
a buffer of that size.
Send the output unchanged. For host confirmation, pass the reusable
`TC_FFI_scp11_configuration` and a `TC_FFI_scp11_host_request` with those
command bytes, the received response body and status word, and the
authorized card key to `TC_FFI_scp11_host_confirm`. For a card, pass a
`TC_FFI_scp11_card_request` with the same configuration type to
`TC_FFI_scp11_card_reply`, then verify the first protected command before
dispatch. SCP11c cards require an authorization callback and a policy
descriptor that remains valid until session cleanup. Use
`TC_FFI_layout_matches` to check each secure-channel record's size, alignment and field
offsets. Keep descriptors and their borrowed inputs disjoint from writable
storage.

For SCP11 commands and responses, follow the same buffer and APDU conventions
as for SCP03. The SCP11 functions take the corresponding SCP11 session buffer.
Query `TC_FFI_scp03_message_capacity` or `TC_FFI_scp11_message_capacity` to
measure the output buffer for the current session state. Decryption capacity
includes padding, which authentication removes before returning the clear length.
Python measures before allocating each message buffer. .NET exposes this query
as `MessageCapacity` on both session types.

See [Hash and verify with Python](python.md) for digest and ECDSA examples.

### Standalone SCP11 transcripts

Use `TC_FFI_scp11_derive_keys` to reproduce both ECDH calculations with
the command's SharedInfo. Supply five equal AES widths in one writable buffer.
The order is receipt key, S-ENC, S-MAC, S-RMAC and S-DEK. Authenticate the
receipt against the exact command and the authorized peer key before calling
`TC_FFI_scp11_messaging_init`. It trusts the supplied key material and receipt.
For SCP11c on the card, keep the authorization policy alive through cleanup.
Wipe the five keys once the session has copied them.

In .NET use `Scp11Session.DeriveKeys` and `Scp11Session.BeginMessaging`.
In Rust use `Agreement::derive_into` and `Transcript::messaging`.

Use these helpers when another component owns the handshake. Supply the exact
authentication command data and the key version from APDU P1. Keep the output
storage and counts separate from all inputs. The calls leave sessions untouched.

- `TC_FFI_scp11_auth_response_size` returns the required response body size or
  zero for an unavailable curve. `TC_FFI_scp11_auth_response` encodes the card
  point and 16-byte receipt. Keep the status word separate.
- `TC_FFI_scp11_auth_response_parse` returns the point offset, point length and
  receipt offset. The receipt extends to the end of the input. Keep that input
  unchanged while using the fields. Parsing checks framing only.
- `TC_FFI_scp11_shared_info` reads the command's variant and HostID. With HostID,
  pass SIN and SDIN for SCP11a/b or the Card Group ID alone for SCP11c.
  Otherwise pass two empty identifiers. Supply a `{NULL, 0}` destination to
  measure the required capacity.
- `TC_FFI_scp11_x963_sha256` fills 1 to 160 caller-owned bytes from a nonempty
  shared secret and SharedInfo. Clear the secret and derived keys after use.
- `TC_FFI_scp11_receipt` uses the original encoded CRT, the command's ephemeral
  point and the supplied card point. Use a receipt key of the negotiated width.
  `TC_FFI_scp11_receipt_verify` accepts the complete response body. Invalid
  framing and a mismatch both return `TC_FFI_INVALID`.

Verify the status word, curve membership and authorization independently.
Use the handshake calls above to establish protected messaging.

## .NET

Build the managed assembly from the repository root with the .NET 8 SDK or newer.

```sh
dotnet build bindings/dotnet/OpenPhysical.TinyCryptoNet.csproj -c Release
```

Reference the project from a .NET 8 console application and deploy the matching
native library beside the executable. This example prints the SHA-256 digest of
`abc`. An unavailable digest returns a size of zero.

```csharp
using System;
using OpenPhysical.TinyCryptoNet;

int size = Digest.GetSize(DigestAlgorithm.Sha256);
if (size == 0)
    throw new NotSupportedException("Enable SHA-256 in the native build.");
byte[] digest = new byte[size];
int written = Digest.Compute(DigestAlgorithm.Sha256, "abc"u8, digest);
Console.WriteLine(Convert.ToHexString(digest.AsSpan(0, written)));
```

The full-profile CI artifact for your OS and process architecture includes
`OpenPhysical.TinyCryptoNet.dll`, its XML documentation and the native shared
library. Reference the assembly, keep the XML file beside it and copy the native
library to your application's output directory.

Install the .NET 8 SDK, Python 3.9 or newer and Rust to build and test the same artifact locally.
This host profile enables 128-, 192- and 256-bit keys for AES-CMAC generation
and verification and for each half of the AES-SIV key. The native defaults
use the configured AES key width.
Omit `--dotnet-output` to test the full profile without staging the artifact.

```sh
cmake -S . -B build-ffi-full -DCMAKE_BUILD_TYPE=Release \
  -DTINY_CRYPTO_BUILD_TESTS=OFF -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_TARGET=full \
  -DTINY_CRYPTO_TLV_ENCODE_PROFILES=all-enabled \
  -DTINY_CRYPTO_AES_CMAC_GENERATE_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_VERIFY_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_SIV_SEAL_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_SIV_OPEN_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_SBOX_MODE=constant-time
cmake --build build-ffi-full --config Release
cmake --install build-ffi-full --config Release --prefix build-ffi-full/install
python3 tests/ffi/smoke.py --prefix build-ffi-full/install --mode full \
  --dotnet-output build-ffi-full/dotnet
```

### Digests and signature verification

For chunks, create `using var hash = new IncrementalDigest(DigestAlgorithm.Sha256);`.
Call `hash.AppendData(chunk)` for each chunk, then `hash.Finish(destination)` with
at least `hash.HashLengthInBytes` bytes. `TryFinish` allows a retry after a short
destination. Finalization consumes the stream. Disposal clears unfinished state.

For a keyed stream, use `using var mac = new IncrementalMac(MacAlgorithm.AesCmac, key);`.
Use `SetIv` only when a CMAC protocol specifies a chaining value. Append chunks
with `AppendData` and call `Finish` with at least `mac.TagLengthInBytes` bytes.
`TryFinish` supports retry after a short destination.

For KMAC256, use `Kmac256.Compute` or `Kmac256.Verify` with the same customization
and protocol tag size. `IncrementalKmac256` binds its output length at `Finish`.
For legacy ISO 9797-1, pass the algorithm and padding to `Iso9797.Compute`,
`Iso9797.Verify` or the ISO constructor of `IncrementalMac`. The
[installed client tests](../tests/ffi/dotnet/AdditionalMacs.cs) show the call order.

Use `Digest.GetSize` to size the destination and `Digest.Compute` to hash bytes into it.
`Ecdsa.VerifyDigest` takes a precomputed digest, an uncompressed SEC 1 key, and a
fixed-width signature containing `r` followed by `s`. It returns `false` when the
signature fails verification and manages its own native scratch storage.

`Rsa.VerifyV15Digest(hash, modulus, exponent, digest, signature)` checks a
PKCS #1 v1.5 signature. `Rsa.VerifyPssDigest` checks PSS. Choose each hash with
`DigestAlgorithm`. Supply byte spans for the public key components, digest
and signature. Both methods return `false` on mismatch. Unsupported
selections throw `NotSupportedException` and incorrect digest lengths throw
`ArgumentException`.

### Keys and authenticated packets

Use `Hkdf.GetSize` to query each operation. `Hkdf.Extract` returns the number of
bytes written. `Hkdf.Expand` and `Hkdf.Derive` fill the supplied span.
`KeyWrap.Wrap` returns the wrapped size. Give `KeyWrap.TryUnwrap` a private buffer
of `KeyWrap.GetUnwrappedCapacity` bytes. On success, use the reported byte count.

`Mac.Compute` fills the supplied tag span. Check the expected tag length before
calling `Mac.Verify` or `Aead.TryOpen`. Both return `false` on authentication
failure. For `Aead.Seal`, supply a unique nonce per key, a ciphertext span at
least as long as the plaintext and a separate tag span of the protocol length.
`Aead.CanSeal` and `Aead.CanOpen` take the mode and key length in bytes.

### SCP01 and SCP02

Create a `ScpTdeaConfiguration` and `ScpTdeaChallenges` for the implementation
option your Security Domain uses. For SCP01 or explicit SCP02, call
`ScpTdeaSession.BeginHost` with the returned card cryptogram. The host builds
EXTERNAL AUTHENTICATE, passes its header and data to the transport, and finishes
with the returned status word. On the card, `BeginCard` writes the INITIALIZE
UPDATE cryptogram, and `AcceptExternalAuthenticate` verifies the command before
opening secure messaging. Implicit SCP02 uses `BeginImplicitHost` or
`BeginImplicitCard` with a sequence counter and AID.

For an SCP02 implementation that uses a pseudorandom challenge, call
`DeriveScp02CardChallenge` before `BeginCard`.

Pass short command APDUs through `ProtectCommand` and `UnprotectCommand`, with
Le handled by the transport. A 260-byte destination can hold any supported
protected command. When receiving, an output buffer as large as the received
APDU has room for the decoded data. SCP02 also exposes response protection and
BEGIN and END R-MAC transitions. For END R-MAC, call `EndResponseMac` on the card
and pass its MAC and status word to `FinishResponseMac` on the host. Allow up to
ten extra response bytes for the status word and optional MAC. Use `using` to
wipe session state when the exchange ends. [Managed exchange tests](../tests/ffi/dotnet/ScpTdeaSmoke.cs)

### SCP03

The public API uses spans. Dispose the session with `using` to wipe its native storage.
Pass a `Scp03Configuration` and the two challenges to `BeginCard` to start
the card and write its cryptogram to the output span. Pass the configuration,
challenges, and received cryptogram to `BeginHost` on the host. The begin
methods borrow the configuration keys for the duration of the call.

Pass disjoint input and output buffers to the messaging methods. They return
the number of bytes written. Process the response after each command and pass
its status word separately. SCP03 sessions expose `BeginRmac` and
`EndRmac` between exchanges. Both protocols expose `Abort` to invalidate
an open session. See the host and card exchange in the
[.NET smoke client](../tests/ffi/dotnet/Program.cs).

To reproduce an exchange, use `Scp03Keys.Derive` with the same configuration
and challenges. Check the peer's proof with `Verify`. Start `CommandMac` with
16 zero bytes for EXTERNAL AUTHENTICATE. Pass its full `NextChain` to
`ResponseMac` and the next command. Authenticate encrypted bodies before
`DecryptInPlace`. See the [.NET transcript checks](../tests/ffi/dotnet/Scp03Keys.cs).

### SCP11

On the host, call `PrepareHost` with the selected
curve and send its `CommandData`. Call
`Confirm` with the response and authorized card key to open a session.
On the card, `CardReply` writes the authentication response body and returns
the provisional session. Send the reply with status `9000`.

Use `using` to wipe every session on disposal. SCP11c card sessions require
an authorization delegate, which stays rooted until cleanup. The delegate
receives the authenticated header and data before dispatch.

Read the option byte sequence with `Scp11Implementation.Parse` and the
complete BF21 field with `Scp11CertificateStore.Parse`. Keep that memory
stable while inspecting `Chain()` or checking the chain with `AuthorizeGp`.
Use `Scp11GpCertificate.Parse` and `VerifySignature` for a single signature.

Use `Scp11Authorizations.Parse(value)` to borrow the BF20 contents of an
authenticated certificate. Keep the bytes stable while calling `CheckAid`,
`CheckPrivileges`, `CheckMemory` and `CheckStoreData`. Supply `null` for a
missing grant. A rejected check throws `Scp11Exception`.

For a borrowed command use `new Scp11Transcript(curve, keyVersion, commandData)`.
Call `SharedInfo`, `ComputeReceipt` and `VerifyReceipt` on that value. The static
`ResponseSize`, `EncodeResponse`, `ParseResponse` and `DeriveX963Sha256` methods
use spans. Keep the command and response stable until their last use.

### OSDP Secure Channel

Use `OsdpSecureChannel` to create a controller or peripheral session. Supply an explicit
installation or provisioned key source and fresh eight-byte random values. The handshake
methods take and return cryptograms and the initial response MAC. The application sends
and validates the OSDP fields.

Call `CiphertextSize` before encoding the bytes the MAC covers. Pass those bytes to
`Seal` as the prefix and send the returned ciphertext and four-byte tag. On receipt,
pass the same prefix, ciphertext, and tag to `Open`. It authenticates the message before
returning plaintext. The [managed smoke client](../tests/ffi/dotnet/OsdpSmoke.cs)
exercises the handshake, short-buffer retry, and authentication failure using safe C#.

## Rust host ABI

[Raw Rust declarations](../bindings/rust/ffi.rs) cover every function and constant in
the standalone C header. Copy the module beside your Rust source, declare `mod ffi;`,
and link the installed shared library with `-L native=<library-directory>` and
`-l dylib=tiny-crypto-c-ffi`. The [Rust smoke client](../tests/ffi/smoke.rs) shows
the version and workspace checks. Calls are unsafe. Keep buffers and callback
contexts alive for the documented lifetime, and prevent unwinding across the ABI.
For a safe API that builds its own native archive, use [tiny-crypto-rust](rust.md).

To load all the wrappers, keep the Rust files in one directory. From
the source root, build the [host module](../bindings/rust/host.rs) with
the directory containing the installed shared library in `LIBDIR`.

```sh
rustc --edition=2021 --crate-name tiny_crypto_host --crate-type rlib \
  -L "native=$LIBDIR" -l dylib=tiny-crypto-c-ffi bindings/rust/host.rs
```

Pass `--extern tiny_crypto_host=libtiny_crypto_host.rlib` and
`-L "native=$LIBDIR"` when compiling your application.
Use [the module reference](https://tiny-crypto.mistial.dev/rustdoc/tiny_crypto_host/)
to choose a wrapper. The [installed-client tests](../tests/ffi/smoke.rs)
show the imports and run against all four library profiles.

- Use `hashing::Algorithm` for a digest or incremental hash. Choose a
  `mac::Algorithm` when you need a keyed authentication tag.
- Use `kdf` for key derivation and `wrap` for AES key wrap. Both use
  caller-supplied output slices. Clear secret bytes after their last use.
- Use `aead` to authenticate and encrypt a message. Use `cipher` for
  individual block modes when your protocol handles authentication.
- Use `asymmetric` to check RSA or ECDSA signatures and work with full
  elliptic-curve points. Select the curve and hash required by the protocol.
- Use `scp_tdea` for SCP01 and SCP02, and `scp_aes` for SCP03 and SCP11
  messaging. Supply each side's challenge from the same exchange. Authenticate
  the session before protecting commands.
- Use `osdp` for the controller and peripheral handshake. The result
  of each step owns the state needed for the next step.

For [SCP11 transcripts](../bindings/rust/scp11.rs), include `scp11` and
`scp_aes` alongside `ffi` and `parse`.
Use `scp11::Transcript::new(curve, key_version, command)` to borrow the sent bytes.
`curve.parse_response(body)` returns borrowed fields.
`scp11::x963_sha256` writes directly to a mutable slice. Transcript verification
returns `Ok(false)` for invalid framing or a mismatch.

Include `scp11_certificates` for `Implementation::parse` and
`CertificateStore::parse`. Call `chain()` to inspect the encoded certificates.
For a GP chain, pass the trusted `GpAnchor`, expected subject, current date
and work budget to `authorize_gp`. `GpCertificate::verify_signature` checks
a single signature. `CertificateExtension::parse` decodes SCP11 X.509 fields.

`scp11::Authorizations::parse(value)` borrows the BF20 contents from an
authenticated certificate. Apply `check_aid`, `check_privileges`,
`check_memory` and `check_store_data` as required by the command.
Use `None` for a missing grant and `Some(0)` for an explicit zero-byte grant.

For [AES-SIV](../bindings/rust/siv.rs), declare `mod siv;` beside `mod ffi;` and `mod parse;`.
Pass the combined key and an ordered `&[&[u8]]` to `siv::seal` and `siv::open`.
Sealing returns a 16-byte `siv::Tag`. Opening returns only the authenticated
output slice. Use `seal_in_place` or `open_in_place` for a single text buffer.

For [TLV encoding](../bindings/rust/tlv.rs), declare `mod tlv;` beside `mod ffi;`.
Choose a profile such as `tlv::Profile::Iso7816` and call
`profile.encoded_size(tag, value.len())` followed by
`profile.encode(tag, value, &mut output)`. Success returns a slice of the written
prefix. Errors preserve the ABI status in `tlv::Error`.

For [TWIC list checks](../bindings/rust/twic_ccl.rs), copy `parse.rs` and `twic_ccl.rs` beside
`ffi.rs` and declare all three modules, or import `host.rs`. After verifying the ABI
version, call `twic_ccl::contains(csv, fascn, max_records)` with a byte slice
and a `&[u8; 25]` identifier. Use `FreshnessPolicy::is_fresh` with trusted
`Metadata`. Both return `Result<bool, twic_ccl::Error>` and preserve native
error codes. A stale publication returns `Ok(false)`.

Run `python3 tests/bindings/generate_rust_ffi.py` with Clang to regenerate the module
and the link probe. `python3 tests/test_binding_parity.py` checks both files.

## Interop examples

Run `python3 tests/ffi/matrix.py` with Python 3.9 or newer, Rust and the .NET 8 SDK.
All three clients exercise the enabled, disabled, card and full profiles.
The card profile checks NEXGEN validation with CRL-only revocation checking.
Each client checks version, layout, and rejected calls. The enabled and full profiles
also hash a known message and verify a P-256 signature. The full profile exercises
managed SCP01, SCP02, and OSDP exchanges.

Run `python3 tests/ffi/matrix.py --full` for pre-release replay through the
installed Python client. The matrix enables all three AES key widths for KW,
KWP and one-shot GCM, CCM and EAX. It checks 419 key-wrap cases, 1,108
authenticated encryption cases, 5,090 RSA signatures and 3,516 fixed-width
ECDSA signatures. The native and Python tests share Wycheproof verdict rules.

```sh
python3 tests/ffi/smoke.py --prefix build-ffi/install --mode enabled
```

Repeat the smoke test with digest, ECDSA verification, SCP03, and SCP11 disabled. This build
keeps EC key generation enabled and checks that the installed ABI reports the
disabled operations as unavailable.

```sh
cmake -S . -B build-ffi-disabled -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DTINY_CRYPTO_BUILD_FFI=ON -DTINY_CRYPTO_ENABLE_AES=OFF -DTINY_CRYPTO_ENABLE_SHA256=OFF \
  -DTINY_CRYPTO_ENABLE_EC=ON -DTINY_CRYPTO_EC_ENABLE_KEYGEN=ON -DTINY_CRYPTO_EC_ENABLE_USE=OFF
cmake --build build-ffi-disabled --config Release
cmake --install build-ffi-disabled --config Release --prefix build-ffi-disabled/install
python3 tests/ffi/smoke.py --prefix build-ffi-disabled/install --mode disabled
```

[Python ctypes](../tests/ffi/smoke.py) · [.NET LibraryImport](../tests/ffi/dotnet/Program.cs) ·
[Rust extern C](../tests/ffi/smoke.rs)
