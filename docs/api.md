<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Working with the API

A borrowed view contains pointers into bytes you supplied. Keep those bytes alive and
unchanged until you finish using the view. A workspace provides temporary storage. Check the
operation's lifetime rules before reusing it.

The public headers support C99 and C++11. Each module's header lists its build switches and
standards. Check each function's declaration for its inputs, outputs, and failure rules.
[C++ wrapper types](cpp.md)

## Build configuration

Public headers declare only the enabled functions. Calling a disabled function fails at compile
time. You can compile every `src/*.c` file because a disabled feature contributes no code.
[Configuration options](configuration.md)

## Result model

A shared handler can accept `TC_result` and its typedef aliases. Compare each result with the
operation's named success code. A session state error reports an operation in the wrong
phase. An authentication error indicates that the session was cleared.

| Result name                                                                  | Returned by                                                      | Success               |
| ---------------------------------------------------------------------------- | ---------------------------------------------------------------- | --------------------- |
| `TC_status`                                                                  | AES, DES, hashes, HMAC, MD5, KMAC256, KBKDF, HKDF, SSKDF, PIV SM | `TC_OK`               |
| `TC_EC_result`, `TC_RSA_result`, `TC_GZIP_result`, `TC_key_challenge_result` | EC, RSA, GZIP, key challenges                                    | `*_OK`                |
| `TC_DRBG_result`                                                             | SP 800-90A DRBGs                                                 | `TC_DRBG_OK`          |
| `TC_TLV_result`                                                              | TLV, DER, X.509, CMS, CRL, OCSP, CVC and PIV/TWIC readers        | `TC_TLV_OK`           |
| `TC_X509_signature_result`, `TC_X509_path_status`                            | signature providers, path validation                             | `*_VALID`             |
| `TC_credential_status`                                                       | CMS, CHUID, biometric, security-object and SM validation         | `TC_CREDENTIAL_VALID` |
| `TC_TWIC_CCL_result`                                                         | TWIC canceled card lists                                         | `TC_TWIC_CCL_OK`      |
| `TC_APDU_result`                                                             | ISO/IEC 7816-4 APDU encoding and exchange                        | `TC_APDU_OK`          |
| `TC_PIV_result`                                                              | PIV and TWIC card commands                                       | `TC_PIV_OK`           |
| `TC_OSDP_SC_result`                                                          | [OSDP Secure Channel](osdp-sc.md#results)                        | `TC_OSDP_SC_OK`       |
| `TC_SCP_result`                                                              | GlobalPlatform secure channels                                   | `TC_SCP_OK`           |
| `TC_result`                                                                  | workspace sizing and setup helpers                               | `TC_RESULT_OK`        |

`TC_status` reports a failed authentication or comparison as `TC_MISMATCH` (`TC_RESULT_INVALID`).
Every other failure is `TC_ERROR` (`TC_RESULT_ERROR`): a NULL pointer, a bad length, a short output,
an overlap, a missing IV or key, or a backend failure.

The [host ABI](ffi.md) checks spans and lengths before calling a primitive so callers can
distinguish argument and capacity errors. For example, `TC_FFI_digest` returns `TC_FFI_LIMIT`
for insufficient digest space. `TC_FFI_mac_generate` takes the exact tag length requested by the
protocol. A length outside the selected policy returns `TC_FFI_ARGUMENT`.

Records filled by parsing and validation use the `_report` suffix, such as `TC_X509_path_report`
with its selected key and policies.

For operations with the full result model, use these distinctions:

- `INVALID`: received data is malformed or fails a check, such as a bad encoding, a failed
  signature or a point off the curve.
- `LIMIT`: a caller-supplied bound ran out, such as output capacity, workspace or frames, a work
  budget, random attempts or a `TC_TLV_limits` bound. More resources may succeed.
- `ARGUMENT`: a caller error, such as a NULL pointer, a span with NULL data and a nonzero length, a
  forbidden overlap or a parameter outside the function's domain.
- `UNSUPPORTED`: well-formed input that uses an algorithm, size, version or feature outside this
  library or build.
- `ERROR`: a random source, signature provider, cipher backend, storage source or internal
  self-check failed.

Some modules add their own values:

- RSA: `TC_RSA_IN_PROGRESS` and `TC_RSA_CANCELLED` for stepwise key generation.
- PIV commands: `TC_PIV_CARD_STATUS` for a card answer other than success, and `TC_PIV_REFUSED`
  for a safety rule that stopped a command before it was sent.
- DRBG: `TC_DRBG_ENTROPY` for a failed entropy source, with the DRBG state unchanged.
- TLV: `TC_TLV_END` (no more siblings) and `TC_TLV_MORE` (a root reader needs more input) are reader
  states. `TC_TLV_IO` reports backing storage that failed to supply bytes, which path and credential
  validation report as ERROR.
- Revocation: `TC_X509_REVOCATION_UNDETERMINED` means no evidence covers a certificate.
  `TC_CREDENTIAL_REVOKED` and `TC_CREDENTIAL_UNAVAILABLE` separate revoked credentials from
  missing trust or evidence.

UNSUPPORTED and LIMIT never report success, so a validation stopped by either fails closed.

## Completing a stream

Use `*_final` for a streaming hash or MAC. Success writes the digest or tag and wipes the
context. Start another message with `*_init`.

Use `*_finish` to complete a processing phase. The operation determines the storage lifetime.

- `TC_AES_GCM_encrypt_finish` emits the authentication tag and wipes the encryption context
  on success.
- `TC_TLV_stream_finish` and `TC_TWIC_CCL_stream_finish` check message boundaries and report
  earlier stream errors. Wait for success before acting on events or staged records.
- `TC_X509_crl_prepare_finish` publishes a record that borrows the completed job. Keep the
  job alive and unchanged while using the record.

## Failure state and wiping

These rules hold for every public function unless its header states an exception:

1. Each public entry checks its arguments once, before any write. An argument error, or a capacity
   or work preflight that returns LIMIT before processing starts, leaves every output, context,
   workspace, work budget and random source unchanged.
1. Readers and parsers write their result only on success. A failed read leaves `out` unchanged.
1. After the argument checks, a failure wipes any output that could hold partial plaintext, keys
   or unauthenticated data. The output then holds zero bytes. In-place callers lose the input.
1. Frames, workspaces and other scratch are provisional. Any failure may change them. Scratch that
   held secrets is wiped before return.
1. Work budgets decrease by the work completed, on success and on failure.
1. Finalizing a hash, MAC or GCM encryption consumes and wipes its cryptographic context
   after argument checks. Reader and preparation jobs follow the [stream completion
   rules](#completing-a-stream). `*_clear` functions wipe their context and accept NULL.
1. Key schedules, MAC states and stack secrets are wiped before return.
1. An init or instantiate call replaces its context. Any failure wipes the context, so no earlier
   key stays usable, with two exceptions. A NULL context, and a key, IV, nonce or other input that
   is a valid span inside the context, return the error with the context unchanged. The wipe would
   destroy that input. A NULL span with a nonzero length is invalid, so it wipes the context.

Wiping is unconditional. Defining `TC_ZEROIZE` or `TC_STRICT` stops the build with an `#error`.
`TC_secure_zero` is a best-effort wipe for application buffers, and copies held in CPU registers
remain. Clear application keys and plaintext with it when their lifetime ends, and release acquired
snapshots on every exit path.

### Documented exceptions

These functions depart from the rules above. Their headers give the details.

- Modules that return `TC_status` (AES, DES, hashes, HMAC, MD5, KMAC256, KBKDF, HKDF, SSKDF and
  PIV SM) report a short output buffer as `TC_ERROR` under their compact status contract.
- `TC_TWIC_CCL_stream_update` returns its first argument error on every call until the next init, so
  a rejected chunk can never be skipped.
- `TC_CMS_signer_verify_digest` checks the digest length after algorithm resolution, because the
  resolved hash sets the length. An argument error there can follow charged work.

## Buffers and lifetimes

`TC_bytes` is a borrowed, immutable span:

```c
TC_bytes message = {encoded, encoded_length};
```

It owns no storage. Keep `encoded` alive and unchanged while any reader, parsed object or validation
result refers to it. An empty span may use `NULL` with length zero, and some schemas require
nonempty input.

`TC_buffer` pairs writable `data` with a byte `capacity`. A returned length gives the bytes
written. Spare capacity follows each operation's contract.

Parsers return views into their input, so reusing the receive buffer invalidates them. Finish with
the views before receiving the next object, or copy the bytes the application keeps.

`TC_random_source` pairs a fill callback with its context. The callback fills the whole requested
buffer before it returns `TC_OK`.

### Input stability and overlap

- Keep every input stable for the call. No other thread, interrupt handler or DMA transfer may write
  it. Some operations read an input twice, such as GCM, CCM, EAX and EAX' decryption, which
  authenticate the ciphertext and then decrypt it.
- Inputs may share storage with each other.
- Outputs, contexts, workspaces and work counters must be disjoint from the inputs and from each
  other unless the header permits in-place use. The block-mode, AEAD, key wrap, KMAC and MD5
  functions list their permitted in-place and overlap cases.
- A checked overlap returns the module's argument error before any write. An undetectable overlap,
  such as one through a second mapping of the same memory, is undefined behavior.

## Workspaces and limits

A workspace is caller-owned scratch. On constrained devices, put large RSA and
certificate-validation workspaces in static or application-owned storage, and keep workspace
descriptors alive for every operation that refers to them. Descriptors that point at caller storage,
such as `TC_X509_workspace`, `TC_X509_path_workspace`, `TC_CMS_path_workspace` and
`TC_RSA_workspace`, are passed as const pointers or as `TC_TLV_frames` values, and calls write the
storage they point to. Storage types such as `TC_EC_workspace` and `TC_GZIP_workspace`, and readers,
contexts and results, are passed mutable. The [validation setup guide](validation.md) shows checked
arena sizing and the capacity presets.

Serialize calls that share writable scratch. Independent contexts and disjoint scratch may run
concurrently, subject to provider and storage callback requirements.

Parsing limits bound input size, value size, element count and nesting depth. On a LIMIT result, the
application decides whether to retry with more resources.

## Work budgets

Operations that can run long take an explicit work budget of one of two types.

`TC_work_budget` holds a `uint32_t remaining` count of algorithm units. EC, RSA and key challenges
take it, usually inside an execution descriptor.

- EC charges one unit per curve bit for each scalar multiplication or modular inversion, and one
  unit per point validation and random request. `TC_EC_operation_work(curve, operation)` returns
  the exact cost of one operation or one attempt of a randomized operation.
- RSA charges modular operations and encoding comparisons. [RSA work budgets](rsa.md#work-budgets)
  lists the helpers that give each call's cost.
- These operations check their full cost before arithmetic or any random request. A short budget
  returns LIMIT with outputs, work and the random source unchanged.

`size_t* work` is a remaining count of processing units for parsing and validation. X.509, CMS,
CRL, OCSP, path validation, credential validation, LDS, PIV card identifiers, PIV CVC chains, SM
authentication and GZIP take it.

- A unit is one byte examined or one element, candidate, comparison or decoding step. Each header
  names what its function charges.
- Charges are incremental. A charge larger than the remaining budget returns the module's LIMIT
  value, and no later step runs. The PKI modules then set `*work` to zero. GZIP leaves the unspent
  remainder in `*work`.
- Signature verification first charges one unit plus the signed bytes, signature and key encoding,
  and the provider then consumes its own work without increasing it. The native provider reserves
  `TC_X509_native_workspace.signature_work` for each attempt, and
  `TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK` covers the supported curves and RSA sizes with ordinary
  exponents.
- Share one counter across related calls, such as the init and next calls of a reader or the steps
  of one credential decision, so the whole operation has one bound.

Size a `size_t` budget from the input size and the number of passes: start with a few times the
total input bytes plus one signature reservation per signature the operation can check, then tune it
against the largest accepted inputs. Work units are independent of elapsed time.

## Naming and argument order

Public C names start with `TC_` and a module prefix, such as `TC_AES_`, `TC_X509_` or `TC_PIV_SM_`.
Types use a lowercase noun after the prefix, such as `TC_X509_certificate` and `TC_EC_workspace`.
Enumerators and macros are uppercase. Configuration macros are `TC_ENABLE_*` for a module and
`TC_<MODULE>_ENABLE_*` for a mode or variant. C++ wrappers live in namespace `tiny_crypto`.

Function names end with the operation:

- `init`, `update`, `final` or `finish`, and `ctx_clear` or `clear` for stateful contexts.
  `set_iv` loads an IV for the next message.
- `read` parses one object into borrowed views. `next` returns the next item from a reader, and
  `END` reports the end.
- `write` and `encode` produce an encoding into a caller buffer.
- `verify` checks a signature, MAC or tag. `validate` applies a policy or a complete path, key or
  credential check. `check` tests one property or one kind of evidence, such as revocation.
- `_work`, `_size`, `_BYTES` and `_WORDS` give the cost or storage a call needs.
- `_short_tag` selects tag lengths below the default minimum.
- `wrap` and `unwrap` protect and recover key data under a key-encryption key.

Arguments follow the operation:

1. The context, session or reader, when the call has one.
1. Configuration: algorithm, profile, options or policy.
1. Inputs, as `TC_bytes` spans or input structures.
1. For parsers and validators: limits, frames, workspace and the `size_t` work counter, then the
   output last.
1. For cryptographic one-shots: outputs after the inputs. EC and RSA then take the workspace and
   the `TC_work_budget` or execution descriptor last.

No public function takes more than eight parameters. A call that needs more takes a `*_request`
structure and a context, such as `TC_CMS_validation_request` and `TC_validation_context`.

## Parsing, signatures and trust

Choose the operation for the question the application asks:

- Readers check the encoding and schema and return borrowed views.
- Signature verification authenticates bytes with a supplied key.
- Path validation checks a certificate against supplied trust and policy.
- CMS credential validation adds content binding, path construction and CRL checks for one selected
  signer.

A successful parse supplies structure only. Accept a credential only after every required
authentication and policy check succeeds. CMS and CVC credential workflows share
`TC_credential_status`, which separates revoked, unavailable, unsupported, limit and error outcomes.

`<tiny_crypto/cms.h>` parses CMS and verifies signatures under a known key.
`<tiny_crypto/cms_validation.h>` adds signer discovery, paths and revocation, and
`<tiny_crypto/validation.h>` the shared arena and policy context.
`TINY_CRYPTO_ENABLE_CMS_VALIDATION` selects both validation headers.

PIV and TWIC object policy and the final access decision need their own checks. Select compatibility
options explicitly, including the TWIC signed and unsigned CHUID profiles and CMS signed-attribute
encoding.

### Certificates

`TC_X509_read` reads one DER certificate into caller-owned scratch:

```c
#include <tiny_crypto/x509.h>

TC_TLV_result read_certificate(TC_bytes der, TC_X509_certificate* certificate)
{
  TC_TLV_frame frames[16];
  TC_bytes extension_oids[32];
  const TC_X509_workspace workspace = {{frames, 16}, extension_oids, 32};
  const TC_TLV_limits limits = {8192, 8192, 1024, 16};

  /* certificate borrows der and changes only on TC_TLV_OK. */
  return TC_X509_read(der, &limits, &workspace, certificate);
}
```

The workspace needs one frame per nesting level and one OID slot per extension, and is reusable
after the call. Exceeding a limit returns `TC_TLV_LIMIT`. Results borrow the input.

`certificate.public_key` identifies the subject's algorithm, key size and named curve, and
`TC_X509_subject_public_key` reads a standalone SubjectPublicKeyInfo. The extension iterator gives
each extension's OID, critical flag and value. Extension decoders take the value with their own
limits, which cover the outer element and everything beneath it. Readers such as
`TC_X509_general_names_init` bind their input, limits and frames at init, and each `next` call
spends the budget left by earlier calls.

`<tiny_crypto/key_challenge.h>` prepares and verifies a fresh proof-of-possession challenge from a
validated public key and explicit signature parameters. Protocol code owns card commands, slot
policy, key usage and transport identifiers.

### Card verifiable certificates

[PIV CVC verification](piv-cvc.md) covers `TC_PIV_CVC_read` and chain verification.

`<tiny_crypto/eac_cvc.h>` reads BSI TR-03110 EAC certificates with `TC_EAC_CVC_read`, plus a
standalone public-key reader and an extension iterator. The certificate reader takes the encoding,
`TC_TLV_limits` and a `TC_EAC_CVC_workspace` of caller-owned `TC_TLV_frames`. Returned fields borrow
the input. Keep the input, frames and output disjoint. The signed span covers the complete `7F4E`
body, tag and length included. Unknown extensions are preserved. Unsupported key or authorization
OIDs return `TC_TLV_UNSUPPORTED`. The public-key reader also accepts RI-ECDH templates, which are
unusable as certificate-signing keys.

`TC_EAC_CVC_check_encoding` checks coordinate and signature widths against the resolved issuer key
and, for an EC subject without explicit parameters, its inherited domain parameters. Missing context
returns `TC_TLV_ARGUMENT`.

Enable all four operations with `TC_ENABLE_EAC_CVC`, or select the certificate reader, public-key
reader, extension iterator or width check individually. The width check accepts parsed fields and
can be built without DER parsing or cryptographic primitives.

Both CVC readers take one complete object and report a truncated encoding as `TC_TLV_INVALID`.

### CHUID

`TC_PIV_CHUID_read` returns the FASC-N, card UUID (GUID), optional cardholder UUID, expiration date
and signature. Select `TC_PIV_CHUID_CONTENTS` for the object contents or `TC_PIV_CHUID_CONTAINER`
for a `53`-wrapped object, and choose the profile from the requested card object:

- `TC_CHUID_PROFILE_PIV` follows SP 800-73-5 Part 1 Table 10. It rejects Buffer Length (`EE`),
  Organizational Identifier (`32`) and DUNS (`33`). It requires an RFC 4122 GUID of version 1, 4 or
  5 and a version 4 Cardholder UUID (sections 3.4.1 and 3.4.2).
- `TC_CHUID_PROFILE_PIV_SP800_73_4` reads PIV CHUIDs issued under SP 800-73-4 or earlier, and the
  PIV application of a TWIC card. It accepts `EE`, `32` and `33`, any GUID version, and one
  Authentication Key Map (`3D`) of up to 512 bytes immediately before the signature ([SP 800-73-2,
  Part 1, Table 8](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-73-2.pdf)).
  `authentication_key_map` borrows the map's value, with a non-NULL pointer for an empty present
  map, and `signed_content` covers its exact tag, length and value. Authenticate the signature
  before using the map.
- `TC_CHUID_PROFILE_TWIC_SIGNED` and `TC_CHUID_PROFILE_TWIC_UNSIGNED` follow TWIC Part 2 v5
  sections 4.6.3 and 4.6.1. Unsigned TWIC omits the signature and cardholder UUID.

`TC_PIV_CHUID_validate` authenticates a signed CHUID against a validated card certificate under an
explicit PIV, TWIC Legacy or TWIC NEXGEN profile. [CHUID
validation](cms.md#validate-a-chuid-against-a-card-certificate) covers the request, the
`signed_content` spans and the order of the dependent checks. Transport, cancellation status and
authorization stay with the caller.

### Printed information and biometrics

`TC_PIV_printed_read` parses PIV printed information or decrypted TWIC DFC109 contents, with or
without the outer `53` container. Text fields borrow the input. PIV dates use `YYYYMMMDD` and TWIC
dates `DDMMMYYYY`. After authenticating the Security Object and signed CHUID,
`TC_PIV_printed_expiration_check` requires the printed date to match the CHUID date and accepts
evaluation times through the end of that day in UTC. The check is available with PIV objects
or with a printed reader, a CHUID reader and X.509 time comparison together. In safe Rust,
`PrintedInformation::check_expiration` takes the authenticated eight-byte date and a `UtcTime`.
A mismatch or expired date returns `Ok(false)`. A malformed date returns an error.

`TC_PIV_fingerprint_read` validates an INCITS 378-2004 minutiae record against the PIV card profile:
the fixed header, two finger views, minutiae, dimensions, resolution, quality values and the
required empty extension areas. The record stays in caller storage for a matcher.

`TC_PIV_face_read` validates INCITS 385-2004 record framing and each image block.
`TC_PIV_FACE_PROFILE_PIV` applies the SP 800-76-2 Full Frontal and minimum-width requirements.
`TC_PIV_FACE_PROFILE_TWIC` accepts the Basic records found on TWIC credentials and keeps the
structural, image-encoding, color-space, source, pose, feature-point and length checks.
`TC_PIV_face_image_read` returns a borrowed image and its dimensions.

[Biometric validation](cms.md#validate-a-biometric-object) authenticates these records inside their
signed CBEFF objects. The [credential validation example](credential-validation.md) composes
certificate trust, identifiers, cancellation, key possession, signed objects and biometrics from
retained inputs.

## Revocation

CRL and OCSP evidence share `TC_X509_revocation_status` and one [freshness
rule](x509-revocation.md#freshness). [Path revocation](x509-revocation.md) checks a validated path
with CRLs and optional OCSP responses, and [X.509 OCSP](x509-ocsp.md) verifies a single response.
The CMS, X.509 and credential validators use CRL evidence only, under the [revocation evidence
policy](validation.md#revocation-evidence-policy) that `TC_validation_options.revocation` selects at
the application boundary.

## Authenticated encryption

Enable GCM with `TINY_CRYPTO_AES_ENABLE_GCM=ON`. The
[configuration guide](configuration.md#select-operations) lists the switches to add to a
default build.

The one-shot AEAD functions in `<tiny_crypto/aes.h>` (GCM, CCM, EAX, EAX' and SIV) share one
contract:

- Encrypt writes `plaintext.length` bytes of ciphertext and `tag.capacity` tag bytes. Decrypt writes
  `ciphertext.length` bytes of plaintext and checks all `tag.length` tag bytes. EAX' and SIV use
  fixed-size tag arrays.

- The text output capacity must be at least the text input length, and bytes past the text length
  are never written.

- Text input and output are the same buffer or fully disjoint. The tag, SIV key, and SIV
  associated data are disjoint from the text output. A violation returns `TC_ERROR`
  before any write.

- The key, and the nonce and associated data of GCM, CCM, EAX and EAX', may share storage with the
  text output. Each is read in full before the first output write.

- `TC_ERROR` before any write reports a NULL key or tag, a NULL span with a nonzero length, a short
  text output, a forbidden overlap, or a nonce, tag or text length outside the mode's range.

- GCM, CCM, EAX and EAX' verify the tag before writing plaintext. SIV decryption writes candidate
  plaintext first and recomputes the synthetic IV over the associated data and that plaintext
  (RFC 5297 section 2.7).

- After the argument checks, every failure wipes the text output, separate or in place. A tag that
  fails to verify returns `TC_MISMATCH` and a cipher backend failure `TC_ERROR`. The tag output is
  written only on success.

GCM decryption is one-shot, and the streaming `TC_AES_GCM_ctx` API encrypts only. [Tag
lengths](#tag-lengths) lists the `_short_tag` forms.

This receiver accepts a 12-byte nonce, a header as associated data and a 16-byte tag.
It replaces the ciphertext in place. Process the packet only on `TC_OK`.

```c
#include <tiny_crypto/aes.h>

TC_status open_packet(TC_bytes key, TC_bytes nonce, TC_bytes header, TC_bytes tag,
                      uint8_t *packet, size_t length)
{
  if (nonce.length != 12 || tag.length != 16)
    return TC_ERROR;
  return TC_AES_GCM_decrypt(key, nonce, header, (TC_bytes){packet, length}, tag,
                            (TC_buffer){packet, length});
}
```

## Key wrap

`<tiny_crypto/aes_kw.h>` provides one-shot SP 800-38F KW and KWP wrap and unwrap. [AES key
wrap](aes-kw.md) covers KEK lengths, buffer sizes, overlap and unwrap failure.

## Tag lengths

`TC_MIN_TAG_LEN` in `config.h` sets the minimum tag length for the default CCM, EAX, AES-CMAC,
DES-CMAC and KMAC entry points. It defaults to 8 bytes, the 64-bit floor of SP 800-38B Appendix A.2,
and a build may raise it to 16. Values outside 8..16 stop the build. A value above 8 requires
`TC_DES_ENABLE_CMAC=0`, since a DES-CMAC tag holds at most 8 bytes.

The default HMAC minimum for a digest of `L` bytes is `TC_HMAC_MIN_TAG_LEN_FOR(L)`: the largest of
`L / 2`, `TC_HMAC_MIN_TAG_LEN` and `TC_MIN_TAG_LEN`. RFC 2104 section 5 recommends at least half
the digest and at least 80 bits, so `TC_HMAC_MIN_TAG_LEN` defaults to 16 and a value below 10
stops the build. HMAC and KMAC tags never go below `TC_HASH_MAC_MIN_TAG_LEN` (4 bytes), the 32-bit
floor of SP 800-107 Rev. 1 section 5.3.3 and SP 800-185 section 8.4.2.

| Mode       | Default entry points                                    | `_short_tag` entry points                      |
| ---------- | ------------------------------------------------------- | ---------------------------------------------- |
| CCM        | even lengths from `TC_MIN_TAG_LEN` to 16                | even lengths from 4 up to `TC_MIN_TAG_LEN - 1` |
| EAX        | `TC_MIN_TAG_LEN`..16                                    | 1..`TC_MIN_TAG_LEN - 1`                        |
| AES-CMAC   | `TC_MIN_TAG_LEN`..16                                    | 1..`TC_MIN_TAG_LEN - 1`                        |
| DES-CMAC   | `TC_MIN_TAG_LEN`..8                                     | 1..`TC_MIN_TAG_LEN - 1`                        |
| GCM        | 12..16                                                  | 4 or 8 (SP 800-38D appendix C)                 |
| ISO 9797-1 | 8                                                       | 4..7                                           |
| HMAC       | `TC_HMAC_MIN_TAG_LEN_FOR(digest length)`..digest length | 4..default minimum - 1                         |
| KMAC256    | `TC_MIN_TAG_LEN`..`UINT64_MAX / 8`                      | 4..`TC_MIN_TAG_LEN - 1`                        |

Each accepted length has exactly one entry point, and the other returns `TC_ERROR` with every output
unchanged. Every tag has a positive length. HMAC, CMAC, EAX, GCM, and ISO 9797-1 short tags use
the leading bytes of their full tags. CCM and KMAC256 incorporate the selected tag length into
the computation. Supply the protocol’s required length when generating or verifying those tags.
Call a `_short_tag` form only when the protocol fixes that tag length and limits failed
verifications per key. EAX' uses the 4-byte tag fixed by ANSI C12.22.

### GCM short-tag limits

Choose one tag length per key. Use `TC_AES_GCM_init_short_tag` or the one-shot
`_short_tag` functions for the short lengths below. The library checks the combined
ciphertext and associated data length. Count every authenticated decryption attempt,
including failures, across all devices and processes sharing the key. Rotate the key
before exceeding the limit. Restarting a process leaves the count in effect.

| Tag bytes | Maximum combined bytes per packet | Maximum decryptions per key |
| --------- | --------------------------------- | --------------------------- |
| 4         | 1,024                             | 2,048                       |
| 8         | 33,554,432                        | 131,072                     |

These limits use the last rows of Tables 1 and 2 in
[NIST SP 800-38D, Appendix C](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf#page=37).

```c
/* A protocol with 4-byte CCM tags selects the short-tag call. */
TC_status status = TC_AES_CCM_decrypt_short_tag(key, (TC_bytes){nonce, 13},
                                                (TC_bytes){header, header_length},
                                                (TC_bytes){packet, packet_length},
                                                (TC_bytes){tag, 4},
                                                (TC_buffer){packet, packet_length});
if (status != TC_OK)
  return status; /* packet holds no plaintext */
```

`TC_AES_dynamic_CMAC_verify` checks a full 16-byte tag using an expanded `TC_AES_dynamic_key`.
It leaves the key available for further calls. It returns `TC_OK` on a match, `TC_MISMATCH` for an
incorrect tag and `TC_ERROR` for invalid arguments or a key width excluded from verification.
See [cipher direction options](configuration.md#aes-and-destdea-cipher-directions).

## Chained CMAC

`TC_AES_CMAC_set_iv` and `TC_DES_CMAC_set_iv` replace the all-zero initial chaining value of
SP 800-38B with a caller-supplied block. Call them after `_init`, or after an earlier `_set_iv`,
and before the first `_update` that carries data. The one-shot functions and
`TC_AES_dynamic_CMAC` always start from zero.

The chained tag is defined by this library. For a nonempty message `M` it equals plain CMAC over
`D_K(iv) || M`, so its forgery resistance follows from CMAC's as long as the verifier derives `iv`
from its own state, such as the previous full tag of the same session. With no data at all
`_final` returns `E_K(iv XOR K2 XOR 10*)`, and an all-zero `iv` reproduces plain CMAC. A peer-chosen
`iv` removes the security argument. A key that also drives CBC lets a known `(P, E_K(P))` pair turn
`set_iv(E_K(P))` into a tag over `P || M`, so keep MAC and cipher keys separate.

```c
#include <tiny_crypto/des.h>

/* Tags one frame of a session whose frames chain through the previous tag.
 * chain holds the last full tag and is updated on success. */
TC_status tag_frame(const uint8_t key[TC_DES_KEYLEN_2KEY], uint8_t chain[TC_DES_BLOCKLEN],
                    TC_bytes frame)
{
  struct TC_DES_CMAC_ctx ctx;
  TC_status status = TC_DES_CMAC_init(&ctx, (TC_bytes){key, TC_DES_KEYLEN_2KEY});
  if (status == TC_OK)
    status = TC_DES_CMAC_set_iv(&ctx, (TC_bytes){chain, TC_DES_BLOCKLEN});
  if (status == TC_OK)
    status = TC_DES_CMAC_update(&ctx, frame);
  if (status == TC_OK)
    status = TC_DES_CMAC_final(&ctx, (TC_buffer){chain, TC_DES_BLOCKLEN});
  TC_DES_CMAC_ctx_clear(&ctx);
  return status;
}
```

## Stream ciphers

Enable `TINY_CRYPTO_ENABLE_CHACHA20` or `TINY_CRYPTO_ENABLE_SALSA20` and include
`<tiny_crypto/stream.h>`. Each cipher accepts a 32-byte key. ChaCha20 uses a
12-byte nonce and a 32-bit block counter (RFC 8439). Salsa20/20 uses an
8-byte nonce and a 64-bit block counter. Choose a unique nonce for each
message under a key and authenticate the ciphertext separately.

Initialize once per message. Pass successive writable chunks to
`TC_ChaCha20_xor` or `TC_Salsa20_xor` to encrypt or decrypt in place.
The context preserves unused bytes of each 64-byte block. A request past
the last block returns `TC_RESULT_LIMIT` and preserves the context and
buffer. Call the matching `ctx_clear` function on every exit. C++ streams
own the context and expose `init`, `xcrypt` and `clear`.

## Message authentication

For HMAC-SHA-256 enable `TINY_CRYPTO_ENABLE_HMAC=ON` and `TINY_CRYPTO_ENABLE_SHA256=ON`.
A receiver can keep `TINY_CRYPTO_HMAC_SHA256_VERIFY=ON` and turn generation off. Check the
protocol's exact tag length before calling a verifier that also accepts truncated tags.

```c
#include <tiny_crypto/hash.h>

TC_status verify_command(TC_bytes key, TC_bytes command, TC_bytes tag)
{
  if (tag.length != TC_SHA256_DIGESTLEN)
    return TC_ERROR;
  return TC_HMAC_SHA256_verify(key, command, tag);
}
```

Dispatch the command only on `TC_OK`. A failed comparison returns `TC_MISMATCH`.

For [KMAC256](../src/tiny_crypto/kmac.h) enable `TINY_CRYPTO_ENABLE_KMAC256=ON`. Pass the
same customization string and output length to both peers. Use `TC_KMAC256_verify` to
check an entire message. To generate a tag in chunks, call `TC_KMAC256_init`,
`TC_KMAC256_update` and `TC_KMAC256_final`. Call `TC_KMAC256_ctx_clear` if interrupted.
See [tag lengths](#tag-lengths) for limits.

## Hashes and key derivation

Enable `TINY_CRYPTO_ENABLE_BLAKE2` and include `<tiny_crypto/blake2.h>` for
BLAKE2b and BLAKE2s (RFC 7693). Select 1 to 64 digest bytes for BLAKE2b
or 1 to 32 for BLAKE2s at initialization. Shorter digests use different
initial parameters. An empty key selects unkeyed hashing. Each variant
accepts keys up to its maximum digest length. Append chunks with `update`
and pass exactly the selected length to `final`. Success wipes the context.
Clear the context explicitly when abandoning a message.

Enable `TINY_CRYPTO_ENABLE_PBKDF2`, HMAC and an SHA family for
`<tiny_crypto/pbkdf2.h>`. For example, `TC_PBKDF2_HMAC_SHA256_derive_bounded`
takes binary password and salt spans, a positive 32-bit iteration count,
a 32-bit `max_hmac_calls` limit and a disjoint output buffer. Its capacity
selects the derived key length. A 33-byte SHA-256 result requires two
digest blocks, so 100,000 iterations cost 200,000 HMAC calls. The function
returns `TC_RESULT_LIMIT` before writing if the total exceeds the limit.
Zero permits no calls. Select a trusted limit independently of the input.
Derivation runs synchronously. Bound password and salt lengths separately
and wipe the password and derived bytes when finished.

SHA-1, SHA-224 and SHA-256 share `hash.c`, and SHA-384 and SHA-512 share a 64-bit core in
`sha512.c`. Each hash is enabled independently.

SHA-1 serves compatibility. Avoid it for new signatures and content identity. HMAC-SHA-1 security is
independent of collision resistance, so it remains an acceptable MAC and KBKDF PRF, and it is the
smallest HMAC option on AVR.

`<tiny_crypto/kdf.h>` implements the SP 800-108r1 KBKDF in counter, feedback and double-pipeline
mode. Select HMAC by digest and mode, for example `TC_KBKDF_SHA256_COUNTER` for
`TC_KBKDF_HMAC_SHA256_counter`. CMAC selects key widths for each mode. The build needs
an enabled HMAC mode,
`TINY_CRYPTO_AES_CMAC_KDF_PROVIDER` or `TINY_CRYPTO_DES_CMAC_KDF_PROVIDER`. SP 800-131A Rev. 2
Table 7 disallows the TDEA-CMAC PRF after 2023.
Reserve it for protocols that still derive keys with TDEA.
`kdf.h` describes the key-control mitigations for the CMAC PRFs.
[AN10922 key diversification](an10922.md) derives per-card keys over the same CMAC core for
contactless card protocols.

Put the purpose, parties and requested length in the fixed input so keys for different uses differ.
`TC_KBKDF_fixed_input` builds `Label || 0x00 || Context || [L]_32`. Never use a key-derivation key
as a derived key. Lengths are in bytes. A derivation of `n = ceil(out_len / h)` PRF blocks needs
`n <= 2^r - 1` for an `r`-bit counter. Outputs must be disjoint from every input. `TC_ERROR` after
derivation starts wipes the output.

Enable `TINY_CRYPTO_ENABLE_SSKDF=ON` and the selected SHA family for
[one-step derivation](../src/tiny_crypto/sskdf.h). The output capacity sets the number of
bytes derived. `TC_SSKDF_SHA1` through `TC_SSKDF_SHA512` implement the SP 800-56C Rev. 2
one-step KDF and take FixedInfo as spans, so callers need no concatenation buffer.
[HKDF](hkdf.md) covers RFC 5869
extract, expand and derive.

## Block cipher modes

For [runtime AES key widths](../src/tiny_crypto/aes_dynamic.h), set
`TINY_CRYPTO_AES_ENABLE_DYNAMIC=ON`. Check the length in bytes with
`TC_AES_DYNAMIC_KEY_LENGTH_SUPPORTED`. Initialize a key with `TC_AES_dynamic_key_init`
and wipe its schedule with `TC_AES_dynamic_key_clear` after use. The dynamic API covers
single blocks, CBC and CMAC.

Key a context with `TC_AES_init` or `TC_DES_init`, then load a fresh IV with `TC_AES_set_iv` or
`TC_DES_set_iv` before each message in an IV mode (CBC, CTR, OFB and the DES CFB modes). Until then
those modes return `TC_ERROR`, even for an empty buffer, so a missing `set_iv` call never encrypts
under a zero IV. ECB and the MACs need no IV.

Calls after `set_iv` continue one message: CBC and CFB chain from the last ciphertext, and CTR and
OFB continue the keystream. The IV stays loaded until the next init or clear, so start every new
message with `set_iv`. SP 800-38A section 5.3 and Appendix C require an unpredictable CBC and CFB IV
and a unique OFB IV per message, and Appendix B requires unique CTR counter blocks under one key.
Clear the context with `TC_AES_ctx_clear` or `TC_DES_ctx_clear` when its lifetime ends.

CTR, CBC, ECB, OFB and CFB provide no authentication. Pair them with a MAC or use GCM, CCM, EAX or
SIV. Never reuse a CTR, GCM, CCM, EAX or OFB nonce with the same key.

The AES and DES CBC, CTR, OFB and ECB functions, and the DES CFB functions, transform `buf` in place
under one argument rule:

- The context must be initialized, and an IV mode needs an IV from `set_iv`. `buf` may be `NULL`
  only with length zero.
- ECB requires exactly one block.
- CBC lengths are a multiple of the block size.
- `buf`, an IV passed to `set_iv`, and CMAC or ISO 9797 input and tags must be disjoint from the
  context.

An argument error returns `TC_ERROR` and leaves the buffer and context unchanged. A block cipher
failure part way through a call wipes the buffer and clears the context. ECB and dynamic-key CBC
take a const key, so their failures wipe the buffer and, for CBC, the IV. CTR returns `TC_ERROR`
without output when a request needs a counter block beyond the space of the IV.

`TC_DES_CBC_encrypt_inverse` and `TC_DES_CBC_decrypt_inverse` run CBC with the two directions of
the block primitive swapped, so `C_i = D_K(P_i XOR C_{i-1})` and `P_i = E_K(C_i) XOR C_{i-1}`.
Some card protocols send data this way. The IV, chaining, length and failure rules match
`TC_DES_CBC_encrypt` and `TC_DES_CBC_decrypt`.

## DES and TDEA

Enable `TINY_CRYPTO_ENABLE_DES=ON` and include `<tiny_crypto/des.h>`. One `struct TC_DES_ctx` serves
single DES and TDEA, and the key length passed to `TC_DES_init` selects the cipher: `TC_DES_KEYLEN`
(8 bytes) for single DES, and `TC_DES_KEYLEN_2KEY` (16) or `TC_DES_KEYLEN_3KEY` (24) for two- and
three-key TDEA when `TINY_CRYPTO_DES_ENABLE_TDES` is on. A failed init wipes the context, so an
earlier key is unusable after a failed re-init.

DES has a 56-bit effective key and exists for protocols that require it. The default S-box mode is
constant-time. `TINY_CRYPTO_DES_SBOX_MODE=fast` uses direct table lookups without cache-timing
protection and lookup-ready round keys. The fast schedule adds 32 bytes for DES or 96 bytes for
TDEA. Limit 3DES to compatibility code as well.
`TINY_CRYPTO_DES_REJECT_WEAK_KEYS=ON` rejects weak or semi-weak DES component keys and TDEA bundles
that collapse to single DES. It defaults off so published DES test vectors with such keys still run.

CFB64 processes whole 8-byte segments. A call may end with one short segment, which finishes the
message, and later CFB64 calls return `TC_ERROR` until a new IV is set. Split a stream at multiples
of 8 bytes to match a single call.

```c
#include <tiny_crypto/des.h>

int main(void)
{
    static const uint8_t key[TC_DES_KEYLEN_3KEY] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01,
        0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23
    };
    static const uint8_t iv[TC_DES_BLOCKLEN] = {0};
    uint8_t data[16] = "DES-CBC payload";
    struct TC_DES_ctx ctx;
    int failed;

    failed = TC_DES_init(&ctx, (TC_bytes){key, sizeof key}) != TC_OK ||
             TC_DES_set_iv(&ctx, (TC_bytes){iv, sizeof iv}) != TC_OK ||
             TC_DES_CTR_crypt(&ctx, (TC_buffer){data, sizeof data}) != TC_OK;
    TC_DES_ctx_clear(&ctx);
    return failed;
}
```

## DES message authentication

Enable `TINY_CRYPTO_ENABLE_DES=ON` and `TINY_CRYPTO_DES_ENABLE_ISO9797=ON` for ISO/IEC 9797-1 MAC
algorithms 1 and 3. Every resource profile leaves ISO 9797-1 off. When enabled, all
combinations are available by default. Use the `TINY_CRYPTO_DES_ISO9797_*_PADDINGS` options
to select the padding methods separately for generation and verification.

- `TC_DES_ISO9797_ALG1` accepts 16 or 24-byte TDEA keys.
- `TC_DES_ISO9797_ALG3`, the retail MAC, accepts exactly 16 bytes, K1 || K2, and finishes with
  D(K2) then E(K1).
- `TC_DES_ISO9797_ALG3_3KEY_EXTENSION` takes exactly 24 bytes and finishes with E(K3). This
  extension is outside ISO/IEC 9797-1.

ISO/IEC 9797-1:2011 clause 5 restricts single DES to Algorithms 3 and 4. Every build rejects a key
with K1 = K2 or K2 = K3, compared without parity bits, because such a key cancels a DES stage and
clause 7.4 requires independent keys. `TINY_CRYPTO_DES_REJECT_WEAK_KEYS=ON` also rejects weak and
semi-weak component keys.

Choose no padding for block-aligned, nonempty input, method 1 for zero padding of a partial block
(an empty message becomes one zero block), or method 2 for an `0x80` byte followed by zeroes. With
no padding or method 1, the protocol must fix or authenticate the message length.

`TC_DES_ISO9797_MAC` and `TC_DES_ISO9797_verify` use the full 8-byte MAC, and the `_short_tag` forms
take 4 to 7 leading bytes. Verification returns `TC_MISMATCH` for a different tag. For incremental
input, call `TC_DES_ISO9797_init`, `update` and `final` under the [failure
rules](#failure-state-and-wiping). Input and tag buffers that overlap the context return `TC_ERROR`
with the context unchanged, and init rejects an overlapping key with `TC_ERROR`.

```c
#include <tiny_crypto/des.h>

int main(void)
{
    const uint8_t key[16] = {
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10
    };
    const uint8_t message[] = "Now is the time for all ";
    uint8_t tag[TC_DES_BLOCKLEN];

    if (TC_DES_ISO9797_MAC(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2,
                           (TC_bytes){key, sizeof key},
                           (TC_bytes){message, sizeof message - 1},
                           (TC_buffer){tag, sizeof tag}) != TC_OK)
        return 1;

    /* Use tag with the message in the application protocol. */
    TC_secure_zero(tag, sizeof tag);
    return 0;
}
```

## Complete workflows

The [documentation index](../README.md#api-reference) lists the module and workflow guides. Run the
[documented test suites](testing.md) for the features your build enables.
