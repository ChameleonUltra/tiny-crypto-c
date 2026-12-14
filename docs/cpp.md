<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Tiny-Crypto-C wrappers for C++11

Include `<tiny_crypto/tiny_crypto.hpp>` to use every wrapper enabled in your
[Tiny-Crypto-C build](building.md). The wrappers live in namespace `tiny_crypto`
and follow the [C API rules](api.md) for results, failures, wiping, input
stability and work budgets.

## Quick start

```cpp
#include <tiny_crypto/hash.hpp>

/* Check an HMAC-SHA-256 tag received with a message, then hash the message
 * for a log record. */
TC_status accept_message(tiny_crypto::bytes key, tiny_crypto::bytes message,
                         tiny_crypto::bytes received_tag,
                         uint8_t (&digest)[tiny_crypto::SHA256::digest_size])
{
  /* verify compares received_tag.length bytes in constant time. */
  TC_status status = tiny_crypto::HMAC_SHA256::verify(key, message, received_tag);
  if (status != TC_OK)
    return status; /* TC_MISMATCH for a wrong tag, TC_ERROR for bad arguments */

  tiny_crypto::SHA256 hash;
  status = hash.update(message);
  if (status == TC_OK)
    status = hash.finish(digest);
  return status; /* The destructor wipes the hash context on every path. */
}
```

The Arduino-style examples [`aes_ctr.cpp`](../examples/aes_ctr.cpp),
[`sha256.cpp`](../examples/sha256.cpp), [`des_ctr.cpp`](../examples/des_ctr.cpp) and
[`kbkdf.cpp`](../examples/kbkdf.cpp) build and run on the host as `test_example_*`.

## Header index

| Task                              | Headers in `tiny_crypto/`                                                                                                                                                                                                                                                                                                                                                                                                              |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Common types and configuration    | [common.hpp](../src/tiny_crypto/common.hpp), [tiny_crypto.hpp](../src/tiny_crypto/tiny_crypto.hpp)                                                                                                                                                                                                                                                                                                                                     |
| Ciphers and key wrapping          | [aes.hpp](../src/tiny_crypto/aes.hpp), [aes_dynamic.hpp](../src/tiny_crypto/aes_dynamic.hpp), [aes_kw.hpp](../src/tiny_crypto/aes_kw.hpp), [des.hpp](../src/tiny_crypto/des.hpp), [stream.hpp](../src/tiny_crypto/stream.hpp)                                                                                                                                                                                                          |
| Hashes, MACs and derivation       | [an10922.hpp](../src/tiny_crypto/an10922.hpp), [blake2.hpp](../src/tiny_crypto/blake2.hpp), [hash.hpp](../src/tiny_crypto/hash.hpp), [hkdf.hpp](../src/tiny_crypto/hkdf.hpp), [kdf.hpp](../src/tiny_crypto/kdf.hpp), [kmac.hpp](../src/tiny_crypto/kmac.hpp), [pbkdf2.hpp](../src/tiny_crypto/pbkdf2.hpp), [sskdf.hpp](../src/tiny_crypto/sskdf.hpp)                                                                                   |
| Random generation and public keys | [drbg.hpp](../src/tiny_crypto/drbg.hpp), [ec.hpp](../src/tiny_crypto/ec.hpp), [rsa.hpp](../src/tiny_crypto/rsa.hpp)                                                                                                                                                                                                                                                                                                                    |
| Formats and compression           | [aamva.hpp](../src/tiny_crypto/aamva.hpp), [crc.hpp](../src/tiny_crypto/crc.hpp), [der.hpp](../src/tiny_crypto/der.hpp), [fascn.hpp](../src/tiny_crypto/fascn.hpp), [gzip.hpp](../src/tiny_crypto/gzip.hpp), [lds.hpp](../src/tiny_crypto/lds.hpp), [tlv.hpp](../src/tiny_crypto/tlv.hpp)                                                                                                                                              |
| Certificates and signatures       | [cms.hpp](../src/tiny_crypto/cms.hpp), [eac_cvc.hpp](../src/tiny_crypto/eac_cvc.hpp), [x509.hpp](../src/tiny_crypto/x509.hpp), [x509_crl.hpp](../src/tiny_crypto/x509_crl.hpp), [x509_validation.hpp](../src/tiny_crypto/x509_validation.hpp)                                                                                                                                                                                          |
| APDU transport and proofs         | [apdu.hpp](../src/tiny_crypto/apdu.hpp), [key_challenge.hpp](../src/tiny_crypto/key_challenge.hpp)                                                                                                                                                                                                                                                                                                                                     |
| Card data and inventories         | [piv_card.hpp](../src/tiny_crypto/piv_card.hpp), [piv_card_check.hpp](../src/tiny_crypto/piv_card_check.hpp), [piv_catalog.hpp](../src/tiny_crypto/piv_catalog.hpp), [piv_command.hpp](../src/tiny_crypto/piv_command.hpp), [piv_key_proof.hpp](../src/tiny_crypto/piv_key_proof.hpp), [piv_objects.hpp](../src/tiny_crypto/piv_objects.hpp), [twic.hpp](../src/tiny_crypto/twic.hpp), [twic_ccl.hpp](../src/tiny_crypto/twic_ccl.hpp) |
| PIV sessions                      | [piv_sm.hpp](../src/tiny_crypto/piv_sm.hpp), [piv_sm_apdu.hpp](../src/tiny_crypto/piv_sm_apdu.hpp), [piv_vci.hpp](../src/tiny_crypto/piv_vci.hpp)                                                                                                                                                                                                                                                                                      |
| Secure channels                   | [osdp_sc.hpp](../src/tiny_crypto/osdp_sc.hpp), [scp.hpp](../src/tiny_crypto/scp.hpp), [scp03.hpp](../src/tiny_crypto/scp03.hpp), [scp11.hpp](../src/tiny_crypto/scp11.hpp), [scp11_certificates.hpp](../src/tiny_crypto/scp11_certificates.hpp), [scp_tdea.hpp](../src/tiny_crypto/scp_tdea.hpp)                                                                                                                                       |

## Conventions

- Calls are `noexcept` and require neither heap allocation nor the C++ standard library.
- Every call that returns a status, result enumerator, size or work value is `TC_CPP_NODISCARD`:
  `[[nodiscard]]` in C++17 and `warn_unused_result` on GCC and Clang in C++11. Keep
  `-Wunused-result` on, the GCC and Clang default, so a discarded verification or cipher result is
  reported.
- Results are the C [result types](api.md#result-model). `tiny_crypto::result` and
  `tiny_crypto::status` name the shared `TC_result` in the namespace.
- `tiny_crypto::bytes` is `TC_bytes` and `tiny_crypto::buffer` is `TC_buffer`. Keys, IVs, AAD,
  messages and received tags are `bytes`. Outputs are `buffer` spans or fixed-size C arrays whose
  size is part of the type. Array overloads deduce the span length or capacity.
- In-place block-mode calls (`encrypt_cbc`, `xcrypt_ctr` and the others), `AESDynamic` CBC and
  `GCM::encrypt_update` take a `buffer`. Give `encrypt_ecb` and `decrypt_ecb` a buffer or array of
  exactly one block. For a block in a larger array, pass a buffer covering that block.
- Length checks follow the C contracts. A wrong key or IV length, or a digest buffer whose
  capacity differs from the digest size, returns `TC_ERROR` before an output write.

`tiny_crypto::ct_equal(a, b)` compares two `bytes` spans. It returns `TC_OK` for equal contents and
lengths, `TC_MISMATCH` when the contents or lengths differ, and `TC_ERROR` for a span with NULL
data and a nonzero length. Lengths are public. Timing depends on the shorter length and is
independent of content.

## Object lifecycle

Cipher, hash, MAC, DRBG, GZIP, APDU, PIV SM and PIV link classes own their C state and clear it on
destruction. They delete their copy operations, so key material and generator state are never
duplicated. `DRBG`, `APDUChannel`, `PIVSM`, `PIVLink` and `PIVInventory` also delete their move
operations. `TLVReader` holds only a cursor over borrowed input, so a copy acts as a saved
position. `TLVStream` borrows exclusive frame storage and cannot be copied or moved.

Stateful classes use `init`, `update`, `finish` and `clear` where those stages apply. More specific
operations keep a descriptive verb, such as `encrypt_finish`, `decode`, `transceive` and
`unprotect`.

| Class            | Key                                                | finish                                                            |
| ---------------- | -------------------------------------------------- | ----------------------------------------------------------------- |
| `AES`            | `TC_AES_KEYLEN` bytes, optional 16-byte IV         | none                                                              |
| `GCM`            | `TC_AES_KEYLEN` bytes and an IV                    | `encrypt_finish` writes `tag_length()` bytes and consumes the key |
| `AESCMAC`        | `TC_AES_KEYLEN` bytes                              | writes a 16-byte tag and consumes the key                         |
| `AESDynamic`     | 16, 24 or 32 bytes                                 | none                                                              |
| `AESDynamicCMAC` | 16, 24 or 32 bytes                                 | writes a 16-byte tag and consumes the key                         |
| `DES`            | 8 bytes, or 16 or 24 with TDEA, optional 8-byte IV | none                                                              |
| `DESCMAC`        | 8, 16 or 24 bytes                                  | writes an 8-byte tag and consumes the key                         |
| `DESISO9797`     | 16 for ALG3, 24 for the three-key extension        | writes the 8-byte MAC and consumes the key                        |
| `HMAC_SHA*`      | any length                                         | writes `tag_size` bytes and consumes the key                      |
| `KMAC256`        | any length, optional customization                 | writes `out.capacity` bytes and consumes the key                  |
| `SHA*`, `MD5`    | none                                               | writes the digest and starts the next message                     |

A default-constructed object, a failed `init`, a completed finish and `clear` all leave a keyed
object unkeyed. Later update and finish calls return `TC_ERROR` until the next successful `init`.
`clear` wipes the key schedule early, for example after an abandoned message. A hash object starts
a message at construction, and `reset` discards a partial message. Compare a received tag with a
`*_verify` wrapper or `tiny_crypto::ct_equal`, which run in constant time.

The [cipher direction options](configuration.md#aes-and-destdea-cipher-directions) select
which block and feedback methods are available. `DES::encrypt_cbc_inverse` and
`DES::decrypt_cbc_inverse` swap the block primitive for protocols that require it.
`AESDynamic::verify_cmac` checks a full 16-byte tag using the object's loaded key.

### Ownership of other classes

- `DRBG` uninstantiates on destruction. `random_source()` returns a `TC_random_source` for the C
  APIs, and the `DRBG` must outlive it.
- `TLVReader::init` and `init_child` leave the reader unusable on failure. `next` on an unusable
  reader returns `TC_TLV_ARGUMENT`.
- `GZIPDecoder` owns reusable decoding scratch, leaves it uninitialized until the first decode and
  wipes it after each decode. Input and output stay caller-owned.
- `APDUChannel` owns a `TC_APDU_channel`. `init`, `restrict` and `transceive` forward to the
  bounded C channel, and `exchanges_left` reports the remaining budget. The destructor clears the
  channel and wipes the borrowed scratch, so the transport context and scratch must outlive it.
  Use `transceive_proprietary` for one command with the supplied proprietary class.
- For caller-driven transport, open the channel with `init_manual`. Declare `APDUExchange`
  after the channel and its buffers. Start with `begin` or `begin_proprietary`, send the
  returned command, fill its response buffer and call `resume` with the received length.
  Success with an empty command publishes the response. Keep the channel and buffers
  exclusive until completion. Aborting or destroying a pending exchange stops the channel
  and clears pending bytes.
- `PIVLink` forwards `init`, `select`, `get_data`, `verify_status` and `pin_verify` to the
  C functions. `status` and `info` report the link state, and `native`
  returns the `TC_PIV_link` for the C layers built on it. The destructor calls
  `TC_PIV_link_clear`, which wipes the borrowed command scratch, so the scratch and the transport
  context must outlive it.
- `piv_sm_key_request`, `piv_link_secure` and `piv_link_unsecure` in `piv_sm_apdu.hpp` take a
  `PIVLink` and a `PIVSM` by reference. A secured link borrows the session, the workspace and the
  secure messaging scratch. Declare the `PIVSM` before the `PIVLink`, so the link is destroyed
  first and clears the bound session while it exists. `PIVSM::native` returns the `TC_PIV_SM`.
  `piv_discovery_get` and `piv_vci_establish` in `piv_vci.hpp` take the `PIVLink` by reference
  under the same lifetime rule.
- `piv_catalog_count`, `piv_catalog_at` and `piv_catalog_find` in `piv_catalog.hpp` are available
  with the selected catalog tables. `PIVInventory` requires inventory support and wraps a
  `TC_PIV_inventory` over a caller object array. `read` takes the `PIVLink`, an optional plan,
  the pool and the work counter. `size` gives the entry count. `find` and `operator[]` return
  entries that borrow the pool. The destructor calls `TC_PIV_inventory_clear`, which wipes the
  pool bytes in use and the object array, so both must outlive the object.
- `piv_key_prove` in `piv_key_proof.hpp` takes the `PIVLink`, the request, a `TC_random_source` by
  value, and the workspace and work budget by reference. `piv_key_parameters_select` wraps the key
  policy. `twic_nexgen_key_prove` is available with `TC_ENABLE_TWIC_NEXGEN_KEY_PROOF` and takes a
  TWIC NEXGEN proof request.
- `piv_card_check` in `piv_card_check.hpp` takes the request, the workspace, the work counter and
  the report by reference. The report borrows the inventory pool and the workspace buffers.
  `piv_card_report_accepts` takes a requirement array, and `piv_card_prove_keys` takes the
  `PIVLink`.

`DRBG::fill` splits large buffers into requests of at most
`TC_DRBG_MAX_REQUEST_BYTES` bytes. Use `generate` for prediction resistance,
additional input or a detailed failure status.

For `runtime` and `runtime-words`, call `tiny_crypto::initialize_aes_sbox()`
once at startup before any thread or interrupt uses AES. Guard the call with
`#if TC_AES_SBOX_RUNTIME_TABLES` when supporting multiple builds.

`AESBlockKey` stores only the expanded key schedule. Its `encrypt` and `decrypt`
methods each accept one 16-byte array. Use authenticated encryption for messages.

## GCM streaming

`GCM` streams encryption only. Supply all AAD before the first `encrypt_update`, which encrypts
data in place. Give `encrypt_finish` at least `tag_length()` bytes of capacity. It writes exactly
`tag_length()` bytes, leaves spare capacity unchanged and consumes the key. Decrypt
with the one-shot `gcm_decrypt` or `gcm_decrypt_short_tag`, which verify the tag before releasing
any plaintext. A `GCM` object initialized with a short tag follows the `_short_tag` rules of
[tag lengths](api.md#tag-lengths).

## One-shot functions

For HMAC, choose one-shot generation for the static `mac` and `mac_short_tag`
methods, streaming generation for keyed objects, or verification for the static
`verify` and `verify_short_tag` methods. KMAC256 has its own one-shot, streaming,
and verification switches.

Hash, HMAC, MD5 and KMAC256 inputs are `bytes` spans. Fixed-length digests and full HMAC tags go to
digest-sized arrays. A one-shot HMAC writes `tag.capacity` bytes, from
`TC_HMAC_MIN_TAG_LEN_FOR(digest length)` to the digest length, and verification compares
`tag.length` bytes. KMAC256 writes `out.capacity` bytes, and that length is part of the MAC input.
The C call has the same shape:

```c
uint8_t tag[16];
TC_status status = TC_HMAC_SHA256_digest((TC_bytes){key, sizeof key},
                                         (TC_bytes){message, message_length},
                                         (TC_buffer){tag, sizeof tag});
if (status != TC_OK)
  return status; /* tag is unchanged */
```

The one-shot MAC wrappers `aes_cmac`, `des_cmac` and `des_iso9797_mac` each have `*_verify`,
`*_short_tag` and `*_verify_short_tag` forms. They take the key, message and tag as spans and
follow the [tag length](api.md#tag-lengths) rules of their C functions. The one-shot GCM, CCM, EAX,
EAX' and SIV wrappers take the key as `bytes` and accept the widths configured
for each operation. By default, GCM, CCM, EAX and EAX' use `TC_AES_KEYLEN`.
SIV takes two concatenated keys at the selected width.

The key wrap functions `aes_kw_wrap`, `aes_kw_unwrap`, `aes_kwp_wrap` and `aes_kwp_unwrap` take the
KEK, input and output as spans. `aes_kwp_unwrap` reports the key data length through a `size_t&`.
The KEK length follows the build policy that `TC_AES_KW_KEK_LENGTH_SUPPORTED` reports.

`apdu_command_size`, `apdu_command_encode`, `apdu_response_read` and `apdu_status_classify`
forward to the [APDU codec](apdu.md), with the C structures named `apdu_command` and
`apdu_response`. `piv_application_read` and `piv_status_classify` forward to the
[PIV card command](piv-card.md) functions.

The KDF wrappers `hkdf_sha*_extract`, `hkdf_sha*_expand` and `hkdf_sha*_derive`, the `sskdf_sha*`
functions and the KBKDF families take the same span arguments as their C functions. The EC and RSA
wrappers in `ec.hpp` and `rsa.hpp` take references in place of pointers and keep the C statuses,
execution descriptors and work rules. `ec.hpp` accepts both fixed-size arrays and `buffer` spans for
output keys, secrets and signatures.

A retail MAC check with the streaming `DESISO9797` class:

```cpp
#include <tiny_crypto/des.hpp>

/* Check a retail MAC (ISO/IEC 9797-1 algorithm 3) received with a message. */
bool retail_mac_valid(const uint8_t (&key)[16], tiny_crypto::bytes message,
                      const uint8_t (&received)[TC_DES_BLOCKLEN])
{
  tiny_crypto::DESISO9797 mac;
  uint8_t computed[TC_DES_BLOCKLEN];
  if (mac.init(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, key) != TC_OK ||
      mac.update(message) != TC_OK || mac.finish(computed) != TC_OK)
    return false; /* The destructor wipes the key schedule. */
  const bool valid = tiny_crypto::ct_equal({computed, sizeof computed},
                                           {received, sizeof received}) == TC_OK;
  TC_secure_zero(computed, sizeof computed);
  return valid;
}
```

For a single buffer, one call does the same and returns `TC_OK`, `TC_MISMATCH` or `TC_ERROR`:

```cpp
#include <tiny_crypto/des.hpp>

TC_status retail_mac_check(const uint8_t (&key)[16], tiny_crypto::bytes message,
                           const uint8_t (&received)[TC_DES_BLOCKLEN])
{
  return tiny_crypto::des_iso9797_verify(TC_DES_ISO9797_ALG3, TC_DES_ISO9797_PAD2, {key, 16},
                                         message, {received, 8});
}
```

For chained CMAC, call `AESCMAC::set_iv` or `DESCMAC::set_iv` after initialization
and before the first update. Derive the chaining value from trusted session state
and use separate keys for encryption and MACs. See [Chained CMAC](api.md).
Use `secure_zero` to wipe an explicit writable byte span. For OSDP,
`osdp_ciphertext_size` reports the padded capacity required by a session.

## Card data and checksums

`aamva::find_subfile(payload, "ID", subfile)` and
`aamva::find_field(subfile, "DAQ", field)` accept fixed-width character arrays
or string literals. Both output spans borrow the original payload. Keep it
unchanged while using them. Check for `TC_TLV_OK` before reading each result.
`TC_TLV_END` means the requested item is absent. [AAMVA payloads](twic-barcode.md)

`fascn::read(encoded, fields)` decodes a 25-byte [FASC-N](fascn.md) into
`fascn::fields`. Use `fascn::write(fields, output)` with a `buffer` or
`uint8_t[TC_FASCN_BYTES]`. The caller applies credential policy after decoding.

`an10922_diversify(algorithm, master_key, input, key)` writes a derived key to
a `buffer` or byte array disjoint from both inputs. Choose the algorithm explicitly.
AES-128 and two-key TDEA both use 16-byte keys. Clear the derived key when
finished. [AN10922](an10922.md)

`crc16_update(reg, data)` and `crc32_update(reg, data)` update the caller's
register by reference. Apply the [protocol-specific complement](crc.md)
only after the final chunk. Use a MAC when the message requires authentication.

Select the identifier policy explicitly. Use `piv::read_card_identifiers` for a
card profile or `twic::read_card_identifiers` for TWIC reader rules. Use the same
namespace for `read_authentication_identifiers` and `match_card_identifiers`.
The returned views borrow the original subjectAltName. Check both the status
and the match flag. `piv::identify_oid` takes the encoded OID contents and the
requested profile. Preserve those bytes when verifying signatures.

Use `piv_card_chuid_profile` for the selected application and card. Collect
revocation lookup targets with `piv_card_crl_targets`, which takes a fixed array
and reports the number of entries. Apply the validation policy separately.

Use `twic::uuid_read`, `twic::uuid_write` and `twic::uuid_match` for NEXGEN
identifiers. Check the status before using the match flag. For private objects,
read a `twic::privacy_key` with `twic::read_key` and check for `TC_TLV_OK`.
`twic::encrypt` needs room for padding. Pass exactly the resulting byte count
to `twic::decrypt`. Authenticate the recovered signed object before using it.
Clear the key and any writable copies with `TC_secure_zero` after use.

## SCP01, SCP02 and SCP03

Use the [TDEA session classes](cpp-scp-tdea.md) for SCP01 and SCP02 host and
card exchanges. For SCP03, choose a [session](scp.md#open-and-use-a-session)
or use the [individual primitives](cpp-scp03.md) if your application tracks
the transcript.

## SCP11 handshake

Include `<tiny_crypto/scp11.hpp>`. Size scratch with `scp11::handshake_scratch_size`.
Declare five disjoint, equal-width key buffers before `SCP11SessionKeys` and bind them
once with `init`. The guard wipes all five buffers at destruction. Its `get` method
borrows the descriptor for secure messaging. Check every return value before proceeding.

Use `scp11::encode_command` and `parse_command` for authentication commands.
`parse_response` borrows the public point and receipt. Keep the original wire bytes
stable. The codecs check framing. Validate the peer key and authorization separately.
The host calls `confirm` to verify the receipt. The card calls `reply` and verifies
possession on the first protected command. Use `message_capacity` on the initialized
session to size the output. Follow the [SCP11 policy requirements](scp.md) for SCP11c.

## SCP11 certificates and authorization rules

With SCP11 enabled, include `<tiny_crypto/scp11_certificates.hpp>`.
Use `tiny_crypto::scp11::read_implementation` for the option bytes in the protocol OID.
`read_certificate_store` reads the BF21 response data without the status word.
`read_certificate_chain` writes one borrowed `bytes` span per certificate in wire order,
with the leaf last. Pass a fixed-size array to infer capacity or supply a pointer and
capacity. Check the status before using the returned count.

`read_gp_certificate` preserves the original signed bytes. `read_authorizations` reads
the BF20 contents. For an X.509 certificate, pass the extension's OID, critical flag
and value to `read_x509_extension`. Keep encoded input alive and unchanged as long as
any parsed views remain in use. Authenticate the certificate chain and check policy
before using its keys or grants. See [Secure channels](scp.md).

Apply the relevant checks with `match_aid`, `check_privileges`, `check_memory` and
`check_store_data`. Pass zero for a zero-byte grant. Omit the argument if the
grant is absent. Each check covers only its specified rule.

## TWIC canceled card lists

Enable `TINY_CRYPTO_ENABLE_TWIC_CCL` and include `<tiny_crypto/twic_ccl.hpp>`.
The `tiny_crypto::twic_ccl` namespace follows the
[CCL operation selectors](twic-ccl.md). Use `read` for one row, `contains` for a complete
CSV file, or `Stream::init`, `update` and `finish` for a bounded import. The callback writes
to staging storage. Check the result of every call before publishing.

`Index::prepare` borrows the source context. `Index::from_memory` borrows both the named
`bytes` descriptor and its sorted packed keys. Keep them unchanged until the index is no
longer used and all derived slots are free. Authenticate the import and bind its publication
metadata before calling `Slot::prepare`. Pass the expected revision to `Store::publish`.
Use `Slot::discard` to abandon a prepared slot.

Serialize store and reader operations with the application lock. Declare the reader inside
the locked scope so its destructor releases the snapshot before unlocking. Keep slots alive
while current or held. This example checks the snapshot age before looking up an identifier.

```cpp
#include <tiny_crypto/twic_ccl.hpp>

namespace ccl = tiny_crypto::twic_ccl;

tiny_crypto::result lookup_locked(ccl::Store& store, const ccl::freshness_policy& policy,
                                  tiny_crypto::bytes fascn, size_t max_reads, int& listed)
{
  ccl::Reader reader;
  auto result = store.acquire(reader);
  if (result == TC_OK)
    result = ccl::check_freshness(*reader.publication(), policy);
  if (result == TC_OK)
    result = reader.contains(fascn, max_reads, listed);
  return result;
}
```

Use `listed` only on success. A retired reader returns `TC_RESULT_STALE` on lookup.
Release it before acquiring a fresh snapshot. A missing entry establishes absence from
that list only. Credential authentication and access decisions remain separate.

## TLV framing and DER values

Use `<tiny_crypto/tlv.hpp>` for [TLV framing](tlv.md). In `tiny_crypto::tlv`,
`read_header` reads just the tag and length, `read` returns one definite element
and `read_tree` checks the boundaries of its children. Each reads one prefix.
Check the consumed length when the protocol requires exactly one root. For example,
this function reads one complete DER sequence and returns its unparsed contents.

```cpp
#include <tiny_crypto/der.hpp>
#include <tiny_crypto/tlv.hpp>

tiny_crypto::result read_message(tiny_crypto::bytes input, tiny_crypto::bytes& contents)
{
  TC_TLV_frame frames[8];
  const TC_TLV_limits limits{4096, 4096, 128, 8};
  TC_TLV_element root{};
  const auto rc = tiny_crypto::tlv::read_tree(
      input, TC_TLV_DER, limits, tiny_crypto::tlv::make_frames(frames), root);
  if (rc != TC_TLV_OK)
    return rc;
  if (root.encoded.length != input.length)
    return TC_TLV_INVALID;
  return tiny_crypto::der::read_sequence(root.encoded, contents);
}
```

For definite-length output, pass the encoded tag and value length to
`tlv::encoded_size`, then call `tlv::encode` with a separate output buffer.
Select the same encoding profile for both calls.

Use `TLVReader` to iterate siblings, or `tlv::walk` to check all roots against one
shared depth and element budget. Reserve one frame per open constructed level.
For incremental input, call `TLVStream::init`, then `feed` for each chunk and
`finish` at the end. Both `TC_TLV_MORE` and `TC_TLV_OK` consume the whole chunk.
Keep frames exclusive through `finish`. A failed `init` invalidates the stream.
Visitors must never throw or reenter the parser. Stream event bytes are valid
only during the callback. Act on the events only after `finish` succeeds.

Use `<tiny_crypto/der.hpp>` for [typed DER values](der.md). The
`tiny_crypto::der` readers follow `TC_DER_OPERATIONS`. Supply the complete
encoding to `read_integer`, `read_oid` and the other readers. The `_contents`
forms take just the value octets of an implicitly tagged field. Keep input
stable while returned spans are in use. Failed reads preserve prior outputs.

`read_private_key_info` parses a PKCS #8 container. `read_rsa_private_key_info`
also reads the enclosed PKCS #1 components. Keep the encoded secret in
caller-owned storage and wipe it after releasing all views. Use
`check_rsa_signature` to check the requested scheme against the key's
algorithm restrictions. Validate key mathematics and application policy separately.

## X.509 certificate and CRL readers

Use `<tiny_crypto/x509.hpp>` for certificates, public keys, time, names and extensions.
Use `<tiny_crypto/x509_crl.hpp>` for certificate revocation lists (CRLs). Each reader
follows its C feature selector. Results in `tiny_crypto::x509` borrow the original DER.
Keep those bytes alive and unchanged. Parsing alone establishes neither signature
validity nor trust.

```cpp
#include <tiny_crypto/x509.hpp>

namespace x509 = tiny_crypto::x509;

tiny_crypto::result inspect(tiny_crypto::bytes der, x509::certificate& cert)
{
  TC_TLV_frame frames[16];
  tiny_crypto::bytes oids[32];
  const auto scratch = x509::make_workspace(frames, oids);
  const x509::limits bounds{der.length, der.length, 512, 16};
  return x509::read_certificate(der, bounds, scratch, cert);
}
```

Reserve one frame per constructed level and one OID slot per extension. The scratch
arrays may be reused after the call. On failure, check the result before using any
prior contents of `cert`. `valid_at` checks only the inclusive validity interval.

Initialize `ExtensionReader` with `cert.extensions` and the parsing limits. Call
`next` until `TC_TLV_END`. Pass each extension's `value` to its decoder, such as
`read_key_usage`. A failed `init` invalidates the cursor. Keep scratch arrays exclusive
to their reader while iterating. `PolicyReader` borrows one OID slot per policy.
`GeneralNameReader` and `GeneralSubtreeReader` borrow frames. Use `init_contents` for
GeneralNames without the outer sequence.

`read_crl`, `read_crl_extensions` and `index_crls` consume a caller-owned work budget.
Treat scratch and records as provisional on failure. Keep the encoded CRLs and record
array unchanged for the lifetime of a successful index. Inspect each record's extension
policy separately. See [CRL verification and resolution](x509-crl.md).

## Credential readers and validation

Use the [PIV object readers](cpp-piv-objects.md) to decode card data. The
[CMS and credential APIs](cpp-cms.md) authenticate signed content. Supply the
trust anchors, time and revocation policy for [X.509 validation](cpp-x509-validation.md).

For an LDS Security Object use `lds::read` for DER or `lds::read_content` for
a CMS OCTET STRING. Keep the input and join buffer stable while using any view.
`lds::find_hash` returns a borrowed digest. Check the status of `lds::check_hash`
before inspecting the match flag. Authenticate the signed container separately.

`eac::read` and `eac::read_public_key` return borrowed views. Use
`eac::Extensions::init` and `next` to visit extension templates.
`eac::check_encoding` checks parameter-dependent widths. Verify the issuer
signature, chain and validity dates separately.

`KeyChallenge` owns one proof workspace. Call `prepare` with a validated key,
a fresh random source and a work budget. Keep the key stable and use the returned
bytes before the next prepare, verification or clear. Pass the response and the
same key to `verify`. Destruction clears the workspace.

Include individual C headers for resource profiles, snapshots and streaming sources.

## Testing

The doctest suites in `tests/cpp` run as `test_cpp_*`. The build compiles
`tests/cpp/header_compile.cpp`, which instantiates every wrapper, as C++17 with warnings as errors.
`tests/cpp/copy_contract.cpp` asserts the copy and move rules of
[Object lifecycle](#object-lifecycle) in C++11. `test_cpp_nodiscard` checks that a discarded result
is diagnosed.

```sh
ctest --test-dir build -R '^test_cpp_' --output-on-failure
```
