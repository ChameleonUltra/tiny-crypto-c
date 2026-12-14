<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# X.509 CRL parsing

A certificate revocation list (CRL) identifies certificates by serial number within the
issuer's scope. Two issuers can assign the same number. Check which certificates a list covers
before searching it.

Include `<tiny_crypto/x509_crl.h>` and enable `TINY_CRYPTO_ENABLE_X509_CRL_READ`, DER and TLV.
`TC_X509_crl_read` checks one DER `CertificateList` and returns borrowed spans and update times.
Use `TINY_CRYPTO_ENABLE_X509_CRL_EXTENSIONS` for standalone extension decoding. For indexes and path
revocation checks, enable `TINY_CRYPTO_ENABLE_X509_REVOCATION`. Path revocation checks verify
signatures, assess signer trust and freshness, and select CRLs by scope and base/delta relationship.
[Path revocation checking](x509-revocation.md)

Pass the encoded CRL, parsing limits, one frame per nesting level, a work budget and a result.

```c
enum { CRL_MAX_BYTES = 65536, CRL_MAX_ELEMENTS = 8192,
       CRL_MAX_DEPTH = 32, CRL_WORK = 1000000 };
TC_TLV_frame frames[CRL_MAX_DEPTH];
const TC_TLV_limits limits = {
    CRL_MAX_BYTES, CRL_MAX_BYTES, CRL_MAX_ELEMENTS, CRL_MAX_DEPTH
};
size_t work = CRL_WORK;
TC_X509_crl crl;
TC_TLV_result result = TC_X509_crl_read(
    encoded, &limits, (TC_TLV_frames){frames, CRL_MAX_DEPTH}, &work, &crl);
if (result != TC_TLV_OK) {
    /* Handle malformed input, exhausted limits or invalid arguments. */
    return result;
}
```

`encoded` is a `TC_bytes` holding one complete CRL. Choose limits for your issuer's CRLs, and keep
the frame array outside a small task stack if needed.

The result keeps the original DER encodings.

- `encoded` and `tbs`: the complete CRL and the signed TBSCertList.
- `issuer`: the DER Name.
- `signature`: the signature bytes without BIT STRING framing.
- `revoked` and `extensions`: their SEQUENCE encodings, empty when absent.
- `version`: 1 or 2.
- `next_update`: valid only when `has_next_update` is set.

Keep the input unchanged while using the result. Reuse the frames after the call. A failed call
leaves the result untouched and may consume work. [Input stability and overlap](api.md#input-stability-and-overlap)

For Rust, select `x509-crl-read` in the application manifest. Pass `tlv::Limits`, caller-owned
`tlv::Frames` and a remaining work budget to `x509::read_revocation_list`. Its `RevocationList`
borrows the original signed bytes and other encoded fields and keeps the decoded update times.
[Rust application profiles](rust.md#select-an-application-profile)

## CRL extensions

`TC_X509_crl_extensions_read` decodes `crl.extensions` into a `TC_X509_crl_extensions` view, using a
`TC_X509_workspace`:

```c
enum { CRL_EXTENSION_CAPACITY = 16 };
TC_bytes extension_oids[CRL_EXTENSION_CAPACITY];
const TC_X509_workspace workspace = {
    {frames, CRL_MAX_DEPTH}, extension_oids, CRL_EXTENSION_CAPACITY
};
TC_X509_crl_extensions extensions;
result = TC_X509_crl_extensions_read(
    crl.extensions, &limits, &workspace, &work, &extensions);
if (result != TC_TLV_OK) {
    return result;
}
```

The OID array needs one slot per extension and detects duplicates. It is reusable after the call,
because returned spans borrow the CRL. An absent extension sequence gives an empty view.

- `present` and `critical`: `TC_X509_CRL_EXT_*` masks.
- `number` and `base_number`: DER INTEGER contents.
- `distribution`: the issuing distribution point, including reason and certificate-type limits.
- `freshest`: a CRLDistributionPoints sequence.
- `issuer_alt`: GeneralNames contents without the SEQUENCE wrapper.
- `unknown_critical_oid`: an unrecognized critical extension.

Revocation policy decides whether the decoded criticality and scope are acceptable.

Select `x509-crl-extensions` in Rust and call `x509::read_crl_extensions` with the encoded
Extensions SEQUENCE or `None` if it is absent. Use `x509::OidWorkspace` for duplicate detection
and `tlv::Frames` for nesting. You can reuse both after the call because the result borrows the
encoded bytes. Use `CrlExtensions::is_critical` to read a recognized extension's criticality.

## Indexing a collection

Enable `TINY_CRYPTO_ENABLE_X509_CRL_INDEX` with DER and TLV for standalone indexing. The path
revocation profile includes indexing. `TC_X509_crl_index_init` parses an array of DER spans into
caller-owned `TC_X509_crl_record` storage and returns a `TC_X509_crl_index`. Pass the parsing
workspace above and one work budget for the collection. Record capacity must cover every input
span, and parsing limits apply to each CRL.

```c
const TC_bytes inputs[] = {encoded};
TC_X509_crl_record records[1];
TC_X509_crl_index index;
work = CRL_WORK;
result = TC_X509_crl_index_init(inputs, 1, &limits, &workspace, &work,
                                records, 1, &index);
if (result != TC_TLV_OK) {
    return result;
}
```

The index borrows the record array, and each record borrows its CRL bytes. Keep both unchanged while
using the index. Frame and OID scratch are reusable after initialization. An empty collection
accepts NULL/0 input and record arrays.

A malformed CRL stops initialization and leaves the index result unchanged, with record storage
possibly partly written. Extension-policy failures stay in their records, so selection can try
alternatives later.

In Rust, select `x509-crl-index` and build `x509::crl_index::Index` over a caller-owned slice of
`RecordSlot`s. Call `push_der` with a `CertificateWorkspace` and a remaining work budget.
With CRL preparation enabled, use `push_prepared` to add an existing prepared record. The index
keeps insertion order and borrows the original DER and each prepared record's retained storage.
Reuse parse scratch after each insertion. A failed append leaves earlier records available.
Check signer authorization, signature, freshness, and scope before applying any record.

## Prepare a CRL held in memory

Enable `TINY_CRYPTO_ENABLE_X509_CRL_PREPARE_MEMORY` and call
`TC_X509_crl_prepare_memory` to scan one complete CertificateList for a batch of issuer and
serial pairs. It uses the same storage layout as file and flash preparation, with one total
work budget. Use `TINY_CRYPTO_X509_CRL_PREPARE_HASH_ALGORITHMS` to restrict the accepted
signature hash algorithms.

The record retains the encoded signature, signed digest, extension policy, and matches.
Keep state, metadata, targets and matches alive until the last record use. The input DER
and scan scratch can be reused immediately.

## Verify a prepared CRL signature

Enable `TINY_CRYPTO_ENABLE_X509_CRL_VERIFY_PREPARED` with memory-backed preparation
or path revocation. Call `TC_X509_crl_verify_prepared` from `<tiny_crypto/x509_crl_source.h>`
with the prepared record, the signer's public key, a provider with a `verify_digest`
callback, and the work budget. The callback receives the prepared digest, the resolved
signature algorithm, the encoded signature, and the key. Its inputs are borrowed until it
returns. Keep provider scratch separate from the prepared record's storage.

`TC_X509_SIGNATURE_VALID` confirms the signature under the supplied key. Check issuer
authorization, extension policy, freshness and certificate scope separately. A scan with
no match establishes only the absence of an entry in that CRL. Use the
[revocation resolver](x509-revocation.md) to account for scope, reason coverage, and
complete and delta CRLs across a path.

## File and flash sources

Include `<tiny_crypto/x509_crl_source.h>` for CRLs held outside RAM. A `TC_source` supplies a 64-bit
length and an exact read-at callback. The callback returns `TC_ERROR` for a short read or storage
failure, and preparation then returns `TC_TLV_IO`. Keep the source unchanged throughout preparation.

### Begin and step

`TC_X509_crl_prepare_begin` takes the source, the target serial/issuer pairs, limits and a
caller-owned workspace. `TC_X509_crl_prepare_size` and `TC_X509_crl_prepare_alignment` size its
state buffer, and `TC_X509_crl_storage` gives static storage the right alignment. The rest of the
workspace holds a read window, a metadata buffer, entry scratch, retained issuer storage,
parser/name scratch and one match slot per target.

Call `TC_X509_crl_prepare_step` until `complete` is set, refilling its per-call work budget before
each call. Read-byte and callback limits apply to the whole job. `max_entries` bounds entries
scanned per call and `max_bytes` bounds TBSCertList bytes hashed around them. Metadata and entry
limits are independent of the CRL size.

Preparation hashes the TBSCertList during the entry scan. Each entry is hashed from the bytes its
parser reads. The remaining bytes are read once, hashed and compared with the metadata and
crlExtensions copied by begin, or with the DER headers begin located. A source that returns
different bytes on a later read yields `TC_TLV_INVALID` or a digest that fails signature
verification.

A CRL whose extensions fail policy, such as an unknown critical extension, still prepares. Its
record keeps `TC_TLV_INVALID` or `TC_TLV_UNSUPPORTED` in `policy`, its entries stay unscanned and
every target is unmatched. The resolver skips that record, as it does for the same CRL from
`TC_X509_crl_index_init` (RFC 5280 section 5.2).

### Finish

`TC_X509_crl_prepare_finish` fills a `TC_X509_crl_record` for an index. Its digest and matches stay
in job storage. Include targets for every path member and candidate CRL signer whose revocation may
be checked. A target missing from the batch produces `TC_TLV_UNSUPPORTED`. Equal-number delta CRLs
with different retained hash algorithms produce `TC_TLV_UNSUPPORTED` when their signed contents
must be compared.

The certificate source must include the CRL signer certificates, including a root that signs a
CRL. Trust anchors supply trusted names and keys, and signer certificates supply the extensions used
in signer selection.

Keep job state, metadata, targets and matches unchanged until the last record use. Read-window,
entry, issuer and parser scratch are reusable after preparation. The record holds its evidence in
RAM, so the source can be released. Call `TC_X509_crl_prepare_clear` after releasing every borrowed
record. A preparation failure leaves scratch provisional and requires a new job.
