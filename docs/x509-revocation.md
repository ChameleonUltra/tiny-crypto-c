<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# X.509 path revocation

Keep the certificate chain that passed path validation. Check the revocation evidence against
that same chain at the same evaluation time. A missing or stale response can leave the status
of a required certificate unresolved.

Include `<tiny_crypto/x509_revocation.h>`. For a CRL-only build, enable
`TINY_CRYPTO_ENABLE_X509_CRL_RESOLVE`, `TINY_CRYPTO_ENABLE_X509_CRL_INDEX`,
`TINY_CRYPTO_ENABLE_X509_PATH_DISCOVER`, DER and TLV. The broader
`TINY_CRYPTO_ENABLE_X509_REVOCATION` profile also provides this API.
`TC_X509_path_check_revocation` checks CRLs and optional OCSP responses for a validated certificate
path. The caller validates the path and retrieves certificates, CRLs and OCSP responses. One
argument check and one storage preflight cover every path member and dependency node. CMS
validation uses the same operation through an adapter for embedded certificate collections.

Validate or [discover](x509-store.md#build-a-path) the path first. Keep its anchor, validation time
and trust-store snapshot fixed for the revocation check. Pass the certificates anchor-issued first
and target last, without the anchor certificate. Copy the path-span array out of search scratch
before reusing that workspace.

## Configuration

Build a [CRL index](x509-crl.md#indexing-a-collection) and set `TC_X509_revocation_options`:

- `index`: the parsed CRL collection, unchanged throughout the call.
- `source`: the held source with CRL signer certificates, intermediates and anchors.
- `anchor_index`: the source anchor that validated the path. The anchor key signs CRLs only when its
  record carries `TC_X509_ANCHOR_USAGE_CRL_SIGN` (RFC 5280 section 6.3.3 (f), RFC 10007 section 4).
  A source certificate with the anchor's name and complete SubjectPublicKeyInfo signs as the anchor
  key.
- `signer_policy`: path options for CRL signers, with `at` equal to `time.at`. Omit holder-specific
  EKU and key-usage requirements. cRLSign is added internally, and version 3 CRL signers must carry
  keyUsage with cRLSign set. Its clock skew applies to the signer certificates.
- `max_candidate_bytes`: total encoded bytes of the candidate collection.
- `time`: the evaluation time and freshness limits, described below.
- `ocsp`: optional OCSP responses, one per path member.

`delta_policy` selects complete CRLs only, deltas when available, or required deltas.
`order_policy` normally orders CRLs by CRL number. `TC_X509_CRL_ORDER_THIS_UPDATE` enables time
ordering for CRLs without a number. It is an explicit choice, and delta pairing still requires
numbers.

## Freshness

`TC_X509_revocation_time` holds `at`, `clock_skew_seconds` and `max_age_seconds`. CRLs and OCSP
responses share one rule. Evidence is current when:

- thisUpdate is at most `at + clock_skew_seconds`,
- a present nextUpdate is later than `at - clock_skew_seconds`, and
- with a nonzero `max_age_seconds`, thisUpdate is at most `max_age_seconds` before
  `at - clock_skew_seconds`.

A CRL without nextUpdate is never current (RFC 5280 section 6.3.3). An OCSP response without
nextUpdate is current only under a nonzero `max_age_seconds`. An OCSP producedAt must also be at
most `at + clock_skew_seconds`.

## OCSP evidence

Set `ocsp.responses` to one DER OCSPResponse span per path member in chain order, and `ocsp.count`
to the path length. An empty span means no response for that member. `max_responses` and
`max_certificates` bound each response as in `TC_X509_ocsp_verify_request`. Leave `ocsp` zeroed for
CRLs only. To use responses, enable `TINY_CRYPTO_ENABLE_X509_OCSP_VERIFY` or
`TINY_CRYPTO_ENABLE_X509_OCSP`.
[X.509 OCSP](x509-ocsp.md) covers single-response verification and responder authorization.

Each response is verified as by `TC_X509_ocsp_response_verify` against the member's issuer: the
selected anchor for the first member and the previous member otherwise. The composed check verifies
responses without a nonce. Delegate candidates come from the response's certs, then from `source`.
Each delegate is validated as the last certificate of the path above its issuer, under the selected
anchor's path controls (RFC 5937 section 3.1). That delegate path uses `search.path` as scratch, and
a search capacity below the member's index plus one returns `TC_TLV_LIMIT`.

| OCSP outcome for a member                                       | Effect                                                          |
| --------------------------------------------------------------- | --------------------------------------------------------------- |
| Accepted REVOKED                                                | The member is revoked.                                          |
| Accepted GOOD                                                   | CRLs are still consulted, and a CRL listing the member wins.    |
| GOOD from a delegate without `id-pkix-ocsp-nocheck`             | Accepted only when the CRL index proves the delegate unrevoked. |
| REVOKED from a delegate without nocheck                         | Accepted unless the CRL index shows the delegate revoked.       |
| Missing, malformed, unauthorized, stale, UNKNOWN or unavailable | Falls back to CRLs.                                             |
| Delegate without nocheck and without CRL proof                  | Falls back to CRLs.                                             |

The nocheck rule follows RFC 6960 section 4.2.2.2.1, and a checked delegate takes one dependency
node. Exhausted limits and argument errors stop the call. Responses must stay unchanged during the
call and lie outside every workspace array.

## Workspace

`TC_X509_revocation_workspace` borrows validation and search workspaces and adds:

- `states`: one byte per indexed CRL.
- `scopes`: one slot per indexed CRL, each carrying three `size_t` links.
- Nodes: one per distinct path certificate and signer dependency visited, each carrying two
  `size_t` lookup links.
- `signer_path`: `search.capacity` spans.
- `signer_policies`: `validation.policy_capacity` spans.

The signer arrays borrow views into the fixed source snapshot. OCSP verification uses the
validation workspace. Insufficient storage or work returns `TC_TLV_LIMIT`.

The resolver first checks the certificate's distribution points. If reason coverage is still
incomplete, RFC 5280 section 6.3.3 allows other CRLs from the certificate issuer. This pass
uses the issuer DN and issuer alternative names for the distribution point name. Issuing
distribution point and reason constraints still apply.

For each target, the resolver reuses scope groups across distribution point scans. It keeps the
last validated signer path and its per-CRL signature results for repeat checks against that signer.
Path members share verified dependencies within the call. Each call starts with an empty trust
cache.

An authenticated CRL can establish its signer's revocation status when the CRL is in scope
for the signer's certificate and the evidence covers all revocation reasons. The resolver
validates the signer's path and checks the CRL for the signer before
using it for another certificate.
Every non-anchor ancestor still requires revocation evidence. This handles NIST PKITS 4.14.30.

## Results

`TC_TLV_OK` means a decision is in `result.status`:

- `TC_X509_REVOCATION_GOOD`: every path member has complete reason coverage. `certificate_index` is
  `SIZE_MAX` and `evidence` is zero.
- `TC_X509_REVOCATION_REVOKED`: `certificate_index` identifies the member and `evidence` holds the
  reason and date. Read the invalidity date only when `has_invalidity_date` is set. For OCSP
  evidence, the date is the revocationTime and the reason is the CRLReason, or unspecified (0) when
  the response has none.

Other return codes leave the result unchanged. Work, cache arrays and node storage are provisional.

- `TC_TLV_UNSUPPORTED`: an unresolved signer dependency cycle, a member with no accepted OCSP
  response and no CRL evidence, or an unsettled member with an unsupported candidate CRL, such as
  one with an unknown critical extension.
- `TC_TLV_INVALID`: a member has no accepted OCSP response and all its candidate CRLs failed as
  invalid data. Causes include a failed CRL signature, no signer candidate with a valid path to the
  anchor, a revoked CRL signer, conflicting CRLs in one scope and malformed CRL entries.
- `TC_TLV_ARGUMENT`: an invalid `time.at`, a `time.at` that differs from `signer_policy->at`, an
  `ocsp.count` other than zero or the path length, or OCSP responses with a zero
  `ocsp.max_responses`.
- `TC_TLV_LIMIT`: storage or work ran out.

Inputs, options, source records and workspace metadata stay stable for the whole call. The CMS and
credential validators map these outcomes onto the
[revocation evidence policy](validation.md#revocation-evidence-policy).

## Rust certificate sources

Enable `x509-trust-validate`, `x509-crl-resolve`, and `x509-crl-index`. Add
`x509-path-discover-source` for callback-backed records or `x509-path-discover`
for arrays. Select both to offer both constructors.
Implement `x509::path::CertificateSource` and pass a shared reference to
`x509::trust::Context::from_source` with your CRL index and trust policy. The same
source supplies external candidates and anchors for certificate, CMS signer, and
CRL signer paths. For arrays of certificate and anchor records, use `Context::new`.

Keep candidate and anchor ordering and their borrowed bytes stable through the
trust operation and while using a borrowed result. CRL resolution checks the
selected anchor again. A changed anchor or record count returns `Error::Invalid`.
A source read failure returns `Error::Io`, even when CRL evidence is optional.

## Example

[examples/x509_revocation.c](../examples/x509_revocation.c) builds the typed workspaces from
[caller-owned storage](../examples/x509_revocation.h) for four indexed CRLs and eight dependency
nodes. `test_cms_revocation` runs it with unrevoked and revoked issuer paths.

After configuring `options` and preserving `held_path`:

```c
TC_X509_revocation_report result;
TC_TLV_result status = example_check_path_revocation(
    held_path, path_count, &options, &work, storage, &result);
int accepted = status == TC_TLV_OK && result.status == TC_X509_REVOCATION_GOOD;
```

Keep the workspace outside a small task stack and serialize calls that share it. The result copies
dates and status. The path, source and CRL index keep their own buffer lifetimes.

## Rust

Select `x509-crl-resolve` and `x509-crl-index` with the discovery selector for
your certificate source. Supply verification callbacks for the algorithms you accept.
To use the native verifier, select `x509-signature-native-message` and the
key and hash selectors it needs. For prepared CRLs, also select
`x509-crl-prepare-sha*` for the accepted hashes and `x509-signature-native-digest`.

1. Use `x509::revocation::discover` with a `CandidateSource` array, or
   `discover_from_source` with a `CertificateSource` implementation. Include
   the path and CRL signer candidates. Provide one `CertificateDer` slot per path
   member, excluding the anchor. The returned `HeldPath` borrows the slots and
   source bytes and preserves the selected anchor and time. You can reuse the
   validation and search workspaces immediately.
1. Build an `x509::crl_index::Index`. Set the `revocation::Options` for CRL
   freshness, delta behavior and signer validation. Use the held path's time
   in the signer policy, and leave holder-specific purpose checks out of it.
1. Call `HeldPath::check_crls` with a signature budget and `revocation::Scratch`.
   The scratch bundle borrows the validation and search workspaces and a
   `revocation::Workspace<CRLS, NODES, DEPTH, POLICIES>`. Size those four
   counts for the CRL index, path and signer dependency nodes,
   search depth, and validation policy capacity. The verifier handles
   `x509::SignatureInput::Message` for DER certificates and CRLs, and
   `SignatureInput::Digest` for prepared CRLs.

`Decision::Good` confirms coverage for the entire path. `Decision::Revoked`
identifies the member by its zero-based position, counting from the
anchor-issued member. `Error::Unsupported` includes missing coverage.
See the
[PKITS integration test](../bindings/rust/safe/tests/x509_crl_resolve.rs)
for native verification with DER and prepared CRLs.

### Use OCSP responses on a held path

Add `x509-revocation-ocsp` and `x509-ocsp-verify`. Build one
`revocation::OcspResponse` slot for each certificate in
`HeldPath::certificates` in the same order. Use an empty response for a member
with CRL evidence alone. Set the response and responder-certificate limits in
`revocation::OcspEvidence`, and call `HeldPath::check_revocation_with_ocsp`
with the existing scratch and work budget. Include OCSP delegates without
`nocheck` and their signer dependencies in the workspace's node capacity.

Use complete nonce-free response DER from your application. The resolver
checks CertID, freshness and responder authorization against the retained
issuer path. A GOOD response from a delegate without `nocheck` requires
current CRL evidence for the delegate. Revocation from either source
takes precedence. Unusable OCSP evidence falls back to CRLs. The returned
decision covers every path member.

See the [SD 33 and ICAM replays](../bindings/rust/safe/tests/x509_revocation_ocsp.rs).

### Authenticate a certificate

Select `x509-trust-validate` alongside the CRL resolution selectors.
`x509::trust::Context` borrows the certificate source and CRL index and holds
separate certificate and CRL signer policies at one evaluation time.
`Context::authenticate` discovers the target path and checks revocation
under a single caller budget. The returned certificate DER and public key
borrow the input. The validation, search, path and revocation scratch can
be reused on return.

`EvidencePolicy::Required` returns `Outcome::Rejected(Rejection::MissingEvidence { .. })`
when a valid path lacks current applicable evidence. Choose `WhenAvailable` to accept
that case with `Evidence::Missing`. Both policies reject a revoked member with
`Rejection::Revoked`. The member index counts from the anchor-issued certificate.
Call `Outcome::into_result` to carry the rejection through a workflow with `?`.
The [PKITS test](../bindings/rust/safe/tests/x509_trust.rs) exercises both
policies with real certificates and CRLs.

With `x509-revocation-ocsp` and `x509-ocsp-verify` selected, use
`Context::authenticate_with_leaf_ocsp` to supply a nonce-free DER response
for the target. Size `LeafOcspEvidence::slots` like `Scratch::held_path` for
one descriptor per path member excluding the anchor. The call overwrites
that prefix of the descriptor slice. Other path members use CRLs. An
unusable leaf response leaves the target to the CRL check, and the context's
evidence policy handles any gaps. The [OCSP notes above](#use-ocsp-responses-on-a-held-path)
describe responder limits and revocation precedence.
