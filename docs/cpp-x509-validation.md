<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# X.509 validation in C++11

Include `<tiny_crypto/x509_validation.hpp>` and use `tiny_crypto::x509`.
Each operation follows its [native selector](configuration.md), [result and
work contract](api.md). Keep input bytes stable and writable regions disjoint.
Check each return value before using an output. A failed call can leave an
earlier report intact while changing scratch and consuming work.

## Validate an ordered path

This example validates a path of up to two certificates with a configured
store anchor. Enable `TC_ENABLE_X509_PATH` and supply a signature provider,
evaluation time, parsing and work bounds, and application policy in `options`.
Order the DER spans from the anchor's child to the target, excluding the anchor.
Allocate the arena once in caller-owned storage. The example consumes the
report locally so its borrowed key and policy spans cannot escape.

```cpp
#include <tiny_crypto/x509_validation.hpp>

namespace x509 = tiny_crypto::x509;

tiny_crypto::result check_path(const tiny_crypto::bytes* chain, size_t count,
                               const x509::store_anchor& anchor,
                               const x509::path_options& options,
                               x509::path_storage (&arena)[512],
                               size_t& work_used)
{
  const x509::path_capacity capacity{16, 16, 64, 8, 16, 16, 16, 16, 16, 2};
  x509::path_workspace scratch{};
  auto rc = x509::init_path_workspace(capacity, arena, scratch);
  if (rc != TC_OK)
    return rc;

  x509::path_report report{};
  rc = x509::validate_path(chain, count, anchor, options, scratch, report);
  if (rc == TC_X509_PATH_VALID)
    work_used = report.work_used;
  return rc;
}
```

For runtime sizing, use `path_workspace_size` and `path_workspace_alignment`.
Use the `store_anchor` overload to apply all configured controls. The
`trust_anchor` overload accepts a bare name and public key. The caller
establishes local trust in either case. Keep DER, the anchor, policy inputs
and workspace policy slots alive while consuming a [path report](x509-path.md).
Check revocation and application authorization separately.

## Signatures and names

`native_provider` borrows a named `native_workspace` descriptor and its
[crypto scratch](x509-crypto.md). Keep both alive and serialize calls sharing
the scratch. `verify_signature`, `verify_message` and `verify_digest` check a
certificate, ordered segments or a supplied digest under a key. `check_issuer`
also compares the issuer name. Signature success alone establishes neither
local trust nor revocation status.

For `name_equal`, `name_within`, `general_name_within`, `check_name_constraints`
and `check_certificate_names`, inspect the match or permission flag only
after `TC_OK`. An unsupported comparison leaves that flag unusable.

## Stores and discovery

Use `anchor_from_certificate` or initialize a `TrustAnchorReader` and call
`next` through `TC_TLV_END`. A failed initialization invalidates the cursor.
The reader retains a workspace descriptor and borrows its arrays through
the last read. Anchors borrow the original DER through their last use.

`array_source` borrows a named `store_array` descriptor. Keep its address,
record arrays, ordering and bytes fixed while published or held. Supply
encoded CRL signer certificates as discovery candidates, including a root
certificate when the resolver needs its certificate constraints.

1. Call `StoreSlot::prepare` on a free slot. Authorize and persist changes
   before `Store::publish`. A stale revision leaves the slot prepared for
   `discard` or a new publication decision.
1. Acquire a `StoreReader` with `Store::acquire`. An empty store returns
   `TC_TLV_END`. A successful reader pins its snapshot across replacements.
1. Pass `*reader.source()` to `build_path` while pinned. The returned path
   borrows search slots. Copy the span array and any needed policy spans
   before reusing the workspaces. Keep the backing bytes and reader alive.
1. Release the reader explicitly or let it leave scope after the last use.
   Serialize [store operations](x509-store.md), including reader destruction,
   with the application's lock. Keep every slot alive until the store and
   all readers have finished with it.

## Revocation evidence

`CrlPreparation` clears its job on destruction. Size state with
`crl_prepare_size` and `crl_prepare_alignment`. Use `prepare` for a stable
memory span, or `begin`, bounded `step` calls until complete, then `finish`
for a fixed byte source. Keep the source and scan scratch stable throughout
scanning. After completion, retain the job, state, metadata, targets,
issuer and serial bytes and matches until all records expire. Call `clear`
before reusing the job. `verify_prepared_crl` authenticates the retained
digest under the supplied key. See [CRL preparation](x509-crl.md).

`write_ocsp_request` accepts a CertID. `encode_ocsp_request` derives it
from the certificate and issuer. An empty output span queries the required
length with `TC_TLV_LIMIT`. `read_ocsp_response` checks framing and borrows
the input. For `verify_ocsp_response`, supply an issuer from the validated
path and check the returned status. Resolve the delegate's own revocation
status before accepting GOOD when a delegated responder lacks the nocheck
extension. See [OCSP](x509-ocsp.md).

Pass the validated chain outside search scratch to `check_revocation` with
the same anchor, evaluation time and pinned source. Use a separate signer
policy for CRL signers. **Require both `TC_OK` and
`report.status == TC_X509_REVOCATION_GOOD`** to establish good status.
An authenticated revocation also returns `TC_OK`. See
[path revocation](x509-revocation.md) for workspace sizing and freshness.
