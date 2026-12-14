<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# DoD-approved external PKI chains

The [Cyber Exchange catalog](https://www.cyber.mil/pki-pke/interoperability/dod-approved-external-pkis)
lists the [v12.0 archive](https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/zip/unclass-dod_approved_external_pkis_trust_chains.zip)
and [master document](https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/pdf/unclass-dod_approved_external_pkis_master_document.pdf).
Use the current master document to select the partner, assurance level and permitted paths.

The snapshot retrieved on 2026-12-13 preserves the original ZIP. The local SHA256SUMS
pins its bytes. The 135 certificate files contain 129 distinct certificates across 21
directories at the first level below the archive root. Nine distinct certificates had
expired by the snapshot date.

From a configured checkout, install the archive as a separate data component.

```sh
cmake --install build --component dod --prefix "$PWD/stage"
(cd stage/share/tiny-crypto-c/dod && shasum -a 256 -c SHA256SUMS)
```

Select anchors independently for each relying party. Preserve the distinction between
self-signed roots, cross-certificates and issuing CAs. Verify time, policy and revocation
for the intended path. Keep this collection separate from Federal Common Policy and CITE.

The strict X.509 reader rejects the self-signed DoD Root CA 4 in this archive. Both ECDSA
signature identifiers include NULL parameters. [RFC 5758 §3.2](https://www.rfc-editor.org/rfc/rfc5758#section-3.2)
requires the parameters to be absent. The offline test pins this certificate by its DER
digest and checks all 135 records in memory.
