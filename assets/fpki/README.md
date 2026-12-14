<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Federal Common Policy CA G2 trust data

The application chooses its trust store. Use this snapshot for Federal Common Policy G2
paths. Keep CITE and other test hierarchies in separate stores.

| File                                                                                                                                                    | Role                                                                                        |
| ------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| [fcpcag2.crt](https://repo.fpki.gov/fcpca/fcpcag2.crt)                                                                                                  | DER root certificate. Verify its fingerprint before selecting it as the trust anchor.       |
| [caCertsIssuedByfcpcag2.p7c](https://repo.fpki.gov/fcpca/caCertsIssuedByfcpcag2.p7c)                                                                    | Binary PKCS #7 bundle of 14 directly issued CA certificates for building paths to G2.       |
| [CACertificatesValidatingToFederalCommonPolicyG2.p7b](https://www.idmanagement.gov/implement/tools/CACertificatesValidatingToFederalCommonPolicyG2.p7b) | PEM PKCS #7 bundle of 139 distinct CA certificates, including G2 and all 14 direct issuers. |

The [federal trust guide](https://www.idmanagement.gov/implement/trust-fcpca/) publishes this
SHA-256 fingerprint for G2:

`5f9aecc24616b2191372600dd80f6dd320c8ca5a0ceb7f09c985ebf0696934fc`

The two [federal repository bundles](https://www.idmanagement.gov/fpki/notifications/) were
retrieved on 2026-12-13. The P7B was last modified on 2026-12-08 and the P7C on 2026-11-30.
SHA256SUMS pins the exact files. The P7C uses BER certificate-set ordering. Preserve the
original certificate bytes when reading the collection.

## Install the optional data component

From a configured checkout run:

```sh
cmake --install build --component fpki --prefix "$PWD/stage"
(cd stage/share/tiny-crypto-c/fpki && shasum -a 256 -c SHA256SUMS)
```

The component copies data files only. Load G2 as an anchor after verifying the fingerprint.
Load the directly issued certificates or the wider collection as intermediate candidates.
Remove the root from the candidate set and deduplicate by DER digest when combining inputs.
Anchoring an intermediate directly would shorten the validation path and change which
constraints apply. Validate paths, policy, usage, time and revocation for each relying party.
Refresh the snapshots against the publication sources before deployment.
