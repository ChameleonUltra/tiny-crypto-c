<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# WidePoint ORC PIV-I

Install this optional [WidePoint PIV-I](https://orc.widepoint.com/certificates-and-credentials/piv-i/)
collection from a configured checkout.

```sh
cmake --install build --component widepoint --prefix "$PWD/stage"
cd stage/share/tiny-crypto-c/widepoint
shasum -a 256 -c SHA256SUMS
shasum -a 256 anchors/fcpcag2.crt
```

Use only `anchors/fcpcag2.crt` as the trust anchor. Verify its SHA-256 fingerprint against
the [federal trust guide](https://www.idmanagement.gov/implement/trust-fcpca/).

`5f9aecc24616b2191372600dd80f6dd320c8ca5a0ceb7f09c985ebf0696934fc`

Load the seven DER files listed in `SHA256SUMS` as path candidates. The path runs from
Federal Common Policy CA G2 through Federal Bridge CA G5 and WidePoint NFI Root 2 to the
selected issuer. The [issuer collection](https://crl-server.orc.com/caCerts/caCertsIssuedByWIDEPOINTNFIROOT2.p7c)
contains two ORC NFI 4 certificates, NFI CA 5, NFI CA 6 and Senate PIV-I CA G6.
Apply the required certificate policies, validation time and current revocation evidence.

The [WidePoint cross-certificates](https://crl-server.orc.com/caCerts/WIDEPOINTNFIROOT2.p7c)
share a subject. Select the G5 certificate by its pinned digest. The
[G4 revocation list](https://repo.fpki.gov/bridge/fbcag4.crl) records serial
`5DD74C0EEEFC696FD9A19AFA8749FF8D` as superseded on 2026-12-02. The
[standalone download](https://crl-server.orc.com/caCerts/WIDEPOINTNFIROOT2.cer) contains that
revoked certificate. All seven selected certificates match the
[federal G2 bundle](../fpki/README.md) byte for byte as of 2026-12-13.
