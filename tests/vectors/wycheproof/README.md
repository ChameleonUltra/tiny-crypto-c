<!--
SPDX-FileCopyrightText: Mistial Dev
SPDX-License-Identifier: GPL-2.0-or-later
-->

# Wycheproof test vectors

Source: [C2SP/wycheproof](https://github.com/C2SP/wycheproof) at commit
`3fa63dd0344abb611f1fb1d77e119938603ea230`, licensed under Apache-2.0
(`LICENSE`). The files were taken from the GitHub source archive for that
commit, whose SHA-256 was
`5dc00fae83575135c3147bfd4a04ee8889b1f0482ac6ca21aa486a8abccf2260`.

The retained subset has 179 vector documents used by the test adapters and the
17 JSON schemas they reference. It also keeps the upstream `LICENSE` and README
as `UPSTREAM_README.md`. Unsupported algorithm documents, upstream tools,
generators and CI files are omitted. Every retained upstream file is unmodified,
and `SHA256SUMS` lists its digest.

`tests/wycheproof.py` selects the documents for the enabled algorithms and
feeds them to the C readers. It covers ECDH, ECDSA, RSA PKCS #1 v1.5 and PSS
signatures, RSA signature generation, OAEP, primality, AES-GCM/CCM/GMAC/EAX
and SIV, AES-CMAC, AES-KW/KWP, HMAC and KMAC256. The runner reports per-document verdict
counts and the out-of-scope parameters it skips.

`tests/test_vector_manifests.py` checks the digests in `SHA256SUMS`.

The ECDH readers cover the raw SEC 1 and DER SubjectPublicKeyInfo documents
for P-256, P-384 and P-521, plus DER for Brainpool P256r1, P384r1 and P512r1.
The C and Rust tests use [one fixture list](../../ec/wycheproof_ecdh.json).
Each row specifies the curve, coordinate bytes, peer encoding and counts of
valid, invalid and acceptable cases. Strict named curves, uncompressed points
and DER require rejection of the optional encodings marked acceptable.
