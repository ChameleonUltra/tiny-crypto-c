<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# SC QTL 3.1 test cards

[cards.tsv](cards.tsv) indexes the eight PR and 24 TC cards. The captures include
APDU transcripts, test credentials, encrypted test biometrics, trust anchors, CRLs
and a separate PR-01 continuation diagnostic. Some records deliberately exercise
invalid signatures, expired certificates or inconsistent identities.

The TWIC SC QTL PMO confirmed publication of test-card vectors for open-source
and standards work. Keep the roots and privacy keys in test environments.
The [dated CCL and VCCL sources](captures/revocation-2026-12-08/sources.txt)
identify the production snapshots used for regression tests.

Run `python3 tests/test_twic_scqtl.py --check` from the repository root to verify
the complete capture inventory. See [offline replay](../../../../docs/twic-replay.md)
for the installed-library checks and caller-selected PMO scenarios.

The original publication was `mistial-dev/twic-test-vectors` commit
`6f38a69f66eda37db63722fa2c7a8210034a7f40`. Its
[reference observations](results/tiny-crypto-c-e4b932da.json) used library revision
`e4b932da` and the host clock for certificate checks. Current replay expectations
come from the offline tests and the [TSA reader procedures](https://www.tsa.gov/sites/default/files/3-twic-reader-test-procedures-for-twic-cards-v4.pdf).

The upstream manifests retain their original contents with a `.upstream` suffix.
The three synthetic CCL CSVs use CRLF to match their published checksums. The local
`pmo` directory holds the synthetic TC-23 list. Regenerate the repository manifest with
`python3 tools/update_vector_manifests.py twic/scqtl` after an intentional fixture update.
