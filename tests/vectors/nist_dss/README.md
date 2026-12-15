# NIST DSS validation vectors

`tests/nist_dss.py` reads the NIST CAVP response files in this directory.
Each subdirectory holds the unmodified contents of one NIST archive from the
[digital-signature test-vector page](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/digital-signatures):

| Directory | Source archive | Archive SHA-256 |
| --- | --- | --- |
| `186-4ecdsa/` | `186-4ecdsatestvectors.zip` (ECDSA, FIPS 186-4) | `fe47cc92b4cee418236125c9ffbcd9bb01c8c34e74a4ba195d954bcb72824752` |
| `186-3rsa/` | `186-3rsatestvectors.zip` (RSA, FIPS 186-3) | `8405aeb3572a4f98ed4b1a3ccb3f2f49e725462dd28ec4759d6a15d88855d19c` |

`SHA256SUMS` lists the SHA-256 of every extracted file, and
`tests/test_vector_manifests.py` checks them. CTest reads these directories
by default. Set `TINY_CRYPTO_TEST_ECDSA_DSS_DIR` or
`TINY_CRYPTO_TEST_RSA_DSS_DIR` to use other copies. The runner counts
unsupported curve families separately.

The ECDSA readers exercise P-192, P-256, P-384 and P-521. The selected
records cover 48 public key checks, 40 key pairs, 180 signature generation
answers and 300 signature verification trials. The 180 generation answers
also run through signature verification. P-224 and the binary curves are
outside this selection.

RSA records use supported 1024, 2048, 3072 and 4096-bit moduli. CAVP encodes public exponents
with leading zero padding. The test adapter passes their minimal magnitude
to the public API. CAVP's `SaltVal = 00` denotes an empty PSS salt in its
3072-bit zero-salt groups. The CAVS 11.0 SigVer15 adapter restores leading
zeros to the 128-byte messages and modulus-width signatures. Both SigVer15
and SigVerPSS exercise 45 positive and 225 negative cases each.

RSA KeyGen's recorded seeds target the CAVP `ProvRP`, conditioned-prime and
probable-prime methods. The library's generator samples its own random
candidates, so these tests validate the recorded private keys through the
public API without seed-to-key replay. The standalone reader defaults to
two keys from each of the 14 groups in `KeyGen_186-3.rsp`:
one with CAVP's fixed public exponent and one with a varying exponent. It
reports the remaining 2,612 records as sampled out. `make test-full` validates
all 2,640 records across 128 disjoint CTest batches. The reader requires 2,639
successful validations and one `TC_RSA_INVALID` result. In zero-based record 462,
`q` is divisible by three. The adapter checks the modulus fingerprint and that
divisibility before expecting rejection.
Run `tests/nist_dss.py --rsa-dir tests/vectors/nist_dss/186-3rsa
--rsa-keygen-reader BUILD/test_rsa_keygen_reader --rsa-keygen-all`. It can take
hours because each key receives full primality and private-key validation.

The full count includes 400 complete keys from `KeyGen_186-3_TruncatedSHAs.rsp`
and 40 records from `KeyGen_RandomProbablyPrime3_3.rsp`. Key validation uses the
recorded factors and exponents independently of the hash used to generate them.
Those 40 records repeat five distinct keys. Each has a matching successful trial
in `KeyGen_186-3_RandomProbablyPrime3_3_KAT.txt`. The adapter checks all 186 trial
classifications and the candidate size bounds. The full suite also checks the
204 candidate primality decisions with the internal RSA primality reader.

The archives also contain files outside the implemented algorithms and hashes.
They remain vendored and covered by `SHA256SUMS`, but the runner does not execute:

- `*_TruncatedSHAs.*` signature tests, which require SHA-512/224 or SHA-512/256;
- RSA `SigGen931*` and `SigVer931*`, because ANSI X9.31 RSA signatures are not
  implemented;
- `Readme.txt` and `ReadmeRSA.txt`, which describe the archives rather than test
  cases.
