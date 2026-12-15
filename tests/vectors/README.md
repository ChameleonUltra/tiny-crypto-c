# Vendored test vectors

See [test counts by suite and algorithm](../../docs/verification.md#test-counts) for the records each runner checks.

These files are test inputs. They are excluded from the installed library and
from source archives. Each directory's README records the source, version,
license and retained scope, and its `SHA256SUMS` lists every file's digest.
`tests/test_vector_manifests.py` checks the manifests.

| Directory | Contents |
| --- | --- |
| `aes/acvp_ctr/` | NIST ACVP AES-CTR-1.0 128/192/256-bit prompt and expected results |
| `aes/cavp/` | NIST CAVP AES ECB, CBC, OFB, GCM and CCM response files |
| `aes/cmac/` | NIST CAVP AES CMAC response files |
| `aes/eax/` | EAX paper vectors and EAX' worked examples |
| `aes/kw/` | NIST CAVP KWVS AES KW and KWP files |
| `blake2/` | Official BLAKE2b and BLAKE2s keyed known answers |
| `des/` | NIST CAVP TDES KAT, MMT, MCT and CMAC files, and generated edge cases |
| `drbg/` | NIST CAVP SP 800-90A Hash_DRBG, HMAC_DRBG and CTR_DRBG answers |
| `ec/rfc6979/` | IETF RFC 6979 Appendix A deterministic ECDSA vectors |
| `hash/` | NIST CAVP SHA and HMAC response files |
| `kda/` | NIST KAS 2014 single-step KDF answers |
| `kdf/acvp_hkdf/` | NIST ACVP HKDF revisions 1 and 2 |
| `kdf/acvp_pbkdf/` | NIST ACVP PBKDF 1.0 SHA2-224 functional tests |
| `kdf/cavp/` | NIST CAVP SP 800-108 KBKDF response files |
| `kmac/` | NIST ACVP and OpenSSL KMAC256 answers |
| `nist_dss/` | NIST CAVP FIPS 186-3 RSA and FIPS 186-4 ECDSA files |
| `nist_ecccdh/` | NIST CAVP ECC CDH primitive vectors |
| `tlv/` | Mbed TLS ASN.1 length-encoding test suite |
| `unicode/` | Unicode 3.2.0 reference tables and RFC 3454 / RFC 4518 |
| `wycheproof/` | C2SP Wycheproof `testvectors_v1` at a pinned commit |

The PIV, TWIC, X.509 and EAC corpora document their sources in their own
READMEs.
