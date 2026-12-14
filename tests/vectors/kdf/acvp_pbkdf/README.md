# NIST ACVP PBKDF vectors

The National Institute of Standards and Technology (NIST) published these
[PBKDF 1.0 vectors](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/PBKDF-1.0).
The prompt and expected results are unchanged at that revision. The
[upstream license notice](NOTICE.txt) accompanies the files. SHA256SUMS
pins all three.

The extended test `test_pbkdf2_acvp` passes all 50 algorithm functional
tests to PBKDF2-HMAC-SHA-224. The password is ASCII, the salt and derived
key are hexadecimal, and the requested key length is in bits. The vectors
cover 1 to 10,000 iterations and outputs from 14 to 256 bytes.
