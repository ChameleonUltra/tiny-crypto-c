<!-- SPDX-FileCopyrightText: Mistial Dev -->
<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# BLAKE2 keyed known answers

The [BLAKE2 project](https://www.blake2.net/) publishes these test vectors
under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).
The files come from the [official testvectors directory](https://github.com/BLAKE2/BLAKE2/tree/ed1974ea83433eba7b2d95c5dcd9ac33cb847913/testvectors)
at commit `ed1974ea83433eba7b2d95c5dcd9ac33cb847913`.

Each file contains one keyed hash for every input length from 0 through 255
bytes. BLAKE2b uses 64-byte keys and outputs. BLAKE2s uses 32-byte keys and
outputs. The full C and Rust suites check all 512 cases.

## Upstream SHA-256

```text
82fcb3cabe8ff6e1452849e3b2a26a3631f1e2b51beb62ffb537892d2b3e364f  blake2b-kat.txt
a915b96fc07f6ece3b3355a5cbb813dbf9cd0ad37c22a9b89bf11f9c47922418  blake2s-kat.txt
```

The shared CAVP readers expect `=` between field names and values. Convert
each upstream file with the following command. All hex values, including
the empty first input, remain unchanged. `SHA256SUMS` covers the local files.

```sh
sed -e '/./,$!d' -e 's/:[[:blank:]]/ = /' -e 's/ $//' "$upstream_file" > "$local_file"
```
