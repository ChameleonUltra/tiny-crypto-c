# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Import RSA Laboratories PKCS #1 v2.0 vectors with their original CRLF.

python3 tests/rsa/import_oaep.py path/to/oaep-vect.txt
https://github.com/pyca/cryptography/blob/45.0.0/vectors/cryptography_vectors/asymmetric/RSA/pkcs-1v2-1d2-vec/oaep-vect.txt
"""
from hashlib import sha256
from pathlib import Path
import sys

SOURCE_SHA256 = "abca68e5176027ac98af1a4100b73e06bf2b36054d3f13f6a10e2fe603e8af4f"


def field(text, name):
    value = text.split("# " + name + ":", 1)[1].split("#", 1)[0]
    return bytes.fromhex(value)


def literal(value):
    return "\n".join('    "' + value[i:i + 40].hex() + '"' for i in range(0, len(value), 40))


def generate(source):
    if sha256(source).hexdigest() != SOURCE_SHA256:
        raise ValueError("Unexpected oaep-vect.txt revision")
    yield "/* RSA Laboratories PKCS #1 v2.0, imported by tests/rsa/import_oaep.py."
    yield " * Each key has six triples of message, seed and ciphertext or encoded message. */"
    for group in source.decode("ascii").split("# Example ")[1:]:
        title, text = group.split("\n", 1)
        modulus = field(text, "Modulus")
        exponent = field(text, "Exponent")
        n = int.from_bytes(modulus, "big")
        e = int.from_bytes(exponent, "big")
        width = len(modulus)
        yield "/* " + title.strip() + " */"
        yield "{\n" + literal(modulus) + ",\n" + literal(exponent) + ", {"
        for example in text.split("# OAEP Example ")[1:]:
            message = field(example, "Message")
            seed = field(example, "Seed")
            answer = field(example, "Encryption")
            if n.bit_length() not in (1024, 2048):
                # Undo only the RSA primitive on the published test key. This
                # isolates the EME-OAEP answer without reimplementing its masks.
                d = int.from_bytes(field(text.split("# Private key")[1], "Exponent"), "big")
                encoded = pow(int.from_bytes(answer, "big"), d, n)
                if pow(encoded, e, n).to_bytes(width, "big") != answer:
                    raise ValueError("Inconsistent RSA test key")
                answer = encoded.to_bytes(width, "big")
            yield "  {\n" + ",\n".join(map(literal, (message, seed, answer))) + "\n  },"
        yield "}},"


if __name__ == "__main__":
    source = Path(sys.argv[1]).read_bytes()
    Path(__file__).with_name("oaep_pkcs1.inc").write_text("\n".join(generate(source)) + "\n")
