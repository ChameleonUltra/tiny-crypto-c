# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Generate deterministic synthetic inputs and compare decoding with zlib."""
import gzip
from pathlib import Path
import random
import struct
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from munit_runner import run_reader


def pack_record(encoded, expected, status=0):
    return struct.pack(">BII", status, len(encoded), len(expected)) + encoded + expected


class Bits:
    """Pack RFC 1951 fields in transmission order."""
    def __init__(self):
        self.values = []

    def put(self, value, width):
        self.values.extend((value >> bit) & 1 for bit in range(width))

    def huffman(self, value, width):
        # RFC 1951 section 3.1.1 sends Huffman codes most significant bit first.
        self.values.extend((value >> bit) & 1 for bit in reversed(range(width)))

    def bytes(self):
        return bytes(sum(bit << j for j, bit in enumerate(self.values[i:i + 8]))
                     for i in range(0, len(self.values), 8))


# RFC 1951 section 3.2.5. The last entry of each table is an exclusive bound.
LENGTHS = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
           35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258, 259)
DISTANCES = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
             257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193,
             12289, 16385, 24577, 32769)


def bounds(bases):
    for low, stop in zip(bases, bases[1:]):
        yield low
        if stop > low + 1:
            yield stop - 1


def match_code(value, bases):
    for index, (low, stop) in enumerate(zip(bases, bases[1:])):
        if low <= value < stop:
            return index, value - low, (stop - low - 1).bit_length()
    raise ValueError(f"Out-of-range match value: {value}")


def fixed_match(history, length, distance):
    """One fixed-code match referencing the preceding stored block."""
    size = len(history)
    stored = struct.pack("<BHH", 0, size, size ^ 0xffff) + history
    bits = Bits()
    bits.put(1, 1)  # Final block.
    bits.put(1, 2)  # Fixed Huffman.
    index, extra, width = match_code(length, LENGTHS)
    symbol = 257 + index
    if symbol <= 279:  # RFC 1951 section 3.2.6.
        bits.huffman(symbol - 256, 7)
    else:
        bits.huffman(192 + symbol - 280, 8)
    bits.put(extra, width)
    index, extra, width = match_code(distance, DISTANCES)
    bits.huffman(index, 5)
    bits.put(extra, width)
    bits.huffman(0, 7)  # End of block.
    return stored + bits.bytes()


def match_cases(block):
    # A single history byte forces overlapping copies at every length.
    pairs = [(length, 1) for length in bounds(LENGTHS)]
    pairs.extend((258, distance) for distance in bounds(DISTANCES) if distance != 1)
    for length, distance in pairs:
        history = block[:distance]
        raw = fixed_match(history, length, distance)
        expected = history + (history * (1 + length // distance))[:length]
        trailer = struct.pack("<II", zlib.crc32(expected), len(expected))
        encoded = bytes.fromhex("1f8b08000000000000ff") + raw + trailer
        if zlib.decompress(encoded, 31) != expected:
            raise AssertionError(f"Match mismatch at length {length}, distance {distance}")
        yield encoded, expected


def dynamic_header(code_lengths, distance_codes=1):
    bits = Bits()
    bits.put(1, 1)  # Final block.
    bits.put(2, 2)  # Dynamic Huffman codes.
    bits.put(0, 5)  # 257 literal/length codes.
    bits.put(distance_codes - 1, 5)  # HDIST.
    bits.put(15, 4)  # All 19 code-length symbols.
    order = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)
    for symbol in order:
        bits.put(code_lengths.get(symbol, 0), 3)
    return bits


def tree_cases():
    yield "oversubscribed code-length tree", dynamic_header({0: 1, 1: 1, 16: 1}), False
    yield "incomplete code-length tree", dynamic_header({0: 2, 1: 2}), False
    bits = dynamic_header({0: 1, 16: 1})
    bits.put(1, 1)  # Repeat previous length before any length exists.
    bits.put(0, 2)
    yield "repeat without predecessor", bits, False
    bits = dynamic_header({0: 1, 18: 1})
    for _ in range(2):
        bits.put(1, 1)
        bits.put(127, 7)  # Two runs of 138 exceed the 258 declared lengths.
    yield "length repeat overflow", bits, False
    bits = dynamic_header({0: 1, 1: 1})
    for _ in range(258):
        bits.put(0, 1)
    yield "missing end-of-block code", bits, False
    bits = dynamic_header({0: 1, 1: 1})
    for symbol in range(258):
        bits.put(int(symbol == 256), 1)
    bits.put(0, 1)  # The sole literal code is end-of-block; distance is unused.
    yield "empty distance alphabet", bits, True
    # zlib caps the number of declared lengths at 30. The native decoder's
    # RFC 1951 limit is covered by dynamic_32_distances.inc.
    distance_codes = 30
    bits = dynamic_header({0: 1, 1: 1}, distance_codes)
    for symbol in range(257 + distance_codes):
        bits.put(int(symbol == 256), 1)
    bits.put(0, 1)  # End of block.
    yield "30 declared distance lengths", bits, True


def main():
    rng = random.Random(1952)
    random_block = bytes(rng.randrange(256) for _ in range(32768))
    payloads = [b"", b"a", b"a" * 1000, b"abc" * 22000,
                bytes(range(256)) * 256, random_block, random_block * 2,
                b"The quick brown fox jumps over the lazy dog. " * 100,
                random_block[:4096] + b"\0" * 4096 + random_block[:4096]]
    records = bytearray()
    count = 0

    def add(encoded, expected, status=0):
        nonlocal count
        records.extend(pack_record(encoded, expected, status))
        count += 1

    for data in payloads:
        for level in (0, 1, 6, 9):
            for strategy in (zlib.Z_DEFAULT_STRATEGY, zlib.Z_FILTERED,
                             zlib.Z_HUFFMAN_ONLY, zlib.Z_RLE, zlib.Z_FIXED):
                compressor = zlib.compressobj(level, zlib.DEFLATED, 31, 8, strategy)
                encoded = compressor.compress(data) + compressor.flush()
                if gzip.decompress(encoded) != data:
                    raise AssertionError("Unexpected zlib round trip")
                add(encoded, data)
                corrupt = bytearray(encoded)
                corrupt[-8] ^= 1
                try:
                    gzip.decompress(corrupt)
                except (OSError, zlib.error):
                    pass
                else:
                    raise AssertionError("Checksum mutation accepted by oracle")
                add(corrupt, data, 1)
        midpoint = len(data) // 2
        members = gzip.compress(data[:midpoint], mtime=0) + gzip.compress(data[midpoint:], mtime=0)
        if gzip.decompress(members) != data:
            raise AssertionError("Unexpected concatenated member data")
        add(members, data)
    for encoded, expected in match_cases(random_block):
        add(encoded, expected)
    for name, bits, valid in tree_cases():
        encoded = bytes.fromhex("1f8b08000000000000ff") + bits.bytes() + bytes(8)
        try:
            decoded = gzip.decompress(encoded)
        except (OSError, EOFError, zlib.error):
            if valid:
                raise AssertionError(f"Oracle rejected {name}")
        else:
            if not valid or decoded:
                raise AssertionError(f"Unexpected oracle result for {name}")
        add(encoded, b"", 0 if valid else 1)
    # 360 zlib encodings and mutations, 9 concatenations, 104 matches, 7 trees.
    if count != 480:
        raise AssertionError(f"Incomplete GZIP corpus: {count} cases")
    print(f"Generated {count} positive/negative GZIP cases", flush=True)
    run_reader([sys.argv[1]], input_bytes=records, expected_records=count)


if __name__ == "__main__":
    main()
