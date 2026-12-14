// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckKmac256(bool full)
    {
        foreach (var operation in Enum.GetValues<MacOperation>())
            Require(Kmac256.IsAvailable(operation) == full, $"KMAC256 {operation} availability.");
        byte[] tag = new byte[64];
        byte[] key = Convert.FromHexString(
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
        byte[] input = { 0, 1, 2, 3 };
        if (!full)
        {
            RequireUnsupported(() => Kmac256.Compute(key, input, tag));
            RequireUnsupported(() => Kmac256.Verify(key, input, tag));
            RequireUnsupported(() => { using var unused = new IncrementalKmac256(key); });
            return;
        }

        // NIST SP 800-185 KMAC sample 4 and independent OpenSSL 3 seven-byte output.
        ReadOnlySpan<byte> custom = "My Tagged Application"u8;
        byte[] expected = Convert.FromHexString(
            "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7" +
            "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd");
        byte[] shorter = Convert.FromHexString("6063f3f33c40d7");
        Kmac256.Compute(key, input, tag, custom);
        Require(tag.AsSpan().SequenceEqual(expected), "KMAC256 sample 4 mismatch.");
        Require(Kmac256.Verify(key, input, tag, custom), "KMAC256 rejected sample 4.");
        Require(!Kmac256.Verify(key, input, tag), "KMAC256 ignored customization.");
        RequireArgumentError(() => Kmac256.Compute(key, input, tag.AsSpan(0, 7)));
        RequireArgumentError(() => Kmac256.Verify(key, input, tag, shortTag: true));
        RequireArgumentError(() => Kmac256.Compute(key, input, key));
        Kmac256.Compute(key, input, tag.AsSpan(0, 7), custom, shortTag: true);
        Require(tag.AsSpan(0, 7).SequenceEqual(shorter) &&
            Kmac256.Verify(key, input, shorter, custom, shortTag: true),
            "KMAC256 short output length was not bound.");

        using var mac = new IncrementalKmac256(key, custom);
        mac.AppendData(input.AsSpan(0, 1));
        mac.AppendData(default);
        mac.AppendData(input.AsSpan(1));
        RequireArgumentError(() => mac.Finish(tag.AsSpan(0, 7)));
        RequireArgumentError(() => mac.Finish(tag, shortTag: true));
        Require(mac.Finish(tag) == expected.Length && tag.AsSpan().SequenceEqual(expected),
            "KMAC256 failed to preserve the message for retry.");
        try
        {
            mac.Finish(tag);
            throw new InvalidOperationException("KMAC256 finalized twice.");
        }
        catch (ObjectDisposedException) { }

        using var shortMac = new IncrementalKmac256(key, custom);
        shortMac.AppendData(input);
        Require(shortMac.Finish(tag.AsSpan(0, 7), shortTag: true) == 7 &&
            tag.AsSpan(0, 7).SequenceEqual(shorter), "Streaming short KMAC256 mismatch.");
        using var empty = new IncrementalKmac256(default);
        empty.Finish(tag);
        Require(Kmac256.Verify(default, default, tag), "Empty KMAC256 inputs failed.");
    }

    private static void CheckIso9797(bool full)
    {
        const Iso9797Algorithm retail = Iso9797Algorithm.Algorithm3;
        const Iso9797Padding none = Iso9797Padding.None;
        byte[] key = Convert.FromHexString("0123456789abcdeffedcba9876543210");
        byte[] wide = Convert.FromHexString("0123456789abcdeffedcba987654321089abcdef01234567");
        byte[] input = "Now is the time for all "u8.ToArray();
        byte[] tag = new byte[8];
        foreach (var op in Enum.GetValues<MacOperation>())
        {
            Require(Iso9797.IsAvailable(op, retail, none, key.Length) == full,
                $"ISO 9797 {op} availability.");
            Require(!Iso9797.IsAvailable(op, retail, none, wide.Length), "Algorithm 3 took 24 bytes.");
        }
        RequireUnsupported(() => { using var invalid = new IncrementalMac(retail, none, wide); });
        if (!full)
        {
            RequireUnsupported(() => Iso9797.Compute(retail, none, key, input, tag));
            RequireUnsupported(() => Iso9797.Verify(retail, none, key, input, tag));
            RequireUnsupported(() => { using var unused = new IncrementalMac(retail, none, key); });
            return;
        }

        // Independent DES-CBC and ECB calculations with Python cryptography.
        var vectors = new[]
        {
            (Iso9797Algorithm.Algorithm1, Iso9797Padding.Method1, key, 23, "152f89e681350877"),
            (Iso9797Algorithm.Algorithm1, Iso9797Padding.Method2, wide, 23, "af669f016d64e0a9"),
            (retail, none, key, 24, "a1c72e74ea3fa9b6"),
            (Iso9797Algorithm.Algorithm3ThreeKeyExtension, Iso9797Padding.Method2, wide, 23,
                "9c17f609afe4b0fc"),
        };
        foreach (var (algorithm, padding, bundle, length, hex) in vectors)
        {
            byte[] expected = Convert.FromHexString(hex);
            var data = input.AsSpan(0, length);
            Iso9797.Compute(algorithm, padding, bundle, data, tag);
            Require(tag.AsSpan().SequenceEqual(expected), "ISO 9797 generation mismatch.");
            Require(Iso9797.Verify(algorithm, padding, bundle, data, tag), "ISO 9797 verify failed.");
            tag[0] ^= 1;
            Require(!Iso9797.Verify(algorithm, padding, bundle, data, tag), "Accepted wrong tag.");
            Iso9797.Compute(algorithm, padding, bundle, data, tag.AsSpan(0, 4), shortTag: true);
            Require(tag.AsSpan(0, 4).SequenceEqual(expected.AsSpan(0, 4)) &&
                Iso9797.Verify(algorithm, padding, bundle, data, tag.AsSpan(0, 4), shortTag: true),
                "ISO 9797 short tag mismatch.");

            using var stream = new IncrementalMac(algorithm, padding, bundle);
            Require(stream.TagLengthInBytes == 8, "ISO 9797 stream must return full tags.");
            RequireUnsupported(() => stream.SetIv(tag));
            stream.AppendData(data[..7]);
            stream.AppendData(data[7..]);
            Array.Fill(tag, (byte)0xa5);
            Require(!stream.TryFinish(tag.AsSpan(0, 7), out int written) && written == 0 &&
                Array.TrueForAll(tag, value => value == 0xa5), "ISO 9797 emitted a short tag.");
            Require(stream.Finish(tag) == 8 && tag.AsSpan().SequenceEqual(expected),
                "ISO 9797 failed to preserve the message for retry.");
        }
        RequireArgumentError(() => Iso9797.Compute(retail, none, key, input, tag.AsSpan(0, 4)));
        RequireArgumentError(() => Iso9797.Verify(retail, none, key, input, tag, shortTag: true));
        RequireArgumentError(() => Iso9797.Compute(retail, none, key, input, input.AsSpan(0, 8)));

        CheckUnpaddedFailure(key, Array.Empty<byte>());
        CheckUnpaddedFailure(key, input[..23]);
    }

    private static void CheckUnpaddedFailure(byte[] key, byte[] input)
    {
        using var incomplete = new IncrementalMac(Iso9797Algorithm.Algorithm3, Iso9797Padding.None, key);
        incomplete.AppendData(input);
        byte[] tag = new byte[8];
        Array.Fill(tag, (byte)0xa5);
        bool failed = false;
        try
        {
            incomplete.Finish(tag);
        }
        catch (InvalidOperationException e) when (e is not ObjectDisposedException) { failed = true; }
        Require(failed && Array.TrueForAll(tag, value => value == 0xa5),
            "ISO 9797 unaligned finalization did not fail cleanly.");
        try
        {
            incomplete.AppendData(input);
            throw new InvalidOperationException("ISO 9797 reused consumed state.");
        }
        catch (ObjectDisposedException) { }
    }
}
