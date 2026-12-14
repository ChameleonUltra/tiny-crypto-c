// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckSiv(bool full)
    {
        byte[] key = new byte[32], output = new byte[5], tag = new byte[AesSiv.TagSize];
        ReadOnlyMemory<byte>[] parts = ["first"u8.ToArray(), default, "last"u8.ToArray()];
        foreach (int length in new[] { 16, 31, 32, 33, 48, 64, 65 })
        {
            bool expected = full && length is 32 or 48 or 64;
            Require(AesSiv.CanSeal(length) == expected && AesSiv.CanOpen(length) == expected,
                    "Incorrect AES-SIV key support.");
        }
        if (!full)
        {
            RequireUnsupported(() => AesSiv.Seal(key, parts, "hello"u8, output, tag));
            RequireUnsupported(() => AesSiv.TryOpen(key, parts, output, tag, output));
            return;
        }
        foreach (int length in new[] { 15, 17 })
        {
            byte[] badTag = new byte[length];
            RequireArgumentError(() => AesSiv.Seal(key, parts, "hello"u8, output, badTag));
            RequireArgumentError(() => AesSiv.TryOpen(key, parts, output, badTag, output));
        }
        RequireArgumentError(() => AesSiv.Seal(key, parts, "longer"u8, output, tag));
        RequireArgumentError(() => AesSiv.Seal(key, new ReadOnlyMemory<byte>[127], "x"u8, output, tag));
        RequireArgumentError(() => AesSiv.Seal(key, parts, "hello"u8, tag, tag));
        Require(output.AsSpan().SequenceEqual(new byte[5]), "Rejected SIV encryption wrote output.");
        AesSiv.Seal(key, parts, "hello"u8, output, tag);
        byte[] copy = (byte[])output.Clone();
        Require(AesSiv.TryOpen(key, parts, output, tag, output) && output.AsSpan().SequenceEqual("hello"u8),
                "In-place SIV open failed.");
        Array.Reverse(parts);
        Require(!AesSiv.TryOpen(key, parts, copy, tag, output) && output.AsSpan().SequenceEqual(new byte[5]),
                "SIV reordered data accepted or unverified output retained.");
        AesSiv.Seal(key, [], [], [], tag);
        Require(AesSiv.TryOpen(key, [], [], tag, []), "Empty SIV plaintext failed.");
        Require(!AesSiv.TryOpen(key, [default], [], tag, []), "Empty SIV component missing.");
    }
}
