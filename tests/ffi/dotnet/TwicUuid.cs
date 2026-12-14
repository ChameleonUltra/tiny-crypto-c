// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckTwicUuid(bool full)
    {
        // TWIC Part 2 v5, Appendix D.
        const ulong number = 70_991_055_048_796;
        byte[] encoded = Convert.FromHexString("91be2094f6dc534980004090e49e505c");
        byte[] output = new byte[TwicUuid.EncodedSize + 1];
        byte[] fascn = new byte[Fascn.EncodedSize];
        Array.Fill(output, (byte)0xa5);
        Require(encoded.Length == TwicUuid.EncodedSize, "Wrong TWIC UUID width.");
        if (!full)
        {
            RequireUnsupported(() => TwicUuid.Read(encoded));
            RequireUnsupported(() => TwicUuid.Write(number, output));
            RequireUnsupported(() => TwicUuid.Matches(encoded, fascn));
            Require(Array.TrueForAll(output, b => b == 0xa5), "Disabled TWIC UUID wrote output.");
            return;
        }
        RequireArgumentError(() => TwicUuid.Write(100_000_000_000_000, output));
        RequireArgumentError(() => TwicUuid.Write(number, output.AsSpan(2)));
        Require(Array.TrueForAll(output, b => b == 0xa5), "Rejected TWIC UUID wrote output.");
        TwicUuid.Write(number, output);
        Require(output.AsSpan(0, encoded.Length).SequenceEqual(encoded) && output[^1] == 0xa5,
            "Wrong TWIC UUID encoding.");
        Require(TwicUuid.Read(encoded) == number, "Wrong TWIC UUID number.");
        new Fascn(7099, 1055, 48796, 0, 0, 0, 0, 0, 0).Write(fascn);
        Require(TwicUuid.Matches(encoded, fascn), "Expected a matching FASC-N.");
        TwicUuid.Write(number + 1, output);
        Require(!TwicUuid.Matches(output.AsSpan(0, encoded.Length), fascn), "Unexpected FASC-N match.");
        RequireArgumentError(() => TwicUuid.Read(new byte[TwicUuid.EncodedSize]));
        RequireArgumentError(() => TwicUuid.Matches(encoded.AsSpan(1), fascn));
        fascn[^1] ^= 1;
        RequireArgumentError(() => TwicUuid.Matches(encoded, fascn));
    }
}
