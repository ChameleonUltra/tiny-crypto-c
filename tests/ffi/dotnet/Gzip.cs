// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckGzip(bool full)
    {
        byte[] member = Convert.FromHexString("1F8B08000000000002FF4B4C4A0600C241243503000000");
        byte[] output = new byte[7];
        Array.Fill(output, (byte)0xa5);
        nuint work = 100_000;
        if (!full)
        {
            RequireUnsupported(() => Gzip.Decode(member, output, ref work));
            Require(work == 100_000 && Array.TrueForAll(output, b => b == 0xa5),
                "Disabled GZIP changed arguments.");
            return;
        }
        byte[] encoded = [.. member, .. member];
        int length = Gzip.Decode(encoded, output, ref work);
        Require(length == 6 && output.AsSpan(0, length).SequenceEqual("abcabc"u8) &&
            output[6] == 0xa5 && work < 100_000, "GZIP concatenation or work mismatch.");
        nuint cost = 100_000 - work;
        work = cost - 1;
        RequireOverflow(() => Gzip.Decode(encoded, output, ref work));
        Require(work < cost - 1 && Array.TrueForAll(output, b => b == 0), "GZIP work failure.");

        work = 100_000;
        RequireArgumentError(() => Gzip.Decode(member, member, ref work));
        Require(work == 100_000 && member[0] == 0x1f, "Aliased GZIP arguments changed.");
        RequireOverflow(() => Gzip.Decode(encoded, output.AsSpan(0, 5), ref work));
        encoded[^8] ^= 1;
        Array.Fill(output, (byte)0xa5);
        RequireArgumentError(() => Gzip.Decode(encoded, output, ref work));
        Require(Array.TrueForAll(output, b => b == 0), "GZIP published data before the final CRC.");
        member[2] = 7;
        RequireUnsupported(() => Gzip.Decode(member, output, ref work));
        byte[] empty = Convert.FromHexString("1F8B08000000000002FF03000000000000000000");
        Require(Gzip.Decode(empty, [], ref work) == 0, "GZIP empty member failed.");
    }
}
