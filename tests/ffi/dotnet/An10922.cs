// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckAn10922(bool full)
    {
        // NXP AN10922 worked examples, including the TDEA key version bits.
        const string master = "00112233445566778899aabbccddeeff";
        const string data = "04782e21801d803042f54e585020416275";
        foreach (var algorithm in Enum.GetValues<An10922Algorithm>())
        {
            var (keyHex, inputHex, expectedHex) = algorithm switch
            {
                An10922Algorithm.Aes128 => (master, data, "a8dd63a3b89d54b37ca802473fda9175"),
                An10922Algorithm.Tdea2Key => (master, data[..30], "16f9587d9e8910c96b9648d006107dd7"),
                An10922Algorithm.Tdea3Key => (master + "0102030405060708", data[..26],
                    "2e0dd03774d3fa9b5705ab0bda91ca0b55b8e07fcdbf10ec"),
                _ => throw new InvalidOperationException("Missing AN10922 example.")
            };
            byte[] key = Convert.FromHexString(keyHex);
            byte[] input = Convert.FromHexString(inputHex);
            byte[] output = new byte[key.Length + 1];
            Array.Fill(output, (byte)0xa5);
            Require(An10922.GetSize(algorithm) == (full ? key.Length : 0), "Wrong AN10922 size.");
            if (!full)
            {
                RequireUnsupported(() => An10922.Diversify(algorithm, key, input, output));
                Require(Array.TrueForAll(output, b => b == 0xa5), "Disabled AN10922 wrote output.");
                continue;
            }

            int written = An10922.Diversify(algorithm, key, input, output);
            byte[] expected = Convert.FromHexString(expectedHex + "a5");
            Require(written == key.Length && output.AsSpan().SequenceEqual(expected), "AN10922 mismatch.");
            RequireArgumentError(() => An10922.Diversify(algorithm, key.AsSpan(1), input, output));
            RequireArgumentError(() => An10922.Diversify(algorithm, key, [], output));
            int excessive = algorithm == An10922Algorithm.Aes128 ? 32 : 16;
            RequireArgumentError(() => An10922.Diversify(algorithm, key, new byte[excessive], output));
            RequireArgumentError(() => An10922.Diversify(algorithm, key, input, output.AsSpan(2)));
            RequireArgumentError(() => An10922.Diversify(algorithm, key, input, key));
            Require(key.AsSpan().SequenceEqual(Convert.FromHexString(keyHex)), "AN10922 overwrote master.");
            Require(output.AsSpan().SequenceEqual(expected), "Rejected AN10922 wrote output.");
        }
    }
}
