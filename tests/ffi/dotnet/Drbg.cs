// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckDrbg(bool full)
    {
        if (!full)
        {
            RequireUnsupported(() => new Drbg().Dispose());
            return;
        }
        int calls = 0;
        int Entropy(Span<byte> output)
        {
            if (++calls == 3) throw new CryptographicException("entropy unavailable");
            output.Fill((byte)calls);
            return output.Length;
        }
        byte[] data = new byte[32];
        using var rng = new Drbg(predictionResistance: true, entropy: Entropy);
        rng.Fill(data);
        Require(Array.Exists(data, b => b != 0), "DRBG produced no output.");
        rng.Reseed("test"u8);
        try
        {
            rng.Generate(data, predictionResistance: true);
            throw new InvalidOperationException("Failed entropy callback accepted.");
        }
        catch (CryptographicException)
        {
            Require(calls == 3 && Array.TrueForAll(data, b => b == 0), "DRBG failure cleanup.");
        }
        rng.Dispose();
        try
        {
            rng.Fill(data);
            throw new InvalidOperationException("Disposed DRBG accepted.");
        }
        catch (ObjectDisposedException) { }
        foreach (var mechanism in Enum.GetValues<DrbgMechanism>())
        {
            using var generator = new Drbg(mechanism, reseedInterval: 1);
            generator.Fill(new byte[65537]);
        }
    }
}
