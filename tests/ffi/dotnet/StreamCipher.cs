// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckStreamCiphers(bool full)
    {
        foreach (var algorithm in Enum.GetValues<StreamCipherAlgorithm>())
        {
            bool chacha = algorithm == StreamCipherAlgorithm.ChaCha20;
            byte[] key = new byte[32], nonce = new byte[chacha ? 12 : 8];
            ulong last = chacha ? uint.MaxValue : ulong.MaxValue;
            Require(StreamCipher.IsAvailable(algorithm) == full, "Stream cipher availability mismatch.");
            if (!full)
            {
                RequireUnsupported(() => { using var unused = new StreamCipher(algorithm, key, nonce, 0); });
                continue;
            }

            RequireArgumentError(() => { using var unused = new StreamCipher(algorithm, key, nonce.AsSpan(1), 0); });
            if (chacha)
                RequireArgumentError(() => { using var unused = new StreamCipher(algorithm, key, nonce, last + 1); });

            // First bytes of the all-zero ChaCha20 and Salsa20/20 streams.
            byte[] data = new byte[65];
            using (var cipher = new StreamCipher(algorithm, key, nonce, 0))
            {
                cipher.Update(data.AsSpan(0, 7));
                cipher.Update(data.AsSpan(7));
            }
            Require(data.AsSpan(0, 8).SequenceEqual(Convert.FromHexString(
                chacha ? "76b8e0ada0f13d90" : "9a97f65b9b4c721b")), "Keystream mismatch.");
            using (var cipher = new StreamCipher(algorithm, key, nonce, 0))
                cipher.Update(data);
            Require(Array.TrueForAll(data, b => b == 0), "Stream split changed output.");
            using var final = new StreamCipher(algorithm, key, nonce, last);
            RequireOverflow(() => final.Update(data));
            Require(Array.TrueForAll(data, b => b == 0), "Counter overrun changed input.");
            final.Update(data.AsSpan(0, 64));
            RequireOverflow(() => final.Update(data.AsSpan(64)));
        }
    }
}
