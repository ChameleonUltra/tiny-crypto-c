// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;
using Mode = OpenPhysical.TinyCryptoNet.BlockCipherMode;

internal static unsafe partial class Program
{
    private static void CheckCiphers(bool enabled, bool full)
    {
        foreach (var mode in Enum.GetValues<Mode>())
        foreach (var direction in Enum.GetValues<CipherDirection>())
        foreach (int length in new[] { 8, 15, 16, 24, 32 })
        {
            bool available = mode switch
            {
                Mode.AesDynamicBlock or Mode.AesDynamicCbc => enabled && length is 16 or 24 or 32,
                Mode.AesCtr => enabled && length == 16,
                Mode.AesCbc or Mode.AesEcb or Mode.AesOfb => full && length == 16,
                _ => full && length is 8 or 16 or 24,
            };
            Require(Cipher.IsAvailable(mode, direction, length) == available,
                $"Cipher availability mismatch for {mode}, {direction}, {length} bytes.");
            if (!available && length == 16)
                RequireUnsupported(() => { using var unused = new Cipher(mode, direction, new byte[length]); });
        }
        RequireArgumentError(() => Cipher.IsAvailable(Mode.AesCtr, CipherDirection.Encrypt, -1));
        if (!enabled)
            return;

        // NIST SP 800-38A Appendix F. Split calls exercise chaining and partial keystream blocks.
        const string key = "2b7e151628aed2a6abf7158809cf4f3c";
        const string iv = "000102030405060708090a0b0c0d0e0f";
        const string ctr = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
        const string block = "6bc1bee22e409f96e93d7e117393172a";
        const string message = block + "ae2d8a571e03ac9c9eb76fac45af8e51";
        const string ecb = "3ad77bb40d7a3660a89ecaf32466ef97";
        const string cbc = "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2";
        CheckCipher(Mode.AesCtr, key, ctr, message,
            "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff", split: 3);
        CheckCipher(Mode.AesDynamicBlock, key, null, block, ecb);
        CheckCipher(Mode.AesDynamicCbc, key, iv, message, cbc, split: 16);
        CheckCipher(Mode.AesDynamicBlock, "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            null, block, "bd334f1d6e45f25ff712a214571fa5cc");
        CheckCipher(Mode.AesDynamicCbc,
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", iv, message,
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d", split: 16);
        CheckCounterLimit(Convert.FromHexString(key), Convert.FromHexString(ctr));
        if (!full)
            return;

        CheckCipher(Mode.AesEcb, key, null, block, ecb);
        CheckCipher(Mode.AesCbc, key, iv, message, cbc, split: 16);
        CheckCipher(Mode.AesOfb, key, iv, message,
            "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825", split: 7);
        // tests/vectors/des/edge_cases.json, including 9 CFB1 bits with untouched spare data.
        const string des = "0123456789abcdef";
        const string ones = "ffffffffffffffff";
        const string count = "f0f1f2f3f4f5f6f7";
        CheckCipher(Mode.DesEcb, des + "23456789abcdef01", null, "0001020304050607", "2361ace6c5171051");
        CheckCipher(Mode.DesEcb, des + "23456789abcdef01456789abcdef0123", null,
            "fedcba9876543210", "0737f6c53750d4a4");
        CheckCipher(Mode.DesCbc, des, ones, "000102030405060708090a0b0c0d0e0f",
            "6ac48577b8fa6247726e74ff0e2a5bcc", split: 8);
        CheckCipher(Mode.DesCfb1, des, ones, "a5c35a", "97435a", bits: 9);
        // All 24 bits, independently chained with Python cryptography's DES block primitive.
        CheckCipher(Mode.DesCfb1, des, ones, "a5c35a", "977e03", split: 1);
        CheckCipher(Mode.DesCfb8, des, ones, "ff00a55a1234567890", "a6aa4410fd805b7ea7", split: 2);
        CheckCipher(Mode.DesCfb64, des, "0000000000000000", "000102030405060708090a0b0c",
            "d5d54df4246d3b0ae3983b2d08", split: 8);
        CheckCipher(Mode.DesOfb, des, ones, "000102030405060708090a", "59722155f76ad801cb05bd", split: 5);
        // Independent inverse-block and big-endian counter calculations.
        CheckCipher(Mode.DesCbcInverse, des, count, "0000000000000000", "aaeb1fea8c61521e");
        CheckCipher(Mode.DesCtr, des, count, "000102030405060708090a0b0c", "052bdbe1deebea7af95ddaca8e", split: 5);
    }

    private static void CheckCipher(Mode mode, string keyHex, string ivHex, string plainHex,
        string cipherHex, int split = 0, int? bits = null)
    {
        byte[] key = Convert.FromHexString(keyHex);
        byte[] data = Convert.FromHexString(plainHex);
        foreach (var direction in new[] { CipherDirection.Encrypt, CipherDirection.Decrypt })
        {
            using var cipher = new Cipher(mode, direction, key);
            if (ivHex == null)
            {
                RequireArgumentError(() => cipher.SetIv(data));
                RequireArgumentError(() => cipher.Update(new byte[2 * data.Length]));
            }
            else
            {
                byte[] iv = Convert.FromHexString(ivHex);
                RequireCipherFailure(() => cipher.Update(data));
                cipher.SetIv(iv);
                RequireArgumentError(() => cipher.SetIv(iv.AsSpan(1)));
                cipher.Update(default);
                if (mode is Mode.AesDynamicCbc or Mode.AesCbc or Mode.DesCbc or Mode.DesCbcInverse)
                    RequireArgumentError(() => cipher.Update(data.AsSpan(1)));
            }
            if (bits.HasValue)
            {
                RequireArgumentError(() => cipher.UpdateBits(data, -1));
                RequireArgumentError(() => cipher.UpdateBits(data, 8 * data.Length + 1));
                cipher.UpdateBits(data, bits.Value);
            }
            else
            {
                if (mode != Mode.DesCfb1)
                    RequireArgumentError(() => cipher.UpdateBits(data, 1));
                if (split != 0)
                    cipher.Update(data.AsSpan(0, split));
                cipher.Update(data.AsSpan(split));
            }
            byte[] expected = Convert.FromHexString(direction == CipherDirection.Encrypt ? cipherHex : plainHex);
            Require(data.AsSpan().SequenceEqual(expected), $"{mode} {direction} mismatch.");
            if (mode == Mode.DesCfb64)
                RequireCipherFailure(() => cipher.Update(new byte[1]));
            cipher.Dispose();
            try
            {
                cipher.Update(data);
                throw new InvalidOperationException("Used a disposed cipher.");
            }
            catch (ObjectDisposedException) { }
        }
    }

    private static void RequireCipherFailure(Action operation)
    {
        try { operation(); }
        catch (InvalidOperationException error) when (error is not ObjectDisposedException) { return; }
        throw new InvalidOperationException("Cipher accepted a stream requiring a new IV.");
    }

    private static void CheckCounterLimit(byte[] key, byte[] counter)
    {
        using var cipher = new Cipher(Mode.AesCtr, CipherDirection.Encrypt, key);
        byte[] last = new byte[16];
        Array.Fill(last, (byte)0xff);
        cipher.SetIv(last);
        byte[] data = new byte[17];
        RequireCipherFailure(() => cipher.Update(data));
        Require(Array.TrueForAll(data, b => b == 0), "CTR overrun changed the input.");
        cipher.Update(data.AsSpan(0, 16));
        RequireCipherFailure(() => cipher.Update(data.AsSpan(16)));
        cipher.SetIv(counter);
        data[16] = 0x6b;
        cipher.Update(data.AsSpan(16));
        Require(data[16] == 0x87, "CTR reset failed.");
    }
}
