// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckTwicPrivacy(bool full)
    {
        byte[] card = Convert.FromHexString("DFC10118C010000102030405060708090A0B0C0D0E0FC10108C20100");
        byte[] key = new byte[TwicPrivacy.KeySize];
        byte[] buffer = new byte[33];
        Array.Fill(key, (byte)0xa5);
        Array.Fill(buffer, (byte)0xa5);
        if (!full)
        {
            RequireUnsupported(() => TwicPrivacy.ReadKey(TwicKeyEncoding.Card, card, key));
            RequireUnsupported(() => TwicPrivacy.Encrypt(key, buffer, 16));
            RequireUnsupported(() => TwicPrivacy.Decrypt(key, buffer.AsSpan(0, 16)));
            Require(Array.TrueForAll(key, b => b == 0xa5) && Array.TrueForAll(buffer, b => b == 0xa5),
                "Disabled TWIC privacy operation wrote output.");
            return;
        }

        RequireArgumentError(() => TwicPrivacy.ReadKey(TwicKeyEncoding.Card, card, key.AsSpan(1)));
        RequireArgumentError(() => TwicPrivacy.ReadKey(TwicKeyEncoding.Card, card, card));
        RequireArgumentError(() => TwicPrivacy.ReadKey((TwicKeyEncoding)99, card, key));
        byte[] oversized = new byte[45];
        card.CopyTo(oversized, 0);
        RequireOverflow(() => TwicPrivacy.ReadKey(TwicKeyEncoding.Card, oversized, key));
        RequireArgumentError(() => TwicPrivacy.ReadKey(TwicKeyEncoding.BarcodeHex, "zz"u8, key));
        RequireArgumentError(() => TwicPrivacy.ReadKey(TwicKeyEncoding.Card, card.AsSpan(1), key));
        Require(Array.TrueForAll(key, b => b == 0xa5), "Rejected TPK changed the key.");

        foreach (TwicKeyEncoding format in Enum.GetValues<TwicKeyEncoding>())
        {
            Array.Clear(key);
            ReadOnlySpan<byte> input = format switch
            {
                TwicKeyEncoding.Card => card,
                TwicKeyEncoding.Contents => card.AsSpan(4),
                TwicKeyEncoding.BarcodeHex => "DFC10118C010000102030405060708090A0B0C0D0E0FC10108C20100"u8,
                _ => throw new InvalidOperationException("Missing TPK fixture.")
            };
            Require(TwicPrivacy.ReadKey(format, input, key) == 16 && key.AsSpan().SequenceEqual(card.AsSpan(6, 16)),
                $"Unexpected TPK for {format}.");
        }

        RequireArgumentError(() => TwicPrivacy.Encrypt(key, buffer, -1));
        RequireArgumentError(() => TwicPrivacy.Encrypt(key, buffer.AsSpan(0, 31), 16));
        RequireArgumentError(() => TwicPrivacy.Encrypt(buffer.AsSpan(0, 16), buffer, 16));
        RequireArgumentError(() => TwicPrivacy.Decrypt(key.AsSpan(1), buffer.AsSpan(0, 16)));
        RequireArgumentError(() => TwicPrivacy.Decrypt(key, buffer));
        RequireArgumentError(() => TwicPrivacy.Decrypt(key, []));
        RequireArgumentError(() => TwicPrivacy.Decrypt(buffer.AsSpan(0, 16), buffer.AsSpan(0, 32)));
        Require(Array.TrueForAll(buffer, b => b == 0xa5), "Bad TWIC arguments changed the object.");

        // Independent OpenSSL answers from tests/twic/cipher.c.
        ReadOnlySpan<byte> message = "TWIC synthetic"u8;
        message.CopyTo(buffer);
        int count = TwicPrivacy.Encrypt(key, buffer, message.Length);
        Require(count == 16 && Convert.ToHexString(buffer, 0, count) == "78D74A5163676A2AF47049E0CDA21DB5",
            "TWIC ciphertext mismatch.");
        int length = TwicPrivacy.Decrypt(key, buffer.AsSpan(0, count));
        Require(buffer.AsSpan(0, length).SequenceEqual(message) && buffer[length] == 0 && buffer[15] == 0 &&
            buffer[16] == 0xa5, "TWIC plaintext or padding mismatch.");
        count = TwicPrivacy.Encrypt(key, buffer, 16);
        Require(count == 32 && Convert.ToHexString(buffer, 16, 16) == "954F64F2E4E86E9EEE82D20216684899" &&
            buffer[32] == 0xa5, "TWIC aligned input needs one whole padding block.");
        Require(TwicPrivacy.Decrypt(key, buffer.AsSpan(16, 16)) == 0, "Expected empty TWIC value.");

        // The first block ends with 00 00 before encryption, so its padding is invalid.
        try
        {
            TwicPrivacy.Decrypt(key, buffer.AsSpan(0, 16));
        }
        catch (InvalidOperationException)
        {
            Require(buffer.AsSpan(0, 32).IndexOfAnyExcept((byte)0) < 0 && buffer[32] == 0xa5,
                "TWIC padding rejection failed to wipe the working area.");
            return;
        }
        throw new InvalidOperationException("TWIC accepted invalid padding.");
    }
}
