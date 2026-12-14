// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckEcSigning(string profile, byte[] publicKey, byte[] digest, byte[] expected)
    {
        const EcCurve curve = EcCurve.P256;
        byte[] scalar = Convert.FromHexString("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        byte[] nonce = Convert.FromHexString("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60");
        uint work = uint.MaxValue;
        if (profile is "disabled" or "full")
        {
            byte[] secret = new byte[32], point = new byte[65];
            EcPoint.GenerateKeyPair(curve, secret, point, ref work, entropy: bytes =>
            {
                scalar.CopyTo(bytes);
                return scalar.Length;
            });
            Require(secret.AsSpan().SequenceEqual(scalar) && point.AsSpan().SequenceEqual(publicKey),
                "RFC 6979 key generation.");
            Require(work < uint.MaxValue, "EC key generation work.");
        }
        if (profile is "enabled" or "full")
        {
            byte[] signature = new byte[64];
            Ecdsa.SignDigest(curve, DigestAlgorithm.Sha256, scalar, publicKey, digest, signature, ref work);
            Require(signature.AsSpan().SequenceEqual(expected), "RFC 6979 deterministic signing.");
            Array.Clear(signature);
            Ecdsa.SignDigestRandom(curve, scalar, publicKey, digest, signature, ref work, entropy: bytes =>
            {
                nonce.CopyTo(bytes);
                return nonce.Length;
            });
            Require(signature.AsSpan().SequenceEqual(expected), "RFC 6979 external nonce signing.");
        }
    }

    private static void CheckEcKeys(string profile, byte[] publicKey)
    {
        const EcCurve curve = EcCurve.P256;
        // RFC 6979 Appendix A.2.5 supplies both halves of the test key.
        byte[] scalar = Convert.FromHexString(
            "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        byte[] output = new byte[66];
        Array.Fill(output, (byte)0xa5);
        uint derive = EcPoint.GetWork(curve, EcPointOperation.PublicKey);
        uint validate = EcPoint.GetWork(curve, EcPointOperation.Validate);
        uint agree = EcPoint.GetWork(curve, EcPointOperation.Ecdh);
        uint remaining = 42;
        if (profile is "card" or "disabled")
        {
            Require(derive == 0 && validate == 0 && agree == 0, "Disabled key operations advertised.");
            RequireUnsupported(() => EcPoint.TryDerivePublicKey(curve, scalar, output, ref remaining));
            RequireUnsupported(() => EcPoint.IsValidPublicKey(curve, publicKey, ref remaining));
            RequireUnsupported(() => EcPoint.TryDeriveRawSecret(curve, scalar, publicKey, output, ref remaining));
            Require(remaining == 42 && Array.TrueForAll(output, b => b == 0xa5), "Disabled EC write.");
            return;
        }

        Require(EcPoint.GetSize(curve) == 65 && derive == 512 && validate == 1 && agree == 513,
            "P-256 key operation costs.");
        if (profile == "enabled")
        {
            // Standalone key operations are enabled independently of full-point arithmetic.
            RequireUnsupported(() => EcPoint.TryAdd(curve, publicKey, publicKey, output, ref remaining));
            RequireUnsupported(() => EcPoint.TryMultiply(curve, [], publicKey, output, ref remaining));
        }
        remaining = checked(derive + validate + agree);
        Require(EcPoint.TryDerivePublicKey(curve, scalar, output, ref remaining) &&
            output.AsSpan(0, 65).SequenceEqual(publicKey) && output[65] == 0xa5 &&
            remaining == validate + agree, "RFC 6979 public key mismatch.");
        Require(EcPoint.IsValidPublicKey(curve, publicKey, ref remaining) && remaining == agree,
            "P-256 public key rejected.");
        byte[] one = new byte[32];
        one[^1] = 1;
        Array.Fill(output, (byte)0xa5);
        Require(EcPoint.TryDeriveRawSecret(curve, one, publicKey, output, ref remaining) &&
            output.AsSpan(0, 32).SequenceEqual(publicKey.AsSpan(1, 32)) && output[32] == 0xa5 &&
            remaining == 0, "ECDH must write only the fixed-width X coordinate.");

        Array.Fill(output, (byte)0xa5);
        RequireOverflow(() => EcPoint.TryDerivePublicKey(curve, scalar, output, ref remaining));
        RequireOverflow(() => EcPoint.IsValidPublicKey(curve, publicKey, ref remaining));
        RequireOverflow(() => EcPoint.TryDeriveRawSecret(curve, one, publicKey, output, ref remaining));
        Require(remaining == 0 && Array.TrueForAll(output, b => b == 0xa5), "EC limit wrote output.");

        remaining = checked(derive + validate + agree);
        RequireArgumentError(() => EcPoint.TryDerivePublicKey(curve, scalar, output.AsSpan(0, 64),
            ref remaining));
        RequireArgumentError(() => EcPoint.TryDeriveRawSecret(curve, one, publicKey, output.AsSpan(0, 31),
            ref remaining));
        RequireArgumentError(() => EcPoint.TryDeriveRawSecret(curve, one, publicKey, one, ref remaining));
        Require(!EcPoint.IsValidPublicKey(curve, [], ref remaining) &&
            !EcPoint.TryDerivePublicKey(curve, [], output, ref remaining) &&
            !EcPoint.TryDeriveRawSecret(curve, one, [], output, ref remaining) &&
            remaining == derive + validate + agree, "Malformed key charged work.");
        byte[] offCurve = new byte[65];
        offCurve[0] = 4;
        Require(!EcPoint.TryDerivePublicKey(curve, new byte[32], output, ref remaining) &&
            !EcPoint.IsValidPublicKey(curve, offCurve, ref remaining) &&
            !EcPoint.TryDeriveRawSecret(curve, scalar, offCurve, output, ref remaining) &&
            remaining == 0 && Array.TrueForAll(output, b => b == 0xa5),
            "Invalid EC input accepted, mischarged or wrote output.");
    }

    private static void CheckEcPoints(bool full, string[] args)
    {
        // ICAO Doc 9303 Part 11 Appendix G.1, brainpoolP256r1.
        const EcCurve curve = EcCurve.BrainpoolP256;
        byte[] nonce = Convert.FromHexString(args[10]), generator = Convert.FromHexString(args[11]);
        byte[] shared = Convert.FromHexString(args[12]), mapped = Convert.FromHexString(args[13]);
        uint multiply = EcPoint.GetWork(curve, EcPointOperation.Multiply);
        uint add = EcPoint.GetWork(curve, EcPointOperation.Add);
        int length = EcPoint.GetSize(curve);
        byte[] scaled = new byte[65], output = new byte[66];
        Array.Fill(output, (byte)0xa5);
        uint remaining = 42;
        if (!full)
        {
            Require(length == 0 && multiply == 0 && add == 0, "Disabled point operations advertised.");
            RequireUnsupported(() => EcPoint.TryMultiply(curve, nonce, generator, output, ref remaining));
            RequireUnsupported(() => EcPoint.TryAdd(curve, generator, shared, output, ref remaining));
            Require(remaining == 42 && Array.TrueForAll(output, b => b == 0xa5), "Disabled point write.");
            return;
        }

        Require(length == 65 && multiply == 513 && add == 258, "Unexpected point dimensions.");
        remaining = multiply + add;
        RequireArgumentError(() => EcPoint.TryAdd(curve, generator, shared, generator, ref remaining));
        RequireArgumentError(() => EcPoint.TryAdd(curve, generator, shared, output.AsSpan(0, 64), ref remaining));
        Require(!EcPoint.TryAdd(curve, [], shared, output, ref remaining) &&
                remaining == multiply + add, "Empty point was charged.");
        Require(!EcPoint.TryMultiply(curve, nonce.AsSpan(1), generator, output, ref remaining) &&
                remaining == multiply + add, "Malformed scalar was charged.");
        Require(!EcPoint.TryMultiply(curve, new byte[32], generator, output, ref remaining) &&
                remaining == add, "Zero scalar work mismatch.");
        bool limited = false;
        try { EcPoint.TryMultiply(curve, nonce, generator, output, ref remaining); }
        catch (OverflowException) { limited = true; }
        Require(limited && remaining == add && Array.TrueForAll(output, b => b == 0xa5),
            "Insufficient work changed the budget or point.");

        remaining = multiply + add;
        Require(EcPoint.TryMultiply(curve, nonce, generator, scaled, ref remaining) && remaining == add,
            "Nonce multiplication failed.");
        Require(EcPoint.TryAdd(curve, scaled, shared, output, ref remaining) && remaining == 0 &&
                mapped.AsSpan().SequenceEqual(output.AsSpan(0, length)) && output[length] == 0xa5,
            "Mapped generator mismatch.");
    }
}
