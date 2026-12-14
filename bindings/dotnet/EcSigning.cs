// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

public static unsafe partial class EcPoint
{
    /// <summary>Generate a private scalar and an uncompressed SEC 1 public point.
    /// For P-256 supply 32 and 65 bytes respectively. Clear the scalar after use.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="privateKey">Destination for one fixed-width private scalar. Clear after use.</param>
    /// <param name="publicKey">Destination for the uncompressed SEC 1 public point.</param>
    /// <param name="remaining">Work units available on entry and left on return.</param>
    /// <param name="attempts">Upper bound on random candidate trials.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <remarks>By default the OS supplies cryptographic randomness. A custom source
    /// must fill every request with fresh bytes and leave all arguments unchanged.</remarks>
    public static void GenerateKeyPair(EcCurve curve, Span<byte> privateKey, Span<byte> publicKey,
        ref uint remaining, nuint attempts = 64, DrbgEntropy? entropy = null)
    {
        NativeAbi.CheckAbi();
        using var source = new Drbg.Source(entropy);
        Entropy descriptor = source.Descriptor;
        fixed (byte* secret = privateKey, point = publicKey)
        fixed (uint* work = &remaining)
            FfiStatus.Check(NativeCrypto.TC_FFI_ec_generate_key_pair(curve,
                new() { Data = secret, Capacity = (nuint)privateKey.Length },
                new() { Data = point, Capacity = (nuint)publicKey.Length },
                &descriptor, attempts, work), "EC key generation");
    }
}

public static unsafe partial class Ecdsa
{
    /// <summary>Sign a digest using RFC 6979. Supply the algorithm used to compute the digest,
    /// the private scalar and matching SEC 1 point. The result is fixed-width r followed by s.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="hash">Hash used to compute the digest and derive the nonce.</param>
    /// <param name="privateKey">Fixed-width big-endian private scalar. Clear after use.</param>
    /// <param name="publicKey">Matching uncompressed SEC 1 point.</param>
    /// <param name="digest">Precomputed message digest.</param>
    /// <param name="signature">Destination for fixed-width r followed by s, both big-endian.</param>
    /// <param name="remaining">Work units available on entry and left on return.</param>
    /// <param name="attempts">Upper bound on random candidate trials.</param>
    public static void SignDigest(EcCurve curve, DigestAlgorithm hash, ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> digest, Span<byte> signature,
        ref uint remaining, nuint attempts = 64)
    {
        NativeAbi.CheckAbi();
        fixed (byte* secret = privateKey, point = publicKey, input = digest, output = signature)
        fixed (uint* work = &remaining)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_ecdsa_sign_digest(curve, hash,
                new(secret, privateKey.Length), new(point, publicKey.Length), new(input, digest.Length),
                new() { Data = output, Capacity = (nuint)signature.Length }, attempts, work), "ECDSA signing");
    }

    /// <summary>Sign a digest with a fresh random nonce and write fixed-width r followed by s.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="privateKey">Fixed-width big-endian private scalar. Clear after use.</param>
    /// <param name="publicKey">Matching uncompressed SEC 1 point.</param>
    /// <param name="digest">Precomputed message digest.</param>
    /// <param name="signature">Destination for fixed-width r followed by s, both big-endian.</param>
    /// <param name="remaining">Work units available on entry and left on return.</param>
    /// <param name="attempts">Upper bound on random candidate trials.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <remarks>By default the OS supplies cryptographic randomness. A custom source
    /// must fill every request with fresh bytes and leave all arguments unchanged.</remarks>
    public static void SignDigestRandom(EcCurve curve, ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> digest, Span<byte> signature,
        ref uint remaining, nuint attempts = 64, DrbgEntropy? entropy = null)
    {
        NativeAbi.CheckAbi();
        using var source = new Drbg.Source(entropy);
        Entropy descriptor = source.Descriptor;
        fixed (byte* secret = privateKey, point = publicKey, input = digest, output = signature)
        fixed (uint* work = &remaining)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_ecdsa_sign_digest_external_random(curve,
                new(secret, privateKey.Length), new(point, publicKey.Length), new(input, digest.Length),
                new() { Data = output, Capacity = (nuint)signature.Length }, &descriptor, attempts, work),
                "Randomized ECDSA signing");
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_ec_generate_key_pair(EcCurve curve,
        NativeWorkspace privateKey, NativeWorkspace publicKey, Entropy* entropy, nuint attempts, uint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_ecdsa_sign_digest(EcCurve curve, DigestAlgorithm hash,
        NativeBytes privateKey, NativeBytes publicKey, NativeBytes digest, NativeWorkspace signature,
        nuint attempts, uint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_ecdsa_sign_digest_external_random(EcCurve curve,
        NativeBytes privateKey, NativeBytes publicKey, NativeBytes digest, NativeWorkspace signature,
        Entropy* entropy, nuint attempts, uint* work);
}
