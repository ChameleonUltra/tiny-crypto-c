// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Hash algorithms available through the native digest API.</summary>
public enum DigestAlgorithm : uint
{
    /// <summary>SHA-1, with a 20-byte digest. Use only when required for interoperability.</summary>
    Sha1 = 1,
    /// <summary>SHA-224, with a 28-byte digest.</summary>
    Sha224,
    /// <summary>SHA-256, with a 32-byte digest.</summary>
    Sha256,
    /// <summary>SHA-384, with a 48-byte digest.</summary>
    Sha384,
    /// <summary>SHA-512, with a 64-byte digest.</summary>
    Sha512,
    /// <summary>MD5 for legacy checksums only.</summary>
    Md5,
}

/// <summary>Computes one-shot digests using the full native profile.</summary>
public static unsafe class Digest
{
    /// <summary>Gets the number of bytes needed to store the digest.</summary>
    /// <param name="algorithm">The hash algorithm to query.</param>
    /// <returns>The digest length in bytes, or zero if the algorithm is unavailable.</returns>
    public static int GetSize(DigestAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_digest_size(algorithm));
    }

    /// <summary>Hashes the input into a caller-provided buffer, which can overlap the input.</summary>
    /// <param name="algorithm">The hash algorithm to use.</param>
    /// <param name="input">The bytes to hash. This span may be empty.</param>
    /// <param name="output">The destination. Only the digest bytes are written on success.</param>
    /// <returns>The number of bytes written.</returns>
    /// <exception cref="ArgumentException">The output is shorter than the digest.</exception>
    /// <exception cref="NotSupportedException">The algorithm is unavailable.</exception>
    /// <exception cref="InvalidOperationException">The native digest operation failed.</exception>
    public static int Compute(DigestAlgorithm algorithm, ReadOnlySpan<byte> input, Span<byte> output)
    {
        int size = GetSize(algorithm);
        if (size == 0)
            throw new NotSupportedException($"The native library does not enable {algorithm}.");
        if (output.Length < size)
            throw new ArgumentException($"The digest needs {size} output bytes.", nameof(output));
        fixed (byte* data = input)
        fixed (byte* result = output)
        {
            int status = NativeCrypto.TC_FFI_digest(algorithm, data, (nuint)input.Length,
                result, (nuint)output.Length);
            FfiStatus.Check(status, "Digest", outputLimit: true);
        }
        return size;
    }
}

/// <summary>Curves for ECDSA verification and full point arithmetic.</summary>
public enum EcCurve : uint
{
    /// <summary>NIST P-192. Use only when required for interoperability.</summary>
    P192 = 192,
    /// <summary>NIST P-256.</summary>
    P256 = 256,
    /// <summary>NIST P-384.</summary>
    P384 = 384,
    /// <summary>NIST P-521.</summary>
    P521 = 521,
    /// <summary>brainpoolP256r1.</summary>
    BrainpoolP256 = 1256,
    /// <summary>brainpoolP384r1.</summary>
    BrainpoolP384 = 1384,
    /// <summary>brainpoolP512r1.</summary>
    BrainpoolP512 = 1512,
}

/// <summary>Signs and verifies precomputed digests using ECDSA.</summary>
public static unsafe partial class Ecdsa
{
    /// <summary>Verifies a signature over a precomputed digest.</summary>
    /// <param name="curve">The curve of the signing key.</param>
    /// <param name="publicKey">An uncompressed SEC 1 public key starting with <c>04</c>.</param>
    /// <param name="digest">The digest of the signed message.</param>
    /// <param name="signature">The fixed-width big-endian signature scalars, <c>r</c> followed by <c>s</c>.</param>
    /// <returns><see langword="true"/> for a valid signature. Malformed keys and signatures return <see langword="false"/>.</returns>
    /// <exception cref="ArgumentException">The digest is empty.</exception>
    /// <exception cref="NotSupportedException">The curve is unavailable.</exception>
    /// <exception cref="InvalidOperationException">The native verification operation failed.</exception>
    public static bool VerifyDigest(EcCurve curve, ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature)
    {
        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_ecdsa_workspace_size(curve);
        nuint alignment = NativeCrypto.TC_FFI_ecdsa_workspace_alignment(curve);
        if (size == 0 || alignment == 0)
            throw new NotSupportedException($"The native library does not enable {curve} verification.");

        // An empty pinned span becomes a null pointer, which the ABI treats as an argument error.
        if (digest.IsEmpty)
            throw new ArgumentException("Provide the digest of the signed message.", nameof(digest));
        if (publicKey.IsEmpty || signature.IsEmpty)
            return false;

        using var storage = new NativeWorkspaceStorage(size, alignment);
        var workspace = storage.View();
        fixed (byte* key = publicKey)
        fixed (byte* hash = digest)
        fixed (byte* rawSignature = signature)
        {
            int status = NativeCrypto.TC_FFI_ecdsa_verify(curve, key, (nuint)publicKey.Length,
                hash, (nuint)digest.Length, rawSignature, (nuint)signature.Length, &workspace);
            return FfiStatus.TryResult(status, "ECDSA verification");
        }
    }
}

/// <summary>Incremental transmission checksums using raw registers.</summary>
public static unsafe class Crc
{
    /// <summary>Return the updated raw 16-bit register.</summary>
    /// <param name="crc">Raw register from the preceding chunk or the protocol’s initial value.</param>
    /// <param name="data">Next bytes in transmission order.</param>
    /// <returns>Updated register to pass to the next chunk, before finalization.</returns>
    public static ushort Update16(ushort crc, ReadOnlySpan<byte> data)
    {
        NativeAbi.CheckAbi();
        fixed (byte* input = data)
            Check(NativeCrypto.TC_FFI_crc16_update(&crc, input, (nuint)data.Length));
        return crc;
    }

    /// <summary>Return the updated raw 32-bit register.</summary>
    /// <param name="crc">Raw register from the preceding chunk or the protocol’s initial value.</param>
    /// <param name="data">Next bytes in transmission order.</param>
    /// <returns>Updated register to pass to the next chunk, before finalization.</returns>
    public static uint Update32(uint crc, ReadOnlySpan<byte> data)
    {
        NativeAbi.CheckAbi();
        fixed (byte* input = data)
            Check(NativeCrypto.TC_FFI_crc32_update(&crc, input, (nuint)data.Length));
        return crc;
    }

    private static void Check(int status) =>
        FfiStatus.Check(status, "CRC");
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_crc16_update(ushort* crc, byte* data, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_crc32_update(uint* crc, byte* data, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_digest_size(DigestAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_digest(DigestAlgorithm algorithm, byte* data,
        nuint size, byte* output, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_ecdsa_workspace_size(EcCurve curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_ecdsa_workspace_alignment(EcCurve curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_ecdsa_verify(EcCurve curve, byte* publicKey,
        nuint publicKeySize, byte* digest, nuint digestSize, byte* signature,
        nuint signatureSize, NativeWorkspace* workspace);
}
