// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>RSA signature verification, digest encoding and public-key arithmetic.</summary>
/// <remarks>Use unsigned, minimal big-endian key components for RSA operations.</remarks>
public static unsafe class Rsa
{
    internal const uint V15 = HostConstants.RsaV15;
    internal const uint Pss = HostConstants.RsaPss;

    /// <summary>Copy a public key and prepare it for repeated signature checks.</summary>
    /// <param name="modulus">Unsigned RSA modulus in big-endian order.</param>
    /// <param name="exponent">Unsigned public exponent in big-endian order.</param>
    /// <returns>Reusable key with private scratch storage. Dispose after the final check.</returns>
    /// <remarks>Dispose the returned key to wipe and release its native storage.</remarks>
    public static PreparedRsaPublicKey PreparePublicKey(ReadOnlySpan<byte> modulus,
        ReadOnlySpan<byte> exponent) => new(modulus, exponent);

    /// <summary>Check whether this build supports the modulus width in bits.</summary>
    /// <param name="bits">Bit length of the RSA modulus.</param>
    /// <returns>True if the native build supports this width.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The requested length is negative.</exception>
    public static bool IsModulusSupported(int bits)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bits);
        NativeAbi.CheckAbi();
        uint supported;
        FfiStatus.Check(NativeCrypto.TC_FFI_rsa_modulus_supported((nuint)bits, &supported),
            "RSA modulus width check");
        return supported != 0;
    }

    /// <summary>Check the odd exponent range in FIPS 186-5 A.1.1. Leading zeros are ignored.</summary>
    /// <param name="exponent">Unsigned public exponent in big-endian order.</param>
    /// <returns>True if the exponent is odd and within the required bounds.</returns>
    public static bool IsExponentInFipsRange(ReadOnlySpan<byte> exponent)
    {
        NativeAbi.CheckAbi();
        uint accepted;
        fixed (byte* e = exponent)
            FfiStatus.Check(NativeCrypto.TC_FFI_rsa_exponent_in_fips_range(
                new NativeBytes(e, exponent.Length), &accepted), "RSA exponent check");
        return accepted != 0;
    }

    /// <summary>Apply the RSA public operation and return the number of bytes written.</summary>
    /// <param name="modulus">Unsigned RSA modulus in big-endian order.</param>
    /// <param name="exponent">Unsigned public exponent in big-endian order.</param>
    /// <param name="input">Big-endian integer representative less than the modulus.</param>
    /// <param name="output">Space for a modulus-width result.</param>
    /// <returns>Number of bytes written.</returns>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    /// <remarks>
    /// Input must be exactly modulus.Length bytes and represent a value below the modulus.
    /// Supply at least that many disjoint output bytes. Only success writes the result.
    /// This step performs modular arithmetic. Use VerifyV15Digest or VerifyPssDigest for signatures.
    /// </remarks>
    public static int RawPublic(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent,
        ReadOnlySpan<byte> input, Span<byte> output)
    {
        NativeAbi.CheckAbi();
        nuint length = (nuint)modulus.Length;
        nuint size = NativeCrypto.TC_FFI_rsa_public_workspace_size(length);
        nuint alignment = NativeCrypto.TC_FFI_rsa_public_workspace_alignment(length);
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("RSA public operation or key width unavailable.");
        using var storage = new NativeWorkspaceStorage(size, alignment);
        var workspace = storage.View();
        fixed (byte* n = modulus)
        fixed (byte* e = exponent)
        fixed (byte* source = input)
        fixed (byte* destination = output)
        {
            int status = NativeCrypto.TC_FFI_rsa_raw_public(new NativeBytes(n, modulus.Length),
                new NativeBytes(e, exponent.Length), new NativeBytes(source, input.Length),
                destination, (nuint)output.Length, &workspace);
            FfiStatus.CheckEncoding(status, "RSA public operation", outputLimit: true);
        }
        return modulus.Length;
    }

    /// <summary>Encode a digest using EMSA-PKCS1-v1_5 in a disjoint, modulus-sized buffer.</summary>
    /// <param name="hash">Hash algorithm used for the message digest.</param>
    /// <param name="digest">Complete message digest for the selected hash.</param>
    /// <param name="encoded">Separate destination exactly as wide as the modulus.</param>
    public static void EncodeV15Digest(DigestAlgorithm hash, ReadOnlySpan<byte> digest,
        Span<byte> encoded) => EncodeDigest(V15, hash, 0, digest, [], encoded);

    /// <summary>Construct a modulus-width EMSA-PSS encoded message for signing.</summary>
    /// <param name="hash">Hash algorithm used for the message digest.</param>
    /// <param name="mgfHash">Hash for MGF1 mask generation.</param>
    /// <param name="digest">Complete message digest for the selected hash.</param>
    /// <param name="salt">Fresh PSS salt for this signature.</param>
    /// <param name="encoded">Separate destination exactly as wide as the modulus.</param>
    /// <remarks>Supply fresh random salt for signing. The salt length in bytes follows the protocol.</remarks>
    public static void EncodePssDigest(DigestAlgorithm hash, DigestAlgorithm mgfHash,
        ReadOnlySpan<byte> digest, ReadOnlySpan<byte> salt, Span<byte> encoded) =>
        EncodeDigest(Pss, hash, mgfHash, digest, salt, encoded);

    private static void EncodeDigest(uint scheme, DigestAlgorithm hash, DigestAlgorithm mgfHash,
        ReadOnlySpan<byte> digest, ReadOnlySpan<byte> salt, Span<byte> encoded)
    {
        NativeAbi.CheckAbi();
        fixed (byte* d = digest)
        fixed (byte* s = salt)
        fixed (byte* destination = encoded)
        {
            int status = NativeCrypto.TC_FFI_rsa_encode_digest(scheme, hash, mgfHash,
                new NativeBytes(d, digest.Length), new NativeBytes(s, salt.Length),
                destination, (nuint)encoded.Length);
            FfiStatus.CheckEncoding(status, "RSA digest");
        }
    }

    /// <summary>Return false for an invalid PKCS #1 v1.5 signature or malformed key.</summary>
    /// <param name="hash">Hash algorithm used for the message digest.</param>
    /// <param name="modulus">Unsigned RSA modulus in big-endian order.</param>
    /// <param name="exponent">Unsigned public exponent in big-endian order.</param>
    /// <param name="digest">Complete message digest for the selected hash.</param>
    /// <param name="signature">Modulus-width signature, big-endian.</param>
    /// <returns>True when the signature verifies against this key and digest.</returns>
    public static bool VerifyV15Digest(DigestAlgorithm hash, ReadOnlySpan<byte> modulus,
        ReadOnlySpan<byte> exponent, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature) =>
        VerifyDigest(V15, hash, 0, 0, modulus, exponent, digest, signature);

    /// <summary>Verify PSS with an explicit MGF1 hash and expected salt length in bytes.</summary>
    /// <param name="hash">Hash algorithm used for the message digest.</param>
    /// <param name="mgfHash">Hash for MGF1 mask generation.</param>
    /// <param name="saltLength">Expected PSS salt length in bytes.</param>
    /// <param name="modulus">Unsigned RSA modulus in big-endian order.</param>
    /// <param name="exponent">Unsigned public exponent in big-endian order.</param>
    /// <param name="digest">Complete message digest for the selected hash.</param>
    /// <param name="signature">Modulus-width signature, big-endian.</param>
    /// <returns>True when the signature verifies against this key and digest.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The PSS salt length is negative.</exception>
    public static bool VerifyPssDigest(DigestAlgorithm hash, DigestAlgorithm mgfHash, int saltLength,
        ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent, ReadOnlySpan<byte> digest,
        ReadOnlySpan<byte> signature)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(saltLength);
        return VerifyDigest(Pss, hash, mgfHash, (nuint)saltLength, modulus, exponent, digest, signature);
    }

    private static bool VerifyDigest(uint scheme, DigestAlgorithm hash, DigestAlgorithm mgfHash,
        nuint saltLength, ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent,
        ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature)
    {
        NativeAbi.CheckAbi();
        nuint length = (nuint)modulus.Length;
        nuint size = NativeCrypto.TC_FFI_rsa_workspace_size(scheme, length);
        nuint alignment = NativeCrypto.TC_FFI_rsa_workspace_alignment(scheme, length);
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("RSA scheme or key width unavailable.");
        // Pinning an empty span produces a null pointer, which the native API
        // distinguishes from an invalid exponent or a truncated signature.
        if (exponent.IsEmpty || signature.IsEmpty)
            return false;
        using var storage = new NativeWorkspaceStorage(size, alignment);
        var workspace = storage.View();
        fixed (byte* n = modulus)
        fixed (byte* e = exponent)
        fixed (byte* d = digest)
        fixed (byte* s = signature)
        {
            int status = NativeCrypto.TC_FFI_rsa_verify_digest(scheme, hash, mgfHash, saltLength,
                n, length, e, (nuint)exponent.Length, d, (nuint)digest.Length,
                s, (nuint)signature.Length, &workspace);
            return FfiStatus.TryResult(status, "RSA verification");
        }
    }
}

/// <summary>A public key with cached RSA arithmetic and reusable verification scratch.</summary>
/// <remarks>Calls on one key run serially. Keep the digest and signature stable through each call.</remarks>
public sealed unsafe class PreparedRsaPublicKey : IDisposable
{
    private readonly NativeWorkspaceStorage storage;

    internal PreparedRsaPublicKey(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent)
    {
        NativeAbi.CheckAbi();
        nuint length = (nuint)modulus.Length;
        nuint size = NativeCrypto.TC_FFI_rsa_prepared_size(length);
        nuint alignment = NativeCrypto.TC_FFI_rsa_prepared_alignment(length);
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("RSA key preparation or key width unavailable.");
        storage = new NativeWorkspaceStorage(size, alignment);
        try
        {
            var workspace = storage.View();
            fixed (byte* n = modulus)
            fixed (byte* e = exponent)
                FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_rsa_prepare_public_key(&workspace,
                    new NativeBytes(n, modulus.Length), new NativeBytes(e, exponent.Length)),
                    "RSA public key");
            GC.KeepAlive(storage);
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    /// <summary>Work units for one public exponentiation, excluding hashing and padding checks.</summary>
    public uint PublicWork
    {
        get
        {
            lock (storage)
            {
                ObjectDisposedException.ThrowIf(storage.IsClosed, this);
                var workspace = storage.View();
                uint work;
                FfiStatus.Check(NativeCrypto.TC_FFI_rsa_prepared_public_work(&workspace, &work),
                    "RSA public work query");
                return work;
            }
        }
    }

    /// <summary>Return false when the PKCS #1 v1.5 signature fails to verify.</summary>
    /// <param name="hash">Hash algorithm used for the message digest.</param>
    /// <param name="digest">Complete message digest for the selected hash.</param>
    /// <param name="signature">Modulus-width signature, big-endian.</param>
    /// <returns>True when the signature verifies against this key and digest.</returns>
    public bool VerifyV15Digest(DigestAlgorithm hash, ReadOnlySpan<byte> digest,
        ReadOnlySpan<byte> signature) => VerifyDigest(Rsa.V15, hash, 0, 0, digest, signature);

    /// <summary>Verify PSS with the protocol's MGF1 hash and expected salt length in bytes.</summary>
    /// <param name="hash">Hash algorithm used for the message digest.</param>
    /// <param name="mgfHash">Hash for MGF1 mask generation.</param>
    /// <param name="saltLength">Expected PSS salt length in bytes.</param>
    /// <param name="digest">Complete message digest for the selected hash.</param>
    /// <param name="signature">Modulus-width signature, big-endian.</param>
    /// <returns>True when the signature verifies against this key and digest.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The PSS salt length is negative.</exception>
    public bool VerifyPssDigest(DigestAlgorithm hash, DigestAlgorithm mgfHash, int saltLength,
        ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(saltLength);
        return VerifyDigest(Rsa.Pss, hash, mgfHash, (nuint)saltLength, digest, signature);
    }

    private bool VerifyDigest(uint scheme, DigestAlgorithm hash, DigestAlgorithm mgfHash,
        nuint saltLength, ReadOnlySpan<byte> digest, ReadOnlySpan<byte> signature)
    {
        // Verification mutates the scratch area shared by both schemes.
        lock (storage)
        {
            ObjectDisposedException.ThrowIf(storage.IsClosed, this);
            if (signature.IsEmpty)
                return false;
            var workspace = storage.View();
            fixed (byte* d = digest)
            fixed (byte* s = signature)
            {
                int status = NativeCrypto.TC_FFI_rsa_verify_prepared(&workspace, scheme, hash,
                    mgfHash, saltLength, new NativeBytes(d, digest.Length),
                    new NativeBytes(s, signature.Length));
                return FfiStatus.TryResult(status, "RSA verification");
            }
        }
    }

    /// <summary>Wipe the public key, cache and scratch, then release the native storage.</summary>
    public void Dispose()
    {
        lock (storage)
        {
            if (storage.IsClosed)
                return;
            try
            {
                var workspace = storage.View();
                FfiStatus.Check(NativeCrypto.TC_FFI_rsa_prepared_clear(&workspace),
                    "RSA prepared key cleanup");
            }
            finally
            {
                storage.Dispose();
            }
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_rsa_prepared_size(nuint modulusLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_rsa_prepared_alignment(nuint modulusLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_prepare_public_key(NativeWorkspace* storage,
        NativeBytes modulus, NativeBytes exponent);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_prepared_public_work(NativeWorkspace* storage, uint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_verify_prepared(NativeWorkspace* storage, uint scheme,
        DigestAlgorithm hash, DigestAlgorithm mgfHash, nuint saltLength, NativeBytes digest,
        NativeBytes signature);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_prepared_clear(NativeWorkspace* storage);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_modulus_supported(nuint bits, uint* supported);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_exponent_in_fips_range(NativeBytes exponent, uint* accepted);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_rsa_public_workspace_size(nuint modulusLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_rsa_public_workspace_alignment(nuint modulusLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_raw_public(NativeBytes modulus, NativeBytes exponent,
        NativeBytes input, byte* output, nuint capacity, NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_encode_digest(uint scheme, DigestAlgorithm hash,
        DigestAlgorithm mgfHash, NativeBytes digest, NativeBytes salt, byte* encoded, nuint modulusLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_rsa_workspace_size(uint scheme, nuint modulusLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_rsa_workspace_alignment(uint scheme, nuint modulusLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_verify_digest(uint scheme, DigestAlgorithm hash,
        DigestAlgorithm mgfHash, nuint saltLength, byte* modulus, nuint modulusLength,
        byte* exponent, nuint exponentLength, byte* digest, nuint digestLength,
        byte* signature, nuint signatureLength, NativeWorkspace* workspace);
}
