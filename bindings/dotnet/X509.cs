// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Certificate signature checks and extension readers. For each extension supply the DER value
/// inside extnValue and keep it unchanged while using borrowed fields. These readers check
/// encoding under the supplied limits. Use Validation.ValidateCertificate for a trust decision.</summary>
public static unsafe partial class X509
{
    /// <summary>Read DER SubjectPublicKeyInfo. Keep the input unchanged while using
    /// the result. Check EC point membership separately before key agreement.</summary>
    /// <param name="encoded">Complete DER SubjectPublicKeyInfo.</param>
    /// <returns>Public key fields borrowed from the original encoding.</returns>
    public static X509PublicKey ReadSubjectPublicKey(ReadOnlySpan<byte> encoded)
    {
        NativeAbi.CheckAbi();
        var layout = new nuint[15];
        fixed (byte* data = encoded)
        fixed (nuint* fields = layout)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_x509_subject_public_key(
                new(data, encoded.Length), fields, (nuint)layout.Length), "X.509 SubjectPublicKeyInfo");
        return new X509PublicKey(encoded, layout.AsSpan(0, 12), layout.AsSpan(12));
    }

    /// <summary>Verify up to 128 ordered segments using a complete DER AlgorithmIdentifier
    /// and SubjectPublicKeyInfo. Pass signature bytes without the BIT STRING wrapper.</summary>
    /// <param name="parts">Up to 128 message fragments in signed order.</param>
    /// <param name="algorithm">DER signature AlgorithmIdentifier including parameters.</param>
    /// <param name="signature">Raw signature bytes without the BIT STRING wrapper.</param>
    /// <param name="spki">DER SubjectPublicKeyInfo containing the verification key.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="remaining">Unused work units after this check.</param>
    /// <returns>True when the supplied key verifies the signature.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The message has too many fragments.</exception>
    public static bool VerifyMessage(ReadOnlySpan<ReadOnlyMemory<byte>> parts,
        ReadOnlySpan<byte> algorithm, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> spki,
        nuint work, out nuint remaining)
    {
        if (parts.Length > ValidationTrust.MaxParts)
            throw new ArgumentOutOfRangeException(nameof(parts));
        NativeAbi.CheckAbi();
        using var pins = new PinnedParts(parts);
        fixed (NativeBytes* segments = pins.Descriptors)
        fixed (byte* identifier = algorithm, value = signature, key = spki)
        {
            int status = NativeCrypto.TC_FFI_x509_verify_message(segments, (nuint)parts.Length,
                new(identifier, algorithm.Length), new(value, signature.Length), new(key, spki.Length), &work);
            remaining = work;
            return FfiStatus.TryResult(status, "X.509 message signature");
        }
    }

    /// <summary>Verify a precomputed digest using a complete DER AlgorithmIdentifier
    /// and SubjectPublicKeyInfo. Pass signature bytes without the BIT STRING wrapper.</summary>
    /// <param name="digest">Full digest computed with the declared hash algorithm.</param>
    /// <param name="algorithm">DER signature AlgorithmIdentifier including parameters.</param>
    /// <param name="signature">Raw signature bytes without the BIT STRING wrapper.</param>
    /// <param name="spki">DER SubjectPublicKeyInfo containing the verification key.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="remaining">Unused work units after this check.</param>
    /// <returns>True when the supplied key verifies the signature.</returns>
    public static bool VerifyDigest(ReadOnlySpan<byte> digest, ReadOnlySpan<byte> algorithm,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> spki, nuint work, out nuint remaining)
    {
        NativeAbi.CheckAbi();
        fixed (byte* hash = digest, identifier = algorithm, value = signature, key = spki)
        {
            int status = NativeCrypto.TC_FFI_x509_verify_digest(new(hash, digest.Length),
                new(identifier, algorithm.Length), new(value, signature.Length), new(key, spki.Length), &work);
            remaining = work;
            return FfiStatus.TryResult(status, "X.509 digest signature");
        }
    }

    /// <summary>Compare the DER issuer Name and verify the signature under a DER
    /// SubjectPublicKeyInfo. Check authorization and path trust separately.</summary>
    /// <param name="certificate">Complete DER certificate.</param>
    /// <param name="issuerName">DER Name of the proposed issuer.</param>
    /// <param name="spki">DER SubjectPublicKeyInfo containing the verification key.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="remaining">Unused work units after this check.</param>
    /// <returns>True when the issuer name matches and the signature verifies.</returns>
    public static bool CheckIssuer(ReadOnlySpan<byte> certificate, ReadOnlySpan<byte> issuerName,
        ReadOnlySpan<byte> spki, ParseLimits limits, out nuint remaining)
    {
        NativeAbi.CheckAbi();
        nuint work = limits.Work;
        fixed (byte* leaf = certificate, name = issuerName, key = spki)
        {
            int status = NativeCrypto.TC_FFI_x509_issuer_check(new(leaf, certificate.Length),
                new(name, issuerName.Length), new(key, spki.Length), limits.Native, &work);
            remaining = work;
            return FfiStatus.TryResult(status, "X.509 issuer link");
        }
    }

    /// <summary>
    /// Verify a certificate signature with the public key in the supplied issuer certificate.
    /// Returns false for a malformed certificate or an invalid signature. Use
    /// <see cref="Validation.ValidateCertificate"/> for a trust decision.
    /// </summary>
    /// <returns>True if the supplied issuer key verifies the certificate signature.</returns>
    /// <param name="certificate">Complete DER certificate whose signature is checked.</param>
    /// <param name="issuer">Complete DER certificate containing the candidate issuer key.</param>
    /// <param name="limits">Parsing limits and work available for this call.</param>
    /// <param name="remaining">Unspent work after processing the input and signature.</param>
    /// <exception cref="ArgumentException">Invalid arguments.</exception>
    /// <exception cref="OverflowException">A parser or work limit was exceeded.</exception>
    /// <exception cref="NotSupportedException">The verifier or required algorithm is unavailable.</exception>
    public static bool VerifySignature(ReadOnlySpan<byte> certificate, ReadOnlySpan<byte> issuer,
        ParseLimits limits, out nuint remaining)
    {
        NativeAbi.CheckAbi();
        nuint work = limits.Work;
        fixed (byte* leaf = certificate)
        fixed (byte* signer = issuer)
        {
            int status = NativeCrypto.TC_FFI_x509_verify_signature(
                new NativeBytes(leaf, certificate.Length), new NativeBytes(signer, issuer.Length),
                limits.Native, &work);
            remaining = work;
            return FfiStatus.TryResult(status, "X.509 signature verification");
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_subject_public_key(NativeBytes encoded,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_verify_message(NativeBytes* parts, nuint count,
        NativeBytes algorithm, NativeBytes signature, NativeBytes spki, nuint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_verify_digest(NativeBytes digest,
        NativeBytes algorithm, NativeBytes signature, NativeBytes spki, nuint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_issuer_check(NativeBytes certificate,
        NativeBytes issuerName, NativeBytes spki, Limits limits, nuint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_verify_signature(NativeBytes certificate,
        NativeBytes issuer, Limits limits, nuint* work);
}
