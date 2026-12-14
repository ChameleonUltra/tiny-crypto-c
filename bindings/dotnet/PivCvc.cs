// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Role encoded by tag 5F4C of a PIV card verifiable certificate.</summary>
public enum PivCvcRole : byte
{
    /// <summary>Secure messaging key of the card application.</summary>
    CardApplication = NativeConstants.PivCvcCardApplication,
    /// <summary>Key that signs a card application certificate.</summary>
    Intermediate = NativeConstants.PivCvcIntermediate
}

/// <summary>Borrowed fields of a PIV card verifiable certificate (CVC).
/// Keep the encoded certificate unchanged while reading these fields.</summary>
public readonly unsafe ref struct PivCvc
{
    internal const int LayoutEntries = 22;

    /// <summary>Original bytes covered by the signature.</summary>
    public ReadOnlySpan<byte> SignedData { get; }
    /// <summary>Eight-byte issuer identifier.</summary>
    public ReadOnlySpan<byte> Issuer { get; }
    /// <summary>Card UUID or eight-byte intermediate identifier.</summary>
    public ReadOnlySpan<byte> Subject { get; }
    /// <summary>Curve object identifier contents.</summary>
    public ReadOnlySpan<byte> CurveOid { get; }
    /// <summary>Uncompressed elliptic curve point.</summary>
    public ReadOnlySpan<byte> PublicKey { get; }
    /// <summary>Signature algorithm and its original parameters.</summary>
    public DerAlgorithmIdentifier SignatureAlgorithm { get; }
    /// <summary>Signature bytes.</summary>
    public ReadOnlySpan<byte> Signature { get; }
    /// <summary>ECDSA components. Both are empty for an RSA signature.</summary>
    public DerEcdsaSignature Ecdsa { get; }
    /// <summary>Size of the subject's elliptic curve in bits.</summary>
    public int KeyBits { get; }
    /// <summary>Card application or intermediate.</summary>
    public PivCvcRole Role { get; }

    internal PivCvc(ReadOnlySpan<byte> card, scoped ReadOnlySpan<nuint> layout)
    {
        SignedData = ParsedFields.Field(card, layout, 0);
        Issuer = ParsedFields.Field(card, layout, 2);
        Subject = ParsedFields.Field(card, layout, 4);
        CurveOid = ParsedFields.Field(card, layout, 6);
        PublicKey = ParsedFields.Field(card, layout, 8);
        SignatureAlgorithm = new DerAlgorithmIdentifier(card, layout, 10);
        Signature = ParsedFields.Field(card, layout, 14);
        Ecdsa = new DerEcdsaSignature(card, layout, 16);
        KeyBits = checked((int)layout[20]);
        Role = checked((PivCvcRole)layout[21]);
    }

    /// <summary>Parse one complete 7F21 certificate. Use <see cref="Validation.ValidatePivCvc"/>
    /// to check the signer and the chain before trusting the public key.</summary>
    /// <param name="encoded">Card-verifiable certificate including the 7F21 tag.</param>
    /// <returns>Unverified fields backed by the certificate bytes.</returns>
    public static PivCvc Read(ReadOnlySpan<byte> encoded)
    {
        NativeAbi.CheckAbi();
        var layout = new nuint[LayoutEntries];
        fixed (byte* input = encoded)
        fixed (nuint* row = layout)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_cvc_read(
                new(input, encoded.Length), row, LayoutEntries), "PIV CVC");
        return new(encoded, layout);
    }

    /// <summary>Verify a card CVC under a previously validated DER content signer.
    /// Choose P-256 or P-384 from the negotiated suite. Supply the intermediate CVC
    /// for a two-link chain and a 16-byte expected UUID to bind the card identity.
    /// An empty UUID omits that check. False leaves verified empty.
    /// Resource exhaustion raises OverflowException.</summary>
    /// <param name="card">Encoded card CVC.</param>
    /// <param name="signer">Previously validated DER content signer certificate.</param>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="verified">Verified view of the card CVC on success, empty on failure.</param>
    /// <param name="remaining">Unused work units after verification.</param>
    /// <param name="intermediate">Intermediate CVC for a two-link chain. Empty for a direct issuer.</param>
    /// <param name="expectedUuid">Expected 16-byte UUID. Empty omits the identity comparison.</param>
    /// <returns>True if the CVC chain and requested identity checks pass.</returns>
    /// <exception cref="OverflowException">The verification exhausted a configured limit.</exception>
    public static bool TryVerifyChain(ReadOnlySpan<byte> card, scoped ReadOnlySpan<byte> signer,
        EcCurve curve, ParseLimits limits, out PivCvc verified, out nuint remaining,
        scoped ReadOnlySpan<byte> intermediate = default, scoped ReadOnlySpan<byte> expectedUuid = default)
    {
        NativeAbi.CheckAbi();
        var layout = new nuint[LayoutEntries];
        nuint work = limits.Work;
        fixed (byte* input = card, issuer = signer, middle = intermediate, uuid = expectedUuid)
        fixed (nuint* row = layout)
        {
            int status = NativeCrypto.TC_FFI_piv_cvc_chain_verify(new(input, card.Length),
                new(middle, intermediate.Length), new(uuid, expectedUuid.Length), new(issuer, signer.Length),
                curve, limits.Native, &work, row, LayoutEntries);
            remaining = work;
            bool valid = FfiStatus.TryResult(status, "PIV CVC chain");
            verified = valid ? new PivCvc(card, layout) : default;
            return valid;
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_cvc_read(NativeBytes card, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_cvc_chain_verify(NativeBytes card, NativeBytes intermediate,
        NativeBytes expectedUuid, NativeBytes signer, EcCurve curve, Limits limits,
        nuint* work, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_cvc_validate(NativeBytes card, NativeBytes intermediate,
        NativeBytes expectedUuid, NativeBytes signer, EcCurve curve, CardProfile profile,
        NativeTrust* trust, nuint* work, NativeWorkspace* workspace, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_content_signer_validate(NativeBytes signer, CardProfile profile,
        NativeTrust* trust, nuint work, NativeWorkspace* workspace, NativeValidationReport* report);
}
