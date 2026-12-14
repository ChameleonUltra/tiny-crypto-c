// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Public key fields borrowed from DER SubjectPublicKeyInfo or a trust anchor.</summary>
public readonly ref struct X509PublicKey
{
    /// <summary>Key algorithm and its encoded parameters.</summary>
    public DerAlgorithmIdentifier Algorithm { get; }
    /// <summary>Public key BIT STRING payload.</summary>
    public ReadOnlySpan<byte> Key { get; }
    /// <summary>RSA modulus, or empty for other key types.</summary>
    public ReadOnlySpan<byte> Modulus { get; }
    /// <summary>RSA public exponent, or empty for other key types.</summary>
    public ReadOnlySpan<byte> Exponent { get; }
    /// <summary>Named curve identifier contents, or empty if absent.</summary>
    public ReadOnlySpan<byte> CurveOid { get; }
    /// <summary>Native key type, such as NativeConstants.KeyRsa or NativeConstants.KeyUnknown.</summary>
    public uint Type { get; }
    /// <summary>Native curve identifier, such as NativeConstants.EcP256. Values differ from EcCurve.</summary>
    public uint Curve { get; }
    /// <summary>Key size in bits, or zero when unknown.</summary>
    public int Bits { get; }

    internal X509PublicKey(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row,
        scoped ReadOnlySpan<nuint> metadata)
    {
        Algorithm = new DerAlgorithmIdentifier(input, row, 0);
        Key = ParsedFields.Field(input, row, 4);
        Modulus = ParsedFields.Field(input, row, 6);
        Exponent = ParsedFields.Field(input, row, 8);
        CurveOid = ParsedFields.Field(input, row, 10);
        Type = checked((uint)metadata[0]);
        Curve = checked((uint)metadata[1]);
        Bits = checked((int)metadata[2]);
    }
}

/// <summary>One parsed anchor with normalized path controls. The application selects trusted sources.</summary>
public readonly ref struct X509TrustAnchor
{
    /// <summary>DER name of the anchor, or empty for TrustAnchorInfo without certPath.</summary>
    public ReadOnlySpan<byte> Name { get; }
    /// <summary>Public key parameters.</summary>
    public X509PublicKey PublicKey { get; }
    /// <summary>Permitted and excluded subtrees for path validation.</summary>
    public X509NameConstraints Names { get; }
    /// <summary>Key identifier contents.</summary>
    public ReadOnlySpan<byte> KeyId { get; }
    /// <summary>Optional title bytes.</summary>
    public ReadOnlySpan<byte> Title { get; }
    /// <summary>Optional title language tag.</summary>
    public ReadOnlySpan<byte> TitleLanguage { get; }
    /// <summary>Policy set SEQUENCE contents.</summary>
    public ReadOnlySpan<byte> PolicySet { get; }
    /// <summary>TrustAnchorInfo extension SEQUENCE contents.</summary>
    public ReadOnlySpan<byte> Extensions { get; }
    /// <summary>Extensions from the anchor certificate itself, without the outer sequence.</summary>
    public ReadOnlySpan<byte> CertificateExtensions { get; }
    /// <summary>Explicit policy, policy mapping and anyPolicy controls.</summary>
    public uint PolicyFlags { get; }
    /// <summary>Anchor usage bits, including NativeConstants.X509AnchorUsageCrlSign.</summary>
    public uint Usage { get; }
    /// <summary>Certificate controls replaced by TrustAnchorInfo, using NativeConstants.X509AnchorReplaced masks.</summary>
    public uint ReplacedControls { get; }
    /// <summary>Maximum non-self-issued intermediates below the anchor, or null when omitted.</summary>
    public nuint? PathLength { get; }
    /// <summary>True when a missing certPath prevents using this record for X.509 path validation.</summary>
    public bool X509Unusable { get; }

    internal X509TrustAnchor(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Name = ParsedFields.Field(input, row, 0);
        PublicKey = new X509PublicKey(input, row[2..14], row[30..33]);
        Names = new X509NameConstraints(input, row[14..]);
        KeyId = ParsedFields.Field(input, row, 18);
        Title = ParsedFields.Field(input, row, 20);
        TitleLanguage = ParsedFields.Field(input, row, 22);
        PolicySet = ParsedFields.Field(input, row, 24);
        Extensions = ParsedFields.Field(input, row, 26);
        CertificateExtensions = ParsedFields.Field(input, row, 28);
        PolicyFlags = checked((uint)row[33]);
        Usage = checked((uint)row[34]);
        ReplacedControls = checked((uint)row[35]);
        PathLength = row[37] == 0 ? null : row[36];
        X509Unusable = row[38] != 0;
    }
}

/// <summary>TrustAnchorList records in their encoded order. Keep the DER input unchanged.</summary>
public readonly ref struct X509TrustAnchors
{
    private const int Stride = HostConstants.X509TrustAnchorEntries;
    private readonly ReadOnlySpan<byte> input;
    private readonly ReadOnlySpan<nuint> fields;

    internal X509TrustAnchors(ReadOnlySpan<byte> input, ReadOnlySpan<nuint> layout, nuint count)
    {
        this.input = input;
        fields = layout[..checked((int)count * Stride)];
    }

    /// <summary>Number of parsed records.</summary>
    public int Count => fields.Length / Stride;

    /// <summary>Borrow an anchor from the supplied trust list.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public X509TrustAnchor this[int index]
    {
        get
        {
            if ((uint)index >= (uint)Count) throw new ArgumentOutOfRangeException(nameof(index));
            return new X509TrustAnchor(input, fields.Slice(index * Stride, Stride));
        }
    }
}

public static unsafe partial class X509
{
    /// <summary>Parse a nonempty DER TrustAnchorList. Set a positive record limit and keep the input
    /// unchanged while using the views. The reader charges no work and leaves trust policy to the caller.</summary>
    /// <param name="encoded">Complete DER TrustAnchorList. Keep unchanged while using the result.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxAnchors">Positive limit on the number of trust anchor records.</param>
    /// <returns>Borrowed trust anchor descriptions. Apply local trust policy before accepting them.</returns>
    /// <exception cref="OverflowException">The list exceeds the anchor capacity or parsing limits.</exception>
    public static X509TrustAnchors ReadTrustAnchors(ReadOnlySpan<byte> encoded, ParseLimits limits, int maxAnchors)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxAnchors);
        // Every DER entry needs at least a tag and length. Keep one slot for input errors.
        maxAnchors = Math.Min(maxAnchors, encoded.Length / 2);
        if (limits.MaxInput / 2 < (nuint)maxAnchors) maxAnchors = (int)(limits.MaxInput / 2);
        if (limits.MaxElements < (nuint)maxAnchors) maxAnchors = (int)limits.MaxElements;
        maxAnchors = Math.Max(1, maxAnchors);
        NativeAbi.CheckAbi();
        var layout = new nuint[checked(maxAnchors * HostConstants.X509TrustAnchorEntries)];
        nuint count;
        fixed (byte* data = encoded)
        fixed (nuint* fields = layout)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_x509_trust_anchors_read(new(data, encoded.Length),
                limits.Native, fields, (nuint)layout.Length, &count), "X.509 trust anchor list");
        return new X509TrustAnchors(encoded, layout, count);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_trust_anchors_read(NativeBytes encoded, Limits limits,
        nuint* layout, nuint capacity, nuint* count);
}
