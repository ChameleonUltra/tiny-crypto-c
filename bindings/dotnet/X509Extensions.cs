// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Basic constraints declared by the certificate.</summary>
/// <param name="IsCertificateAuthority">True when the CA flag is set.</param>
/// <param name="PathLength">Maximum number of non-self-issued intermediate CAs, or null if absent.</param>
public readonly record struct X509BasicConstraints(bool IsCertificateAuthority, uint? PathLength);

/// <summary>Policy processing limits. Null means the corresponding field was omitted.</summary>
/// <param name="RequireExplicitPolicy">Certificates to skip before requiring an explicit policy.</param>
/// <param name="InhibitPolicyMapping">Certificates to skip before inhibiting policy mapping.</param>
public readonly record struct X509PolicyConstraints(uint? RequireExplicitPolicy, uint? InhibitPolicyMapping);

/// <summary>Authority key identifier fields borrowed from the extension value.</summary>
public readonly ref struct X509AuthorityKeyIdentifier
{
    /// <summary>True even for a present, empty key identifier.</summary>
    public bool HasKeyIdentifier { get; }
    /// <summary>Issuer key identifier contents.</summary>
    public ReadOnlySpan<byte> KeyIdentifier { get; }
    /// <summary>Encoded GeneralNames contents, empty if absent.</summary>
    public ReadOnlySpan<byte> Issuer { get; }
    /// <summary>Original signed INTEGER contents, empty if absent.</summary>
    public ReadOnlySpan<byte> Serial { get; }
    /// <summary>Whether the encoded serial number is negative.</summary>
    public bool SerialNegative { get; }

    internal X509AuthorityKeyIdentifier(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row,
        int flagsOffset = 6)
    {
        KeyIdentifier = ParsedFields.Field(input, row, 0);
        Issuer = ParsedFields.Field(input, row, 2);
        Serial = ParsedFields.Field(input, row, 4);
        HasKeyIdentifier = row[flagsOffset] != 0;
        SerialNegative = row[flagsOffset + 1] != 0;
    }
}

/// <summary>Encoded GeneralSubtrees contents. Keep the input stable while using these views.</summary>
public readonly ref struct X509NameConstraints
{
    /// <summary>Permitted subtrees, empty if absent.</summary>
    public ReadOnlySpan<byte> Permitted { get; }
    /// <summary>Excluded subtrees, empty if absent.</summary>
    public ReadOnlySpan<byte> Excluded { get; }

    internal X509NameConstraints(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Permitted = ParsedFields.Field(input, row, 0);
        Excluded = ParsedFields.Field(input, row, 2);
    }
}

/// <summary>Key purpose identifiers in certificate order. Keep the input unchanged.</summary>
public readonly ref struct X509ExtendedKeyUsage
{
    private readonly ReadOnlySpan<byte> input;
    private readonly ReadOnlySpan<nuint> offsets;

    /// <summary>Number of encoded key purposes, including unfamiliar identifiers.</summary>
    public int Count => offsets.Length / 2;

    /// <summary>Borrow the key purpose OID contents, excluding the tag and length.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public ReadOnlySpan<byte> this[int index]
    {
        get
        {
            if ((uint)index >= (uint)Count) throw new ArgumentOutOfRangeException(nameof(index));
            return ParsedFields.Field(input, offsets, 2 * index);
        }
    }

    internal X509ExtendedKeyUsage(ReadOnlySpan<byte> input, ReadOnlySpan<nuint> row)
    {
        this.input = input;
        offsets = row.Slice(1, checked(2 * (int)row[0]));
    }
}

public static unsafe partial class X509
{
    // AuthorityKeyIdentifier has the largest fixed layout. EKU has one pair per purpose.
    [InlineArray(HostConstants.X509AkiEntries)]
    private struct ExtensionLayout
    {
        private nuint first;
    }

    private delegate int ExtensionReader(NativeBytes encoded, Limits limits, nuint* layout, nuint capacity);

    private static ExtensionLayout ReadExtension(ReadOnlySpan<byte> encoded, ParseLimits limits,
        ExtensionReader read)
    {
        NativeAbi.CheckAbi();
        ExtensionLayout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(read(new(data, encoded.Length), limits.Native,
                output, (nuint)row.Length), "X.509 extension");
        return layout;
    }

    /// <summary>Decode the CA flag and optional path length from the DER basic constraints value.</summary>
    /// <param name="encoded">DER BasicConstraints SEQUENCE.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>CA indicator and optional path length.</returns>
    public static X509BasicConstraints ReadBasicConstraints(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        var row = ReadExtension(encoded, limits, NativeCrypto.TC_FFI_x509_basic_constraints_read);
        return new(row[0] != 0, row[1] == 0 ? null : checked((uint)row[2]));
    }

    /// <summary>Decode a DER key usage BIT STRING into flags.</summary>
    /// <param name="encoded">DER KeyUsage BIT STRING.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Key usage flags set in the extension.</returns>
    public static CertificateKeyUsage ReadKeyUsage(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        var row = ReadExtension(encoded, limits, NativeCrypto.TC_FFI_x509_key_usage_read);
        return checked((CertificateKeyUsage)row[0]);
    }

    /// <summary>Borrow the identifier inside the DER subject key identifier OCTET STRING.</summary>
    /// <param name="encoded">DER subject key identifier OCTET STRING.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Identifier bytes borrowed from the OCTET STRING.</returns>
    public static ReadOnlySpan<byte> ReadSubjectKeyIdentifier(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        var row = ReadExtension(encoded, limits, NativeCrypto.TC_FFI_x509_subject_key_identifier_read);
        return ParsedFields.Field(encoded, row, 0);
    }

    /// <summary>Read the identifier and optional issuer and serial from the authority key identifier.</summary>
    /// <param name="encoded">DER AuthorityKeyIdentifier SEQUENCE.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Key identifier and any certificate issuer and serial fields.</returns>
    public static X509AuthorityKeyIdentifier ReadAuthorityKeyIdentifier(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        var row = ReadExtension(encoded, limits, NativeCrypto.TC_FFI_x509_authority_key_identifier_read);
        return new(encoded, row);
    }

    /// <summary>Decode the optional policy constraints counters, preserving explicit zeroes.</summary>
    /// <param name="encoded">DER PolicyConstraints SEQUENCE.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Policy counters with absence distinguished from zero.</returns>
    public static X509PolicyConstraints ReadPolicyConstraints(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        var row = ReadExtension(encoded, limits, NativeCrypto.TC_FFI_x509_policy_constraints_read);
        return new(row[0] == 0 ? null : checked((uint)row[1]), row[2] == 0 ? null : checked((uint)row[3]));
    }

    /// <summary>Locate the two optional name constraint lists. Path validation applies their rules.</summary>
    /// <param name="encoded">DER NameConstraints SEQUENCE.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Borrowed permitted and excluded subtree lists.</returns>
    public static X509NameConstraints ReadNameConstraints(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        var row = ReadExtension(encoded, limits, NativeCrypto.TC_FFI_x509_name_constraints_read);
        return new(encoded, row);
    }

    /// <summary>Read all key purpose OIDs. The input length and element limit bound temporary
    /// storage. Set maxPurposes to cap the number of purposes further.</summary>
    /// <param name="encoded">DER ExtendedKeyUsage SEQUENCE.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxPurposes">Upper bound on the number of key purpose identifiers.</param>
    /// <returns>Indexed view of key purpose OIDs.</returns>
    /// <exception cref="OverflowException">A parsing limit or the requested purpose cap was exceeded.</exception>
    public static X509ExtendedKeyUsage ReadExtendedKeyUsage(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxPurposes = int.MaxValue)
        => new(encoded, ReadRows(encoded, limits, maxPurposes, X509List.KeyPurposes));
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_basic_constraints_read(NativeBytes encoded,
        Limits limits, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_key_usage_read(NativeBytes encoded,
        Limits limits, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_subject_key_identifier_read(NativeBytes encoded,
        Limits limits, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_authority_key_identifier_read(NativeBytes encoded,
        Limits limits, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_policy_constraints_read(NativeBytes encoded,
        Limits limits, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_name_constraints_read(NativeBytes encoded,
        Limits limits, nuint* layout, nuint capacity);
}
