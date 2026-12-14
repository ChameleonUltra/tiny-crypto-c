// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Parsed CertificateList fields borrowed from the original DER. Verify the signature separately.</summary>
public readonly ref struct X509Crl
{
    /// <summary>Complete CertificateList.</summary>
    public ReadOnlySpan<byte> Encoded { get; }
    /// <summary>Original TBSCertList sequence covered by the signature.</summary>
    public ReadOnlySpan<byte> Tbs { get; }
    /// <summary>DER name of the list issuer.</summary>
    public ReadOnlySpan<byte> Issuer { get; }
    /// <summary>Signature bits as bytes.</summary>
    public ReadOnlySpan<byte> Signature { get; }
    /// <summary>Revoked entries including the SEQUENCE wrapper, or empty when absent.</summary>
    public ReadOnlySpan<byte> Revoked { get; }
    /// <summary>CRL extensions including the SEQUENCE wrapper, or empty when absent.</summary>
    public ReadOnlySpan<byte> Extensions { get; }
    /// <summary>Signature algorithm and encoded parameters.</summary>
    public DerAlgorithmIdentifier SignatureAlgorithm { get; }
    /// <summary>Issuance time in UTC.</summary>
    public DateTimeOffset ThisUpdate { get; }
    /// <summary>Next update time in UTC, or null when omitted.</summary>
    public DateTimeOffset? NextUpdate { get; }
    /// <summary>List version, 1 or 2.</summary>
    public int Version { get; }
    /// <summary>Work units left after parsing the list and checking its entries.</summary>
    public nuint RemainingWork { get; }

    internal X509Crl(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row, nuint remainingWork)
    {
        Encoded = input;
        Tbs = ParsedFields.Field(input, row, 0);
        Issuer = ParsedFields.Field(input, row, 2);
        Signature = ParsedFields.Field(input, row, 4);
        Revoked = ParsedFields.Field(input, row, 6);
        Extensions = ParsedFields.Field(input, row, 8);
        SignatureAlgorithm = new DerAlgorithmIdentifier(input, row, 10);
        ThisUpdate = ParsedFields.Utc(row[14..]);
        NextUpdate = row[27] == 0 ? null : ParsedFields.Utc(row[20..]);
        Version = checked((int)row[26]);
        RemainingWork = remainingWork;
    }
}

/// <summary>Issuing distribution point and restrictions declared by a CRL.</summary>
public readonly ref struct X509CrlDistribution
{
    /// <summary>Complete distribution point name, or empty if absent.</summary>
    public ReadOnlySpan<byte> NameEncoded { get; }
    /// <summary>General names or relative distinguished name contents.</summary>
    public ReadOnlySpan<byte> NameContents { get; }
    /// <summary>Whether the name is relative to the issuer.</summary>
    public bool Relative { get; }
    /// <summary>Reason flags covered by the distribution point.</summary>
    public ushort Reasons { get; }
    /// <summary>Whether the distribution point restricts the covered reasons.</summary>
    public bool HasReasons { get; }
    /// <summary>Restricts coverage to end-entity certificates.</summary>
    public bool UserOnly { get; }
    /// <summary>Restricts coverage to CA certificates.</summary>
    public bool CaOnly { get; }
    /// <summary>Allows entries for issuers other than the CRL issuer.</summary>
    public bool Indirect { get; }
    /// <summary>Restricts coverage to attribute certificates.</summary>
    public bool AttributeOnly { get; }

    internal X509CrlDistribution(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        NameEncoded = ParsedFields.Field(input, row, 18);
        NameContents = ParsedFields.Field(input, row, 20);
        Relative = row[26] != 0;
        Reasons = checked((ushort)row[27]);
        HasReasons = row[28] != 0;
        UserOnly = row[29] != 0;
        CaOnly = row[30] != 0;
        Indirect = row[31] != 0;
        AttributeOnly = row[32] != 0;
    }
}

/// <summary>CRL extension values borrowed from a DER Extensions sequence. Absent fields have empty spans.</summary>
public readonly ref struct X509CrlExtensions
{
    /// <summary>CRL number as INTEGER contents.</summary>
    public ReadOnlySpan<byte> Number { get; }
    /// <summary>Base CRL number from a delta CRL indicator as INTEGER contents.</summary>
    public ReadOnlySpan<byte> BaseNumber { get; }
    /// <summary>Encoded issuing distribution point.</summary>
    public ReadOnlySpan<byte> DistributionEncoded { get; }
    /// <summary>Freshest CRL extension value.</summary>
    public ReadOnlySpan<byte> Freshest { get; }
    /// <summary>Issuer alternative names.</summary>
    public ReadOnlySpan<byte> IssuerAlt { get; }
    /// <summary>Identifier of an unrecognized critical extension, if present.</summary>
    public ReadOnlySpan<byte> UnknownCriticalOid { get; }
    /// <summary>Authority key identifier fields.</summary>
    public X509AuthorityKeyIdentifier Authority { get; }
    /// <summary>Issuing distribution point fields.</summary>
    public X509CrlDistribution Distribution { get; }
    /// <summary>Recognized extensions, using the NativeConstants.X509CrlExt masks.</summary>
    public uint Present { get; }
    /// <summary>Recognized critical extensions, using the same masks as Present.</summary>
    public uint Critical { get; }
    /// <summary>Work units left after parsing the extensions.</summary>
    public nuint RemainingWork { get; }

    internal X509CrlExtensions(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row, nuint remainingWork)
    {
        Number = ParsedFields.Field(input, row, 0);
        BaseNumber = ParsedFields.Field(input, row, 2);
        DistributionEncoded = ParsedFields.Field(input, row, 4);
        Freshest = ParsedFields.Field(input, row, 6);
        IssuerAlt = ParsedFields.Field(input, row, 8);
        UnknownCriticalOid = ParsedFields.Field(input, row, 10);
        Authority = new X509AuthorityKeyIdentifier(input, row[12..], flagsOffset: 12);
        Distribution = new X509CrlDistribution(input, row);
        Present = checked((uint)row[22]);
        Critical = checked((uint)row[23]);
        RemainingWork = remainingWork;
    }
}

public static unsafe partial class X509
{
    [InlineArray(HostConstants.X509CrlEntries)]
    private struct CrlLayout { private nuint first; }

    [InlineArray(HostConstants.X509CrlExtensionsEntries)]
    private struct CrlExtensionsLayout { private nuint first; }

    private delegate int CrlReader(NativeBytes encoded, Limits limits, nuint* work, nuint* layout, nuint capacity);

    private static nuint ReadCrlFields(ReadOnlySpan<byte> encoded, ParseLimits limits, Span<nuint> row,
        CrlReader reader, string operation)
    {
        NativeAbi.CheckAbi();
        nuint work = limits.Work;
        fixed (byte* input = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(reader(new(input, encoded.Length), limits.Native, &work,
                output, (nuint)row.Length), operation);
        return work;
    }

    /// <summary>Read a DER CertificateList and check entry syntax within the per-call work budget.
    /// Keep the encoding unchanged while using the views. Verify issuer, scope and freshness separately.</summary>
    /// <param name="encoded">One stable DER CertificateList.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Borrowed CRL fields before signature, scope and freshness checks.</returns>
    public static X509Crl ReadCrl(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        CrlLayout row = default;
        nuint remaining = ReadCrlFields(encoded, limits, row, NativeCrypto.TC_FFI_x509_crl_read, "X.509 CRL");
        return new X509Crl(encoded, row, remaining);
    }

    /// <summary>Check syntax and uniqueness in a DER Extensions sequence, or pass an empty span
    /// for absent extensions. Keep the input stable. Apply critical extension policy separately.</summary>
    /// <param name="encoded">Complete DER Extensions SEQUENCE or empty input for absent extensions.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Borrowed extension fields before applying policy.</returns>
    public static X509CrlExtensions ReadCrlExtensions(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        CrlExtensionsLayout row = default;
        nuint remaining = ReadCrlFields(encoded, limits, row, NativeCrypto.TC_FFI_x509_crl_extensions_read,
            "X.509 CRL extensions");
        return new X509CrlExtensions(encoded, row, remaining);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_read(NativeBytes encoded, Limits limits, nuint* work,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_extensions_read(NativeBytes encoded, Limits limits, nuint* work,
        nuint* layout, nuint capacity);
}
