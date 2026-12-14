// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Identifiers borrowed from DER GeneralNames or a certificate.</summary>
public readonly unsafe ref struct PivIdentifiers
{
    [InlineArray(HostConstants.PivIdentifiersEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Encoded FASC-N, empty when absent.</summary>
    public ReadOnlySpan<byte> Fascn { get; }
    /// <summary>Original OID contents of the FASC-N.</summary>
    public ReadOnlySpan<byte> FascnOid { get; }
    /// <summary>Card UUID URN, empty when absent.</summary>
    public ReadOnlySpan<byte> UuidUrn { get; }
    /// <summary>Optional cardholder UUID URN.</summary>
    public ReadOnlySpan<byte> CardholderUuidUrn { get; }

    internal PivIdentifiers(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Fascn = ParsedFields.Field(input, row, 0);
        FascnOid = ParsedFields.Field(input, row, 2);
        UuidUrn = ParsedFields.Field(input, row, 4);
        CardholderUuidUrn = ParsedFields.Field(input, row, 6);
    }

    /// <summary>Read the Card Authentication certificate's GeneralNames value.</summary>
    /// <param name="names">GeneralNames encoding from the certificate subjectAltName extension.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="twicReaderPolicy">
    /// Allow the registered PIV and TWIC identifier pairs for a TWIC reader.
    /// </param>
    /// <returns>Identifiers carried in the Card Authentication certificate.</returns>
    public static PivIdentifiers ReadCard(ReadOnlySpan<byte> names, CardProfile profile,
        ParseLimits limits, bool twicReaderPolicy = false)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        nuint work = limits.Work;
        fixed (byte* data = names)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_card_identifiers_read(new(data, names.Length),
                profile, twicReaderPolicy ? 1u : 0u, limits.Native, &work, output, (nuint)row.Length),
                "Card Authentication identifiers");
        return new(names, row);
    }

    /// <summary>Use the authenticated CHUID GUID to identify the card UUID in a 9A SAN.</summary>
    /// <param name="names">GeneralNames encoding from the certificate subjectAltName extension.</param>
    /// <param name="cardGuid">GUID from the authenticated CHUID.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="twicReaderPolicy">
    /// Allow the registered PIV and TWIC identifier pairs for a TWIC reader.
    /// </param>
    /// <returns>Identifiers selected from the authentication certificate’s subject alternative names.</returns>
    public static PivIdentifiers ReadAuthentication(ReadOnlySpan<byte> names, scoped ReadOnlySpan<byte> cardGuid,
        ParseLimits limits, bool twicReaderPolicy = false)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        nuint work = limits.Work;
        fixed (byte* data = names)
        fixed (byte* guid = cardGuid)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_authentication_identifiers_read(
                new(data, names.Length), new(guid, cardGuid.Length), twicReaderPolicy ? 1u : 0u,
                limits.Native, &work, output, (nuint)row.Length), "PIV Authentication identifiers");
        return new(names, row);
    }

    /// <summary>Compare parsed identifiers with the FASC-N and GUID from the authenticated CHUID.</summary>
    /// <param name="fascn">Binary FASC-N from the authenticated CHUID.</param>
    /// <param name="guid">Card GUID from the same CHUID.</param>
    /// <param name="work">Work budget for the comparison.</param>
    /// <param name="twicReaderPolicy">
    /// Allow the registered PIV and TWIC identifier pairs for a TWIC reader.
    /// </param>
    /// <returns>True when the identifiers match under the selected reader policy.</returns>
    public bool Matches(ReadOnlySpan<byte> fascn, ReadOnlySpan<byte> guid, nuint work,
        bool twicReaderPolicy = false)
    {
        NativeAbi.CheckAbi();
        uint matched;
        fixed (byte* card = Fascn)
        fixed (byte* urn = UuidUrn)
        fixed (byte* expected = fascn)
        fixed (byte* uuid = guid)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_card_identifiers_match(
                new(card, Fascn.Length), new(urn, UuidUrn.Length), new(expected, fascn.Length),
                new(uuid, guid.Length), twicReaderPolicy ? 1u : 0u, &work, &matched), "PIV identifiers");
        return matched != 0;
    }
}

/// <summary>Parsed slot identity. Validate certificate signature and trust separately.</summary>
public readonly unsafe ref struct PivCertificateIdentity
{
    [InlineArray(HostConstants.PivCertificateIdentityEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Identifiers borrowed from the original certificate.</summary>
    public PivIdentifiers Identifiers { get; }
    /// <summary>Original cardAuth EKU OID contents for slot 9E.</summary>
    public ReadOnlySpan<byte> ExtendedKeyUsage { get; }
    /// <summary>End of the certificate validity period in UTC.</summary>
    public DateTimeOffset NotAfter { get; }
    /// <summary>Key usage required for this operation.</summary>
    public CertificateKeyUsage RequiredKeyUsage { get; }

    private PivCertificateIdentity(ReadOnlySpan<byte> certificate, scoped ReadOnlySpan<nuint> row)
    {
        Identifiers = new(certificate, row);
        ExtendedKeyUsage = ParsedFields.Field(certificate, row, 8);
        NotAfter = ParsedFields.Utc(row[10..16]);
        RequiredKeyUsage = (CertificateKeyUsage)checked((ushort)row[16]);
    }

    /// <summary>Read slot identity and check key usage. Supply the CHUID GUID for slot 9A only.</summary>
    /// <param name="certificate">DER certificate from the selected slot.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="keyReference">PIV key reference for the slot.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="cardGuid">Authenticated CHUID GUID for 9A only.</param>
    /// <returns>Certificate identity after the slot-specific usage checks.</returns>
    public static PivCertificateIdentity Read(ReadOnlySpan<byte> certificate, CardProfile profile,
        CardKey keyReference, ParseLimits limits, scoped ReadOnlySpan<byte> cardGuid = default)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        nuint work = limits.Work;
        fixed (byte* data = certificate)
        fixed (byte* guid = cardGuid)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_certificate_identity_read(
                new(data, certificate.Length), profile, keyReference, new(guid, cardGuid.Length),
                limits.Native, &work, output, (nuint)row.Length), "PIV certificate identity");
        return new(certificate, row);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_card_identifiers_read(NativeBytes names, CardProfile profile,
        uint twicReaderPolicy, Limits limits, nuint* work, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_authentication_identifiers_read(NativeBytes names,
        NativeBytes cardGuid, uint twicReaderPolicy, Limits limits, nuint* work, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_card_identifiers_match(NativeBytes certificateFascn,
        NativeBytes uuidUrn, NativeBytes fascn, NativeBytes guid, uint twicReaderPolicy, nuint* work, uint* matched);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_certificate_identity_read(NativeBytes certificate,
        CardProfile profile, CardKey keyReference, NativeBytes cardGuid, Limits limits, nuint* work,
        nuint* layout, nuint capacity);
}
