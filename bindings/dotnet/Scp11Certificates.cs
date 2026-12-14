// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Variants advertised by the implementation option.</summary>
[Flags]
public enum Scp11SupportedVariant : byte
{
    /// <summary>SCP11a.</summary>
    A = NativeConstants.Scp11SupportA,
    /// <summary>SCP11b.</summary>
    B = NativeConstants.Scp11SupportB,
    /// <summary>SCP11c.</summary>
    C = NativeConstants.Scp11SupportC,
}

/// <summary>Capabilities advertised by the implementation option.</summary>
[Flags]
public enum Scp11Capability : byte
{
    /// <summary>Persistent off-card entity key.</summary>
    PersistentOceKey = NativeConstants.Scp11PersistentOceKey,
    /// <summary>Certificate chains.</summary>
    CertificateChain = NativeConstants.Scp11CertificateChain,
    /// <summary>BF20 rules for SCP11a.</summary>
    Bf20A = NativeConstants.Scp11Bf20A,
    /// <summary>BF20 rules for SCP11c.</summary>
    Bf20C = NativeConstants.Scp11Bf20C,
    /// <summary>GlobalPlatform certificates.</summary>
    GpCertificates = NativeConstants.Scp11GpCertificates,
    /// <summary>X.509 certificates.</summary>
    X509Certificates = NativeConstants.Scp11X509Certificates,
}

/// <summary>Encoding shared by every certificate in the store.</summary>
public enum Scp11CertificateFormat : byte
{
    /// <summary>GlobalPlatform 7F21.</summary>
    Gp = NativeConstants.Scp11CertificateGp,
    /// <summary>DER X.509.</summary>
    X509 = NativeConstants.Scp11CertificateX509,
}

/// <summary>Declared use of the subject key.</summary>
public enum Scp11GpUsage : byte
{
    /// <summary>Peer key agreement.</summary>
    KeyAgreement = NativeConstants.Scp11GpKeyAgreement,
    /// <summary>Issuer signature verification.</summary>
    SignatureVerification = NativeConstants.Scp11GpSignatureVerification,
}

/// <summary>Supported variants, capabilities and S8/S16 width in bytes.</summary>
/// <param name="Variants">Advertised SCP11 variants.</param>
/// <param name="Capabilities">Optional features announced by the peer.</param>
/// <param name="Mode">S8 or S16 width in bytes.</param>
public readonly record struct Scp11Implementation(Scp11SupportedVariant Variants,
    Scp11Capability Capabilities, byte Mode)
{
    /// <summary>Read only the implementation option octets from the protocol OID.</summary>
    /// <param name="option">Implementation option bytes from the SCP11 protocol OID.</param>
    /// <returns>Advertised variants, capabilities and message protection width.</returns>
    public static unsafe Scp11Implementation Parse(ReadOnlySpan<byte> option)
    {
        Scp11Native.CheckAbi();
        var row = new nuint[3];
        fixed (byte* input = option)
        fixed (nuint* fields = row)
            Scp11Transcript.Check("implementation", Scp11Native.TC_FFI_scp11_implementation_parse(
                new(input, option.Length), fields, 3));
        return new(checked((Scp11SupportedVariant)row[0]), checked((Scp11Capability)row[1]),
                   checked((byte)row[2]));
    }
}

/// <summary>Framing of a BF21 field. Keep its bytes unchanged throughout use.</summary>
public sealed unsafe class Scp11CertificateStore
{
    private readonly ReadOnlyMemory<byte> encoded;
    /// <summary>Encoding of all the certificates.</summary>
    public Scp11CertificateFormat Format { get; }
    /// <summary>Number of certificates including the leaf.</summary>
    public int Count { get; }
    /// <summary>Concatenated issuer certificates, starting closest to the anchor.</summary>
    public ReadOnlyMemory<byte> Intermediates { get; }
    /// <summary>Complete end-entity certificate.</summary>
    public ReadOnlyMemory<byte> Leaf { get; }

    private ReadOnlyMemory<byte> Slice(nuint[] row, int at) =>
        encoded.Slice(checked((int)row[at]), checked((int)row[at + 1]));

    private Scp11CertificateStore(ReadOnlyMemory<byte> source, nuint[] row)
    {
        encoded = source;
        Intermediates = Slice(row, 0);
        Leaf = Slice(row, 2);
        Format = checked((Scp11CertificateFormat)row[4]);
        Count = checked((int)row[5]);
    }

    /// <summary>Parse BF21 without the APDU status. Verify trust before using any key.</summary>
    /// <param name="source">Complete BF21 store without the APDU status. Keep stable while borrowed.</param>
    /// <param name="maxCertificates">Maximum certificates including the leaf.</param>
    /// <returns>Unverified view of the encoded store.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The certificate limit is negative.</exception>
    public static Scp11CertificateStore Parse(ReadOnlyMemory<byte> source, int maxCertificates)
    {
        Scp11Native.CheckAbi();
        ArgumentOutOfRangeException.ThrowIfNegative(maxCertificates);
        var row = new nuint[6];
        fixed (byte* input = source.Span)
        fixed (nuint* fields = row)
            Scp11Transcript.Check("BF21", Scp11Native.TC_FFI_scp11_certificate_store_parse(
                new(input, source.Length), (nuint)maxCertificates, fields, 6));
        return new(source, row);
    }

    /// <summary>Borrow each complete certificate in wire order, leaf last.</summary>
    /// <returns>Certificate views into the store in issuer-to-leaf order.</returns>
    public ReadOnlyMemory<byte>[] Chain()
    {
        int slots = Math.Min(Count, HostConstants.ValidationMaxCandidates);
        var row = new nuint[1 + 2 * slots];
        fixed (byte* input = encoded.Span)
        fixed (nuint* fields = row)
            Scp11Transcript.Check("BF21 chain", Scp11Native.TC_FFI_scp11_certificate_store_chain(
                new(input, encoded.Length), fields, (nuint)row.Length));
        if (row[0] != (nuint)Count || Count > slots)
            throw new InvalidOperationException("Inconsistent BF21 certificate count.");
        var chain = new ReadOnlyMemory<byte>[Count];
        for (int i = 0; i < Count; i++) chain[i] = Slice(row, 1 + 2 * i);
        return chain;
    }

    /// <summary>Verify the GP chain against the provisioned issuer, expected subject
    /// and current YYYYMMDD date. Work tracks remaining units even on rejection.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="identifier">Identifier of the provisioned issuer.</param>
    /// <param name="issuer">Provisioned issuer public point in SEC 1 form.</param>
    /// <param name="expectedSubject">Required identity of the leaf key holder.</param>
    /// <param name="today">Evaluation date as a YYYYMMDD integer.</param>
    /// <param name="work">Work units available on entry and left on return.</param>
    /// <returns>Verified GP leaf. Apply deployment revocation policy before accepting the peer.</returns>
    public Scp11AuthorizedGpPeer AuthorizeGp(Scp11Curve curve, scoped ReadOnlySpan<byte> identifier,
        scoped ReadOnlySpan<byte> issuer, scoped ReadOnlySpan<byte> expectedSubject, uint today,
        scoped ref uint work)
    {
        var row = new nuint[8];
        fixed (byte* input = encoded.Span, id = identifier, key = issuer, subject = expectedSubject)
        fixed (uint* budget = &work)
        fixed (nuint* fields = row)
            Scp11Transcript.Check("GP chain", Scp11Native.TC_FFI_scp11_gp_store_authorize(
                new(input, encoded.Length), (nuint)Count, curve, new(id, identifier.Length),
                new(key, issuer.Length), new(subject, expectedSubject.Length), today, budget, fields, 8));
        return new(encoded.Span, row);
    }
}

/// <summary>Verified GP leaf. Apply the deployment's revocation policy before using it.</summary>
public readonly ref struct Scp11AuthorizedGpPeer
{
    /// <summary>SEC 1 key agreement point.</summary>
    public ReadOnlySpan<byte> PublicKey { get; }
    /// <summary>Verified peer identifier.</summary>
    public ReadOnlySpan<byte> Subject { get; }
    /// <summary>Certificate serial number.</summary>
    public ReadOnlySpan<byte> Serial { get; }
    /// <summary>BF20 contents, empty when absent.</summary>
    public ReadOnlySpan<byte> Authorizations { get; }

    internal Scp11AuthorizedGpPeer(ReadOnlySpan<byte> input, nuint[] row)
    {
        PublicKey = ParsedFields.Field(input, row, 0);
        Subject = ParsedFields.Field(input, row, 2);
        Serial = ParsedFields.Field(input, row, 4);
        Authorizations = ParsedFields.Field(input, row, 6);
    }
}

/// <summary>Borrowed fields of one unverified GP certificate. Keep its encoding stable.</summary>
public readonly unsafe ref struct Scp11GpCertificate
{
    private readonly ReadOnlySpan<byte> encoded;
    /// <summary>Declared key use.</summary>
    public Scp11GpUsage Usage { get; }
    /// <summary>Certificate serial number.</summary>
    public ReadOnlySpan<byte> Serial { get; }
    /// <summary>Issuer identifier.</summary>
    public ReadOnlySpan<byte> Issuer { get; }
    /// <summary>Subject identifier.</summary>
    public ReadOnlySpan<byte> Subject { get; }
    /// <summary>Effective date in packed decimal, empty when absent.</summary>
    public ReadOnlySpan<byte> EffectiveDate { get; }
    /// <summary>Expiration date in packed decimal.</summary>
    public ReadOnlySpan<byte> ExpirationDate { get; }
    /// <summary>BF20 template contents, empty when absent.</summary>
    public ReadOnlySpan<byte> Authorizations { get; }
    /// <summary>Uncompressed public point.</summary>
    public ReadOnlySpan<byte> PublicKey { get; }
    /// <summary>GlobalPlatform key parameter reference.</summary>
    public ReadOnlySpan<byte> KeyParameterReference { get; }
    /// <summary>Fixed-width r and s bytes.</summary>
    public ReadOnlySpan<byte> Signature { get; }
    /// <summary>Original signed fields, including their encoded headers.</summary>
    public ReadOnlySpan<byte> SignedData { get; }

    private Scp11GpCertificate(ReadOnlySpan<byte> input, nuint[] row)
    {
        encoded = input;
        Serial = ParsedFields.Field(input, row, 0);
        Issuer = ParsedFields.Field(input, row, 2);
        Subject = ParsedFields.Field(input, row, 4);
        EffectiveDate = ParsedFields.Field(input, row, 6);
        ExpirationDate = ParsedFields.Field(input, row, 8);
        Authorizations = ParsedFields.Field(input, row, 10);
        PublicKey = ParsedFields.Field(input, row, 12);
        KeyParameterReference = ParsedFields.Field(input, row, 14);
        Signature = ParsedFields.Field(input, row, 16);
        SignedData = ParsedFields.Field(input, row, 18);
        Usage = checked((Scp11GpUsage)row[20]);
    }

    /// <summary>Parse one complete 7F21 certificate.</summary>
    /// <param name="source">Complete certificate including its 7F21 tag.</param>
    /// <returns>Unverified certificate fields backed by the original bytes.</returns>
    public static Scp11GpCertificate Parse(ReadOnlySpan<byte> source)
    {
        Scp11Native.CheckAbi();
        var row = new nuint[21];
        fixed (byte* input = source)
        fixed (nuint* fields = row)
            Scp11Transcript.Check("GP certificate", Scp11Native.TC_FFI_scp11_gp_certificate_parse(
                new(input, source.Length), fields, 21));
        return new(source, row);
    }

    /// <summary>Verify only the signature with a trusted issuer point and SHA-2 algorithm.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="digest">SHA-2 algorithm for verifying this certificate signature.</param>
    /// <param name="issuer">Provisioned issuer public point in SEC 1 form.</param>
    /// <param name="work">Work units available on entry and left on return.</param>
    public void VerifySignature(Scp11Curve curve, DigestAlgorithm digest, ReadOnlySpan<byte> issuer,
        ref uint work)
    {
        Scp11Native.CheckAbi();
        fixed (byte* input = encoded, key = issuer)
        fixed (uint* budget = &work)
            Scp11Transcript.Check("GP signature", Scp11Native.TC_FFI_scp11_gp_certificate_verify_signature(
                new(input, encoded.Length), curve, digest, new(key, issuer.Length), budget));
    }
}

/// <summary>Decoded critical SCP11 extension. Verify the X.509 path before applying it.</summary>
public readonly unsafe ref struct Scp11CertificateExtension
{
    /// <summary>Subject identifier, empty for authorization extensions.</summary>
    public ReadOnlySpan<byte> SubjectId { get; }
    /// <summary>BF20 rules. Checks require an authorization extension.</summary>
    public Scp11Authorizations Authorizations { get; }

    private Scp11CertificateExtension(ReadOnlySpan<byte> value, nuint[] row)
    {
        if (row[6] == NativeConstants.Scp11X509Authorization)
            Authorizations = Scp11Authorizations.FromLayout(value, row);
        else if (row[6] == NativeConstants.Scp11X509SubjectId)
            SubjectId = ParsedFields.Field(value, row, 4);
        else
            throw new InvalidOperationException("Unknown SCP11 extension kind.");
    }

    /// <summary>Read the OID and extnValue contents. Keep the latter unchanged during use.</summary>
    /// <param name="oid">OID contents, excluding the ASN.1 tag and length.</param>
    /// <param name="critical">Whether the extension must be understood.</param>
    /// <param name="value">Original extnValue contents, kept stable while borrowed.</param>
    /// <returns>View of the supplied certificate extension.</returns>
    public static Scp11CertificateExtension Parse(scoped ReadOnlySpan<byte> oid, bool critical,
        ReadOnlySpan<byte> value)
    {
        Scp11Native.CheckAbi();
        var row = new nuint[7];
        fixed (byte* id = oid, input = value)
        fixed (nuint* fields = row)
            Scp11Transcript.Check("X.509 extension", Scp11Native.TC_FFI_scp11_x509_extension_parse(
                new(id, oid.Length), critical ? (byte)1 : (byte)0, new(input, value.Length), fields, 7));
        return new(value, row);
    }
}

internal static unsafe partial class Scp11Native
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_implementation_parse(NativeBytes option, nuint* layout,
        nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_certificate_store_parse(NativeBytes encoded,
        nuint maxCertificates, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_certificate_store_chain(NativeBytes encoded,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_gp_certificate_parse(NativeBytes encoded,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_x509_extension_parse(NativeBytes oid, byte critical,
        NativeBytes value, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_gp_certificate_verify_signature(NativeBytes encoded,
        Scp11Curve curve, DigestAlgorithm digest, NativeBytes issuer, uint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_gp_store_authorize(NativeBytes encoded, nuint maxCertificates,
        Scp11Curve curve, NativeBytes identifier, NativeBytes issuer, NativeBytes expectedSubject,
        uint today, uint* work, nuint* layout, nuint capacity);
}
