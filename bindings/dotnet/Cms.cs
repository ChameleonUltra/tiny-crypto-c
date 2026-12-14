// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Bytes to check against one SignerInfo.</summary>
public enum CmsInput : uint
{
    /// <summary>Application bytes.</summary>
    Raw = HostConstants.CmsInputRaw,
    /// <summary>Complete encoded OCTET STRING.</summary>
    Octets = HostConstants.CmsInputOctets,
    /// <summary>Precomputed content digest.</summary>
    Digest = HostConstants.CmsInputDigest,
}

/// <summary>Verified certificates in issuer-to-signer order, before revocation checks.</summary>
/// <param name="Certificates">Path certificates in issuer-to-signer order.</param>
/// <param name="AnchorIndex">Zero-based index in the supplied trust anchors.</param>
/// <param name="RemainingWork">Work units left on return.</param>
public sealed record CmsPath(byte[][] Certificates, nuint AnchorIndex, nuint RemainingWork);

/// <summary>Framing of the signed attributes, independent of the outer CMS encoding.</summary>
public enum CmsAttributeEncoding : uint
{
    /// <summary>Require canonical DER lengths and SET OF order.</summary>
    Der = 0,
    /// <summary>Accept definite BER lengths and preserve the recorded member order.</summary>
    BerDefiniteOrder = 1
}

/// <summary>Attribute identifiers interpreted by the parser.</summary>
public enum CmsAttributeOids : uint
{
    /// <summary>Recognize content type, message digest, signing time, S/MIME capabilities and entryUUID.</summary>
    Cms = 0,
    /// <summary>Include PIV signer name and FASC-N. Builds recognizing TWIC FASC-N reject it here.</summary>
    Piv = 1,
    /// <summary>Also recognize the TWIC FASC-N identifier.</summary>
    PivTwic = 2
}

/// <summary>Handling of attributes outside the selected identifiers.</summary>
public enum CmsOtherAttributes : uint
{
    /// <summary>Skip only cmsAlgorithmProtection, signingCertificate and signingCertificateV2.</summary>
    SkipListed = 0,
    /// <summary>Reject every other attribute.</summary>
    Reject = 1,
    /// <summary>Skip other well-formed attributes while preserving their signed encoding.</summary>
    SkipAll = 2
}

/// <summary>Borrowed CMS SignedData. Keep the input unchanged while using the views.</summary>
public readonly unsafe ref struct CmsSignedData
{
    /// <summary>SignedData version checked against its contents.</summary>
    public uint Version { get; }
    /// <summary>Encoded digestAlgorithms SET.</summary>
    public ReadOnlySpan<byte> DigestAlgorithms { get; }
    /// <summary>OID contents without the tag or length.</summary>
    public ReadOnlySpan<byte> ContentType { get; }
    /// <summary>True even for an empty embedded OCTET STRING.</summary>
    public bool HasContent { get; }
    /// <summary>Complete encoded OCTET STRING. Empty for detached content.</summary>
    public ReadOnlySpan<byte> Content { get; }
    /// <summary>Original tagged certificates, or empty if absent.</summary>
    public ReadOnlySpan<byte> Certificates { get; }
    /// <summary>Original tagged revocation information, or empty if absent.</summary>
    public ReadOnlySpan<byte> Revocations { get; }
    /// <summary>Complete signerInfos SET for CmsSigners.Read.</summary>
    public ReadOnlySpan<byte> Signers { get; }

    internal CmsSignedData(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Version = checked((uint)row[0]);
        HasContent = row[1] != 0;
        DigestAlgorithms = ParsedFields.Field(input, row, 2);
        ContentType = ParsedFields.Field(input, row, 4);
        Content = ParsedFields.Field(input, row, 6);
        Certificates = ParsedFields.Field(input, row, 8);
        Revocations = ParsedFields.Field(input, row, 10);
        Signers = ParsedFields.Field(input, row, 12);
    }

    /// <summary>Parse one ContentInfo. Verify signatures and trust separately.</summary>
    /// <param name="input">Complete CMS ContentInfo. Keep the bytes stable while using the result.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="profile">Framing rules for the outer CMS structure.</param>
    /// <returns>Borrowed SignedData fields before signature or path checks.</returns>
    public static CmsSignedData Read(ReadOnlySpan<byte> input, ParseLimits limits,
                                     TlvProfile profile = TlvProfile.Der)
    {
        NativeAbi.CheckAbi();
        Span<nuint> layout = stackalloc nuint[CmsLayout.SignedDataEntries];
        nuint work = limits.Work;
        fixed (byte* data = input)
        fixed (nuint* row = layout)
            CmsLayout.Check(NativeCrypto.TC_FFI_cms_signed_data_read(
                data, (nuint)input.Length, (uint)profile, limits.Native, &work, row, (nuint)layout.Length));
        return new CmsSignedData(input, layout);
    }

    /// <summary>Check a signer's digest identifier and parameters against this digestAlgorithms SET.</summary>
    /// <param name="selected">Digest AlgorithmIdentifier from the signer being checked.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Digest selected by the signer and listed in the SignedData set.</returns>
    /// <remarks>The returned algorithm can be recognized even when hashing is disabled.</remarks>
    public DigestAlgorithm CheckDigestAlgorithm(DerAlgorithmIdentifier selected, ParseLimits limits)
    {
        NativeAbi.CheckAbi();
        nuint work = limits.Work;
        uint algorithm;
        fixed (byte* members = DigestAlgorithms)
        fixed (byte* oid = selected.Oid)
        fixed (byte* parameters = selected.Parameters)
            CmsLayout.Check(NativeCrypto.TC_FFI_cms_digest_algorithms_check(
                new NativeBytes(members, DigestAlgorithms.Length), new NativeBytes(oid, selected.Oid.Length),
                new NativeBytes(parameters, selected.Parameters.Length), limits.Native, &work, &algorithm));
        return (DigestAlgorithm)algorithm;
    }
}

/// <summary>Borrowed SignerInfo fields. Missing optional fields have empty spans.</summary>
public readonly unsafe ref struct CmsSignerInfo
{
    /// <summary>Version 1 identifies an issuer and serial. Version 3 identifies a key.</summary>
    public uint Version { get; }
    /// <summary>Complete original SignerInfo encoding.</summary>
    public ReadOnlySpan<byte> Encoded { get; }
    /// <summary>Encoded issuer Name when the signer uses an issuer and serial.</summary>
    public ReadOnlySpan<byte> Issuer { get; }
    /// <summary>INTEGER contents, including sign padding.</summary>
    public ReadOnlySpan<byte> Serial { get; }
    /// <summary>True when the serial INTEGER is negative.</summary>
    public bool SerialNegative { get; }
    /// <summary>Complete implicit OCTET STRING.</summary>
    public ReadOnlySpan<byte> SubjectKeyId { get; }
    /// <summary>Digest identifier and optional parameters.</summary>
    public DerAlgorithmIdentifier DigestAlgorithm { get; }
    /// <summary>Signature identifier and optional parameters.</summary>
    public DerAlgorithmIdentifier SignatureAlgorithm { get; }
    /// <summary>Original tagged signed attributes, or empty if absent.</summary>
    public ReadOnlySpan<byte> SignedAttributes { get; }
    /// <summary>Unauthenticated unsigned attributes, or empty if absent.</summary>
    public ReadOnlySpan<byte> UnsignedAttributes { get; }
    /// <summary>Complete OCTET STRING with its tag and length.</summary>
    public ReadOnlySpan<byte> Signature { get; }

    internal CmsSignerInfo(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Version = checked((uint)row[0]);
        SerialNegative = row[1] != 0;
        Encoded = ParsedFields.Field(input, row, 2);
        Issuer = ParsedFields.Field(input, row, 4);
        Serial = ParsedFields.Field(input, row, 6);
        SubjectKeyId = ParsedFields.Field(input, row, 8);
        DigestAlgorithm = new DerAlgorithmIdentifier(input, row, 10);
        SignatureAlgorithm = new DerAlgorithmIdentifier(input, row, 14);
        SignedAttributes = ParsedFields.Field(input, row, 18);
        UnsignedAttributes = ParsedFields.Field(input, row, 20);
        Signature = ParsedFields.Field(input, row, 22);
    }

    /// <summary>
    /// Verify the signer’s cryptographic signature. Check the identity and certificate path separately.
    /// </summary>
    /// <param name="contentType">OID contents, excluding the ASN.1 tag and length.</param>
    /// <param name="spki">DER SubjectPublicKeyInfo containing the verification key.</param>
    /// <param name="input">Content, encoded OCTET STRING or precomputed digest as selected by kind.</param>
    /// <param name="kind">How to interpret the supplied input.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="oids">Attribute identifiers recognized in signed attributes.</param>
    /// <param name="other">Policy for attributes outside the recognized set.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>True when the signature verifies for this content and public key.</returns>
    public bool Verify(ReadOnlySpan<byte> contentType, ReadOnlySpan<byte> spki, ReadOnlySpan<byte> input,
        CmsInput kind, ParseLimits limits, CmsAttributeOids oids = CmsAttributeOids.Cms,
        CmsOtherAttributes other = CmsOtherAttributes.SkipListed,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        NativeAbi.CheckAbi();
        nuint work = limits.Work;
        fixed (byte* signer = Encoded, oid = contentType, key = spki, data = input)
            return FfiStatus.TryResult(NativeCrypto.TC_FFI_cms_signer_verify(
                new(signer, Encoded.Length), new(oid, contentType.Length), new(key, spki.Length),
                new(data, input.Length), kind, compatibility, oids, other, limits.Native, &work),
                "CMS signer verification");
    }

    /// <summary>Parse one complete SignerInfo using the selected framing.</summary>
    /// <param name="input">
    /// One complete SignerInfo. Keep its bytes stable while reading the returned fields.
    /// </param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="profile">Framing rules for the outer CMS structure.</param>
    /// <returns>Signer identifiers, signature and attributes borrowed from input.</returns>
    public static CmsSignerInfo Read(ReadOnlySpan<byte> input, ParseLimits limits,
                                     TlvProfile profile = TlvProfile.Der)
    {
        NativeAbi.CheckAbi();
        Span<nuint> layout = stackalloc nuint[CmsLayout.SignerEntries];
        nuint work = limits.Work;
        fixed (byte* data = input)
        fixed (nuint* row = layout)
            CmsLayout.Check(NativeCrypto.TC_FFI_cms_signer_info_read(
                data, (nuint)input.Length, (uint)profile, limits.Native, &work, row, (nuint)layout.Length));
        return new CmsSignerInfo(input, layout);
    }
}

/// <summary>SignerInfo views in encoded SET order. Keep the original input stable.</summary>
public readonly unsafe ref struct CmsSigners
{
    private readonly ReadOnlySpan<byte> _input;
    private readonly ReadOnlySpan<nuint> _rows;
    /// <summary>Number of parsed members.</summary>
    public int Count => _rows.Length / CmsLayout.SignerEntries;

    private CmsSigners(ReadOnlySpan<byte> input, ReadOnlySpan<nuint> rows)
    {
        _input = input;
        _rows = rows;
    }

    /// <summary>Parse the entire SET under one work budget, storing offsets for at most maxSigners.</summary>
    /// <param name="input">Complete encoded signerInfos SET.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxSigners">Upper bound on signer entries to index.</param>
    /// <param name="profile">Framing rules for the outer CMS structure.</param>
    /// <returns>Indexed signers backed by the supplied bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The signer count limit is negative.</exception>
    public static CmsSigners Read(ReadOnlySpan<byte> input, ParseLimits limits, int maxSigners,
                                  TlvProfile profile = TlvProfile.Der)
    {
        NativeAbi.CheckAbi();
        ArgumentOutOfRangeException.ThrowIfNegative(maxSigners);
        int capacity = Math.Min(maxSigners, input.Length / 2);
        if ((nuint)capacity > limits.MaxElements)
            capacity = (int)limits.MaxElements;
        if ((nuint)input.Length > limits.MaxInput)
            capacity = 0;
        var layout = new nuint[checked(capacity * CmsLayout.SignerEntries)];
        nuint work = limits.Work, count;
        fixed (byte* data = input)
        fixed (nuint* rows = layout)
            CmsLayout.Check(NativeCrypto.TC_FFI_cms_signers_read(data, (nuint)input.Length,
                (uint)profile, limits.Native, &work, rows, (nuint)layout.Length, &count));
        return new CmsSigners(input, layout.AsSpan(0, checked((int)count * CmsLayout.SignerEntries)));
    }

    /// <summary>Borrow signer information in the original order of the encoded SET.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    /// <exception cref="OverflowException">The signer offset exceeds the span index range.</exception>
    public CmsSignerInfo this[int index] => new(_input,
        _rows.Slice(checked(index * CmsLayout.SignerEntries), CmsLayout.SignerEntries));

    /// <summary>Enumerate the signers in their original order.</summary>
    /// <returns>An enumerator positioned before the first signer.</returns>
    public Enumerator GetEnumerator() => new(this);

    /// <summary>Forward-only iterator over parsed signers.</summary>
    public ref struct Enumerator
    {
        private readonly CmsSigners _members;
        private int _index;
        internal Enumerator(CmsSigners members)
        {
            _members = members;
            _index = -1;
        }
        /// <summary>Advance to the next signer if present.</summary>
        /// <returns>True when Current holds another item. False at the end of the sequence.</returns>
        public bool MoveNext() => ++_index < _members.Count;
        /// <summary>Borrow the signer at the current position.</summary>
        public readonly CmsSignerInfo Current => _members[_index];
    }
}

/// <summary>Borrowed signed attributes. Keep the original field unchanged while using these views.</summary>
public readonly unsafe ref struct CmsSignedAttributes
{
    /// <summary>Signed content type OID contents.</summary>
    public ReadOnlySpan<byte> ContentType { get; }
    /// <summary>Claimed messageDigest value.</summary>
    public ReadOnlySpan<byte> MessageDigest { get; }
    /// <summary>SET OF tag to hash before SignatureInputSuffix under RFC 5652 section 5.4.</summary>
    public byte SignatureInputTag { get; }
    /// <summary>Original length and contents, including the recorded attribute order.</summary>
    public ReadOnlySpan<byte> SignatureInputSuffix { get; }
    /// <summary>Optional signing time asserted by the signer, expressed in UTC.</summary>
    public DateTimeOffset? SigningTime { get; }
    /// <summary>Encoded S/MIME capabilities sequence, or empty when absent.</summary>
    public ReadOnlySpan<byte> SmimeCapabilities { get; }
    /// <summary>Encoded PIV signer Name, or empty when absent.</summary>
    public ReadOnlySpan<byte> SignerName { get; }
    /// <summary>Original PIV or TWIC FASC-N OID contents, or empty when absent.</summary>
    public ReadOnlySpan<byte> FascnOid { get; }
    /// <summary>Complete FASC-N OCTET STRING retaining any BER chunks, or empty when absent.</summary>
    public ReadOnlySpan<byte> FascnOctets { get; }
    /// <summary>Complete entryUUID OCTET STRING, or empty when absent.</summary>
    public ReadOnlySpan<byte> EntryUuidOctets { get; }

    internal CmsSignedAttributes(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        checked
        {
            SigningTime = row[0] == 0 ? null : ParsedFields.Utc(row[1..]);
            SignatureInputTag = (byte)row[7];
        }
        ContentType = ParsedFields.Field(input, row, 8);
        MessageDigest = ParsedFields.Field(input, row, 10);
        SignatureInputSuffix = ParsedFields.Field(input, row, 12);
        SmimeCapabilities = ParsedFields.Field(input, row, 14);
        SignerName = ParsedFields.Field(input, row, 16);
        FascnOid = ParsedFields.Field(input, row, 18);
        FascnOctets = ParsedFields.Field(input, row, 20);
        EntryUuidOctets = ParsedFields.Field(input, row, 22);
    }

    /// <summary>Parse one complete implicit [0] signedAttrs field under explicit framing and OID policies.</summary>
    /// <param name="encoded">Original tagged signedAttrs field. Preserve the order and encoding.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="encoding">Encoding rules for the signed attributes.</param>
    /// <param name="oids">Attribute identifiers recognized in signed attributes.</param>
    /// <param name="other">Policy for attributes outside the recognized set.</param>
    /// <returns>Attribute values borrowed from the encoded field.</returns>
    /// <remarks>Check content binding, signature validity and signer trust separately.</remarks>
    public static CmsSignedAttributes Read(ReadOnlySpan<byte> encoded, ParseLimits limits,
        CmsAttributeEncoding encoding, CmsAttributeOids oids, CmsOtherAttributes other)
    {
        NativeAbi.CheckAbi();
        Span<nuint> layout = stackalloc nuint[CmsLayout.AttributeEntries];
        nuint work = limits.Work;
        fixed (byte* data = encoded)
        fixed (nuint* row = layout)
            CmsLayout.Check(NativeCrypto.TC_FFI_cms_signed_attributes_read(
                new NativeBytes(data, encoded.Length), (uint)encoding, (uint)oids, (uint)other,
                limits.Native, &work, row, (nuint)layout.Length));
        return new CmsSignedAttributes(encoded, layout);
    }

    /// <summary>Compare the signed type and message digest with an expected OID and a full computed digest.</summary>
    /// <param name="expectedType">OID contents, excluding the ASN.1 tag and length.</param>
    /// <param name="algorithm">Digest algorithm declared by the signer.</param>
    /// <param name="digest">Full digest computed over the content bytes.</param>
    /// <param name="work">Maximum work units available to compare the attributes.</param>
    /// <returns>False for a content type or digest mismatch. Invalid inputs and exhausted work throw.</returns>
    public bool CheckContentDigest(ReadOnlySpan<byte> expectedType, DigestAlgorithm algorithm,
                                   ReadOnlySpan<byte> digest, nuint work)
    {
        NativeAbi.CheckAbi();
        uint matched;
        fixed (byte* signedType = ContentType)
        fixed (byte* signedDigest = MessageDigest)
        fixed (byte* expected = expectedType)
        fixed (byte* computed = digest)
            CmsLayout.Check(NativeCrypto.TC_FFI_cms_content_digest_check(
                new NativeBytes(signedType, ContentType.Length), new NativeBytes(signedDigest, MessageDigest.Length),
                new NativeBytes(expected, expectedType.Length), (uint)algorithm,
                new NativeBytes(computed, digest.Length), &work, &matched));
        return matched != 0;
    }
}

/// <summary>CMS content digest operations for embedded content.</summary>
public static unsafe class CmsContent
{
    /// <summary>Output capacity in bytes sufficient for every supported SHA digest.</summary>
    public const int MaxDigest = 64;

    /// <summary>Hash the value bytes of the complete encoded OCTET STRING, excluding BER framing.</summary>
    /// <param name="encoded">Complete OCTET STRING, including the tag and length.</param>
    /// <param name="algorithm">Digest selected by the signer.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="destination">Output buffer for the full digest.</param>
    /// <remarks>Keep destination disjoint from encoded. For detached content, hash the raw message separately.</remarks>
    /// <returns>Number of bytes written. On failure the destination stays unchanged.</returns>
    public static int ComputeDigest(ReadOnlySpan<byte> encoded, DigestAlgorithm algorithm,
                                    ParseLimits limits, Span<byte> destination)
    {
        NativeAbi.CheckAbi();
        nuint work = limits.Work, written;
        fixed (byte* data = encoded)
        fixed (byte* output = destination)
            CmsLayout.Check(NativeCrypto.TC_FFI_cms_content_digest(
                new NativeBytes(data, encoded.Length), (uint)algorithm, limits.Native, &work,
                output, (nuint)destination.Length, &written));
        return checked((int)written);
    }
}

/// <summary>Profile of the signed PIV or TWIC object.</summary>
public enum PivCmsKind : uint
{
    /// <summary>Detached CHUID with an embedded signer certificate.</summary>
    Chuid = NativeConstants.PivCmsChuid,
    /// <summary>Biometric object with a FASC-N and entryUUID.</summary>
    Biometric = NativeConstants.PivCmsBiometric,
    /// <summary>FIPS 201-1 biometric object with optional entryUUID.</summary>
    BiometricFips2011 = NativeConstants.PivCmsBiometricFips2011,
    /// <summary>Attached security object.</summary>
    Security = NativeConstants.PivCmsSecurity
}

/// <summary>Single-signer object. Verify the signature and signer trust separately.</summary>
public readonly unsafe ref struct PivCms
{
    [InlineArray(HostConstants.PivCmsEntries)]
    private struct Layout { private nuint first; }

    /// <summary>SignedData envelope.</summary>
    public CmsSignedData Envelope { get; }
    /// <summary>Signer and signature.</summary>
    public CmsSignerInfo Signer { get; }
    /// <summary>Signed attributes including the original signature input.</summary>
    public CmsSignedAttributes Attributes { get; }
    /// <summary>Embedded signer certificate, empty if absent.</summary>
    public ReadOnlySpan<byte> Certificate { get; }
    /// <summary>Whether the signed identifiers agree, or null when omitted.</summary>
    public bool? IdentifiersMatch { get; }

    private PivCms(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Envelope = new CmsSignedData(input, row);
        row = row[CmsLayout.SignedDataEntries..];
        Signer = new CmsSignerInfo(input, row);
        row = row[CmsLayout.SignerEntries..];
        Attributes = new CmsSignedAttributes(Signer.SignedAttributes, row);
        row = row[CmsLayout.AttributeEntries..];
        Certificate = ParsedFields.Field(input, row, 0);
        IdentifiersMatch = row[2] == nuint.MaxValue ? null : row[2] == 1;
    }

    /// <summary>Read the requested profile. Supply both FASC-N and GUID to compare identifiers.</summary>
    /// <param name="input">Signed CMS object to parse.</param>
    /// <param name="kind">Expected PIV signed object type.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="fascn">Expected binary FASC-N, paired with guid for identity comparison.</param>
    /// <param name="guid">Expected card GUID, paired with fascn for identity comparison.</param>
    /// <param name="profile">Framing rules for the outer CMS structure.</param>
    /// <param name="encoding">Encoding rules for the signed attributes.</param>
    /// <param name="oids">Attribute identifiers recognized in signed attributes.</param>
    /// <param name="other">Policy for attributes outside the recognized set.</param>
    /// <returns>Borrowed CMS fields under the requested PIV profile.</returns>
    public static PivCms Read(ReadOnlySpan<byte> input, PivCmsKind kind, ParseLimits limits,
        scoped ReadOnlySpan<byte> fascn = default, scoped ReadOnlySpan<byte> guid = default,
        TlvProfile profile = TlvProfile.Der, CmsAttributeEncoding encoding = CmsAttributeEncoding.Der,
        CmsAttributeOids oids = CmsAttributeOids.Piv, CmsOtherAttributes other = CmsOtherAttributes.SkipListed)
    {
        NativeAbi.CheckAbi();
        Layout storage = default;
        Span<nuint> row = storage;
        nuint work = limits.Work;
        fixed (byte* data = input, id = fascn, uuid = guid)
        fixed (nuint* output = row)
            CmsLayout.Check(NativeCrypto.TC_FFI_piv_cms_read(
                new NativeBytes(data, input.Length), kind, profile, encoding, oids, other,
                new NativeBytes(id, fascn.Length), new NativeBytes(uuid, guid.Length),
                limits.Native, &work, output, (nuint)row.Length));
        return new PivCms(input, row);
    }
}

internal static class CmsLayout
{
    internal const int SignedDataEntries = 14;
    internal const int SignerEntries = 24;
    internal const int AttributeEntries = 24;

    internal static void Check(int status) =>
        FfiStatus.CheckEncoding(status, "CMS");
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_signer_verify(NativeBytes encoded, NativeBytes contentType,
        NativeBytes spki, NativeBytes input, CmsInput kind, ValidationCompatibility compatibility,
        CmsAttributeOids oids, CmsOtherAttributes other, Limits limits, nuint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_path_build(NativeBytes encoded, CmsRequest* request,
        NativeBytes digest, NativeBytes certificates, NativeTrust* trust, nuint work,
        NativeWorkspace* workspace, NativeValidationReport* report, NativeBytes* path, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_signed_data_read(byte* input, nuint length, uint profile,
        Limits limits, nuint* work, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_signer_info_read(byte* input, nuint length, uint profile,
        Limits limits, nuint* work, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_signers_read(byte* input, nuint length, uint profile,
        Limits limits, nuint* work, nuint* layout, nuint capacity, nuint* count);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_digest_algorithms_check(NativeBytes algorithms,
        NativeBytes oid, NativeBytes parameters, Limits limits, nuint* work, uint* algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_cms_read(NativeBytes encoded, PivCmsKind kind,
        TlvProfile profile, CmsAttributeEncoding encoding, CmsAttributeOids oids, CmsOtherAttributes other,
        NativeBytes fascn, NativeBytes guid, Limits limits, nuint* work, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_signed_attributes_read(NativeBytes encoded,
        uint encoding, uint oids, uint other, Limits limits, nuint* work, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_content_digest(NativeBytes encoded, uint algorithm,
        Limits limits, nuint* work, byte* digest, nuint capacity, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_content_digest_check(NativeBytes signedType,
        NativeBytes signedDigest, NativeBytes expectedType, uint algorithm, NativeBytes digest,
        nuint* work, uint* matched);
}
