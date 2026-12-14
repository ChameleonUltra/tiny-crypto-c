// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Set of registered identifiers accepted for the credential.</summary>
public enum PivOidProfile : uint
{
    /// <summary>Federal PIV identifiers.</summary>
    Only = NativeConstants.PivOidsOnly,
    /// <summary>PIV identifiers and their registered TWIC counterparts.</summary>
    TwicCompatible = NativeConstants.PivOidsTwicCompatible,
    /// <summary>Shared PIV identifiers and PIV-I policies and usages.</summary>
    Pivi = NativeConstants.PivOidsPivi,
    /// <summary>Shared PIV identifiers and CertiPath CIV policies.</summary>
    Civ = NativeConstants.PivOidsCiv
}

/// <summary>Role of an object identifier under the selected profile.</summary>
public enum PivOid : uint
{
    /// <summary>Unrecognized contents for this profile.</summary>
    Unknown = NativeConstants.PivOidUnknown,
    /// <summary>TWIC digital signature policy.</summary>
    PolicyDigitalSignature = NativeConstants.PivOidPolicyDigitalSignature,
    /// <summary>Federal common policy or TWIC key management policy.</summary>
    PolicyCommon = NativeConstants.PivOidPolicyCommon,
    /// <summary>Device certificate policy.</summary>
    PolicyDevices = NativeConstants.PivOidPolicyDevices,
    /// <summary>Authentication certificate policy.</summary>
    PolicyAuthentication = NativeConstants.PivOidPolicyAuthentication,
    /// <summary>Card authentication certificate policy.</summary>
    PolicyCardAuthentication = NativeConstants.PivOidPolicyCardAuthentication,
    /// <summary>Cardholder Unique Identifier content type.</summary>
    ChuidContent = NativeConstants.PivOidChuidContent,
    /// <summary>Biometric object content type.</summary>
    BiometricContent = NativeConstants.PivOidBiometricContent,
    /// <summary>Signer distinguished name attribute.</summary>
    SignerName = NativeConstants.PivOidSignerName,
    /// <summary>Federal Agency Smart Credential Number identifier.</summary>
    Fascn = NativeConstants.PivOidFascn,
    /// <summary>Content signing extended key usage.</summary>
    ContentSigning = NativeConstants.PivOidContentSigning,
    /// <summary>Card authentication extended key usage.</summary>
    CardAuthentication = NativeConstants.PivOidCardAuthentication,
    /// <summary>Background check extension.</summary>
    BackgroundCheck = NativeConstants.PivOidBackgroundCheck,
    /// <summary>Content signing certificate policy.</summary>
    PolicyContentSigning = NativeConstants.PivOidPolicyContentSigning,
    /// <summary>CIV software certificate policy.</summary>
    PolicySoftware = NativeConstants.PivOidPolicySoftware
}

/// <summary>Classify registered credential object identifiers independently of trust validation.</summary>
public static unsafe class PivOids
{
    /// <summary>Identify the exact OID contents without the ASN.1 tag or length.
    /// Malformed, unregistered and out-of-profile contents return Unknown.</summary>
    /// <param name="oid">OID contents, excluding the ASN.1 tag and length.</param>
    /// <param name="profile">Identifier set accepted for this credential.</param>
    /// <returns>Registered role, or Unknown for an invalid or out-of-profile identifier.</returns>
    public static PivOid Identify(ReadOnlySpan<byte> oid, PivOidProfile profile)
    {
        NativeAbi.CheckAbi();
        nuint role;
        fixed (byte* data = oid)
            FfiStatus.Check(NativeCrypto.TC_FFI_piv_oid_identify(new(data, oid.Length), profile, &role),
                "PIV object identifier");
        return checked((PivOid)role);
    }

    /// <summary>Return a fresh copy of the CertiPath CIV content signing policy OID contents.</summary>
    /// <returns>Owned copy of the policy OID contents, excluding the tag and length.</returns>
    public static byte[] CivContentSigningPolicy()
    {
        var policy = new byte[HostConstants.PivCivPolicyBytes];
        WriteCivContentSigningPolicy(policy);
        return policy;
    }

    /// <summary>Write the 12 contents bytes of 1.3.6.1.4.1.24019.1.1.2.4 at the start of the destination.</summary>
    /// <param name="destination">Space for at least 12 bytes.</param>
    public static void WriteCivContentSigningPolicy(Span<byte> destination)
    {
        NativeAbi.CheckAbi();
        fixed (byte* output = destination)
            FfiStatus.Check(NativeCrypto.TC_FFI_piv_civ_content_signing_policy(output, (nuint)destination.Length),
                "CIV content signing policy", outputLimit: true);
    }
}

/// <summary>Application that supplies the object catalog.</summary>
public enum PivApplication : uint
{
    /// <summary>No application selected.</summary>
    None = NativeConstants.PivApplicationNone,
    /// <summary>PIV application.</summary>
    Piv = NativeConstants.PivApplicationPiv,
    /// <summary>TWIC application.</summary>
    Twic = NativeConstants.PivApplicationTwic
}

/// <summary>Content type of a PIV or TWIC data object.</summary>
public enum PivObjectKind : byte
{
    /// <summary>Card Capability Container.</summary>
    Ccc = NativeConstants.PivKindCcc,
    /// <summary>Signed Cardholder Unique Identifier.</summary>
    Chuid = NativeConstants.PivKindChuid,
    /// <summary>Unsigned Cardholder Unique Identifier.</summary>
    UnsignedChuid = NativeConstants.PivKindUnsignedChuid,
    /// <summary>Certificate for the indicated key reference.</summary>
    Certificate = NativeConstants.PivKindCertificate,
    /// <summary>Fingerprint record.</summary>
    Fingerprints = NativeConstants.PivKindFingerprints,
    /// <summary>Facial image.</summary>
    Face = NativeConstants.PivKindFace,
    /// <summary>Iris images.</summary>
    Iris = NativeConstants.PivKindIris,
    /// <summary>Security Object.</summary>
    Security = NativeConstants.PivKindSecurity,
    /// <summary>Printed Information.</summary>
    Printed = NativeConstants.PivKindPrinted,
    /// <summary>Discovery Object.</summary>
    Discovery = NativeConstants.PivKindDiscovery,
    /// <summary>Retired key history.</summary>
    KeyHistory = NativeConstants.PivKindKeyHistory,
    /// <summary>Biometric Information Template group.</summary>
    BitGroup = NativeConstants.PivKindBitGroup,
    /// <summary>Secure messaging signer.</summary>
    SmSigner = NativeConstants.PivKindSmSigner,
    /// <summary>Pairing code reference data.</summary>
    PairingCode = NativeConstants.PivKindPairingCode,
    /// <summary>TWIC Privacy Key.</summary>
    TwicPrivacyKey = NativeConstants.PivKindTwicPrivacyKey,
    /// <summary>TWIC personal information.</summary>
    TwicPersonal = NativeConstants.PivKindTwicPersonal,
    /// <summary>TWIC signature image.</summary>
    TwicSignatureImage = NativeConstants.PivKindTwicSignatureImage
}

/// <summary>Read condition for a particular card interface.</summary>
public enum PivAccess : byte
{
    /// <summary>No additional condition.</summary>
    Always = NativeConstants.PivAccessAlways,
    /// <summary>PIN required.</summary>
    Pin = NativeConstants.PivAccessPin,
    /// <summary>PIN or on-card comparison required.</summary>
    PinOrOcc = NativeConstants.PivAccessPinOrOcc,
    /// <summary>Virtual contact interface required.</summary>
    Vci = NativeConstants.PivAccessVci,
    /// <summary>Virtual contact interface and PIN required.</summary>
    VciPin = NativeConstants.PivAccessVciPin,
    /// <summary>Virtual contact interface plus PIN or on-card comparison required.</summary>
    VciPinOrOcc = NativeConstants.PivAccessVciPinOrOcc,
    /// <summary>Reading is prohibited on this interface.</summary>
    Never = NativeConstants.PivAccessNever
}

/// <summary>Presence rule for this profile.</summary>
public enum PivRequirement : byte
{
    /// <summary>Always required.</summary>
    Mandatory = NativeConstants.PivMandatory,
    /// <summary>Required under a profile condition.</summary>
    Conditional = NativeConstants.PivConditional,
    /// <summary>May be absent.</summary>
    Optional = NativeConstants.PivOptional
}

/// <summary>One catalog entry. Describes the object independently of any physical card.</summary>
public sealed class PivObjectInfo
{
    [InlineArray(3)]
    private struct TagBytes
    {
        private byte first;
    }

    private readonly TagBytes tag;
    private readonly int tagLength;

    /// <summary>Exact GET DATA tag, one to three bytes.</summary>
    public ReadOnlySpan<byte> Tag => tag[..tagLength];
    /// <summary>Object contents.</summary>
    public PivObjectKind Kind { get; }
    /// <summary>Read condition on the contact interface.</summary>
    public PivAccess Contact { get; }
    /// <summary>Read condition on the contactless interface.</summary>
    public PivAccess Contactless { get; }
    /// <summary>Presence rule for the selected profile.</summary>
    public PivRequirement Requirement { get; }
    /// <summary>Key reference for a certificate, otherwise null.</summary>
    public byte? KeyReference { get; }
    /// <summary>Catalog flags, including NativeConstants.PivObjectSecret.</summary>
    public byte Flags { get; }
    /// <summary>Whether this object contains secret material.</summary>
    public bool IsSecret => (Flags & NativeConstants.PivObjectSecret) != 0;
    /// <summary>Container identifier, unique within the catalog.</summary>
    public ushort Container { get; }
    /// <summary>Minimum container capacity in bytes.</summary>
    public ushort MinimumCapacity { get; }

    internal PivObjectInfo(ReadOnlySpan<nuint> row)
    {
        checked
        {
            tagLength = (int)row[0];
            if (tagLength is < 1 or > 3)
                throw new InvalidOperationException("Unexpected native catalog tag length.");
            for (int i = 0; i < tagLength; ++i) tag[i] = (byte)row[i + 1];
            Kind = (PivObjectKind)row[4];
            Contact = (PivAccess)row[5];
            Contactless = (PivAccess)row[6];
            Requirement = (PivRequirement)row[7];
            KeyReference = row[8] == 0 ? null : (byte)row[8];
            Flags = (byte)row[9];
            Container = (ushort)row[10];
            MinimumCapacity = (ushort)row[11];
        }
    }
}

/// <summary>Readable object definitions in native catalog order. Lookups perform no card I/O.</summary>
public sealed class PivCatalog : IReadOnlyList<PivObjectInfo>
{
    [InlineArray(HostConstants.PivCatalogEntries)]
    private struct Layout
    {
        private nuint first;
    }

    /// <summary>Application whose objects the catalog describes.</summary>
    public PivApplication Application { get; }
    /// <summary>Card profile used for all lookups.</summary>
    public CardProfile Profile { get; }

    /// <summary>Choose both the selected application and card profile.</summary>
    /// <param name="application">Application selected on the card.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected application or profile is invalid.
    /// </exception>
    public PivCatalog(PivApplication application, CardProfile profile)
    {
        NativeAbi.CheckAbi();
        if (!Enum.IsDefined(application)) throw new ArgumentOutOfRangeException(nameof(application));
        if (!Enum.IsDefined(profile)) throw new ArgumentOutOfRangeException(nameof(profile));
        Application = application;
        Profile = profile;
        Count = checked((int)NativeCrypto.TC_FFI_piv_catalog_count(application, profile));
    }

    /// <summary>Number of definitions. Zero when the build has no catalog for this pair.</summary>
    public int Count { get; }

    /// <summary>Read the catalog entry for the selected application and profile.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public unsafe PivObjectInfo this[int index]
    {
        get
        {
            ArgumentOutOfRangeException.ThrowIfNegative(index);
            Layout layout = default;
            Span<nuint> row = layout;
            fixed (nuint* output = row)
            {
                int status = NativeCrypto.TC_FFI_piv_catalog_at(Application, Profile, (nuint)index,
                    output, (nuint)row.Length);
                if (status == FfiStatus.End) throw new ArgumentOutOfRangeException(nameof(index));
                FfiStatus.Check(status, "PIV catalog");
            }
            return new PivObjectInfo(row);
        }
    }

    /// <summary>Find the exact GET DATA tag. An absent entry returns null.</summary>
    /// <param name="tag">Object tag as encoded for GET DATA.</param>
    /// <returns>Matching catalog metadata, or null for an unknown tag.</returns>
    /// <exception cref="NotSupportedException">This build omits all catalogs.</exception>
    public unsafe PivObjectInfo? Find(ReadOnlySpan<byte> tag)
    {
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = tag)
        fixed (nuint* output = row)
        {
            int status = NativeCrypto.TC_FFI_piv_catalog_find(Application, Profile,
                new(data, tag.Length), output, (nuint)row.Length);
            if (status == FfiStatus.End) return null;
            FfiStatus.Check(status, "PIV catalog");
        }
        return new PivObjectInfo(row);
    }

    /// <summary>Enumerate entries in the selected catalog's table order.</summary>
    /// <returns>A new enumerator positioned before the first object.</returns>
    public IEnumerator<PivObjectInfo> GetEnumerator()
    {
        for (int index = 0; index < Count; ++index) yield return this[index];
    }

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}

/// <summary>Card Capability Container. Keep the input stable while reading its fields.</summary>
public readonly unsafe ref struct PivCcc
{
    [InlineArray(HostConstants.PivCccEntries)]
    private struct Layout
    {
        private nuint first;
    }

    /// <summary>Card identifier in field F0.</summary>
    public ReadOnlySpan<byte> CardIdentifier { get; }
    /// <summary>Raw CardURL bytes in F3.</summary>
    public ReadOnlySpan<byte> CardUrl { get; }
    /// <summary>Access control rules in F6.</summary>
    public ReadOnlySpan<byte> AccessControlRules { get; }
    /// <summary>Container version, or null for an empty F1.</summary>
    public byte? ContainerVersion { get; }
    /// <summary>Grammar version, or null for an empty F2.</summary>
    public byte? GrammarVersion { get; }
    /// <summary>PKCS #15 indicator, or null for an empty F4.</summary>
    public byte? Pkcs15 { get; }
    /// <summary>Data model byte as encoded in F5.</summary>
    public byte DataModel { get; }

    private PivCcc(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        static byte? Optional(nuint field) => field == nuint.MaxValue ? null : checked((byte)field);
        CardIdentifier = ParsedFields.Field(input, row, 0);
        CardUrl = ParsedFields.Field(input, row, 2);
        AccessControlRules = ParsedFields.Field(input, row, 4);
        ContainerVersion = Optional(row[6]);
        GrammarVersion = Optional(row[7]);
        Pkcs15 = Optional(row[8]);
        DataModel = checked((byte)row[9]);
    }

    /// <summary>Read a complete 53 container, or its contents when wrapped is false.</summary>
    /// <param name="encoded">Complete tag 53 object or its value bytes, according to wrapped.</param>
    /// <param name="wrapped">True for the full outer container. False for its value bytes alone.</param>
    /// <returns>Card capability container fields borrowed from the input.</returns>
    public static PivCcc Read(ReadOnlySpan<byte> encoded, bool wrapped = true)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_ccc_read(new(data, encoded.Length),
                wrapped ? 1u : 0u, output, (nuint)row.Length), "Card Capability Container");
        return new PivCcc(encoded, row);
    }
}

/// <summary>Counts of retired key management keys and a borrowed URL. Keep the input unchanged.</summary>
public readonly unsafe ref struct PivKeyHistory
{
    [InlineArray(HostConstants.PivKeyHistoryEntries)]
    private struct Layout
    {
        private nuint first;
    }

    /// <summary>Retired keys whose certificates reside on the card.</summary>
    public byte OnCard { get; }
    /// <summary>Retired keys whose certificates reside off the card.</summary>
    public byte OffCard { get; }
    /// <summary>Off-card certificate URL as encoded, empty if absent.</summary>
    public ReadOnlySpan<byte> Url { get; }

    private PivKeyHistory(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        OnCard = checked((byte)row[0]);
        OffCard = checked((byte)row[1]);
        Url = ParsedFields.Field(input, row, 2);
    }

    /// <summary>Read a complete 53 container, or its contents when wrapped is false.</summary>
    /// <param name="encoded">Complete tag 53 object or its value bytes, according to wrapped.</param>
    /// <param name="wrapped">True for the full outer container. False for its value bytes alone.</param>
    /// <returns>Key history counts and any references to off-card certificates.</returns>
    public static PivKeyHistory Read(ReadOnlySpan<byte> encoded, bool wrapped = true)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_key_history_read(new(data, encoded.Length),
                wrapped ? 1u : 0u, output, (nuint)row.Length), "PIV Key History");
        return new PivKeyHistory(encoded, row);
    }
}

/// <summary>Biometric Information Templates borrowed from one 7F61 group. Keep the input unchanged.</summary>
public readonly unsafe ref struct PivBitGroup
{
    [InlineArray(HostConstants.PivBitGroupEntries)]
    private struct Layout
    {
        private nuint first;
    }

    private readonly ReadOnlySpan<byte> first;
    private readonly ReadOnlySpan<byte> second;

    /// <summary>Number of finger templates, zero through two.</summary>
    public int Count { get; }

    /// <summary>Borrow a biometric template (7F60) value in card order.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public ReadOnlySpan<byte> this[int index]
    {
        get
        {
            if ((uint)index >= (uint)Count) throw new ArgumentOutOfRangeException(nameof(index));
            return index == 0 ? first : second;
        }
    }

    private PivBitGroup(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Count = checked((int)row[0]);
        first = ParsedFields.Field(input, row, 1);
        second = ParsedFields.Field(input, row, 3);
    }

    /// <summary>Read a complete 7F61 group with its own tag. Verify the Discovery Object's
    /// on-card comparison flag separately for a nonempty group.</summary>
    /// <param name="encoded">Complete 7F61 biometric information template group.</param>
    /// <returns>Borrowed templates. Check the Discovery Object before relying on them.</returns>
    public static PivBitGroup Read(ReadOnlySpan<byte> encoded)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_bit_group_read(new(data, encoded.Length),
                output, (nuint)row.Length), "PIV BIT group");
        return new PivBitGroup(encoded, row);
    }
}

/// <summary>Field layout of the certificate container.</summary>
public enum PivCertificateProfile : uint
{
    /// <summary>PIV certificate slot with an optional MSCUID.</summary>
    Slot = NativeConstants.PivCertificateSlot,
    /// <summary>TWIC certificate with an optional empty FE field.</summary>
    Twic = NativeConstants.PivCertificateTwic,
    /// <summary>Secure messaging signer with an optional intermediate CVC.</summary>
    SmSigner = NativeConstants.PivCertificateSmSigner
}

/// <summary>Encoding of the certificate value in the source container.</summary>
public enum PivCertificateCompression : uint
{
    /// <summary>Uncompressed certificate.</summary>
    Plain = NativeConstants.PivCertificatePlain,
    /// <summary>GZIP-compressed certificate.</summary>
    Gzip = NativeConstants.PivCertificateGzip
}

/// <summary>Borrowed certificate container fields. Validate the certificate separately.</summary>
public readonly unsafe ref struct PivCertificate
{
    [InlineArray(HostConstants.PivCertificateEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Original tag 70 contents after Read, or the DER sequence after Decode.</summary>
    public ReadOnlySpan<byte> Certificate { get; }
    /// <summary>Complete intermediate CVC including tag 7F21 and length, or empty if absent.</summary>
    public ReadOnlySpan<byte> IntermediateCvc { get; }
    /// <summary>Optional tag 72 value outside the signed certificate, or empty if absent.</summary>
    public ReadOnlySpan<byte> Mscuid { get; }
    /// <summary>Original compression method, retained after decoding.</summary>
    public PivCertificateCompression Compression { get; }

    private PivCertificate(ReadOnlySpan<byte> container, ReadOnlySpan<byte> certificateSource,
        scoped ReadOnlySpan<nuint> row)
    {
        Certificate = ParsedFields.Field(certificateSource, row, 0);
        IntermediateCvc = ParsedFields.Field(container, row, 2);
        Mscuid = ParsedFields.Field(container, row, 4);
        Compression = checked((PivCertificateCompression)row[6]);
    }

    /// <summary>Read a complete tag 53 container. The size limit applies to the encoded
    /// certificate value. Keep the container unchanged while using the views.</summary>
    /// <param name="container">Complete certificate container, including tag 53.</param>
    /// <param name="profile">Rules for this certificate container.</param>
    /// <param name="maxCertificateBytes">Maximum bytes in the encoded certificate value.</param>
    /// <returns>Container fields with the encoded certificate still in its original form.</returns>
    public static PivCertificate Read(ReadOnlySpan<byte> container, PivCertificateProfile profile,
        nuint maxCertificateBytes)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* input = container)
        fixed (nuint* fields = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_certificate_read(new(input, container.Length),
                profile, maxCertificateBytes, fields, (nuint)row.Length), "PIV certificate container");
        return new PivCertificate(container, container, row);
    }

    /// <summary>Require one complete DER sequence. Plain certificates borrow the container.
    /// GZIP decoding charges remaining work and writes to the separate destination.
    /// Keep both buffers unchanged while using the returned spans. The size limit applies
    /// to the encoded value. The destination length limits decompression.</summary>
    /// <param name="container">Complete certificate container, including tag 53.</param>
    /// <param name="profile">Rules for this certificate container.</param>
    /// <param name="maxCertificateBytes">Maximum bytes in the encoded certificate value.</param>
    /// <param name="destination">Separate destination for decompressed DER certificate bytes.</param>
    /// <param name="remaining">Work units available on entry and left on return.</param>
    /// <returns>Certificate backed by the original container or the decompression destination.</returns>
    /// <exception cref="OverflowException">Encoded value, output size or work exceeds its limit.</exception>
    /// <exception cref="ArgumentException">Malformed input, invalid arguments or overlapping storage.</exception>
    public static PivCertificate Decode(ReadOnlySpan<byte> container, PivCertificateProfile profile,
        nuint maxCertificateBytes, Span<byte> destination, scoped ref nuint remaining)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* input = container)
        fixed (byte* output = destination)
        fixed (nuint* work = &remaining)
        fixed (nuint* fields = row)
        {
            NativeWorkspace der = new() { Data = output, Capacity = (nuint)destination.Length };
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_certificate_decode(new(input, container.Length),
                profile, maxCertificateBytes, work, der, fields, (nuint)row.Length), "PIV certificate");
        }
        return new PivCertificate(container, row[6] == NativeConstants.PivCertificateGzip ? destination : container, row);
    }
}

/// <summary>Rules for interpreting Discovery, Printed Information and facial records.</summary>
public enum PivObjectProfile : uint
{
    /// <summary>Federal PIV object format.</summary>
    Piv = NativeConstants.PivDiscoveryPiv,
    /// <summary>TWIC object format.</summary>
    Twic = NativeConstants.PivDiscoveryTwic
}

/// <summary>Usage flags in the first PIV policy byte.</summary>
[Flags]
public enum PivPinPolicy : byte
{
    /// <summary>Application PIN.</summary>
    PivPin = NativeConstants.PivPolicyPivPin,
    /// <summary>Global PIN.</summary>
    GlobalPin = NativeConstants.PivPolicyGlobalPin,
    /// <summary>On-card comparison.</summary>
    Occ = NativeConstants.PivPolicyOcc,
    /// <summary>Virtual contact interface.</summary>
    Vci = NativeConstants.PivPolicyVci,
    /// <summary>Virtual contact interface without pairing.</summary>
    VciWithoutPairing = NativeConstants.PivPolicyVciWithoutPairing
}

/// <summary>Preference encoded in the second usage byte.</summary>
public enum PivPinPreference : byte
{
    /// <summary>No preference indicated.</summary>
    None = NativeConstants.PivPreferenceNone,
    /// <summary>Application PIN.</summary>
    Piv = NativeConstants.PivPreferencePivPin,
    /// <summary>Global PIN.</summary>
    Global = NativeConstants.PivPreferenceGlobalPin
}

/// <summary>Preferred PIN reference from the Discovery Object.</summary>
public enum PivPinReference : byte
{
    /// <summary>Global PIN.</summary>
    Global = NativeConstants.PivReferenceGlobal,
    /// <summary>Application PIN.</summary>
    Piv = NativeConstants.PivReferencePiv
}

/// <summary>A Discovery Object with a borrowed application identifier. Keep the source bytes stable.</summary>
public readonly unsafe ref struct PivDiscovery
{
    [InlineArray(HostConstants.PivDiscoveryEntries)]
    private struct Layout
    {
        private nuint first;
    }

    /// <summary>Application identifier from the 4F field.</summary>
    public ReadOnlySpan<byte> Aid { get; }
    /// <summary>First PIN usage policy byte.</summary>
    public PivPinPolicy Policy { get; }
    /// <summary>Second PIN usage policy byte.</summary>
    public PivPinPreference Preference { get; }
    /// <summary>Preferred reference, or null if reference selection is unavailable.</summary>
    public PivPinReference? PreferredPin { get; }

    private PivDiscovery(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Aid = ParsedFields.Field(input, row, 0);
        Policy = (PivPinPolicy)checked((byte)row[2]);
        Preference = (PivPinPreference)checked((byte)row[3]);
        PreferredPin = row[4] == nuint.MaxValue ? null : (PivPinReference)checked((byte)row[4]);
    }

    /// <summary>Read a complete 7E object. Authenticate its contents before relying on the policy.</summary>
    /// <param name="encoded">Complete Discovery Object including tag 7E.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <returns>Application and policy fields before authentication.</returns>
    public static PivDiscovery Read(ReadOnlySpan<byte> encoded, PivObjectProfile profile)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_discovery_read(new(data, encoded.Length),
                profile, output, (nuint)row.Length), "Discovery Object");
        return new PivDiscovery(encoded, row);
    }
}

/// <summary>Printed Information fields borrowed from a stable input buffer.</summary>
public readonly unsafe ref struct PivPrinted
{
    [InlineArray(HostConstants.PivPrintedEntries)]
    private struct Layout
    {
        private nuint first;
    }

    /// <summary>Printed name.</summary>
    public ReadOnlySpan<byte> Name { get; }
    /// <summary>Required employee affiliation field, possibly empty.</summary>
    public ReadOnlySpan<byte> EmployeeAffiliation { get; }
    /// <summary>Original expiration text in the selected profile's format.</summary>
    public ReadOnlySpan<byte> ExpirationText { get; }
    /// <summary>Last calendar day in UTC.</summary>
    public DateOnly Expiration { get; }
    /// <summary>Printed card serial number.</summary>
    public ReadOnlySpan<byte> CardSerialNumber { get; }
    /// <summary>Printed issuer identifier.</summary>
    public ReadOnlySpan<byte> IssuerIdentification { get; }
    /// <summary>True when the first organization field exists, even if empty.</summary>
    public bool HasOrganization1 { get; }
    /// <summary>First organization line.</summary>
    public ReadOnlySpan<byte> Organization1 { get; }
    /// <summary>True when the second organization field exists, even if empty.</summary>
    public bool HasOrganization2 { get; }
    /// <summary>Second organization line.</summary>
    public ReadOnlySpan<byte> Organization2 { get; }

    private PivPrinted(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Name = ParsedFields.Field(input, row, 0);
        EmployeeAffiliation = ParsedFields.Field(input, row, 2);
        ExpirationText = ParsedFields.Field(input, row, 4);
        CardSerialNumber = ParsedFields.Field(input, row, 6);
        IssuerIdentification = ParsedFields.Field(input, row, 8);
        HasOrganization1 = row[10] != nuint.MaxValue;
        Organization1 = ParsedFields.Field(input, row, 10);
        HasOrganization2 = row[12] != nuint.MaxValue;
        Organization2 = ParsedFields.Field(input, row, 12);
        Expiration = new DateOnly(checked((int)row[14]), checked((int)row[15]), checked((int)row[16]));
    }

    /// <summary>Read a complete 53 container, or its contents when wrapped is false.
    /// Pass decrypted bytes for TWIC. Verify integrity separately.</summary>
    /// <param name="encoded">Complete tag 53 object or its value bytes, according to wrapped.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="wrapped">True for the full outer container. False for its value bytes alone.</param>
    /// <returns>Printed information borrowed from the supplied bytes.</returns>
    public static PivPrinted Read(ReadOnlySpan<byte> encoded, PivObjectProfile profile, bool wrapped = true)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_printed_read(new(data, encoded.Length),
                wrapped ? 1u : 0u, profile, output, (nuint)row.Length), "Printed Information");
        return new PivPrinted(encoded, row);
    }

    /// <summary>Require a match with eight authenticated ASCII CHUID date bytes (YYYYMMDD)
    /// and a whole-second instant through the end of that UTC day.</summary>
    /// <param name="chuidExpiration">
    /// Authenticated CHUID expiration as eight ASCII digits in YYYYMMDD order.
    /// </param>
    /// <param name="at">Whole-second instant at which to evaluate expiration.</param>
    /// <returns>True when the dates agree and the expiration day has not ended in UTC.</returns>
    public bool CheckExpiration(ReadOnlySpan<byte> chuidExpiration, DateTimeOffset at)
    {
        NativeAbi.CheckAbi();
        var fields = X509.UtcFields(at);
        // A default view has no parsed date. Keep it distinct from January 1 of year 1.
        uint date = ExpirationText.IsEmpty ? 0u :
            (uint)(Expiration.Year * 10000 + Expiration.Month * 100 + Expiration.Day);
        int valid;
        fixed (byte* data = chuidExpiration)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_printed_expiration_check(date,
                new(data, chuidExpiration.Length), &fields[0], HostConstants.X509TimeFields, &valid),
                "Printed Information expiration");
        return valid != 0;
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_certificate_read(NativeBytes container, PivCertificateProfile profile,
        nuint maxCertificateBytes, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_certificate_decode(NativeBytes container, PivCertificateProfile profile,
        nuint maxCertificateBytes, nuint* work, NativeWorkspace der, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_oid_identify(NativeBytes oid, PivOidProfile profile, nuint* role);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_civ_content_signing_policy(byte* output, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_discovery_read(NativeBytes encoded, PivObjectProfile profile,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_printed_read(NativeBytes encoded, uint wrapped,
        PivObjectProfile profile, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_printed_expiration_check(uint expiration,
        NativeBytes chuidExpiration, uint* at, nuint fieldCount, int* valid);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_piv_catalog_count(PivApplication application, CardProfile profile);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_catalog_at(PivApplication application, CardProfile profile,
        nuint index, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_catalog_find(PivApplication application, CardProfile profile,
        NativeBytes tag, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_ccc_read(NativeBytes encoded, uint wrapped,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_key_history_read(NativeBytes encoded, uint wrapped,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_bit_group_read(NativeBytes encoded, nuint* layout, nuint capacity);
}
