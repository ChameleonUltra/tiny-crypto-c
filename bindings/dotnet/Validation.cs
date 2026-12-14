// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Required CRL coverage for an otherwise valid path.</summary>
public enum RevocationPolicy : uint
{
    /// <summary>Require complete revocation evidence.</summary>
    Required = 0,
    /// <summary>Check available evidence and report incomplete coverage.</summary>
    WhenAvailable = 1
}

/// <summary>Exceptions for one validation call. Certificate and card validation accept
/// only Strict or CrlThisUpdate. CMS validation accepts combinations.</summary>
[Flags]
public enum ValidationCompatibility : uint
{
    /// <summary>Require numbered CRLs, DER CMS framing and attributes, and NULL rsaEncryption parameters.</summary>
    Strict = 0,
    /// <summary>Allow ordering unnumbered CRLs by thisUpdate.</summary>
    CrlThisUpdate = 1,
    /// <summary>Allow BER framing of the CMS envelope.</summary>
    CmsBerEnvelope = 2,
    /// <summary>Accept the received order of definite-length signed attributes.</summary>
    CmsBerAttributes = 4,
    /// <summary>Allow omitted rsaEncryption parameters in CMS.</summary>
    CmsAbsentRsaParameters = 8
}

/// <summary>Required key usage bits, in RFC 5280 section 4.2.1.3 order.</summary>
[Flags]
public enum CertificateKeyUsage : ushort
{
    /// <summary>Apply the protocol's usage policy.</summary>
    None = 0,
    /// <summary>Digital signature.</summary>
    DigitalSignature = NativeConstants.KeyUsageDigitalSignature,
    /// <summary>Content commitment.</summary>
    ContentCommitment = NativeConstants.KeyUsageContentCommitment,
    /// <summary>Key encipherment.</summary>
    KeyEncipherment = NativeConstants.KeyUsageKeyEncipherment,
    /// <summary>Data encipherment.</summary>
    DataEncipherment = NativeConstants.KeyUsageDataEncipherment,
    /// <summary>Key agreement.</summary>
    KeyAgreement = NativeConstants.KeyUsageKeyAgreement,
    /// <summary>Certificate signing.</summary>
    CertificateSign = NativeConstants.KeyUsageCertSign,
    /// <summary>CRL signing.</summary>
    CrlSign = NativeConstants.KeyUsageCrlSign,
    /// <summary>Encipher only.</summary>
    EncipherOnly = NativeConstants.KeyUsageEncipherOnly,
    /// <summary>Decipher only.</summary>
    DecipherOnly = NativeConstants.KeyUsageDecipherOnly,
    /// <summary>All nine key usage bits.</summary>
    All = NativeConstants.KeyUsageAll
}

/// <summary>Explicit trust anchors, untrusted certificates and CRLs in DER.
/// Include CRL signers among candidates even when trusted as anchors. The lists
/// are copied. Keep their underlying bytes unchanged for the lifetime of the store.</summary>
public sealed class ValidationTrust
{
    internal const int MaxAnchors = 32;
    internal const int MaxCandidates = 128;
    internal const int MaxCrls = 128;
    internal const int MaxParts = 128;
    internal readonly ReadOnlyMemory<byte>[] Anchors, Candidates, Crls;

    /// <summary>Supply 1–32 anchors, up to 128 candidates and up to 128 CRLs.</summary>
    /// <param name="anchors">One to 32 explicitly trusted certificates.</param>
    /// <param name="candidates">Up to 128 untrusted certificates for path building.</param>
    /// <param name="crls">Up to 128 encoded certificate revocation lists.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The anchor set is empty or a record count exceeds its limit.
    /// </exception>
    public ValidationTrust(ReadOnlySpan<ReadOnlyMemory<byte>> anchors,
        ReadOnlySpan<ReadOnlyMemory<byte>> candidates = default,
        ReadOnlySpan<ReadOnlyMemory<byte>> crls = default)
    {
        if (anchors.IsEmpty)
            throw new ArgumentOutOfRangeException(nameof(anchors));
        CheckCounts(anchors.Length, candidates.Length, crls.Length);
        Anchors = anchors.ToArray();
        Candidates = candidates.ToArray();
        Crls = crls.ToArray();
    }

    internal static void CheckCounts(int anchors, int candidates, int crls)
    {
        if (anchors > MaxAnchors)
            throw new ArgumentOutOfRangeException(nameof(anchors));
        if (candidates > MaxCandidates)
            throw new ArgumentOutOfRangeException(nameof(candidates));
        if (crls > MaxCrls)
            throw new ArgumentOutOfRangeException(nameof(crls));
    }
}

/// <summary>
/// Successful path or CMS validation. Check revocation coverage against the application policy.
/// </summary>
/// <param name="AnchorIndex">Zero-based trust anchor index for a certificate, null for CMS.</param>
/// <param name="RevocationChecked">True for complete revocation coverage.</param>
/// <param name="RemainingWork">Unspent validation work units.</param>
public readonly record struct ValidationReport(nuint? AnchorIndex, bool RevocationChecked, nuint RemainingWork);

/// <summary>Credential profile for certificate usage and identifier rules.</summary>
public enum CardProfile : uint
{
    /// <summary>Federal PIV.</summary>
    Piv,
    /// <summary>Legacy TWIC.</summary>
    TwicLegacy,
    /// <summary>NEXGEN TWIC.</summary>
    TwicNexgen,
    /// <summary>PIV-Interoperable.</summary>
    PivI,
    /// <summary>Commercial Identity Verification.</summary>
    Civ
}

/// <summary>Key reference of the certificate under validation.</summary>
public enum CardKey : uint
{
    /// <summary>Requires the CHUID GUID and an empty purpose.</summary>
    PivAuthentication = 0x9a,
    /// <summary>Uses the selected profile's card authentication EKU rules.</summary>
    CardAuthentication = 0x9e
}

/// <summary>Identifiers borrow the original DER certificate. Empty spans represent absent fields.</summary>
public readonly ref struct CardCertificateReport
{
    /// <summary>Certificate path and revocation coverage.</summary>
    public ValidationReport Validation { get; }
    /// <summary>FASC-N bytes.</summary>
    public ReadOnlySpan<byte> Fascn { get; }
    /// <summary>Encoded FASC-N OID value.</summary>
    public ReadOnlySpan<byte> FascnOid { get; }
    /// <summary>Card UUID URN.</summary>
    public ReadOnlySpan<byte> UuidUrn { get; }
    /// <summary>Cardholder UUID URN.</summary>
    public ReadOnlySpan<byte> CardholderUuidUrn { get; }

    internal CardCertificateReport(ReadOnlySpan<byte> encoded, scoped ReadOnlySpan<nuint> row,
        ValidationReport validation)
    {
        Validation = validation;
        Fascn = ParsedFields.Field(encoded, row, 0);
        FascnOid = ParsedFields.Field(encoded, row, 2);
        UuidUrn = ParsedFields.Field(encoded, row, 4);
        CardholderUuidUrn = ParsedFields.Field(encoded, row, 6);
    }
}

/// <summary>The native verifier rejected the supplied evidence.</summary>
public sealed class ValidationException : CryptographicException
{
    /// <summary>Native status, including 4 for invalid, 16 for revoked, 17 for unavailable
    /// evidence and 18 for stale evidence.</summary>
    public int Status { get; }

    internal ValidationException(int status) : base($"Validation failed with status {status}.") =>
        Status = status;
}

/// <summary>Trust validation with caller-selected evidence and a whole-second evaluation time.
/// Supply purpose as the required extended key usage OID value without tag or length.
/// Keep all buffers stable through the call. Exhausted limits raise OverflowException.</summary>
public static unsafe partial class Validation
{
    /// <summary>Validate a DER certificate and its path under RFC 5280 section 6.</summary>
    /// <param name="encoded">DER certificate to validate.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Validated path details, revocation coverage and unused work units.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static ValidationReport ValidateCertificate(ReadOnlySpan<byte> encoded,
        ValidationTrust trust, DateTimeOffset at, RevocationPolicy revocation = RevocationPolicy.Required,
        ReadOnlySpan<byte> purpose = default, CertificateKeyUsage keyUsage = CertificateKeyUsage.None,
        nuint work = 200_000_000,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict) =>
        WithTrust(encoded, trust, at, revocation, purpose, keyUsage, work, compatibility,
            static (bytes, sources, budget, workspace) =>
            {
                NativeValidationReport report;
                int status = NativeCrypto.TC_FFI_x509_validate(bytes, sources, budget, workspace, &report);
                return Report(status, report);
            });

    /// <summary>Validate 9E or 9A (supply its CHUID GUID). For leaf OCSP set maxResponses
    /// and a delegate candidate limit. Issuer revocation still uses CRLs.</summary>
    /// <param name="encoded">DER certificate to validate.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="keyReference">Slot 9E for card authentication or 9A for PIV authentication.</param>
    /// <param name="cardGuid">Authenticated CHUID GUID for slot 9A.</param>
    /// <param name="twicReaderPolicy">
    /// Allow the registered PIV and TWIC identifier pairs for a TWIC reader.
    /// </param>
    /// <param name="ocsp">Optional OCSP response for the target certificate.</param>
    /// <param name="maxResponses">Upper bound on OCSP SingleResponse entries.</param>
    /// <param name="maxCertificates">Bound on responder certificate candidates.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Validated certificate identity and path details.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static CardCertificateReport ValidateCardCertificate(ReadOnlySpan<byte> encoded,
        ValidationTrust trust, DateTimeOffset at, CardProfile profile, CardKey keyReference,
        ReadOnlySpan<byte> cardGuid = default, bool twicReaderPolicy = false,
        ReadOnlySpan<byte> ocsp = default, nuint maxResponses = 0, nuint maxCertificates = 0,
        RevocationPolicy revocation = RevocationPolicy.Required, ReadOnlySpan<byte> purpose = default,
        CertificateKeyUsage keyUsage = CertificateKeyUsage.None, nuint work = 200_000_000,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        var row = new nuint[8];
        fixed (byte* guid = cardGuid, response = ocsp)
        {
            var request = new CardCertificateRequest
            {
                CardGuid = new(guid, cardGuid.Length), Ocsp = new(response, ocsp.Length),
                MaxResponses = maxResponses, MaxCertificates = maxCertificates,
                Profile = profile, KeyReference = keyReference,
                TwicReaderPolicy = twicReaderPolicy ? 1u : 0u
            };
            var result = WithTrust(encoded, trust, at, revocation, purpose, keyUsage, work,
                compatibility, (bytes, sources, budget, workspace) =>
                {
                    var card = request;
                    NativeValidationReport report;
                    fixed (nuint* identifiers = row)
                    {
                        int status = NativeCrypto.TC_FFI_piv_card_certificate_validate(bytes,
                            &card, identifiers, (nuint)row.Length, sources, budget, workspace, &report);
                        return Report(status, report);
                    }
                });
            return new(encoded, row, result);
        }
    }

    /// <summary>Select the signed CHUID schema for the application and credential.</summary>
    /// <param name="application">Application selected on the card.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="pivLegacy">Select legacy PIV handling for this card.</param>
    /// <returns>CHUID schema to use for the selected application and profile.</returns>
    public static ChuidProfile CardChuidProfile(PivApplication application, CardProfile profile,
        bool pivLegacy = false)
    {
        NativeAbi.CheckAbi();
        ChuidProfile schema;
        FfiStatus.Check(NativeCrypto.TC_FFI_piv_card_chuid_profile(
            application, profile, pivLegacy ? 1u : 0u, &schema), "CHUID profile");
        return schema;
    }

    /// <summary>Validate the 9E certificate and signed CHUID before any dependent objects.</summary>
    /// <param name="card">DER Card Authentication certificate from slot 9E.</param>
    /// <param name="signedChuid">Complete signed CHUID object.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="schema">Expected signed CHUID schema.</param>
    /// <param name="twicReaderPolicy">
    /// Allow the registered PIV and TWIC identifier pairs for a TWIC reader.
    /// </param>
    /// <param name="biometric">Optional biometric object to verify against the credential.</param>
    /// <param name="format">Expected biometric record format.</param>
    /// <param name="signatureKind">Required biometric signature profile.</param>
    /// <param name="requireCurrent">Require the biometric to be current at the evaluation time.</param>
    /// <param name="security">Optional Security Object container with its signed digest map.</param>
    /// <param name="objects">Container identifiers and corresponding digest inputs.</param>
    /// <param name="singleDigest">Check one named digest instead of requiring the complete inventory.</param>
    /// <param name="unsignedChuid">Check the TWIC unsigned CHUID after validating the full inventory.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Validated path details, revocation coverage and unused work units.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    /// <remarks>Supply complete CHUID and security containers. For a biometric, pass the BC
    /// value. Each inventory entry pairs a container ID with the bytes to hash. Omitting
    /// objects authenticates only the map. Set singleDigest to check one object, or
    /// unsignedChuid to check TWIC container 3002 after validating the full inventory.
    /// The report identifies the card anchor and revocation coverage across all paths.</remarks>
    public static ValidationReport ValidatePivCredential(ReadOnlySpan<byte> card,
        ReadOnlySpan<byte> signedChuid, ValidationTrust trust, DateTimeOffset at,
        CardProfile profile, ChuidProfile schema, bool twicReaderPolicy = false,
        ReadOnlyMemory<byte>? biometric = null, PivCbeffFormat format = PivCbeffFormat.Unknown,
        PivCmsKind signatureKind = PivCmsKind.Biometric, bool requireCurrent = true,
        ReadOnlyMemory<byte>? security = null,
        (ushort Container, ReadOnlyMemory<byte> Value)[] objects = null,
        bool singleDigest = false, bool unsignedChuid = false,
        RevocationPolicy revocation = RevocationPolicy.Required, nuint work = 200_000_000,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        if (objects is { Length: 0 or > NativeConstants.LdsMaxGroups })
            throw new ArgumentOutOfRangeException(nameof(objects));
        if (biometric is { IsEmpty: true } || security is { IsEmpty: true })
            throw new ArgumentException("Empty credential object.");
        objects ??= [];
        var ids = Array.ConvertAll(objects, entry => entry.Container);
        using var pins = new PinnedParts(Array.ConvertAll(objects, entry => entry.Value));
        fixed (NativeBytes* values = pins.Descriptors)
        fixed (ushort* containers = ids)
        fixed (byte* input = signedChuid, record = biometric.GetValueOrDefault().Span,
               map = security.GetValueOrDefault().Span)
        {
            var chuid = new NativeBytes(input, signedChuid.Length);
            var bc = new NativeBytes(record, biometric.GetValueOrDefault().Length);
            var signedMap = new NativeBytes(map, security.GetValueOrDefault().Length);
            var keys = containers;
            var parts = values;
            return WithTrust(card, trust, at, revocation, default, CertificateKeyUsage.None, work,
                compatibility, (bytes, sources, budget, workspace) =>
                {
                    NativeValidationReport report;
                    int status = NativeCrypto.TC_FFI_piv_credential_validate(
                        bytes, profile, chuid, schema, twicReaderPolicy ? 1u : 0u,
                        bc, format, signatureKind, requireCurrent ? 1u : 0u, signedMap,
                        keys, parts, (nuint)ids.Length, singleDigest ? 1u : 0u,
                        unsignedChuid ? 1u : 0u, sources, budget, workspace, &report);
                    return Report(status, report);
                }, cms: true);
        }
    }

    /// <summary>Validate a CMS ContentInfo and signer path. Supply expectedType as the
    /// content type OID value and signer as an optional required DER certificate.
    /// For detached content, provide up to 128 segments in signed order. The defaults
    /// select DER framing and the CMS attribute identifiers.</summary>
    /// <param name="encoded">CMS ContentInfo.</param>
    /// <param name="expectedType">Expected content type OID without its tag or length.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="signer">Optional DER signer certificate to require.</param>
    /// <param name="detached">Detached content fragments in their original signed order.</param>
    /// <param name="signerIndex">Zero-based signer position in signerInfos.</param>
    /// <param name="attributeOids">Attribute identifiers recognized in signed attributes.</param>
    /// <param name="otherAttributes">Policy for attributes outside the recognized set.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Validated path details, revocation coverage and unused work units.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static ValidationReport ValidateCms(ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> expectedType,
        ValidationTrust trust, DateTimeOffset at, ReadOnlySpan<byte> signer = default,
        ReadOnlySpan<ReadOnlyMemory<byte>> detached = default, nuint signerIndex = 0,
        CmsAttributeOids attributeOids = CmsAttributeOids.Cms,
        CmsOtherAttributes otherAttributes = CmsOtherAttributes.SkipListed,
        RevocationPolicy revocation = RevocationPolicy.Required, ReadOnlySpan<byte> purpose = default,
        CertificateKeyUsage keyUsage = CertificateKeyUsage.None, nuint work = 200_000_000,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
        => WithCms(encoded, expectedType, trust, at, signer, detached, signerIndex, attributeOids,
            otherAttributes, revocation, purpose, keyUsage, work, compatibility,
            static (bytes, request, sources, budget, workspace) =>
            {
                NativeValidationReport report;
                int status = NativeCrypto.TC_FFI_cms_validate(bytes, request, sources, budget, workspace, &report);
                return Report(status, report);
            });

    /// <summary>Verify the signature and build the signer path before checking revocation.
    /// Pass ContentInfo, or a single SignerInfo with its independently computed content digest.</summary>
    /// <param name="encoded">Complete CMS ContentInfo or one SignerInfo.</param>
    /// <param name="expectedType">Expected content type OID without its tag or length.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="signer">Optional DER signer certificate to require.</param>
    /// <param name="detached">Detached content fragments in their original signed order.</param>
    /// <param name="signerIndex">Zero-based signer position in signerInfos.</param>
    /// <param name="attributeOids">Attribute identifiers recognized in signed attributes.</param>
    /// <param name="otherAttributes">Policy for attributes outside the recognized set.</param>
    /// <param name="digest">Independently computed digest for a standalone SignerInfo.</param>
    /// <param name="certificates">Certificate set for standalone signer verification.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Verified signer path. Check revocation before relying on it.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static CmsPath BuildCmsPath(ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> expectedType,
        ValidationTrust trust, DateTimeOffset at, ReadOnlySpan<byte> signer = default,
        ReadOnlySpan<ReadOnlyMemory<byte>> detached = default, nuint signerIndex = 0,
        CmsAttributeOids attributeOids = CmsAttributeOids.Cms,
        CmsOtherAttributes otherAttributes = CmsOtherAttributes.SkipListed,
        ReadOnlySpan<byte> digest = default, ReadOnlySpan<byte> certificates = default,
        ReadOnlySpan<byte> purpose = default, CertificateKeyUsage keyUsage = CertificateKeyUsage.None,
        nuint work = 200_000_000, ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        fixed (byte* hash = digest, extra = certificates)
        {
            NativeBytes value = new(hash, digest.Length), embedded = new(extra, certificates.Length);
            return WithCms(encoded, expectedType, trust, at, signer, detached, signerIndex, attributeOids,
                otherAttributes, RevocationPolicy.Required, purpose, keyUsage, work, compatibility,
                (bytes, request, sources, budget, workspace) =>
                {
                    NativeValidationReport report;
                    var members = new NativeBytes[ValidationTrust.MaxCandidates];
                    fixed (NativeBytes* path = members)
                        Check(NativeCrypto.TC_FFI_cms_path_build(bytes, request, value, embedded, sources,
                            budget, workspace, &report, path, (nuint)members.Length));
                    int count = 0;
                    while (count < members.Length && members[count].Length != 0)
                        count++;
                    var chain = new byte[count][];
                    for (int i = 0; i < count; i++)
                        chain[i] = new ReadOnlySpan<byte>(members[i].Data, checked((int)members[i].Length)).ToArray();
                    return new CmsPath(chain, report.AnchorIndex, report.Remaining);
                });
        }
    }

    private delegate TResult CmsOperation<TResult>(NativeBytes input, CmsRequest* request, NativeTrust* trust,
        nuint budget, NativeWorkspace* workspace);

    private static TResult WithCms<TResult>(ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> expectedType,
        ValidationTrust trust, DateTimeOffset at, ReadOnlySpan<byte> signer,
        ReadOnlySpan<ReadOnlyMemory<byte>> detached, nuint signerIndex, CmsAttributeOids attributeOids,
        CmsOtherAttributes otherAttributes, RevocationPolicy revocation, ReadOnlySpan<byte> purpose,
        CertificateKeyUsage keyUsage, nuint work, ValidationCompatibility compatibility, CmsOperation<TResult> operation)
    {
        if (detached.Length > ValidationTrust.MaxParts)
            throw new ArgumentOutOfRangeException(nameof(detached));
        using var pins = new PinnedParts(detached);
        fixed (NativeBytes* parts = pins.Descriptors)
        fixed (byte* oid = expectedType, certificate = signer)
        {
            var cms = new CmsRequest
            {
                ExpectedType = new(oid, expectedType.Length),
                Signer = new(certificate, signer.Length),
                Detached = parts,
                DetachedCount = (nuint)detached.Length,
                SignerIndex = signerIndex,
                AttributeOids = attributeOids,
                OtherAttributes = otherAttributes
            };
            return WithTrust(encoded, trust, at, revocation, purpose, keyUsage, work, compatibility,
                (bytes, sources, budget, workspace) =>
                {
                    var request = cms;
                    return operation(bytes, &request, sources, budget, workspace);
                }, cms: true);
        }
    }

    /// <summary>Check a DER content signer's usage, policy, trust path and revocation
    /// under the selected card profile. Keep the same signer bytes for chain verification.</summary>
    /// <param name="signer">DER content signer certificate to validate.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Validated path details, revocation coverage and unused work units.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static ValidationReport ValidateContentSigner(ReadOnlySpan<byte> signer,
        ValidationTrust trust, DateTimeOffset at, CardProfile profile,
        RevocationPolicy revocation = RevocationPolicy.Required, ReadOnlySpan<byte> purpose = default,
        CertificateKeyUsage keyUsage = CertificateKeyUsage.None, nuint work = 200_000_000,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict) =>
        WithTrust(signer, trust, at, revocation, purpose, keyUsage, work, compatibility,
            (bytes, sources, budget, workspace) =>
            {
                NativeValidationReport report;
                int status = NativeCrypto.TC_FFI_piv_content_signer_validate(bytes, profile, sources,
                    budget, workspace, &report);
                return Report(status, report);
            });

    /// <summary>Validate the DER content signer and verify the card's 7F21 certificate,
    /// optionally through an intermediate. Choose P-256 or P-384 from the negotiated suite.
    /// Pass a 16-byte expected UUID to require an identity match. An empty UUID omits that check.
    /// The result borrows card. With WhenAvailable, check coverage using ValidateContentSigner.
    /// Secure messaging also requires key confirmation.</summary>
    /// <param name="card">Encoded card CVC.</param>
    /// <param name="signer">DER content signer certificate to validate.</param>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="remaining">Work units left after verification.</param>
    /// <param name="intermediate">Intermediate CVC for a two-link chain. Empty for a direct issuer.</param>
    /// <param name="expectedUuid">Expected 16-byte UUID. Empty omits the identity comparison.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="purpose">Required extended key usage OID contents, or empty to omit this filter.</param>
    /// <param name="keyUsage">Key usage bits required of the target.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Verified CVC fields borrowed from card.</returns>
    /// <exception cref="ValidationException">A required trust, signature or policy check failed.</exception>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The selected policy or usage flags are outside the permitted set.
    /// </exception>
    public static PivCvc ValidatePivCvc(ReadOnlySpan<byte> card, scoped ReadOnlySpan<byte> signer,
        EcCurve curve, ValidationTrust trust, DateTimeOffset at, CardProfile profile, out nuint remaining,
        scoped ReadOnlySpan<byte> intermediate = default, scoped ReadOnlySpan<byte> expectedUuid = default,
        RevocationPolicy revocation = RevocationPolicy.Required, scoped ReadOnlySpan<byte> purpose = default,
        CertificateKeyUsage keyUsage = CertificateKeyUsage.None, nuint work = 200_000_000,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        var layout = new nuint[PivCvc.LayoutEntries];
        fixed (byte* issuer = signer, middle = intermediate, uuid = expectedUuid)
        {
            var certificate = new NativeBytes(issuer, signer.Length);
            var link = new NativeBytes(middle, intermediate.Length);
            var expected = new NativeBytes(uuid, expectedUuid.Length);
            remaining = WithTrust(card, trust, at, revocation, purpose, keyUsage, work, compatibility,
                (bytes, sources, budget, workspace) =>
                {
                    fixed (nuint* row = layout)
                        Check(NativeCrypto.TC_FFI_piv_cvc_validate(bytes, link, expected, certificate,
                            curve, profile, sources, &budget, workspace, row, PivCvc.LayoutEntries));
                    return budget;
                });
        }
        return new(card, layout);
    }

    internal static void Check(int status)
    {
        if (status is FfiStatus.Argument or FfiStatus.Limit)
            throw FfiStatus.Failure(status, "Validation");
        if (status != FfiStatus.Ok)
            throw new ValidationException(status);
    }

    private static ValidationReport Report(int status, NativeValidationReport report)
    {
        Check(status);
        return new(report.AnchorIndex == nuint.MaxValue ? null : report.AnchorIndex,
            report.RevocationChecked != 0, report.Remaining);
    }

    // All borrowed pointers are valid only for the synchronous native call.
    private delegate TResult TrustOperation<TResult>(NativeBytes input, NativeTrust* trust,
        nuint budget, NativeWorkspace* workspace);

    private static TResult WithTrust<TResult>(ReadOnlySpan<byte> encoded, ValidationTrust trust,
        DateTimeOffset at, RevocationPolicy revocation, ReadOnlySpan<byte> purpose,
        CertificateKeyUsage keyUsage, nuint work, ValidationCompatibility compatibility,
        TrustOperation<TResult> operation, bool cms = false)
    {
        ArgumentNullException.ThrowIfNull(trust);
        if (at.Ticks % TimeSpan.TicksPerSecond != 0)
            throw new ArgumentException("Use whole seconds.", nameof(at));
        if (!Enum.IsDefined(revocation))
            throw new ArgumentOutOfRangeException(nameof(revocation));
        var allowed = ValidationCompatibility.CrlThisUpdate;
        if (cms)
            allowed |= ValidationCompatibility.CmsBerEnvelope | ValidationCompatibility.CmsBerAttributes
                | ValidationCompatibility.CmsAbsentRsaParameters;
        if ((compatibility & ~allowed) != 0)
            throw new ArgumentOutOfRangeException(nameof(compatibility));
        if ((ushort)keyUsage > 0x1ff)
            throw new ArgumentOutOfRangeException(nameof(keyUsage));

        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_validation_size();
        nuint alignment = NativeCrypto.TC_FFI_validation_alignment();
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("Trust validation is unavailable in this build.");
        using var storage = new NativeWorkspaceStorage(size, alignment);
        var workspace = storage.View();
        var utc = at.UtcDateTime;
        fixed (byte* input = encoded, oid = purpose)
        {
            var sources = new NativeTrust
            {
                Purpose = new(oid, purpose.Length), KeyUsage = (uint)keyUsage,
                Year = (uint)utc.Year, Month = (uint)utc.Month, Day = (uint)utc.Day,
                Hour = (uint)utc.Hour, Minute = (uint)utc.Minute, Second = (uint)utc.Second,
                Revocation = revocation, Compatibility = compatibility
            };
            return NativeTrust.WithRecords(trust.Anchors, trust.Candidates, trust.Crls, sources,
                (input: new NativeBytes(input, encoded.Length), work, workspace, operation),
                static (state, records) => state.operation(state.input, records, state.work, &state.workspace));
        }
    }
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NativeTrust
{
    internal NativeBytes* Anchors;
    internal nuint AnchorCount;
    internal NativeBytes* Candidates;
    internal nuint CandidateCount;
    internal NativeBytes* Crls;
    internal nuint CrlCount;
    internal NativeBytes Purpose;
    internal uint KeyUsage, Year, Month, Day, Hour, Minute, Second;
    internal RevocationPolicy Revocation;
    internal ValidationCompatibility Compatibility;

    // Record pointers are borrowed for this call only. A static callback with explicit
    // state avoids allocating closures and keeps pin lifetimes identical for both APIs.
    internal delegate TResult RecordOperation<TState, TResult>(TState state, NativeTrust* records);

    internal static TResult WithRecords<TState, TResult>(ReadOnlySpan<ReadOnlyMemory<byte>> anchors,
        ReadOnlySpan<ReadOnlyMemory<byte>> candidates, ReadOnlySpan<ReadOnlyMemory<byte>> crls,
        NativeTrust records, TState state, RecordOperation<TState, TResult> operation)
    {
        using var anchorPins = new PinnedParts(anchors);
        using var candidatePins = new PinnedParts(candidates);
        using var crlPins = new PinnedParts(crls);
        fixed (NativeBytes* a = anchorPins.Descriptors)
        fixed (NativeBytes* c = candidatePins.Descriptors)
        fixed (NativeBytes* r = crlPins.Descriptors)
        {
            records.Anchors = a;
            records.AnchorCount = (nuint)anchors.Length;
            records.Candidates = c;
            records.CandidateCount = (nuint)candidates.Length;
            records.Crls = r;
            records.CrlCount = (nuint)crls.Length;
            return operation(state, &records);
        }
    }
}

[StructLayout(LayoutKind.Sequential)]
internal struct CardCertificateRequest
{
    internal NativeBytes CardGuid, Ocsp;
    internal nuint MaxResponses, MaxCertificates;
    internal CardProfile Profile;
    internal CardKey KeyReference;
    internal uint TwicReaderPolicy;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CmsRequest
{
    internal NativeBytes ExpectedType, Signer;
    internal NativeBytes* Detached;
    internal nuint DetachedCount, SignerIndex;
    internal CmsAttributeOids AttributeOids;
    internal CmsOtherAttributes OtherAttributes;
}

[StructLayout(LayoutKind.Sequential)]
internal struct NativeValidationReport
{
    internal nuint AnchorIndex, Remaining;
    internal uint RevocationChecked;
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_validation_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_validation_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_validate(NativeBytes encoded, NativeTrust* trust,
        nuint work, NativeWorkspace* workspace, NativeValidationReport* report);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_card_chuid_profile(PivApplication application,
        CardProfile profile, uint pivLegacy, ChuidProfile* selected);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_credential_validate(NativeBytes card, CardProfile profile,
        NativeBytes chuid, ChuidProfile schema, uint twicReaderPolicy, NativeBytes biometric,
        PivCbeffFormat format, PivCmsKind signatureKind, uint requireCurrent, NativeBytes security,
        ushort* containers, NativeBytes* objects, nuint count, uint singleDigest, uint unsignedChuid,
        NativeTrust* trust, nuint work, NativeWorkspace* workspace, NativeValidationReport* report);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_card_certificate_validate(NativeBytes encoded,
        CardCertificateRequest* request, nuint* identifiers, nuint entries, NativeTrust* trust,
        nuint work, NativeWorkspace* workspace, NativeValidationReport* report);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_cms_validate(NativeBytes encoded, CmsRequest* request,
        NativeTrust* trust, nuint work, NativeWorkspace* workspace, NativeValidationReport* report);
}
