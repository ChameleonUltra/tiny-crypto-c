// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void RequireRejected(Action operation, int? status = null)
    {
        try
        {
            operation();
            throw new InvalidOperationException("Expected validation to fail.");
        }
        catch (ValidationException error) when (status is null || error.Status == status) { }
    }

    private static void CheckValidation(bool full, bool card)
    {
        RequireArgumentError(() => new ValidationTrust([]));
        string pkits = Path.Combine(ValidationVectors, "x509", "nist", "pkits");
        byte[] Cert(string name) => File.ReadAllBytes(Path.Combine(pkits, "certs", name + ".crt"));
        byte[] Crl(string name) => File.ReadAllBytes(Path.Combine(pkits, "crls", name + ".crl"));
        var at = new DateTimeOffset(2026, 9, 29, 18, 0, 0, TimeSpan.Zero);
        var root = Cert("TrustAnchorRootCertificate");
        var issuer = Cert("GoodCACert");
        var good = Cert("ValidCertificatePathTest1EE");
        var trust = new ValidationTrust([root], [issuer, root], [Crl("TrustAnchorRootCRL"), Crl("GoodCACRL")]);
        if (full)
        {
            var clear = Validation.CheckPathRevocation([issuer, good], 0, trust, at);
            Require(!clear.Revoked && clear.CertificateIndex == null, "Unexpected revocation.");
            var bad = Validation.CheckPathRevocation([issuer, Cert("InvalidRevokedEETest3EE")], 0, trust, at);
            Require(bad.Revoked && bad.CertificateIndex == 1 && bad.Match?.RevokedAt.Year == 2010,
                "Expected PKITS leaf revocation.");
        }
        CheckTrustStore(full || card, trust, good, at);
        if (card)
            return;

        foreach (var invalid in new[] { ValidationCompatibility.CmsBerEnvelope,
            ValidationCompatibility.CrlThisUpdate | ValidationCompatibility.CmsBerAttributes,
            ValidationCompatibility.CmsAbsentRsaParameters, (ValidationCompatibility)16 })
        {
            RequireArgumentError(() => Validation.ValidateCertificate(good, trust, at, compatibility: invalid));
            RequireArgumentError(() => Validation.ValidateCardCertificate(good, trust, at,
                CardProfile.Piv, CardKey.CardAuthentication, compatibility: invalid));
        }
        RequireArgumentError(() => Validation.ValidateCms(good, [42], trust, at,
            compatibility: (ValidationCompatibility)16));
        if (!full)
        {
            RequireUnsupported(() => Validation.ValidateCertificate(good, trust, at));
            RequireUnsupported(() => Validation.ValidateCms(good, [42], trust, at));
            RequireUnsupported(() => Validation.ValidateCardCertificate(good, trust, at,
                CardProfile.Piv, CardKey.CardAuthentication));
            return;
        }

        var report = Validation.ValidateCertificate(good, trust, at.ToOffset(TimeSpan.FromHours(7)),
            keyUsage: CertificateKeyUsage.DigitalSignature, compatibility: ValidationCompatibility.CrlThisUpdate);
        Require(report.AnchorIndex == 0 && report.RevocationChecked && report.RemainingWork < 200_000_000,
            "Expected a trusted PKITS path with complete revocation evidence.");
        RequireRejected(() => Validation.ValidateCertificate(good, trust, at,
            keyUsage: CertificateKeyUsage.CertificateSign));
        // This PKITS leaf has no explicit serverAuth extended key usage.
        RequireRejected(() => Validation.ValidateCertificate(good, trust, at,
            purpose: Convert.FromHexString("2b06010505070301")));
        var bare = new ValidationTrust([root], [issuer, root]);
        var partial = Validation.ValidateCertificate(good, bare, at, revocation: RevocationPolicy.WhenAvailable);
        Require(!partial.RevocationChecked, "Missing revocation evidence was marked complete.");
        RequireRejected(() => Validation.ValidateCertificate(good, bare, at), 17);
        RequireRejected(() => Validation.ValidateCertificate(Cert("InvalidRevokedEETest3EE"), trust, at), 16);
        var damaged = (byte[])good.Clone();
        damaged[^1] ^= 1;
        RequireRejected(() => Validation.ValidateCertificate(damaged, trust, at), Invalid);
        RequireArgumentError(() => Validation.ValidateCertificate(good, trust, at.AddTicks(1)));
        RequireArgumentError(() => Validation.ValidateCertificate(good, trust, at, (RevocationPolicy)2));
        RequireArgumentError(() => new ValidationTrust([]));
        RequireArgumentError(() => new ValidationTrust(new ReadOnlyMemory<byte>[33]));
        RequireArgumentError(() => new ValidationTrust([root], new ReadOnlyMemory<byte>[129]));
        RequireArgumentError(() => new ValidationTrust([root], crls: new ReadOnlyMemory<byte>[129]));
        try
        {
            Validation.ValidateCertificate(good, trust, at, work: 0);
            throw new InvalidOperationException("Accepted an exhausted work budget.");
        }
        catch (OverflowException) { }

        CheckNexgenValidation(cardOnly: false);
    }

    private static string ValidationVectors => Environment.GetEnvironmentVariable("TC_VALIDATION_VECTORS")
        ?? throw new InvalidOperationException("Missing validation fixtures.");

    private static void CheckPivInventory(ValidationTrust trust, DateTimeOffset at)
    {
        string path = Path.Combine(Environment.GetEnvironmentVariable("TC_VALIDATION_VECTORS"),
            "twic", "synthetic", "nexgen", "apdu-contact.txt");
        string[] lines = File.ReadAllLines(path);
        int cursor = 3;
        int Replay(ReadOnlySpan<byte> command, Span<byte> output)
        {
            var pair = lines[cursor++].Split(' ');
            Require(command.SequenceEqual(Convert.FromHexString(pair[0])), "Unexpected inventory command.");
            byte[] response = Convert.FromHexString(pair[1]);
            response.CopyTo(output);
            if (cursor == 77) cursor = 106;
            return response.Length;
        }
        var scratch = new byte[4096];
        using (var link = new PivLink(Replay, 100))
        {
            link.Select(PivApplication.Twic, scratch);
            ReadOnlyMemory<byte> captured;
            using (var inventory = link.ReadInventory())
            {
                var item = inventory.Find(0x3000).Value;
                Require(item.State == PivObjectState.Present && inventory.Entries.Count == 12, "TWIC catalog.");
                captured = item.Encoded;
                Require(captured.Span[4..].SequenceEqual(item.Value.Span), "Inventory object framing.");
            }
            Require(captured.Span.IndexOfAnyExcept((byte)0) < 0, "Inventory pool was not wiped.");
        }
        cursor = 3;
        using (var link = new PivLink(Replay, 100))
        {
            link.Select(PivApplication.Twic, scratch);
            var report = link.ProveKeys(PivProofKeys.CardAuthentication,
                new PivKeyPolicy(at, CardProfile.TwicNexgen), [new(PivCheckKind.KeyProof, 0x9e)], trust,
                entropy: output =>
                {
                    for (int i = 0; i < output.Length; i++) output[i] = (byte)(0x5a ^ i);
                    return output.Length;
                });
            Require(cursor == 109 && report.Accepted && report.FirstMatches[0]?.Outcome == PivCheckOutcome.Passed,
                "Synthetic 9E proof.");
        }
    }

    private static void CheckNexgenValidation(bool cardOnly)
    {
        string directory = Path.Combine(ValidationVectors, "twic", "synthetic", "nexgen");
        byte[] Read(string name) => File.ReadAllBytes(Path.Combine(directory, name));
        var at = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var root = Read("root.der");
        var signer = Read("signer.der");
        var trust = new ValidationTrust([root], [signer, Read("issuer.der"), root],
            [Read("root-crl.der"), Read("issuer-crl.der")]);
        var chuid = Chuid.Read(Read("signed-chuid.bin"), ChuidProfile.TwicSigned);
        var card = Read("card.der");
        CheckPivIdentifiers(card, chuid.Fascn, chuid.CardUuid);
        var result = Validation.ValidateCardCertificate(card, trust, at,
            CardProfile.TwicNexgen, CardKey.CardAuthentication);
        Require(result.Validation.RevocationChecked && result.Fascn.SequenceEqual(chuid.Fascn)
            && card.AsSpan().Overlaps(result.Fascn), "Expected a borrowed card identifier.");
        Require(TwicUuid.Matches(chuid.CardUuid, result.Fascn), "Expected matching card UUID and FASC-N.");
        var partial = new ValidationTrust([root], [Read("issuer.der"), root], [Read("root-crl.der")]);
        RequireRejected(() => Validation.ValidateCardCertificate(card, partial, at,
            CardProfile.TwicNexgen, CardKey.CardAuthentication), 17);
        Validation.ValidateCardCertificate(Read("piv-auth.der"), trust, at, CardProfile.Piv,
            CardKey.PivAuthentication, chuid.CardUuid, twicReaderPolicy: true);
        RequireArgumentError(() => Validation.ValidateCardCertificate(card, trust, at,
            CardProfile.Piv, CardKey.PivAuthentication, cardGuid: new byte[15], work: 0));
        RequireArgumentError(() => Validation.ValidateCardCertificate(card, trust, at,
            CardProfile.TwicNexgen, CardKey.CardAuthentication, twicReaderPolicy: true, work: 0));
        if (cardOnly)
        {
            // Explicit OCSP evidence must be processed even with complete CRLs.
            RequireRejected(() => Validation.ValidateCardCertificate(card, trust, at,
                CardProfile.TwicNexgen, CardKey.CardAuthentication,
                ocsp: Read("card-ocsp-revoked.der"), maxResponses: 1), Unsupported);
            return;
        }
        Validation.ValidateCardCertificate(card, partial, at, CardProfile.TwicNexgen,
            CardKey.CardAuthentication, ocsp: Read("card-ocsp-good.der"), maxResponses: 1,
            compatibility: ValidationCompatibility.CrlThisUpdate);
        RequireRejected(() => Validation.ValidateCardCertificate(card, trust, at,
            CardProfile.TwicNexgen, CardKey.CardAuthentication,
            ocsp: Read("card-ocsp-revoked.der"), maxResponses: 1), 16);

        CheckPivInventory(trust, at);
        var schema = Validation.CardChuidProfile(PivApplication.Twic, CardProfile.TwicNexgen);
        Require(schema == ChuidProfile.TwicSigned, "TWIC CHUID profile.");
        var signedChuid = Read("signed-chuid.bin");
        PivResponse[] responses = [new(0x500, Read("card-auth-cert.bin")), new(0x3000, signedChuid)];
        var targets = Validation.PivCardCrlTargets(PivApplication.Twic, CardProfile.TwicNexgen,
            responses, new ParseLimits(65536, 65536, 1024, 32, 1_000_000));
        Require(targets.Length == 1 && targets[0].Serial.Span.SequenceEqual(new byte[] { 1 }),
            "Inventory CRL targets.");
        var checkedCard = Validation.CheckPivCard(PivApplication.Twic, CardProfile.TwicNexgen,
            responses, [new(PivCheckKind.Chuid)], trust, at);
        Require(checkedCard.Accepted && checkedCard.FirstMatches[0]?.Container == 0x3000,
            "CHUID check.");
        Require(!Validation.CheckPivCard(PivApplication.Twic, CardProfile.TwicNexgen,
            responses, [], trust, at).Accepted, "An empty policy accepted a card.");
        var securityBytes = Read("piv-security.bin");
        var template = Read("piv-fingerprint.bin");
        var credential = Validation.ValidatePivCredential(card, signedChuid, trust, at, CardProfile.TwicNexgen,
            schema, biometric: template.AsMemory(8, template.Length - 10), format: PivCbeffFormat.FingerprintTemplate,
            security: securityBytes, objects: [(0x6010, template.AsMemory(4))], singleDigest: true);
        Require(credential.RevocationChecked, "Credential revocation coverage missing.");
        RequireRejected(() => Validation.ValidatePivCredential(card, signedChuid, trust, at, CardProfile.TwicNexgen,
            schema, security: securityBytes, objects: [(0x6010, "changed"u8.ToArray())], singleDigest: true));
        var cms = PivSecurity.Read(securityBytes).Cms.ToArray();
        var oid = Convert.FromHexString("2b1b010101");
        var report = Validation.ValidateCms(cms, oid, trust, at, signer: signer,
            attributeOids: CmsAttributeOids.PivTwic);
        Require(report.RevocationChecked && report.AnchorIndex is null, "Attached CMS report mismatch.");
        // Change only the outer SEQUENCE length. Signed bytes stay intact.
        Require(cms[0] == 0x30 && cms[1] == 0x82, "Unexpected CMS header.");
        byte[] ber = [0x30, 0x80, .. cms.AsSpan(4), 0, 0];
        const ValidationCompatibility compatible = ValidationCompatibility.CrlThisUpdate
            | ValidationCompatibility.CmsBerEnvelope | ValidationCompatibility.CmsBerAttributes
            | ValidationCompatibility.CmsAbsentRsaParameters;
        var accepted = Validation.ValidateCms(ber, oid, trust, at, compatibility: compatible,
            attributeOids: CmsAttributeOids.PivTwic);
        Require(accepted.RevocationChecked, "BER envelope revocation coverage missing.");
        RequireRejected(() => Validation.ValidateCms(ber, oid, trust, at,
            attributeOids: CmsAttributeOids.PivTwic));
        RequireRejected(() => Validation.ValidateCms(cms, [.. oid, 0], trust, at,
            attributeOids: CmsAttributeOids.PivTwic));
        RequireArgumentError(() => Validation.ValidateCms(cms, oid, trust, at,
            detached: new ReadOnlyMemory<byte>[129]));
        var signature = chuid.Signature.ToArray();
        var cmsLimits = new ParseLimits(65536, 65536, 1024, 32, 1_000_000);
        var limits = cmsLimits with { Work = 200_000_000 };
        const CmsAttributeOids policy = CmsAttributeOids.PivTwic;
        var selected = PivCms.Read(cms, PivCmsKind.Security, limits, oids: policy);
        var spki = signer.AsSpan(143, 294);
        var hash = selected.Attributes.MessageDigest;
        Require(selected.Signer.Verify(oid, spki, selected.Envelope.Content, CmsInput.Octets, limits, policy),
            "CMS content signature rejected.");
        Require(selected.Signer.Verify(oid, spki, hash, CmsInput.Digest, limits, policy),
            "CMS digest signature rejected.");
        Require(!selected.Signer.Verify(oid, spki, "bad"u8, CmsInput.Raw, limits, policy),
            "CMS accepted different raw bytes.");
        var chain = Validation.BuildCmsPath(cms, oid, trust, at, signer, attributeOids: policy);
        var leaf = Validation.BuildCmsPath(selected.Signer.Encoded, oid, trust, at, signer,
            digest: hash, attributeOids: policy);
        Require(chain.AnchorIndex == 0 && chain.Certificates.Length == 2 &&
            chain.Certificates[^1].AsSpan().SequenceEqual(signer) &&
            leaf.Certificates[^1].AsSpan().SequenceEqual(signer), "CMS signer path mismatch.");
        var parsedCms = PivCms.Read(signature, PivCmsKind.Chuid, cmsLimits, chuid.Fascn, chuid.CardUuid,
            oids: CmsAttributeOids.PivTwic);
        Require(parsedCms.Certificate.SequenceEqual(signer) && parsedCms.IdentifiersMatch == true &&
            parsedCms.Attributes.SignatureInputSuffix.SequenceEqual(parsedCms.Signer.SignedAttributes[1..]),
            "CHUID signer certificate, identifiers, or signature input changed.");
        RequireArgumentError(() => PivCms.Read(signature, PivCmsKind.Security, cmsLimits, oids: CmsAttributeOids.PivTwic));
        ReadOnlyMemory<byte>[] parts = [chuid.SignedPrefix.ToArray(), chuid.SignedSuffix.ToArray()];
        var expected = Convert.FromHexString("6086480165030601");
        ValidationReport Verify() => Validation.ValidateCms(signature, expected, trust, at,
            detached: parts, attributeOids: CmsAttributeOids.PivTwic);
        Require(Verify().RevocationChecked, "Detached CMS revocation coverage missing.");
        parts[0] = "changed"u8.ToArray();
        RequireRejected(() => Verify());
    }
}
