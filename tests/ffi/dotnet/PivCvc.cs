// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckPivCvc(bool full)
    {
        byte[] Read(string path, string file) => File.ReadAllBytes(Path.Combine(
            ValidationVectors, "piv", "vci_trust_anchors", path, file));
        const string Direct = "card-2-direct", Indirect = "card-3-intermediate";
        const string Card = "secure-messaging-cvc-7f21.bin", Signer = "content-signing-certificate.der";
        var card = Read(Direct, Card);
        var signer = Read(Direct, Signer);
        var issuer = File.ReadAllBytes(Path.Combine(ValidationVectors, "x509", "ocsp",
            "sd33", "card04_issuer.der"));
        var trust = new ValidationTrust([issuer]);
        var at = new DateTimeOffset(2026, 9, 29, 18, 0, 0, TimeSpan.Zero);
        var limits = new ParseLimits(4096, 4096, 1024, 16, 200_000_000);
        const EcCurve curve = EcCurve.P384;
        const CardProfile profile = CardProfile.Piv;
        const RevocationPolicy optional = RevocationPolicy.WhenAvailable;
        if (!full)
        {
            RequireUnsupported(() => PivCvc.Read(card));
            RequireUnsupported(() => PivCvc.TryVerifyChain(card, signer, curve, limits, out _, out _));
            RequireUnsupported(() => Validation.ValidatePivCvc(card, signer, curve, trust, at, profile, out _));
            RequireUnsupported(() => Validation.ValidateContentSigner(signer, trust, at, profile));
            return;
        }

        byte[] uuid = Convert.FromHexString("44BE53852E86434DB45EB3E09FCC0DCA");
        var parsed = PivCvc.Read(card);
        Require(parsed.Role == PivCvcRole.CardApplication && parsed.Subject.SequenceEqual(uuid) &&
            parsed.Issuer.SequenceEqual(Convert.FromHexString("B6103792270FBD08")) &&
            parsed.SignedData.SequenceEqual(card.AsSpan(5, 146)) && parsed.KeyBits == 384 &&
            parsed.CurveOid.SequenceEqual(Convert.FromHexString("2B81040022")) &&
            parsed.PublicKey.Length == 97 && parsed.SignatureAlgorithm.Parameters.IsEmpty &&
            parsed.SignatureAlgorithm.Oid.SequenceEqual(Convert.FromHexString("2A8648CE3D040303")) &&
            !parsed.Signature.IsEmpty && !parsed.Ecdsa.R.IsEmpty && !parsed.Ecdsa.S.IsEmpty,
            "PIV card certificate fields");
        RequireArgumentError(() => PivCvc.Read(card.AsSpan(1)));
        Require(PivCvc.TryVerifyChain(card, signer, curve, limits, out var verified, out var left,
            expectedUuid: uuid) && verified.PublicKey.SequenceEqual(parsed.PublicKey) && left < limits.Work,
            "Direct PIV CVC chain");
        Require(!PivCvc.TryVerifyChain(card, signer, curve, limits, out var rejected, out _,
            expectedUuid: new byte[16]) && rejected.PublicKey.IsEmpty, "Accepted another UUID");
        RequireArgumentError(() => PivCvc.TryVerifyChain(card, signer, curve, limits, out _, out _,
            expectedUuid: new byte[15]));
        RequireOverflow(() => PivCvc.TryVerifyChain(card, signer, curve, limits with { Work = 0 },
            out _, out _));

        var middle = Read(Indirect, "intermediate-cvc-7f21.bin");
        var intermediate = PivCvc.Read(middle);
        Require(intermediate.Role == PivCvcRole.Intermediate && intermediate.Subject.Length == 8 &&
            intermediate.Ecdsa.R.IsEmpty && intermediate.Ecdsa.S.IsEmpty &&
            intermediate.SignatureAlgorithm.Parameters.SequenceEqual(new byte[] { 5, 0 }),
            "PIV intermediate certificate fields");
        // Card 3 links the issuer to the intermediate, whose subject fails the point hash check.
        var indirect = Read(Indirect, Card);
        Require(PivCvc.Read(indirect).Issuer.SequenceEqual(intermediate.Subject), "CVC issuer link");
        Require(!PivCvc.TryVerifyChain(indirect, Read(Indirect, Signer), EcCurve.P256,
            limits, out var failed, out _, intermediate: middle) && failed.PublicKey.IsEmpty,
            "Accepted a mismatched intermediate subject hash");

        RequireRejected(() => Validation.ValidateContentSigner(signer, trust, at, profile),
            HostConstants.Unavailable);
        RequireRejected(() => Validation.ValidatePivCvc(card, signer, curve, trust, at, profile, out _),
            HostConstants.Unavailable);
        var report = Validation.ValidateContentSigner(signer, trust, at, profile, revocation: optional);
        Require(report.AnchorIndex == 0 && !report.RevocationChecked && report.RemainingWork < limits.Work,
            "Content signer trust report");
        var valid = Validation.ValidatePivCvc(card, signer, curve, trust, at, profile, out left,
            expectedUuid: uuid, revocation: optional);
        Require(left < report.RemainingWork && valid.Subject.SequenceEqual(uuid),
            "CVC validation under trusted signer");
        RequireOverflow(() => Validation.ValidatePivCvc(card, signer, curve, trust, at, profile,
            out _, revocation: optional, work: 0));
        RequireArgumentError(() => Validation.ValidateContentSigner(signer, trust, at, profile,
            compatibility: ValidationCompatibility.CmsBerEnvelope));
        card[^1] ^= 1;
        Require(!PivCvc.TryVerifyChain(card, signer, curve, limits, out _, out _),
            "Accepted a modified CVC signature");
        RequireRejected(() => Validation.ValidatePivCvc(card, signer, curve, trust, at, profile, out _,
            revocation: optional), Invalid);
    }
}
