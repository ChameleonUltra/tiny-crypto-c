// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckX509TrustAnchors(bool full)
    {
        byte[] encoded = Convert.FromHexString("3015A2133011300C300506032A03040303000102040101");
        var limits = new ParseLimits(256, 256, 128, 16, Work: 0);
        if (!full)
        {
            RequireUnsupported(() => X509.ReadTrustAnchors(encoded, limits, 1));
            return;
        }

        var anchors = X509.ReadTrustAnchors(encoded, limits, 1);
        var anchor = anchors[0];
        Require(anchors.Count == 1 && anchor.X509Unusable && anchor.Name.IsEmpty &&
            anchor.KeyId.SequenceEqual(new byte[] { 1 }) && anchor.Title.IsEmpty && anchor.TitleLanguage.IsEmpty &&
            anchor.Names.Permitted.IsEmpty && anchor.Names.Excluded.IsEmpty && anchor.PathLength == null &&
            anchor.PolicySet.IsEmpty && anchor.Extensions.IsEmpty && anchor.CertificateExtensions.IsEmpty &&
            anchor.PolicyFlags == 0 && anchor.Usage == 0 && anchor.ReplacedControls == 0, "TrustAnchorInfo fields.");
        var key = anchor.PublicKey;
        Require(key.Algorithm.Oid.SequenceEqual(new byte[] { 42, 3, 4 }) && key.Algorithm.Parameters.IsEmpty &&
            key.Key.SequenceEqual(new byte[] { 1, 2 }) && key.Type == NativeConstants.KeyUnknown &&
            key.Curve == NativeConstants.EcUnknown && key.Bits == 0 && key.Modulus.IsEmpty &&
            key.Exponent.IsEmpty && key.CurveOid.IsEmpty && encoded.AsSpan().Overlaps(key.Key), "Anchor key fields.");

        byte[] pair = [0x30, 0x2a, .. encoded[2..], .. encoded[2..]];
        var both = X509.ReadTrustAnchors(pair, limits, 2);
        Require(both.Count == 2 && pair.AsSpan().Overlaps(both[0].KeyId, out int first) &&
            pair.AsSpan().Overlaps(both[1].KeyId, out int second) && second - first == 21, "Anchor row stride.");
        RequireOverflow(() => X509.ReadTrustAnchors(pair, limits, 1));
        RequireOverflow(() => X509.ReadTrustAnchors(encoded, limits with { MaxInput = 8 }, 1));
        RequireArgumentError(() => X509.ReadTrustAnchors(encoded, limits, 0));
        byte[] large = new byte[4 + 33 * 21];
        Convert.FromHexString("308202B5").CopyTo(large, 0);
        for (int i = 0; i < 33; ++i)
            encoded.AsSpan(2).CopyTo(large.AsSpan(4 + i * 21));
        Require(X509.ReadTrustAnchors(large, new ParseLimits(1024, 1024, 512, 16, 0), 33).Count == 33,
            "Anchor lists may exceed a single validation batch.");
        RequireArgumentError(() => X509.ReadTrustAnchors([0x30, 0], limits, 1));
        RequireArgumentError(() => X509.ReadTrustAnchors(encoded.AsSpan(0, encoded.Length - 1), limits, 1));
        RequireArgumentError(() => _ = X509.ReadTrustAnchors(encoded, limits, 2)[1]);

        byte[] root = File.ReadAllBytes(Path.Combine(ValidationVectors, "twic", "synthetic", "nexgen", "root.der"));
        byte[] wrapped = [0x30, 0x82, checked((byte)(root.Length >> 8)), (byte)(root.Length & 0xff), .. root];
        var parsed = X509.ReadTrustAnchors(wrapped, new ParseLimits(4096, 4096, 256, 24, 0), 1)[0];
        Require(!parsed.X509Unusable && !parsed.Name.IsEmpty && parsed.PathLength == 2 &&
            !parsed.CertificateExtensions.IsEmpty && parsed.PublicKey.Type == NativeConstants.KeyRsa &&
            parsed.PublicKey.Bits == 2048 && parsed.PublicKey.Modulus.Length == 256 &&
            parsed.PublicKey.Exponent.SequenceEqual(new byte[] { 1, 0, 1 }), "Certificate anchor conversion.");
    }
}
