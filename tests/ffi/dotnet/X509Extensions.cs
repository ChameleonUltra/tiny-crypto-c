// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckX509Extensions(bool enabled)
    {
        var limits = new ParseLimits(128, 128, 32, 4, 0);
        byte[] basic = Convert.FromHexString("30060101FF020100");
        byte[] usage = Convert.FromHexString("03020106");
        byte[] subject = Convert.FromHexString("0403AABBCC");
        byte[] authority = Convert.FromHexString("30058003AABBCC");
        byte[] policy = Convert.FromHexString("3003800100");
        byte[] names = Convert.FromHexString("300FA00D300B82092E746573742E6F7267");
        byte[] purposes = Convert.FromHexString("300F06082B0601050507030106032A0304");
        if (!enabled)
        {
            RequireUnsupported(() => X509.ReadBasicConstraints(basic, limits));
            RequireUnsupported(() => X509.ReadKeyUsage(usage, limits));
            RequireUnsupported(() => X509.ReadSubjectKeyIdentifier(subject, limits));
            RequireUnsupported(() => X509.ReadAuthorityKeyIdentifier(authority, limits));
            RequireUnsupported(() => X509.ReadPolicyConstraints(policy, limits));
            RequireUnsupported(() => X509.ReadNameConstraints(names, limits));
            RequireUnsupported(() => X509.ReadExtendedKeyUsage(purposes, limits));
            return;
        }

        var ca = X509.ReadBasicConstraints(basic, limits);
        Require(ca.IsCertificateAuthority && ca.PathLength == 0, "Lost explicit path length zero.");
        var leaf = X509.ReadBasicConstraints([0x30, 0], limits);
        Require(!leaf.IsCertificateAuthority && leaf.PathLength == null, "Unexpected path length.");
        RequireArgumentError(() => X509.ReadBasicConstraints([0x30, 3, 2, 1, 0], limits));
        RequireOverflow(() => X509.ReadBasicConstraints(basic, limits with { MaxInput = 7 }));
        Require(X509.ReadKeyUsage(usage, limits) ==
            (CertificateKeyUsage.CertificateSign | CertificateKeyUsage.CrlSign), "Signing bits lost.");
        Require(X509.ReadKeyUsage([3, 3, 7, 0xff, 0x80], limits) == CertificateKeyUsage.All,
            "Incomplete key usage mask.");
        RequireArgumentError(() => X509.ReadKeyUsage([3, 1, 0], limits));
        RequireOverflow(() => X509.ReadKeyUsage(usage, limits with { MaxElements = 0 }));

        var ski = X509.ReadSubjectKeyIdentifier(subject, limits);
        var aki = X509.ReadAuthorityKeyIdentifier(authority, limits);
        Require(aki.HasKeyIdentifier && ski.SequenceEqual(aki.KeyIdentifier) &&
            subject.AsSpan().Overlaps(ski, out int skiStart) && skiStart == 2 &&
            authority.AsSpan().Overlaps(aki.KeyIdentifier, out int akiStart) && akiStart == 4 &&
            aki.Issuer.IsEmpty && aki.Serial.IsEmpty && !aki.SerialNegative, "Key identifier views.");
        RequireArgumentError(() => X509.ReadSubjectKeyIdentifier(subject.AsSpan(0, 4), limits));
        RequireArgumentError(() => X509.ReadAuthorityKeyIdentifier([0x30, 3, 0x82, 1, 1], limits));
        var byIssuer = X509.ReadAuthorityKeyIdentifier(
            Convert.FromHexString("3008A1038201418201FF"), limits);
        Require(!byIssuer.HasKeyIdentifier && byIssuer.KeyIdentifier.IsEmpty &&
            byIssuer.Issuer.SequenceEqual(new byte[] { 0x82, 1, 0x41 }) && byIssuer.SerialNegative &&
            byIssuer.Serial.SequenceEqual(new byte[] { 0xff }), "Issuer and serial fields.");
        var emptyId = X509.ReadAuthorityKeyIdentifier([0x30, 2, 0x80, 0], limits);
        Require(emptyId.HasKeyIdentifier && emptyId.KeyIdentifier.IsEmpty, "Explicit empty identifier.");

        var constraints = X509.ReadPolicyConstraints(policy, limits);
        Require(constraints.RequireExplicitPolicy == 0 && constraints.InhibitPolicyMapping == null,
            "Explicit policy skip count lost.");
        var mapping = X509.ReadPolicyConstraints([0x30, 3, 0x81, 1, 2], limits);
        Require(mapping.RequireExplicitPolicy == null && mapping.InhibitPolicyMapping == 2,
            "Inhibit policy mapping count lost.");
        RequireArgumentError(() => X509.ReadPolicyConstraints([0x30, 0], limits));

        var permitted = X509.ReadNameConstraints(names, limits);
        Require(permitted.Excluded.IsEmpty && permitted.Permitted.SequenceEqual(names.AsSpan(4)) &&
            names.AsSpan().Overlaps(permitted.Permitted, out int start) && start == 4, "Permitted subtree view.");
        byte[] alternate = (byte[])names.Clone();
        alternate[2] = 0xa1;
        var excluded = X509.ReadNameConstraints(alternate, limits);
        Require(excluded.Permitted.IsEmpty && excluded.Excluded.SequenceEqual(alternate.AsSpan(4)),
            "Excluded subtree view.");
        RequireArgumentError(() => X509.ReadNameConstraints([0x30, 2, 0xa0, 0], limits));

        var eku = X509.ReadExtendedKeyUsage(purposes, limits, maxPurposes: 2);
        Require(eku.Count == 2 && eku[0].SequenceEqual(purposes.AsSpan(4, 8)) &&
            eku[1].SequenceEqual(purposes.AsSpan(14, 3)) &&
            purposes.AsSpan().Overlaps(eku[1], out int at) && at == 14, "EKU order and borrowed OIDs.");
        RequireArgumentError(() => _ = X509.ReadExtendedKeyUsage(purposes, limits)[2].Length);
        RequireArgumentError(() => X509.ReadExtendedKeyUsage(purposes, limits, maxPurposes: -1));
        RequireArgumentError(() => X509.ReadExtendedKeyUsage([0x30, 0], limits));
        RequireOverflow(() => X509.ReadExtendedKeyUsage(purposes, limits, maxPurposes: 0));
        RequireOverflow(() => X509.ReadExtendedKeyUsage(purposes, limits, maxPurposes: 1));
        RequireOverflow(() => X509.ReadExtendedKeyUsage(purposes, limits with { MaxInput = 16 }));
        RequireOverflow(() => X509.ReadExtendedKeyUsage(purposes, limits with { MaxElements = 1 }));
        purposes[^1] |= 0x80;
        RequireArgumentError(() => X509.ReadExtendedKeyUsage(purposes, limits));

        // A long-form sequence of 64 distinct OIDs exercises dynamic workspace sizing.
        byte[] many = new byte[3 + 64 * 3];
        many[0] = 0x30;
        many[1] = 0x81;
        many[2] = 64 * 3;
        for (int i = 0; i < 64; i++)
        {
            many[3 + 3 * i] = 6;
            many[4 + 3 * i] = 1;
            many[5 + 3 * i] = (byte)i;
        }
        var expanded = X509.ReadExtendedKeyUsage(many, new ParseLimits(195, 192, 65, 2, 0));
        Require(expanded.Count == 64 && expanded[63][0] == 63, "Unexpected fixed EKU bound.");
    }
}
