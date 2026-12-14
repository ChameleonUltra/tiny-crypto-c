// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckX509Lists(bool enabled)
    {
        var limits = new ParseLimits(128, 128, 32, 8, 0);
        byte[] name = Convert.FromHexString("300C310A300806035504030C0141");
        byte[] extensions = Convert.FromHexString("3011300F0603551D130101FF040530030101FF");
        byte[] policies = Convert.FromHexString("300F300D06022A033007300506012A0500");
        byte[] mappings = Convert.FromHexString("300A300806022A0306022A04");
        byte[] names = Convert.FromHexString("30088206612E74657374");
        byte[] subtrees = Convert.FromHexString("300B82092E746573742E6F7267");
        if (!enabled)
        {
            RequireUnsupported(() => X509.ReadRdns(name, limits));
            RequireUnsupported(() => X509.ReadAttributes(name.AsSpan(4), limits));
            RequireUnsupported(() => X509.ReadExtensions(extensions, limits));
            RequireUnsupported(() => X509.ReadPolicies(policies, limits));
            RequireUnsupported(() => X509.ReadPolicyQualifiers(policies.AsSpan(8), limits));
            RequireUnsupported(() => X509.ReadPolicyMappings(mappings, limits));
            RequireUnsupported(() => X509.ReadGeneralNames(names, limits));
            RequireUnsupported(() => X509.ReadGeneralNamesContents(names.AsSpan(2), limits));
            RequireUnsupported(() => X509.ReadSubtrees(subtrees, limits));
            return;
        }

        var rdns = X509.ReadRdns(name, limits);
        Require(rdns.Count == 1 && rdns[0].SequenceEqual(name.AsSpan(4)), "RDN SET contents.");
        var attributes = X509.ReadAttributes(rdns[0], limits);
        Require(attributes.Count == 1 && attributes[0].Encoded.SequenceEqual(rdns[0]) &&
            attributes[0].Oid.SequenceEqual(name.AsSpan(8, 3)) &&
            name.AsSpan().Overlaps(attributes[0].Value, out int at) && at == 11 &&
            attributes[0].Value.SequenceEqual(name.AsSpan(11)), "Attribute encoding and aliasing.");
        RequireArgumentError(() => X509.ReadAttributes(name.AsSpan(2), limits));
        RequireArgumentError(() => _ = X509.ReadRdns(name, limits)[1].Length);
        RequireOverflow(() => X509.ReadRdns(name, limits with { MaxInput = 13 }));
        RequireOverflow(() => X509.ReadAttributes(name.AsSpan(4), limits, maxItems: 0));

        var list = X509.ReadExtensions(extensions, limits);
        Require(list.Count == 1 && list[0].Critical && list[0].Oid.SequenceEqual(extensions.AsSpan(6, 3)) &&
            extensions.AsSpan().Overlaps(list[0].Value, out int valueAt) && valueAt == 14 &&
            X509.ReadBasicConstraints(list[0].Value, limits).IsCertificateAuthority, "Extension fields.");
        Require(X509.ReadExtensions(extensions.AsSpan(1, 0), limits).Count == 0, "Absent extension list.");
        RequireArgumentError(() => X509.ReadExtensions([0x30, 0], limits));
        RequireArgumentError(() => X509.ReadExtensions([0x30, 0x13, ..extensions.AsSpan(2), 5, 0], limits));
        RequireOverflow(() => X509.ReadExtensions(extensions, limits with { MaxElements = 1 }));

        var declarations = X509.ReadPolicies(policies, limits);
        Require(declarations.Count == 1 && declarations[0].Oid.SequenceEqual(policies.AsSpan(6, 2)) &&
            declarations[0].Qualifiers.SequenceEqual(policies.AsSpan(8)), "Policy fields.");
        var qualifiers = X509.ReadPolicyQualifiers(declarations[0].Qualifiers, limits);
        Require(qualifiers.Count == 1 && qualifiers[0].Oid.SequenceEqual(policies.AsSpan(14, 1)) &&
            qualifiers[0].Value.SequenceEqual(policies.AsSpan(15)), "Qualifier value lost its DER header.");
        var noQualifiers = X509.ReadPolicies(Convert.FromHexString("3006300406022A03"), limits);
        Require(noQualifiers[0].Qualifiers.IsEmpty &&
            X509.ReadPolicyQualifiers(noQualifiers[0].Qualifiers, limits).Count == 0, "Absent qualifiers.");
        RequireArgumentError(() => X509.ReadPolicies(Convert.FromHexString("300C300406022A03300406022A03"), limits));
        byte[] two = Convert.FromHexString("300C300406022A03300406022A04");
        RequireOverflow(() => X509.ReadPolicies(two, limits, maxItems: 1));
        var pair = X509.ReadPolicies(two, limits, maxItems: 2);
        Require(pair.Count == 2 && pair[1].Oid.SequenceEqual(two.AsSpan(12)), "Second policy lost.");
        RequireArgumentError(() => X509.ReadPolicyQualifiers([0x30, 0], limits));
        var mapping = X509.ReadPolicyMappings(mappings, limits);
        Require(mapping.Count == 1 && mapping[0].IssuerPolicy.SequenceEqual(mappings.AsSpan(6, 2)) &&
            mapping[0].SubjectPolicy.SequenceEqual(mappings.AsSpan(10)), "Policy identifiers switched.");
        RequireArgumentError(() => X509.ReadPolicyMappings(mappings.AsSpan(1), limits));

        var full = X509.ReadGeneralNames(names, limits);
        var bare = X509.ReadGeneralNamesContents(names.AsSpan(2), limits);
        Require(full.Count == 1 && bare.Count == 1 && full[0].Type == X509GeneralNameType.DnsName &&
            full[0].Encoded.SequenceEqual(names.AsSpan(2)) && bare[0].Encoded.SequenceEqual(full[0].Encoded) &&
            bare[0].Value.SequenceEqual("a.test"u8), "GeneralNames wrappers.");
        RequireArgumentError(() => X509.ReadGeneralNames(names.AsSpan(2), limits));
        RequireArgumentError(() => X509.ReadGeneralNamesContents(names, limits));
        RequireArgumentError(() => X509.ReadGeneralNamesContents([..names.AsSpan(2), 0x82], limits));
        RequireArgumentError(() => X509.ReadGeneralNames(names, limits, maxItems: -1));
        var tree = X509.ReadSubtrees(subtrees, limits);
        Require(tree.Count == 1 && tree[0].Base.Type == X509GeneralNameType.DnsName &&
            tree[0].Base.Encoded.SequenceEqual(subtrees.AsSpan(2)) &&
            tree[0].Base.Value.SequenceEqual(".test.org"u8) && tree[0].Minimum == 0 &&
            tree[0].Maximum == null, "Subtree base or defaults.");
        var distance = X509.ReadSubtrees(Convert.FromHexString("3009820161800101810102"), limits);
        Require(distance[0].Minimum == 1 && distance[0].Maximum == 2, "Subtree distances.");
        RequireOverflow(() => X509.ReadSubtrees(subtrees, limits with { MaxDepth = 0 }));
    }
}
