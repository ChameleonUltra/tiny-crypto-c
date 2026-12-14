// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckEacCvc(bool full)
    {
        byte[] encoded = Convert.FromHexString(
            "7F21637F4E5B5F2901004207444530303030317F4913060A04007F000702020201018102" +
            "0CA18201115F2007444530303030327F4C0E060904007F0007030102015301005F250602" +
            "04000202095F24060209000100016509730706022A0380012A5F37027878");
        byte[] key = Convert.FromHexString(
            "7F4913060A04007F0007020202010181020CA1820111");
        var limits = new ParseLimits(256, 256, 64, 8, Work: 0);
        byte[] templates = Convert.FromHexString("6509730706022A0380012A");
        if (!full)
        {
            RequireUnsupported(() => EacCvc.Read(encoded, limits));
            RequireUnsupported(() => EacCvcPublicKey.Read(key, limits));
            RequireUnsupported(() => EacCvcExtensions.Read(templates, limits));
            RequireUnsupported(() => default(EacCvc).CheckEncoding(default));
            return;
        }

        var certificate = EacCvc.Read(encoded, limits);
        Require(certificate.Encoded.SequenceEqual(encoded) && certificate.SignedData.Length == 94 &&
            encoded.AsSpan().Overlaps(certificate.SignedData, out int start) && start == 3 &&
            certificate.Issuer.SequenceEqual("DE00001"u8) && certificate.Holder.SequenceEqual("DE00002"u8) &&
            certificate.Effective == new DateOnly(2024, 2, 29) && certificate.Expiration == new DateOnly(2029, 1, 1) &&
            certificate.AuthorizationOid.SequenceEqual(Convert.FromHexString("04007F000703010201")) &&
            certificate.Authorization.SequenceEqual(new byte[] { 0 }) && certificate.Role == EacRole.Terminal &&
            certificate.TerminalType == EacTerminalType.Is && certificate.Signature.SequenceEqual("xx"u8) &&
            certificate.Extensions.SequenceEqual(templates), "EAC certificate fields.");
        var issuer = EacCvcPublicKey.Read(key, limits);
        Require(issuer.Algorithm == EacAlgorithm.RsaV15 && issuer.HashBits == 160 &&
            issuer.Oid.SequenceEqual(certificate.PublicKey.Oid) && issuer.Modulus.SequenceEqual(new byte[] { 12, 161 }) &&
            issuer.Exponent.SequenceEqual(new byte[] { 17 }) && !issuer.HasDomain && issuer.Point.IsEmpty &&
            issuer.Prime.IsEmpty && issuer.A.IsEmpty && issuer.B.IsEmpty && issuer.Generator.IsEmpty &&
            issuer.Order.IsEmpty && issuer.Cofactor.IsEmpty, "EAC public key fields.");
        certificate.CheckEncoding(issuer);
        var extensions = EacCvcExtensions.Read(certificate.Extensions, limits);
        int seen = 0;
        foreach (var extension in extensions)
        {
            Require(extension.Oid.SequenceEqual(new byte[] { 42, 3 }) &&
                extension.Fields.SequenceEqual(new byte[] { 128, 1, 42 }) &&
                encoded.AsSpan().Overlaps(extension.Fields), "EAC extension fields.");
            ++seen;
        }
        Require(seen == 1 && extensions.Count == 1 && EacCvcExtensions.Read(default, limits).Count == 0,
            "EAC extension count.");
        RequireArgumentError(() => _ = EacCvcExtensions.Read(templates, limits)[1]);
        RequireArgumentError(() => EacCvc.Read(encoded.AsSpan(0, encoded.Length - 1), limits));
        RequireArgumentError(() => EacCvcPublicKey.Read(key.AsSpan(1), limits));
        RequireArgumentError(() => EacCvcExtensions.Read(templates.AsSpan(1), limits));
        RequireOverflow(() => EacCvcExtensions.Read(templates, limits with { MaxElements = 2 }));
        RequireOverflow(() => EacCvc.Read(encoded, limits with { MaxInput = 101 }));

        // Correct the two enclosing lengths so only the RSA signature width is wrong.
        byte[] shortened = encoded[..^1];
        --shortened[2];
        --shortened[^2];
        var shortCertificate = EacCvc.Read(shortened, limits);
        Require(shortCertificate.Signature.Length == 1, "Short signature framing.");
        RequireArgumentError(() => EacCvc.Read(shortened, limits).CheckEncoding(EacCvcPublicKey.Read(key, limits)));
    }
}
