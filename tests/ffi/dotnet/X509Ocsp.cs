// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckX509Ocsp(bool full)
    {
        byte[] issuerNameHash = new byte[32];
        byte[] issuerKeyHash = new byte[32];
        Array.Fill(issuerNameHash, (byte)0x11);
        Array.Fill(issuerKeyHash, (byte)0x22);
        byte[] serial = [0x07];
        byte[] encoded = Convert.FromHexString("30030A0103");
        var limits = new ParseLimits(256, 256, 128, 16, 10_000);
        const DigestAlgorithm hash = DigestAlgorithm.Sha256;
        if (!full)
        {
            RequireUnsupported(() => X509.WriteOcspRequest(hash, issuerNameHash, issuerKeyHash, serial));
            RequireUnsupported(() => X509.ReadOcspResponse(encoded, limits, 1));
            return;
        }

        byte[] request = X509.WriteOcspRequest(hash, issuerNameHash, issuerKeyHash, serial);
        byte[] expected = [
            .. Convert.FromHexString("305E305C305A30583056300D060960864801650304020105000420"),
            .. issuerNameHash, 4, 32, .. issuerKeyHash, 2, 1, 7
        ];
        Require(request.AsSpan().SequenceEqual(expected), "OCSP request encoding.");
        byte[] destination = new byte[97];
        Array.Fill(destination, (byte)0xaa);
        Require(!X509.TryWriteOcspRequest(hash, issuerNameHash, issuerKeyHash, serial, destination.AsSpan(0, 95),
            out int required) && required == request.Length && destination.AsSpan().IndexOfAnyExcept((byte)0xaa) < 0,
            "Short OCSP request buffer.");
        Require(X509.TryWriteOcspRequest(hash, issuerNameHash, issuerKeyHash, serial, destination, out int written) &&
            written == request.Length && destination.AsSpan(0, written).SequenceEqual(expected) &&
            destination[^1] == 0xaa, "OCSP request destination.");
        byte[] nonce = new byte[32];
        Array.Fill(nonce, (byte)0x5a);
        Require(X509.WriteOcspRequest(hash, issuerNameHash, issuerKeyHash, [0, 0x80], nonce)
            .AsSpan().EndsWith(nonce), "OCSP nonce.");
        RequireArgumentError(() => X509.WriteOcspRequest(hash, issuerNameHash, issuerKeyHash, [0x80]));
        RequireArgumentError(() => X509.WriteOcspRequest(hash, issuerNameHash, issuerKeyHash, serial, new byte[31]));
        RequireArgumentError(() => X509.WriteOcspRequest(hash, issuerNameHash.AsSpan(1), issuerKeyHash, serial));
        RequireArgumentError(() => X509.TryWriteOcspRequest(hash, issuerNameHash, issuerKeyHash, serial,
            issuerNameHash, out _));

        var retry = X509.ReadOcspResponse(encoded, limits, 1);
        Require(retry.Code == X509OcspResponseCode.TryLater && retry.ProducedAt == null &&
            retry.ResponseCount == 0 && retry.SignedBytes.IsEmpty && retry.Signature.IsEmpty &&
            retry.SignatureAlgorithm.Oid.IsEmpty && retry.Responder.IsEmpty && retry.Responses.IsEmpty &&
            retry.RemainingWork < limits.Work, "OCSP status-only response.");
        RequireArgumentError(() => X509.ReadOcspResponse(encoded.AsSpan(0, 4), limits, 1));
        RequireArgumentError(() => X509.ReadOcspResponse(encoded, limits, 0));
        RequireOverflow(() => X509.ReadOcspResponse(encoded, limits with { Work = 0 }, 1));

        byte[] good = File.ReadAllBytes(Path.Combine(ValidationVectors, "twic", "synthetic", "nexgen",
            "card-ocsp-good.der"));
        var reply = X509.ReadOcspResponse(good, limits with { MaxInput = 1024, MaxValue = 1024 }, 1);
        Require(reply.Code == X509OcspResponseCode.Successful && reply.ResponseCount == 1 &&
            reply.ProducedAt == new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero) &&
            reply.SignedBytes.Length == 189 && good.AsSpan().Overlaps(reply.SignedBytes) &&
            reply.Signature.Length == 256 && reply.SignatureAlgorithm.Oid.SequenceEqual(
                Convert.FromHexString("2A864886F70D01010B")) &&
            reply.SignatureAlgorithm.Parameters.SequenceEqual(new byte[] { 5, 0 }) &&
            !reply.ResponderByKey && reply.Responder[0] == 0x30 && reply.Responses[0] == 0x30 &&
            reply.Certificates.IsEmpty && reply.Extensions.IsEmpty, "OCSP basic response fields.");
    }
}
