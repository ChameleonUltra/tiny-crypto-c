// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckX509Signature(bool enabled, bool digestEnabled)
    {
        string directory = Path.Combine(ValidationVectors, "twic", "synthetic", "nexgen");
        byte[] Read(string file) => File.ReadAllBytes(Path.Combine(directory, file));
        byte[] card = Read("card.der");
        byte[] issuer = Read("issuer.der");
        var limits = new ParseLimits(4096, 4096, 1024, 16, 2_000_000);
        byte[] key = issuer[133..427], algorithm = card[744..759], signature = card[764..];
        ReadOnlyMemory<byte>[] parts = [card.AsMemory(4, 76), default, card.AsMemory(80, 664)];
        byte[] digest = System.Security.Cryptography.SHA256.HashData(card.AsSpan(4, 740));
        if (digestEnabled)
        {
            uint budget = 2_000_000;
            using var proof = new KeyChallenge(key, ChallengeScheme.RsaV15, DigestAlgorithm.Sha256,
                ref budget, entropy: output => { digest.CopyTo(output); return digest.Length; });
            Require(proof.Challenge.Span.EndsWith(digest) && proof.Verify(signature, ref budget),
                "Known key challenge signature rejected.");
            Require(proof.Challenge.Span.IndexOfAnyExcept((byte)0) < 0, "Challenge bytes retained.");
            Require(X509.VerifyDigest(digest, algorithm, signature, key, limits.Work, out _),
                "Expected the TBSCertificate digest to verify.");
            digest[0] ^= 1;
            Require(!X509.VerifyDigest(digest, algorithm, signature, key, limits.Work, out _),
                "Accepted a different digest.");
        }
        else
            RequireUnsupported(() => X509.VerifyDigest(digest, algorithm, signature, key, limits.Work, out _));
        if (!enabled)
        {
            RequireUnsupported(() => X509.ReadSubjectPublicKey(key));
            RequireUnsupported(() => X509.VerifyMessage(parts, algorithm, signature, key, limits.Work, out _));
            RequireUnsupported(() => X509.CheckIssuer(card, issuer[97..133], key, limits, out _));
            RequireUnsupported(() => X509.VerifySignature(card, issuer, limits, out _));
            return;
        }

        Require(X509.ReadSubjectPublicKey(key).Bits == 2048, "Expected a 2048-bit RSA key.");
        Require(X509.VerifyMessage(parts, algorithm, signature, key, limits.Work, out nuint left)
            && left < limits.Work, "Expected message verification to charge work.");
        RequireOverflow(() => X509.VerifyMessage(parts, algorithm, signature, key, 0, out _));
        Array.Reverse(parts);
        Require(!X509.VerifyMessage(parts, algorithm, signature, key, limits.Work, out _),
            "Accepted reordered segments.");
        Require(X509.CheckIssuer(card, issuer[97..133], key, limits, out _) &&
            !X509.CheckIssuer(card, issuer[31..65], key, limits, out _), "Issuer name mismatch.");
        Require(X509.VerifySignature(card, issuer, limits, out nuint remaining) &&
            remaining < limits.Work, "Expected the certificate signature to verify and charge work.");
        RequireOverflow(() => X509.VerifySignature(card, issuer, limits with { Work = 0 }, out _));
        RequireOverflow(() => X509.VerifySignature(card, issuer, limits with { MaxInput = 32 }, out _));
        RequireOverflow(() => X509.VerifySignature(card, issuer, limits with { MaxDepth = 33 }, out _));
        Require(!X509.VerifySignature([], issuer, limits, out _) &&
            !X509.VerifySignature(card, [], limits, out _), "Accepted an empty certificate.");
        Require(!X509.VerifySignature(card.AsSpan(0, card.Length - 1), issuer, limits, out _),
            "Accepted a truncated certificate.");
        Require(!X509.VerifySignature(card, Read("root.der"), limits, out _),
            "Accepted a signature with a different issuer key.");
        Require(!X509.VerifySignature(card.AsSpan(1), issuer, limits, out _) &&
            !X509.VerifySignature(card, issuer.AsSpan(1), limits, out _),
            "Accepted malformed certificate input.");
        card[^1] ^= 1;
        Require(!X509.VerifySignature(card, issuer, limits, out remaining) &&
            remaining < limits.Work, "Accepted a changed signature or failed to charge work.");
    }
}
