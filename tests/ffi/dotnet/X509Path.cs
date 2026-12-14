// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckPathWorkspace(bool enabled, bool full)
    {
        if (!enabled)
        {
            RequireUnsupported(() => new PathWorkspace().Dispose());
            return;
        }
        using var job = new PathWorkspace();
        string directory = Path.Combine(ValidationVectors, "twic", "synthetic", "nexgen");
        byte[] Read(string file) => File.ReadAllBytes(Path.Combine(directory, file));
        byte[] root = Read("root.der"), issuer = Read("issuer.der"), card = Read("card.der");
        var limits = new ParseLimits(4096, 4096, 1024, 16, 200_000_000);
        var policy = new PathPolicy(new DateTimeOffset(2026, 9, 29, 0, 0, 0, TimeSpan.Zero), limits);
        var built = job.Build(card, [root], [issuer], policy);
        Require(job.Size > 0 && built.WorkUsed > 0 && built.AnchorIndex == 0 &&
            built.IntermediateIndices is [0], "Unexpected certificate path.");
        var ordered = job.Validate(card, root, [issuer], policy);
        Require(ordered.IntermediateIndices is [0], "Unexpected ordered path.");
        var bare = job.ValidateBare(card, issuer[97..133], issuer[133..427], [], policy);
        Require(bare.Policies.Length == 1 &&
            bare.Policies[0].AsSpan().SequenceEqual(Convert.FromHexString("2B0601040181E35202010311")),
            "Unexpected accepted policy.");
        if (full)
        {
            var at = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
            Require(job.OcspRequest(card, issuer, limits).Length == 96, "Unexpected OCSP request.");
            var good = job.VerifyOcsp(Read("card-ocsp-good.der"), card, issuer, at, limits, 1);
            Require(!good.Revoked && good.ProducedAt == at && good.Responder.Length == 0,
                "Unexpected issuer-signed response.");
            var revoked = job.VerifyOcsp(Read("card-ocsp-revoked.der"), card, issuer, at, limits, 1);
            Require(revoked.Revoked && revoked.RevokedAt?.Year == 2025, "Unexpected revocation time.");
        }
        else RequireUnsupported(() => job.OcspRequest(card, issuer, limits));
        RequireOverflow(() => job.Validate(card, root, [issuer], policy with { Limits = limits with { Work = 0 } }));
    }
}
