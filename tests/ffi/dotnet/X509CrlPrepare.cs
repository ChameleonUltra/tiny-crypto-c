// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckPreparedCrl(string mode)
    {
        string directory = Path.Combine(ValidationVectors, "twic", "synthetic", "nexgen");
        byte[] encoded = File.ReadAllBytes(Path.Combine(directory, "issuer-crl.der"));
        byte[] key = File.ReadAllBytes(Path.Combine(directory, "issuer.der"))[133..427];
        CrlTarget[] targets = [new(new byte[] { 1 }, encoded.AsMemory(24, 36))];
        var limits = new CrlScanLimits(new ParseLimits(4096, 4096, 1024, 16, 200000), 8192, 512, 32);
        void Read(ulong offset, Span<byte> output)
            => encoded.AsSpan(checked((int)offset), output.Length).CopyTo(output);
        ulong length = (ulong)encoded.Length;
        if (mode != "full")
            RequireUnsupported(() => PreparedCrl.Prepare(encoded, targets, limits).Dispose());
        if (mode is not ("card" or "full"))
        {
            RequireUnsupported(() => PreparedCrl.Begin(Read, length, targets, limits).Dispose());
            return;
        }
        try
        {
            using var failed = PreparedCrl.Begin((_, _) => throw new EndOfStreamException(), length, targets, limits);
            throw new InvalidOperationException("Accepted failed CRL read.");
        }
        catch (IOException error) when (error.InnerException is EndOfStreamException) { }
        using var job = PreparedCrl.Begin(Read, length, targets, limits);
        for (int i = 0; i < encoded.Length; ++i)
            if (job.Step(1, 16, 200000)) break;
        job.Finish();
        var info = job.Info();
        Require(info.Issuer.AsSpan().SequenceEqual(targets[0].Issuer.Span) && info.Digest.Length == 32 &&
            info.ExtensionPolicyStatus == 0 && job.MatchTarget(0) == null, "Unexpected CRL scan result.");
        RequireUnsupported(() => job.MatchTarget(1));
        if (mode == "full")
        {
            using var retained = PreparedCrl.Prepare(encoded, targets, limits);
            Require(retained.Info().Digest.AsSpan().SequenceEqual(info.Digest) &&
                job.VerifySignature(key) && retained.VerifySignature(key), "CRL signature rejected.");
            encoded[^1] ^= 1;
            using var bad = PreparedCrl.Prepare(encoded, targets, limits);
            Require(!bad.VerifySignature(key), "Accepted a changed CRL signature.");
        }
        else RequireUnsupported(() => job.VerifySignature(key));
    }
}
