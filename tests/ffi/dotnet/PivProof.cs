// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckPivProofs(bool enabled)
    {
        string directory = Path.Combine(ValidationVectors, "twic", "synthetic", "nexgen");
        byte[] card = File.ReadAllBytes(Path.Combine(directory, "card.der"));
        var policy = new PivKeyPolicy(new DateTimeOffset(2026, 9, 9, 0, 0, 0, TimeSpan.Zero),
            CardProfile.TwicNexgen);
        var limits = new ParseLimits(4096, 4096, 1024, 16, 2_000_000);
        if (!enabled)
        {
            RequireUnsupported(() => PivKeyParameters.Select(card, policy, limits));
            return;
        }
        var parameters = PivKeyParameters.Select(card, policy, limits);
        Require(parameters.Scheme == ChallengeScheme.RsaV15 && parameters.Digest == DigestAlgorithm.Sha256,
            "Unexpected proof parameters.");
        var transcript = new Queue<(byte[] Command, byte[] Response)>();
        string[] lines = File.ReadAllLines(Path.Combine(directory, "apdu-contact.txt"));
        foreach (int index in new[] { 91, 106, 107, 108 })
        {
            string[] pair = lines[index].Split(' ');
            transcript.Enqueue((Convert.FromHexString(pair[0]), Convert.FromHexString(pair[1])));
        }
        var proofs = new List<(NexgenProofAlgorithm Algorithm, Queue<byte[]> Random)>();
        foreach (var (file, algorithm) in new[] {
            ("key-proof-pkcs1v15.txt", NexgenProofAlgorithm.Rsa2048Pkcs1V15),
            ("key-proof-pss.txt", NexgenProofAlgorithm.Rsa2048Pss) })
        {
            string[] frames = File.ReadAllLines(Path.Combine(directory, file));
            byte[] Read(int i) => Convert.FromHexString(frames[i]);
            transcript.Enqueue((Read(3), new byte[] { 0x90, 0 }));
            transcript.Enqueue((Read(4), Read(5)));
            transcript.Enqueue((Convert.FromHexString("00C0000008"), Read(6)));
            var random = new Queue<byte[]>();
            random.Enqueue(Read(0));
            if (frames[1].Length != 0) random.Enqueue(Read(1));
            proofs.Add((algorithm, random));
        }
        int Transmit(ReadOnlySpan<byte> command, Span<byte> response)
        {
            var expected = transcript.Dequeue();
            Require(command.SequenceEqual(expected.Command), "Unexpected proof command.");
            expected.Response.CopyTo(response);
            return expected.Response.Length;
        }
        using var link = new PivLink(Transmit, 16);
        link.Select(PivApplication.Piv, new byte[4096]);
        Require(link.ProveKey(card, policy, PivProofKey.CardAuthentication, limits, output =>
        {
            for (int i = 0; i < output.Length; ++i) output[i] = (byte)(0x5a ^ i);
            return output.Length;
        }), "Synthetic PIV proof rejected.");
        foreach (var (algorithm, random) in proofs)
        {
            Require(link.ProveNexgenKey(card, NexgenProofRoute.PivAlternate, algorithm, limits,
                output =>
                {
                    Require(output.IndexOfAnyExcept((byte)0) < 0, "Entropy buffer contains stale data.");
                    random.Dequeue().CopyTo(output);
                    return output.Length;
                }), "NEXGEN proof rejected.");
            Require(random.Count == 0, "Unconsumed proof entropy.");
        }
        Require(transcript.Count == 0, "Unconsumed proof exchanges.");
    }
}
