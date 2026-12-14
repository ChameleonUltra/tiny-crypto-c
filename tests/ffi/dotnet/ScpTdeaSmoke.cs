// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static class ScpTdeaSmoke
{
    internal static void Run()
    {
        Exchange(ScpTdeaProtocol.Scp01);
        Exchange(ScpTdeaProtocol.Scp02);
        ImplicitExchange();
        Span<byte> challenge = stackalloc byte[6];
        ScpTdeaSession.DeriveScp02CardChallenge(
            Convert.FromHexString("404142434445464748494a4b4c4d4e4f"),
            Convert.FromHexString("a000000003000000"), challenge);
        Require(challenge.SequenceEqual(Convert.FromHexString("b6ad9a63972f")));
    }

    private static void Exchange(ScpTdeaProtocol protocol)
    {
        Require(ScpTdeaSession.SupportsImplementation(protocol, 0x15));
        Require(!ScpTdeaSession.SupportsImplementation(protocol, 0x80));
        byte[] key = Convert.FromHexString("404142434445464748494a4b4c4d4e4f");
        byte[] a = Convert.FromHexString("1122334455667788");
        byte[] b = Convert.FromHexString("aabbccddee112233");
        byte[] sequence = { 0, 1 };
        var configuration = protocol == ScpTdeaProtocol.Scp01
            ? ScpTdeaConfiguration.ForScp01(0x15, key, key)
            : ScpTdeaConfiguration.ForScp02(0x35, key, key, key);
        var challenges = protocol == ScpTdeaProtocol.Scp01
            ? ScpTdeaChallenges.ForScp01(a, b)
            : ScpTdeaChallenges.ForScp02Explicit(a, b.AsSpan(0, 6), sequence);

        Span<byte> cardProof = stackalloc byte[8];
        using var card = ScpTdeaSession.BeginCard(configuration, challenges, cardProof);
        Require(cardProof.SequenceEqual(Convert.FromHexString(protocol == ScpTdeaProtocol.Scp01
            ? "d9060a3c0d229b55" : "9fb4a9227081e1d0")));
        using var derived = ScpTdeaKeys.Derive(configuration, challenges);
        Require(derived.Cryptogram(ScpProof.Card, challenges).AsSpan().SequenceEqual(cardProof));
        derived.Verify(ScpProof.Card, challenges, cardProof);
        using var host = ScpTdeaSession.BeginHost(configuration, challenges, cardProof);
        Span<byte> proof = stackalloc byte[16];
        try
        {
            host.BuildExternalAuthenticate(0x84, 3, proof[..15]);
            throw new InvalidOperationException("SCP accepted a short authentication buffer.");
        }
        catch (ScpTdeaException error) when (error.Status == 2)
        {
        }
        var external = host.BuildExternalAuthenticate(0x84, 3, proof);
        card.AcceptExternalAuthenticate(external);
        host.FinishExternalAuthenticate(0x9000);

        Span<byte> wire = stackalloc byte[64], clear = stackalloc byte[32];
        var command = new ScpTdeaCommand(new(0x80, 0xca, 0, 0), "data"u8);
        int length = host.ProtectCommand(command, wire);
        var decoded = card.UnprotectCommand(wire[..length], clear);
        Require(decoded.Header == command.Header && decoded.Data.SequenceEqual(command.Data));
        if (protocol == ScpTdeaProtocol.Scp02)
        {
            var begin = new ScpTdeaCommand(new(0x80, 0x7a, 0x10, 1), new byte[] { 0 });
            length = host.ProtectCommand(begin, wire);
            decoded = card.UnprotectCommand(wire[..length], clear);
            host.BeginResponseMac(begin);
            card.BeginResponseMac(decoded);
            length = card.ProtectResponse(decoded, 0x9000, "reply"u8, wire);
            int responseLength = host.UnprotectResponse(begin, wire[..length], clear, out ushort sw);
            Require(sw == 0x9000 && clear[..responseLength].SequenceEqual("reply"u8));
            var end = new ScpTdeaCommand(new(0x80, 0x78, 0, 3), ReadOnlySpan<byte>.Empty);
            length = host.ProtectCommand(end, wire);
            decoded = card.UnprotectCommand(wire[..length], clear);
            Span<byte> mac = stackalloc byte[8];
            card.EndResponseMac(decoded, mac);
            host.FinishResponseMac(end, 0x9000, mac);
        }
        length = host.ProtectCommand(command, wire);
        wire[length - 1] ^= 1;
        clear.Fill(0xa5);
        try
        {
            card.UnprotectCommand(wire[..length], clear);
            throw new InvalidOperationException("SCP accepted a changed command MAC.");
        }
        catch (ScpTdeaException error) when (error.Status == 4)
        {
            Require(clear[0] == 0xa5);
        }
        host.Abort();
        byte[] previous = wire.ToArray();
        try
        {
            host.ProtectCommand(command, wire);
            throw new InvalidOperationException("SCP reused an aborted session.");
        }
        catch (ScpTdeaException error) when (error.Status == 1)
        {
            Require(wire.SequenceEqual(previous));
        }
        host.Dispose();
        try
        {
            host.ProtectCommand(command, wire);
            throw new InvalidOperationException("SCP reused disposed storage.");
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static void ImplicitExchange()
    {
        byte[] key = Convert.FromHexString("404142434445464748494a4b4c4d4e4f");
        var config = ScpTdeaConfiguration.ForScp02(0x1a, key, key, key);
        byte[] aid = Convert.FromHexString("a000000003");
        byte[] sequence = { 0, 1 };
        using var host = ScpTdeaSession.BeginImplicitHost(config, sequence, aid);
        using var card = ScpTdeaSession.BeginImplicitCard(config, sequence, aid);
        Span<byte> wire = stackalloc byte[32], clear = stackalloc byte[16];
        var command = new ScpTdeaCommand(new(0x80, 0xca, 0, 0), "implicit"u8);
        int length = host.ProtectCommand(command, wire);
        Require(card.UnprotectCommand(wire[..length], clear).Data.SequenceEqual(command.Data));
    }

    private static void Require(bool condition)
    {
        if (!condition)
            throw new InvalidOperationException("Unexpected SCP01/SCP02 result.");
    }
}
