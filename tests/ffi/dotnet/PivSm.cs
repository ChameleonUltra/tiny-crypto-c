// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using System.Security.Cryptography;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckPivSecure()
    {
        byte[] apt = Convert.FromHexString("612A4F0BA00000030800001000010079074F05A000000308500A49442D4F6E6520504956" +
            "AC068001270601007F6608020203F802027FFF9000");
        byte[] discovery = Convert.FromHexString("7E124F0BA0000003080000100001005F2F024C009000");
        string root = Path.Combine(ValidationVectors, "piv");
        byte[][] fixture = Array.ConvertAll(File.ReadAllLines(Path.Combine(root, "synthetic", "sm", "p256.txt")),
            s => Convert.FromHexString(s));
        byte size = checked((byte)(33 + fixture[1].Length));
        byte[] response = [0x7c, 0x81, (byte)(size + 3), 0x82, 0x81, size, 0,
            ..fixture[2], ..fixture[3], ..fixture[1], 0x90, 0];
        byte[][] answers = [apt, discovery, response];
        int index = 0;
        using var link = new PivLink((_, output) =>
        {
            var answer = answers[index++];
            answer.AsSpan().CopyTo(output);
            return answer.Length;
        }, 10, contactless: true);
        link.Select(PivApplication.Piv, new byte[512]);
        var policy = link.DiscoveryGet(PivObjectProfile.Piv);
        Require(!policy.Secured && (byte)policy.Policy == 0x4c, "Wrong plain Discovery policy.");
        bool refused = false;
        try { link.VciEstablish(); }
        catch (InvalidOperationException) { refused = true; }
        Require(refused, "VCI accepted plain policy.");
        var peer = link.SmKeyRequest(PivSmSuite.Cs2, new byte[8], scalar =>
        {
            scalar.Clear();
            scalar[^1] = 1;
            return scalar.Length;
        });
        Require(peer.Certificate.Span.SequenceEqual(fixture[1]) && peer.Nonce.Span.SequenceEqual(fixture[2])
            && peer.Cryptogram.Span.SequenceEqual(fixture[3]), "Wrong card response.");
        Require(!link.SmPeerMatches(peer.Certificate.Span), "Unconfirmed peer matched.");
        byte[] unrelated = File.ReadAllBytes(Path.Combine(root, "vci_trust_anchors", "card-2-direct",
            "content-signing-certificate.der"));
        bool rejected = false;
        try { link.SmAuthenticateResponse(unrelated, new ParseLimits(8192, 8192, 4096, 32, 200_000_000)); }
        catch (InvalidOperationException) { rejected = true; }
        Require(rejected, "Unrelated signer authenticated the card.");
        RequireArgumentError(() => link.Secure());
        link.Unsecure();
    }

    private static void CheckPivSm(bool full)
    {
        if (!full)
        {
            RequireUnsupported(() => new PivSmSession());
            RequireUnsupported(() => PivSmSession.GetCiphertextSize(1));
            return;
        }

        Require(PivSmSession.GetCiphertextSize(0) == 0 && PivSmSession.GetCiphertextSize(1) == 16 &&
            PivSmSession.GetCiphertextSize(16) == 32, "Incorrect secure messaging padding.");
        RequireArgumentError(() => PivSmSession.GetCiphertextSize(-1));
        RequireOverflow(() => PivSmSession.GetCiphertextSize(int.MaxValue));
        CheckPivSmTranscript(PivSmSuite.Cs2, 256);
        CheckPivSmTranscript(PivSmSuite.Cs7, 384);
    }

    private static void CheckPivSmTranscript(PivSmSuite suite, int bits)
    {
        // Synthetic fixtures only. Both parties use scalar one, and this test pins the exact peer key.
        static int ScalarOne(Span<byte> output)
        {
            output.Clear();
            output[^1] = 1;
            return output.Length;
        }

        static void Expect<T>(Action operation) where T : Exception
        {
            try { operation(); }
            catch (T) { return; }
            throw new InvalidOperationException($"Expected {typeof(T).Name}.");
        }

        var path = Path.Combine(ValidationVectors, "piv", "synthetic", "sm", $"p{bits}.txt");
        byte[][] data = Array.ConvertAll(File.ReadAllLines(path), s => Convert.FromHexString(s));
        Require(data.Length == 10, "Unexpected PIV SM fixture.");
        byte[] point = data[0], certificate = data[1], nonce = data[2], cryptogram = data[3];
        byte[] host = new byte[8], ephemeral = new byte[1 + bits / 4];
        byte[] tag = new byte[PivSmSession.TagLengthInBytes];
        byte[] emptyHeader = Convert.FromHexString("0C200080800000000000000000000000");
        byte[] status = [0x99, 2, 0x90, 0];
        byte[] prefix = Convert.FromHexString("0CCB3FFF800000000000000000000000871101");
        byte[] suffix = [0x97, 1, 0];
        byte[] message = [0x5c, 3, 0x5f, 0xc1, 2];
        byte[] ciphertext = new byte[PivSmSession.GetCiphertextSize(message.Length)];
        using var session = new PivSmSession();
        Require(session.State == PivSmState.Idle && !session.PeerMatches(certificate), "New session active.");
        Expect<InvalidOperationException>(() => session.Protect([], emptyHeader, [], [], tag));
        RequireArgumentError(() => session.Begin(suite, host, ephemeral.AsSpan(1), ScalarOne));
        RequireArgumentError(() => session.Begin(suite, host.AsSpan(1), ephemeral, ScalarOne));
        RequireArgumentError(() => session.Begin(suite, ephemeral.AsSpan(0, 8), ephemeral, ScalarOne));
        Require(session.Begin(suite, host, ephemeral) == point.Length && ephemeral[0] == 4,
            "Default entropy failed to generate an uncompressed point.");
        session.Clear();
        Expect<CryptographicException>(() => session.Begin(suite, host, ephemeral, _ => 0));
        Expect<CryptographicException>(() => session.Begin(suite, host, ephemeral, output =>
        {
            session.Clear();
            return ScalarOne(output);
        }));
        Require(session.State == PivSmState.Idle, "Entropy failure left an active session.");

        void Begin()
        {
            Require(session.Begin(suite, host, ephemeral, ScalarOne) == point.Length &&
                ephemeral.AsSpan().SequenceEqual(point) && session.State == PivSmState.Establishing,
                "Unexpected public key.");
        }
        Begin();
        Expect<CryptographicException>(() => session.Finish(certificate, nonce, cryptogram, 1, point));
        Require(session.State == PivSmState.Idle, "Unsupported card control retained state.");
        Begin();
        Expect<AuthenticationTagMismatchException>(() =>
            session.Finish(certificate, nonce, new byte[16], 0, point));
        Require(session.State == PivSmState.Idle, "Wrong key confirmation left an active session.");

        void Exchange()
        {
            Begin();
            session.Finish(certificate, nonce, cryptogram, 0, point);
            Require(session.State == PivSmState.Ready && session.PeerMatches(certificate) &&
                !session.PeerMatches(certificate.AsSpan(1)), "Unexpected authenticated peer.");
            Require(session.Protect([], emptyHeader, [], [], tag) == 0 && tag.AsSpan().SequenceEqual(data[4]) &&
                session.State == PivSmState.Pending, "Empty protected command mismatch.");
            Expect<InvalidOperationException>(() => session.Protect([], emptyHeader, [], [], tag));
            Require(session.Unprotect([], [], status, data[5], []) == 0 && session.State == PivSmState.Ready,
                "Empty protected response rejected.");
            RequireArgumentError(() => session.Protect(message, prefix, suffix, ciphertext.AsSpan(1), tag));
            Require(session.State == PivSmState.Ready &&
                session.Protect(message, prefix, suffix, ciphertext, tag) == data[6].Length &&
                ciphertext.AsSpan().SequenceEqual(data[6]) && tag.AsSpan().SequenceEqual(data[7]) &&
                session.PeerMatches(certificate), "Protected command mismatch.");
        }

        Exchange();
        var clear = new byte[data[8].Length];
        Array.Fill(clear, (byte)0xa5);
        RequireArgumentError(() => session.Unprotect(data[8], prefix.AsSpan(16), status, data[9], clear.AsSpan(0, 1)));
        Require(session.State == PivSmState.Pending && Array.TrueForAll(clear, b => b == 0xa5),
            "Short destination released plaintext or consumed the response.");
        RequireArgumentError(() => session.Unprotect(data[8], prefix.AsSpan(16), status, data[9], data[8]));
        int count = session.Unprotect(data[8], prefix.AsSpan(16), status, data[9], clear);
        Require(clear.AsSpan(0, count).SequenceEqual("PIV response"u8) && session.State == PivSmState.Ready,
            "Authenticated response mismatch.");
        session.Clear();
        Exchange();
        Array.Fill(clear, (byte)0xa5);
        Expect<AuthenticationTagMismatchException>(() =>
            session.Unprotect(data[8], prefix.AsSpan(16), status, new byte[8], clear));
        Require(session.State == PivSmState.Idle && !session.PeerMatches(certificate) &&
            Array.TrueForAll(clear, b => b == 0xa5), "Tag mismatch exposed plaintext or retained the peer.");
        session.Dispose();
        Expect<ObjectDisposedException>(() => session.Clear());
    }
}
