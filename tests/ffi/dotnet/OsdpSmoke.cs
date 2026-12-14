// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static class OsdpSmoke
{
    internal static void Run()
    {
        var acuRandom = Convert.FromHexString("b0b1b2b3b4b5b6b7");
        var pdRandom = Convert.FromHexString("a0a1a2a3a4a5a6a7");
        Span<byte> pdProof = stackalloc byte[16], acuProof = stackalloc byte[16];
        Span<byte> initialRmac = stackalloc byte[16];
        using var acu = OsdpSecureChannel.StartController(OsdpKeySource.Installation,
            ReadOnlySpan<byte>.Empty, acuRandom);
        using var pd = OsdpSecureChannel.StartPeripheral(OsdpKeySource.Installation,
            ReadOnlySpan<byte>.Empty, acuRandom, pdRandom, pdProof);
        Require(pdProof.SequenceEqual(Convert.FromHexString("fde5d2f428ec16312471ea3c02bd7796")));
        try
        {
            acu.VerifyPeripheral(pdRandom, pdProof, acuProof[..15]);
            throw new InvalidOperationException("OSDP accepted a short proof buffer.");
        }
        catch (OsdpBufferTooSmallException)
        {
        }
        acu.VerifyPeripheral(pdRandom, pdProof, acuProof);
        Require(acuProof.SequenceEqual(Convert.FromHexString("26d3356e07762d262801fc8e6665a891")));
        pd.CompletePeripheral(acuProof, initialRmac);
        Require(initialRmac.SequenceEqual(Convert.FromHexString("b2a30057eb98ba2229ec1f875662b524")));
        acu.CompleteController(initialRmac);
        Require(acu.UsesInstallationKey && pd.UsesInstallationKey);

        var prefix = Convert.FromHexString("53000e000f021560");
        Span<byte> tag = stackalloc byte[4];
        acu.Seal(prefix, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, tag);
        Require(tag.SequenceEqual(Convert.FromHexString("69bdc654")));
        Require(pd.Open(prefix, ReadOnlySpan<byte>.Empty, tag, Span<byte>.Empty) == 0);

        var replyPrefix = Convert.FromHexString("53801e000f021890");
        Span<byte> ciphertext = stackalloc byte[OsdpSecureChannel.CiphertextSize(1)];
        Span<byte> plaintext = stackalloc byte[ciphertext.Length];
        pd.Seal(replyPrefix, new byte[] { 0xa0 }, ciphertext, tag);
        tag[0] ^= 1;
        plaintext.Fill(0xa5);
        try
        {
            acu.Open(replyPrefix, ciphertext, tag, plaintext);
            throw new InvalidOperationException("OSDP accepted a changed tag.");
        }
        catch (OsdpAuthenticationException)
        {
            Require(!acu.UsesInstallationKey && plaintext[0] == 0xa5);
        }

        acu.Dispose();
        try
        {
            _ = acu.UsesInstallationKey;
            throw new InvalidOperationException("OSDP allowed access to a disposed session.");
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static void Require(bool condition)
    {
        if (!condition)
            throw new InvalidOperationException("Unexpected OSDP cryptographic result.");
    }
}
