// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static byte[] CheckScp03Keys(Scp03Keys keys, ReadOnlySpan<byte> authentication)
    {
        var challenge = Scp03Keys.DeriveCardChallenge(
            Convert.FromHexString("1d72cd9283fd55162722c6beaa4dc1877f4c0cd0ecc15e05"),
            Convert.FromHexString("00082a"), Convert.FromHexString("a000000003000000"), 8);
        Require(challenge.AsSpan().SequenceEqual(Convert.FromHexString("4b36acf3df07d67d")),
            "SCP03 pseudorandom card challenge.");
        var proof = keys.Cryptogram(ScpProof.Host);
        keys.Verify(ScpProof.Host, proof);
        var (tag, chain) = keys.CommandMac(new byte[16], new(0x84, 0x82, 3, 0), proof);
        Require(authentication[..8].SequenceEqual(proof) && authentication[8..].SequenceEqual(tag),
            "SCP03 EXTERNAL AUTHENTICATE differs.");
        proof[0] ^= 1;
        try
        {
            keys.Verify(ScpProof.Host, proof);
            throw new InvalidOperationException("SCP03 accepted an incorrect host proof.");
        }
        catch (Scp03Exception error) when (error.Status == Invalid)
        {
        }
        return chain;
    }
}
