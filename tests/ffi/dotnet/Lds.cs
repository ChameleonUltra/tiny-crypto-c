// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckLds(bool full)
    {
        var limits = new ParseLimits(512, 512, 100, 12, 10000);
        byte[] der = Convert.FromHexString("3060020100300b0609608648016503040201304e30250201010420ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad30250201100420e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        if (!full)
        {
            RequireUnsupported(() => LdsSecurityObject.Read(der, limits));
            return;
        }
        RequireOverflow(() => LdsSecurityObject.Read(der, limits with { Work = 1 }));
        var obj = LdsSecurityObject.Read(der, limits);
        Require(obj.Version == 0 && obj.LdsVersion.IsEmpty && obj.UnicodeVersion.IsEmpty, "LDS version zero");
        byte[] versionOne = [0x30, 0x70, 2, 1, 1, ..der[5..], 0x30, 14, 19, 4, .."0108"u8, 19, 6, .."040000"u8];
        var metadata = LdsSecurityObject.Read(versionOne, limits);
        Require(metadata.Version == 1 && metadata.LdsVersion.SequenceEqual("0108"u8), "LDS version");
        Require(metadata.UnicodeVersion.SequenceEqual("040000"u8), "Unicode version");
        Require(obj.Groups == 0x8001 && obj.Algorithm == DigestAlgorithm.Sha256, "LDS metadata");
        Require(obj.Hashes.SequenceEqual(der.AsSpan(18)), "LDS hashes");
        Require(obj.FindHash(1, limits).SequenceEqual(der.AsSpan(27, 32)), "LDS hash");
        Require(obj.FindHash(2, limits).IsEmpty, "LDS absent hash");
        ReadOnlyMemory<byte>[] parts = { "a"u8.ToArray(), "bc"u8.ToArray() };
        Require(LdsSecurityObject.FindHash(der, 1, limits).SequenceEqual(der.AsSpan(27, 32)), "Standalone hash");
        Require(LdsSecurityObject.CheckHash(der, 1, parts, limits) == true, "Standalone comparison");
        Require(obj.CheckHash(1, parts, limits) == true, "LDS ordered parts");
        Array.Reverse(parts);
        Require(obj.CheckHash(1, parts, limits) == false, "LDS wrong order");
        Require(obj.CheckHash(16, [], limits) == true, "LDS empty");
        Require(obj.CheckHash(2, [], limits) is null, "LDS absent");
        byte[] chunks = [36, 128, 4, 3, ..der[..3], 4, 95, ..der[3..], 0, 0];
        var joined = LdsSecurityObject.ReadContent(chunks, new byte[98], limits);
        Require(joined.Encoded.SequenceEqual(der), "LDS joined content");
        RequireArgumentError(() => LdsSecurityObject.Read(der.AsSpan(1), limits));
    }
}
