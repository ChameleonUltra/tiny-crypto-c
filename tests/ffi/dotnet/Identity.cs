// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckIdentity(bool full)
    {
        var fields = new Fascn(1, 2, 3, 4, 5, 9_999_999_999, 6, 7, 8);
        byte[] output = new byte[Fascn.EncodedSize];
        if (!full)
        {
            RequireUnsupported(() => fields.Write(output));
            RequireUnsupported(() => Fascn.Read(output));
            RequireUnsupported(() => Chuid.Read(output, ChuidProfile.Piv));
            return;
        }

        RequireArgumentError(() => fields.Write(output.AsSpan(1)));
        RequireArgumentError(() => (fields with { Series = 10 }).Write(output));
        Require(output.AsSpan().SequenceEqual(new byte[25]), "Rejected FASC-N wrote output.");
        fields.Write(output);
        Require(Fascn.Read(output) == fields, "FASC-N lost a field.");
        byte[] prefix = [0x30, 25, ..output, 0x34, 16, ..new byte[16], 0x35, 8, .."20360229"u8];
        byte[] body = [..prefix, 0xfe, 0];
        var unsigned = Chuid.Read(body, ChuidProfile.TwicUnsigned, wrapped: false);
        Require(unsigned.Fascn.SequenceEqual(output) && unsigned.Signature.IsEmpty &&
                unsigned.SignedPrefix.IsEmpty && unsigned.SignedSuffix.IsEmpty,
                "Unsigned CHUID spans differ.");
        byte[] signed = [..prefix, 0x3e, 1, 0x01, 0xfe, 0];
        RequireArgumentError(() => Chuid.Read(signed, ChuidProfile.Piv, wrapped: false));
        RequireArgumentError(() => Chuid.Read(signed, (ChuidProfile)uint.MaxValue, wrapped: false));
        var twic = Chuid.Read(signed, ChuidProfile.TwicSigned, wrapped: false);
        Require(twic.SignedPrefix.SequenceEqual(prefix) && twic.SignedSuffix.SequenceEqual(body.AsSpan(^2)) &&
                !twic.HasAuthenticationKeyMap, "Wrong signed content.");
        byte[] old = [..prefix, 0x3d, 0, 0x3e, 1, 0x01, 0xfe, 0];
        var legacy = Chuid.Read(old, ChuidProfile.PivSp800_73_4, wrapped: false);
        Require(legacy.HasAuthenticationKeyMap && legacy.AuthenticationKeyMap.IsEmpty,
                "An empty map must remain present.");
        output[^1] ^= 1;
        RequireArgumentError(() => Fascn.Read(output));
    }
}
