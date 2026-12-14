// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckTlvReaders(bool enabled, bool ber)
    {
        const TlvProfile der = TlvProfile.Der;
        var limits = new ParseLimits(32, 16, 8, 4, 0);
        byte[] input = [0x30, 3, 4, 1, 0x41, 5, 0];
        if (!enabled)
        {
            RequireUnsupported(() => Tlv.ReadHeader(der, input, limits));
            RequireUnsupported(() => Tlv.Read(der, input, limits));
            RequireUnsupported(() => Tlv.ReadTree(der, input, limits));
            return;
        }

        var header = Tlv.ReadHeader(der, input.AsSpan(0, 2), limits);
        Require(header.Tag.SequenceEqual(input.AsSpan(0, 1)) && header.HeaderLength == 2 &&
            header.Number == 16 && header.TagClass == TlvTagClass.Universal &&
            header.IsConstructed && !header.IsIndefinite && header.ValueLength == 3,
            "Sequence header mismatch.");
        byte[] high = [0x5f, 0x20, 0];
        var application = Tlv.ReadHeader(der, high, limits);
        Require(application.Number == 32 && application.TagClass == TlvTagClass.Application &&
            application.Tag.SequenceEqual(high.AsSpan(0, 2)) && application.ValueLength == 0,
            "Lost multi-byte application tag.");
        foreach (var profile in Enum.GetValues<TlvProfile>())
        {
            if (profile == TlvProfile.Ber && !ber)
                continue;
            Require(Tlv.ReadHeader(profile, high, limits).Number == 32 &&
                Tlv.Read(profile, high, limits).Encoded.SequenceEqual(high) &&
                Tlv.ReadTree(profile, high, limits).Value.IsEmpty, $"Unavailable {profile} TLV reader.");
        }
        var shallow = Tlv.Read(der, input, limits);
        var tree = Tlv.ReadTree(der, input, limits);
        Require(shallow.Encoded.SequenceEqual(input.AsSpan(0, 5)) &&
            tree.Encoded.SequenceEqual(shallow.Encoded) && tree.Value.SequenceEqual(input.AsSpan(2, 3)) &&
            tree.Header.Number == 16 && input.AsSpan().Overlaps(tree.Value, out int offset) && offset == 2,
            "Expected views into the first element.");
        var next = Tlv.ReadTree(der, input.AsSpan(tree.Encoded.Length), limits);
        Require(next.Header.Number == 5 && !next.Header.IsConstructed &&
            next.Encoded.Length == 2 && next.Value.IsEmpty, "Lost trailing sibling.");

        byte[] malformed = [0x30, 3, 4, 2, 0x41];
        Require(Tlv.Read(der, malformed, limits).Value.Length == 3, "Shallow read walked the child.");
        RequireArgumentError(() => Tlv.ReadTree(der, malformed, limits));
        RequireArgumentError(() => Tlv.ReadHeader((TlvProfile)uint.MaxValue, input, limits));
        RequireArgumentError(() => Tlv.ReadHeader(der, [0x30], limits));
        RequireArgumentError(() => Tlv.Read(der, [0x30, 3], limits));
        RequireArgumentError(() => Tlv.ReadTree(der, [0x30, 3], limits));
        RequireOverflow(() => Tlv.ReadHeader(der, input, limits with { MaxValue = 2 }));
        RequireOverflow(() => Tlv.Read(der, input, limits with { MaxInput = 4 }));
        RequireOverflow(() => Tlv.ReadTree(der, input, limits with { MaxElements = 1 }));
        RequireOverflow(() => Tlv.ReadTree(der, input, limits with { MaxDepth = 0 }));
        // 33 constructed levels around a NULL exceed the host frame budget.
        byte[] nested = new byte[68];
        for (int i = 0; i < 66; i += 2)
        {
            nested[i] = 0x30;
            nested[i + 1] = (byte)(66 - i);
        }
        nested[66] = 5;
        var deep = new ParseLimits(68, 66, 34, 33, 0);
        RequireOverflow(() => Tlv.ReadTree(der, nested, deep));

        byte[] indefinite = [0x30, 0x80, 4, 1, 0x41, 0, 0];
        RequireArgumentError(() => Tlv.ReadTree(der, indefinite, limits));
        RequireUnsupported(() => Tlv.Read(TlvProfile.Ber, indefinite, limits));
        if (!ber)
        {
            RequireUnsupported(() => Tlv.ReadHeader(TlvProfile.Ber, indefinite, limits));
            RequireUnsupported(() => Tlv.ReadTree(TlvProfile.Ber, indefinite, limits));
            return;
        }
        var prefix = Tlv.ReadHeader(TlvProfile.Ber, indefinite.AsSpan(0, 2), limits);
        var complete = Tlv.ReadTree(TlvProfile.Ber, indefinite, limits);
        Require(prefix.IsIndefinite && prefix.ValueLength is null && complete.Header.IsIndefinite &&
            complete.Encoded.SequenceEqual(indefinite) && complete.Value.SequenceEqual(tree.Value),
            "Indefinite BER view included end-of-contents in the value.");
        RequireArgumentError(() => Tlv.ReadTree(TlvProfile.Ber, indefinite.AsSpan(0, 6), limits));
    }

    private static void CheckTlv(bool enabled, bool full)
    {
        const TlvProfile iso = TlvProfile.Iso7816;
        byte[] tag = [0x5f, 0x20];
        byte[] output = "....."u8.ToArray();
        RequireArgumentError(() => Tlv.GetEncodedSize(iso, tag, -1));
        foreach (TlvProfile profile in Enum.GetValues<TlvProfile>())
        {
            if (full || (enabled && profile == iso))
            {
                Require(Tlv.GetEncodedSize(profile, tag, 128) == 132, "Wrong TLV size.");
                Span<byte> empty = new byte[3];
                Require(Tlv.Encode(profile, tag, default, empty) == 3 &&
                        empty.SequenceEqual("\x5f\x20\0"u8), "Wrong empty TLV.");
            }
            else
            {
                RequireUnsupported(() => Tlv.GetEncodedSize(profile, tag, 0));
                RequireUnsupported(() => Tlv.Encode(profile, tag, default, output));
            }
        }
        Require(output.AsSpan().SequenceEqual("....."u8), "Disabled TLV wrote output.");
        if (!enabled) return;
        RequireArgumentError(() => Tlv.GetEncodedSize((TlvProfile)uint.MaxValue, tag, 0));
        RequireOverflow(() => Tlv.GetEncodedSize(iso, tag, 1 << 24));
        RequireArgumentError(() => Tlv.Encode(iso, default, default, output));
        RequireOverflow(() => Tlv.Encode(iso, tag, "abc"u8, output));
        RequireArgumentError(() => Tlv.Encode(iso, tag, output.AsSpan(0, 1), output));
        Require(output.AsSpan().SequenceEqual("....."u8), "Failed TLV wrote output.");
        Require(Tlv.Encode(iso, tag, "x"u8, output) == 4 &&
                output.AsSpan().SequenceEqual("\x5f\x20\x01x."u8), "Wrong TLV or tail.");
    }
}
