// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckAamva(bool full)
    {
        byte[] encoded = "@\n\u001e\rANSI 999999100001ID00310015IDDAA\nDABVALUE\r"u8.ToArray();
        if (!full)
        {
            RequireUnsupported(() => Aamva.TryFindSubfile(encoded, "ID"u8, out _));
            RequireUnsupported(() => Aamva.TryFindField(encoded.AsSpan(31), "DAA"u8, out _));
            return;
        }

        ReadOnlySpan<byte> input = encoded;
        Require(Aamva.TryFindSubfile(input, "ID"u8, out var subfile) &&
            subfile.SequenceEqual(input[31..]) && input.Overlaps(subfile, out int start) &&
            start == 31, "AAMVA subfile range mismatch.");
        Require(!Aamva.TryFindSubfile(input, "DL"u8, out _), "Unexpected AAMVA subfile.");
        Require(Aamva.TryFindField(subfile, "DAB"u8, out var value) &&
            value.SequenceEqual("VALUE"u8) && subfile.Overlaps(value), "AAMVA field mismatch.");
        Require(Aamva.TryFindField(subfile, "DAA"u8, out var empty) && empty.IsEmpty,
            "Missing empty AAMVA field.");
        Require(!Aamva.TryFindField(subfile, "DAC"u8, out _), "Unexpected AAMVA field.");
        RequireArgumentError(() => Aamva.TryFindSubfile(encoded.AsSpan(0, encoded.Length - 1), "ID"u8, out _));
        RequireArgumentError(() => Aamva.TryFindSubfile(encoded, "I"u8, out _));
        RequireArgumentError(() => Aamva.TryFindField("IDDAA\nDAA\r"u8, "DAA"u8, out _));
        RequireArgumentError(() => Aamva.TryFindField("IDDAA\r"u8, "daa"u8, out _));
        RequireArgumentError(() => Aamva.TryFindField("IDDAA\r"u8, "DAAX"u8, out _));
        encoded[15] = (byte)'0';
        RequireUnsupported(() => Aamva.TryFindSubfile(encoded, "ID"u8, out _));
    }
}
