// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckApdu(bool full)
    {
        ApduCommandHeader header = new(0, 0xa4, 4, 0);
        byte[] data = [0x12, 0x34];
        byte[] output = new byte[11];
        if (!full)
        {
            RequireUnsupported(() => Apdu.CommandSize(header, data));
            RequireUnsupported(() => new ApduChannel(2));
            RequireUnsupported(() => Apdu.EncodeCommand(header, data, output));
            RequireUnsupported(() => Apdu.ReadResponse([0x90, 0], out _));
            RequireUnsupported(() => Apdu.ClassifyStatus(0x9000));
            Require(Array.TrueForAll(output, b => b == 0), "Disabled APDU operation wrote output.");
            return;
        }
        Require(Apdu.CommandSize(header, data, 256) == 8, "APDU size");
        using var channel = new ApduChannel(3);
        channel.Restrict(maxResponseBytes: 4);
        var step = channel.Begin(header, data, 256);
        Require(step.Bytes.AsSpan().SequenceEqual(Convert.FromHexString("00A4040002123402")), "Channel Le");
        step = channel.Resume([0xaa, 0x61, 1]);
        Require(step.Bytes.AsSpan().SequenceEqual(Convert.FromHexString("00C0000001")), "GET RESPONSE");
        step = channel.Resume([0xbb, 0x90, 0]);
        Require(step.Complete && step.StatusWord == 0x9000 && step.Bytes.AsSpan().SequenceEqual(
            Convert.FromHexString("AABB")) && channel.ExchangesLeft == 1, "Channel response");
        step = channel.Transceive(new(0x90, 1, 2, 3), [], (_, _) => [0x61, 1], kind: ApduKind.Proprietary);
        Require(step.Complete && step.StatusWord == 0x6101, "Proprietary response");
        using var interrupted = new ApduChannel(2);
        interrupted.Begin(header, data);
        interrupted.Abort();
        Require(interrupted.ExchangesLeft == 1, "Aborted exchange consumes its budget");
        RequireArgumentError(() => Apdu.CommandSize(header, data, 257));
        RequireArgumentError(() => Apdu.CommandSize(header, data, format: (ApduFormat)256));
        RequireArgumentError(() => Apdu.EncodeCommand(header, data, output.AsSpan(0, 7), 256));
        RequireArgumentError(() => Apdu.EncodeCommand(header, output.AsSpan(0, 2), output));
        Require(Array.TrueForAll(output, b => b == 0), "Rejected APDU command wrote output.");
        int n = Apdu.EncodeCommand(header, data, output, 256, ApduFormat.Extended);
        Require(output.AsSpan(0, n).SequenceEqual(Convert.FromHexString("00A4040002123400")),
            "APDU shortest form");
        ApduCommandHeader custom = new(0x90, 1, 2, 3);
        RequireUnsupported(() => Apdu.CommandSize(custom, data));
        Require(Apdu.CommandSize(custom, data, 65536, ApduFormat.Extended, ApduKind.Proprietary) == 11,
            "APDU proprietary size");
        n = Apdu.EncodeCommand(custom, data, output, 65536, ApduFormat.Extended, ApduKind.Proprietary);
        Require(output.AsSpan(0, n).SequenceEqual(Convert.FromHexString("9001020300000212340000")),
            "APDU proprietary encoding");
        byte[] frame = Convert.FromHexString("DEADBEEF9000");
        ReadOnlySpan<byte> payload = Apdu.ReadResponse(frame, out ushort sw);
        Require(payload.SequenceEqual(frame.AsSpan(0, 4)) && sw == 0x9000, "APDU response");
        frame[0] = 1;
        Require(payload[0] == 1, "APDU payload must borrow frame.");
        RequireArgumentError(() => Apdu.ReadResponse([0x90], out _));
        RequireArgumentError(() => Apdu.ReadResponse([0x60, 0], out _));
        RequireArgumentError(() => Apdu.ReadResponse([1, 0x6a, 0x82], out _));
        ushort[] words = [0x9000, 0x6102, 0x6282, 0x6500, 0x6c10, 0x6a82, 0x9100, 0x6000];
        foreach (ApduStatusClass value in Enum.GetValues<ApduStatusClass>())
            Require(Apdu.ClassifyStatus(words[(int)value]) == value, "APDU status class");
    }
}
