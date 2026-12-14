// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckGcmStream(bool full)
    {
        byte[] key = new byte[16], nonce = new byte[12];
        Require(GcmSealer.IsAvailable(key.Length) == full, "Unexpected GCM stream support.");
        if (!full)
        {
            RequireUnsupported(() => { using var unused = new GcmSealer(key, nonce); });
            return;
        }
        RequireArgumentError(() => { using var unused = new GcmSealer(key, nonce, 4); });
        using var stream = new GcmSealer(key, nonce);
        stream.AppendAssociatedData([]);
        byte[] data = new byte[16];
        stream.Update(data.AsSpan(0, 7));
        RequireArgumentError(() => stream.AppendAssociatedData([1]));
        stream.Update(data.AsSpan(7));
        Require(Convert.ToHexString(data) == "0388DACE60B6A392F328C2B971B2FE78", "GCM ciphertext.");
        byte[] tag = new byte[17];
        Require(!stream.TryFinish(tag.AsSpan(0, 15), out int count) && count == 0, "Short destination.");
        Require(stream.Finish(tag) == 16 && Convert.ToHexString(tag) == "AB6E47D42CEC13BDF53A67B21257BDDF00",
            "GCM tag or output guard.");
        try
        {
            stream.Update(data);
            throw new InvalidOperationException("Reused a completed GCM stream.");
        }
        catch (ObjectDisposedException) { }
        nonce[0] = 1;
        using var shortStream = new GcmSealer(key, nonce, 8, shortTag: true);
        Require(shortStream.Finish(tag) == 8, "Explicit GCM short tag.");
    }
}
