// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckPivSecurity(bool full)
    {
        byte[] data = Convert.FromHexString("530DBA06013000102003BB0100FE00");
        if (!full)
        {
            RequireUnsupported(() => PivSecurity.Read(data));
            RequireUnsupported(() => PivSecurity.FindGroup(data, 0x3000));
            return;
        }
        var obj = PivSecurity.Read(data);
        Require(obj.Mapping.SequenceEqual(data.AsSpan(4, 6)) && obj.Groups == 0x8001, "Mapping");
        Require(obj.Cms.SequenceEqual(data.AsSpan(12, 1)), "CMS");
        Require(PivSecurity.FindGroup(data, 0x3000) == 1, "First group");
        Require(PivSecurity.FindGroup(data.AsSpan(2), 0x2003, wrapped: false) == 16, "Last group");
        Require(PivSecurity.FindGroup(data, 0x3002) is null, "Absent group");
        RequireArgumentError(() => PivSecurity.Read(data.AsSpan(0, 14)));
        RequireArgumentError(() => PivSecurity.FindGroup(data.AsSpan(2), 0x3000));
    }
}
