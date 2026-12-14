// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckX509Checks(bool enabled)
    {
        var limits = new ParseLimits(4096, 4096, 1024, 16, 2_000_000);
        var certificate = File.ReadAllBytes(Path.Combine(ValidationVectors, "twic", "synthetic", "nexgen", "card.der"));
        var upper = Convert.FromHexString("300C310A300806035504030C0141");
        var lower = Convert.FromHexString("300C310A300806035504030C0161");
        var longer = Convert.FromHexString("3018310A300806035504030C0141310A300806035504030C0142");
        var dns = Convert.FromHexString("820C7777772E746573742E6F7267");
        var subtree = Convert.FromHexString("300B82092E746573742E6F7267");
        var permitted = Convert.FromHexString("300FA00D300B82092E746573742E6F7267");
        var excluded = Convert.FromHexString("3028A1263024A4223020311E301C06035504030C1553796E746865746963204E455847454E2063617264");
        var last = new DateTimeOffset(2028, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var after = last.AddSeconds(1);
        if (!enabled)
        {
            RequireUnsupported(() => X509.NamesEqual(upper, lower, limits, out _));
            RequireUnsupported(() => X509.IsNameWithin(longer, upper, limits, out _));
            RequireUnsupported(() => X509.IsGeneralNameWithin(dns, subtree, limits, out _));
            RequireUnsupported(() => X509.IsGeneralNamePermitted(dns, permitted, limits, out _));
            RequireUnsupported(() => X509.IsCertificatePermitted(certificate, excluded, limits, out _));
            RequireUnsupported(() => X509.CompareTime(last, after));
            RequireUnsupported(() => X509.ToUnixSeconds(last));
            RequireUnsupported(() => X509.IsValidAt(certificate, last, limits, out _));
            return;
        }

        Require(X509.NamesEqual(upper, lower, limits, out nuint budget) && budget < limits.Work &&
            !X509.NamesEqual(upper, longer, limits, out _), "Name equality or work accounting.");
        Require(X509.IsNameWithin(longer, lower, limits, out _) &&
            !X509.IsNameWithin(upper, longer, limits, out _), "Directory prefix direction.");
        Require(X509.IsGeneralNameWithin(dns, subtree, limits, out _) &&
            !X509.IsGeneralNameWithin(Convert.FromHexString("8208746573742E6F7267"), subtree, limits, out _),
            "DNS subtree boundary.");
        Require(X509.IsGeneralNamePermitted(dns, permitted, limits, out _) &&
            X509.IsCertificatePermitted(certificate, permitted, limits, out _) &&
            !X509.IsCertificatePermitted(certificate, excluded, limits, out _), "Name constraint decisions.");
        RequireArgumentError(() => X509.NamesEqual(upper, [..lower, 0], limits, out _));
        RequireArgumentError(() => X509.IsGeneralNameWithin(dns, [..subtree, 0], limits, out _));
        RequireArgumentError(() => X509.IsGeneralNamePermitted([..dns, 0], permitted, limits, out _));
        RequireArgumentError(() => X509.IsCertificatePermitted(certificate, [..excluded, 0], limits, out _));
        RequireOverflow(() => X509.NamesEqual(upper, lower, limits with { Work = 0 }, out _));
        RequireOverflow(() => X509.IsNameWithin(longer, upper, limits with { MaxInput = 8 }, out _));
        RequireOverflow(() => X509.NamesEqual(upper, lower, limits, out _, scalarCapacity: int.MaxValue));
        Require(X509.NamesEqual(upper, lower, limits, out _, attributeCapacity: 1), "One attribute fits.");
        RequireOverflow(() => X509.NamesEqual(upper, lower, limits, out _, attributeCapacity: 0));
        RequireOverflow(() => X509.NamesEqual(upper, lower, limits, out _, scalarCapacity: 0));
        RequireArgumentError(() => X509.NamesEqual(upper, lower, limits, out _, attributeCapacity: -1));

        var offset = last.ToOffset(TimeSpan.FromHours(-7));
        Require(X509.CompareTime(last, after) == -1 && X509.CompareTime(after, offset) == 1 &&
            X509.CompareTime(offset, last) == 0, "Time comparison across UTC offsets.");
        Require(X509.ToUnixSeconds(offset) == 1830297600 &&
            X509.ToUnixSeconds(DateTimeOffset.UnixEpoch.AddSeconds(-1)) == -1, "Signed Unix seconds.");
        var first = last.AddYears(-4);
        Require(X509.IsValidAt(certificate, offset, limits, out nuint remaining) && remaining < limits.Work &&
            X509.IsValidAt(certificate, first, limits, out _) &&
            !X509.IsValidAt(certificate, first.AddSeconds(-1), limits, out _) &&
            !X509.IsValidAt(certificate, after, limits, out _), "Inclusive validity interval.");
        RequireArgumentError(() => X509.IsValidAt([..certificate, 0], last, limits, out _));
        RequireOverflow(() => X509.IsValidAt(certificate, last, limits with { Work = 0 }, out _));
        RequireArgumentError(() => X509.IsValidAt(certificate, last.AddTicks(1), limits, out _));
        RequireArgumentError(() => X509.CompareTime(last, after.AddTicks(1)));
        RequireArgumentError(() => X509.ToUnixSeconds(last.AddTicks(-1)));
    }
}
