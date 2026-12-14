// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckX509Crl(bool enabled)
    {
        byte[] encoded = Convert.FromHexString(
            "30753069020101300406022A03300C310A300806035504030C0141170D323630" +
            "3130313030303030305A170D3236303230313030303030305A30143012020101" +
            "170D3236303130313030303030305AA01C301A300A0603551D14040302010730" +
            "0C0603551D2304053003800142300406022A0303020007");
        var limits = new ParseLimits(256, 256, 128, 16, 10_000);
        if (!enabled)
        {
            RequireUnsupported(() => X509.ReadCrl(encoded, limits));
            RequireUnsupported(() => X509.ReadCrlExtensions(default, limits));
            return;
        }

        var list = X509.ReadCrl(encoded, limits);
        Require(list.Version == 2 && list.Encoded.SequenceEqual(encoded) &&
            list.Tbs.SequenceEqual(encoded.AsSpan(2, 107)) && encoded.AsSpan().Overlaps(list.Tbs) &&
            list.Issuer.SequenceEqual(Convert.FromHexString("300C310A300806035504030C0141")) &&
            list.Signature.SequenceEqual(new byte[] { 7 }) &&
            list.SignatureAlgorithm.Oid.SequenceEqual(new byte[] { 42, 3 }) &&
            list.SignatureAlgorithm.Parameters.IsEmpty &&
            list.ThisUpdate == new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero) &&
            list.NextUpdate == list.ThisUpdate.AddMonths(1) &&
            list.Revoked.Length == 22 && list.Revoked[0] == 0x30 && list.Extensions.Length == 28,
            "CRL fields.");
        var fields = X509.ReadCrlExtensions(list.Extensions, limits with { Work = list.RemainingWork });
        Require(list.RemainingWork < limits.Work && fields.RemainingWork < list.RemainingWork,
            "CRL readers did not charge the shared work budget.");
        nuint totalCost = limits.Work - fields.RemainingWork;
        var exact = X509.ReadCrl(encoded, limits with { Work = totalCost });
        Require(X509.ReadCrlExtensions(exact.Extensions, limits with { Work = exact.RemainingWork }).RemainingWork == 0,
            "CRL readers lost track of the remaining work.");
        nuint extensionCost = exact.RemainingWork;
        byte[] extensionBytes = list.Extensions.ToArray();
        RequireOverflow(() => X509.ReadCrlExtensions(extensionBytes, limits with { Work = extensionCost - 1 }));
        Require(fields.Present == (NativeConstants.X509CrlExtNumber | NativeConstants.X509CrlExtAuthority) &&
            fields.Critical == 0 && fields.Number.SequenceEqual(new byte[] { 7 }) &&
            fields.Authority.HasKeyIdentifier && fields.Authority.KeyIdentifier.SequenceEqual("B"u8) &&
            encoded.AsSpan().Overlaps(fields.Authority.KeyIdentifier) && fields.Authority.Issuer.IsEmpty &&
            fields.Authority.Serial.IsEmpty && !fields.Authority.SerialNegative &&
            fields.BaseNumber.IsEmpty && fields.DistributionEncoded.IsEmpty && fields.Freshest.IsEmpty &&
            fields.IssuerAlt.IsEmpty && fields.UnknownCriticalOid.IsEmpty, "CRL extensions.");

        byte[] v1 = Convert.FromHexString(
            "302F3023300406022A03300C310A300806035504030C0141170D3236303130313030303030305A300406022A0303020007");
        var minimal = X509.ReadCrl(v1, limits);
        Require(minimal.Version == 1 && minimal.NextUpdate == null && minimal.Revoked.IsEmpty &&
            minimal.Extensions.IsEmpty && X509.ReadCrlExtensions(minimal.Extensions, limits).Present == 0,
            "Missing optional CRL fields.");
        byte[] scopedList = Convert.FromHexString(
            "3058300D0603551D1B0101FF0403020107" +
            "30160603551D1C0101FF040C300AA005A0038201618401FF" +
            "30120603551D2E040B30093007A005A003820161" +
            "300C0603551D1204053003820161" +
            "300D0603551D7F0101FF0403020109");
        var scope = X509.ReadCrlExtensions(scopedList, limits);
        Require(scope.Critical == (NativeConstants.X509CrlExtDelta | NativeConstants.X509CrlExtDistribution) &&
            scope.Present == (scope.Critical | NativeConstants.X509CrlExtIssuerAlt | NativeConstants.X509CrlExtFreshest) &&
            scope.BaseNumber.SequenceEqual(new byte[] { 7 }) && scope.DistributionEncoded.Length == 12 &&
            scope.Distribution.Indirect && !scope.Distribution.HasReasons && !scope.Distribution.Relative &&
            scope.Distribution.NameContents.SequenceEqual(Convert.FromHexString("820161")) &&
            scope.Freshest.Length == 11 && scope.IssuerAlt.SequenceEqual(Convert.FromHexString("820161")) &&
            scope.UnknownCriticalOid.SequenceEqual(Convert.FromHexString("551D7F")), "CRL distribution fields.");

        byte[] duplicate = Convert.FromHexString("3018300A0603551D140403020107300A0603551D140403020107");
        RequireArgumentError(() => X509.ReadCrlExtensions(duplicate, limits));
        RequireArgumentError(() => X509.ReadCrl(encoded.AsSpan(0, encoded.Length - 1), limits));
        RequireOverflow(() => X509.ReadCrl(encoded, limits with { Work = 0 }));
        RequireOverflow(() => X509.ReadCrlExtensions(duplicate, limits with { Work = 0 }));
    }
}
