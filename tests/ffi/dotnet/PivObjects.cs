// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckPivOids(bool enabled)
    {
        byte[] wrapped = Convert.FromHexString("06086086480165030606");
        if (!enabled)
        {
            RequireUnsupported(() => PivOids.Identify(wrapped.AsSpan(2), PivOidProfile.Only));
            RequireUnsupported(() => PivOids.CivContentSigningPolicy());
            return;
        }

        byte[] policy = PivOids.CivContentSigningPolicy();
        Require(policy.AsSpan().SequenceEqual(Convert.FromHexString("2B0601040181BB5301010204")) &&
            PivOids.Identify(policy, PivOidProfile.Civ) == PivOid.PolicyContentSigning &&
            PivOids.Identify(policy, PivOidProfile.Only) == PivOid.Unknown, "CIV policy scope.");
        byte[] output = new byte[policy.Length + 1];
        output[^1] = 0xff;
        PivOids.WriteCivContentSigningPolicy(output);
        Require(output.AsSpan(0, policy.Length).SequenceEqual(policy) && output[^1] == 0xff, "CIV policy width.");
        RequireArgumentError(() => PivOids.WriteCivContentSigningPolicy(new byte[policy.Length - 1]));

        foreach (var profile in Enum.GetValues<PivOidProfile>())
            Require(PivOids.Identify(wrapped.AsSpan(2), profile) == PivOid.Fascn &&
                PivOids.Identify(wrapped, profile) == PivOid.Unknown &&
                PivOids.Identify(default, profile) == PivOid.Unknown &&
                PivOids.Identify([0x80], profile) == PivOid.Unknown, "PIV OID contents.");
        RequireArgumentError(() => PivOids.Identify(policy, (PivOidProfile)uint.MaxValue));
    }

    private static void CheckPivObjects(bool full)
    {
        CheckPivApplication(full);
        CheckPivCertificates(full);
        CheckDiscovery(full);
        CheckPrinted(full);
        CheckBiometrics(full);
        var piv = new PivCatalog(PivApplication.Piv, CardProfile.Piv);
        byte[] emptyCcc = Convert.FromHexString("F000F100F200F300F400F50110F600F700FA00FB00FC00FD00FE00");
        byte[] history = Convert.FromHexString("5308C10102C20100FE00");
        byte[] emptyGroup = Convert.FromHexString("7F6103020100");
        if (!full)
        {
            Require(piv.Count == 0, "Disabled catalog has entries.");
            RequireUnsupported(() => _ = piv[0]);
            RequireUnsupported(() => piv.Find([0x5f, 0xc1, 0x02]));
            RequireUnsupported(() => PivCcc.Read(emptyCcc, wrapped: false));
            RequireUnsupported(() => PivKeyHistory.Read(history));
            RequireUnsupported(() => PivBitGroup.Read(emptyGroup));
            return;
        }

        CheckCatalogs(piv);
        CheckCcc(emptyCcc);
        CheckKeyHistory(history);
        var empty = PivBitGroup.Read(emptyGroup);
        Require(empty.Count == 0, "Empty BIT group reported a finger.");
        byte[] encoded = Convert.FromHexString("7F610C0201027F6001427F60024344");
        var group = PivBitGroup.Read(encoded);
        Require(group.Count == 2 && group[0].SequenceEqual("B"u8) && group[1].SequenceEqual("CD"u8) &&
            encoded.AsSpan().Overlaps(group[1], out int offset) && offset == 13, "BIT group order or alias.");
        RequireArgumentError(() => _ = PivBitGroup.Read(encoded)[2].Length);
        RequireArgumentError(() => _ = PivBitGroup.Read(emptyGroup)[0].Length);
        RequireArgumentError(() => PivBitGroup.Read(encoded.AsSpan(0, encoded.Length - 1)));
        encoded[5] = 1;
        RequireArgumentError(() => PivBitGroup.Read(encoded));
    }

    private static void CheckPivApplication(bool full)
    {
        byte[] template = Convert.FromHexString("61154F0BA00000030800001000010079064F04A0000003");
        byte[] pairing = Convert.FromHexString("530C99083030303030303030FE00");
        if (!full)
        {
            RequireUnsupported(() => PivApplicationInfo.Read(template, PivApplication.Piv));
            RequireUnsupported(() => PivCommandStatus.Classify(0x9000, PivCommand.Select, PivApplication.Piv));
            RequireUnsupported(() => PivPairingCode.Read(pairing));
            return;
        }
        using var link = new PivLink((_, output) =>
        {
            Require(!output.ContainsAnyExcept((byte)0), "PIV response initialized before callback");
            template.CopyTo(output);
            output[template.Length] = 0x90;
            output[template.Length + 1] = 0;
            return template.Length + 2;
        }, 1);
        byte[] response = new byte[512];
        Array.Fill(response, (byte)0xa5);
        Require(link.Select(PivApplication.Piv, response).Aid.Length == 11 &&
            link.Info.Application == PivApplication.Piv, "PIV transport selection");
        var info = PivApplicationInfo.Read(template, PivApplication.Piv);
        Require(info.Profile == CardProfile.Piv && info.Aid.Overlaps(template) &&
            info.Version.SequenceEqual(template.AsSpan(13, 2)), "Borrowed AID or version");
        RequireArgumentError(() => PivApplicationInfo.Read(template, PivApplication.Twic));
        Require(PivCommandStatus.Classify(0x6300, PivCommand.Verify, PivApplication.Piv).Retries is null &&
            PivCommandStatus.Classify(0x63c0, PivCommand.Verify, PivApplication.Piv).Retries == 0,
            "Missing retry count differs from zero");
        Require(PivCommandStatus.Classify(0x6a88, PivCommand.GetData, PivApplication.Twic).Status ==
            PivStatus.NotFound, "TWIC status");
        Require(PivPairingCode.Read(pairing).SequenceEqual(pairing.AsSpan(4, 8)), "Pairing field");
        RequireArgumentError(() => PivPairingCode.Read(pairing.AsSpan(1)));
    }

    private static void CheckPivIdentifiers(byte[] card, ReadOnlySpan<byte> fascn, ReadOnlySpan<byte> guid)
    {
        var limits = new ParseLimits(65536, 65536, 1024, 32, 1_000_000);
        var identity = PivCertificateIdentity.Read(card, CardProfile.TwicNexgen, CardKey.CardAuthentication, limits);
        Require(identity.Identifiers.Fascn.SequenceEqual(fascn) && identity.ExtendedKeyUsage.Overlaps(card),
            "Certificate identity");
        byte[] names = [.. Convert.FromHexString("302BA029060A2B0601040181E3520606A01B0419"), .. fascn];
        var ids = PivIdentifiers.ReadCard(names, CardProfile.TwicNexgen, limits, twicReaderPolicy: true);
        Require(ids.UuidUrn.IsEmpty && ids.Matches(fascn, guid, 1000, twicReaderPolicy: true)
            && !ids.Matches(fascn, guid, 1000), "TWIC optional UUID");
        var auth = PivIdentifiers.ReadAuthentication(names, guid, limits, twicReaderPolicy: true);
        Require(auth.Fascn.SequenceEqual(fascn), "Authentication identifiers");
        RequireArgumentError(() => PivIdentifiers.ReadCard(names, CardProfile.TwicNexgen, limits));
    }

    private static void CheckPivCertificates(bool full)
    {
        byte[] slot = Convert.FromHexString("530F70053003020105710100720142FE00");
        byte[] twic = Convert.FromHexString("531E70191F8B08000000000002FF33606662640500D5F1431F05000000710101");
        byte[] expected = Convert.FromHexString("3003020105");
        const nuint maxBytes = NativeConstants.PivCertificateRecommendedBytes;
        nuint remaining = 100_000;
        byte[] output = new byte[5];
        if (!full)
        {
            RequireUnsupported(() => PivCertificate.Read(slot, PivCertificateProfile.Slot, maxBytes));
            RequireUnsupported(() => PivCertificate.Decode(twic, PivCertificateProfile.Twic, maxBytes,
                output, ref remaining));
            return;
        }

        var plain = PivCertificate.Read(slot, PivCertificateProfile.Slot, maxBytes);
        Require(plain.Compression == PivCertificateCompression.Plain && plain.Certificate.SequenceEqual(expected) &&
            plain.IntermediateCvc.IsEmpty && plain.Mscuid.SequenceEqual("B"u8) &&
            slot.AsSpan().Overlaps(plain.Mscuid), "Slot certificate fields.");
        Array.Fill(output, (byte)0xaa);
        var borrowed = PivCertificate.Decode(slot, PivCertificateProfile.Slot, maxBytes, output, ref remaining);
        Require(slot.AsSpan().Overlaps(borrowed.Certificate) && borrowed.Certificate.SequenceEqual(expected) &&
            borrowed.Mscuid.SequenceEqual(plain.Mscuid) && remaining == 100_000 &&
            output.AsSpan().IndexOfAnyExcept((byte)0xaa) < 0, "Plain decode changed storage or budget.");

        byte[] signer = Convert.FromHexString("5310700530030201057101007F210142FE00");
        var sm = PivCertificate.Read(signer, PivCertificateProfile.SmSigner, maxBytes);
        Require(sm.IntermediateCvc.SequenceEqual(Convert.FromHexString("7F210142")) && sm.Mscuid.IsEmpty &&
            signer.AsSpan().Overlaps(sm.IntermediateCvc), "SM intermediate CVC framing.");
        var raw = PivCertificate.Read(twic, PivCertificateProfile.Twic, maxBytes);
        Require(raw.Compression == PivCertificateCompression.Gzip && raw.Certificate.SequenceEqual(twic.AsSpan(4, 25)) &&
            raw.Mscuid.IsEmpty && raw.IntermediateCvc.IsEmpty, "TWIC compressed certificate.");
        var decoded = PivCertificate.Decode(twic, PivCertificateProfile.Twic, maxBytes, output, ref remaining);
        Require(decoded.Compression == PivCertificateCompression.Gzip && decoded.Certificate.SequenceEqual(expected) &&
            output.AsSpan().Overlaps(decoded.Certificate) && remaining < 100_000, "TWIC certificate decode.");

        RequireArgumentError(() => PivCertificate.Read(twic, PivCertificateProfile.Slot, maxBytes));
        RequireArgumentError(() => PivCertificate.Read(slot, PivCertificateProfile.Twic, maxBytes));
        RequireArgumentError(() => PivCertificate.Read(slot, PivCertificateProfile.Slot, 0));
        RequireArgumentError(() => PivCertificate.Read(slot.AsSpan(1), PivCertificateProfile.Slot, maxBytes));
        RequireArgumentError(() => PivCertificate.Read(signer, (PivCertificateProfile)9, maxBytes));
        RequireOverflow(() => PivCertificate.Read(twic, PivCertificateProfile.Twic, 24));
        RequireArgumentError(() => PivCertificate.Decode(twic, PivCertificateProfile.Twic, maxBytes,
            twic, ref remaining));
        byte[] small = [1, 2, 3, 4];
        RequireOverflow(() => PivCertificate.Decode(twic, PivCertificateProfile.Twic, maxBytes, small, ref remaining));
        Require(small.AsSpan().IndexOfAnyExcept((byte)0) < 0, "Partial certificate retained.");
        remaining = 0;
        RequireOverflow(() => PivCertificate.Decode(twic, PivCertificateProfile.Twic, maxBytes, output, ref remaining));
        Require(output.AsSpan().IndexOfAnyExcept((byte)0) < 0, "Exhausted decoder retained output.");
    }

    private static void CheckBiometrics(bool full)
    {
        byte[] bc = Convert.FromHexString(
            "030D0000002C0002001B02011418021D0C1E005A1418021D0C1E005A1418021D0C1E005A" +
            "00000880FE54455354000000000000000000000000000000000000000000000000000000" +
            "00000000000000000000000000000000464D520020323000002C00010002800101000100" +
            "00C500C5020002006401400A00145A5000000702640000007878");
        byte[] pivBytes = Convert.FromHexString(
            "464143003031300000000032000100000024000000000000000000010000000000000100" +
            "01A50258010200000000FFD8FFD9");
        byte[] twicBytes = Convert.FromHexString(
            "464143003031300000000032000100000024000000000000000000000000000000000000" +
            "01120258010200000000FFD8FFD9");
        if (!full)
        {
            RequireUnsupported(() => PivCbeff.Read(bc));
            RequireUnsupported(() => PivCbeffMetadata.Read(bc));
            RequireUnsupported(() => PivCbeffMetadata.IdentifyFormat(0, 0, 0, 0));
            RequireUnsupported(() => PivFingerprint.Read(bc.AsSpan(88, 44)));
            RequireUnsupported(() => PivFace.Read(pivBytes, PivObjectProfile.Piv));
            RequireUnsupported(() => PivFace.Read(twicBytes, PivObjectProfile.Twic));
            RequireUnsupported(() => default(PivFace).GetImage(0));
            return;
        }

        var block = PivCbeff.Read(bc);
        Require(block.SignedContent.SequenceEqual(bc.AsSpan(0, 132)) && block.Signature.SequenceEqual("xx"u8) &&
            block.Fascn.Length == 25 && block.Record.Length == 44 &&
            bc.AsSpan().Overlaps(block.Record, out int offset) && offset == 88, "CBEFF layout.");
        var metadata = PivCbeffMetadata.Read(bc);
        var expected = new DateTimeOffset(2024, 2, 29, 12, 30, 0, TimeSpan.Zero);
        Require(metadata.Creator.SequenceEqual("TEST"u8) && metadata.Created == expected &&
            metadata.ValidFrom == expected && metadata.ValidUntil == expected && !metadata.Encrypted &&
            metadata.Quality == -2 && metadata.IdentifyFormat() == PivCbeffFormat.FingerprintTemplate &&
            PivCbeffMetadata.IdentifyFormat(0, 0, 0, 0) == PivCbeffFormat.Unknown, "CBEFF metadata.");
        var print = PivFingerprint.Read(block.Record);
        Require(print.ProductOwner == 1 && print.ProductType == 2 && print.CaptureEquipment == 0x8001 &&
            print.Width == 256 && print.Height == 256 && print.ViewCount == 2, "Fingerprint header.");
        RequireArgumentError(() => PivCbeff.Read(bc.AsSpan(0, 133)));
        RequireArgumentError(() => PivCbeffMetadata.Read(bc.AsSpan(0, 133)));
        RequireArgumentError(() => PivFingerprint.Read(bc.AsSpan(88, 43)));

        var piv = PivFace.Read(pivBytes, PivObjectProfile.Piv);
        var twic = PivFace.Read(twicBytes, PivObjectProfile.Twic);
        var image = piv.GetImage(0);
        Require(piv.ImageCount == 1 && twic.ImageCount == 1 && twic.GetImage(0).Width == 274 &&
            image.Width == 421 && image.Height == 600 && image.ImageType == 1 && image.Encoding == 0 &&
            image.ColorSpace == 1 && image.SourceType == 2 && image.FeatureCount == 0 &&
            image.DeviceType == 0 && image.Quality == 0 && image.Image.Length == 4 &&
            pivBytes.AsSpan().Overlaps(image.Image, out int start) && start == 46, "Facial record fields.");
        RequireArgumentError(() => PivFace.Read(twicBytes, PivObjectProfile.Piv));
        RequireArgumentError(() => PivFace.Read(pivBytes, (PivObjectProfile)9));
        RequireArgumentError(() => PivFace.Read(pivBytes, PivObjectProfile.Piv).GetImage(1));
        RequireArgumentError(() => PivFace.Read(pivBytes, PivObjectProfile.Piv).GetImage(-1));
    }

    private static void CheckDiscovery(bool full)
    {
        byte[] piv = Convert.FromHexString("7E124F0BA0000003080000100001005F2F026020");
        byte[] twic = Convert.FromHexString("7E124F0BA0000003672000000101035F2F020000");
        if (!full)
        {
            RequireUnsupported(() => PivDiscovery.Read(piv, PivObjectProfile.Piv));
            RequireUnsupported(() => PivDiscovery.Read(twic, PivObjectProfile.Twic));
            return;
        }
        var first = PivDiscovery.Read(piv, PivObjectProfile.Piv);
        Require(first.Aid.SequenceEqual(piv.AsSpan(4, 11)) &&
            piv.AsSpan().Overlaps(first.Aid, out int offset) && offset == 4 &&
            first.Policy == (PivPinPolicy.PivPin | PivPinPolicy.GlobalPin) &&
            first.Preference == PivPinPreference.Global &&
            first.PreferredPin == PivPinReference.Global, "PIV Discovery layout.");
        var second = PivDiscovery.Read(twic, PivObjectProfile.Twic);
        Require(second.Aid.SequenceEqual(twic.AsSpan(4, 11)) &&
            second.Policy == 0 && second.Preference == PivPinPreference.None, "TWIC Discovery layout.");
        RequireArgumentError(() => PivDiscovery.Read(piv.AsSpan(0, 19), PivObjectProfile.Piv));
        RequireArgumentError(() => PivDiscovery.Read(twic, PivObjectProfile.Piv));
        RequireArgumentError(() => PivDiscovery.Read(piv, (PivObjectProfile)2));
        piv[^1] = 0x10;
        Require(PivDiscovery.Read(piv, PivObjectProfile.Piv).PreferredPin == PivPinReference.Piv,
            "PIV PIN preference.");
    }

    private static void CheckPrinted(bool full)
    {
        byte[] piv = Convert.FromHexString(
            "532901045445535402000409323032365345503130050131060F313233343536373839303132333435FE00");
        byte[] twic = Convert.FromHexString(
            "01045445535402000409313053455032303236050831323334353637380608373039393132333407000800");
        var end = new DateTimeOffset(2026, 9, 10, 23, 59, 59, TimeSpan.Zero);
        if (!full)
        {
            RequireUnsupported(() => PivPrinted.Read(piv, PivObjectProfile.Piv));
            RequireUnsupported(() => PivPrinted.Read(twic, PivObjectProfile.Twic, wrapped: false));
            RequireUnsupported(() => default(PivPrinted).CheckExpiration("20260910"u8, end));
            return;
        }
        var first = PivPrinted.Read(piv, PivObjectProfile.Piv);
        Require(first.Name.SequenceEqual("TEST"u8) && first.EmployeeAffiliation.IsEmpty &&
            piv.AsSpan().Overlaps(first.Name, out int offset) && offset == 4 &&
            first.ExpirationText.SequenceEqual("2026SEP10"u8) &&
            first.Expiration == new DateOnly(2026, 9, 10) && first.CardSerialNumber.SequenceEqual("1"u8) &&
            first.IssuerIdentification.SequenceEqual("123456789012345"u8) &&
            !first.HasOrganization1 && !first.HasOrganization2, "PIV printed fields.");
        var second = PivPrinted.Read(twic, PivObjectProfile.Twic, wrapped: false);
        Require(second.Name.SequenceEqual("TEST"u8) && second.EmployeeAffiliation.IsEmpty &&
            second.ExpirationText.SequenceEqual("10SEP2026"u8) && second.Expiration == first.Expiration &&
            second.CardSerialNumber.SequenceEqual("12345678"u8) &&
            second.IssuerIdentification.SequenceEqual("70991234"u8) &&
            second.HasOrganization1 && second.Organization1.IsEmpty &&
            second.HasOrganization2 && second.Organization2.IsEmpty, "TWIC printed fields.");
        Require(first.CheckExpiration("20260910"u8, end.ToOffset(TimeSpan.FromHours(4))) &&
            second.CheckExpiration("20260910"u8, end) &&
            !first.CheckExpiration("20260910"u8, end.AddSeconds(1)) &&
            !second.CheckExpiration("20260911"u8, end), "Printed expiration boundary.");
        RequireArgumentError(() => PivPrinted.Read(piv, PivObjectProfile.Piv, wrapped: false));
        RequireArgumentError(() => PivPrinted.Read(twic, PivObjectProfile.Piv, wrapped: false));
        RequireArgumentError(() => PivPrinted.Read(piv, (PivObjectProfile)2));
        RequireArgumentError(() => default(PivPrinted).CheckExpiration("00010101"u8, DateTimeOffset.MinValue));
        RequireOverflow(() => PivPrinted.Read(new byte[201], PivObjectProfile.Twic, wrapped: false));
        RequireArgumentError(() => PivPrinted.Read(piv, PivObjectProfile.Piv)
            .CheckExpiration("20260230"u8, end));
        RequireArgumentError(() => PivPrinted.Read(piv, PivObjectProfile.Piv)
            .CheckExpiration("20260910"u8, end.AddTicks(1)));
    }

    private static void CheckCatalogs(PivCatalog piv)
    {
        var legacy = new PivCatalog(PivApplication.Twic, CardProfile.TwicLegacy);
        var nexgen = new PivCatalog(PivApplication.Twic, CardProfile.TwicNexgen);
        var absent = new PivCatalog(PivApplication.Piv, CardProfile.TwicNexgen);
        RequireArgumentError(() => new PivCatalog((PivApplication)uint.MaxValue, CardProfile.Piv));
        RequireArgumentError(() => new PivCatalog(PivApplication.Piv, (CardProfile)uint.MaxValue));
        Require(piv.Application == PivApplication.Piv && piv.Profile == CardProfile.Piv, "PIV selection.");
        Require(absent.Count == 0 && absent.Find([0x5f, 0xc1, 2]) == null, "Unexpected catalog pair.");
        Require(piv.Count == 36 && legacy.Count == 5 && nexgen.Count == 12, "Catalog size.");
        foreach (var catalog in new[] { piv, legacy, nexgen })
        {
            int index = 0;
            foreach (var entry in catalog)
            {
                var found = catalog.Find(entry.Tag);
                Require(found != null && found.Container == entry.Container &&
                    found.Kind == entry.Kind && found.Tag.SequenceEqual(catalog[index++].Tag),
                    "Catalog lookup and iteration disagree.");
            }
            Require(index == catalog.Count && catalog.Find([0x5f, 0xc1, 2])?.Container == 0x3000,
                "Missing CHUID.");
            RequireArgumentError(() => _ = catalog[-1]);
            RequireArgumentError(() => _ = catalog[catalog.Count]);
        }
        var first = piv[0];
        Require(first.Tag.SequenceEqual(new byte[] { 0x5f, 0xc1, 7 }) && first.Kind == PivObjectKind.Ccc &&
            first.Contact == PivAccess.Always && first.Contactless == PivAccess.Vci &&
            first.Requirement == PivRequirement.Mandatory && first.Container == 0xdb00 &&
            first.MinimumCapacity == 170 && first.KeyReference == null && !first.IsSecret, "CCC metadata.");
        Require(piv.Find([0x5f, 0xc1, 5])?.KeyReference == 0x9a &&
            piv.Find([0x7e])?.Kind == PivObjectKind.Discovery &&
            piv.Find([0x7f, 0x61])?.Kind == PivObjectKind.BitGroup, "PIV references or tag lengths.");
        Require(legacy.Find([0xdf, 0xc0, 1]) == null &&
            nexgen.Find([0xdf, 0xc0, 1])?.Requirement == PivRequirement.Optional &&
            nexgen.Find([0xdf, 0xc1, 1]) is { IsSecret: true, Flags: NativeConstants.PivObjectSecret,
                Contactless: PivAccess.Never },
            "TWIC catalog metadata.");
    }

    private static void CheckCcc(byte[] contents)
    {
        var empty = PivCcc.Read(contents, wrapped: false);
        Require(empty.ContainerVersion == null && empty.GrammarVersion == null &&
            empty.Pkcs15 == null && empty.DataModel == 0x10 && empty.CardIdentifier.IsEmpty &&
            empty.CardUrl.IsEmpty && empty.AccessControlRules.IsEmpty, "Empty CCC fields.");
        byte[] filled = [0xf0, 21, ..new byte[21], 0xf1, 1, 0, 0xf2, 1, 1, 0xf3, 2, 65, 66,
            0xf4, 1, 2, 0xf5, 1, 0x10, 0xf6, 17, ..new byte[17], ..contents.AsSpan(15)];
        byte[] wrapped = [0x53, (byte)filled.Length, ..filled];
        var ccc = PivCcc.Read(wrapped);
        Require(ccc.ContainerVersion == 0 && ccc.GrammarVersion == 1 && ccc.Pkcs15 == 2 &&
            ccc.CardIdentifier.Length == 21 && ccc.CardUrl.SequenceEqual("AB"u8) &&
            ccc.AccessControlRules.Length == 17 && wrapped.AsSpan().Overlaps(ccc.CardIdentifier, out int offset)
            && offset == 4, "Populated CCC fields.");
        RequireArgumentError(() => PivCcc.Read(contents));
        RequireArgumentError(() => PivCcc.Read(wrapped.AsSpan(0, wrapped.Length - 1)));
    }

    private static void CheckKeyHistory(byte[] encoded)
    {
        var history = PivKeyHistory.Read(encoded);
        Require(history.OnCard == 2 && history.OffCard == 0 && history.Url.IsEmpty, "Key history counts.");
        RequireArgumentError(() => PivKeyHistory.Read(encoded, wrapped: false));
        encoded[7] = 1;
        RequireArgumentError(() => PivKeyHistory.Read(encoded));
        byte[] url = System.Text.Encoding.ASCII.GetBytes("http://example.test/" + new string('a', 64));
        byte[] contents = [..encoded.AsSpan(2, 6), 0xf3, (byte)url.Length, ..url, 0xfe, 0];
        var listed = PivKeyHistory.Read(contents, wrapped: false);
        Require(listed.OffCard == 1 && listed.Url.SequenceEqual(url) &&
            contents.AsSpan().Overlaps(listed.Url, out int offset) && offset == 8, "Off-card URL view.");
        contents[2] = 20;
        RequireArgumentError(() => PivKeyHistory.Read(contents, wrapped: false));
    }
}
