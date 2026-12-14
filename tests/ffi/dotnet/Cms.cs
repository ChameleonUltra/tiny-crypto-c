// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckCms(bool full)
    {
        var limits = new ParseLimits(256, 256, 64, 16, 100000);
        byte[] data = Convert.FromHexString(
            "307306092a864886f70d010702a0663064020103310d300b0609608648016503040201" +
            "301206092a864886f70d010701a0050403616263313c" +
            "301c020103800101300b0609608648016503040201300406022a03040101" +
            "301c020103800102300b0609608648016503040201300406022a03040102");
        if (!full)
        {
            RequireUnsupported(() => CmsSignedData.Read(data, limits));
            RequireUnsupported(() => CmsSignerInfo.Read(data, limits));
            RequireUnsupported(() => CmsSigners.Read(data, limits, 2));
            RequireUnsupported(() => default(CmsSignedData).CheckDigestAlgorithm(default, limits));
            RequireUnsupported(() => CmsContent.ComputeDigest(data, DigestAlgorithm.Sha256, limits, new byte[32]));
            RequireUnsupported(() => CmsSignedAttributes.Read(data, limits, CmsAttributeEncoding.Der,
                CmsAttributeOids.Cms, CmsOtherAttributes.Reject));
            RequireUnsupported(() => default(CmsSignedAttributes).CheckContentDigest(
                data, DigestAlgorithm.Sha256, data, limits.Work));
            return;
        }
        var envelope = CmsSignedData.Read(data, limits);
        Require(envelope.Version == 3 && envelope.HasContent, "CMS version and content");
        Require(envelope.Content.SequenceEqual(data.AsSpan(50, 5)), "Original OCTET STRING");
        var members = CmsSigners.Read(envelope.Signers, limits, 2, TlvProfile.Ber);
        Require(members.Count == 2, "Two CMS signers");
        int count = 0;
        foreach (var member in members)
        {
            var direct = CmsSignerInfo.Read(member.Encoded, limits);
            Require(envelope.CheckDigestAlgorithm(member.DigestAlgorithm, limits) == DigestAlgorithm.Sha256,
                "CMS digest algorithm membership");
            Require(direct.Signature.SequenceEqual(member.Signature), "Direct signer");
            Require(member.SubjectKeyId[2] == ++count, "CMS signer order");
        }
        Require(count == 2, "Signer iteration");
        byte[] different = (byte[])data.Clone();
        different[34] = 2; // The SET lists SHA-384 while the signers still use SHA-256.
        var differentSet = CmsSignedData.Read(different, limits);
        try
        {
            differentSet.CheckDigestAlgorithm(members[0].DigestAlgorithm, limits);
            throw new InvalidOperationException("Accepted signer digest outside the CMS algorithm set.");
        }
        catch (ArgumentException) { }
        RequireArgumentError(() => CmsSignedData.Read(data.AsSpan(2), limits));
        try
        {
            CmsSigners.Read(data.AsSpan(55), limits, 1);
            throw new Exception("Missing CMS signer limit");
        }
        catch (OverflowException) { }
        CheckCmsContent(envelope, limits);
    }

    private static void CheckCmsContent(CmsSignedData envelope, ParseLimits limits)
    {
        const DigestAlgorithm sha = DigestAlgorithm.Sha256;
        const string hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        const string type = "301806092a864886f70d010903310b06092a864886f70d010701";
        const string time = "301c06092a864886f70d010905310f170d3235303130323033303430355a";
        const string digest = "302f06092a864886f70d01090431220420" + hash;
        const CmsAttributeEncoding der = CmsAttributeEncoding.Der;
        const CmsAttributeOids cms = CmsAttributeOids.Cms;
        const CmsOtherAttributes reject = CmsOtherAttributes.Reject;
        byte[] encoded = Convert.FromHexString("a069" + type + time + digest);
        var attributes = CmsSignedAttributes.Read(encoded, limits, der, cms, reject);
        Require(attributes.SigningTime == new DateTimeOffset(2025, 1, 2, 3, 4, 5, TimeSpan.Zero),
            "CMS claimed signing time");
        Require(attributes.ContentType.SequenceEqual(envelope.ContentType) &&
            attributes.MessageDigest.SequenceEqual(Convert.FromHexString(hash)), "CMS attributes");
        Require(attributes.SignatureInputTag == 0x31 && attributes.SignatureInputSuffix.Overlaps(
            encoded.AsSpan(1), out int offset) && offset == 0, "CMS borrowed signature input");

        byte[] output = new byte[CmsContent.MaxDigest];
        output.AsSpan().Fill(0xa5);
        byte[] chunks = Convert.FromHexString("2480040161040262630000");
        foreach (var octets in new[] { envelope.Content.ToArray(), chunks })
        {
            int length = CmsContent.ComputeDigest(octets, sha, limits, output);
            Require(length == 32 && output[32] == 0xa5 &&
                output.AsSpan(0, length).SequenceEqual(Convert.FromHexString(hash)), "CMS value digest");
        }
        Require(attributes.CheckContentDigest(envelope.ContentType, sha, output.AsSpan(0, 32), limits.Work),
            "CMS digest binding");
        try
        {
            attributes.CheckContentDigest(envelope.ContentType, sha, output.AsSpan(0, 32), 0);
            throw new InvalidOperationException("Accepted zero CMS digest comparison budget.");
        }
        catch (OverflowException) { }
        Require(!attributes.CheckContentDigest("wrong"u8, sha, output.AsSpan(0, 32), limits.Work),
            "CMS content type mismatch");
        output[0] ^= 1;
        Require(!attributes.CheckContentDigest(envelope.ContentType, sha, output.AsSpan(0, 32), limits.Work),
            "CMS digest mismatch");
        RequireArgumentError(() => CmsSignedAttributes.Read(encoded, limits, der, cms, reject)
            .CheckContentDigest("x"u8, sha, output.AsSpan(0, 31), limits.Work));
        RequireArgumentError(() => CmsContent.ComputeDigest("abc"u8, sha, limits, output));
        try
        {
            CmsContent.ComputeDigest(chunks, sha, limits, output.AsSpan(0, 31));
            throw new InvalidOperationException("Accepted short CMS digest output.");
        }
        catch (OverflowException) { }
        Require(output[0] == (0xba ^ 1), "CMS short output preserved");
        byte[] shared = new byte[CmsContent.MaxDigest];
        chunks.CopyTo(shared, 0);
        RequireArgumentError(() => CmsContent.ComputeDigest(shared.AsSpan(0, chunks.Length), sha, limits, shared));
        Require(shared.AsSpan(0, chunks.Length).SequenceEqual(chunks), "CMS overlap preserves input");

        // The BER opt-in must retain both the original length octets and member order.
        byte[] unsorted = Convert.FromHexString("a0814b" + digest + type);
        RequireArgumentError(() => CmsSignedAttributes.Read(unsorted, limits, der, cms, reject));
        var ber = CmsSignedAttributes.Read(unsorted, limits, CmsAttributeEncoding.BerDefiniteOrder,
            cms, CmsOtherAttributes.SkipListed);
        Require(ber.SignatureInputSuffix.SequenceEqual(unsorted.AsSpan(1)) &&
            ber.SigningTime is null, "CMS BER input preserved");
        byte[] unknown = Convert.FromHexString("a056300906022a0331030401cc" + type + digest);
        RequireUnsupported(() => CmsSignedAttributes.Read(unknown, limits, der, cms, reject));
        var skipped = CmsSignedAttributes.Read(unknown, limits, der, cms, CmsOtherAttributes.SkipAll);
        Require(skipped.SignatureInputSuffix.SequenceEqual(unknown.AsSpan(1)), "CMS skipped attribute retained");

        const string twicOid = "2b0601040181e3520606";
        byte[] twic = Convert.FromHexString("a076" + type + "3029060a" + twicOid +
            "311b0419" + new string('1', 50) + digest);
        RequireUnsupported(() => CmsSignedAttributes.Read(twic, limits, der, CmsAttributeOids.Piv, reject));
        var card = CmsSignedAttributes.Read(twic, limits, der, CmsAttributeOids.PivTwic, reject);
        Require(card.FascnOid.SequenceEqual(Convert.FromHexString(twicOid)) &&
            card.FascnOctets.Length == 27 && card.FascnOctets[0] == 4, "CMS original TWIC OID and octets");
    }
}
