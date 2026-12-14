// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckScp11Certificates()
    {
        var options = Scp11Implementation.Parse([0xfb, 7]);
        Require((byte)options.Variants == 7 && (byte)options.Capabilities == 46 && options.Mode == 16,
                "Incorrect SCP11 protocol option.");
        var x509 = Scp11CertificateStore.Parse(Convert.FromHexString("bf2106300100300101"), 2);
        var chain = x509.Chain();
        Require(x509.Format == Scp11CertificateFormat.X509 && chain.Length == 2 &&
                chain[0].Span.SequenceEqual(x509.Intermediates.Span) &&
                chain[1].Span.SequenceEqual(x509.Leaf.Span), "Incorrect BF21 order.");
        byte[] oid = Convert.FromHexString("2a864886fc6b64000a020002");
        var extension = Scp11CertificateExtension.Parse(oid, true, [4, 1, 3]);
        Require(extension.SubjectId.Length == 1 && extension.SubjectId[0] == 3,
                "Incorrect SCP11 subject extension.");
        oid[^1] = 1;
        Scp11CertificateExtension.Parse(oid, true, Convert.FromHexString("0409e3079005a000000151"))
            .Authorizations.CheckAid(Scp11AidRule.Application, Convert.FromHexString("a000000151"));
        string[] fixture = File.ReadAllLines(Path.Combine(ValidationVectors, "..", "ffi", "scp11-gp.hex"));
        byte[] encoded = Convert.FromHexString(fixture[0]);
        byte[] issuer = Convert.FromHexString(fixture[1]);
        var certificate = Scp11GpCertificate.Parse(encoded);
        Require(certificate.Usage == Scp11GpUsage.KeyAgreement && certificate.EffectiveDate.IsEmpty &&
                certificate.SignedData.SequenceEqual(encoded.AsSpan()[4..^67]), "Wrong GP fields.");
        uint work = uint.MaxValue;
        certificate.VerifySignature(Scp11Curve.P256, DigestAlgorithm.Sha256, issuer, ref work);
        Require(work < uint.MaxValue, "SCP11 signature check consumed no work.");
        byte[] encodedStore = [0xbf, 0x21, 0x81, 0xa5, .. encoded];
        var store = Scp11CertificateStore.Parse(encodedStore, 1);
        var peer = store.AuthorizeGp(Scp11Curve.P256, [2], issuer, [3], 20311231, ref work);
        Require(peer.Subject[0] == 3 && peer.PublicKey.SequenceEqual(issuer), "Wrong GP leaf.");
        try
        {
            store.AuthorizeGp(Scp11Curve.P256, [2], issuer, [3], 20320101, ref work);
            throw new InvalidOperationException("Accepted expired SCP11 leaf.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid) { }
    }

    private static void CheckScp11Transcript(ReadOnlySpan<byte> command, byte[] point, byte[] secret)
    {
        CheckScp11Certificates();
        var value = Convert.FromHexString("e30c9005a000000151c503800000ef0b820201008b0200de8c0153");
        var rules = Scp11Authorizations.Parse(value);
        rules.CheckAid(Scp11AidRule.Application, Convert.FromHexString("a00000015142"));
        rules.CheckPrivileges([0x80, 0, 0]);
        rules.CheckMemory(Scp11MemoryKind.Volatile, 256);
        rules.CheckMemory(Scp11MemoryKind.Nonvolatile, null);
        rules.CheckStoreData(Scp11StoreDataFormat.Tlv, [0x53, 0]);
        try
        {
            rules.CheckMemory(Scp11MemoryKind.Volatile, null);
            throw new InvalidOperationException("Accepted a missing memory grant.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid) { }
        try
        {
            Scp11Authorizations.Parse(value.AsSpan(0, value.Length - 1));
            throw new InvalidOperationException("Accepted truncated BF20.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid) { }
        const Scp11Curve curve = Scp11Curve.P256;
        var transcript = new Scp11Transcript(curve, 0x11, command);
        byte[] info = transcript.SharedInfo();
        Require(info.AsSpan().SequenceEqual(new byte[] { 0x3c, 0x88, 16 }), "Wrong SCP11 SharedInfo.");
        byte[] material = new byte[80];
        uint work = uint.MaxValue;
        Scp11Session.DeriveKeys(curve, Scp11Variant.C, ScpRole.Host, secret, secret,
            point, default, info, material, ref work);
        Require(work < uint.MaxValue, "SCP11 derivation consumed no work.");
        byte[] proof = new byte[16];
        transcript.ComputeReceipt(material.AsSpan(0, 16), point, proof);
        using var sender = Scp11Session.BeginMessaging(curve, 0x11, command, ScpRole.Host, material, proof);
        using var peer = Scp11Session.BeginMessaging(curve, 0x11, command, ScpRole.Card, material, proof,
            (_, body) => body.SequenceEqual("query"u8));
        Array.Clear(material);
        var header = new ApduCommandHeader(0x80, 0xca, 1, 2);
        byte[] wire = new byte[48], body = new byte[48];
        int length = sender.ProtectCommand(ref header, "query"u8, wire);
        int plain = peer.UnprotectCommand(ref header, wire.AsSpan(0, length), body);
        Require(body.AsSpan(0, plain).SequenceEqual("query"u8), "SCP11 detached messaging failed.");
        Span<byte> key = stackalloc byte[16];
        Scp11Transcript.DeriveX963Sha256(secret, info, key);
        Span<byte> receipt = stackalloc byte[16];
        transcript.ComputeReceipt(key, point, receipt);
        byte[] output = new byte[Scp11Transcript.ResponseSize(curve)];
        Require(Scp11Transcript.EncodeResponse(curve, point, receipt, output) == output.Length,
                "Wrong SCP11 encoded length.");
        var parsed = Scp11Transcript.ParseResponse(curve, output);
        Require(parsed.SdPublic.SequenceEqual(point) && parsed.Receipt.SequenceEqual(receipt),
                "SCP11 response fields differ.");
        Require(transcript.VerifyReceipt(key, output), "Valid SCP11 receipt rejected.");
        output[^1] ^= 1;
        Require(!transcript.VerifyReceipt(key, output), "Mutated SCP11 receipt accepted.");
        key.Clear();
        try
        {
            Scp11Transcript.EncodeResponse(curve, point, receipt, output.AsSpan(1));
            throw new InvalidOperationException("Short SCP11 output accepted.");
        }
        catch (Scp11Exception error) when (error.Status == Limit) { }
        try
        {
            Scp11Transcript.ParseResponse(curve, output.AsSpan(1));
            throw new InvalidOperationException("Malformed response accepted.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid) { }
    }
}
