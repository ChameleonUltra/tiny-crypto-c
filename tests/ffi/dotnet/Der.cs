// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Program
{
    private static void CheckDer(bool full)
    {
        if (!full)
        {
            RequireUnsupported(() => Der.ReadInteger([]));
            RequireUnsupported(() => Der.ReadPositiveInteger([]));
            RequireUnsupported(() => Der.ValidateIntegerContents([]));
            RequireUnsupported(() => Der.ReadUInt32([]));
            RequireUnsupported(() => Der.ReadUInt32Contents([]));
            RequireUnsupported(() => Der.ReadBitString([]));
            RequireUnsupported(() => Der.ReadOid([]));
            RequireUnsupported(() => Der.ValidateOidContents([]));
            RequireUnsupported(() => Der.ReadBoolean([]));
            RequireUnsupported(() => Der.ValidateNull([]));
            RequireUnsupported(() => Der.ReadSequence([]));
            RequireUnsupported(() => Der.ReadSet([]));
            RequireUnsupported(() => Der.ReadAlgorithmIdentifier([]));
            RequireUnsupported(() => Der.ReadSubjectPublicKey([]));
            RequireUnsupported(() => Der.ReadPrivateKeyInfo([]));
            RequireUnsupported(() => Der.ReadRsaPublic([]));
            RequireUnsupported(() => Der.ReadRsaPrivate([]));
            RequireUnsupported(() => Der.ReadEcdsaSignature([]));
            return;
        }

        byte[] padded = [2, 2, 0, 0x80];
        var integer = Der.ReadInteger(padded);
        Require(!integer.IsNegative && integer.TwosComplement.SequenceEqual(padded.AsSpan(2)),
            "DER integer preserves required sign octet");
        Require(Der.ReadInteger([2, 1, 0x80]).IsNegative, "DER negative integer");
        Require(Der.ReadPositiveInteger(padded).Overlaps(padded.AsSpan(3), out int start) &&
                start == 0, "DER magnitude borrows input without sign octet");
        RequireArgumentError(() => Der.ReadPositiveInteger([2, 1, 0]));
        Der.ValidateIntegerContents(padded.AsSpan(2));
        RequireArgumentError(() => Der.ValidateIntegerContents([0, 1]));
        Require(Der.ReadUInt32([2, 5, 0, 255, 255, 255, 255]) == uint.MaxValue, "DER full uint32");
        Require(Der.ReadUInt32Contents(padded.AsSpan(2)) == 128, "DER implicit uint32");
        try
        {
            Der.ReadUInt32Contents([1, 0, 0, 0, 0]);
            throw new InvalidOperationException("Accepted out-of-range uint32.");
        }
        catch (OverflowException) { }

        var bits = Der.ReadBitString([3, 2, 3, 0xf8]);
        Require(bits.UnusedBits == 3 && bits.Payload[0] == 0xf8, "DER bit string");
        RequireArgumentError(() => Der.ReadBitString([3, 2, 3, 0xf9]));
        var oid = Der.ReadOid([6, 2, 42, 3]);
        Require(oid.SequenceEqual("\x2a\x03"u8), "DER OID contents");
        Der.ValidateOidContents(oid);
        RequireArgumentError(() => Der.ValidateOidContents([42, 0x80]));
        Require(Der.ReadBoolean([1, 1, 255]) && !Der.ReadBoolean([1, 1, 0]), "DER boolean");
        RequireArgumentError(() => Der.ReadBoolean([1, 1, 1]));
        Der.ValidateNull([5, 0]);
        RequireArgumentError(() => Der.ValidateNull([5, 0, 0]));
        Require(Der.ReadSequence([48, 2, 5, 0]).SequenceEqual("\x05\x00"u8), "DER sequence");
        Require(Der.ReadSet([49, 0]).IsEmpty, "DER empty set");
        CheckDerStructures();
    }

    private static void CheckDerStructures()
    {
        const string algorithm = "300606022a030500";
        var id = Der.ReadAlgorithmIdentifier(Convert.FromHexString(algorithm));
        Require(id.Oid.SequenceEqual("\x2a\x03"u8) && id.Parameters.SequenceEqual("\x05\x00"u8),
            "DER AlgorithmIdentifier with explicit NULL");
        Require(Der.ReadAlgorithmIdentifier([48, 4, 6, 2, 42, 3]).Parameters.IsEmpty,
            "DER absent parameters");
        var spki = Der.ReadSubjectPublicKey(Convert.FromHexString("300c" + algorithm + "0302007f"));
        Require(spki.Algorithm.Oid.SequenceEqual(id.Oid) && spki.Key.SequenceEqual("\x7f"u8),
            "DER SubjectPublicKeyInfo");
        var basic = Der.ReadPrivateKeyInfo(Convert.FromHexString("300e020100" + algorithm + "040101"));
        Require(!basic.HasAttributes && !basic.HasPublicKey && basic.Key[0] == 1, "DER PrivateKeyInfo");
        byte[] encoded = Convert.FromHexString("3014020101" + algorithm + "040101a000810203f8");
        var info = Der.ReadPrivateKeyInfo(encoded);
        Require(info.Algorithm.Parameters.SequenceEqual(id.Parameters) && info.Key.Overlaps(encoded) &&
                info.HasAttributes && info.Attributes.IsEmpty && info.HasPublicKey &&
                info.PublicKey.UnusedBits == 3 && info.PublicKey.Payload[0] == 0xf8,
            "DER OneAsymmetricKey with present empty attributes");
        RequireUnsupported(() => Der.ReadPrivateKeyInfo(
            Convert.FromHexString("300e020102" + algorithm + "040101")));

        byte[] pair = Convert.FromHexString("300702020080020103");
        var key = Der.ReadRsaPublic(pair);
        var signature = Der.ReadEcdsaSignature(pair);
        Require(key.Modulus.SequenceEqual(pair.AsSpan(5, 1)) && key.Exponent[0] == 3 &&
                signature.R.SequenceEqual(key.Modulus) && signature.S.SequenceEqual(key.Exponent),
            "DER RSA and ECDSA positive pairs");
        byte[] components = Convert.FromHexString(
            "301b020100020101020102020103020104020105020106020107020108");
        byte[] wrapped = [.. Convert.FromHexString("3031020100300d06092a864886f70d0101010500041d"), .. components];
        Require(Der.ReadRsaPkcs8(wrapped).Coefficient.Overlaps(wrapped), "PKCS #8 borrowing");
        Der.CheckRsaSignatureScheme(wrapped, DigestAlgorithm.Sha256);
        var rsa = Der.ReadRsaPrivate(components);
        Require(rsa.Modulus[0] == 1 && rsa.PublicExponent[0] == 2 && rsa.PrivateExponent[0] == 3 &&
                rsa.Prime1[0] == 4 && rsa.Prime2[0] == 5 && rsa.Exponent1[0] == 6 &&
                rsa.Exponent2[0] == 7 && rsa.Coefficient[0] == 8 && rsa.Coefficient.Overlaps(components),
            "DER PKCS #1 component order and borrowing");
    }
}
