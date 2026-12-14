// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

internal enum DerOperation : uint
{
    Integer = 1,
    PositiveInteger = 2,
    IntegerContents = 3,
    UInt32 = 4,
    UInt32Contents = 5,
    BitString = 6,
    Oid = 7,
    OidContents = 8,
    Boolean = 9,
    Null = 10,
    Sequence = 11,
    Set = 12,
    AlgorithmIdentifier = 13,
    SubjectPublicKey = 14,
    PrivateKeyInfo = 15,
    RsaPublic = 16,
    RsaPrivate = 17,
    EcdsaSignature = 18,
    RsaPkcs8 = 19
}

/// <summary>Borrowed signed INTEGER contents.</summary>
public readonly ref struct DerInteger
{
    /// <summary>Big-endian two's complement retaining the required sign octet.</summary>
    public ReadOnlySpan<byte> TwosComplement { get; }
    /// <summary>True for negative values.</summary>
    public bool IsNegative { get; }

    internal DerInteger(ReadOnlySpan<byte> contents, bool negative)
    {
        TwosComplement = contents;
        IsNegative = negative;
    }
}

/// <summary>Borrowed BIT STRING payload and its trailing bit count.</summary>
public readonly ref struct DerBitString
{
    /// <summary>Bytes following the unused-bit count.</summary>
    public ReadOnlySpan<byte> Payload { get; }
    /// <summary>Number of unused low bits in the final byte, zero through seven.</summary>
    public int UnusedBits { get; }

    internal DerBitString(ReadOnlySpan<byte> payload, nuint unused)
    {
        Payload = payload;
        UnusedBits = checked((int)unused);
    }
}

/// <summary>Borrowed AlgorithmIdentifier. Apply the parameter rules for the selected OID separately.</summary>
public readonly ref struct DerAlgorithmIdentifier
{
    /// <summary>Object identifier contents.</summary>
    public ReadOnlySpan<byte> Oid { get; }
    /// <summary>Complete encoded parameters, or empty if absent.</summary>
    public ReadOnlySpan<byte> Parameters { get; }

    internal DerAlgorithmIdentifier(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row, int at)
    {
        Oid = ParsedFields.Field(input, row, at);
        Parameters = ParsedFields.Field(input, row, at + 2);
    }
}

/// <summary>Borrowed SubjectPublicKeyInfo fields.</summary>
public readonly ref struct DerSubjectPublicKey
{
    /// <summary>Public key algorithm and optional parameters.</summary>
    public DerAlgorithmIdentifier Algorithm { get; }
    /// <summary>Nonempty, byte-aligned BIT STRING payload.</summary>
    public ReadOnlySpan<byte> Key { get; }

    internal DerSubjectPublicKey(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Algorithm = new DerAlgorithmIdentifier(input, row, 1);
        Key = ParsedFields.Field(input, row, 5);
    }
}

/// <summary>Borrowed PKCS #8 PrivateKeyInfo or RFC 5958 OneAsymmetricKey fields.</summary>
public readonly ref struct DerPrivateKeyInfo
{
    /// <summary>Private key algorithm and optional parameters.</summary>
    public DerAlgorithmIdentifier Algorithm { get; }
    /// <summary>Secret privateKey OCTET STRING contents.</summary>
    public ReadOnlySpan<byte> Key { get; }
    /// <summary>True even when the encoded attribute set is empty.</summary>
    public bool HasAttributes { get; }
    /// <summary>IMPLICIT SET OF contents.</summary>
    public ReadOnlySpan<byte> Attributes { get; }
    /// <summary>True for a version-one structure carrying a public key.</summary>
    public bool HasPublicKey { get; }
    /// <summary>Public key BIT STRING if present.</summary>
    public DerBitString PublicKey { get; }

    internal DerPrivateKeyInfo(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Algorithm = new DerAlgorithmIdentifier(input, row, 1);
        Key = ParsedFields.Field(input, row, 5);
        HasAttributes = row[7] != nuint.MaxValue;
        Attributes = ParsedFields.Field(input, row, 7);
        HasPublicKey = row[9] != nuint.MaxValue;
        PublicKey = new DerBitString(ParsedFields.Field(input, row, 9), row[0]);
    }
}

/// <summary>Borrowed PKCS #1 public key components as unsigned big-endian magnitudes.</summary>
public readonly ref struct DerRsaPublicKey
{
    /// <summary>Modulus n.</summary>
    public ReadOnlySpan<byte> Modulus { get; }
    /// <summary>Public exponent e.</summary>
    public ReadOnlySpan<byte> Exponent { get; }

    internal DerRsaPublicKey(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Modulus = ParsedFields.Field(input, row, 1);
        Exponent = ParsedFields.Field(input, row, 3);
    }
}

/// <summary>Borrowed two-prime PKCS #1 private key components as unsigned big-endian magnitudes.</summary>
public readonly ref struct DerRsaPrivateKey
{
    /// <summary>Modulus n.</summary>
    public ReadOnlySpan<byte> Modulus { get; }
    /// <summary>Public exponent e.</summary>
    public ReadOnlySpan<byte> PublicExponent { get; }
    /// <summary>Private exponent d.</summary>
    public ReadOnlySpan<byte> PrivateExponent { get; }
    /// <summary>First prime factor p.</summary>
    public ReadOnlySpan<byte> Prime1 { get; }
    /// <summary>Second prime factor q.</summary>
    public ReadOnlySpan<byte> Prime2 { get; }
    /// <summary>First CRT exponent dP.</summary>
    public ReadOnlySpan<byte> Exponent1 { get; }
    /// <summary>Second CRT exponent dQ.</summary>
    public ReadOnlySpan<byte> Exponent2 { get; }
    /// <summary>CRT coefficient qInv.</summary>
    public ReadOnlySpan<byte> Coefficient { get; }

    /// <summary>True when PKCS #8 restricts the key to PSS signatures.</summary>
    public bool PssOnly { get; }

    internal DerRsaPrivateKey(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Modulus = ParsedFields.Field(input, row, 1);
        PublicExponent = ParsedFields.Field(input, row, 3);
        PrivateExponent = ParsedFields.Field(input, row, 5);
        Prime1 = ParsedFields.Field(input, row, 7);
        Prime2 = ParsedFields.Field(input, row, 9);
        Exponent1 = ParsedFields.Field(input, row, 11);
        Exponent2 = ParsedFields.Field(input, row, 13);
        Coefficient = ParsedFields.Field(input, row, 15);
        PssOnly = row[0] != 0;
    }
}

/// <summary>Borrowed ECDSA signature components as unsigned big-endian magnitudes.</summary>
public readonly ref struct DerEcdsaSignature
{
    /// <summary>First signature component.</summary>
    public ReadOnlySpan<byte> R { get; }
    /// <summary>Second signature component.</summary>
    public ReadOnlySpan<byte> S { get; }

    internal DerEcdsaSignature(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row, int at = 1)
    {
        R = ParsedFields.Field(input, row, at);
        S = ParsedFields.Field(input, row, at + 2);
    }
}

/// <summary>Read one complete DER encoding or explicitly supplied IMPLICIT contents.</summary>
/// <remarks>
/// Keep the input unchanged while using borrowed fields. Check schemas, key mathematics and
/// signatures separately. Clear secret input after the last use. Malformed values throw
/// ArgumentException, integers above UInt32.MaxValue throw OverflowException in the UInt32
/// readers, and unavailable operations or versions throw NotSupportedException.
/// </remarks>
public static class Der
{
    internal const int LayoutEntries = 17;

    [InlineArray(LayoutEntries)]
    private struct Layout
    {
        private nuint _first;
    }

    private static unsafe Layout Read(DerOperation operation, ReadOnlySpan<byte> input)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> fields = layout;
        int status;
        fixed (byte* data = input)
        fixed (nuint* row = fields)
            status = NativeCrypto.TC_FFI_der_read((uint)operation,
                new NativeBytes(data, input.Length), row, LayoutEntries);
        FfiStatus.CheckEncoding(status, "DER");
        return layout;
    }

    private static ReadOnlySpan<byte> Contents(DerOperation operation, ReadOnlySpan<byte> input)
    {
        var row = Read(operation, input);
        return ParsedFields.Field(input, row, 1);
    }

    /// <summary>Read signed INTEGER contents, including any required sign octet.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Signed contents with any leading sign octet.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static DerInteger ReadInteger(ReadOnlySpan<byte> encoded)
    {
        var row = Read(DerOperation.Integer, encoded);
        return new DerInteger(ParsedFields.Field(encoded, row, 1), row[0] != 0);
    }

    /// <summary>Read a strictly positive INTEGER magnitude without its sign octet.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Unsigned magnitude borrowed from the INTEGER.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static ReadOnlySpan<byte> ReadPositiveInteger(ReadOnlySpan<byte> encoded) =>
        Contents(DerOperation.PositiveInteger, encoded);

    /// <summary>Check IMPLICIT INTEGER contents without a tag or length.</summary>
    /// <param name="contents">Value octets only, excluding the implicit tag and length.</param>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static void ValidateIntegerContents(ReadOnlySpan<byte> contents) =>
        Read(DerOperation.IntegerContents, contents);

    /// <summary>Read a nonnegative INTEGER fitting in 32 bits.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Integer value in the range of UInt32.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    /// <exception cref="OverflowException">The integer exceeds UInt32.MaxValue.</exception>
    public static uint ReadUInt32(ReadOnlySpan<byte> encoded) =>
        checked((uint)Read(DerOperation.UInt32, encoded)[0]);

    /// <summary>Read an IMPLICIT nonnegative INTEGER without a tag or length.</summary>
    /// <param name="contents">Value octets only, excluding the implicit tag and length.</param>
    /// <returns>Unsigned value of the supplied INTEGER contents.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    /// <exception cref="OverflowException">The integer exceeds UInt32.MaxValue.</exception>
    public static uint ReadUInt32Contents(ReadOnlySpan<byte> contents) =>
        checked((uint)Read(DerOperation.UInt32Contents, contents)[0]);

    /// <summary>Read a BIT STRING with zero padding in the unused bits.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Borrowed data and the number of unused bits in the final byte.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static DerBitString ReadBitString(ReadOnlySpan<byte> encoded)
    {
        var row = Read(DerOperation.BitString, encoded);
        return new DerBitString(ParsedFields.Field(encoded, row, 1), row[0]);
    }

    /// <summary>Borrow the encoded OBJECT IDENTIFIER contents.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>OID contents borrowed from the input.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static ReadOnlySpan<byte> ReadOid(ReadOnlySpan<byte> encoded) =>
        Contents(DerOperation.Oid, encoded);

    /// <summary>Check IMPLICIT OBJECT IDENTIFIER contents without a tag or length.</summary>
    /// <param name="contents">Value octets only, excluding the implicit tag and length.</param>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static void ValidateOidContents(ReadOnlySpan<byte> contents) =>
        Read(DerOperation.OidContents, contents);

    /// <summary>Decode a canonical DER BOOLEAN.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>True for FF or false for 00.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static bool ReadBoolean(ReadOnlySpan<byte> encoded) =>
        Read(DerOperation.Boolean, encoded)[0] != 0;

    /// <summary>Require exactly one empty NULL.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static void ValidateNull(ReadOnlySpan<byte> encoded) => Read(DerOperation.Null, encoded);

    /// <summary>Borrow SEQUENCE contents. Validate members separately.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Borrowed encoding of the sequence members.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static ReadOnlySpan<byte> ReadSequence(ReadOnlySpan<byte> encoded) =>
        Contents(DerOperation.Sequence, encoded);

    /// <summary>Borrow SET contents. Validate members and ordering separately.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Borrowed encoding of the set members.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static ReadOnlySpan<byte> ReadSet(ReadOnlySpan<byte> encoded) =>
        Contents(DerOperation.Set, encoded);

    /// <summary>Read an AlgorithmIdentifier and preserve encoded parameters.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>OID and parameters, retaining the distinction between absent and explicit NULL.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static DerAlgorithmIdentifier ReadAlgorithmIdentifier(ReadOnlySpan<byte> encoded)
    {
        var row = Read(DerOperation.AlgorithmIdentifier, encoded);
        return new DerAlgorithmIdentifier(encoded, row, 1);
    }

    /// <summary>Read a SubjectPublicKeyInfo structure.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Algorithm and key bits borrowed from the input.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static DerSubjectPublicKey ReadSubjectPublicKey(ReadOnlySpan<byte> encoded)
    {
        var row = Read(DerOperation.SubjectPublicKey, encoded);
        return new DerSubjectPublicKey(encoded, row);
    }

    /// <summary>Read a PKCS #8 PrivateKeyInfo or RFC 5958 OneAsymmetricKey structure.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Algorithm and private key data borrowed from the input.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static DerPrivateKeyInfo ReadPrivateKeyInfo(ReadOnlySpan<byte> encoded)
    {
        var row = Read(DerOperation.PrivateKeyInfo, encoded);
        return new DerPrivateKeyInfo(encoded, row);
    }

    /// <summary>Read a PKCS #1 RSAPublicKey structure.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Borrowed RSA modulus and public exponent.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static DerRsaPublicKey ReadRsaPublic(ReadOnlySpan<byte> encoded)
    {
        var row = Read(DerOperation.RsaPublic, encoded);
        return new DerRsaPublicKey(encoded, row);
    }

    /// <summary>Read a two-prime PKCS #1 RSAPrivateKey structure.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Borrowed RSA and CRT components before mathematical validation.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static DerRsaPrivateKey ReadRsaPrivate(ReadOnlySpan<byte> encoded)
    {
        var row = Read(DerOperation.RsaPrivate, encoded);
        return new DerRsaPrivateKey(encoded, row);
    }

    /// <summary>Borrow the PKCS #8 RSA components and identify PSS-only keys.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Borrowed RSA key components and their signature restrictions.</returns>
    /// <exception cref="ArgumentException">
    /// The encoding is incomplete, malformed or outside the expected DER type.
    /// </exception>
    public static DerRsaPrivateKey ReadRsaPkcs8(ReadOnlySpan<byte> encoded)
    {
        var row = Read(DerOperation.RsaPkcs8, encoded);
        return new DerRsaPrivateKey(encoded, row);
    }

    /// <summary>Check PKCS #8 restrictions. Supply the MGF hash and salt length for PSS.</summary>
    /// <param name="encoded">DER PKCS #8 RSA key with any algorithm restrictions.</param>
    /// <param name="hash">Message hash requested by the signature scheme.</param>
    /// <param name="mgfHash">MGF1 hash for PSS. Null selects PKCS #1 v1.5.</param>
    /// <param name="saltLength">PSS salt size in bytes.</param>
    public static unsafe void CheckRsaSignatureScheme(ReadOnlySpan<byte> encoded,
        DigestAlgorithm hash, DigestAlgorithm? mgfHash = null, uint saltLength = 0)
    {
        NativeAbi.CheckAbi();
        fixed (byte* data = encoded)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_rsa_pkcs8_check(
                new NativeBytes(data, encoded.Length), mgfHash.HasValue ? Rsa.Pss : Rsa.V15,
                hash, mgfHash.GetValueOrDefault(), saltLength), "RSA signature scheme");
    }

    /// <summary>Read ECDSA-Sig-Value. Check the group order and verify separately.</summary>
    /// <param name="encoded">One complete DER value, including its tag and length.</param>
    /// <returns>Unsigned r and s magnitudes borrowed from the signature.</returns>
    public static DerEcdsaSignature ReadEcdsaSignature(ReadOnlySpan<byte> encoded)
    {
        var row = Read(DerOperation.EcdsaSignature, encoded);
        return new DerEcdsaSignature(encoded, row);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_pkcs8_check(NativeBytes encoded, uint scheme,
        DigestAlgorithm hash, DigestAlgorithm mgfHash, uint saltLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_der_read(uint operation, NativeBytes encoded,
        nuint* layout, nuint capacity);
}
