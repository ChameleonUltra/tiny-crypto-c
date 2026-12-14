// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>EAC public key algorithm.</summary>
public enum EacAlgorithm : uint
{
    /// <summary>RSA PKCS #1 v1.5 signature.</summary>
    RsaV15 = NativeConstants.EacRsaV15,
    /// <summary>RSA-PSS signature.</summary>
    RsaPss = NativeConstants.EacRsaPss,
    /// <summary>Elliptic curve signature.</summary>
    Ecdsa = NativeConstants.EacEcdsa,
    /// <summary>Elliptic curve key agreement.</summary>
    Ecdh = NativeConstants.EacEcdh
}

/// <summary>Role declared by the authorization template.</summary>
public enum EacRole : uint
{
    /// <summary>Terminal.</summary>
    Terminal = NativeConstants.EacTerminal,
    /// <summary>Foreign document verifier.</summary>
    DvForeign = NativeConstants.EacDvForeign,
    /// <summary>Domestic document verifier.</summary>
    DvDomestic = NativeConstants.EacDvDomestic,
    /// <summary>Country verifying certification authority.</summary>
    Cvca = NativeConstants.EacCvca
}

/// <summary>Terminal type in the authorization template.</summary>
public enum EacTerminalType : uint
{
    /// <summary>Inspection system.</summary>
    Is = NativeConstants.EacIs,
    /// <summary>Authentication terminal.</summary>
    At = NativeConstants.EacAt,
    /// <summary>Signature terminal.</summary>
    St = NativeConstants.EacSt
}

/// <summary>Borrowed EAC public key fields. Absent parameters have empty spans.</summary>
public readonly unsafe ref struct EacCvcPublicKey
{
    [InlineArray(HostConstants.EacCvcKeyEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Public key algorithm identifier contents.</summary>
    public ReadOnlySpan<byte> Oid { get; }
    /// <summary>Unsigned RSA modulus.</summary>
    public ReadOnlySpan<byte> Modulus { get; }
    /// <summary>Unsigned RSA public exponent.</summary>
    public ReadOnlySpan<byte> Exponent { get; }
    /// <summary>EC field prime p.</summary>
    public ReadOnlySpan<byte> Prime { get; }
    /// <summary>Curve coefficient a.</summary>
    public ReadOnlySpan<byte> A { get; }
    /// <summary>Curve coefficient b.</summary>
    public ReadOnlySpan<byte> B { get; }
    /// <summary>Encoded base point.</summary>
    public ReadOnlySpan<byte> Generator { get; }
    /// <summary>Order of the base point.</summary>
    public ReadOnlySpan<byte> Order { get; }
    /// <summary>Encoded public point.</summary>
    public ReadOnlySpan<byte> Point { get; }
    /// <summary>Curve cofactor.</summary>
    public ReadOnlySpan<byte> Cofactor { get; }
    /// <summary>Algorithm selected by the key identifier.</summary>
    public EacAlgorithm Algorithm { get; }
    /// <summary>Digest size in bits for signature keys.</summary>
    public int HashBits { get; }
    /// <summary>Whether the EC key includes explicit domain parameters.</summary>
    public bool HasDomain { get; }

    internal EacCvcPublicKey(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Oid = ParsedFields.Field(input, row, 0);
        Modulus = ParsedFields.Field(input, row, 2);
        Exponent = ParsedFields.Field(input, row, 4);
        Prime = ParsedFields.Field(input, row, 6);
        A = ParsedFields.Field(input, row, 8);
        B = ParsedFields.Field(input, row, 10);
        Generator = ParsedFields.Field(input, row, 12);
        Order = ParsedFields.Field(input, row, 14);
        Point = ParsedFields.Field(input, row, 16);
        Cofactor = ParsedFields.Field(input, row, 18);
        Algorithm = checked((EacAlgorithm)row[20]);
        HashBits = checked((int)row[21]);
        HasDomain = row[22] != 0;
    }

    /// <summary>Read a standalone 7F49 public key template. Keep the input unchanged while using the result.</summary>
    /// <param name="encoded">Complete 7F49 public key template.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>A borrowed key description before validation.</returns>
    public static EacCvcPublicKey Read(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_eac_cvc_public_key_read(new(data, encoded.Length),
                limits.Native, output, (nuint)row.Length), "EAC public key");
        return new EacCvcPublicKey(encoded, row);
    }
}

/// <summary>Borrowed fields of a TR-03110 card verifiable certificate. Trust requires separate verification.</summary>
public readonly unsafe ref struct EacCvc
{
    [InlineArray(HostConstants.EacCvcEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Complete certificate, including tag 7F21.</summary>
    public ReadOnlySpan<byte> Encoded { get; }
    /// <summary>Exact certificate body including the 7F4E tag and length.</summary>
    public ReadOnlySpan<byte> SignedData { get; }
    /// <summary>Certification authority reference.</summary>
    public ReadOnlySpan<byte> Issuer { get; }
    /// <summary>Certificate holder reference.</summary>
    public ReadOnlySpan<byte> Holder { get; }
    /// <summary>Terminal type identifier contents.</summary>
    public ReadOnlySpan<byte> AuthorizationOid { get; }
    /// <summary>Relative authorization bytes including role bits.</summary>
    public ReadOnlySpan<byte> Authorization { get; }
    /// <summary>Complete tag 65 template, or empty if absent.</summary>
    public ReadOnlySpan<byte> Extensions { get; }
    /// <summary>Signature bytes from tag 5F37.</summary>
    public ReadOnlySpan<byte> Signature { get; }
    /// <summary>First date on the certificate.</summary>
    public DateOnly Effective { get; }
    /// <summary>Certificate expiration date.</summary>
    public DateOnly Expiration { get; }
    /// <summary>Holder role.</summary>
    public EacRole Role { get; }
    /// <summary>Terminal type declared in the authorization template.</summary>
    public EacTerminalType TerminalType { get; }
    /// <summary>Subject public key parameters.</summary>
    public EacCvcPublicKey PublicKey { get; }

    private EacCvc(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Encoded = input;
        SignedData = ParsedFields.Field(input, row, 0);
        Issuer = ParsedFields.Field(input, row, 2);
        Holder = ParsedFields.Field(input, row, 4);
        AuthorizationOid = ParsedFields.Field(input, row, 6);
        Authorization = ParsedFields.Field(input, row, 8);
        Extensions = ParsedFields.Field(input, row, 10);
        Signature = ParsedFields.Field(input, row, 12);
        checked
        {
            Effective = new DateOnly((int)row[14], (int)row[15], (int)row[16]);
            Expiration = new DateOnly((int)row[17], (int)row[18], (int)row[19]);
            Role = (EacRole)row[20];
            TerminalType = (EacTerminalType)row[21];
        }
        PublicKey = new EacCvcPublicKey(input, row[22..]);
    }

    /// <summary>Read one complete certificate. Keep the input unchanged while using the result.</summary>
    /// <param name="encoded">Complete EAC card-verifiable certificate.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Certificate fields and the original signed encoding.</returns>
    public static EacCvc Read(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = encoded)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_eac_cvc_read(new(data, encoded.Length),
                limits.Native, output, (nuint)row.Length), "EAC certificate");
        return new EacCvc(encoded, row);
    }

    /// <summary>Check the subject point and signature widths. Supply a resolved issuer key and
    /// an inherited prime only for an EC subject that omits its domain. A width mismatch
    /// throws ArgumentException. Verify the signature and curve membership separately.</summary>
    /// <param name="issuer">Issuer public key with its domain parameters resolved.</param>
    /// <param name="inheritedPrime">Prime inherited by an EC subject with omitted domain parameters.</param>
    public void CheckEncoding(EacCvcPublicKey issuer, ReadOnlySpan<byte> inheritedPrime = default)
    {
        NativeAbi.CheckAbi();
        fixed (byte* point = PublicKey.Point)
        fixed (byte* prime = PublicKey.Prime)
        fixed (byte* signature = Signature)
        fixed (byte* modulus = issuer.Modulus)
        fixed (byte* order = issuer.Order)
        fixed (byte* inherited = inheritedPrime)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_eac_cvc_check_encoding(PublicKey.Algorithm,
                new(point, PublicKey.Point.Length), new(prime, PublicKey.Prime.Length),
                new(signature, Signature.Length), issuer.Algorithm, new(modulus, issuer.Modulus.Length),
                new(order, issuer.Order.Length), new(inherited, inheritedPrime.Length)), "EAC field width");
    }
}

/// <summary>One discretionary data template borrowed from a certificate.</summary>
public readonly ref struct EacCvcExtension
{
    /// <summary>Extension identifier contents.</summary>
    public ReadOnlySpan<byte> Oid { get; }
    /// <summary>Context-specific fields following the identifier, including their tags and lengths.</summary>
    public ReadOnlySpan<byte> Fields { get; }

    internal EacCvcExtension(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Oid = ParsedFields.Field(input, row, 0);
        Fields = ParsedFields.Field(input, row, 2);
    }
}

/// <summary>Borrowed EAC extension templates with a managed index in encoded order.</summary>
public readonly unsafe ref struct EacCvcExtensions
{
    private const int Stride = HostConstants.EacCvcExtensionEntries;
    private readonly ReadOnlySpan<byte> input;
    private readonly ReadOnlySpan<nuint> rows;

    private EacCvcExtensions(ReadOnlySpan<byte> input, ReadOnlySpan<nuint> rows)
    {
        this.input = input;
        this.rows = rows;
    }

    /// <summary>Read a complete tag 65 template or an empty span for absent extensions.
    /// Keep the input unchanged while reading and using the returned spans.</summary>
    /// <param name="encoded">Tag 65 template or empty input for absent extensions.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>An enumerable view of the original extension bytes.</returns>
    public static EacCvcExtensions Read(ReadOnlySpan<byte> encoded, ParseLimits limits)
    {
        NativeAbi.CheckAbi();
        fixed (byte* data = encoded)
        {
            NativeBytes source = new(data, encoded.Length);
            nuint count;
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_eac_cvc_extensions(source, limits.Native,
                null, 0, &count), "EAC extensions");
            if (count == 0) return default;
            var layout = new nuint[checked((int)count * Stride)];
            nuint written;
            fixed (nuint* output = layout)
                FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_eac_cvc_extensions(source, limits.Native,
                    output, (nuint)layout.Length, &written), "EAC extensions");
            if (written != count) throw new InvalidOperationException("EAC extension count changed during parsing.");
            return new EacCvcExtensions(encoded, layout);
        }
    }

    /// <summary>Number of templates.</summary>
    public int Count => rows.Length / Stride;

    /// <summary>Borrow an extension from the card-verifiable certificate.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public EacCvcExtension this[int index]
    {
        get
        {
            if ((uint)index >= (uint)Count) throw new ArgumentOutOfRangeException(nameof(index));
            return new EacCvcExtension(input, rows.Slice(index * Stride, Stride));
        }
    }

    /// <summary>Visit each extension in encoded order.</summary>
    /// <returns>An enumerator positioned before the first template.</returns>
    public Enumerator GetEnumerator() => new(this);

    /// <summary>Cursor over parsed templates.</summary>
    public ref struct Enumerator
    {
        private readonly EacCvcExtensions extensions;
        private int index;

        internal Enumerator(EacCvcExtensions extensions)
        {
            this.extensions = extensions;
            index = -1;
        }

        /// <summary>Advance to the next template, returning false at the end.</summary>
        /// <returns>True when Current holds another item. False at the end of the sequence.</returns>
        public bool MoveNext() => index < extensions.Count && ++index < extensions.Count;

        /// <summary>Current template.</summary>
        public readonly EacCvcExtension Current => extensions[index];
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_eac_cvc_read(NativeBytes encoded, Limits limits,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_eac_cvc_public_key_read(NativeBytes encoded, Limits limits,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_eac_cvc_extensions(NativeBytes encoded, Limits limits,
        nuint* layout, nuint capacity, nuint* count);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_eac_cvc_check_encoding(EacAlgorithm subjectAlgorithm, NativeBytes point,
        NativeBytes prime, NativeBytes signature, EacAlgorithm issuerAlgorithm, NativeBytes issuerModulus,
        NativeBytes issuerOrder, NativeBytes inheritedPrime);
}
