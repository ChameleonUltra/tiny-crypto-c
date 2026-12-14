// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

internal enum X509List : uint
{
    Rdns = HostConstants.X509ListRdns,
    Attributes = HostConstants.X509ListAttributes,
    Extensions = HostConstants.X509ListExtensions,
    Policies = HostConstants.X509ListPolicies,
    Qualifiers = HostConstants.X509ListQualifiers,
    Mappings = HostConstants.X509ListMappings,
    GeneralNames = HostConstants.X509ListGeneralNames,
    GeneralNamesContents = HostConstants.X509ListGeneralNamesContents,
    Subtrees = HostConstants.X509ListSubtrees,
    KeyPurposes = HostConstants.X509ListKeyPurposes
}

/// <summary>ASN.1 GeneralName choice numbers from RFC 5280 section 4.2.1.6.</summary>
public enum X509GeneralNameType : byte
{
    /// <summary>Other name with a type identifier.</summary>
    OtherName = HostConstants.X509NameOtherName,
    /// <summary>Email address.</summary>
    Rfc822Name = HostConstants.X509NameRfc822Name,
    /// <summary>DNS name.</summary>
    DnsName = HostConstants.X509NameDnsName,
    /// <summary>X.400 address.</summary>
    X400Address = HostConstants.X509NameX400Address,
    /// <summary>Distinguished name.</summary>
    DirectoryName = HostConstants.X509NameDirectoryName,
    /// <summary>EDI party name.</summary>
    EdiPartyName = HostConstants.X509NameEdiPartyName,
    /// <summary>Uniform resource identifier.</summary>
    UniformResourceIdentifier = HostConstants.X509NameUri,
    /// <summary>IP address or name constraint address and mask.</summary>
    IpAddress = HostConstants.X509NameIpAddress,
    /// <summary>Registered object identifier.</summary>
    RegisteredId = HostConstants.X509NameRegisteredId
}

/// <summary>One AttributeTypeAndValue in a distinguished name.</summary>
public readonly ref struct X509NameAttribute
{
    /// <summary>The entire DER attribute.</summary>
    public ReadOnlySpan<byte> Encoded { get; }
    /// <summary>Attribute type OID contents.</summary>
    public ReadOnlySpan<byte> Oid { get; }
    /// <summary>Complete DER value including its tag and length.</summary>
    public ReadOnlySpan<byte> Value { get; }

    internal X509NameAttribute(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Encoded = ParsedFields.Field(input, row, 0);
        Oid = ParsedFields.Field(input, row, 2);
        Value = ParsedFields.Field(input, row, 4);
    }
}

/// <summary>One extension with the outer OCTET STRING removed.</summary>
public readonly ref struct X509ExtensionValue
{
    /// <summary>Extension identifier contents.</summary>
    public ReadOnlySpan<byte> Oid { get; }
    /// <summary>Bytes inside extnValue, ready for a typed extension reader.</summary>
    public ReadOnlySpan<byte> Value { get; }
    /// <summary>Whether processing this extension is required.</summary>
    public bool Critical { get; }

    internal X509ExtensionValue(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Oid = ParsedFields.Field(input, row, 0);
        Value = ParsedFields.Field(input, row, 2);
        Critical = row[4] != 0;
    }
}

/// <summary>Certificate policy and its optional qualifier list.</summary>
public readonly ref struct X509Policy
{
    /// <summary>Policy identifier contents.</summary>
    public ReadOnlySpan<byte> Oid { get; }
    /// <summary>Complete DER qualifier sequence, empty if absent.</summary>
    public ReadOnlySpan<byte> Qualifiers { get; }

    internal X509Policy(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Oid = ParsedFields.Field(input, row, 0);
        Qualifiers = ParsedFields.Field(input, row, 2);
    }
}

/// <summary>One policy qualifier. Interpret its value according to its identifier.</summary>
public readonly ref struct X509PolicyQualifier
{
    /// <summary>Qualifier identifier contents.</summary>
    public ReadOnlySpan<byte> Oid { get; }
    /// <summary>Complete DER value including its tag and length.</summary>
    public ReadOnlySpan<byte> Value { get; }

    internal X509PolicyQualifier(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Oid = ParsedFields.Field(input, row, 0);
        Value = ParsedFields.Field(input, row, 2);
    }
}

/// <summary>One mapping between issuer and subject policy identifiers.</summary>
public readonly ref struct X509PolicyMapping
{
    /// <summary>Issuer policy OID contents.</summary>
    public ReadOnlySpan<byte> IssuerPolicy { get; }
    /// <summary>Subject policy OID contents.</summary>
    public ReadOnlySpan<byte> SubjectPolicy { get; }

    internal X509PolicyMapping(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        IssuerPolicy = ParsedFields.Field(input, row, 0);
        SubjectPolicy = ParsedFields.Field(input, row, 2);
    }
}

/// <summary>A GeneralName and its original DER encoding.</summary>
public readonly ref struct X509GeneralName
{
    /// <summary>Complete DER GeneralName.</summary>
    public ReadOnlySpan<byte> Encoded { get; }
    /// <summary>Contents of the context-specific tag.</summary>
    public ReadOnlySpan<byte> Value { get; }
    /// <summary>GeneralName choice.</summary>
    public X509GeneralNameType Type { get; }

    internal X509GeneralName(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Encoded = ParsedFields.Field(input, row, 0);
        Value = ParsedFields.Field(input, row, 2);
        Type = checked((X509GeneralNameType)row[4]);
    }
}

/// <summary>One GeneralSubtree. Path validation checks which distances the profile allows.</summary>
public readonly ref struct X509Subtree
{
    /// <summary>Name that defines the subtree.</summary>
    public X509GeneralName Base { get; }
    /// <summary>Minimum distance, defaulting to zero.</summary>
    public uint Minimum { get; }
    /// <summary>Maximum distance, or null when absent.</summary>
    public uint? Maximum { get; }

    internal X509Subtree(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Base = new X509GeneralName(input, row);
        Minimum = checked((uint)row[5]);
        Maximum = row[6] == 0 ? null : checked((uint)row[7]);
    }
}

internal readonly ref struct X509Rows
{
    private readonly ReadOnlySpan<nuint> fields;
    internal ReadOnlySpan<byte> Input { get; }
    internal int Count => fields.Length / HostConstants.X509RowEntries;

    internal X509Rows(ReadOnlySpan<byte> input, ReadOnlySpan<nuint> layout)
    {
        Input = input;
        fields = layout.Slice(1, checked((int)layout[0] * HostConstants.X509RowEntries));
    }

    internal ReadOnlySpan<nuint> this[int index]
    {
        get
        {
            if ((uint)index >= (uint)Count) throw new ArgumentOutOfRangeException(nameof(index));
            return fields.Slice(index * HostConstants.X509RowEntries, HostConstants.X509RowEntries);
        }
    }
}

/// <summary>Borrowed relative distinguished names in encoded order. Keep the input unchanged.</summary>
public readonly ref struct X509Rdns
{
    private readonly X509Rows rows;
    internal X509Rdns(X509Rows rows) => this.rows = rows;

    /// <summary>Number of relative distinguished names.</summary>
    public int Count => rows.Count;
    /// <summary>Borrow the SET contents of a relative distinguished name in encoded order.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public ReadOnlySpan<byte> this[int index] => ParsedFields.Field(rows.Input, rows[index], 0);
}

/// <summary>Borrowed attributes of a single relative distinguished name in encoded order. Keep the input unchanged.</summary>
public readonly ref struct X509Attributes
{
    private readonly X509Rows rows;
    internal X509Attributes(X509Rows rows) => this.rows = rows;

    /// <summary>Number of attributes of a single relative distinguished name.</summary>
    public int Count => rows.Count;
    /// <summary>Borrow an attribute from this relative distinguished name.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public X509NameAttribute this[int index] => new(rows.Input, rows[index]);
}

/// <summary>Borrowed extensions in encoded order. Keep the input unchanged.</summary>
public readonly ref struct X509Extensions
{
    private readonly X509Rows rows;
    internal X509Extensions(X509Rows rows) => this.rows = rows;

    /// <summary>Number of extensions.</summary>
    public int Count => rows.Count;
    /// <summary>Borrow a certificate extension in encoded order.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public X509ExtensionValue this[int index] => new(rows.Input, rows[index]);
}

/// <summary>Borrowed certificate policies in encoded order. Keep the input unchanged.</summary>
public readonly ref struct X509Policies
{
    private readonly X509Rows rows;
    internal X509Policies(X509Rows rows) => this.rows = rows;

    /// <summary>Number of certificate policies.</summary>
    public int Count => rows.Count;
    /// <summary>Borrow a policy and its qualifiers in encoded order.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public X509Policy this[int index] => new(rows.Input, rows[index]);
}

/// <summary>Borrowed policy qualifiers in encoded order. Keep the input unchanged.</summary>
public readonly ref struct X509PolicyQualifiers
{
    private readonly X509Rows rows;
    internal X509PolicyQualifiers(X509Rows rows) => this.rows = rows;

    /// <summary>Number of policy qualifiers.</summary>
    public int Count => rows.Count;
    /// <summary>Borrow a qualifier attached to this certificate policy.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public X509PolicyQualifier this[int index] => new(rows.Input, rows[index]);
}

/// <summary>Borrowed policy mappings in encoded order. Keep the input unchanged.</summary>
public readonly ref struct X509PolicyMappings
{
    private readonly X509Rows rows;
    internal X509PolicyMappings(X509Rows rows) => this.rows = rows;

    /// <summary>Number of policy mappings.</summary>
    public int Count => rows.Count;
    /// <summary>Borrow the mapping between issuer and subject policy identifiers.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public X509PolicyMapping this[int index] => new(rows.Input, rows[index]);
}

/// <summary>Borrowed general names in encoded order. Keep the input unchanged.</summary>
public readonly ref struct X509GeneralNames
{
    private readonly X509Rows rows;
    internal X509GeneralNames(X509Rows rows) => this.rows = rows;

    /// <summary>Number of general names.</summary>
    public int Count => rows.Count;
    /// <summary>Borrow a name and its GeneralName choice in encoded order.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public X509GeneralName this[int index] => new(rows.Input, rows[index]);
}

/// <summary>Borrowed general subtrees in encoded order. Keep the input unchanged.</summary>
public readonly ref struct X509Subtrees
{
    private readonly X509Rows rows;
    internal X509Subtrees(X509Rows rows) => this.rows = rows;

    /// <summary>Number of general subtrees.</summary>
    public int Count => rows.Count;
    /// <summary>Borrow a subtree from the supplied name constraints.</summary>
    /// <param name="index">Zero-based position less than <see cref="Count"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The position falls outside this collection.</exception>
    public X509Subtree this[int index] => new(rows.Input, rows[index]);
}

public static unsafe partial class X509
{
    // The minimum DER item size and the parsing budget both bound workspace allocation.
    // Only certificate policies and extended key usage need temporary OID slots.
    private static nuint[] ReadRows(ReadOnlySpan<byte> encoded, ParseLimits limits, int maxItems,
        X509List kind)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxItems);
        NativeAbi.CheckAbi();
        if ((nuint)encoded.Length > limits.MaxInput)
            throw new OverflowException("X.509 input limit exceeded.");

        nuint available = NativeCrypto.TC_FFI_x509_list_capacity(kind, (nuint)encoded.Length, limits.Native);
        int capacity = (int)Math.Min(available, (nuint)maxItems);
        int width = kind == X509List.KeyPurposes ? 2 : HostConstants.X509RowEntries;
        var layout = new nuint[checked(1 + width * capacity)];
        bool needsScratch = kind is X509List.KeyPurposes or X509List.Policies;
        var scratch = needsScratch ? new NativeBytes[capacity] : Array.Empty<NativeBytes>();
        fixed (byte* data = encoded)
        fixed (NativeBytes* entries = scratch)
        fixed (nuint* output = layout)
        {
            var workspace = new NativeWorkspace
            {
                Data = entries,
                Capacity = checked((nuint)scratch.Length * (nuint)sizeof(NativeBytes))
            };
            var input = new NativeBytes(data, encoded.Length);
            int status = NativeCrypto.TC_FFI_x509_list_read(kind, input, limits.Native,
                needsScratch ? &workspace : null, output, (nuint)layout.Length);
            FfiStatus.CheckEncoding(status, "X.509 list");
        }
        return layout;
    }

    /// <summary>Read the complete DER Name. Each result holds the contents of one SET.</summary>
    /// <param name="encoded">Complete DER Name.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxItems">Maximum number of entries to index in the returned view.</param>
    /// <returns>Relative distinguished names in encoded order.</returns>
    public static X509Rdns ReadRdns(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxItems = int.MaxValue)
        => new(new X509Rows(encoded, ReadRows(encoded, limits, maxItems, X509List.Rdns)));

    /// <summary>Read one RDN's SET contents, returned by ReadRdns.</summary>
    /// <param name="encoded">SET contents of one relative distinguished name.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxItems">Maximum number of entries to index in the returned view.</param>
    /// <returns>Indexed attribute OIDs and values.</returns>
    public static X509Attributes ReadAttributes(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxItems = int.MaxValue)
        => new(new X509Rows(encoded, ReadRows(encoded, limits, maxItems, X509List.Attributes)));

    /// <summary>Read the entire Extensions SEQUENCE. An empty input denotes absence.</summary>
    /// <param name="encoded">DER Extensions SEQUENCE or empty input for absence.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxItems">Maximum number of entries to index in the returned view.</param>
    /// <returns>Extension views including criticality and value bytes.</returns>
    public static X509Extensions ReadExtensions(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxItems = int.MaxValue)
        => new(new X509Rows(encoded, ReadRows(encoded, limits, maxItems, X509List.Extensions)));

    /// <summary>Read the CertificatePolicies extension value. Duplicate policy identifiers are invalid.</summary>
    /// <param name="encoded">DER CertificatePolicies value.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxItems">Maximum number of entries to index in the returned view.</param>
    /// <returns>Policy identifiers and their optional qualifier sequences.</returns>
    public static X509Policies ReadPolicies(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxItems = int.MaxValue)
        => new(new X509Rows(encoded, ReadRows(encoded, limits, maxItems, X509List.Policies)));

    /// <summary>Read the complete qualifiers SEQUENCE from a policy. An empty input denotes absence.</summary>
    /// <param name="encoded">Complete qualifiers SEQUENCE or empty input for absence.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxItems">Maximum number of entries to index in the returned view.</param>
    /// <returns>Borrowed qualifier identifiers and values.</returns>
    public static X509PolicyQualifiers ReadPolicyQualifiers(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxItems = int.MaxValue)
        => new(new X509Rows(encoded, ReadRows(encoded, limits, maxItems, X509List.Qualifiers)));

    /// <summary>Read the PolicyMappings extension value in issuer-to-subject order.</summary>
    /// <param name="encoded">DER PolicyMappings value.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxItems">Maximum number of entries to index in the returned view.</param>
    /// <returns>Issuer-to-subject policy pairs in encoded order.</returns>
    public static X509PolicyMappings ReadPolicyMappings(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxItems = int.MaxValue)
        => new(new X509Rows(encoded, ReadRows(encoded, limits, maxItems, X509List.Mappings)));

    /// <summary>Read a complete GeneralNames SEQUENCE, including its tag and length.</summary>
    /// <param name="encoded">Complete GeneralNames SEQUENCE.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxItems">Maximum number of entries to index in the returned view.</param>
    /// <returns>Tagged names in original order.</returns>
    public static X509GeneralNames ReadGeneralNames(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxItems = int.MaxValue)
        => new(new X509Rows(encoded, ReadRows(encoded, limits, maxItems, X509List.GeneralNames)));

    /// <summary>Read GeneralNames contents, for example the Issuer field of an authority key identifier.</summary>
    /// <param name="encoded">GeneralNames contents without the SEQUENCE tag or length.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxItems">Maximum number of entries to index in the returned view.</param>
    /// <returns>Tagged names borrowed from the input.</returns>
    public static X509GeneralNames ReadGeneralNamesContents(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxItems = int.MaxValue)
        => new(new X509Rows(encoded, ReadRows(encoded, limits, maxItems, X509List.GeneralNamesContents)));

    /// <summary>Read permitted or excluded subtree contents from ReadNameConstraints.</summary>
    /// <param name="encoded">Contents of one permitted or excluded subtree list.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxItems">Maximum number of entries to index in the returned view.</param>
    /// <returns>Borrowed subtree definitions.</returns>
    public static X509Subtrees ReadSubtrees(ReadOnlySpan<byte> encoded, ParseLimits limits,
        int maxItems = int.MaxValue)
        => new(new X509Rows(encoded, ReadRows(encoded, limits, maxItems, X509List.Subtrees)));
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_x509_list_capacity(X509List kind, nuint length, Limits limits);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_list_read(X509List kind, NativeBytes encoded,
        Limits limits, NativeWorkspace* scratch, nuint* layout, nuint capacity);
}
