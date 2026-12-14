// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Numeric FASC-N fields in PACS order. Encoding restores decimal widths.</summary>
/// <param name="Agency">Agency code.</param>
/// <param name="System">System code within the agency.</param>
/// <param name="Credential">Credential number assigned by the issuer.</param>
/// <param name="Series">Credential series digit.</param>
/// <param name="Issue">Credential issue digit.</param>
/// <param name="Person">Person identifier.</param>
/// <param name="Category">Organizational category digit.</param>
/// <param name="Organization">Organizational identifier.</param>
/// <param name="Association">Person-to-organization association digit.</param>
public readonly unsafe record struct Fascn(ushort Agency, ushort System, uint Credential,
    byte Series, byte Issue, ulong Person, byte Category, ushort Organization, byte Association)
{
    /// <summary>Size of the complete PACS encoding in bytes.</summary>
    public const int EncodedSize = 25;
    private const int FieldCount = 9;

    /// <summary>Decode one FASC-N and check delimiters, digits, parity and LRC.</summary>
    /// <param name="encoded">Complete 25-byte binary FASC-N.</param>
    /// <returns>Decoded numeric fields with parity and LRC checked.</returns>
    public static Fascn Read(ReadOnlySpan<byte> encoded)
    {
        NativeAbi.CheckAbi();
        ulong* fields = stackalloc ulong[FieldCount];
        fixed (byte* input = encoded)
            NativeCrypto.CheckIdentity(NativeCrypto.TC_FFI_fascn_read(
                input, (nuint)encoded.Length, fields, FieldCount));
        checked
        {
            return new((ushort)fields[0], (ushort)fields[1], (uint)fields[2], (byte)fields[3],
                       (byte)fields[4], fields[5], (byte)fields[6], (ushort)fields[7], (byte)fields[8]);
        }
    }

    /// <summary>Write 25 bytes. A rejected field or short destination leaves output unchanged.</summary>
    /// <param name="destination">Space for the 25-byte encoded FASC-N.</param>
    public void Write(Span<byte> destination)
    {
        NativeAbi.CheckAbi();
        ulong* fields = stackalloc ulong[FieldCount]
            { Agency, System, Credential, Series, Issue, Person, Category, Organization, Association };
        fixed (byte* output = destination)
            NativeCrypto.CheckIdentity(NativeCrypto.TC_FFI_fascn_write(
                fields, FieldCount, output, (nuint)destination.Length));
    }

    /// <summary>Describe the FASC-N without revealing the identifier fields.</summary>
    /// <returns>A description that omits the numeric identifiers.</returns>
    public override string ToString() => nameof(Fascn);
}

/// <summary>Explicit CHUID schema selected by the application.</summary>
public enum ChuidProfile : uint
{
    /// <summary>SP 800-73-5 PIV.</summary>
    Piv = 0,
    /// <summary>Signed TWIC.</summary>
    TwicSigned = 1,
    /// <summary>Unsigned TWIC.</summary>
    TwicUnsigned = 2,
    /// <summary>SP 800-73-4 with optional legacy fields.</summary>
    PivSp800_73_4 = 3
}

/// <summary>Unverified CHUID fields. Keep the input unchanged while using these spans.</summary>
public readonly unsafe ref struct Chuid
{
    private const int LayoutEntries = 16;

    /// <summary>Encoded FASC-N. Decode separately to check its integrity.</summary>
    public ReadOnlySpan<byte> Fascn { get; }
    /// <summary>Card identifier bytes, including opaque TWIC GUID values.</summary>
    public ReadOnlySpan<byte> CardUuid { get; }
    /// <summary>Cardholder UUID, empty if absent.</summary>
    public ReadOnlySpan<byte> CardholderUuid { get; }
    /// <summary>Expiration date in ASCII YYYYMMDD.</summary>
    public ReadOnlySpan<byte> Expiration { get; }
    /// <summary>Opaque signature, empty for unsigned TWIC.</summary>
    public ReadOnlySpan<byte> Signature { get; }
    /// <summary>True even for a present zero-length authentication key map.</summary>
    public bool HasAuthenticationKeyMap { get; }
    /// <summary>Authenticate the signature before using these bytes.</summary>
    public ReadOnlySpan<byte> AuthenticationKeyMap { get; }
    /// <summary>First detached content span, empty for unsigned TWIC.</summary>
    public ReadOnlySpan<byte> SignedPrefix { get; }
    /// <summary>Second detached content span, including the trailing FE field when signed.</summary>
    public ReadOnlySpan<byte> SignedSuffix { get; }

    private Chuid(ReadOnlySpan<byte> source, scoped ReadOnlySpan<nuint> layout)
    {
        Fascn = ParsedFields.Field(source, layout, 0);
        CardUuid = ParsedFields.Field(source, layout, 2);
        CardholderUuid = ParsedFields.Field(source, layout, 4);
        Expiration = ParsedFields.Field(source, layout, 6);
        Signature = ParsedFields.Field(source, layout, 8);
        HasAuthenticationKeyMap = layout[10] != nuint.MaxValue;
        AuthenticationKeyMap = ParsedFields.Field(source, layout, 10);
        SignedPrefix = ParsedFields.Field(source, layout, 12);
        SignedSuffix = ParsedFields.Field(source, layout, 14);
    }

    /// <summary>Read an outer 53 object, or its contents when wrapped is false.</summary>
    /// <param name="encoded">Encoded CHUID bytes to borrow.</param>
    /// <param name="profile">PIV or TWIC framing and field requirements.</param>
    /// <param name="wrapped">True for the full outer container. False for its value bytes alone.</param>
    /// <returns>CHUID fields borrowed from the input. Verify integrity separately.</returns>
    public static Chuid Read(ReadOnlySpan<byte> encoded, ChuidProfile profile, bool wrapped = true)
    {
        NativeAbi.CheckAbi();
        Span<nuint> layout = stackalloc nuint[LayoutEntries];
        fixed (byte* input = encoded)
        fixed (nuint* row = layout)
            NativeCrypto.CheckIdentity(NativeCrypto.TC_FFI_piv_chuid_read(
                input, (nuint)encoded.Length, wrapped ? 1u : 0u, profile, row, LayoutEntries));
        return new Chuid(encoded, layout);
    }
}

internal static unsafe partial class NativeCrypto
{
    internal static void CheckIdentity(int status) =>
        FfiStatus.CheckEncoding(status, "Credential", outputLimit: true);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_fascn_read(byte* input, nuint length, ulong* fields, nuint count);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_fascn_write(ulong* fields, nuint count, byte* output, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_chuid_read(byte* input, nuint length, uint wrapped,
        ChuidProfile profile, nuint* layout, nuint capacity);
}
