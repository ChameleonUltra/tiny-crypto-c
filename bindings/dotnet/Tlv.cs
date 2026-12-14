// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Framing rules for a TLV element. Encoders always write definite lengths.</summary>
public enum TlvProfile : uint
{
    /// <summary>ASN.1 DER.</summary>
    Der = HostConstants.TlvDer,
    /// <summary>ISO/IEC 7816-4.</summary>
    Iso7816 = HostConstants.TlvIso7816,
    /// <summary>ASN.1 BER, including indefinite constructed values when reading trees.</summary>
    Ber = HostConstants.TlvBer,
    /// <summary>ISO/IEC 7816-4 with zero padding allowed between root objects.</summary>
    Iso7816PadZero = HostConstants.TlvIso7816PadZero,
    /// <summary>ISO/IEC 7816-4 with zero and FF padding allowed between root objects.</summary>
    Iso7816PadZeroFf = HostConstants.TlvIso7816PadZeroFf
}

/// <summary>Class encoded in the two high bits of the first tag byte.</summary>
public enum TlvTagClass : byte
{
    /// <summary>Universal ASN.1 type.</summary>
    Universal = HostConstants.TlvClassUniversal,
    /// <summary>Application-defined type.</summary>
    Application = HostConstants.TlvClassApplication,
    /// <summary>Type defined by the surrounding structure.</summary>
    ContextSpecific = HostConstants.TlvClassContextSpecific,
    /// <summary>Private type.</summary>
    Private = HostConstants.TlvClassPrivate
}

/// <summary>Tag and length fields borrowed from the start of the input.</summary>
public readonly ref struct TlvHeader
{
    /// <summary>Original encoded tag, including the class and constructed bits.</summary>
    public ReadOnlySpan<byte> Tag { get; }
    /// <summary>Number of bytes occupied by the tag and length fields together.</summary>
    public int HeaderLength { get; }
    /// <summary>Decoded tag number without class or constructed bits.</summary>
    public uint Number { get; }
    /// <summary>Class of this tag.</summary>
    public TlvTagClass TagClass { get; }
    /// <summary>True if the value is a sequence of nested elements.</summary>
    public bool IsConstructed { get; }
    /// <summary>True if a BER end-of-contents marker terminates the value.</summary>
    public bool IsIndefinite => ValueLength is null;
    /// <summary>Declared value length in bytes, or null for an indefinite BER header.</summary>
    public nuint? ValueLength { get; }

    internal TlvHeader(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Tag = input[..checked((int)row[0])];
        HeaderLength = checked((int)row[1]);
        Number = checked((uint)row[2]);
        TagClass = (TlvTagClass)row[3];
        IsConstructed = row[4] != 0;
        ValueLength = row[5] != 0 ? null : row[6];
    }
}

/// <summary>One complete element. Keep the original bytes unchanged while using these views.</summary>
public readonly ref struct TlvElement
{
    /// <summary>Tag and length fields.</summary>
    public TlvHeader Header { get; }
    /// <summary>Entire element including any BER end-of-contents marker. Advance by this length.</summary>
    public ReadOnlySpan<byte> Encoded { get; }
    /// <summary>Content bytes excluding the header and any final end-of-contents marker.</summary>
    public ReadOnlySpan<byte> Value { get; }

    internal TlvElement(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Header = new TlvHeader(input, row);
        Encoded = input[..checked((int)row[7])];
        Value = Encoded.Slice(Header.HeaderLength, checked((int)row[6]));
    }
}

/// <summary>Read TLV framing or encode a definite-length element.</summary>
/// <remarks>Readers borrow the first element. Keep the input unchanged while using its views.
/// Limits apply per call. Work is unused. Malformed or incomplete framing throws ArgumentException,
/// exceeding a limit throws OverflowException, and an unavailable reader throws NotSupportedException.
/// Check typed values and schema rules separately.</remarks>
public static unsafe partial class Tlv
{
    private const int LayoutEntries = HostConstants.TlvLayoutEntries;

    [InlineArray(LayoutEntries)]
    private struct Layout
    {
        private nuint _first;
    }

    private delegate int Reader(TlvProfile profile, NativeBytes input, Limits limits,
        nuint* layout, nuint capacity);

    private static Layout ReadLayout(TlvProfile profile, ReadOnlySpan<byte> input, ParseLimits limits,
        Reader read)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> fields = layout;
        fixed (byte* data = input)
        fixed (nuint* row = fields)
            FfiStatus.CheckEncoding(read(profile, new NativeBytes(data, input.Length), limits.Native,
                row, LayoutEntries), "TLV");
        return layout;
    }

    /// <summary>Read the leading tag and length. The value need not be present.</summary>
    /// <param name="profile">Tag and length rules for the encoded data.</param>
    /// <param name="input">Input bytes. Keep stable while using any returned views.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Decoded header and declared length before checking the value.</returns>
    public static TlvHeader ReadHeader(TlvProfile profile, ReadOnlySpan<byte> input, ParseLimits limits)
    {
        var row = ReadLayout(profile, input, limits, NativeCrypto.TC_FFI_tlv_header_read);
        return new TlvHeader(input, row);
    }

    /// <summary>Read one definite-length element without checking nested elements.
    /// For indefinite BER use ReadTree. Following siblings remain unread.</summary>
    /// <param name="profile">Tag and length rules for the encoded data.</param>
    /// <param name="input">Input bytes. Keep stable while using any returned views.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>A borrowed view of the first definite-length element.</returns>
    public static TlvElement Read(TlvProfile profile, ReadOnlySpan<byte> input, ParseLimits limits)
    {
        var row = ReadLayout(profile, input, limits, NativeCrypto.TC_FFI_tlv_read);
        return new TlvElement(input, row);
    }

    /// <summary>Check the framing of one complete element and all its descendants under shared
    /// element and depth limits. Accept indefinite constructed BER. Following siblings remain unread.</summary>
    /// <param name="profile">Tag and length rules for the encoded data.</param>
    /// <param name="input">Input bytes. Keep stable while using any returned views.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>The first element after checking its complete nested structure.</returns>
    public static TlvElement ReadTree(TlvProfile profile, ReadOnlySpan<byte> input, ParseLimits limits)
    {
        var row = ReadLayout(profile, input, limits, NativeCrypto.TC_FFI_tlv_read_tree);
        return new TlvElement(input, row);
    }

    /// <summary>Measure the complete TLV before reserving output space.</summary>
    /// <param name="profile">Tag and length rules for the encoded data.</param>
    /// <param name="tag">Encoded tag bytes without the length field.</param>
    /// <param name="valueLength">Number of content bytes.</param>
    /// <returns>Size in bytes including the encoded tag and length.</returns>
    /// <exception cref="ArgumentException">Invalid tag, length or profile.</exception>
    /// <exception cref="OverflowException">The length exceeds the profile limit.</exception>
    /// <exception cref="NotSupportedException">The selected encoder is unavailable.</exception>
    public static int GetEncodedSize(TlvProfile profile, ReadOnlySpan<byte> tag, int valueLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(valueLength);
        NativeAbi.CheckAbi();
        fixed (byte* tagBytes = tag)
        {
            nuint size = 0;
            int status = NativeCrypto.TC_FFI_tlv_encoded_size(profile, tagBytes, (nuint)tag.Length,
                (nuint)valueLength, &size);
            return Count(status, size);
        }
    }

    /// <summary>
    /// Write one element and return the byte count. Keep the destination separate from both
    /// inputs. A failed call leaves the destination unchanged.
    /// </summary>
    /// <param name="profile">Tag and length rules for the encoded data.</param>
    /// <param name="tag">Encoded tag bytes without the length field.</param>
    /// <param name="value">Element contents without tag or length.</param>
    /// <param name="destination">Separate output sized by GetEncodedSize.</param>
    /// <returns>Number of bytes written.</returns>
    /// <exception cref="ArgumentException">Invalid input or overlap.</exception>
    /// <exception cref="OverflowException">Profile limit exceeded or destination too short.</exception>
    /// <exception cref="NotSupportedException">The selected encoder is unavailable.</exception>
    public static int Encode(TlvProfile profile, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> value,
                             Span<byte> destination)
    {
        NativeAbi.CheckAbi();
        fixed (byte* tagBytes = tag)
        fixed (byte* data = value)
        fixed (byte* output = destination)
        {
            nuint written = 0;
            int status = NativeCrypto.TC_FFI_tlv_encode(profile, tagBytes, (nuint)tag.Length,
                data, (nuint)value.Length, output, (nuint)destination.Length, &written);
            return Count(status, written);
        }
    }

    private static int Count(int status, nuint count) => status switch
    {
        FfiStatus.Ok => checked((int)count),
        FfiStatus.Invalid => throw new ArgumentException("Expected a complete encoded TLV tag."),
        _ => throw FfiStatus.Failure(status, "TLV")
    };
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_header_read(TlvProfile profile, NativeBytes input,
        Limits limits, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_read(TlvProfile profile, NativeBytes input,
        Limits limits, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_read_tree(TlvProfile profile, NativeBytes input,
        Limits limits, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_encoded_size(TlvProfile profile, byte* tag,
        nuint tagLength, nuint valueLength, nuint* size);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_encode(TlvProfile profile, byte* tag, nuint tagLength,
        byte* value, nuint valueLength, byte* output, nuint capacity, nuint* written);
}
