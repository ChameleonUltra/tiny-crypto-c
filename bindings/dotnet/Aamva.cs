// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Look up borrowed ranges in a decoded ANSI AAMVA barcode.</summary>
public static unsafe class Aamva
{
    /// <summary>Look up a subfile by its two-letter ASCII designator.</summary>
    /// <param name="encoded">Complete AAMVA barcode payload.</param>
    /// <param name="designator">Two uppercase ASCII letters identifying the subfile.</param>
    /// <param name="subfile">
    /// On success, a view into encoded, including the designator and final carriage return.
    /// </param>
    /// <returns>True if the subfile exists.</returns>
    public static bool TryFindSubfile(ReadOnlySpan<byte> encoded, scoped ReadOnlySpan<byte> designator,
        out ReadOnlySpan<byte> subfile) => TryFind(encoded, designator, false, out subfile);

    /// <summary>Look up a field by its three-letter ASCII identifier.</summary>
    /// <param name="subfile">Complete subfile, including its designator and terminator.</param>
    /// <param name="identifier">Three uppercase ASCII letters naming the field.</param>
    /// <param name="value">On success, the field contents borrowed from subfile.</param>
    /// <returns>True for a present field, even if its value is empty.</returns>
    public static bool TryFindField(ReadOnlySpan<byte> subfile, scoped ReadOnlySpan<byte> identifier,
        out ReadOnlySpan<byte> value) => TryFind(subfile, identifier, true, out value);

    private static bool TryFind(ReadOnlySpan<byte> input, scoped ReadOnlySpan<byte> code,
        bool field, out ReadOnlySpan<byte> result)
    {
        NativeAbi.CheckAbi();
        nuint offset, length;
        int status;
        fixed (byte* data = input)
        fixed (byte* selector = code)
        {
            var bytes = new NativeBytes(data, input.Length);
            var name = new NativeBytes(selector, code.Length);
            status = field
                ? NativeCrypto.TC_FFI_aamva_field_find(bytes, name, &offset, &length)
                : NativeCrypto.TC_FFI_aamva_subfile_find(bytes, name, &offset, &length);
        }
        if (status == FfiStatus.End)
        {
            result = default;
            return false;
        }
        FfiStatus.CheckEncoding(status, "AAMVA");
        result = input.Slice(checked((int)offset), checked((int)length));
        return true;
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_aamva_subfile_find(NativeBytes input, NativeBytes code,
        nuint* offset, nuint* length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_aamva_field_find(NativeBytes input, NativeBytes code,
        nuint* offset, nuint* length);
}
