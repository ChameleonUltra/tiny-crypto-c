// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Look up borrowed ranges in a decoded ANSI AAMVA barcode.</summary>
public static unsafe class Aamva
{
    /// <summary>Find a two-letter uppercase ASCII designator. The result includes the
    /// designator and final CR. Returns false for an absent subfile.</summary>
    public static bool TryFindSubfile(ReadOnlySpan<byte> encoded, scoped ReadOnlySpan<byte> designator,
        out ReadOnlySpan<byte> subfile) => TryFind(encoded, designator, false, out subfile);

    /// <summary>Find a three-letter uppercase ASCII identifier in a complete text subfile.
    /// An empty value returns true with an empty span. An absent field returns false.</summary>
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
