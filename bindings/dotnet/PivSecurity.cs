// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Borrowed PIV or TWIC Security Object. Keep the input stable while using the views.</summary>
public readonly unsafe ref struct PivSecurity
{
    /// <summary>Encoded data-group mapping.</summary>
    public ReadOnlySpan<byte> Mapping { get; }
    /// <summary>CMS bytes for separate authentication.</summary>
    public ReadOnlySpan<byte> Cms { get; }
    /// <summary>Bit n-1 represents group n.</summary>
    public ushort Groups { get; }

    private PivSecurity(ReadOnlySpan<byte> mapping, ReadOnlySpan<byte> cms, ushort groups)
    {
        Mapping = mapping;
        Cms = cms;
        Groups = groups;
    }

    /// <summary>Parse the 53 container, or its contents when wrapped is false.</summary>
    /// <param name="encoded">Complete tag 53 object or its value bytes, according to wrapped.</param>
    /// <param name="wrapped">True for the full outer container. False for its value bytes alone.</param>
    /// <returns>Borrowed Security Object fields before signature verification.</returns>
    public static PivSecurity Read(ReadOnlySpan<byte> encoded, bool wrapped = true)
    {
        NativeAbi.CheckAbi();
        nuint* layout = stackalloc nuint[5];
        fixed (byte* input = encoded)
        {
            Check(NativeCrypto.TC_FFI_piv_security_read(input, (nuint)encoded.Length,
                wrapped ? 1u : 0u, layout, 5));
        }
        checked
        {
            return new PivSecurity(encoded.Slice((int)layout[0], (int)layout[1]),
                encoded.Slice((int)layout[2], (int)layout[3]), (ushort)layout[4]);
        }
    }

    /// <summary>Find the group for a container identifier. An absent group returns null.</summary>
    /// <param name="encoded">Complete tag 53 object or its value bytes, according to wrapped.</param>
    /// <param name="container">Container identifier to look up.</param>
    /// <param name="wrapped">True for the full outer container. False for its value bytes alone.</param>
    /// <returns>Data group number for the container, or null if unlisted.</returns>
    public static byte? FindGroup(ReadOnlySpan<byte> encoded, ushort container, bool wrapped = true)
    {
        NativeAbi.CheckAbi();
        fixed (byte* input = encoded)
        {
            uint group;
            int status = NativeCrypto.TC_FFI_piv_security_group_find(input, (nuint)encoded.Length,
                wrapped ? 1u : 0u, container, &group);
            if (status == FfiStatus.End)
                return null;
            Check(status);
            return checked((byte)group);
        }
    }

    private static void Check(int status) =>
        FfiStatus.CheckEncoding(status, "Security Object");
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_security_read(byte* input, nuint length, uint wrapped,
        nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_security_group_find(byte* input, nuint length, uint wrapped,
        uint container, uint* group);
}
