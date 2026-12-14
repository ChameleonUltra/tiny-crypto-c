// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>TWIC NEXGEN UUIDs in card byte order.</summary>
public static unsafe class TwicUuid
{
    /// <summary>Size of the complete UUID in bytes.</summary>
    public const int EncodedSize = 16;

    /// <summary>Read the 14-digit agency, system and credential number from a NEXGEN UUID.</summary>
    /// <param name="encoded">16-byte NEXGEN UUID.</param>
    /// <returns>Combined agency, system and credential number. Display as 14 decimal digits.</returns>
    public static ulong Read(ReadOnlySpan<byte> encoded)
    {
        NativeAbi.CheckAbi();
        ulong number;
        fixed (byte* input = encoded)
            NativeCrypto.CheckIdentity(NativeCrypto.TC_FFI_twic_uuid_read(
                new NativeBytes(input, encoded.Length), &number));
        return number;
    }

    /// <summary>Write 16 bytes for a number in 0..99,999,999,999,999.
    /// An invalid number or short destination leaves output unchanged.</summary>
    /// <param name="number">Combined agency, system and credential number, at most 14 decimal digits.</param>
    /// <param name="destination">Space for the 16-byte UUID.</param>
    public static void Write(ulong number, Span<byte> destination)
    {
        NativeAbi.CheckAbi();
        fixed (byte* output = destination)
        {
            NativeWorkspace buffer = new() { Data = output, Capacity = (nuint)destination.Length };
            NativeCrypto.CheckIdentity(NativeCrypto.TC_FFI_twic_uuid_write(number, buffer));
        }
    }

    /// <summary>Compare the UUID with the agency, system and credential of an encoded FASC-N.
    /// A different number returns false. Malformed encodings raise ArgumentException.</summary>
    /// <param name="encoded">16-byte NEXGEN UUID.</param>
    /// <param name="fascn">Complete 25-byte binary FASC-N.</param>
    /// <returns>True when the agency, system and credential fields all match.</returns>
    /// <exception cref="ArgumentException">An identifier is malformed.</exception>
    public static bool Matches(ReadOnlySpan<byte> encoded, ReadOnlySpan<byte> fascn)
    {
        NativeAbi.CheckAbi();
        uint matched;
        fixed (byte* input = encoded)
        fixed (byte* identifier = fascn)
            NativeCrypto.CheckIdentity(NativeCrypto.TC_FFI_twic_uuid_match(
                new NativeBytes(input, encoded.Length), new NativeBytes(identifier, fascn.Length), &matched));
        return matched switch
        {
            0 => false,
            1 => true,
            _ => throw new InvalidOperationException("Invalid native TWIC UUID match result.")
        };
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_uuid_read(NativeBytes encoded, ulong* number);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_uuid_write(ulong number, NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_uuid_match(NativeBytes encoded, NativeBytes fascn, uint* matched);
}
