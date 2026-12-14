// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Bounded decoding of complete GZIP members with CRC and length checks.</summary>
public static unsafe class Gzip
{
    /// <summary>Maximum DEFLATE Huffman code length in bits.</summary>
    public const int CodeBits = 15;
    /// <summary>Number of entries in the literal and length code table.</summary>
    public const int LiteralCodes = 288;
    /// <summary>Number of entries in the distance code table.</summary>
    public const int DistanceCodes = 32;

    /// <summary>
    /// Decode complete members into a separate destination and return their combined length.
    /// The remaining work reflects every attempted member, including a rejected one.
    /// A decode failure clears the entire output. Invalid arguments and disabled builds preserve it.
    /// </summary>
    /// <param name="encoded">One or more complete gzip members.</param>
    /// <param name="output">Separate buffer for concatenated uncompressed bytes.</param>
    /// <param name="remaining">Work units available on entry and left on return.</param>
    /// <returns>Total uncompressed bytes written across all members.</returns>
    /// <exception cref="ArgumentException">Invalid encoding or overlapping storage.</exception>
    /// <exception cref="OverflowException">The output capacity or work allowance ran out.</exception>
    /// <exception cref="NotSupportedException">The decoder or compression method is unavailable.</exception>
    public static int Decode(ReadOnlySpan<byte> encoded, Span<byte> output, ref nuint remaining)
    {
        NativeAbi.CheckAbi();
        fixed (byte* source = encoded)
        fixed (byte* data = output)
        fixed (nuint* work = &remaining)
        {
            nuint written;
            NativeWorkspace destination = new() { Data = data, Capacity = (nuint)output.Length };
            int status = NativeCrypto.TC_FFI_gzip_decode(new NativeBytes(source, encoded.Length),
                work, destination, &written);
            if (status == FfiStatus.Unsupported)
                throw new NotSupportedException("GZIP decoding or the requested compression method is unavailable.");
            FfiStatus.CheckEncoding(status, "GZIP");
            return checked((int)written);
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_gzip_decode(NativeBytes input, nuint* work,
        NativeWorkspace output, nuint* written);
}
