// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Cipher shared by the master key and the diversified card key.</summary>
public enum An10922Algorithm : uint
{
    /// <summary>AES with a 16-byte key.</summary>
    Aes128 = 1,
    /// <summary>Two-key TDEA with a 16-byte key.</summary>
    Tdea2Key = 2,
    /// <summary>Three-key TDEA with a 24-byte key.</summary>
    Tdea3Key = 3,
}

/// <summary>NXP AN10922 symmetric key diversification.</summary>
public static unsafe class An10922
{
    /// <summary>Return the master and card key length in bytes, or zero when unavailable.</summary>
    public static int GetSize(An10922Algorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_an10922_size(algorithm));
    }

    /// <summary>Write a card key to a disjoint destination and return the byte count.
    /// Supply 1..31 input bytes for AES or 1..15 for TDEA. Failure leaves output unchanged.</summary>
    public static int Diversify(An10922Algorithm algorithm, ReadOnlySpan<byte> masterKey,
        ReadOnlySpan<byte> input, Span<byte> output)
    {
        int size = GetSize(algorithm);
        if (size == 0)
            throw new NotSupportedException("AN10922 unavailable.");
        fixed (byte* key = masterKey)
        fixed (byte* data = input)
        fixed (byte* result = output)
            FfiStatus.Check(NativeCrypto.TC_FFI_an10922_diversify(algorithm, key,
                (nuint)masterKey.Length, data, (nuint)input.Length, result, (nuint)output.Length),
                "AN10922", outputLimit: true);
        return size;
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_an10922_size(An10922Algorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_an10922_diversify(An10922Algorithm algorithm,
        byte* masterKey, nuint masterKeyLength, byte* input, nuint inputLength,
        byte* output, nuint capacity);
}
