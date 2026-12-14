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
    /// <param name="algorithm">AES or TDEA diversification method used by the card.</param>
    /// <returns>Key length in bytes, or zero if the method is disabled.</returns>
    public static int GetSize(An10922Algorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_an10922_size(algorithm));
    }

    /// <summary>Diversify a master key for one card. Failure leaves the destination unchanged.</summary>
    /// <param name="algorithm">AES or TDEA diversification method used by the card.</param>
    /// <param name="masterKey">Master key of the selected width.</param>
    /// <param name="input">
    /// Card-specific data excluding the prefix. Use 1–31 bytes for AES or 1–15 for TDEA.
    /// </param>
    /// <param name="output">Separate destination sized with GetSize.</param>
    /// <returns>Number of bytes written.</returns>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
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
