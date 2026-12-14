// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>
/// RFC 5297 AES-SIV with a combined CMAC and CTR key. Keep each associated-data
/// component stable during the call. Empty components count and order matters.
/// </summary>
public static unsafe class AesSiv
{
    /// <summary>The exact detached synthetic IV length in bytes.</summary>
    public const int TagSize = 16;

    /// <summary>The maximum number of associated-data components per message.</summary>
    public const int MaxAssociatedData = 126;

    /// <summary>Check encryption support for a combined key length in bytes.</summary>
    public static bool CanSeal(int keyLength)
    {
        NativeAbi.CheckAbi();
        return keyLength > 0 && NativeCrypto.TC_FFI_siv_can_seal((nuint)keyLength) != 0;
    }

    /// <summary>Check decryption support for a combined key length in bytes.</summary>
    public static bool CanOpen(int keyLength)
    {
        NativeAbi.CheckAbi();
        return keyLength > 0 && NativeCrypto.TC_FFI_siv_can_open((nuint)keyLength) != 0;
    }

    /// <summary>Write one ciphertext byte per input byte and the separate 16-byte tag.</summary>
    public static void Seal(ReadOnlySpan<byte> key, ReadOnlySpan<ReadOnlyMemory<byte>> associatedData,
        ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag)
    {
        fixed (byte* iv = tag)
            Transform(true, key, associatedData, plaintext, ciphertext, iv, tag.Length);
    }

    /// <summary>
    /// Authenticate before consuming output. A mismatch clears the affected plaintext bytes
    /// and returns false. Text buffers may be identical for in-place opening.
    /// </summary>
    public static bool TryOpen(ReadOnlySpan<byte> key, ReadOnlySpan<ReadOnlyMemory<byte>> associatedData,
        ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext)
    {
        fixed (byte* iv = tag)
            return Transform(false, key, associatedData, ciphertext, plaintext, iv, tag.Length);
    }

    private static bool Transform(bool seal, ReadOnlySpan<byte> key,
        ReadOnlySpan<ReadOnlyMemory<byte>> associatedData, ReadOnlySpan<byte> text,
        Span<byte> output, byte* tag, int tagLength)
    {
        NativeAbi.CheckAbi();
        if (associatedData.Length > MaxAssociatedData)
            throw new ArgumentOutOfRangeException(nameof(associatedData));

        using var pins = new PinnedParts(associatedData);
        fixed (NativeBytes* parts = pins.Descriptors)
        fixed (byte* k = key)
        fixed (byte* input = text)
        fixed (byte* result = output)
        {
            int status = seal
                ? NativeCrypto.TC_FFI_siv_seal(k, (nuint)key.Length, parts, (nuint)associatedData.Length,
                    input, (nuint)text.Length, result, (nuint)output.Length, tag, (nuint)tagLength)
                : NativeCrypto.TC_FFI_siv_open(k, (nuint)key.Length, parts, (nuint)associatedData.Length,
                    input, (nuint)text.Length, tag, (nuint)tagLength, result, (nuint)output.Length);
            if (!seal)
                return FfiStatus.TryResult(status, "AES-SIV open", outputLimit: true);
            FfiStatus.Check(status, "AES-SIV seal", outputLimit: true);
            return true;
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_siv_can_seal(nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_siv_can_open(nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_siv_seal(byte* key, nuint keyLength, NativeBytes* ad,
        nuint count, byte* plaintext, nuint length, byte* ciphertext, nuint capacity,
        byte* tag, nuint tagLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_siv_open(byte* key, nuint keyLength, NativeBytes* ad,
        nuint count, byte* ciphertext, nuint length, byte* tag, nuint tagLength,
        byte* plaintext, nuint capacity);
}
