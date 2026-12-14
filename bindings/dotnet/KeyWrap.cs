// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>AES key wrapping modes defined by SP 800-38F.</summary>
public enum KeyWrapMode : uint
{
    /// <summary>RFC 3394, at least two complete eight-byte blocks.</summary>
    Kw = 1,
    /// <summary>RFC 5649, padded key wrapping.</summary>
    Kwp = 2,
}

/// <summary>Wrap and authenticate key material. All sizes are in bytes.</summary>
public static unsafe class KeyWrap
{
    /// <summary>Check encryption support for a key encryption key length.</summary>
    /// <param name="mode">KW for whole key blocks or KWP for padded key data.</param>
    /// <param name="kekLength">AES key encryption key length in bytes.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool CanWrap(KeyWrapMode mode, int kekLength)
    {
        NativeAbi.CheckAbi();
        return kekLength > 0 && NativeCrypto.TC_FFI_key_can_wrap(mode, (nuint)kekLength) != 0;
    }

    /// <summary>Check decryption support for a key encryption key length.</summary>
    /// <param name="mode">KW for whole key blocks or KWP for padded key data.</param>
    /// <param name="kekLength">AES key encryption key length in bytes.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool CanUnwrap(KeyWrapMode mode, int kekLength)
    {
        NativeAbi.CheckAbi();
        return kekLength > 0 && NativeCrypto.TC_FFI_key_can_unwrap(mode, (nuint)kekLength) != 0;
    }

    /// <summary>Measure the wrapped key before allocating its destination.</summary>
    /// <param name="mode">KW for whole key blocks or KWP for padded key data.</param>
    /// <param name="length">Unwrapped key data length in bytes.</param>
    /// <returns>Required ciphertext bytes, or zero for invalid or unsupported input.</returns>
    public static int GetWrappedSize(KeyWrapMode mode, int length)
    {
        NativeAbi.CheckAbi();
        return length > 0 ? checked((int)NativeCrypto.TC_FFI_key_wrap_size(mode, (nuint)length)) : 0;
    }

    /// <summary>Size the workspace for <see cref="TryUnwrap"/> before decrypting.</summary>
    /// <param name="mode">KW for whole key blocks or KWP for padded key data.</param>
    /// <param name="length">Wrapped key length in bytes.</param>
    /// <returns>
    /// Required workspace bytes including any padding. Zero indicates invalid or unsupported input.
    /// </returns>
    public static int GetUnwrappedCapacity(KeyWrapMode mode, int length)
    {
        NativeAbi.CheckAbi();
        return length > 0 ? checked((int)NativeCrypto.TC_FFI_key_unwrap_size(mode, (nuint)length)) : 0;
    }

    /// <summary>Wrap and authenticate key material under an AES key encryption key.</summary>
    /// <param name="mode">KW for whole key blocks or KWP for padded key data.</param>
    /// <param name="kek">AES key encryption key.</param>
    /// <param name="data">Key material to protect.</param>
    /// <param name="output">Destination sized by <see cref="GetWrappedSize"/>.</param>
    /// <returns>Number of bytes written.</returns>
    /// <exception cref="ArgumentException">
    /// A key or message length is invalid, buffers overlap or the output is too short.
    /// </exception>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    public static int Wrap(KeyWrapMode mode, ReadOnlySpan<byte> kek, ReadOnlySpan<byte> data,
        Span<byte> output)
    {
        int size = GetWrappedSize(mode, data.Length);
        fixed (byte* k = kek)
        fixed (byte* d = data)
        fixed (byte* o = output)
            Check(NativeCrypto.TC_FFI_key_wrap(mode, k, (nuint)kek.Length, d, (nuint)data.Length,
                o, (nuint)output.Length));
        return size;
    }

    /// <summary>Check integrity before using recovered key data. A mismatch clears the workspace.</summary>
    /// <param name="mode">KW for whole key blocks or KWP for padded key data.</param>
    /// <param name="kek">AES key encryption key.</param>
    /// <param name="data">Complete wrapped key.</param>
    /// <param name="output">
    /// Private workspace sized by <see cref="GetUnwrappedCapacity"/>. Clear after using the recovered key.
    /// </param>
    /// <param name="written">Actual key length in bytes on success, excluding padding.</param>
    /// <returns>True if integrity and padding checks pass. Use only the first written bytes.</returns>
    /// <exception cref="ArgumentException">
    /// A key or message length is invalid, buffers overlap or the output is too short.
    /// </exception>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    public static bool TryUnwrap(KeyWrapMode mode, ReadOnlySpan<byte> kek, ReadOnlySpan<byte> data,
        Span<byte> output, out int written)
    {
        NativeAbi.CheckAbi();
        nuint length = 0;
        int status;
        fixed (byte* k = kek)
        fixed (byte* d = data)
        fixed (byte* o = output)
            status = NativeCrypto.TC_FFI_key_unwrap(mode, k, (nuint)kek.Length, d,
                (nuint)data.Length, o, (nuint)output.Length, &length);
        written = 0;
        if (!FfiStatus.TryResult(status, "Key unwrap", outputLimit: true))
            return false;
        written = checked((int)length);
        return true;
    }

    private static void Check(int status) =>
        FfiStatus.Check(status, "Key wrap", outputLimit: true);
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_key_can_wrap(KeyWrapMode mode, nuint kekLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_key_can_unwrap(KeyWrapMode mode, nuint kekLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_key_wrap_size(KeyWrapMode mode, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_key_unwrap_size(KeyWrapMode mode, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_key_wrap(KeyWrapMode mode, byte* kek, nuint kekLength,
        byte* data, nuint length, byte* output, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_key_unwrap(KeyWrapMode mode, byte* kek, nuint kekLength,
        byte* data, nuint length, byte* output, nuint capacity, nuint* written);
}
