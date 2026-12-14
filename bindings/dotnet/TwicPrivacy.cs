// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Source of a TWIC Privacy Key (TPK), TWIC Part 2 v5 sections 4.6.2 and 4.9.</summary>
public enum TwicKeyEncoding : uint
{
    /// <summary>Complete binary DFC101 container.</summary>
    Card = 0,
    /// <summary>Hexadecimal ZTA field from the decoded barcode.</summary>
    BarcodeHex = 1,
    /// <summary>Binary C0, C1 and C2 fields after removing the enclosing tag and length.</summary>
    Contents = 2
}

/// <summary>Read a TWIC Privacy Key and transform a TWIC private object in place.</summary>
/// <remarks>
/// Keep the key separate from the object. Clear both after use. The TWIC object cipher
/// provides confidentiality only. Authenticate recovered data separately before use.
/// </remarks>
public static unsafe class TwicPrivacy
{
    /// <summary>Length of a TWIC AES-128 privacy key in bytes.</summary>
    public const int KeySize = 16;

    /// <summary>Write the decoded key to a disjoint destination and return the byte count.</summary>
    /// <param name="encoding">Format used to store the privacy key.</param>
    /// <param name="input">Encoded key material to decode.</param>
    /// <param name="key">Separate destination for the decoded key. Clear after use.</param>
    /// <returns>Number of bytes written.</returns>
    /// <exception cref="ArgumentException">Malformed input, short destination or overlap.</exception>
    /// <exception cref="OverflowException">The binary container exceeds the parser limit.</exception>
    /// <exception cref="NotSupportedException">The encoding, algorithm or key length is unavailable.</exception>
    public static int ReadKey(TwicKeyEncoding encoding, ReadOnlySpan<byte> input, Span<byte> key)
    {
        NativeAbi.CheckAbi();
        fixed (byte* data = input)
        fixed (byte* output = key)
        {
            NativeWorkspace destination = new() { Data = output, Capacity = (nuint)key.Length };
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_twic_tpk_read(
                new NativeBytes(data, input.Length), encoding, destination), "TWIC privacy key",
                outputLimit: key.Length < KeySize);
        }
        return KeySize;
    }

    /// <summary>
    /// Encrypt the first plaintextLength bytes and return the padded byte count.
    /// Reserve up to 16 extra bytes. Aligned and empty inputs gain a full block.
    /// </summary>
    /// <param name="key">Decoded TWIC privacy key.</param>
    /// <param name="buffer">Writable plaintext followed by room for up to 16 padding bytes.</param>
    /// <param name="plaintextLength">Number of input bytes before padding.</param>
    /// <returns>Ciphertext length in bytes including encrypted padding.</returns>
    /// <exception cref="ArgumentException">Invalid key or length, short destination or overlap.</exception>
    /// <exception cref="InvalidOperationException">Encryption failed and the padded region was cleared.</exception>
    /// <exception cref="NotSupportedException">TWIC object encryption is disabled.</exception>
    public static int Encrypt(ReadOnlySpan<byte> key, Span<byte> buffer, int plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        NativeAbi.CheckAbi();
        fixed (byte* bytes = key)
        fixed (byte* data = buffer)
        {
            nuint written;
            NativeWorkspace output = new() { Data = data, Capacity = (nuint)buffer.Length };
            FfiStatus.Check(NativeCrypto.TC_FFI_twic_object_encrypt(new NativeBytes(bytes, key.Length),
                output, (nuint)plaintextLength, &written), "TWIC object encryption", outputLimit: true);
            return checked((int)written);
        }
    }

    /// <summary>
    /// Decrypt the complete BC value, clear the PKCS#7 padding and return the plaintext length.
    /// Pass only the ciphertext bytes. A valid padding check does not authenticate the object.
    /// </summary>
    /// <param name="key">Decoded TWIC privacy key.</param>
    /// <param name="ciphertext">Complete encrypted BC value. The clear bytes replace it in place.</param>
    /// <returns>Unpadded plaintext length in bytes. Authenticate the object separately.</returns>
    /// <exception cref="ArgumentException">Invalid key, empty or unaligned ciphertext, or overlap.</exception>
    /// <exception cref="InvalidOperationException">Decryption or padding failed and the span was cleared.</exception>
    /// <exception cref="NotSupportedException">TWIC object decryption is disabled.</exception>
    public static int Decrypt(ReadOnlySpan<byte> key, Span<byte> ciphertext)
    {
        NativeAbi.CheckAbi();
        fixed (byte* bytes = key)
        fixed (byte* data = ciphertext)
        {
            nuint written;
            NativeWorkspace output = new() { Data = data, Capacity = (nuint)ciphertext.Length };
            FfiStatus.Check(NativeCrypto.TC_FFI_twic_object_decrypt(new NativeBytes(bytes, key.Length),
                output, &written), "TWIC object decryption");
            return checked((int)written);
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_tpk_read(NativeBytes input, TwicKeyEncoding encoding,
        NativeWorkspace key);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_object_encrypt(NativeBytes key, NativeWorkspace buffer,
        nuint plaintextLength, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_object_decrypt(NativeBytes key, NativeWorkspace ciphertext,
        nuint* written);
}
