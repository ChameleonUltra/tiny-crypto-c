// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>AES authenticated encryption modes.</summary>
public enum AeadMode : uint
{
    /// <summary>Galois/Counter Mode.</summary>
    Gcm = 1,
    /// <summary>Counter with CBC-MAC.</summary>
    Ccm,
    /// <summary>EAX.</summary>
    Eax,
    /// <summary>C12.22 header as nonce, empty AAD, four-byte tag and shortTag enabled.</summary>
    EaxPrime,
}

/// <summary>Use a unique nonce per key and a fixed protocol tag length.</summary>
public static unsafe class Aead
{
    /// <summary>Check encryption support for this key length in bytes.</summary>
    /// <param name="mode">Authenticated encryption mode used by both peers.</param>
    /// <param name="keyLength">Key length in bytes.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool CanSeal(AeadMode mode, int keyLength)
    {
        NativeAbi.CheckAbi();
        return keyLength > 0 && NativeCrypto.TC_FFI_aead_can_seal(mode, (nuint)keyLength) != 0;
    }

    /// <summary>Check decryption support for this key length in bytes.</summary>
    /// <param name="mode">Authenticated encryption mode used by both peers.</param>
    /// <param name="keyLength">Key length in bytes.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool CanOpen(AeadMode mode, int keyLength)
    {
        NativeAbi.CheckAbi();
        return keyLength > 0 && NativeCrypto.TC_FFI_aead_can_open(mode, (nuint)keyLength) != 0;
    }

    /// <summary>Encrypt one message and produce a separate authentication tag.</summary>
    /// <param name="mode">Authenticated encryption mode used by both peers.</param>
    /// <param name="key">AES key for this message.</param>
    /// <param name="nonce">Nonce unique under this key. EAX Prime uses the C12.22 header.</param>
    /// <param name="aad">Authenticated but unencrypted bytes. Use an empty span with EAX Prime.</param>
    /// <param name="plaintext">Message bytes to encrypt.</param>
    /// <param name="ciphertext">Destination with room for one byte per plaintext byte.</param>
    /// <param name="tag">Destination for the tag. Its length selects the transmitted tag size.</param>
    /// <param name="shortTag">Allow a short tag only when the protocol permits one.</param>
    /// <exception cref="ArgumentException">
    /// A key, tag, buffer length or overlap violates the selected mode’s requirements.
    /// </exception>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    public static void Seal(AeadMode mode, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext,
        Span<byte> tag, bool shortTag = false)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* n = nonce)
        fixed (byte* a = aad)
        fixed (byte* p = plaintext)
        fixed (byte* c = ciphertext)
        fixed (byte* t = tag)
            Check(NativeCrypto.TC_FFI_aead_seal(mode, shortTag ? 1u : 0u,
                k, (nuint)key.Length, n, (nuint)nonce.Length, a, (nuint)aad.Length,
                p, (nuint)plaintext.Length, c, (nuint)ciphertext.Length, t, (nuint)tag.Length));
    }

    /// <summary>
    /// Verify the tag and decrypt the message. A mismatch clears the affected plaintext bytes.
    /// </summary>
    /// <param name="mode">Authenticated encryption mode used by both peers.</param>
    /// <param name="key">AES key for this message.</param>
    /// <param name="nonce">Nonce unique under this key. EAX Prime uses the C12.22 header.</param>
    /// <param name="aad">Authenticated but unencrypted bytes. Use an empty span with EAX Prime.</param>
    /// <param name="ciphertext">Encrypted message without the tag.</param>
    /// <param name="tag">Tag supplied with the message, with the length required by the protocol.</param>
    /// <param name="plaintext">
    /// Destination with room for one byte per ciphertext byte. Consume it only on success.
    /// </param>
    /// <param name="shortTag">Allow a short tag only when the protocol permits one.</param>
    /// <returns>True on successful authentication. False on tag mismatch.</returns>
    /// <exception cref="ArgumentException">
    /// A key, tag, buffer length or overlap violates the selected mode’s requirements.
    /// </exception>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    public static bool TryOpen(AeadMode mode, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag,
        Span<byte> plaintext, bool shortTag = false)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* n = nonce)
        fixed (byte* a = aad)
        fixed (byte* p = plaintext)
        fixed (byte* c = ciphertext)
        fixed (byte* t = tag)
        {
            int status = NativeCrypto.TC_FFI_aead_open(mode, shortTag ? 1u : 0u,
                k, (nuint)key.Length, n, (nuint)nonce.Length, a, (nuint)aad.Length,
                c, (nuint)ciphertext.Length, t, (nuint)tag.Length, p, (nuint)plaintext.Length);
            return FfiStatus.TryResult(status, "AEAD open", outputLimit: true);
        }
    }

    private static void Check(int status) =>
        FfiStatus.Check(status, "AEAD", outputLimit: true);
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_aead_can_seal(AeadMode mode, nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_aead_can_open(AeadMode mode, nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_aead_seal(AeadMode mode, uint policy,
        byte* key, nuint keyLength, byte* nonce, nuint nonceLength, byte* aad, nuint aadLength,
        byte* plaintext, nuint length, byte* ciphertext, nuint capacity, byte* tag, nuint tagLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_aead_open(AeadMode mode, uint policy,
        byte* key, nuint keyLength, byte* nonce, nuint nonceLength, byte* aad, nuint aadLength,
        byte* ciphertext, nuint length, byte* tag, nuint tagLength, byte* plaintext, nuint capacity);
}
