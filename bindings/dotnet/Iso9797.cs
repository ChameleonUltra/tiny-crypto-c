// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Legacy ISO 9797-1 MAC profiles.</summary>
public enum Iso9797Algorithm : uint
{
    /// <summary>Algorithm 1 with a 16- or 24-byte TDEA key bundle.</summary>
    Algorithm1 = 1,
    /// <summary>Algorithm 3, the retail MAC with a 16-byte key bundle.</summary>
    Algorithm3 = 3,
    /// <summary>Three-key extension of Algorithm 3 with a 24-byte key bundle.</summary>
    Algorithm3ThreeKeyExtension = 0x103,
}

/// <summary>ISO 9797-1 padding for eight-byte blocks.</summary>
public enum Iso9797Padding : uint
{
    /// <summary>Require a nonempty message of complete blocks.</summary>
    None = 0,
    /// <summary>Pad a partial or empty block with zeros.</summary>
    Method1 = 1,
    /// <summary>Append 0x80 and then zeros to a block boundary.</summary>
    Method2 = 2,
}

/// <summary>One-shot ISO 9797-1 authentication for legacy protocols.</summary>
/// <remarks>
/// Use the full eight-byte tag, or select shortTag for its leading four to seven bytes.
/// Enforce the protocol tag length before verification. For streaming, use <see cref="IncrementalMac"/>.
/// </remarks>
public static unsafe class Iso9797
{
    /// <summary>Full ISO 9797-1 tag size for these profiles.</summary>
    public const int TagLengthInBytes = 8;

    /// <summary>Check the operation, algorithm, padding and key length in bytes.</summary>
    /// <param name="operation">Generate or verify a tag.</param>
    /// <param name="algorithm">ISO 9797-1 MAC algorithm.</param>
    /// <param name="padding">Padding rule agreed with the peer.</param>
    /// <param name="keyLength">Key length in bytes.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The key length is negative.</exception>
    public static bool IsAvailable(MacOperation operation, Iso9797Algorithm algorithm,
        Iso9797Padding padding, int keyLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(keyLength);
        NativeAbi.CheckAbi();
        return NativeCrypto.TC_FFI_iso9797_available(operation, algorithm, padding, (nuint)keyLength) != 0;
    }

    /// <summary>Fill the tag span. Keep the output separate from both inputs.</summary>
    /// <param name="algorithm">ISO 9797-1 MAC algorithm.</param>
    /// <param name="padding">Padding rule agreed with the peer.</param>
    /// <param name="key">Secret authentication key.</param>
    /// <param name="message">Complete bytes to authenticate.</param>
    /// <param name="tag">Destination for the tag. Its length selects the transmitted tag size.</param>
    /// <param name="shortTag">Allow a short tag only when the protocol permits one.</param>
    /// <exception cref="ArgumentException">
    /// The tag length or another argument violates the selected MAC policy.
    /// </exception>
    public static void Compute(Iso9797Algorithm algorithm, Iso9797Padding padding,
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, Span<byte> tag, bool shortTag = false)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* m = message)
        fixed (byte* t = tag)
            Mac.Check(NativeCrypto.TC_FFI_iso9797_generate(algorithm, padding, shortTag ? 1u : 0u,
                k, (nuint)key.Length, m, (nuint)message.Length, t, (nuint)tag.Length));
    }

    /// <summary>Return false for a tag mismatch. Invalid lengths raise an argument exception.</summary>
    /// <param name="algorithm">ISO 9797-1 MAC algorithm.</param>
    /// <param name="padding">Padding rule agreed with the peer.</param>
    /// <param name="key">Secret authentication key.</param>
    /// <param name="message">Complete bytes to authenticate.</param>
    /// <param name="tag">Tag supplied with the message, with the length required by the protocol.</param>
    /// <param name="shortTag">Allow a short tag only when the protocol permits one.</param>
    /// <returns>True when the supplied tag matches the message. False on mismatch.</returns>
    /// <exception cref="ArgumentException">
    /// The tag length or another argument violates the selected MAC policy.
    /// </exception>
    public static bool Verify(Iso9797Algorithm algorithm, Iso9797Padding padding,
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> tag, bool shortTag = false)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* m = message)
        fixed (byte* t = tag)
            return Mac.CheckVerification(NativeCrypto.TC_FFI_iso9797_verify(algorithm, padding,
                shortTag ? 1u : 0u, k, (nuint)key.Length, m, (nuint)message.Length, t, (nuint)tag.Length));
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_iso9797_available(MacOperation operation,
        Iso9797Algorithm algorithm, Iso9797Padding padding, nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_iso9797_generate(Iso9797Algorithm algorithm,
        Iso9797Padding padding, uint policy, byte* key, nuint keyLength, byte* message,
        nuint messageLength, byte* tag, nuint tagLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_iso9797_verify(Iso9797Algorithm algorithm,
        Iso9797Padding padding, uint policy, byte* key, nuint keyLength, byte* message,
        nuint messageLength, byte* tag, nuint tagLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_iso9797_workspace_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_iso9797_init(Iso9797Algorithm algorithm, Iso9797Padding padding,
        byte* key, nuint keyLength, NativeWorkspace* workspace);
}
