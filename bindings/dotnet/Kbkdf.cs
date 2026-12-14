// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Independently selectable SP 800-108r1 derivation modes.</summary>
public enum KbkdfMode : uint
{
    /// <summary>Counter mode, section 4.1.</summary>
    Counter = 1,
    /// <summary>Feedback mode, section 4.2.</summary>
    Feedback = 2,
    /// <summary>Double-pipeline mode, section 4.3.</summary>
    Pipeline = 3,
}

/// <summary>Width of the big-endian iteration counter in bits.</summary>
public enum KbkdfCounterWidth : uint
{
    /// <summary>Omit the counter in feedback or double-pipeline mode.</summary>
    None = 0,
    /// <summary>8 bits, up to 255 blocks.</summary>
    Bits8 = 8,
    /// <summary>16 bits.</summary>
    Bits16 = 16,
    /// <summary>24 bits.</summary>
    Bits24 = 24,
    /// <summary>32 bits.</summary>
    Bits32 = 32,
}

/// <summary>Position relative to the iteration value, K(i-1) in feedback or A(i) in double-pipeline mode.</summary>
public enum KbkdfCounterLocation : uint
{
    /// <summary>Omit the counter. Requires a width of None.</summary>
    None = 0,
    /// <summary>Before the iteration value.</summary>
    BeforeIteration = 1,
    /// <summary>Between the iteration value and the fixed input.</summary>
    AfterIteration = 2,
    /// <summary>After the fixed input.</summary>
    AfterFixedInput = 3,
}

/// <summary>SP 800-108r1 key-based derivation with HMAC or CMAC.</summary>
/// <remarks>
/// Each derivation fills a nonempty output span disjoint from all inputs. The key must
/// be nonempty and have a supported length for the selected MAC. Empty keys or destinations,
/// invalid counter options and invalid fixed input arguments raise ArgumentException.
/// A failed derivation, including counter exhaustion or overlap, raises InvalidOperationException.
/// Discard output on failure.
/// Unavailable operations raise NotSupportedException. When using CMAC,
/// review the key control mitigations in SP 800-108r1 section 6.7 and Appendix B.
/// </remarks>
public static unsafe class Kbkdf
{
    /// <summary>Return whether the native build supports this MAC and derivation mode.</summary>
    /// <param name="algorithm">MAC used as the derivation function.</param>
    /// <param name="mode">Counter, feedback or double-pipeline construction.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool IsAvailable(MacAlgorithm algorithm, KbkdfMode mode)
    {
        NativeAbi.CheckAbi();
        return NativeCrypto.TC_FFI_kbkdf_available(algorithm, mode) != 0;
    }

    /// <summary>Return the required encoded size for label and context lengths in bytes.</summary>
    /// <param name="labelLength">Label length in bytes before the separator.</param>
    /// <param name="contextLength">Context length in bytes.</param>
    /// <returns>Bytes required by WriteFixedInput, including separator and length field.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The label or context length is negative.</exception>
    public static int GetFixedInputSize(int labelLength, int contextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(labelLength);
        ArgumentOutOfRangeException.ThrowIfNegative(contextLength);
        return checked(labelLength + 1 + contextLength + 4);
    }

    /// <summary>
    /// Write Label || 00 || Context || [L]32 to a disjoint destination and return the byte count.
    /// Label must contain no zero bytes. Pass the intended derived length in bytes (1 to 536870911).
    /// The encoding stores L in bits, big-endian.
    /// </summary>
    /// <param name="label">Purpose of the derived key, without zero bytes.</param>
    /// <param name="context">Protocol-specific context bytes.</param>
    /// <param name="derivedBytes">Requested key material in bytes, converted to bits in the encoding.</param>
    /// <param name="destination">Separate output sized by GetFixedInputSize.</param>
    /// <returns>Number of bytes written.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The requested number of bytes is negative.</exception>
    public static int WriteFixedInput(ReadOnlySpan<byte> label, ReadOnlySpan<byte> context,
        int derivedBytes, Span<byte> destination)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(derivedBytes);
        int size = GetFixedInputSize(label.Length, context.Length);
        NativeAbi.CheckAbi();
        fixed (byte* l = label)
        fixed (byte* c = context)
        fixed (byte* result = destination)
            Check(NativeCrypto.TC_FFI_kbkdf_fixed_input(l, (nuint)label.Length, c, (nuint)context.Length,
                (nuint)derivedBytes, result, (nuint)destination.Length));
        return size;
    }

    /// <summary>
    /// Derive using a counter between two fixed input spans. Either span may be empty.
    /// Select a width of 8, 16, 24 or 32 bits.
    /// </summary>
    /// <param name="algorithm">MAC used as the derivation function.</param>
    /// <param name="key">Input key for the selected MAC.</param>
    /// <param name="beforeCounter">Fixed bytes preceding the counter, possibly empty.</param>
    /// <param name="afterCounter">Fixed bytes following the counter, possibly empty.</param>
    /// <param name="output">Separate destination. Its length sets the number of bytes to derive.</param>
    /// <param name="counterWidth">Width of the encoded counter in bits.</param>
    public static void DeriveCounter(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> beforeCounter, ReadOnlySpan<byte> afterCounter, Span<byte> output,
        KbkdfCounterWidth counterWidth = KbkdfCounterWidth.Bits32) =>
        Derive(algorithm, KbkdfMode.Counter, counterWidth, KbkdfCounterLocation.None,
            key, beforeCounter, afterCounter, output);

    /// <summary>
    /// Derive with feedback from an optionally empty IV. To include a counter, specify both
    /// its width and location.
    /// </summary>
    /// <param name="algorithm">MAC used as the derivation function.</param>
    /// <param name="key">Input key for the selected MAC.</param>
    /// <param name="iv">Initial feedback value. An empty span omits it.</param>
    /// <param name="fixedInput">Fixed derivation data, typically encoded by WriteFixedInput.</param>
    /// <param name="output">Separate destination. Its length sets the number of bytes to derive.</param>
    /// <param name="counterWidth">Width of the encoded counter in bits.</param>
    /// <param name="counterLocation">Position of the optional counter relative to the other inputs.</param>
    public static void DeriveFeedback(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> iv, ReadOnlySpan<byte> fixedInput, Span<byte> output,
        KbkdfCounterWidth counterWidth = KbkdfCounterWidth.None,
        KbkdfCounterLocation counterLocation = KbkdfCounterLocation.None) =>
        Derive(algorithm, KbkdfMode.Feedback, counterWidth, counterLocation,
            key, iv, fixedInput, output);

    /// <summary>
    /// Derive in double-pipeline mode. To include a counter, specify both its width and location.
    /// </summary>
    /// <param name="algorithm">MAC used as the derivation function.</param>
    /// <param name="key">Input key for the selected MAC.</param>
    /// <param name="fixedInput">Fixed derivation data, typically encoded by WriteFixedInput.</param>
    /// <param name="output">Separate destination. Its length sets the number of bytes to derive.</param>
    /// <param name="counterWidth">Width of the encoded counter in bits.</param>
    /// <param name="counterLocation">Position of the optional counter relative to the other inputs.</param>
    public static void DerivePipeline(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> fixedInput, Span<byte> output,
        KbkdfCounterWidth counterWidth = KbkdfCounterWidth.None,
        KbkdfCounterLocation counterLocation = KbkdfCounterLocation.None) =>
        Derive(algorithm, KbkdfMode.Pipeline, counterWidth, counterLocation,
            key, default, fixedInput, output);

    private static void Derive(MacAlgorithm algorithm, KbkdfMode mode, KbkdfCounterWidth counterWidth,
        KbkdfCounterLocation counterLocation, ReadOnlySpan<byte> key, ReadOnlySpan<byte> first,
        ReadOnlySpan<byte> fixedInput, Span<byte> output)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* prefix = first)
        fixed (byte* input = fixedInput)
        fixed (byte* result = output)
            Check(NativeCrypto.TC_FFI_kbkdf_derive(algorithm, mode, counterWidth, counterLocation,
                k, (nuint)key.Length, prefix, (nuint)first.Length, input, (nuint)fixedInput.Length,
                result, (nuint)output.Length));
    }

    private static void Check(int status) =>
        FfiStatus.Check(status, "KBKDF");
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_kbkdf_available(MacAlgorithm algorithm, KbkdfMode mode);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_kbkdf_fixed_input(byte* label, nuint labelLength,
        byte* context, nuint contextLength, nuint derivedBytes, byte* output, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_kbkdf_derive(MacAlgorithm algorithm, KbkdfMode mode,
        KbkdfCounterWidth counterWidth, KbkdfCounterLocation counterLocation, byte* key,
        nuint keyLength, byte* first, nuint firstLength, byte* fixedInput, nuint fixedLength,
        byte* output, nuint length);
}
