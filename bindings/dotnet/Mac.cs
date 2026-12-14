// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Operation to query for a message authentication algorithm.</summary>
public enum MacOperation : uint
{
    /// <summary>One-shot tag generation.</summary>
    Generate = 1,
    /// <summary>One-shot tag verification.</summary>
    Verify = 2,
    /// <summary>Incremental tag generation.</summary>
    Stream = 3,
}

/// <summary>Message authentication algorithms. Query each operation independently.</summary>
public enum MacAlgorithm : uint
{
    /// <summary>HMAC-SHA-1 for legacy protocols.</summary>
    HmacSha1 = 1,
    /// <summary>HMAC-SHA-224.</summary>
    HmacSha224,
    /// <summary>HMAC-SHA-256.</summary>
    HmacSha256,
    /// <summary>HMAC-SHA-384.</summary>
    HmacSha384,
    /// <summary>HMAC-SHA-512.</summary>
    HmacSha512,
    /// <summary>AES-CMAC.</summary>
    AesCmac,
    /// <summary>DES or TDEA CMAC for legacy protocols.</summary>
    DesCmac,
    /// <summary>Dynamic AES-CMAC. Use IncrementalMac and Mac.Verify with full 16-byte tags.</summary>
    AesDynamicCmac,
}

/// <summary>Use the protocol's fixed tag length for generation and verification.</summary>
public static unsafe class Mac
{
    /// <summary>Minimum one-shot tag bytes, or zero if neither direction supports this policy.</summary>
    public static int GetMinimumSize(MacAlgorithm algorithm, bool shortTag = false)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_mac_minimum_size(algorithm, shortTag ? 1u : 0u));
    }

    /// <summary>Return the full generation size in bytes, or zero when unavailable.</summary>
    public static int GetGenerationSize(MacAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_mac_generate_size(algorithm));
    }

    /// <summary>Return the full verification size in bytes, or zero when unavailable.</summary>
    public static int GetVerificationSize(MacAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_mac_verify_size(algorithm));
    }

    /// <summary>Fill the entire tag span. Short tags require explicit selection.</summary>
    public static void Compute(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> message, Span<byte> tag, bool shortTag = false)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* m = message)
        fixed (byte* t = tag)
            Check(NativeCrypto.TC_FFI_mac_generate(algorithm, shortTag ? 1u : 0u,
                k, (nuint)key.Length, m, (nuint)message.Length, t, (nuint)tag.Length));
    }

    /// <summary>Return false for a mismatched tag. Check the protocol length before calling.</summary>
    public static bool Verify(MacAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> message, ReadOnlySpan<byte> tag, bool shortTag = false)
    {
        NativeAbi.CheckAbi();
        fixed (byte* k = key)
        fixed (byte* m = message)
        fixed (byte* t = tag)
            return CheckVerification(NativeCrypto.TC_FFI_mac_verify(algorithm, shortTag ? 1u : 0u,
                k, (nuint)key.Length, m, (nuint)message.Length, t, (nuint)tag.Length));
    }

    internal static bool CheckVerification(int status) =>
        FfiStatus.TryResult(status, "MAC verification");

    internal static void Check(int status) =>
        FfiStatus.Check(status, "MAC");
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_mac_minimum_size(MacAlgorithm algorithm, uint policy);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_mac_generate_size(MacAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_mac_verify_size(MacAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_mac_generate(MacAlgorithm algorithm, uint policy,
        byte* key, nuint keyLength, byte* message, nuint messageLength, byte* tag, nuint tagLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_mac_verify(MacAlgorithm algorithm, uint policy,
        byte* key, nuint keyLength, byte* message, nuint messageLength, byte* tag, nuint tagLength);
}
