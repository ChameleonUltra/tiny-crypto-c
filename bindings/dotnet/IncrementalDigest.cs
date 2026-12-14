// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Sequential BLAKE2 variants with configurable output lengths.</summary>
public enum Blake2Algorithm : uint
{
    /// <summary>Accepts up to 64 key bytes and 1 to 64 digest bytes.</summary>
    Blake2b = 7,
    /// <summary>Accepts up to 32 key bytes and 1 to 32 digest bytes.</summary>
    Blake2s = 8
}

/// <summary>Hashes successive chunks of one message using an exclusively owned native workspace.</summary>
/// <remarks>
/// Use one instance per message and append chunks in order. Successful finalization consumes
/// the instance. Dispose an unfinished instance to wipe its state. MD5 and SHA-1 are for
/// legacy interoperability only.
/// </remarks>
public sealed unsafe class IncrementalDigest : IDisposable
{
    private readonly IncrementalState state;

    /// <summary>Return the streaming digest length in bytes, or zero when streaming is disabled.</summary>
    /// <param name="algorithm">Digest to compute over the complete message.</param>
    /// <returns>Digest size in bytes, or zero if streaming is disabled.</returns>
    public static int GetSize(DigestAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_hash_size(algorithm));
    }

    /// <summary>Number of bytes written on successful finalization.</summary>
    public int HashLengthInBytes => state.OutputSize;

    /// <summary>Begin a new message with the selected algorithm.</summary>
    /// <param name="algorithm">Digest to compute over the complete message.</param>
    /// <exception cref="NotSupportedException">The native build omits this streaming algorithm.</exception>
    public IncrementalDigest(DigestAlgorithm algorithm)
    {
        state = IncrementalState.Create(algorithm, GetSize(algorithm),
            NativeCrypto.TC_FFI_hash_workspace_size(algorithm),
            default, static (id, _, _, workspace) => NativeCrypto.TC_FFI_hash_init(id, workspace),
            static (ws, _, output, size) => NativeCrypto.TC_FFI_hash_final(ws, output, size),
            NativeCrypto.TC_FFI_hash_clear);
    }

    /// <summary>Return whether the native build provides this BLAKE2 variant.</summary>
    /// <param name="algorithm">Digest to compute over the complete message.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool IsSupported(Blake2Algorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return NativeCrypto.TC_FFI_blake2_workspace_size(algorithm) != 0;
    }

    /// <summary>
    /// Begin BLAKE2 with a digest length in bytes and an optional key. The key is
    /// borrowed during construction. An empty key selects unkeyed hashing.
    /// </summary>
    /// <param name="algorithm">BLAKE2 variant defining the key and output limits.</param>
    /// <param name="digestLength">Output size in bytes, fixed at initialization.</param>
    /// <param name="key">Optional secret key. Empty selects unkeyed hashing.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// The requested digest length is zero or negative.
    /// </exception>
    public IncrementalDigest(Blake2Algorithm algorithm, int digestLength, ReadOnlySpan<byte> key = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(digestLength);
        NativeAbi.CheckAbi();
        state = IncrementalState.Create((algorithm, digestLength), digestLength,
            NativeCrypto.TC_FFI_blake2_workspace_size(algorithm), key,
            static (config, bytes, length, workspace) => NativeCrypto.TC_FFI_blake2_init(
                config.algorithm, (nuint)config.digestLength, bytes, length, workspace),
            static (ws, _, output, size) => NativeCrypto.TC_FFI_hash_final(ws, output, size),
            NativeCrypto.TC_FFI_hash_clear);
    }

    /// <summary>Append a chunk, which may be empty. The input is borrowed for this call.</summary>
    /// <param name="input">Next message bytes in order. Empty input is permitted.</param>
    /// <exception cref="ObjectDisposedException">This instance has finished or been disposed.</exception>
    public void AppendData(ReadOnlySpan<byte> input) =>
        state.Process(input, NativeCrypto.TC_FFI_hash_update);

    /// <summary>Write the digest, release the workspace and return the number of bytes written.</summary>
    /// <param name="destination">Space for the complete digest.</param>
    /// <returns>Length of the digest in bytes.</returns>
    /// <exception cref="ArgumentException">The destination is too short. Retry with a larger span.</exception>
    /// <exception cref="ObjectDisposedException">This instance has finished or been disposed.</exception>
    public int Finish(Span<byte> destination) => state.Finish(destination);

    /// <summary>
    /// Write the digest and release the workspace. A short destination returns false with zero
    /// bytes written, preserving both the destination and the pending message for a retry.
    /// </summary>
    /// <param name="destination">Space for the complete digest.</param>
    /// <param name="bytesWritten">Bytes written on success, or zero for a short destination.</param>
    /// <returns>True when the digest was written. False if more space is required.</returns>
    /// <exception cref="ObjectDisposedException">This instance has finished or been disposed.</exception>
    public bool TryFinish(Span<byte> destination, out int bytesWritten) =>
        state.TryFinish(destination, out bytesWritten);

    /// <summary>Wipe any unfinished state and release the workspace. Repeated calls are safe.</summary>
    public void Dispose() => state.Dispose();
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_hash_size(DigestAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_blake2_workspace_size(Blake2Algorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_blake2_init(Blake2Algorithm algorithm, nuint digestLength,
        byte* key, nuint keyLength, NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_hash_workspace_size(DigestAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_hash_init(DigestAlgorithm algorithm, NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_hash_update(NativeWorkspace* workspace, byte* input, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_hash_final(NativeWorkspace* workspace, byte* digest, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_hash_clear(NativeWorkspace* workspace);
}
