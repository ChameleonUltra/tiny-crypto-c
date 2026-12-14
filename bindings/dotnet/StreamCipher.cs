// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Select the nonce and counter layout used by the protocol.</summary>
public enum StreamCipherAlgorithm : uint
{
    /// <summary>RFC 8439 with a 12-byte nonce and a 32-bit block counter.</summary>
    ChaCha20 = 1,
    /// <summary>Salsa20/20 with an 8-byte nonce and a 64-bit block counter.</summary>
    Salsa20 = 2
}

/// <summary>Transform one ordered stream in place. Authenticate data separately.</summary>
/// <remarks>Use a unique nonce for each message under a key. Dispose after use.</remarks>
public sealed unsafe class StreamCipher : IDisposable
{
    private readonly IncrementalState state;

    private static nuint WorkspaceSize(StreamCipherAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return NativeCrypto.TC_FFI_stream_cipher_workspace_size(algorithm);
    }

    /// <summary>Check whether the installed library supports the algorithm.</summary>
    /// <param name="algorithm">Stream cipher and nonce layout.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool IsAvailable(StreamCipherAlgorithm algorithm) => WorkspaceSize(algorithm) != 0;

    /// <summary>Borrow a 32-byte key and nonce to start at the requested block counter.</summary>
    /// <param name="algorithm">Stream cipher and nonce layout.</param>
    /// <param name="key">32-byte key borrowed during initialization.</param>
    /// <param name="nonce">Unique nonce per key, 12 bytes for ChaCha20 or 8 for Salsa20.</param>
    /// <param name="counter">Initial block counter, 32 bits for ChaCha20 or 64 for Salsa20.</param>
    /// <exception cref="ArgumentException">Invalid key, nonce or counter width.</exception>
    /// <exception cref="NotSupportedException">The algorithm is unavailable.</exception>
    public StreamCipher(StreamCipherAlgorithm algorithm, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce, ulong counter)
    {
        fixed (byte* bytes = nonce)
        {
            var config = (algorithm, nonce: new NativeBytes(bytes, nonce.Length), counter);
            state = IncrementalState.Create(config, fixedSize: null, WorkspaceSize(algorithm), key,
                static (c, data, length, ws) => NativeCrypto.TC_FFI_stream_cipher_init(
                    c.algorithm, new NativeBytes(data, checked((int)length)), c.nonce, c.counter, ws),
                finish: null, NativeCrypto.TC_FFI_cipher_clear);
        }
    }

    /// <summary>XOR in place, retaining unused keystream across calls.</summary>
    /// <param name="data">Next message bytes. The result replaces the input in place.</param>
    /// <exception cref="OverflowException">
    /// The request exceeds the final counter. The data and stream remain unchanged.
    /// </exception>
    public void Update(Span<byte> data) => state.Transform(data, null,
        static (ws, buffer, length, _) => NativeCrypto.TC_FFI_cipher_update(ws, buffer, length));

    /// <summary>Wipe key and cached keystream. Repeated calls are safe.</summary>
    public void Dispose() => state.Dispose();
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_stream_cipher_workspace_size(StreamCipherAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_stream_cipher_init(StreamCipherAlgorithm algorithm,
        NativeBytes key, NativeBytes nonce, ulong counter, NativeWorkspace* workspace);
}
