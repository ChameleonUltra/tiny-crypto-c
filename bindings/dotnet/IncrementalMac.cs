// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Compute a full HMAC, CMAC or ISO 9797-1 tag over successive chunks of one message.</summary>
/// <remarks>
/// Append chunks in order. Successful finalization consumes the instance and wipes its state.
/// Dispose an unfinished instance to discard its key material. Reserve SHA-1, DES and TDEA
/// for legacy protocols.
/// </remarks>
public sealed unsafe class IncrementalMac : IDisposable
{
    private readonly IncrementalState state;

    /// <summary>Return the full streaming tag length in bytes, or zero when unavailable.</summary>
    /// <param name="algorithm">MAC construction to use for the whole message.</param>
    /// <returns>Full tag size in bytes, or zero for an unavailable algorithm.</returns>
    public static int GetSize(MacAlgorithm algorithm)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_mac_stream_size(algorithm));
    }

    /// <summary>Number of bytes written on successful finalization.</summary>
    public int TagLengthInBytes => state.OutputSize;

    /// <summary>
    /// Begin a new message. The constructor borrows the key only during initialization.
    /// HMAC accepts an empty key. CMAC requires an enabled key width for its cipher.
    /// </summary>
    /// <param name="algorithm">MAC construction to use for the whole message.</param>
    /// <param name="key">Secret key borrowed during setup.</param>
    /// <exception cref="NotSupportedException">The selected streaming algorithm is unavailable.</exception>
    public IncrementalMac(MacAlgorithm algorithm, ReadOnlySpan<byte> key)
    {
        state = IncrementalState.Create(algorithm, GetSize(algorithm),
            NativeCrypto.TC_FFI_mac_stream_workspace_size(algorithm), key,
            NativeCrypto.TC_FFI_mac_stream_init, FinishTag, NativeCrypto.TC_FFI_mac_stream_clear);
    }

    /// <summary>
    /// Begin an ISO 9797-1 message. The constructor borrows the key only during initialization.
    /// No padding requires at least one complete block and a length divisible by eight.
    /// </summary>
    /// <param name="algorithm">MAC construction to use for the whole message.</param>
    /// <param name="padding">Padding applied to the final block.</param>
    /// <param name="key">Secret key borrowed during setup.</param>
    /// <exception cref="NotSupportedException">The algorithm, padding or key width is unavailable.</exception>
    public IncrementalMac(Iso9797Algorithm algorithm, Iso9797Padding padding, ReadOnlySpan<byte> key)
    {
        if (!Iso9797.IsAvailable(MacOperation.Stream, algorithm, padding, key.Length))
            throw new NotSupportedException("ISO 9797 streaming configuration is unavailable.");
        state = IncrementalState.Create((algorithm, padding), Iso9797.TagLengthInBytes,
            NativeCrypto.TC_FFI_iso9797_workspace_size(), key,
            static (config, data, length, ws) => NativeCrypto.TC_FFI_iso9797_init(
                config.algorithm, config.padding, data, length, ws),
            FinishTag, NativeCrypto.TC_FFI_mac_stream_clear);
    }

    private static int FinishTag(NativeWorkspace* ws, uint _, byte* output, nuint capacity) =>
        NativeCrypto.TC_FFI_mac_stream_final(ws, output, capacity);

    /// <summary>
    /// Set the CMAC chaining value before the first nonempty chunk. Omit this for standard CMAC.
    /// For chained CMAC, use a block derived from trusted local state and a dedicated MAC key.
    /// Rejection preserves the current stream.
    /// </summary>
    /// <param name="iv">One block of trusted chaining state, before any message bytes.</param>
    /// <exception cref="NotSupportedException">Only AesCmac and DesCmac accept a chaining block.</exception>
    /// <exception cref="ArgumentException">CMAC needs 16 bytes for AES or 8 bytes for DES or TDEA.</exception>
    /// <exception cref="InvalidOperationException">The stream has already absorbed data.</exception>
    /// <exception cref="ObjectDisposedException">This instance has finished or been disposed.</exception>
    public void SetIv(ReadOnlySpan<byte> iv) =>
        state.Process(iv, NativeCrypto.TC_FFI_mac_stream_set_iv);

    /// <summary>Append a chunk, which may be empty. The input is borrowed for this call.</summary>
    /// <param name="input">Next message bytes in order. Empty input is permitted.</param>
    /// <exception cref="ObjectDisposedException">This instance has finished or been disposed.</exception>
    public void AppendData(ReadOnlySpan<byte> input) =>
        state.Process(input, NativeCrypto.TC_FFI_mac_stream_update);

    /// <summary>Write the full tag, release the workspace and return the number of bytes written.</summary>
    /// <param name="destination">Space for the complete MAC.</param>
    /// <returns>Length of the MAC in bytes.</returns>
    /// <exception cref="ArgumentException">The destination is too short. Retry with a larger span.</exception>
    /// <exception cref="InvalidOperationException">An ISO 9797 padding failure consumes the stream.</exception>
    /// <exception cref="ObjectDisposedException">This instance has finished or been disposed.</exception>
    public int Finish(Span<byte> destination) => state.Finish(destination);

    /// <summary>
    /// Write the full tag and release the workspace. A short destination returns false with zero
    /// bytes written, preserving both the destination and the pending message for a retry.
    /// </summary>
    /// <param name="destination">Space for the complete MAC.</param>
    /// <param name="bytesWritten">Bytes written on success, or zero for a short destination.</param>
    /// <returns>True when the MAC was written. False if more space is required.</returns>
    /// <exception cref="InvalidOperationException">An ISO 9797 padding failure consumes the stream.</exception>
    /// <exception cref="ObjectDisposedException">This instance has finished or been disposed.</exception>
    public bool TryFinish(Span<byte> destination, out int bytesWritten) =>
        state.TryFinish(destination, out bytesWritten);

    /// <summary>Wipe unfinished state and release the workspace. Repeated calls are safe.</summary>
    public void Dispose() => state.Dispose();
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_mac_stream_size(MacAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_mac_stream_workspace_size(MacAlgorithm algorithm);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_mac_stream_init(MacAlgorithm algorithm, byte* key,
        nuint keyLength, NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_mac_stream_set_iv(NativeWorkspace* workspace, byte* iv, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_mac_stream_update(NativeWorkspace* workspace, byte* input, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_mac_stream_final(NativeWorkspace* workspace, byte* tag, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_mac_stream_clear(NativeWorkspace* workspace);
}
