// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Encrypt one AES-GCM message. Use a unique nonce for every message
/// under a key (SP 800-38D section 8). Dispose after use.</summary>
public sealed unsafe class GcmSealer : IDisposable
{
    private readonly IncrementalState state;

    private static nuint WorkspaceSize(int keyLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(keyLength);
        NativeAbi.CheckAbi();
        return NativeCrypto.TC_FFI_gcm_workspace_size((nuint)keyLength);
    }

    /// <summary>Check streaming encryption support for a key width in bytes.</summary>
    /// <param name="keyLength">Key length in bytes.</param>
    /// <returns>True when this operation is enabled for the supplied parameters.</returns>
    public static bool IsAvailable(int keyLength) => WorkspaceSize(keyLength) != 0;

    /// <summary>Choose a 12–16 byte tag or explicitly request 4 or 8 bytes
    /// under the packet and key-use limits of SP 800-38D Appendix C.</summary>
    /// <param name="key">AES key borrowed for setup.</param>
    /// <param name="nonce">Message nonce. Never reuse a nonce with the same key.</param>
    /// <param name="tagLength">Authentication tag size in bytes.</param>
    /// <param name="shortTag">Allow a short tag only when the protocol permits one.</param>
    /// <exception cref="ArgumentOutOfRangeException">The tag length is zero or negative.</exception>
    public GcmSealer(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, int tagLength = 16,
        bool shortTag = false)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(tagLength);
        fixed (byte* bytes = nonce)
        {
            var config = (policy: shortTag ? 1u : 0u, nonce: new NativeBytes(bytes, nonce.Length),
                length: (nuint)tagLength);
            state = IncrementalState.Create(config, tagLength, WorkspaceSize(key.Length), key,
                static (c, data, length, ws) => NativeCrypto.TC_FFI_gcm_init(c.policy,
                    new NativeBytes(data, checked((int)length)), c.nonce, c.length, ws),
                static (ws, _, tag, capacity) => NativeCrypto.TC_FFI_gcm_finish(ws, tag, capacity),
                NativeCrypto.TC_FFI_gcm_clear);
        }
    }

    /// <summary>Supply associated data before the first plaintext update.</summary>
    /// <param name="aad">Next unencrypted bytes to authenticate, in order.</param>
    public void AppendAssociatedData(ReadOnlySpan<byte> aad) =>
        state.Process(aad, NativeCrypto.TC_FFI_gcm_aad_update);

    /// <summary>Encrypt in place. An empty update also ends the associated data phase.</summary>
    /// <param name="data">Plaintext replaced in place by ciphertext.</param>
    public void Update(Span<byte> data) => state.Transform(data, null,
        static (ws, buffer, length, _) => NativeCrypto.TC_FFI_gcm_update(ws, buffer, length));

    /// <summary>Finalize the message and write the authentication tag.</summary>
    /// <param name="destination">Space for the complete authentication tag.</param>
    /// <returns>Length of the authentication tag in bytes.</returns>
    public int Finish(Span<byte> destination) => state.Finish(destination);

    /// <summary>
    /// Try to write the authentication tag. A short destination preserves the pending stream for retry.
    /// </summary>
    /// <param name="destination">Space for the complete authentication tag.</param>
    /// <param name="bytesWritten">Bytes written on success, or zero for a short destination.</param>
    /// <returns>True when the authentication tag was written. False if more space is required.</returns>
    public bool TryFinish(Span<byte> destination, out int bytesWritten) =>
        state.TryFinish(destination, out bytesWritten);

    /// <summary>Wipe the key schedule and authentication state.</summary>
    public void Dispose() => state.Dispose();
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_gcm_workspace_size(nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_gcm_init(uint policy, NativeBytes key, NativeBytes nonce,
        nuint tagLength, NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_gcm_aad_update(NativeWorkspace* workspace, byte* aad, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_gcm_update(NativeWorkspace* workspace, byte* data, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_gcm_finish(NativeWorkspace* workspace, byte* tag, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_gcm_clear(NativeWorkspace* workspace);
}
