// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>SP 800-90A generation mechanism.</summary>
public enum DrbgMechanism : uint
{
    /// <summary>Hash_DRBG.</summary>
    Hash = 1,
    /// <summary>HMAC_DRBG.</summary>
    Hmac = 2,
    /// <summary>CTR_DRBG with AES.</summary>
    Ctr = 3
}

/// <summary>Supply fresh entropy synchronously to the generator.</summary>
/// <param name="output">Caller-owned destination. Fill it synchronously without retaining a reference.</param>
/// <returns>Number of bytes filled. A short result signals entropy failure.</returns>
public delegate int DrbgEntropy(Span<byte> output);

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Entropy
{
    internal delegate* unmanaged[Cdecl]<nint, byte*, nuint, int> Fill;
    internal nint Context;
}

/// <summary>A deterministic random bit generator. Dispose it to wipe the state.</summary>
/// <remarks>Serialize calls. The entropy provider must never call back into this generator.</remarks>
public sealed unsafe class Drbg : IDisposable
{
    private readonly NativeWorkspaceStorage state;
    private readonly DrbgEntropy? provider;
    private readonly object gate = new();
    private bool busy;

    /// <summary>
    /// Create a generator. Defaults are SHA-256 for Hash or HMAC and AES-256 with derivation for CTR.
    /// </summary>
    /// <param name="mechanism">DRBG construction used for the lifetime of the generator.</param>
    /// <param name="digest">Digest for Hash or HMAC mode. Null uses the default.</param>
    /// <param name="aesKeyBytes">AES key size in bytes for CTR mode.</param>
    /// <param name="derivationFunction">Use the CTR derivation function when enabled.</param>
    /// <param name="predictionResistance">Allow requests to draw fresh entropy before generation.</param>
    /// <param name="entropyBytes">Entropy bytes per request. Zero selects the native default.</param>
    /// <param name="reseedInterval">
    /// Maximum generation requests between reseeds. Zero uses the native default.
    /// </param>
    /// <param name="nonce">Instantiation nonce. Leave empty for automatic selection.</param>
    /// <param name="personalization">Optional application-specific instantiation string.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    /// <exception cref="ArgumentException">
    /// The settings are incompatible with the selected DRBG mechanism.
    /// </exception>
    /// <exception cref="CryptographicException">Entropy acquisition or the DRBG operation failed.</exception>
    public Drbg(DrbgMechanism mechanism = DrbgMechanism.Hmac, DigestAlgorithm? digest = null,
        byte? aesKeyBytes = null, bool? derivationFunction = null, bool predictionResistance = false,
        nuint entropyBytes = 0, ulong reseedInterval = 0, ReadOnlySpan<byte> nonce = default,
        ReadOnlySpan<byte> personalization = default, DrbgEntropy? entropy = null)
    {
        bool ctr = mechanism == DrbgMechanism.Ctr;
        if (ctr ? digest.HasValue : aesKeyBytes.HasValue || derivationFunction.HasValue)
            throw new ArgumentException("The supplied settings do not apply to the DRBG mechanism.");
        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_drbg_size(), alignment = NativeCrypto.TC_FFI_drbg_alignment();
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("DRBG unavailable in this build.");
        provider = entropy;
        state = new NativeWorkspaceStorage(size, alignment);
        try
        {
            using var source = new Source(provider);
            Entropy descriptor = source.Descriptor;
            NativeWorkspace storage = state.View();
            fixed (byte* n = nonce, p = personalization)
            {
                Check(NativeCrypto.TC_FFI_drbg_instantiate(&storage, &descriptor, (uint)mechanism,
                    ctr ? 0u : (uint)(digest ?? DigestAlgorithm.Sha256),
                    ctr ? aesKeyBytes ?? (byte)32 : (byte)0,
                    (byte)(ctr && (derivationFunction ?? true) ? 1 : 0),
                    (byte)(predictionResistance ? 1 : 0), entropyBytes, reseedInterval,
                    new NativeBytes(n, nonce.Length), new NativeBytes(p, personalization.Length)));
            }
            GC.KeepAlive(state);
        }
        catch
        {
            state.Dispose();
            throw;
        }
    }

    // Root a custom provider only while C can invoke it.
    internal readonly ref struct Source(DrbgEntropy? provider)
    {
        private readonly GCHandle handle = provider == null ? default : GCHandle.Alloc(provider);
        internal Entropy Descriptor => new() { Fill = &GetEntropy, Context = GCHandle.ToIntPtr(handle) };
        public void Dispose()
        {
            if (handle.IsAllocated) handle.Free();
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static int GetEntropy(nint context, byte* output, nuint length)
    {
        try
        {
            Span<byte> bytes = new(output, checked((int)length));
            if (context == 0)
                RandomNumberGenerator.Fill(bytes);
            else if (GCHandle.FromIntPtr(context).Target is not DrbgEntropy fill ||
                     fill(bytes) != bytes.Length)
                return FfiStatus.Entropy;
            return FfiStatus.Ok;
        }
        catch (Exception)
        {
            // Managed exceptions must stop here. Check translates the status after C returns.
            return FfiStatus.Entropy;
        }
    }

    private static void Check(int status)
    {
        if (status is FfiStatus.Entropy or FfiStatus.Error)
            throw new CryptographicException("DRBG generation or entropy acquisition failed.");
        FfiStatus.Check(status, "DRBG");
    }

    /// <summary>Refresh the state with new entropy and optional additional input.</summary>
    /// <param name="additional">Optional input mixed into the current state.</param>
    /// <exception cref="ObjectDisposedException">The generator has been disposed.</exception>
    /// <exception cref="InvalidOperationException">An entropy callback reentered this generator.</exception>
    /// <exception cref="CryptographicException">Entropy acquisition or the DRBG operation failed.</exception>
    public void Reseed(ReadOnlySpan<byte> additional = default) =>
        Run(Operation.Reseed, default, additional, false);

    /// <summary>Generate up to 65,536 bytes. Enable prediction resistance at construction to request fresh entropy here.</summary>
    /// <param name="output">Writable span to fill with generated bytes.</param>
    /// <param name="additional">Optional input mixed into the current state.</param>
    /// <param name="predictionResistance">
    /// Request fresh entropy for this call when enabled at construction.
    /// </param>
    /// <exception cref="ObjectDisposedException">The generator has been disposed.</exception>
    /// <exception cref="InvalidOperationException">An entropy callback reentered this generator.</exception>
    /// <exception cref="CryptographicException">Entropy acquisition or the DRBG operation failed.</exception>
    public void Generate(Span<byte> output, ReadOnlySpan<byte> additional = default,
        bool predictionResistance = false) => Run(Operation.Generate, output, additional, predictionResistance);

    /// <summary>Fill the destination, splitting long requests without forcing a reseed.</summary>
    /// <param name="output">Writable span to fill with generated bytes.</param>
    /// <exception cref="ObjectDisposedException">The generator has been disposed.</exception>
    /// <exception cref="InvalidOperationException">An entropy callback reentered this generator.</exception>
    /// <exception cref="CryptographicException">Entropy acquisition or the DRBG operation failed.</exception>
    public void Fill(Span<byte> output) => Run(Operation.Fill, output, default, false);

    private enum Operation { Reseed, Generate, Fill }

    private void Run(Operation operation, Span<byte> output, ReadOnlySpan<byte> additional, bool prediction)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(state.IsClosed, this);
            if (busy) throw new InvalidOperationException("Cannot reenter a DRBG callback.");
            busy = true;
            try
            {
                using var source = new Source(provider);
                Entropy descriptor = source.Descriptor;
                NativeWorkspace storage = state.View();
                fixed (byte* data = output, input = additional)
                {
                    NativeWorkspace destination = new() { Data = data, Capacity = (nuint)output.Length };
                    NativeBytes extra = new(input, additional.Length);
                    Check(operation switch
                    {
                        Operation.Reseed => NativeCrypto.TC_FFI_drbg_reseed(&storage, &descriptor, extra),
                        Operation.Generate => NativeCrypto.TC_FFI_drbg_generate(&storage, &descriptor,
                            destination, (byte)(prediction ? 1 : 0), extra),
                        _ => NativeCrypto.TC_FFI_drbg_random(&storage, &descriptor, destination)
                    });
                }
            }
            finally
            {
                busy = false;
                GC.KeepAlive(state);
            }
        }
    }

    /// <summary>Clear and release the generator. Repeated calls are harmless.</summary>
    /// <exception cref="InvalidOperationException">A callback is using the generator.</exception>
    public void Dispose()
    {
        lock (gate)
        {
            if (state.IsClosed) return;
            if (busy) throw new InvalidOperationException("Cannot dispose during an entropy callback.");
            NativeWorkspace storage = state.View();
            try { Check(NativeCrypto.TC_FFI_drbg_clear(&storage)); }
            finally { state.Dispose(); }
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_drbg_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_drbg_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_instantiate(NativeWorkspace* state, Entropy* entropy,
        uint mechanism, uint hash, byte aesKeyBytes, byte derivationFunction, byte predictionResistance,
        nuint entropyBytes, ulong reseedInterval, NativeBytes nonce, NativeBytes personalization);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_reseed(NativeWorkspace* state, Entropy* entropy,
        NativeBytes additional);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_generate(NativeWorkspace* state, Entropy* entropy,
        NativeWorkspace output, byte predictionResistance, NativeBytes additional);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_random(NativeWorkspace* state, Entropy* entropy,
        NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_drbg_clear(NativeWorkspace* state);
}
