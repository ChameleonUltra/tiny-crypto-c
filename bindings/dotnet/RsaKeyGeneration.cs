// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Generate an RSA key in bounded steps. Dispose to discard pending candidates.</summary>
public sealed unsafe class RsaKeyGeneration : IDisposable
{
    private readonly NativeWorkspaceStorage storage;
    private bool busy;

    /// <summary>Work allowance sufficient to advance any pending phase.</summary>
    public uint StepWork { get; }

    /// <summary>Limit prime candidates and random requests across the entire job.</summary>
    /// <param name="bits">Requested modulus width in bits.</param>
    /// <param name="candidates">Maximum candidate primes across all steps.</param>
    /// <param name="requests">Maximum requests to the entropy source across all steps.</param>
    /// <exception cref="NotSupportedException">The requested RSA generation width is unavailable.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The requested length is negative.</exception>
    public RsaKeyGeneration(int bits, uint candidates, uint requests)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(bits);
        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_rsa_keygen_size((nuint)bits);
        if (size == 0) throw new NotSupportedException("Unsupported RSA key generation width.");
        StepWork = NativeCrypto.TC_FFI_rsa_keygen_step_work((nuint)bits);
        storage = new NativeWorkspaceStorage(size, 1);
        try
        {
            var job = storage.View();
            NativeMemory.Clear(job.Data, size);
            FfiStatus.Check(NativeCrypto.TC_FFI_rsa_keygen_init(&job, (nuint)bits, candidates, requests),
                "RSA generation initialization");
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Advance key generation. On completion the result contains n, e, d, p and q in order. For a k-byte
    /// modulus their widths are k, 3, k, k/2 and k/2 bytes. Clear the key after use.
    /// </summary>
    /// <param name="output">
    /// Private destination of 3k + 3 bytes for a k-byte modulus. Read only on completion.
    /// </param>
    /// <param name="work">Budget for this step, updated on return. StepWork covers any pending phase.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <returns>True when the complete key is ready. False when another step is required.</returns>
    /// <exception cref="InvalidOperationException">
    /// Another operation is already using the generator.
    /// </exception>
    /// <exception cref="ObjectDisposedException">The key generator has been disposed.</exception>
    public bool Step(Span<byte> output, ref uint work, DrbgEntropy? entropy = null)
    {
        lock (storage)
        {
            if (busy) throw new InvalidOperationException("RSA generation already in progress.");
            ObjectDisposedException.ThrowIf(storage.IsClosed, this);
            var job = storage.View();
            using var source = new Drbg.Source(entropy);
            Entropy descriptor = source.Descriptor;
            busy = true;
            try
            {
                fixed (byte* dest = output)
                fixed (uint* budget = &work)
                {
                    int status = NativeCrypto.TC_FFI_rsa_keygen_step(&job, &descriptor,
                        new NativeWorkspace { Data = dest, Capacity = (nuint)output.Length }, budget);
                    if (status == FfiStatus.InProgress) return false;
                    FfiStatus.Check(status, "RSA generation");
                    return true;
                }
            }
            finally
            {
                busy = false;
            }
        }
    }

    /// <summary>Clear the private state, including any unfinished prime candidates.</summary>
    /// <exception cref="InvalidOperationException">Key generation is in progress.</exception>
    public void Dispose()
    {
        lock (storage)
        {
            if (storage.IsClosed) return;
            if (busy) throw new InvalidOperationException("RSA generation in progress.");
            try
            {
                var job = storage.View();
                FfiStatus.Check(NativeCrypto.TC_FFI_rsa_keygen_clear(&job), "RSA generation cleanup");
            }
            finally
            {
                storage.Dispose();
            }
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_rsa_keygen_size(nuint bits);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_rsa_keygen_step_work(nuint bits);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_keygen_init(NativeWorkspace* job, nuint bits,
        uint candidates, uint requests);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_keygen_step(NativeWorkspace* job, Entropy* entropy,
        NativeWorkspace output, uint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_keygen_clear(NativeWorkspace* job);
}
