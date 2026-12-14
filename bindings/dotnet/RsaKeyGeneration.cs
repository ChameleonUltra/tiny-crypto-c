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

    /// <summary>Return true after writing n,e,d,p,q (k,3,k,k/2,k/2 bytes for k=bits/8).
    /// Clear the key after use. False means another step is required.</summary>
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
