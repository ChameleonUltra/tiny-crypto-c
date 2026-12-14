// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Result of an individual GET DATA read.</summary>
public enum PivObjectState : uint
{
    /// <summary>Contains data.</summary>
    Present = NativeConstants.PivObjectPresent,
    /// <summary>Empty object.</summary>
    Empty = NativeConstants.PivObjectEmpty,
    /// <summary>Object unavailable on this card.</summary>
    Absent = NativeConstants.PivObjectAbsent,
    /// <summary>Access requirements unmet.</summary>
    Restricted = NativeConstants.PivObjectRestricted,
    /// <summary>Card rejected the read.</summary>
    Denied = NativeConstants.PivObjectDenied,
    /// <summary>Response exceeds the supplied capacity.</summary>
    Oversized = NativeConstants.PivObjectOversized,
    /// <summary>Omitted by the inventory plan.</summary>
    Skipped = NativeConstants.PivObjectSkipped
}

/// <summary>Keys to prove on the same link used for the inventory.</summary>
[Flags]
public enum PivProofKeys : uint
{
    /// <summary>9C.</summary>
    DigitalSignature = NativeConstants.PivCardProveDigitalSignature,
    /// <summary>9A.</summary>
    PivAuthentication = NativeConstants.PivCardProvePivAuthentication,
    /// <summary>9E.</summary>
    CardAuthentication = NativeConstants.PivCardProveCardAuthentication
}

/// <summary>Object views expire when the inventory is disposed.</summary>
public readonly record struct PivInventoryEntry(ushort Container, PivObjectState State, ushort Status,
    bool Secured, ReadOnlyMemory<byte> Encoded, ReadOnlyMemory<byte> Value);

/// <summary>A captured application catalog. Dispose to wipe the underlying data.</summary>
public sealed class PivInventory : IDisposable
{
    private readonly byte[] pool;

    /// <summary>One entry per catalog object.</summary>
    public IReadOnlyList<PivInventoryEntry> Entries { get; }
    /// <summary>Unused work units.</summary>
    public nuint RemainingWork { get; }
    /// <summary>Pool bytes occupied by responses.</summary>
    public nuint Used { get; }

    internal PivInventory(byte[] pool, nuint[] row)
    {
        this.pool = pool;
        if (row[0] > HostConstants.PivInventoryMax || row[2] > (nuint)pool.Length)
            throw new InvalidOperationException("Invalid inventory size.");
        RemainingWork = row[1];
        Used = row[2];
        ReadOnlyMemory<byte> View(int index) => row[index] == nuint.MaxValue
            ? default : pool.AsMemory(0, checked((int)Used)).Slice(checked((int)row[index]), checked((int)row[index + 1]));
        var entries = new PivInventoryEntry[(int)row[0]];
        for (int i = 0; i < entries.Length; ++i)
        {
            int p = 3 + HostConstants.PivObjectFields * i;
            entries[i] = new PivInventoryEntry(checked((ushort)row[p]), (PivObjectState)row[p + 1],
                checked((ushort)row[p + 2]), row[p + 3] == 1, View(p + 4), View(p + 6));
        }
        Entries = Array.AsReadOnly(entries);
    }

    /// <summary>Find an entry by container ID.</summary>
    public PivInventoryEntry? Find(ushort container)
    {
        foreach (var item in Entries)
            if (item.Container == container)
                return item;
        return null;
    }

    /// <summary>Wipe the response pool, including any restricted objects.</summary>
    public void Dispose() => CryptographicOperations.ZeroMemory(pool);
}

public sealed unsafe partial class PivLink
{
    /// <summary>Read the selected application. Dispose the returned inventory after use.</summary>
    public PivInventory ReadInventory(int poolBytes = NativeConstants.PivInventoryPoolBytes,
        nuint maxObjectBytes = 0, bool includePairingCode = false, nuint work = 200_000_000)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(poolBytes);
        var pool = new byte[poolBytes];
        var row = new nuint[3 + HostConstants.PivInventoryMax * HostConstants.PivObjectFields];
        try
        {
            lock (storage)
            {
                var job = Enter();
                try
                {
                    fixed (byte* output = pool)
                    fixed (nuint* layout = row)
                        FfiStatus.Check(NativeCrypto.TC_FFI_piv_inventory_read(&job,
                            includePairingCode ? (uint)NativeConstants.PivInventoryPairingCode : 0u,
                            maxObjectBytes, work, new() { Data = output, Capacity = (nuint)poolBytes },
                            layout, (nuint)row.Length), "PIV inventory");
                }
                finally { Exit(); }
            }
            return new PivInventory(pool, row);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(pool);
            throw;
        }
    }

    /// <summary>Read, validate and prove the requested keys on this link. Inspect Accepted.</summary>
    public PivCardReport ProveKeys(PivProofKeys keys, PivKeyPolicy policy,
        ReadOnlySpan<PivRequirementCheck> required, ValidationTrust trust, bool pivLegacy = false,
        int poolBytes = NativeConstants.PivInventoryPoolBytes, RevocationPolicy revocation = RevocationPolicy.Required,
        nuint work = 200_000_000, uint proofWork = uint.MaxValue, DrbgEntropy? entropy = null,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        lock (storage)
        {
            var job = Enter();
            try
            {
                return Validation.ProveInventory(job, keys, policy, required, trust, pivLegacy,
                    poolBytes, revocation, work, proofWork, entropy, compatibility);
            }
            finally { Exit(); }
        }
    }
}

public static unsafe partial class Validation
{
    internal static PivCardReport ProveInventory(NativeWorkspace job, PivProofKeys keys, PivKeyPolicy policy,
        ReadOnlySpan<PivRequirementCheck> required, ValidationTrust trust, bool pivLegacy, int poolBytes,
        RevocationPolicy revocation, nuint work, uint proofWork, DrbgEntropy? entropy,
        ValidationCompatibility compatibility)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(poolBytes);
        var (rules, row) = ReportBuffers(required);
        int length = required.Length;
        nuint size = NativeCrypto.TC_FFI_piv_inventory_size();
        nuint alignment = NativeCrypto.TC_FFI_piv_inventory_alignment();
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("PIV inventory unavailable.");
        using var scratch = new NativeWorkspaceStorage(checked(size + (nuint)poolBytes), alignment);
        using var source = new Drbg.Source(entropy);
        var descriptor = source.Descriptor;
        WithTrust(default, trust, policy.At, revocation, default, CertificateKeyUsage.None, work,
            compatibility, (input, sources, budget, validation) =>
            {
                var link = job;
                var random = descriptor;
                fixed (uint* fields = policy.Fields())
                fixed (ushort* requirements = rules)
                fixed (nuint* layout = row)
                    Check(NativeCrypto.TC_FFI_piv_inventory_prove(&link, fields, keys, &random,
                        proofWork, pivLegacy ? 1u : 0u, requirements, (nuint)length, sources,
                        budget, validation, scratch.View(), layout, (nuint)row.Length));
                return true;
            }, cms: true);
        return DecodeReport(row, length);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_inventory_read(NativeWorkspace* job, uint flags,
        nuint maxObjectBytes, nuint work, NativeWorkspace pool, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_inventory_prove(NativeWorkspace* job, uint* policy,
        PivProofKeys keys, Entropy* entropy, uint proofWork, uint pivLegacy, ushort* requirements,
        nuint required, NativeTrust* trust, nuint work, NativeWorkspace* validation,
        NativeWorkspace scratch, nuint* layout, nuint capacity);
}
