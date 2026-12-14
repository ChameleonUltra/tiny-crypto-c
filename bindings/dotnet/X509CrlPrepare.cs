// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Fill the entire destination from a stable CRL or throw an exception.</summary>
public delegate void CrlReadAt(ulong offset, Span<byte> destination);

/// <summary>Serial INTEGER contents and the complete DER issuer Name.</summary>
public readonly record struct CrlTarget(ReadOnlyMemory<byte> Serial, ReadOnlyMemory<byte> Issuer);

/// <summary>Read and entry ceilings apply across all steps of the scan.</summary>
public readonly record struct CrlScanLimits(ParseLimits Parsing, ulong MaxReadBytes, ulong MaxReads, ulong MaxEntries);

/// <summary>Revocation data for one selected certificate.</summary>
public readonly record struct CrlMatch(uint Reason, DateTimeOffset RevokedAt, DateTimeOffset? InvalidityDate);

/// <summary>Copied fields from a completed scan. Optional byte fields are empty when absent.</summary>
public sealed record PreparedCrlInfo(byte[] Issuer, byte[] Signature, byte[] AlgorithmOid, byte[] Parameters,
    byte[] Digest, byte[] Extensions, DateTimeOffset ThisUpdate, DateTimeOffset? NextUpdate,
    uint HashAlgorithm, int ExtensionPolicyStatus);

/// <summary>Scan a CRL once. Verify signature, issuer authorization, scope and freshness before using matches.</summary>
public sealed unsafe class PreparedCrl : IDisposable
{
    private readonly NativeWorkspaceStorage storage;
    private CrlReadAt? reader;
    private Exception? failure;

    /// <summary>Work left from preparation or the most recent scan step.</summary>
    public nuint RemainingWork { get; private set; }

    /// <summary>Prepare a DER CertificateList in one call. All retained fields are copied.</summary>
    public static PreparedCrl Prepare(ReadOnlySpan<byte> encoded, ReadOnlySpan<CrlTarget> targets, CrlScanLimits limits)
        => new(encoded, null, 0, targets, limits);

    /// <summary>Start a scan of a stable source. Use Step until it returns true, then Finish.</summary>
    public static PreparedCrl Begin(CrlReadAt readAt, ulong length, ReadOnlySpan<CrlTarget> targets, CrlScanLimits limits)
        => new(default, readAt ?? throw new ArgumentNullException(nameof(readAt)), length, targets, limits);

    private PreparedCrl(ReadOnlySpan<byte> encoded, CrlReadAt? readAt, ulong length,
        ReadOnlySpan<CrlTarget> targets, CrlScanLimits limits)
    {
        NativeAbi.CheckAbi();
        if (targets.Length > ValidationTrust.MaxParts)
            throw new OverflowException("Too many CRL targets.");
        nuint size = NativeCrypto.TC_FFI_x509_crl_prepare_size();
        nuint alignment = NativeCrypto.TC_FFI_x509_crl_prepare_alignment();
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("CRL preparation unavailable.");
        var fields = new ReadOnlyMemory<byte>[2 * targets.Length];
        for (int i = 0; i < targets.Length; ++i)
        {
            fields[2 * i] = targets[i].Serial;
            fields[2 * i + 1] = targets[i].Issuer;
        }
        using var pins = new PinnedParts(fields);
        storage = new NativeWorkspaceStorage(size, alignment);
        reader = readAt;
        try
        {
            var job = storage.View();
            nuint work = limits.Parsing.Work;
            fixed (NativeBytes* pairs = pins.Descriptors)
            fixed (byte* input = encoded)
            {
                if (reader == null)
                    Check(NativeCrypto.TC_FFI_x509_crl_prepare_memory(&job, new NativeBytes(input, encoded.Length),
                        pairs, (nuint)targets.Length, limits.Parsing.Native, limits.MaxReadBytes,
                        limits.MaxReads, limits.MaxEntries, &work));
                else
                {
                    var handle = GCHandle.Alloc(this);
                    try
                    {
                        Check(NativeCrypto.TC_FFI_x509_crl_prepare_begin(&job, &Fetch, GCHandle.ToIntPtr(handle),
                            length, pairs, (nuint)targets.Length, limits.Parsing.Native, limits.MaxReadBytes,
                            limits.MaxReads, limits.MaxEntries, &work));
                    }
                    finally { handle.Free(); }
                }
            }
            RemainingWork = work;
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static int Fetch(nint context, ulong offset, byte* destination, nuint length)
    {
        var owner = (PreparedCrl)GCHandle.FromIntPtr(context).Target!;
        try
        {
            owner.reader!(offset, new Span<byte>(destination, checked((int)length)));
            return FfiStatus.Ok;
        }
        catch (Exception error)
        {
            owner.failure = error;
            return FfiStatus.Io;
        }
    }

    private void Check(int status)
    {
        if (status == FfiStatus.Io)
            throw new IOException("CRL source read failed.", failure);
        FfiStatus.CheckEncoding(status, "CRL");
    }

    private NativeWorkspace View()
    {
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        return storage.View();
    }

    /// <summary>Read within both step ceilings. Return true when Finish can publish the record.</summary>
    public bool Step(nuint entries, nuint bytes, nuint work)
    {
        using var operation = new StreamOperation(storage);
        var job = View();
        uint complete;
        var handle = GCHandle.Alloc(this);
        try
        {
            Check(NativeCrypto.TC_FFI_x509_crl_prepare_step(&job, &Fetch, GCHandle.ToIntPtr(handle),
                entries, bytes, &work, &complete));
            RemainingWork = work;
            return complete != 0;
        }
        finally { handle.Free(); }
    }

    /// <summary>Publish scanned fields and release the reader.</summary>
    public void Finish()
    {
        using var operation = new StreamOperation(storage);
        var job = View();
        Check(NativeCrypto.TC_FFI_x509_crl_prepare_finish(&job));
        reader = null;
    }

    /// <summary>Copy retained fields so they survive disposal.</summary>
    public PreparedCrlInfo Info()
    {
        using var operation = new StreamOperation(storage);
        var job = View();
        var row = new nuint[27];
        fixed (nuint* output = row)
            Check(NativeCrypto.TC_FFI_x509_crl_prepared_info(&job, output, (nuint)row.Length));
        var source = new ReadOnlySpan<byte>(job.Data, checked((int)job.Capacity));
        return new PreparedCrlInfo(ParsedFields.Field(source, row, 0).ToArray(),
            ParsedFields.Field(source, row, 2).ToArray(), ParsedFields.Field(source, row, 4).ToArray(),
            ParsedFields.Field(source, row, 6).ToArray(), ParsedFields.Field(source, row, 8).ToArray(),
            ParsedFields.Field(source, row, 10).ToArray(), ParsedFields.Utc(row.AsSpan(12)),
            row[24] == 0 ? null : ParsedFields.Utc(row.AsSpan(18)), checked((uint)row[25]), checked((int)row[26]));
    }

    /// <summary>Look up the target by its original index. Null means the serial was absent.</summary>
    public CrlMatch? MatchTarget(nuint index)
    {
        using var operation = new StreamOperation(storage);
        var job = View();
        var row = new nuint[15];
        fixed (nuint* output = row)
            Check(NativeCrypto.TC_FFI_x509_crl_prepared_match(&job, index, output, (nuint)row.Length));
        return row[0] == 0 ? null : new CrlMatch(checked((uint)row[1]), ParsedFields.Utc(row.AsSpan(3)),
            row[2] == 0 ? null : ParsedFields.Utc(row.AsSpan(9)));
    }

    /// <summary>Verify the retained signature under a DER SubjectPublicKeyInfo.</summary>
    public bool VerifySignature(ReadOnlySpan<byte> spki, nuint work = 2_000_000)
    {
        using var operation = new StreamOperation(storage);
        var job = View();
        fixed (byte* key = spki)
            return FfiStatus.TryResult(NativeCrypto.TC_FFI_x509_crl_verify_prepared(&job,
                new NativeBytes(key, spki.Length), &work), "CRL signature");
    }

    /// <summary>Release the reader and wipe the workspace.</summary>
    public void Dispose()
    {
        using var operation = new StreamOperation(storage);
        if (storage.IsClosed) return;
        reader = null;
        var job = storage.View();
        try { Check(NativeCrypto.TC_FFI_x509_crl_prepare_clear(&job)); }
        finally { storage.Dispose(); }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_x509_crl_prepare_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_x509_crl_prepare_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_prepare_clear(NativeWorkspace* job);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_prepare_memory(NativeWorkspace* job,
        NativeBytes encoded, NativeBytes* targets, nuint count, Limits limits,
        ulong maxReadBytes, ulong maxReads, ulong maxEntries, nuint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_prepare_begin(NativeWorkspace* job,
        delegate* unmanaged[Cdecl]<nint, ulong, byte*, nuint, int> readAt, nint context,
        ulong length, NativeBytes* targets, nuint count, Limits limits,
        ulong maxReadBytes, ulong maxReads, ulong maxEntries, nuint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_prepare_step(NativeWorkspace* job,
        delegate* unmanaged[Cdecl]<nint, ulong, byte*, nuint, int> readAt, nint context,
        nuint entries, nuint bytes, nuint* work, uint* complete);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_prepare_finish(NativeWorkspace* job);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_prepared_info(NativeWorkspace* job,
        nuint* row, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_prepared_match(NativeWorkspace* job,
        nuint index, nuint* row, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_crl_verify_prepared(NativeWorkspace* job,
        NativeBytes spki, nuint* work);
}
