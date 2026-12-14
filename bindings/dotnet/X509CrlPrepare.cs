// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Fill the entire destination from a stable CRL or throw an exception.</summary>
/// <param name="offset">Zero-based offset in bytes from the start of the CRL.</param>
/// <param name="destination">Writable buffer to fill completely before returning.</param>
public delegate void CrlReadAt(ulong offset, Span<byte> destination);

/// <summary>Serial INTEGER contents and the complete DER issuer Name.</summary>
/// <param name="Serial">INTEGER contents, including any required sign padding.</param>
/// <param name="Issuer">Full DER issuer Name.</param>
public readonly record struct CrlTarget(ReadOnlyMemory<byte> Serial, ReadOnlyMemory<byte> Issuer);

/// <summary>Read and entry ceilings apply across all steps of the scan.</summary>
/// <param name="Parsing">Bounds on input, decoded values, nesting and parser work.</param>
/// <param name="MaxReadBytes">Maximum bytes fetched over the complete scan.</param>
/// <param name="MaxReads">Maximum number of source callbacks across all steps.</param>
/// <param name="MaxEntries">Maximum revoked certificate entries to inspect.</param>
public readonly record struct CrlScanLimits(ParseLimits Parsing, ulong MaxReadBytes, ulong MaxReads, ulong MaxEntries);

/// <summary>Revocation data for one selected certificate.</summary>
/// <param name="Reason">Reason code recorded in the entry.</param>
/// <param name="RevokedAt">Effective revocation time.</param>
/// <param name="InvalidityDate">Earlier invalidity date when supplied by the issuer.</param>
public readonly record struct CrlMatch(uint Reason, DateTimeOffset RevokedAt, DateTimeOffset? InvalidityDate);

/// <summary>Copied fields from a completed scan. Optional byte fields are empty when absent.</summary>
/// <param name="Issuer">DER Name of the CRL issuer.</param>
/// <param name="Signature">Signature bytes extracted from the CRL.</param>
/// <param name="AlgorithmOid">OID of the declared signature algorithm.</param>
/// <param name="Parameters">Encoded algorithm parameters when present.</param>
/// <param name="Digest">Digest of the signed TBSCertList bytes.</param>
/// <param name="Extensions">Encoded CRL extensions when present.</param>
/// <param name="ThisUpdate">Issue time of this CRL.</param>
/// <param name="NextUpdate">Next scheduled publication, when specified.</param>
/// <param name="HashAlgorithm">Native digest identifier.</param>
/// <param name="ExtensionPolicyStatus">Result of applying the extension policy during the scan.</param>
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
    /// <param name="encoded">Complete DER CertificateList.</param>
    /// <param name="targets">Issuer and serial pairs to track in caller order.</param>
    /// <param name="limits">Global bounds on parsing, reads, bytes and entries.</param>
    /// <returns>Disposable scan result. Verify the signature and issuer before using matches.</returns>
    public static PreparedCrl Prepare(ReadOnlySpan<byte> encoded, ReadOnlySpan<CrlTarget> targets, CrlScanLimits limits)
        => new(encoded, null, 0, targets, limits);

    /// <summary>Start a scan of a stable source. Use Step until it returns true, then Finish.</summary>
    /// <param name="readAt">Reader retained until completion or disposal. Keep source bytes stable.</param>
    /// <param name="length">Total encoded CRL size in bytes.</param>
    /// <param name="targets">Issuer and serial pairs to track in caller order.</param>
    /// <param name="limits">Global bounds on parsing, reads, bytes and entries.</param>
    /// <returns>Pending scan. Call Step until complete, then Finish.</returns>
    /// <exception cref="ArgumentNullException">The CRL reader is null.</exception>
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
    /// <param name="entries">Maximum entries to process in this step.</param>
    /// <param name="bytes">Maximum bytes to process in this step.</param>
    /// <param name="work">Work units allowed in this step.</param>
    /// <returns>True when Finish can publish the record. False if another step is needed.</returns>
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
    /// <returns>Independent copy of the issuer, signature, digest, extension and update fields.</returns>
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

    /// <summary>Look up a certificate selected before the scan began.</summary>
    /// <param name="index">Zero-based position in the original target list.</param>
    /// <returns>Recorded revocation details or null if no entry matched.</returns>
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
    /// <param name="spki">DER SubjectPublicKeyInfo containing the verification key.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <returns>True if the retained CRL signature verifies under this public key.</returns>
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
