// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Check TWIC canceled card list membership and trusted publication metadata.</summary>
public static unsafe class TwicCcl
{
    [InlineArray(HostConstants.TwicCclRecordBytes)]
    private struct RecordBuffer
    {
        private byte _first;
    }

    /// <summary>Parse a single CSV row without its line ending. The result owns the binary FASC-N.</summary>
    /// <param name="line">One CSV record without CR or LF.</param>
    /// <returns>Parsed record with its own copy of the binary FASC-N.</returns>
    public static TwicCclRecord Read(ReadOnlySpan<byte> line)
    {
        NativeAbi.CheckAbi();
        RecordBuffer record = default;
        Span<byte> bytes = record;
        fixed (byte* p = line)
        fixed (byte* output = bytes)
            Check(NativeCrypto.TC_FFI_twic_ccl_read(new(p, line.Length),
                new() { Data = output, Capacity = (nuint)bytes.Length }));
        return new TwicCclRecord(bytes);
    }

    internal static void Check(int status, Exception? cause = null)
    {
        if (status == FfiStatus.Stale)
            throw new TwicCclStaleException();
        if (status is FfiStatus.SourceError or FfiStatus.SinkError)
            throw new InvalidOperationException(status == FfiStatus.SourceError
                ? "CCL key source failed." : "CCL visitor rejected a record.", cause);
        FfiStatus.CheckEncoding(status, "TWIC list");
    }

    internal static NativeWorkspaceStorage Allocate(nuint size, nuint alignment)
    {
        if (alignment == 0)
            throw new NotSupportedException("TWIC list operation unavailable.");
        if (size == 0)
            throw new OverflowException("TWIC workspace capacity exceeded.");
        return NativeWorkspaceStorage.CreateSession(size, alignment, NativeCrypto.TC_FFI_twic_ccl_clear,
            static status => Check(status));
    }

    internal static void Release(NativeWorkspaceStorage storage)
    {
        if (storage.IsClosed) return;
        var view = storage.View();
        try { Check(NativeCrypto.TC_FFI_twic_ccl_clear(&view)); }
        finally { storage.Dispose(); }
    }

    /// <summary>
    /// Scan a complete line-terminated CSV list for a 25-byte binary FASC-N.
    /// A false result means the identifier was absent from this input.
    /// </summary>
    /// <param name="csv">Complete list with a line ending after each record.</param>
    /// <param name="fascn">Complete 25-byte binary FASC-N.</param>
    /// <param name="maxRecords">Inclusive limit on list entries.</param>
    /// <returns>True if this input lists the identifier. Check list freshness separately.</returns>
    /// <exception cref="ArgumentException">Invalid list or FASC-N.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Negative record limit.</exception>
    /// <exception cref="OverflowException">The list exceeds the record limit.</exception>
    /// <exception cref="NotSupportedException">CSV lookup is unavailable.</exception>
    public static bool Contains(ReadOnlySpan<byte> csv, ReadOnlySpan<byte> fascn, int maxRecords)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxRecords);
        NativeAbi.CheckAbi();
        fixed (byte* rows = csv)
        fixed (byte* id = fascn)
        {
            uint listed;
            int status = NativeCrypto.TC_FFI_twic_ccl_contains(rows, (nuint)csv.Length,
                id, (nuint)fascn.Length, (nuint)maxRecords, &listed);
            return status switch
            {
                FfiStatus.Ok => listed != 0,
                FfiStatus.Invalid => throw new ArgumentException("Invalid or incomplete TWIC list.", nameof(csv)),
                _ => throw FfiStatus.Failure(status, "TWIC list")
            };
        }
    }

    /// <summary>
    /// Check trusted Unix timestamps against an inclusive maximum age in seconds and a
    /// publication floor. False means the list is too old or below the floor.
    /// </summary>
    /// <param name="publishedAt">Trusted publication time in Unix seconds.</param>
    /// <param name="receivedAt">Local receipt time in Unix seconds.</param>
    /// <param name="now">Current time in Unix seconds.</param>
    /// <param name="maxAge">Inclusive maximum age in seconds.</param>
    /// <param name="minimumPublication">Earliest acceptable publication time in Unix seconds.</param>
    /// <returns>True when the supplied timestamps satisfy the age and publication rules.</returns>
    /// <exception cref="ArgumentException">The timestamps are out of order.</exception>
    /// <exception cref="NotSupportedException">Freshness checks are unavailable.</exception>
    public static bool IsFresh(ulong publishedAt, ulong receivedAt, ulong now, ulong maxAge,
                               ulong minimumPublication)
    {
        NativeAbi.CheckAbi();
        return NativeCrypto.TC_FFI_twic_ccl_check_freshness(
            publishedAt, receivedAt, now, maxAge, minimumPublication) switch
        {
            FfiStatus.Ok => true,
            FfiStatus.Stale => false,
            FfiStatus.Invalid => throw new ArgumentException("Expected publishedAt <= receivedAt <= now."),
            int status => throw FfiStatus.Failure(status, "TWIC list")
        };
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_contains(byte* csv, nuint csvLength, byte* fascn,
        nuint fascnLength, nuint maxRecords, uint* listed);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_check_freshness(ulong publishedAt, ulong receivedAt,
        ulong now, ulong maxAge, ulong minimumPublication);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_read(NativeBytes line, NativeWorkspace record);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_twic_ccl_stream_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_twic_ccl_stream_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_stream_init(NativeWorkspace* workspace,
        nuint maxBytes, nuint maxRecords);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_stream_update(NativeWorkspace* workspace,
        NativeBytes chunk,
        delegate* unmanaged[Cdecl]<nint, byte*, int> visit, nint context);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_stream_finish(NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_twic_ccl_index_size(nuint count);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_twic_ccl_index_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_index_from_memory(NativeWorkspace* workspace,
        NativeBytes image, nuint maxRecords);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_index_prepare(NativeWorkspace* workspace,
        nuint count, nuint maxRecords,
        delegate* unmanaged[Cdecl]<nint, nuint, byte*, int> source, nint context);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_index_contains(NativeWorkspace* workspace,
        NativeBytes fascn, nuint maxReads, uint* listed);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_twic_ccl_store_size(nuint slots, nuint recordsPerSlot);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_twic_ccl_store_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_store_init(NativeWorkspace* workspace,
        nuint slots, nuint recordsPerSlot);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_store_prepare(NativeWorkspace* workspace,
        nuint slot, NativeBytes image, ulong publishedAt, ulong receivedAt);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_store_discard(NativeWorkspace* workspace,
        nuint slot);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_store_publish(NativeWorkspace* workspace,
        nuint slot, nuint revision);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_store_acquire(NativeWorkspace* workspace,
        nuint* slot, nuint* revision, ulong* publishedAt, ulong* receivedAt);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_store_release(NativeWorkspace* workspace,
        nuint slot);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_snapshot_contains(NativeWorkspace* workspace,
        nuint slot, NativeBytes fascn, nuint maxReads, uint* listed);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_ccl_clear(NativeWorkspace* workspace);
}
