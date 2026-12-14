// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Owned binary FASC-N and the date it was added to the list.</summary>
public sealed class TwicCclRecord
{
    private readonly byte[] identifier;

    /// <summary>The exact 25 identifier bytes from the row.</summary>
    public ReadOnlySpan<byte> Fascn => identifier;

    /// <summary>Listing date. Evaluate publication freshness separately.</summary>
    public DateOnly ListedOn { get; }

    internal TwicCclRecord(ReadOnlySpan<byte> bytes)
    {
        const int size = OpenPhysical.TinyCryptoNet.Fascn.EncodedSize;
        identifier = bytes[..size].ToArray();
        ListedOn = new DateOnly(BinaryPrimitives.ReadUInt16BigEndian(bytes[size..]), bytes[size + 2], bytes[size + 3]);
    }
}

// Root a callback only for the synchronous native call. Exceptions must not cross the ABI.
internal sealed class CclCallback<T>(T callback) where T : Delegate
{
    internal readonly T Invoke = callback;
    internal Exception? Failure;
}

/// <summary>Import LF or CRLF terminated TWIC records across arbitrary chunk boundaries.</summary>
/// <remarks>Stage results until Finish succeeds. After failure discard the staged records and stream.
/// Overlapping calls throw InvalidOperationException.</remarks>
public sealed unsafe class TwicCclStream : IDisposable
{
    private readonly NativeWorkspaceStorage storage;

    /// <summary>Set inclusive byte and record limits. Zero permits none.</summary>
    /// <param name="maxBytes">Inclusive byte limit over the complete import.</param>
    /// <param name="maxRecords">Inclusive limit on list entries.</param>
    public TwicCclStream(nuint maxBytes, int maxRecords)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxRecords);
        NativeAbi.CheckAbi();
        storage = TwicCcl.Allocate(NativeCrypto.TC_FFI_twic_ccl_stream_size(),
            NativeCrypto.TC_FFI_twic_ccl_stream_alignment());
        try
        {
            var view = storage.View();
            TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_stream_init(&view, maxBytes, (nuint)maxRecords));
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Process complete records from the next fragment. Avoid calling this stream from its callback.
    /// </summary>
    /// <param name="chunk">Next bytes of CSV data, possibly ending within a record.</param>
    /// <param name="visitor">
    /// Synchronous callback for complete records. Return false to reject the import.
    /// </param>
    /// <exception cref="ObjectDisposedException">The stream has been disposed.</exception>
    /// <exception cref="ArgumentNullException">The record callback is null.</exception>
    public void AppendData(ReadOnlySpan<byte> chunk, Func<TwicCclRecord, bool> visitor)
    {
        ArgumentNullException.ThrowIfNull(visitor);
        using var operation = new StreamOperation(storage);
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        var callback = new CclCallback<Func<TwicCclRecord, bool>>(visitor);
        var handle = GCHandle.Alloc(callback);
        try
        {
            var view = storage.View();
            fixed (byte* input = chunk)
                TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_stream_update(&view,
                    new(input, chunk.Length), &Visit, GCHandle.ToIntPtr(handle)), callback.Failure);
        }
        finally { handle.Free(); }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static int Visit(nint context, byte* record)
    {
        CclCallback<Func<TwicCclRecord, bool>>? callback = null;
        try
        {
            callback = (CclCallback<Func<TwicCclRecord, bool>>)GCHandle.FromIntPtr(context).Target!;
            var row = new TwicCclRecord(new ReadOnlySpan<byte>(record, HostConstants.TwicCclRecordBytes));
            return callback.Invoke(row) ? FfiStatus.Ok : FfiStatus.SinkError;
        }
        catch (Exception error)
        {
            if (callback != null) callback.Failure = error;
            return FfiStatus.SinkError;
        }
    }

    /// <summary>Require a nonempty import ending on a complete record boundary.</summary>
    /// <exception cref="ObjectDisposedException">The stream has been disposed.</exception>
    public void Finish()
    {
        using var operation = new StreamOperation(storage);
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        var view = storage.View();
        TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_stream_finish(&view));
    }

    /// <summary>Discard pending input and release storage.</summary>
    public void Dispose()
    {
        using var operation = new StreamOperation(storage);
        TwicCcl.Release(storage);
    }
}

/// <summary>Own a sorted index of binary FASC-N values. Duplicate keys are allowed.</summary>
public sealed unsafe class TwicCclIndex : IDisposable
{
    private readonly NativeWorkspaceStorage storage;

    private static NativeWorkspaceStorage Allocate(int count, int maxRecords)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(count);
        ArgumentOutOfRangeException.ThrowIfNegative(maxRecords);
        if (count > maxRecords) throw new OverflowException("Too many CCL records.");
        NativeAbi.CheckAbi();
        return TwicCcl.Allocate(NativeCrypto.TC_FFI_twic_ccl_index_size((nuint)count),
            NativeCrypto.TC_FFI_twic_ccl_index_alignment());
    }

    /// <summary>Copy a nonempty sequence of sorted 25-byte keys with no delimiters or dates.</summary>
    /// <param name="image">Sorted 25-byte binary FASC-Ns without separators. The bytes are copied.</param>
    /// <param name="maxRecords">Inclusive limit on list entries.</param>
    /// <exception cref="ArgumentException">The image ends with an incomplete identifier.</exception>
    public TwicCclIndex(ReadOnlySpan<byte> image, int maxRecords)
    {
        if (image.Length % Fascn.EncodedSize != 0)
            throw new ArgumentException("Incomplete CCL key.", nameof(image));
        storage = Allocate(image.Length / Fascn.EncodedSize, maxRecords);
        try
        {
            var view = storage.View();
            fixed (byte* input = image)
                TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_index_from_memory(&view,
                    new(input, image.Length), (nuint)maxRecords));
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    /// <summary>Copy a sorted source during construction. Return one 25-byte key per zero-based position.
    /// The source can reuse its buffer after each read.</summary>
    /// <param name="count">Number of sorted records available from the source.</param>
    /// <param name="maxRecords">Inclusive limit on list entries.</param>
    /// <param name="source">Callback returning a 25-byte key for each zero-based position.</param>
    /// <exception cref="ArgumentNullException">The record source is null.</exception>
    public TwicCclIndex(int count, int maxRecords, Func<int, ReadOnlyMemory<byte>> source)
    {
        ArgumentNullException.ThrowIfNull(source);
        storage = Allocate(count, maxRecords);
        try
        {
            var view = storage.View();
            var callback = new CclCallback<Func<int, ReadOnlyMemory<byte>>>(source);
            var handle = GCHandle.Alloc(callback);
            try
            {
                TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_index_prepare(&view, (nuint)count,
                    (nuint)maxRecords, &Fetch, GCHandle.ToIntPtr(handle)), callback.Failure);
            }
            finally { handle.Free(); }
            GC.KeepAlive(storage);
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static int Fetch(nint context, nuint position, byte* key)
    {
        CclCallback<Func<int, ReadOnlyMemory<byte>>>? callback = null;
        try
        {
            callback = (CclCallback<Func<int, ReadOnlyMemory<byte>>>)GCHandle.FromIntPtr(context).Target!;
            var bytes = callback.Invoke(checked((int)position)).Span;
            if (bytes.Length != Fascn.EncodedSize)
                return FfiStatus.SourceError;
            bytes.CopyTo(new Span<byte>(key, Fascn.EncodedSize));
            return FfiStatus.Ok;
        }
        catch (Exception error)
        {
            if (callback != null) callback.Failure = error;
            return FfiStatus.SourceError;
        }
    }

    /// <summary>Search for an exact 25-byte key. Exhausting maxReads throws OverflowException.</summary>
    /// <param name="fascn">Complete 25-byte binary FASC-N.</param>
    /// <param name="maxReads">Maximum number of indexed reads allowed for this lookup.</param>
    /// <returns>True for an exact identifier match. False when the key is absent.</returns>
    /// <exception cref="OverflowException">The search reached the read limit.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The read limit is negative.</exception>
    /// <exception cref="ObjectDisposedException">The index is closed.</exception>
    public bool Contains(ReadOnlySpan<byte> fascn, int maxReads)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxReads);
        lock (storage)
        {
            ObjectDisposedException.ThrowIf(storage.IsClosed, this);
            var view = storage.View();
            uint listed;
            fixed (byte* id = fascn)
                TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_index_contains(&view,
                    new(id, fascn.Length), (nuint)maxReads, &listed));
            return listed != 0;
        }
    }

    /// <summary>Wipe and release all indexed keys.</summary>
    public void Dispose()
    {
        lock (storage) TwicCcl.Release(storage);
    }
}
