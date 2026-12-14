// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Forward-only sibling cursor over a borrowed buffer. A copy has its own position.</summary>
public unsafe ref struct TlvReader
{
    [InlineArray(HostConstants.TlvCursorEntries)]
    private struct Cursor
    {
        private nuint first;
    }

    private readonly TlvProfile profile;
    private readonly ReadOnlySpan<byte> input;
    private readonly Limits limits;
    private readonly bool child;
    private Cursor cursor;
    private TlvElement current;

    internal TlvReader(TlvProfile profile, ReadOnlySpan<byte> input, ParseLimits limits, bool child)
    {
        this.profile = profile;
        this.input = input;
        this.limits = limits.Native;
        this.child = child;
    }

    /// <summary>Enumerate the remaining elements from a copy of this cursor.</summary>
    /// <returns>An independent copy of the current cursor.</returns>
    public readonly TlvReader GetEnumerator() => this;

    /// <summary>The last element returned by a successful MoveNext, borrowed from the input.</summary>
    public readonly TlvElement Current => !current.Encoded.IsEmpty ? current :
        throw new InvalidOperationException("The TLV cursor is not positioned on an element.");

    /// <summary>Advance one sibling. Return false at the end. Malformed or truncated input throws
    /// ArgumentException. Keep the entire input unchanged for the lifetime of the cursor.</summary>
    /// <returns>True when Current holds another item. False at the end of the sequence.</returns>
    /// <exception cref="ArgumentException">The input is malformed or truncated.</exception>
    public bool MoveNext()
    {
        NativeAbi.CheckAbi();
        current = default;
        Span<nuint> fields = cursor;
        int status;
        fixed (byte* data = input)
        fixed (nuint* row = fields)
            status = NativeCrypto.TC_FFI_tlv_next(profile, new(data, input.Length), limits,
                child ? 1u : 0u, row, HostConstants.TlvCursorEntries);
        if (status == FfiStatus.End) return false;
        FfiStatus.CheckEncoding(status, "TLV");
        // The end offset includes any padding skipped before this sibling.
        var layout = fields[2..];
        int start = checked((int)(fields[0] - layout[7]));
        current = new TlvElement(input[start..], layout);
        return true;
    }
}

/// <summary>Kind of notification received during a TLV walk or stream.</summary>
public enum TlvEventKind : uint
{
    /// <summary>A complete header.</summary>
    Begin = HostConstants.TlvBegin,
    /// <summary>One fragment of a primitive value.</summary>
    Value = HostConstants.TlvValue,
    /// <summary>The end of an element.</summary>
    Close = HostConstants.TlvClose
}

/// <summary>A borrowed view valid only during the visitor call.</summary>
public readonly ref struct TlvEvent
{
    private readonly TlvHeader header;

    /// <summary>Which part of the element the reader reached.</summary>
    public TlvEventKind Kind { get; }
    /// <summary>Byte offset from the start of the whole message.</summary>
    public nuint Offset { get; }
    /// <summary>Number of enclosing constructed elements. Roots have depth zero.</summary>
    public nuint Depth { get; }
    /// <summary>Header bytes, primitive fragment, or BER end marker. Definite closes are empty.</summary>
    public ReadOnlySpan<byte> Bytes { get; }
    /// <summary>The decoded header. Available only for Begin events.</summary>
    public TlvHeader Header => Kind == TlvEventKind.Begin ? header :
        throw new InvalidOperationException("Only a TLV begin event carries a header.");

    internal TlvEvent(TlvEventKind kind, nuint offset, nuint depth, ReadOnlySpan<byte> bytes,
        scoped ReadOnlySpan<nuint> layout)
    {
        Kind = kind;
        Offset = offset;
        Depth = depth;
        Bytes = bytes;
        if (kind == TlvEventKind.Begin) header = new TlvHeader(bytes, layout);
    }
}

/// <summary>Return true to continue, or false to reject the message. Keep input unchanged
/// and copy any bytes you need after the callback returns.</summary>
/// <param name="item">Event whose byte views are valid for this callback only.</param>
/// <returns>True to continue parsing or false to reject the message.</returns>
public delegate bool TlvVisitor(TlvEvent item);

public static unsafe partial class Tlv
{
    /// <summary>Enumerate definite-length roots, skipping padding allowed by the profile.
    /// Checking starts on the first MoveNext. Each cursor has its own element limit.</summary>
    /// <param name="profile">Tag and length rules for the encoded data.</param>
    /// <param name="input">Input bytes. Keep stable while using any returned views.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>A cursor over the root elements. Parsing begins on MoveNext.</returns>
    public static TlvReader ReadElements(TlvProfile profile, ReadOnlySpan<byte> input, ParseLimits limits)
        => new(profile, input, limits, child: false);

    /// <summary>Enumerate the immediate children of exactly one definite constructed element.
    /// Supply the full encoded parent. Padding between children is invalid.</summary>
    /// <param name="profile">Tag and length rules for the encoded data.</param>
    /// <param name="encodedParent">Complete definite-length constructed element.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>A cursor limited to the parent’s immediate children.</returns>
    public static TlvReader ReadChildren(TlvProfile profile, ReadOnlySpan<byte> encodedParent, ParseLimits limits)
        => new(profile, encodedParent, limits, child: true);

    /// <summary>Check all roots and descendants using one set of limits and at most 32 constructed
    /// levels. Omit the visitor for validation alone. Commit results only after successful return.</summary>
    /// <param name="profile">Tag and length rules for the encoded data.</param>
    /// <param name="input">Input bytes. Keep stable while using any returned views.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="visitor">Optional callback. Omit it to check the structure alone.</param>
    /// <exception cref="InvalidOperationException">The visitor rejected the message.</exception>
    public static void Walk(TlvProfile profile, ReadOnlySpan<byte> input, ParseLimits limits,
        TlvVisitor? visitor = null)
    {
        NativeAbi.CheckAbi();
        using var callback = new TlvCallback(visitor);
        fixed (byte* data = input)
            callback.Check(NativeCrypto.TC_FFI_tlv_walk(profile, new(data, input.Length), limits.Native,
                callback.Function, callback.Context));
    }
}

// The native reader borrows one managed visitor for the duration of a synchronous call.
internal sealed unsafe class TlvCallback : IDisposable
{
    private readonly TlvVisitor? visitor;
    private GCHandle handle;
    private Exception? failure;

    internal TlvCallback(TlvVisitor? visitor)
    {
        this.visitor = visitor;
        if (visitor != null) handle = GCHandle.Alloc(this);
    }

    internal nint Context => GCHandle.ToIntPtr(handle);

    internal delegate* unmanaged[Cdecl]<nint, uint, nuint, nuint, byte*, nuint, nuint*, int> Function
        => visitor == null ? null : &Visit;

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static int Visit(nint context, uint kind, nuint offset, nuint depth,
        byte* data, nuint length, nuint* header)
    {
        TlvCallback? callback = null;
        try
        {
            callback = (TlvCallback)GCHandle.FromIntPtr(context).Target!;
            var item = new TlvEvent((TlvEventKind)kind, offset, depth, new(data, checked((int)length)),
                header == null ? default : new ReadOnlySpan<nuint>(header, HostConstants.TlvLayoutEntries));
            return callback.visitor!(item) ? FfiStatus.Ok : FfiStatus.SinkError;
        }
        catch (Exception error)
        {
            if (callback != null) callback.failure = error;
            return FfiStatus.SinkError;
        }
    }

    internal void Check(int status)
    {
        // Unwind the native call before propagating a managed exception.
        if (failure != null) ExceptionDispatchInfo.Throw(failure);
        if (status == FfiStatus.SinkError)
            throw new InvalidOperationException("TLV visitor rejected the message.");
        FfiStatus.CheckEncoding(status, "TLV");
    }

    public void Dispose()
    {
        if (handle.IsAllocated) handle.Free();
    }
}

/// <summary>Incrementally check a sequence of roots. The limits apply across all chunks.
/// Overlapping calls throw InvalidOperationException. Discard provisional results on any error.
/// Dispose the stream to wipe its storage.</summary>
public sealed unsafe class TlvStream : IDisposable
{
    private readonly NativeWorkspaceStorage storage;

    /// <summary>Allocate storage for one message with up to 32 constructed levels.</summary>
    /// <param name="profile">Tag and length rules for the encoded data.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    public TlvStream(TlvProfile profile, ParseLimits limits)
    {
        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_tlv_stream_size();
        if (size == 0) throw new NotSupportedException("Streaming TLV unavailable in this build.");
        storage = new NativeWorkspaceStorage(size, 1);
        try
        {
            var view = storage.View();
            FfiStatus.Check(NativeCrypto.TC_FFI_tlv_stream_init(&view, profile, limits.Native), "TLV stream");
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Feed the next message fragment to the decoder. Keep callbacks synchronous and avoid reentry.
    /// </summary>
    /// <param name="chunk">Next consecutive input bytes.</param>
    /// <param name="visitor">Synchronous callback for parsing events. Do not reenter the stream.</param>
    /// <returns>True at a root boundary. False if an element is incomplete.</returns>
    /// <exception cref="ObjectDisposedException">The stream has been disposed.</exception>
    public bool AppendData(ReadOnlySpan<byte> chunk, TlvVisitor? visitor = null)
    {
        using var operation = new StreamOperation(storage);
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        using var callback = new TlvCallback(visitor);
        var view = storage.View();
        int status;
        fixed (byte* input = chunk)
            status = NativeCrypto.TC_FFI_tlv_stream_feed(&view, new(input, chunk.Length),
                callback.Function, callback.Context);
        if (status == FfiStatus.More) return false;
        callback.Check(status);
        return true;
    }

    /// <summary>Require a complete message. Truncated input raises ArgumentException.</summary>
    /// <exception cref="ArgumentException">The input is malformed or truncated.</exception>
    /// <exception cref="ObjectDisposedException">The stream has been disposed.</exception>
    public void Finish()
    {
        using var operation = new StreamOperation(storage);
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        var view = storage.View();
        FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_tlv_stream_finish(&view), "TLV stream");
    }

    /// <summary>Discard pending input and release the workspace.</summary>
    public void Dispose()
    {
        using var operation = new StreamOperation(storage);
        storage.Dispose();
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_next(TlvProfile profile, NativeBytes input,
        Limits limits, uint child, nuint* cursor, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_walk(TlvProfile profile, NativeBytes input,
        Limits limits, delegate* unmanaged[Cdecl]<nint, uint, nuint, nuint, byte*, nuint, nuint*, int> visit,
        nint context);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_tlv_stream_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_stream_init(NativeWorkspace* workspace, TlvProfile profile,
        Limits limits);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_stream_feed(NativeWorkspace* workspace, NativeBytes chunk,
        delegate* unmanaged[Cdecl]<nint, uint, nuint, nuint, byte*, nuint, nuint*, int> visit, nint context);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_tlv_stream_finish(NativeWorkspace* workspace);
}
