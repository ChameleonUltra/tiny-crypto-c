// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Permitted command length fields.</summary>
public enum ApduFormat : uint
{
    /// <summary>Up to 255 data bytes and 256 response bytes.</summary>
    Short = 0,
    /// <summary>Allow extended lengths when the command needs them.</summary>
    Extended = 1
}

/// <summary>How to interpret the class byte.</summary>
public enum ApduKind : uint
{
    /// <summary>Interindustry command with chaining controlled by the channel.</summary>
    Standard = 0,
    /// <summary>Preserve a proprietary class byte with the high bit set.</summary>
    Proprietary = 1
}

/// <summary>ISO/IEC 7816-4 response status classes.</summary>
public enum ApduStatusClass : uint
{
    /// <summary>Normal completion, 9000.</summary>
    Success = 0,
    /// <summary>More response bytes available, 61xx.</summary>
    MoreData,
    /// <summary>Warning, 62xx or 63xx.</summary>
    Warning,
    /// <summary>Execution error, 64xx through 66xx.</summary>
    Execution,
    /// <summary>Corrected response length, 6Cxx.</summary>
    WrongLe,
    /// <summary>Other checking error, 67xx through 6Fxx.</summary>
    Checking,
    /// <summary>Other 9xxx status.</summary>
    Proprietary,
    /// <summary>Outside the permitted status ranges.</summary>
    Invalid
}

/// <summary>Frame a single APDU without performing transport or retries.</summary>
/// <remarks>Zero ne omits Le. A disabled operation throws NotSupportedException.</remarks>
public static unsafe class Apdu
{
    /// <summary>Return the exact command size with the shortest permitted length fields.</summary>
    /// <param name="header">Command class, instruction and parameters.</param>
    /// <param name="data">Command data without the length fields.</param>
    /// <param name="ne">Requested response payload size in bytes. Zero omits Le.</param>
    /// <param name="format">Permitted APDU length encoding.</param>
    /// <param name="kind">Command coding rules for the class byte.</param>
    /// <returns>Bytes required by EncodeCommand, including the header and length fields.</returns>
    public static int CommandSize(ApduCommandHeader header, ReadOnlySpan<byte> data, uint ne = 0,
        ApduFormat format = ApduFormat.Short, ApduKind kind = ApduKind.Standard)
    {
        NativeAbi.CheckAbi();
        fixed (byte* input = data)
        {
            nuint size;
            FfiStatus.Check(NativeCrypto.TC_FFI_apdu_command_size(header.Cla,
                new NativeBytes(input, data.Length), ne, format, kind, &size), "APDU size");
            return checked((int)size);
        }
    }

    /// <summary>Write one command to a disjoint destination and return the byte count.</summary>
    /// <param name="header">Command class, instruction and parameters.</param>
    /// <param name="data">Command data without the length fields.</param>
    /// <param name="output">Separate buffer sized with CommandSize.</param>
    /// <param name="ne">Requested response payload size in bytes. Zero omits Le.</param>
    /// <param name="format">Permitted APDU length encoding.</param>
    /// <param name="kind">Command coding rules for the class byte.</param>
    /// <returns>Number of bytes written.</returns>
    public static int EncodeCommand(ApduCommandHeader header, ReadOnlySpan<byte> data, Span<byte> output,
        uint ne = 0, ApduFormat format = ApduFormat.Short, ApduKind kind = ApduKind.Standard)
    {
        NativeAbi.CheckAbi();
        fixed (byte* input = data)
        fixed (byte* dest = output)
        {
            nuint written;
            NativeWorkspace buffer = new() { Data = dest, Capacity = (nuint)output.Length };
            FfiStatus.Check(NativeCrypto.TC_FFI_apdu_command_encode(header.Cla, header.Ins,
                header.P1, header.P2, new NativeBytes(input, data.Length), ne, format, kind,
                buffer, &written), "APDU command", outputLimit: true);
            return checked((int)written);
        }
    }

    /// <summary>Separate a response payload from its two-byte status word.</summary>
    /// <param name="encoded">Complete response, including SW1 and SW2.</param>
    /// <param name="statusWord">Decoded status, with SW1 in the high byte.</param>
    /// <returns>Borrowed payload preceding the two status bytes.</returns>
    public static ReadOnlySpan<byte> ReadResponse(ReadOnlySpan<byte> encoded, out ushort statusWord)
    {
        NativeAbi.CheckAbi();
        fixed (byte* input = encoded)
        {
            ushort sw;
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_apdu_response_read(
                new NativeBytes(input, encoded.Length), &sw), "APDU response");
            statusWord = sw;
        }
        return encoded[..^2];
    }

    /// <summary>Classify a raw word, including invalid status values.</summary>
    /// <param name="statusWord">SW1 in the high byte and SW2 in the low byte.</param>
    /// <returns>Status category for the supplied word.</returns>
    public static ApduStatusClass ClassifyStatus(ushort statusWord)
    {
        NativeAbi.CheckAbi();
        uint result;
        FfiStatus.Check(NativeCrypto.TC_FFI_apdu_status_classify(statusWord, &result), "APDU status");
        return (ApduStatusClass)result;
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_command_size(byte cla, NativeBytes data, uint ne,
        ApduFormat format, ApduKind kind, nuint* size);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_command_encode(byte cla, byte ins, byte p1, byte p2,
        NativeBytes data, uint ne, ApduFormat format, ApduKind kind, NativeWorkspace output,
        nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_response_read(NativeBytes encoded, ushort* sw);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_status_classify(ushort sw, uint* statusClass);
}

/// <summary>A command to send, or the final response payload and status word.</summary>
/// <param name="Bytes">Owned copy of the outgoing command or final response data.</param>
/// <param name="Capacity">Maximum response size including SW1 and SW2.</param>
/// <param name="StatusWord">Final card status, with SW1 in the high byte.</param>
/// <remarks>Capacity includes SW1 SW2. Each step owns its copy of Bytes.</remarks>
public readonly record struct ApduStep(byte[] Bytes, int Capacity, ushort StatusWord)
{
    /// <summary>True when Bytes contains the combined response payload.</summary>
    public bool Complete => Capacity == 0;
}

/// <summary>Send one command and return the complete response including SW1 SW2.</summary>
/// <param name="command">Encoded APDU for one transport call.</param>
/// <param name="capacity">Maximum number of response bytes, including status.</param>
/// <returns>Complete response including SW1 and SW2.</returns>
public delegate byte[] ApduTransmit(ReadOnlySpan<byte> command, int capacity);

/// <summary>Bounded APDU transport with command chaining and GET RESPONSE.</summary>
public sealed unsafe class ApduChannel : IDisposable
{
    private readonly NativeWorkspaceStorage storage;

    /// <summary>Reserve command data and a combined response buffer including SW1 SW2.</summary>
    /// <param name="exchanges">Maximum number of command and response exchanges on this channel.</param>
    /// <param name="format">Permitted APDU length encoding.</param>
    /// <param name="maxData">Maximum command payload in bytes.</param>
    /// <param name="responseBytes">Capacity in bytes for the combined response including status.</param>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    /// <exception cref="ArgumentOutOfRangeException">A buffer length is negative.</exception>
    public ApduChannel(nuint exchanges, ApduFormat format = ApduFormat.Short,
        int maxData = 255, int responseBytes = 258)
    {
        NativeAbi.CheckAbi();
        nuint alignment = NativeCrypto.TC_FFI_apdu_channel_alignment();
        if (alignment == 0)
            throw new NotSupportedException("APDU channels are unavailable.");
        ArgumentOutOfRangeException.ThrowIfNegative(maxData);
        ArgumentOutOfRangeException.ThrowIfNegative(responseBytes);
        nuint size = NativeCrypto.TC_FFI_apdu_channel_size(format, (nuint)maxData, (nuint)responseBytes);
        if (size == 0 || exchanges == 0)
            throw new ArgumentException("Invalid APDU channel options.");
        storage = new NativeWorkspaceStorage(size, alignment);
        try
        {
            var workspace = storage.View();
            FfiStatus.Check(NativeCrypto.TC_FFI_apdu_channel_init(&workspace, format,
                exchanges, (nuint)maxData, (nuint)responseBytes), "APDU channel");
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    private NativeWorkspace View()
    {
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        return storage.View();
    }

    /// <summary>Remaining transmissions, including retries and GET RESPONSE.</summary>
    public nuint ExchangesLeft
    {
        get
        {
            using var operation = new StreamOperation(storage);
            var workspace = View();
            nuint left;
            FfiStatus.Check(NativeCrypto.TC_FFI_apdu_channel_exchanges_left(&workspace, &left),
                "APDU exchange count");
            return left;
        }
    }

    /// <summary>Tighten card limits and choose whether GET RESPONSE uses a plain CLA.</summary>
    /// <param name="maxCommandBytes">New upper bound on encoded command size in bytes.</param>
    /// <param name="maxResponseBytes">New upper bound on response size including the status word.</param>
    /// <param name="plainCla">Use a plain class byte for GET RESPONSE.</param>
    public void Restrict(nuint maxCommandBytes = 0, nuint maxResponseBytes = 0, bool plainCla = false)
    {
        using var operation = new StreamOperation(storage);
        var workspace = View();
        FfiStatus.Check(NativeCrypto.TC_FFI_apdu_channel_restrict(&workspace, maxCommandBytes,
            maxResponseBytes, plainCla ? 1u : 0u), "APDU card limits");
    }

    private static ApduStep CopyStep(NativeBytes frame, nuint capacity, ushort sw) =>
        new(new ReadOnlySpan<byte>(frame.Data, checked((int)frame.Length)).ToArray(),
            checked((int)capacity), sw);

    private static ApduStep Start(NativeWorkspace workspace, ApduCommandHeader header,
        ReadOnlySpan<byte> data, uint ne, ApduKind kind)
    {
        NativeBytes frame;
        nuint offered;
        fixed (byte* input = data)
            FfiStatus.Check(NativeCrypto.TC_FFI_apdu_exchange_begin(&workspace, header.Cla,
                header.Ins, header.P1, header.P2, new(input, data.Length), ne, kind,
                &frame, &offered), "APDU command");
        return CopyStep(frame, offered, 0);
    }

    /// <summary>Begin manual transport. Call Abort if delivery becomes uncertain.</summary>
    /// <param name="header">Command class, instruction and parameters.</param>
    /// <param name="data">Command data without the length fields.</param>
    /// <param name="ne">Requested response payload size in bytes. Zero omits Le.</param>
    /// <param name="kind">Command coding rules for the class byte.</param>
    /// <returns>First command and the allowed response capacity.</returns>
    public ApduStep Begin(ApduCommandHeader header, ReadOnlySpan<byte> data, uint ne = 0,
        ApduKind kind = ApduKind.Standard)
    {
        using var operation = new StreamOperation(storage);
        return Start(View(), header, data, ne, kind);
    }

    private static ApduStep Advance(NativeWorkspace workspace, ReadOnlySpan<byte> answer)
    {
        NativeBytes frame;
        nuint offered;
        ushort sw = 0;
        fixed (byte* input = answer)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_apdu_exchange_resume(&workspace,
                new(input, answer.Length), &frame, &offered, &sw), "APDU response");
        return CopyStep(frame, offered, sw);
    }

    /// <summary>Supply the complete wire response including both status bytes.</summary>
    /// <param name="answer">
    /// Complete card response to the previous command, including both status bytes.
    /// </param>
    /// <returns>Next command or final response. Check Complete before interpreting the bytes.</returns>
    public ApduStep Resume(ReadOnlySpan<byte> answer)
    {
        using var operation = new StreamOperation(storage);
        return Advance(View(), answer);
    }

    /// <summary>Drive one exchange through the transport, stopping on transport failure.</summary>
    /// <param name="header">Command class, instruction and parameters.</param>
    /// <param name="data">Command data without the length fields.</param>
    /// <param name="transmit">Synchronous callback for each command, including follow-up requests.</param>
    /// <param name="ne">Requested response payload size in bytes. Zero omits Le.</param>
    /// <param name="kind">Command coding rules for the class byte.</param>
    /// <returns>Combined response data and final card status.</returns>
    /// <exception cref="ArgumentNullException">The transport callback is null.</exception>
    public ApduStep Transceive(ApduCommandHeader header, ReadOnlySpan<byte> data, ApduTransmit transmit,
        uint ne = 0, ApduKind kind = ApduKind.Standard)
    {
        ArgumentNullException.ThrowIfNull(transmit);
        using var operation = new StreamOperation(storage);
        var workspace = View();
        var step = Start(workspace, header, data, ne, kind);
        try
        {
            while (!step.Complete)
                step = Advance(workspace, transmit(step.Bytes, step.Capacity));
            return step;
        }
        catch
        {
            NativeCrypto.TC_FFI_apdu_exchange_abort(&workspace);
            throw;
        }
    }

    /// <summary>Stop a pending exchange after uncertain delivery.</summary>
    public void Abort()
    {
        using var operation = new StreamOperation(storage);
        var workspace = View();
        FfiStatus.Check(NativeCrypto.TC_FFI_apdu_exchange_abort(&workspace), "APDU abort");
    }

    /// <summary>Wipe and release all channel storage.</summary>
    public void Dispose()
    {
        using var operation = new StreamOperation(storage);
        if (storage.IsClosed)
            return;
        var workspace = storage.View();
        try
        {
            FfiStatus.Check(NativeCrypto.TC_FFI_apdu_channel_clear(&workspace), "APDU clear");
        }
        finally
        {
            storage.Dispose();
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_apdu_channel_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_apdu_channel_size(ApduFormat format, nuint maxData,
        nuint responseBytes);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_channel_init(NativeWorkspace* channel, ApduFormat format,
        nuint exchanges, nuint maxData, nuint responseBytes);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_channel_restrict(NativeWorkspace* channel, nuint maxCommand,
        nuint maxResponse, uint plainCla);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_channel_exchanges_left(NativeWorkspace* channel, nuint* left);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_exchange_begin(NativeWorkspace* channel, byte cla, byte ins,
        byte p1, byte p2, NativeBytes data, uint ne, ApduKind kind, NativeBytes* frame, nuint* offered);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_exchange_resume(NativeWorkspace* channel, NativeBytes answer,
        NativeBytes* frame, nuint* offered, ushort* sw);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_exchange_abort(NativeWorkspace* channel);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_apdu_channel_clear(NativeWorkspace* channel);
}
