// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Write the complete card response including SW1 and SW2. Return the byte count.</summary>
/// <param name="command">Encoded command for this exchange.</param>
/// <param name="response">Destination for response data followed by the two status bytes.</param>
/// <returns>Bytes written, including SW1 and SW2.</returns>
public delegate int PivTransmit(ReadOnlySpan<byte> command, Span<byte> response);

/// <summary>Current application, security state and last card status word.</summary>
/// <param name="Contactless">True when the link uses the contactless interface.</param>
/// <param name="Application">Application selected on the card.</param>
/// <param name="Profile">Credential profile used to interpret the card data.</param>
/// <param name="Secured">Whether messages are protected.</param>
/// <param name="Lost">Whether the current link can no longer continue.</param>
/// <param name="Vci">Virtual contact interface state.</param>
/// <param name="PinVerified">Whether the PIN was verified on this link.</param>
/// <param name="Suite">Selected secure messaging suite.</param>
/// <param name="Status">Most recent card status word.</param>
public readonly record struct PivLinkInfo(bool Contactless, PivApplication Application,
    CardProfile Profile, bool Secured, bool Lost, bool Vci, bool PinVerified, byte Suite, ushort Status);

/// <summary>Verification state. Retries is null when the card omitted the count.</summary>
/// <param name="Verified">Whether the reference is verified.</param>
/// <param name="Submitted">Whether verification data was sent.</param>
/// <param name="Retries">Attempts remaining, or null when unavailable.</param>
public readonly record struct PivReference(bool Verified, bool Submitted, int? Retries);

/// <summary>One synchronous PIV or TWIC transport. Dispose before releasing the reader.</summary>
public sealed unsafe partial class PivLink : IDisposable
{
    private readonly NativeWorkspaceStorage storage;
    private readonly PivTransmit transmit;
    private GCHandle context;
    private bool busy;

    /// <summary>Limit exchanges across the link lifetime. Zero byte limits use the card defaults.</summary>
    /// <param name="transmit">Synchronous card transport retained for the link lifetime.</param>
    /// <param name="exchanges">Maximum number of command and response exchanges on this channel.</param>
    /// <param name="contactless">True when using a contactless reader.</param>
    /// <param name="format">Permitted APDU length encoding.</param>
    /// <param name="plainCla">Use a plain class byte for GET RESPONSE.</param>
    /// <param name="commandMax">Maximum command bytes. Zero selects the default.</param>
    /// <param name="responseMax">Maximum response bytes. Zero selects the default.</param>
    /// <param name="ne">Expected response payload length for card requests.</param>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    /// <exception cref="ArgumentNullException">The card transport callback is null.</exception>
    public PivLink(PivTransmit transmit, nuint exchanges, bool contactless = false,
        ApduFormat format = ApduFormat.Short, bool plainCla = false, nuint commandMax = 0,
        nuint responseMax = 0, uint ne = 0)
    {
        ArgumentNullException.ThrowIfNull(transmit);
        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_piv_link_size();
        if (size == 0) throw new NotSupportedException("PIV links unavailable.");
        this.transmit = transmit;
        storage = new NativeWorkspaceStorage(size, NativeCrypto.TC_FFI_piv_link_alignment());
        try
        {
            // A transport may capture the link. Keep the callback rooted only by the owner.
            context = GCHandle.Alloc(transmit, GCHandleType.Weak);
            var job = storage.View();
            FfiStatus.Check(NativeCrypto.TC_FFI_piv_link_init(&job, &Send, GCHandle.ToIntPtr(context),
                format, contactless ? 1u : 0u, plainCla ? 1u : 0u, exchanges, commandMax, responseMax, ne),
                "PIV link");
        }
        catch
        {
            if (context.IsAllocated) context.Free();
            storage.Dispose();
            throw;
        }
    }

    /// <summary>Release the transport handle if the link was abandoned.</summary>
    ~PivLink()
    {
        if (context.IsAllocated) context.Free();
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static int Send(nint context, byte* command, nuint length, byte* response, nuint capacity,
        nuint* written)
    {
        try
        {
            var send = (PivTransmit)GCHandle.FromIntPtr(context).Target!;
            int n = send(new(command, checked((int)length)), new(response, checked((int)capacity)));
            if (n < 0 || (nuint)n > capacity) return FfiStatus.Error;
            *written = (nuint)n;
            return FfiStatus.Ok;
        }
        catch { return FfiStatus.Error; }
    }

    private NativeWorkspace Enter()
    {
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        if (busy) throw new InvalidOperationException("PIV link is busy.");
        busy = true;
        return storage.View();
    }

    private void Exit()
    {
        busy = false;
        GC.KeepAlive(transmit);
    }

    /// <summary>Read the current state without contacting the card.</summary>
    public PivLinkInfo Info
    {
        get
        {
            lock (storage)
            {
                var job = Enter();
                try
                {
                    var row = new nuint[9];
                    fixed (nuint* p = row)
                        FfiStatus.Check(NativeCrypto.TC_FFI_piv_link_info(&job, p, 9), "PIV state");
                    return new(row[0] != 0, (PivApplication)row[1], (CardProfile)row[2],
                        row[3] != 0, row[4] != 0, row[5] != 0, row[6] != 0, (byte)row[7], (ushort)row[8]);
                }
                finally { Exit(); }
            }
        }
    }

    /// <summary>Select an application. Returned fields borrow the response buffer.</summary>
    /// <param name="application">Application selected on the card.</param>
    /// <param name="response">
    /// Caller-owned response buffer. Keep unchanged while using the returned fields.
    /// </param>
    /// <param name="allowTwicSubversion">
    /// Allow Legacy handling of an unknown TWIC version 01 subversion.
    /// </param>
    /// <returns>Application information borrowed from response.</returns>
    public PivApplicationInfo Select(PivApplication application, Span<byte> response,
        bool allowTwicSubversion = false)
    {
        lock (storage)
        {
            var job = Enter();
            try
            {
                var row = new nuint[HostConstants.PivApplicationEntries];
                fixed (byte* data = response)
                fixed (nuint* p = row)
                    FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_select(&job, application,
                        allowTwicSubversion ? 1u : 0u, new() { Data = data, Capacity = (nuint)response.Length },
                        p, (nuint)row.Length), "PIV selection");
                return new PivApplicationInfo(response, row);
            }
            finally { Exit(); }
        }
    }

    /// <summary>Read a complete data object. The return value includes tag and length.</summary>
    /// <param name="tag">Encoded object identifier tag for GET DATA.</param>
    /// <param name="response">Space for the complete encoded object.</param>
    /// <returns>Bytes written including the tag and length.</returns>
    public int GetData(ReadOnlySpan<byte> tag, Span<byte> response)
    {
        lock (storage)
        {
            var job = Enter();
            try
            {
                nuint length;
                fixed (byte* id = tag, data = response)
                    FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_get_data(&job, new(id, tag.Length),
                        new() { Data = data, Capacity = (nuint)response.Length }, &length), "PIV object");
                return checked((int)length);
            }
            finally { Exit(); }
        }
    }

    /// <summary>Query a reference without submitting a PIN.</summary>
    /// <param name="reference">Card reference identifying the verification method.</param>
    /// <returns>Verification outcome and the remaining attempts reported by the card.</returns>
    public PivReference VerifyStatus(byte reference) => Reference(reference, false, [], 0);

    /// <summary>Request a single verification subject to the native retry floor.</summary>
    /// <param name="reference">Card reference identifying the verification method.</param>
    /// <param name="pin">Caller-owned verification bytes. Clear after use.</param>
    /// <param name="minimumRetries">Retry threshold checked before submission.</param>
    /// <returns>Verification outcome and the remaining attempts reported by the card.</returns>
    public PivReference VerifyPin(byte reference, ReadOnlySpan<byte> pin, uint minimumRetries)
        => Reference(reference, true, pin, minimumRetries);

    private PivReference Reference(byte reference, bool submit, ReadOnlySpan<byte> pin, uint minimum)
    {
        lock (storage)
        {
            var job = Enter();
            try
            {
                var row = new nuint[4];
                fixed (byte* input = pin)
                fixed (nuint* p = row)
                    FfiStatus.Check(NativeCrypto.TC_FFI_piv_reference(&job, reference, submit ? 1u : 0u,
                        new(input, pin.Length), minimum, p, 4), "PIV reference");
                return new(row[0] != 0, row[1] != 0, row[2] != 0 ? (int)row[3] : null);
            }
            finally { Exit(); }
        }
    }

    /// <summary>Wipe the link and release its transport callback.</summary>
    public void Dispose()
    {
        lock (storage)
        {
            if (storage.IsClosed) return;
            var job = Enter();
            try { FfiStatus.Check(NativeCrypto.TC_FFI_piv_link_clear(&job), "PIV cleanup"); }
            finally
            {
                Exit();
                storage.Dispose();
                context.Free();
                GC.SuppressFinalize(this);
            }
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_piv_link_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_piv_link_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_link_init(NativeWorkspace* job,
        delegate* unmanaged[Cdecl]<nint, byte*, nuint, byte*, nuint, nuint*, int> transmit,
        nint context, ApduFormat format, uint contactless, uint plainCla, nuint exchanges,
        nuint commandMax, nuint responseMax, uint ne);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_link_clear(NativeWorkspace* job);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_link_info(NativeWorkspace* job, nuint* row, nuint count);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_select(NativeWorkspace* job, PivApplication application,
        uint compatible, NativeWorkspace response, nuint* row, nuint count);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_get_data(NativeWorkspace* job, NativeBytes tag,
        NativeWorkspace response, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_reference(NativeWorkspace* job, uint reference,
        uint submit, NativeBytes pin, uint minimumRetries, nuint* row, nuint count);
}
