// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>The four header bytes of a command APDU.</summary>
/// <param name="Cla">Instruction class, including logical channel and secure messaging bits.</param>
/// <param name="Ins">Instruction code.</param>
/// <param name="P1">First instruction parameter.</param>
/// <param name="P2">Second instruction parameter.</param>
public readonly record struct ApduCommandHeader(byte Cla, byte Ins, byte P1, byte P2);

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NativeBytes(byte* data, int length)
{
    internal byte* Data = data;
    internal nuint Length = (nuint)length;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NativeWorkspace
{
    internal void* Data;
    internal nuint Capacity;
}

internal static unsafe partial class NativeAbi
{
    internal const string Library = "tiny-crypto-c-ffi";

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_abi_version();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial uint TC_FFI_layout_matches(
        uint record, nuint size, nuint alignment, nuint* offsets, nuint count);

    [StructLayout(LayoutKind.Sequential)]
    private struct Aligned<T> where T : unmanaged
    {
        internal byte Prefix;
        internal T Value;
    }

    internal static bool CheckLayout<T>(uint record, params string[] fields) where T : unmanaged
    {
        Aligned<T> probe = default;
        nuint alignment = (nuint)((byte*)&probe.Value - (byte*)&probe);
        var offsets = new nuint[fields.Length];
        for (int i = 0; i < fields.Length; ++i)
            offsets[i] = (nuint)Marshal.OffsetOf<T>(fields[i]);
        fixed (nuint* data = offsets)
            return TC_FFI_layout_matches(record, (nuint)sizeof(T), alignment, data,
                (nuint)fields.Length) == 1;
    }

    internal const uint AbiVersion = 3;

    private static readonly Lazy<bool> LayoutsMatch = new(() =>
        TC_FFI_abi_version() == AbiVersion &&
        CheckLayout<NativeBytes>(1, nameof(NativeBytes.Data), nameof(NativeBytes.Length)) &&
        CheckLayout<NativeWorkspace>(12, nameof(NativeWorkspace.Data), nameof(NativeWorkspace.Capacity)) &&
        CheckLayout<Limits>(13, nameof(Limits.MaxInput), nameof(Limits.MaxValue),
            nameof(Limits.MaxElements), nameof(Limits.MaxDepth)) &&
        CheckLayout<NativeTrust>(14, nameof(NativeTrust.Anchors), nameof(NativeTrust.AnchorCount),
            nameof(NativeTrust.Candidates), nameof(NativeTrust.CandidateCount),
            nameof(NativeTrust.Crls), nameof(NativeTrust.CrlCount), nameof(NativeTrust.Purpose),
            nameof(NativeTrust.KeyUsage), nameof(NativeTrust.Year), nameof(NativeTrust.Month),
            nameof(NativeTrust.Day), nameof(NativeTrust.Hour), nameof(NativeTrust.Minute),
            nameof(NativeTrust.Second), nameof(NativeTrust.Revocation), nameof(NativeTrust.Compatibility)) &&
        CheckLayout<NativeValidationReport>(15, nameof(NativeValidationReport.AnchorIndex),
            nameof(NativeValidationReport.Remaining), nameof(NativeValidationReport.RevocationChecked)) &&
        CheckLayout<CardCertificateRequest>(16, nameof(CardCertificateRequest.CardGuid),
            nameof(CardCertificateRequest.Ocsp), nameof(CardCertificateRequest.MaxResponses),
            nameof(CardCertificateRequest.MaxCertificates), nameof(CardCertificateRequest.Profile),
            nameof(CardCertificateRequest.KeyReference), nameof(CardCertificateRequest.TwicReaderPolicy)) &&
        CheckLayout<CmsRequest>(17, nameof(CmsRequest.ExpectedType), nameof(CmsRequest.Signer),
            nameof(CmsRequest.Detached), nameof(CmsRequest.DetachedCount), nameof(CmsRequest.SignerIndex),
            nameof(CmsRequest.AttributeOids), nameof(CmsRequest.OtherAttributes)) &&
        CheckLayout<Entropy>(18, nameof(Entropy.Fill), nameof(Entropy.Context)));

    internal static void CheckAbi()
    {
        if (!LayoutsMatch.Value)
            throw new PlatformNotSupportedException("Incompatible tiny-crypto-c host ABI.");
    }
}

internal sealed unsafe class NativeWorkspaceStorage : SafeHandleZeroOrMinusOneIsInvalid
{
    private readonly nuint capacity;

    internal NativeWorkspaceStorage(nuint size, nuint alignment) : base(ownsHandle: true)
    {
        capacity = size;
        SetHandle((nint)NativeMemory.AlignedAlloc(size, Math.Max(alignment, (nuint)IntPtr.Size)));
    }

    internal delegate int ClearSession(NativeWorkspace* workspace);

    internal static NativeWorkspaceStorage CreateSession(nuint size, nuint alignment,
        ClearSession clear, Action<int> check)
    {
        var storage = new NativeWorkspaceStorage(size, alignment);
        try
        {
            var workspace = storage.View();
            check(clear(&workspace));
            return storage;
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    internal NativeWorkspace View() =>
        new() { Data = (void*)DangerousGetHandle(), Capacity = capacity };

    protected override bool ReleaseHandle()
    {
        NativeMemory.Clear((void*)handle, capacity);
        NativeMemory.AlignedFree((void*)handle);
        return true;
    }
}

internal interface ISecureChannelPolicy : IDisposable
{
    Exception TakeFailure();
}

/// <summary>Selects the command or response operation whose output capacity to measure.</summary>
public enum SecureMessageOperation : uint
{
    /// <summary>Host protection of a clear command body.</summary>
    ProtectCommand = 1,
    /// <summary>Card authentication and decryption of a received command body.</summary>
    UnprotectCommand,
    /// <summary>Card protection of a clear response body.</summary>
    ProtectResponse,
    /// <summary>Host authentication and decryption of a received response body.</summary>
    UnprotectResponse,
}

internal sealed unsafe class SecureChannelSession(
    NativeWorkspaceStorage storage, string ownerName, string protocol,
    Func<string, int, Exception, Exception> createError, ISecureChannelPolicy policy = null)
    : IDisposable
{
    internal delegate int CommandOperation(NativeWorkspace* workspace, byte* cla, byte ins,
        byte p1, byte p2, byte* input, nuint length, byte* output, nuint capacity, nuint* written);

    internal delegate int ResponseOperation(NativeWorkspace* workspace, ushort statusWord,
        byte* input, nuint length, byte* output, nuint capacity, nuint* written);

    internal delegate int SessionOperation(NativeWorkspace* workspace);

    internal delegate int ResponseNeOperation(NativeWorkspace* workspace, uint clearNe, uint* protectedNe);

    internal int ResponseNe(int clearNe, ResponseNeOperation measure)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(clearNe);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(clearNe, 256);
        lock (this)
        {
            var workspace = GetWorkspace();
            uint result;
            Check(measure(&workspace, (uint)clearNe, &result), $"{protocol} protected response length");
            return checked((int)result);
        }
    }

    internal delegate int CapacityOperation(NativeWorkspace* workspace, SecureMessageOperation operation,
        ushort statusWord, nuint inputLength, nuint* required);

    internal int MessageCapacity(SecureMessageOperation operation, int inputLength, ushort statusWord,
        CapacityOperation measure)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(inputLength);
        lock (this)
        {
            var workspace = GetWorkspace();
            nuint required;
            Check(measure(&workspace, operation, statusWord, (nuint)inputLength, &required),
                $"{protocol} message capacity");
            return checked((int)required);
        }
    }

    private bool inNativeCall;

    private void CheckReentry()
    {
        if (inNativeCall)
            throw new InvalidOperationException($"Cannot reenter an {protocol} session during authorization.");
    }

    // Callers hold this monitor once the session is visible to other threads.
    internal NativeWorkspace GetWorkspace()
    {
        CheckReentry();
        ObjectDisposedException.ThrowIf(storage.IsClosed, ownerName);
        return storage.View();
    }

    internal void Check(int status, string operation)
    {
        // Native code borrows pointers into both handles through the end of the call.
        GC.KeepAlive(storage);
        GC.KeepAlive(policy);
        if (status != FfiStatus.Ok)
            throw createError(operation, status, policy?.TakeFailure());
    }

    public void Dispose()
    {
        lock (this)
        {
            CheckReentry();
            storage.Dispose();
            policy?.Dispose();
        }
    }

    internal void Control(SessionOperation operation, string description)
    {
        lock (this)
        {
            var workspace = GetWorkspace();
            Check(operation(&workspace), description);
        }
    }

    internal int ProcessCommand(ref ApduCommandHeader header, ReadOnlySpan<byte> input,
        Span<byte> output, CommandOperation operation, string description)
    {
        lock (this)
        {
            var workspace = GetWorkspace();
            byte cla = header.Cla;
            nuint written;
            fixed (byte* data = input, result = output)
            {
                int status;
                inNativeCall = true;
                try
                {
                    status = operation(&workspace, &cla, header.Ins, header.P1, header.P2,
                        data, (nuint)input.Length, result, (nuint)output.Length, &written);
                }
                finally
                {
                    inNativeCall = false;
                }
                Check(status, description);
            }
            header = header with { Cla = cla };
            return checked((int)written);
        }
    }

    internal int ProcessResponse(ushort statusWord, ReadOnlySpan<byte> input, Span<byte> output,
        ResponseOperation operation, string description)
    {
        lock (this)
        {
            var workspace = GetWorkspace();
            nuint written;
            fixed (byte* data = input, result = output)
                Check(operation(&workspace, statusWord, data, (nuint)input.Length,
                    result, (nuint)output.Length, &written), description);
            return checked((int)written);
        }
    }
}
