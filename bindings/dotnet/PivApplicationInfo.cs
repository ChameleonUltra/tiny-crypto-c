// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Command whose reply supplied the status word.</summary>
public enum PivCommand : uint
{
    /// <summary>SELECT application.</summary>
    Select = NativeConstants.PivCommandSelect,
    /// <summary>GET DATA.</summary>
    GetData = NativeConstants.PivCommandGetData,
    /// <summary>VERIFY.</summary>
    Verify = NativeConstants.PivCommandVerify,
    /// <summary>GENERAL AUTHENTICATE.</summary>
    GeneralAuthenticate = NativeConstants.PivCommandGeneralAuthenticate
}

/// <summary>Meaning of a status word for this command and application.</summary>
public enum PivStatus : uint
{
    /// <summary>Command completed.</summary>
    Success = NativeConstants.PivSwSuccess,
    /// <summary>End of object before the requested length.</summary>
    EndOfObject = NativeConstants.PivSwEndOfObject,
    /// <summary>Verification failed.</summary>
    VerifyFailed = NativeConstants.PivSwVerifyFailed,
    /// <summary>Secure messaging unsupported.</summary>
    SmUnsupported = NativeConstants.PivSwSmUnsupported,
    /// <summary>Security condition unmet.</summary>
    SecurityStatus = NativeConstants.PivSwSecurityStatus,
    /// <summary>Reference data blocked.</summary>
    Blocked = NativeConstants.PivSwBlocked,
    /// <summary>Expected secure messaging object missing.</summary>
    SmMissing = NativeConstants.PivSwSmMissing,
    /// <summary>Incorrect secure messaging object.</summary>
    SmIncorrect = NativeConstants.PivSwSmIncorrect,
    /// <summary>Incorrect data.</summary>
    WrongData = NativeConstants.PivSwWrongData,
    /// <summary>Operation unsupported.</summary>
    NotSupported = NativeConstants.PivSwNotSupported,
    /// <summary>Object absent.</summary>
    NotFound = NativeConstants.PivSwNotFound,
    /// <summary>Insufficient memory.</summary>
    NoMemory = NativeConstants.PivSwNoMemory,
    /// <summary>Incorrect parameters.</summary>
    WrongP1P2 = NativeConstants.PivSwWrongP1P2,
    /// <summary>Reference data absent.</summary>
    ReferenceNotFound = NativeConstants.PivSwReferenceNotFound,
    /// <summary>Unrecognized status for this command.</summary>
    Other = NativeConstants.PivSwOther
}

/// <summary>A missing retry count differs from a reported zero.</summary>
/// <param name="Status">Outcome interpreted for the command and application.</param>
/// <param name="Retries">Remaining attempts. Null when the card omitted the count.</param>
public readonly record struct PivCommandStatus(PivStatus Status, byte? Retries)
{
    [InlineArray(HostConstants.PivStatusEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Interpret a status word in its application and command context.</summary>
    /// <param name="sw">Status word, with SW1 in the high byte.</param>
    /// <param name="command">Operation that produced the status.</param>
    /// <param name="application">Application selected on the card.</param>
    /// <returns>Command outcome and retry information, when available.</returns>
    public static unsafe PivCommandStatus Classify(ushort sw, PivCommand command, PivApplication application)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (nuint* output = row)
            FfiStatus.Check(NativeCrypto.TC_FFI_piv_status_classify(sw, command, application,
                output, (nuint)row.Length), "PIV status");
        return new((PivStatus)row[0], row[1] == nuint.MaxValue ? null : checked((byte)row[1]));
    }
}

/// <summary>Properties borrowed from the selected application's response data.</summary>
public readonly unsafe ref struct PivApplicationInfo
{
    [InlineArray(HostConstants.PivApplicationEntries)]
    private struct Layout { private nuint first; }

    /// <summary>Complete application identifier.</summary>
    public ReadOnlySpan<byte> Aid { get; }
    /// <summary>Version and subversion from the AID.</summary>
    public ReadOnlySpan<byte> Version => Aid[^2..];
    /// <summary>Optional application label bytes.</summary>
    public ReadOnlySpan<byte> Label { get; }
    /// <summary>Optional application URL bytes.</summary>
    public ReadOnlySpan<byte> Url { get; }
    /// <summary>Algorithm template contents.</summary>
    public ReadOnlySpan<byte> Algorithms { get; }
    /// <summary>Maximum command bytes, zero when absent.</summary>
    public nuint MaxCommandBytes { get; }
    /// <summary>Maximum response bytes, zero when absent.</summary>
    public nuint MaxResponseBytes { get; }
    /// <summary>Profile selected by the AID.</summary>
    public CardProfile Profile { get; }
    /// <summary>Advertised secure messaging suite, when present.</summary>
    public byte? SmSuite { get; }

    internal PivApplicationInfo(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row)
    {
        Aid = ParsedFields.Field(input, row, 0);
        Label = ParsedFields.Field(input, row, 2);
        Url = ParsedFields.Field(input, row, 4);
        Algorithms = ParsedFields.Field(input, row, 6);
        MaxCommandBytes = row[8];
        MaxResponseBytes = row[9];
        Profile = (CardProfile)row[10];
        SmSuite = row[11] == 0 ? null : checked((byte)row[11]);
    }

    /// <summary>Read SELECT response data without status bytes. An unknown TWIC
    /// version 01 subversion requires explicit permission to use Legacy rules.</summary>
    /// <param name="input">SELECT response payload, excluding SW1 and SW2.</param>
    /// <param name="application">Application selected on the card.</param>
    /// <param name="allowTwicSubversion">
    /// Allow Legacy handling of an unknown TWIC version 01 subversion.
    /// </param>
    /// <returns>Application and version details borrowed from the payload.</returns>
    public static PivApplicationInfo Read(ReadOnlySpan<byte> input, PivApplication application,
        bool allowTwicSubversion = false)
    {
        NativeAbi.CheckAbi();
        Layout layout = default;
        Span<nuint> row = layout;
        fixed (byte* data = input)
        fixed (nuint* output = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_application_read(new(data, input.Length),
                application, allowTwicSubversion ? 1u : 0u, output, (nuint)row.Length), "PIV application");
        return new(input, row);
    }
}

/// <summary>Read the Pairing Code Reference Data Container.</summary>
public static unsafe class PivPairingCode
{
    /// <summary>Borrow the eight ASCII digits without creating a text string.</summary>
    /// <param name="encoded">Pairing code object held in a stable buffer.</param>
    /// <param name="wrapped">True for the full outer container. False for its value bytes alone.</param>
    /// <returns>Eight ASCII digits borrowed from the object.</returns>
    public static ReadOnlySpan<byte> Read(ReadOnlySpan<byte> encoded, bool wrapped = true)
    {
        NativeAbi.CheckAbi();
        nuint offset;
        fixed (byte* data = encoded)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_pairing_code_read(new(data, encoded.Length),
                wrapped ? 1u : 0u, &offset, 1), "PIV pairing code");
        return encoded.Slice(checked((int)offset), NativeConstants.PivPairingCodeBytes);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_status_classify(ushort sw, PivCommand command,
        PivApplication application, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_application_read(NativeBytes encoded,
        PivApplication application, uint allowTwicSubversion, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_pairing_code_read(NativeBytes encoded,
        uint wrapped, nuint* offset, nuint capacity);
}
