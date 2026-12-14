// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Unverified fields borrowed from the original SCP11 response body.</summary>
public readonly ref struct Scp11Response
{
    /// <summary>The security domain's uncompressed point.</summary>
    public ReadOnlySpan<byte> SdPublic { get; }
    /// <summary>The complete authentication receipt.</summary>
    public ReadOnlySpan<byte> Receipt { get; }

    internal Scp11Response(ReadOnlySpan<byte> point, ReadOnlySpan<byte> receipt)
    {
        SdPublic = point;
        Receipt = receipt;
    }
}

/// <summary>Stateless SCP11 helpers for a borrowed authentication command.</summary>
public readonly unsafe ref struct Scp11Transcript
{
    private readonly Scp11Curve curve;
    private readonly byte keyVersion;
    private readonly ReadOnlySpan<byte> command;

    /// <summary>Pass P1 and keep the exact command data unchanged until the last call.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="keyVersion">Key version from P1.</param>
    /// <param name="command">Exact command data used in the exchange.</param>
    public Scp11Transcript(Scp11Curve curve, byte keyVersion, ReadOnlySpan<byte> command)
    {
        this.curve = curve;
        this.keyVersion = keyVersion;
        this.command = command;
    }

    internal static void Check(string operation, int status)
    {
        if (status != FfiStatus.Ok)
            throw new Scp11Exception(operation, status);
    }

    private static NativeWorkspace Output(byte* data, int length) =>
        new() { Data = data, Capacity = (nuint)length };

    /// <summary>Encoded response body size in bytes, or zero if unavailable.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <returns>Encoded response size in bytes, or zero for an unavailable curve.</returns>
    public static int ResponseSize(Scp11Curve curve)
    {
        Scp11Native.CheckAbi();
        return checked((int)Scp11Native.TC_FFI_scp11_auth_response_size(curve));
    }

    /// <summary>Write the response body without the APDU status and return its byte count.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="sdPublic">Security Domain ephemeral public point in SEC 1 form.</param>
    /// <param name="receipt">16-byte receipt for this transcript.</param>
    /// <param name="destination">Space for the response body sized by ResponseSize.</param>
    /// <returns>Number of bytes written.</returns>
    public static int EncodeResponse(Scp11Curve curve, ReadOnlySpan<byte> sdPublic,
        ReadOnlySpan<byte> receipt, Span<byte> destination)
    {
        Scp11Native.CheckAbi();
        nuint written;
        fixed (byte* point = sdPublic)
        fixed (byte* tag = receipt)
        fixed (byte* output = destination)
            Check("SCP11 response", Scp11Native.TC_FFI_scp11_auth_response(curve,
                new(point, sdPublic.Length), new(tag, receipt.Length),
                Output(output, destination.Length), &written));
        return checked((int)written);
    }

    /// <summary>Borrow the two unverified fields. Keep response stable while using them.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="response">Complete response data without status bytes.</param>
    /// <returns>Borrowed public key and receipt before verification.</returns>
    public static Scp11Response ParseResponse(Scp11Curve curve, ReadOnlySpan<byte> response)
    {
        Scp11Native.CheckAbi();
        nuint offset, length, receipt;
        fixed (byte* wire = response)
            Check("SCP11 response parse", Scp11Native.TC_FFI_scp11_auth_response_parse(
                curve, new(wire, response.Length), &offset, &length, &receipt));
        return new(response.Slice(checked((int)offset), checked((int)length)),
                   response[checked((int)receipt)..]);
    }

    /// <summary>Encode the KDF identifiers selected by the command's variant and HostID.</summary>
    /// <param name="sinOrGroup">SIN or group identifier required by the selected variant.</param>
    /// <param name="sdin">Security Domain image number when required.</param>
    /// <returns>Encoded SharedInfo for the transcript’s KDF.</returns>
    public byte[] SharedInfo(ReadOnlySpan<byte> sinOrGroup = default, ReadOnlySpan<byte> sdin = default)
    {
        Scp11Native.CheckAbi();
        fixed (byte* sent = command)
        fixed (byte* id = sinOrGroup)
        fixed (byte* domain = sdin)
        {
            NativeBytes input = new(sent, command.Length);
            NativeBytes identifier = new(id, sinOrGroup.Length);
            NativeBytes sd = new(domain, sdin.Length);
            nuint size;
            Check("SCP11 SharedInfo size", Scp11Native.TC_FFI_scp11_shared_info(curve, keyVersion,
                input, identifier, sd, default, &size));
            byte[] info = new byte[checked((int)size)];
            fixed (byte* output = info)
                Check("SCP11 SharedInfo", Scp11Native.TC_FFI_scp11_shared_info(curve, keyVersion,
                    input, identifier, sd, Output(output, info.Length), &size));
            return info;
        }
    }

    /// <summary>Fill a separate destination with key data. Clear it after use.</summary>
    /// <param name="secret">Protocol-derived shared secret.</param>
    /// <param name="sharedInfo">Encoded identifiers for the exchange.</param>
    /// <param name="destination">
    /// Separate key material output. Its byte length sets the derivation length.
    /// </param>
    public static void DeriveX963Sha256(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> sharedInfo,
        Span<byte> destination)
    {
        Scp11Native.CheckAbi();
        fixed (byte* key = secret)
        fixed (byte* info = sharedInfo)
        fixed (byte* output = destination)
            Check("SCP11 X9.63", Scp11Native.TC_FFI_scp11_x963_sha256(
                new(key, secret.Length), new(info, sharedInfo.Length), Output(output, destination.Length)));
    }

    /// <summary>Write the 16-byte receipt into separate storage.</summary>
    /// <param name="receiptKey">Receipt key from the current derivation.</param>
    /// <param name="sdPublic">Security Domain ephemeral public point in SEC 1 form.</param>
    /// <param name="destination">Separate space for the 16-byte receipt.</param>
    public void ComputeReceipt(ReadOnlySpan<byte> receiptKey, ReadOnlySpan<byte> sdPublic,
        Span<byte> destination)
    {
        Scp11Native.CheckAbi();
        fixed (byte* sent = command)
        fixed (byte* key = receiptKey)
        fixed (byte* point = sdPublic)
        fixed (byte* output = destination)
            Check("SCP11 receipt", Scp11Native.TC_FFI_scp11_receipt(curve, keyVersion,
                new(sent, command.Length), new(key, receiptKey.Length), new(point, sdPublic.Length),
                Output(output, destination.Length)));
    }

    /// <summary>Return false for an invalid transcript or a mismatched receipt.</summary>
    /// <param name="receiptKey">Receipt key from the current derivation.</param>
    /// <param name="response">Peer response for this transcript.</param>
    /// <returns>True if the response and its receipt match the retained command.</returns>
    public bool VerifyReceipt(ReadOnlySpan<byte> receiptKey, ReadOnlySpan<byte> response)
    {
        Scp11Native.CheckAbi();
        fixed (byte* sent = command)
        fixed (byte* key = receiptKey)
        fixed (byte* wire = response)
        {
            int status = Scp11Native.TC_FFI_scp11_receipt_verify(curve, keyVersion,
                new(sent, command.Length), new(key, receiptKey.Length), new(wire, response.Length));
            if (status == FfiStatus.Invalid) return false;
            Check("SCP11 receipt verification", status);
            return true;
        }
    }
}

internal static unsafe partial class Scp11Native
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_scp11_auth_response_size(Scp11Curve curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_auth_response(Scp11Curve curve, NativeBytes point,
        NativeBytes receipt, NativeWorkspace output, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_auth_response_parse(Scp11Curve curve, NativeBytes response,
        nuint* offset, nuint* length, nuint* receiptOffset);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_shared_info(Scp11Curve curve, byte keyVersion,
        NativeBytes command, NativeBytes sinOrGroup, NativeBytes sdin, NativeWorkspace output,
        nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_x963_sha256(NativeBytes secret, NativeBytes info,
        NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_receipt(Scp11Curve curve, byte keyVersion,
        NativeBytes command, NativeBytes key, NativeBytes point, NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_receipt_verify(Scp11Curve curve, byte keyVersion,
        NativeBytes command, NativeBytes key, NativeBytes response);
}
