// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>OCSP protocol response status. Successful indicates that a response body follows.</summary>
public enum X509OcspResponseCode : uint
{
    /// <summary>The responder supplied a BasicOCSPResponse.</summary>
    Successful = NativeConstants.X509OcspSuccessful,
    /// <summary>The responder could not parse the request.</summary>
    MalformedRequest = NativeConstants.X509OcspMalformedRequest,
    /// <summary>The responder encountered an internal error.</summary>
    InternalError = NativeConstants.X509OcspInternalError,
    /// <summary>The responder is temporarily unavailable.</summary>
    TryLater = NativeConstants.X509OcspTryLater,
    /// <summary>The responder requires a signed request.</summary>
    SigRequired = NativeConstants.X509OcspSigRequired,
    /// <summary>The responder refused the request.</summary>
    Unauthorized = NativeConstants.X509OcspUnauthorized
}

/// <summary>Borrowed OCSP fields. Interpret the body only for Successful and authenticate it separately.</summary>
public readonly ref struct X509OcspResponse
{
    /// <summary>Protocol status of the request.</summary>
    public X509OcspResponseCode Code { get; }
    /// <summary>Work units left after reading the response.</summary>
    public nuint RemainingWork { get; }
    /// <summary>Original DER ResponseData covered by the signature.</summary>
    public ReadOnlySpan<byte> SignedBytes { get; }
    /// <summary>Signature bits as bytes.</summary>
    public ReadOnlySpan<byte> Signature { get; }
    /// <summary>Signature algorithm and encoded parameters.</summary>
    public DerAlgorithmIdentifier SignatureAlgorithm { get; }
    /// <summary>Production time in UTC, or null for a status-only reply.</summary>
    public DateTimeOffset? ProducedAt { get; }
    /// <summary>DER responder name or 20-byte key hash.</summary>
    public ReadOnlySpan<byte> Responder { get; }
    /// <summary>True for a responder identified by its key hash.</summary>
    public bool ResponderByKey { get; }
    /// <summary>Complete DER sequence of SingleResponse records.</summary>
    public ReadOnlySpan<byte> Responses { get; }
    /// <summary>Count of SingleResponse records.</summary>
    public int ResponseCount { get; }
    /// <summary>Optional sequence of untrusted responder certificates.</summary>
    public ReadOnlySpan<byte> Certificates { get; }
    /// <summary>Optional response extensions sequence.</summary>
    public ReadOnlySpan<byte> Extensions { get; }

    internal X509OcspResponse(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row, nuint remaining)
    {
        Code = checked((X509OcspResponseCode)row[22]);
        RemainingWork = remaining;
        if (Code != X509OcspResponseCode.Successful) return;
        SignedBytes = ParsedFields.Field(input, row, 0);
        Signature = ParsedFields.Field(input, row, 2);
        SignatureAlgorithm = new DerAlgorithmIdentifier(input, row, 4);
        Responder = ParsedFields.Field(input, row, 8);
        Responses = ParsedFields.Field(input, row, 10);
        Certificates = ParsedFields.Field(input, row, 12);
        Extensions = ParsedFields.Field(input, row, 14);
        ProducedAt = ParsedFields.Utc(row[16..]);
        ResponderByKey = row[23] != 0;
        ResponseCount = checked((int)row[24]);
    }
}

public static unsafe partial class X509
{
    [InlineArray(HostConstants.X509OcspResponseEntries)]
    private struct OcspResponseLayout { private nuint first; }

    /// <summary>Encode a single unsigned OCSP request. Hash the certificate's DER issuer name and the
    /// issuer public key BIT STRING payload separately. Supply positive INTEGER contents for the serial,
    /// including a leading sign byte when necessary. Omit the nonce or supply 32 to 128 random bytes.</summary>
    /// <param name="hash">Digest algorithm for both issuer hashes.</param>
    /// <param name="issuerNameHash">Digest of the certificate’s DER issuer Name.</param>
    /// <param name="issuerKeyHash">Digest of the issuer key BIT STRING payload.</param>
    /// <param name="serial">Positive INTEGER contents, including any required leading zero.</param>
    /// <param name="nonce">Optional 32 to 128 random bytes to bind the response.</param>
    /// <returns>New byte array containing the complete unsigned request.</returns>
    public static byte[] WriteOcspRequest(DigestAlgorithm hash, ReadOnlySpan<byte> issuerNameHash,
        ReadOnlySpan<byte> issuerKeyHash, ReadOnlySpan<byte> serial, ReadOnlySpan<byte> nonce = default)
    {
        TryWriteOcspRequest(hash, issuerNameHash, issuerKeyHash, serial, default, out int required, nonce);
        byte[] encoded = new byte[required];
        if (!TryWriteOcspRequest(hash, issuerNameHash, issuerKeyHash, serial, encoded, out int written, nonce) ||
            written != required)
            throw new InvalidOperationException("OCSP request size changed during encoding.");
        return encoded;
    }

    /// <summary>Write an unsigned OCSP request into separate storage. Returns false for a short destination
    /// and leaves it unchanged. Length reports bytes written on success or required capacity on false.</summary>
    /// <param name="hash">Digest algorithm for both issuer hashes.</param>
    /// <param name="issuerNameHash">Digest of the certificate’s DER issuer Name.</param>
    /// <param name="issuerKeyHash">Digest of the issuer key BIT STRING payload.</param>
    /// <param name="serial">Positive INTEGER contents, including any required leading zero.</param>
    /// <param name="destination">Output separate from all inputs.</param>
    /// <param name="length">
    /// Bytes written on success, or required capacity if the destination was short.
    /// </param>
    /// <param name="nonce">Optional 32 to 128 random bytes to bind the response.</param>
    /// <returns>True after encoding. False for a short destination, which remains unchanged.</returns>
    public static bool TryWriteOcspRequest(DigestAlgorithm hash, ReadOnlySpan<byte> issuerNameHash,
        ReadOnlySpan<byte> issuerKeyHash, ReadOnlySpan<byte> serial, Span<byte> destination,
        out int length, ReadOnlySpan<byte> nonce = default)
    {
        NativeAbi.CheckAbi();
        fixed (byte* name = issuerNameHash)
        fixed (byte* key = issuerKeyHash)
        fixed (byte* number = serial)
        fixed (byte* random = nonce)
        fixed (byte* output = destination)
        {
            NativeWorkspace encoded = new() { Data = output, Capacity = (nuint)destination.Length };
            nuint size;
            int status = NativeCrypto.TC_FFI_x509_ocsp_request_write(hash, new(name, issuerNameHash.Length),
                new(key, issuerKeyHash.Length), new(number, serial.Length), new(random, nonce.Length), encoded, &size);
            if (status != FfiStatus.Limit)
                FfiStatus.CheckEncoding(status, "OCSP request");
            length = checked((int)size);
            return status == FfiStatus.Ok;
        }
    }

    /// <summary>Read one DER OCSPResponse with a positive SingleResponse limit.
    /// Keep the input unchanged while using these views. Check the responder, signature,
    /// certificate identifier and freshness separately.</summary>
    /// <param name="encoded">Complete DER OCSPResponse. Keep stable while using returned views.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxResponses">Positive limit on SingleResponse entries.</param>
    /// <returns>Parsed response fields before responder, signature and freshness checks.</returns>
    public static X509OcspResponse ReadOcspResponse(ReadOnlySpan<byte> encoded, ParseLimits limits,
        nuint maxResponses)
    {
        NativeAbi.CheckAbi();
        OcspResponseLayout layout = default;
        Span<nuint> row = layout;
        nuint work = limits.Work;
        fixed (byte* input = encoded)
        fixed (nuint* fields = row)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_x509_ocsp_response_read(new(input, encoded.Length),
                limits.Native, maxResponses, &work, fields, (nuint)row.Length), "OCSP response");
        return new X509OcspResponse(encoded, row, work);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_ocsp_request_write(DigestAlgorithm hash, NativeBytes issuerNameHash,
        NativeBytes issuerKeyHash, NativeBytes serial, NativeBytes nonce, NativeWorkspace encoded, nuint* length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_ocsp_response_read(NativeBytes encoded, Limits limits,
        nuint maxResponses, nuint* work, nuint* layout, nuint capacity);
}
