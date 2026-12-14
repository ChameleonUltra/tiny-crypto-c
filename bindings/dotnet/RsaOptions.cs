// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>RSA operations. Padding queries the OAEP padding cost alone.</summary>
public enum RsaOperation : uint
{
    /// <summary>Validate an RSA private key.</summary>
    Validate = HostConstants.RsaValidate,
    /// <summary>Check the CRT values against a validated key.</summary>
    ValidateCrt = HostConstants.RsaValidateCrt,
    /// <summary>Derive dP, dQ and qInv from a validated key.</summary>
    DeriveCrt = HostConstants.RsaDeriveCrt,
    /// <summary>Apply the raw private primitive to a representative without padding.</summary>
    Private = HostConstants.RsaPrivate,
    /// <summary>Sign a digest with PKCS #1 v1.5.</summary>
    SignV15 = HostConstants.RsaSignV15,
    /// <summary>Sign a digest with PSS.</summary>
    SignPss = HostConstants.RsaSignPss,
    /// <summary>Encrypt a plaintext with OAEP.</summary>
    Encrypt = HostConstants.RsaEncrypt,
    /// <summary>Decrypt an OAEP ciphertext.</summary>
    Decrypt = HostConstants.RsaDecrypt,
    /// <summary>Compute the OAEP padding cost.</summary>
    Padding = HostConstants.RsaPadding
}

/// <summary>RSA parameters and limits. Salt length is in bytes. AnyOdd permits legacy
/// exponents during validation. Use a fresh entropy source on every call.</summary>
/// <param name="Operation">RSA operation to perform.</param>
/// <param name="Hash">Hash for message encoding.</param>
/// <param name="Mgf">Mask generation hash for PSS or OAEP.</param>
/// <param name="SaltLength">PSS salt length in bytes.</param>
/// <param name="Label">OAEP label bytes. Both peers must use identical labels.</param>
/// <param name="Attempts">Limit on randomized trials.</param>
/// <param name="AnyOdd">Permit legacy odd exponents during validation.</param>
public readonly unsafe record struct RsaOptions(RsaOperation Operation,
    DigestAlgorithm Hash = default, DigestAlgorithm Mgf = default, uint SaltLength = 0,
    ReadOnlyMemory<byte> Label = default, uint Attempts = 256, bool AnyOdd = false)
{
    /// <summary>Compute the work allowance for this operation and key.</summary>
    /// <param name="key">
    /// Big-endian RSA components in operation-specific order. Keep them stable during the call.
    /// </param>
    /// <returns>Work units to budget for Execute with this key.</returns>
    /// <exception cref="ArgumentOutOfRangeException">More than eight RSA components were supplied.</exception>
    public uint Cost(ReadOnlySpan<ReadOnlyMemory<byte>> key)
    {
        NativeAbi.CheckAbi();
        if (key.Length > 8) throw new ArgumentOutOfRangeException(nameof(key));
        using var pins = new PinnedParts(key);
        uint cost;
        fixed (NativeBytes* parts = pins.Descriptors)
        fixed (byte* label = Label.Span)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_rsa_cost(Operation, parts, (nuint)key.Length,
                Hash, Mgf, SaltLength, new(label, Label.Length), Attempts, &cost), "RSA cost");
        return cost;
    }

    /// <summary>Return bytes written. Supply n,e for encryption, n,e,d for raw arithmetic,
    /// and n,e,d,p,q for validation and signing. Append validated dP,dQ,qInv to use CRT.
    /// Validation takes empty input and output. Work is debited on failure too.</summary>
    /// <param name="key">
    /// Big-endian RSA components in operation-specific order. Keep them stable during the call.
    /// </param>
    /// <param name="input">Operation input, empty for key validation.</param>
    /// <param name="output">Destination for the result, empty for key validation.</param>
    /// <param name="work">Work units available on entry and left on return.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <returns>Number of bytes written.</returns>
    /// <exception cref="ArgumentOutOfRangeException">More than eight RSA components were supplied.</exception>
    public int Execute(ReadOnlySpan<ReadOnlyMemory<byte>> key, ReadOnlySpan<byte> input,
        Span<byte> output, ref uint work, DrbgEntropy? entropy = null)
    {
        NativeAbi.CheckAbi();
        if (key.Length > 8) throw new ArgumentOutOfRangeException(nameof(key));
        using var pins = new PinnedParts(key);
        using var source = new Drbg.Source(entropy);
        Entropy descriptor = source.Descriptor;
        nuint written;
        fixed (NativeBytes* parts = pins.Descriptors)
        fixed (byte* label = Label.Span, data = input, destination = output)
        fixed (uint* budget = &work)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_rsa_execute(Operation, parts,
                (nuint)key.Length, Hash, Mgf, SaltLength, new(label, Label.Length), Attempts,
                AnyOdd ? 1u : 0u, new(data, input.Length),
                new NativeWorkspace { Data = destination, Capacity = (nuint)output.Length },
                &written, &descriptor, budget), "RSA");
        return checked((int)written);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_cost(RsaOperation operation, NativeBytes* key, nuint count,
        DigestAlgorithm hash, DigestAlgorithm mgf, uint salt, NativeBytes label, uint attempts, uint* cost);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_rsa_execute(RsaOperation operation, NativeBytes* key, nuint count,
        DigestAlgorithm hash, DigestAlgorithm mgf, uint salt, NativeBytes label, uint attempts,
        uint anyOdd, NativeBytes input, NativeWorkspace output, nuint* written, Entropy* entropy, uint* work);
}
