// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>RSA challenge encoding for the selected card.</summary>
public enum PivRsaPadding : uint
{
    /// <summary>PKCS #1 v1.5.</summary>
    Pkcs1V15 = NativeConstants.PivRsaPkcs1V15,
    /// <summary>PSS with SHA-256 and a 32-byte salt.</summary>
    Pss = NativeConstants.PivRsaPss
}

/// <summary>Proof policy at an explicit instant. RSA-1024 applies only to legacy TWIC.</summary>
/// <param name="At">Evaluation time for the key selection policy.</param>
/// <param name="Profile">Credential profile used to interpret the card data.</param>
/// <param name="RsaPadding">Signature padding used for RSA proof.</param>
/// <param name="AllowRsa1024">Permit a 1024-bit RSA key for legacy TWIC only.</param>
public readonly record struct PivKeyPolicy(DateTimeOffset At, CardProfile Profile,
    PivRsaPadding RsaPadding = PivRsaPadding.Pkcs1V15, bool AllowRsa1024 = false)
{
    internal uint[] Fields()
    {
        if (At.Ticks % TimeSpan.TicksPerSecond != 0)
            throw new ArgumentException("Use whole seconds.", nameof(At));
        var utc = At.UtcDateTime;
        return [(uint)utc.Year, (uint)utc.Month, (uint)utc.Day, (uint)utc.Hour, (uint)utc.Minute,
            (uint)utc.Second, (uint)Profile, (uint)RsaPadding, AllowRsa1024 ? 1u : 0u];
    }
}

/// <summary>Private-key reference on the selected PIV application.</summary>
public enum PivProofKey : uint
{
    /// <summary>PIV authentication.</summary>
    PivAuthentication = NativeConstants.PivKeyPivAuthentication,
    /// <summary>Digital signature.</summary>
    DigitalSignature = NativeConstants.PivKeyDigitalSignature,
    /// <summary>Card authentication.</summary>
    CardAuthentication = NativeConstants.PivKeyCardAuthentication
}

/// <summary>The application selected for the NEXGEN proof.</summary>
public enum NexgenProofRoute : uint
{
    /// <summary>TWIC application.</summary>
    TwicApplication = NativeConstants.TwicNexgenProofTwicApplication,
    /// <summary>PIV alternate after validating TWIC identity and issuance.</summary>
    PivAlternate = NativeConstants.TwicNexgenProofPivAlternate
}

/// <summary>Signature algorithm for the NEXGEN card authentication key.</summary>
public enum NexgenProofAlgorithm : uint
{
    /// <summary>ECDSA on P-384.</summary>
    EcdsaP384 = NativeConstants.TwicNexgenProofEcdsaP384,
    /// <summary>RSA-2048 PKCS #1 v1.5.</summary>
    Rsa2048Pkcs1V15 = NativeConstants.TwicNexgenProofRsa2048Pkcs1V15,
    /// <summary>RSA-2048 PSS.</summary>
    Rsa2048Pss = NativeConstants.TwicNexgenProofRsa2048Pss
}

/// <summary>Selected algorithm identifier, challenge parameters and remaining work.</summary>
/// <param name="Algorithm">Card algorithm identifier.</param>
/// <param name="Scheme">Signature construction for the proof.</param>
/// <param name="Digest">Digest to sign.</param>
/// <param name="MgfHash">Mask generation hash for PSS.</param>
/// <param name="SaltLength">PSS salt length in bytes.</param>
/// <param name="RemainingWork">Work units left after parameter selection.</param>
public readonly record struct PivKeyParameters(byte Algorithm, ChallengeScheme Scheme, DigestAlgorithm Digest,
    DigestAlgorithm? MgfHash, uint SaltLength, nuint RemainingWork)
{
    /// <summary>Check certificate key usage and select the proof parameters at the policy time.</summary>
    /// <param name="certificate">DER certificate for the key under test.</param>
    /// <param name="policy">Key usage and signature selection rules.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Selected proof algorithm, signature parameters and unused work units.</returns>
    public static unsafe PivKeyParameters Select(ReadOnlySpan<byte> certificate, PivKeyPolicy policy,
        ParseLimits limits)
    {
        NativeAbi.CheckAbi();
        var row = new uint[5];
        nuint work = limits.Work;
        fixed (uint* settings = policy.Fields(), fields = row)
        fixed (byte* input = certificate)
            FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_piv_key_parameters_select(
                new(input, certificate.Length), settings, limits.Native, &work, fields, (nuint)row.Length),
                "PIV key parameters");
        return new(checked((byte)row[0]), (ChallengeScheme)row[1], (DigestAlgorithm)row[2],
            row[3] == 0 ? null : (DigestAlgorithm)row[3], row[4], work);
    }
}

public sealed unsafe partial class PivLink
{
    /// <summary>Check possession of the private key corresponding to a validated certificate.</summary>
    /// <param name="certificate">DER certificate for the key under test.</param>
    /// <param name="policy">Key usage and signature selection rules.</param>
    /// <param name="key">Slot corresponding to the validated certificate.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <returns>True when the card proves possession of the corresponding private key.</returns>
    public bool ProveKey(ReadOnlySpan<byte> certificate, PivKeyPolicy policy, PivProofKey key,
        ParseLimits limits, DrbgEntropy? entropy = null)
    {
        uint work = checked((uint)limits.Work);
        using var source = new Drbg.Source(entropy);
        var descriptor = source.Descriptor;
        lock (storage)
        {
            var job = Enter();
            try
            {
                fixed (byte* input = certificate)
                fixed (uint* settings = policy.Fields())
                    return FfiStatus.TryResult(NativeCrypto.TC_FFI_piv_key_prove(&job,
                        new(input, certificate.Length), settings, key, limits.Native, &descriptor,
                        &work), "PIV key proof");
            }
            finally { Exit(); }
        }
    }

    /// <summary>Verify NEXGEN card authentication after checking issuance and TWIC identity.</summary>
    /// <param name="certificate">DER certificate for the key under test.</param>
    /// <param name="route">NEXGEN card authentication path.</param>
    /// <param name="algorithm">Proof algorithm selected for this certificate.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <returns>True when card authentication succeeds under the selected route.</returns>
    public bool ProveNexgenKey(ReadOnlySpan<byte> certificate, NexgenProofRoute route,
        NexgenProofAlgorithm algorithm, ParseLimits limits, DrbgEntropy? entropy = null)
    {
        uint work = checked((uint)limits.Work);
        using var source = new Drbg.Source(entropy);
        var descriptor = source.Descriptor;
        lock (storage)
        {
            var job = Enter();
            try
            {
                fixed (byte* input = certificate)
                    return FfiStatus.TryResult(NativeCrypto.TC_FFI_twic_nexgen_key_prove(&job,
                        new(input, certificate.Length), route, algorithm, limits.Native, &descriptor,
                        &work), "TWIC NEXGEN key proof");
            }
            finally { Exit(); }
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_key_parameters_select(NativeBytes certificate,
        uint* policy, Limits limits, nuint* work, uint* fields, nuint count);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_key_prove(NativeWorkspace* job, NativeBytes certificate,
        uint* policy, PivProofKey keyReference, Limits limits, Entropy* entropy, uint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_twic_nexgen_key_prove(NativeWorkspace* job, NativeBytes certificate,
        NexgenProofRoute route, NexgenProofAlgorithm algorithm, Limits limits, Entropy* entropy, uint* work);
}
