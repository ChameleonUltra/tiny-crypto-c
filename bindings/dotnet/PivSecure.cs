// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Copy of the card response. Authenticate it before relying on the certificate.</summary>
/// <param name="Certificate">Card CVC as received.</param>
/// <param name="Nonce">Card nonce from the exchange.</param>
/// <param name="Cryptogram">Card confirmation value.</param>
/// <param name="CardControl">Card control byte from the same response.</param>
public readonly record struct PivSmPeer(ReadOnlyMemory<byte> Certificate, ReadOnlyMemory<byte> Nonce,
    ReadOnlyMemory<byte> Cryptogram, byte CardControl);

/// <summary>Discovery Object from the selected application. Check Secured before trusting policy.</summary>
/// <param name="Aid">Selected application identifier.</param>
/// <param name="Policy">Discovery Object access policy.</param>
/// <param name="Preference">Cardholder verification preference.</param>
/// <param name="Secured">Whether protected messaging authenticated the response.</param>
public readonly record struct PivLinkDiscovery(ReadOnlyMemory<byte> Aid, PivPinPolicy Policy,
    PivPinPreference Preference, bool Secured);

/// <summary>How the virtual contact interface was established.</summary>
public enum PivVciMode : uint
{
    /// <summary>The card accepted the pairing code.</summary>
    Paired = NativeConstants.PivVciPaired,
    /// <summary>The protected policy permits an interface without pairing.</summary>
    WithoutPairing = NativeConstants.PivVciWithoutPairing
}

public sealed unsafe partial class PivLink
{
    /// <summary>Send a fresh host point. The link retains a separate response for authentication.</summary>
    /// <param name="suite">Negotiated secure messaging suite.</param>
    /// <param name="hostId">Eight-byte host identifier.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <returns>A copy of the peer response. Authenticate it before enabling secure messaging.</returns>
    public PivSmPeer SmKeyRequest(PivSmSuite suite, ReadOnlySpan<byte> hostId, DrbgEntropy? entropy = null)
    {
        var peer = new byte[HostConstants.PivPeerBytes];
        lock (storage)
        {
            var job = Enter();
            try
            {
                using var source = new Drbg.Source(entropy);
                Entropy descriptor = source.Descriptor;
                nuint written = 0;
                fixed (byte* host = hostId, data = peer)
                    FfiStatus.Check(NativeCrypto.TC_FFI_piv_sm_key_request(&job, suite,
                        new(host, hostId.Length), &descriptor,
                        new() { Data = data, Capacity = (nuint)peer.Length }, &written), "PIV key request");
                int tag = suite == PivSmSuite.Cs2 ? 17 : 25;
                return new(peer.AsMemory(tag + 16, checked((int)written) - tag - 16),
                    peer.AsMemory(1, tag - 1), peer.AsMemory(tag, 16), peer[0]);
            }
            finally { Exit(); }
        }
    }

    /// <summary>Check the retained response under a validated DER content signer. Return remaining work.</summary>
    /// <param name="signer">Previously validated DER content signer certificate.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="intermediate">Intermediate CVC for a two-link chain. Empty for a direct issuer.</param>
    /// <param name="expectedUuid">Expected 16-byte UUID. Empty omits the identity comparison.</param>
    /// <returns>Unused work units after authenticating the response.</returns>
    public nuint SmAuthenticateResponse(ReadOnlySpan<byte> signer, ParseLimits limits,
        ReadOnlySpan<byte> intermediate = default, ReadOnlySpan<byte> expectedUuid = default)
    {
        lock (storage)
        {
            var job = Enter();
            try
            {
                nuint work = limits.Work;
                fixed (byte* issuer = signer, middle = intermediate, uuid = expectedUuid)
                    FfiStatus.Check(NativeCrypto.TC_FFI_piv_sm_authenticate_response(&job,
                        new(issuer, signer.Length), new(middle, intermediate.Length),
                        new(uuid, expectedUuid.Length), limits.Native, &work), "PIV peer authentication");
                return work;
            }
            finally { Exit(); }
        }
    }

    /// <summary>Enable protected commands after successful key confirmation.</summary>
    public void Secure() => SetProtection(true);

    /// <summary>End the session and explicitly return to plain commands.</summary>
    public void Unsecure() => SetProtection(false);

    private void SetProtection(bool enable)
    {
        lock (storage)
        {
            var job = Enter();
            try
            {
                FfiStatus.Check(enable ? NativeCrypto.TC_FFI_piv_link_secure(&job)
                    : NativeCrypto.TC_FFI_piv_link_unsecure(&job), "PIV link protection");
            }
            finally { Exit(); }
        }
    }

    /// <summary>Compare the complete card CVC with the authenticated peer.</summary>
    /// <param name="certificate">Complete encoded card CVC to compare.</param>
    /// <returns>True if the CVC matches the peer authenticated in this session.</returns>
    public bool SmPeerMatches(ReadOnlySpan<byte> certificate)
    {
        lock (storage)
        {
            var job = Enter();
            try
            {
                fixed (byte* data = certificate)
                    return FfiStatus.TryResult(NativeCrypto.TC_FFI_piv_link_sm_peer_matches(
                        &job, new(data, certificate.Length)), "PIV peer comparison");
            }
            finally { Exit(); }
        }
    }

    /// <summary>Read the Discovery Object and retain its policy for this session.</summary>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <returns>Discovery fields and the protection status of the response.</returns>
    public PivLinkDiscovery DiscoveryGet(PivObjectProfile profile)
    {
        var row = new byte[HostConstants.PivPolicyBytes];
        lock (storage)
        {
            var job = Enter();
            try
            {
                fixed (byte* data = row)
                    FfiStatus.Check(NativeCrypto.TC_FFI_piv_discovery_get(&job, profile,
                        new() { Data = data, Capacity = (nuint)row.Length }), "PIV discovery");
                return new(row.AsMemory(0, 11), (PivPinPolicy)row[11], (PivPinPreference)row[12], row[13] != 0);
            }
            finally { Exit(); }
        }
    }

    /// <summary>Use this session's secured Discovery Object. Supply eight digits if required.</summary>
    /// <param name="pairingCode">
    /// Eight ASCII digits when required by the authenticated discovery policy.
    /// </param>
    /// <returns>Virtual contact interface mode established on this link.</returns>
    public PivVciMode VciEstablish(ReadOnlySpan<byte> pairingCode = default)
    {
        lock (storage)
        {
            var job = Enter();
            try
            {
                uint mode = 0;
                fixed (byte* code = pairingCode)
                    FfiStatus.Check(NativeCrypto.TC_FFI_piv_vci_establish(&job,
                        new(code, pairingCode.Length), &mode), "PIV VCI establishment");
                return (PivVciMode)mode;
            }
            finally { Exit(); }
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_key_request(NativeWorkspace* job, PivSmSuite suite,
        NativeBytes hostId, Entropy* entropy, NativeWorkspace peer, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_authenticate_response(NativeWorkspace* job,
        NativeBytes signer, NativeBytes intermediate, NativeBytes expectedUuid, Limits limits, nuint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_link_secure(NativeWorkspace* job);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_link_unsecure(NativeWorkspace* job);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_link_sm_peer_matches(NativeWorkspace* job,
        NativeBytes certificate);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_discovery_get(NativeWorkspace* job,
        PivObjectProfile profile, NativeWorkspace policy);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_vci_establish(NativeWorkspace* job,
        NativeBytes pairingCode, uint* mode);
}
