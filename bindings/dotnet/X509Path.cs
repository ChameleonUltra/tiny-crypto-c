// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Element counts in one reusable path arena.</summary>
/// <param name="Frames">Traversal frames for candidate paths.</param>
/// <param name="Oids">Object identifier slots.</param>
/// <param name="NameScalars">Unicode scalar slots for name matching.</param>
/// <param name="NameAttributes">Attribute slots for distinguished names.</param>
/// <param name="PolicyNodes">Policy tree nodes.</param>
/// <param name="PolicyEdges">Links between policy nodes.</param>
/// <param name="PolicyExpected">Expected policy identifier slots.</param>
/// <param name="PolicyMappings">Issuer and subject policy mapping slots.</param>
/// <param name="Policies">Output slots for accepted policies.</param>
/// <param name="Path">Maximum number of certificate positions in a path.</param>
public sealed record PathCapacity(nuint Frames = 32, nuint Oids = 128, nuint NameScalars = 1024,
    nuint NameAttributes = 128, nuint PolicyNodes = 256, nuint PolicyEdges = 512,
    nuint PolicyExpected = 512, nuint PolicyMappings = 128, nuint Policies = 128, nuint Path = 16);

/// <summary>Require the given usage and purpose. Zero skew means exact validation time.</summary>
/// <param name="At">Whole-second instant at which to evaluate validity.</param>
/// <param name="Limits">Bounds on input, decoded values, nesting and parser work.</param>
/// <param name="Purpose">Required extended key usage OID contents.</param>
/// <param name="KeyUsage">Required key usage flags.</param>
/// <param name="Flags">Native certificate path policy flags.</param>
/// <param name="SkewSeconds">Permitted clock skew in seconds.</param>
/// <param name="InitialPolicies">Initial policy OID values accepted by the caller.</param>
public sealed record PathPolicy(DateTimeOffset At, ParseLimits Limits,
    ReadOnlyMemory<byte> Purpose = default, CertificateKeyUsage KeyUsage = CertificateKeyUsage.None,
    uint Flags = 0, uint SkewSeconds = 0, ReadOnlyMemory<ReadOnlyMemory<byte>> InitialPolicies = default);

/// <summary>Selected intermediates in anchor-to-target order and accepted policy OIDs.</summary>
/// <param name="AnchorIndex">Selected position in the trust anchor array.</param>
/// <param name="IntermediateIndices">Candidate indices in anchor-to-target order.</param>
/// <param name="Policies">Accepted policy OID contents.</param>
/// <param name="WorkUsed">Work units charged during path processing.</param>
public sealed record PathReport(nuint AnchorIndex, nuint[] IntermediateIndices, byte[][] Policies, nuint WorkUsed);

/// <summary>Authenticated certificate status. Check revocation of delegates without nocheck.</summary>
/// <param name="Revoked">Whether the responder reports this certificate as revoked.</param>
/// <param name="ProducedAt">Signing time of the OCSP response.</param>
/// <param name="ThisUpdate">Time at which the status was known correct.</param>
/// <param name="NextUpdate">Next scheduled update, when present.</param>
/// <param name="RevokedAt">Reported revocation instant, when present.</param>
/// <param name="Reason">Optional revocation reason code.</param>
/// <param name="Responder">Responder certificate information for follow-up checks.</param>
/// <param name="ResponderNoCheck">Whether the responder advertises the OCSP no-check extension.</param>
/// <param name="RemainingWork">Work units left after verification.</param>
public sealed record VerifiedOcsp(bool Revoked, DateTimeOffset ProducedAt, DateTimeOffset ThisUpdate,
    DateTimeOffset? NextUpdate, DateTimeOffset? RevokedAt, uint? Reason, byte[] Responder,
    bool ResponderNoCheck, nuint RemainingWork);

/// <summary>Discover and verify certificate paths. Check revocation separately.</summary>
public sealed unsafe class PathWorkspace : IDisposable
{
    private readonly NativeWorkspaceStorage storage;
    private readonly int policies;

    /// <summary>Native workspace size in bytes.</summary>
    public nuint Size { get; }

    /// <summary>Allocate scratch for paths up to 16 certificates.</summary>
    public PathWorkspace() : this(new PathCapacity()) { }

    /// <summary>Allocate scratch with the supplied capacities.</summary>
    /// <param name="capacity">Element limits used to allocate reusable path and policy storage.</param>
    /// <exception cref="ArgumentNullException">The capacity record is null.</exception>
    public PathWorkspace(PathCapacity capacity)
    {
        ArgumentNullException.ThrowIfNull(capacity);
        NativeAbi.CheckAbi();
        policies = checked((int)capacity.Policies);
        nuint[] fields = [capacity.Frames, capacity.Oids, capacity.NameScalars, capacity.NameAttributes,
            capacity.PolicyNodes, capacity.PolicyEdges, capacity.PolicyExpected, capacity.PolicyMappings,
            capacity.Policies, capacity.Path];
        fixed (nuint* counts = fields)
        {
            nuint size;
            FfiStatus.Check(NativeCrypto.TC_FFI_x509_path_workspace_size(counts, (nuint)fields.Length, &size),
                "X.509 path size");
            Size = size;
            storage = new NativeWorkspaceStorage(size, NativeCrypto.TC_FFI_x509_path_workspace_alignment());
            try
            {
                var job = storage.View();
                FfiStatus.Check(NativeCrypto.TC_FFI_x509_path_workspace_init(&job, counts, (nuint)fields.Length),
                    "X.509 path workspace");
            }
            catch
            {
                storage.Dispose();
                throw;
            }
        }
    }

    /// <summary>Search the candidate pool for a valid path from a configured anchor to the target.</summary>
    /// <param name="target">DER certificate at the end of the path.</param>
    /// <param name="anchors">DER certificates explicitly trusted as anchors.</param>
    /// <param name="candidates">Untrusted DER intermediates to search.</param>
    /// <param name="policy">Validation time, usage requirements and acceptable policies.</param>
    /// <returns>Selected path, accepted policies and work used. Evaluate revocation separately.</returns>
    /// <exception cref="ValidationException">
    /// The supplied evidence failed a required validation check.
    /// </exception>
    public PathReport Build(ReadOnlySpan<byte> target, ReadOnlySpan<ReadOnlyMemory<byte>> anchors,
        ReadOnlySpan<ReadOnlyMemory<byte>> candidates, PathPolicy policy)
        => Run(true, target, anchors, candidates, default, policy);

    /// <summary>Apply root certificate controls to ordered intermediates, root-issued first.</summary>
    /// <param name="target">DER certificate at the end of the path.</param>
    /// <param name="anchor">Trusted DER root certificate supplying the path controls.</param>
    /// <param name="intermediates">DER intermediates ordered from the anchor toward the target.</param>
    /// <param name="policy">Validation time, usage requirements and acceptable policies.</param>
    /// <returns>Selected path, accepted policies and work used. Evaluate revocation separately.</returns>
    /// <exception cref="ValidationException">
    /// The supplied evidence failed a required validation check.
    /// </exception>
    public PathReport Validate(ReadOnlySpan<byte> target, ReadOnlyMemory<byte> anchor,
        ReadOnlySpan<ReadOnlyMemory<byte>> intermediates, PathPolicy policy)
        => Run(false, target, [anchor], intermediates, default, policy);

    /// <summary>Use a trusted DER Name and SubjectPublicKeyInfo without certificate-derived controls.</summary>
    /// <param name="target">DER certificate at the end of the path.</param>
    /// <param name="name">Trusted anchor’s DER Name.</param>
    /// <param name="spki">Trusted anchor’s DER SubjectPublicKeyInfo.</param>
    /// <param name="intermediates">DER intermediates ordered from the anchor toward the target.</param>
    /// <param name="policy">Validation time, usage requirements and acceptable policies.</param>
    /// <returns>Selected path, accepted policies and work used. Evaluate revocation separately.</returns>
    /// <exception cref="ValidationException">
    /// The supplied evidence failed a required validation check.
    /// </exception>
    public PathReport ValidateBare(ReadOnlySpan<byte> target, ReadOnlyMemory<byte> name, ReadOnlySpan<byte> spki,
        ReadOnlySpan<ReadOnlyMemory<byte>> intermediates, PathPolicy policy)
    {
        if (spki.IsEmpty)
            throw new ArgumentException("Expected SubjectPublicKeyInfo.", nameof(spki));
        return Run(false, target, [name], intermediates, spki, policy);
    }

    private PathReport Run(bool build, ReadOnlySpan<byte> target, ReadOnlySpan<ReadOnlyMemory<byte>> anchors,
        ReadOnlySpan<ReadOnlyMemory<byte>> candidates, ReadOnlySpan<byte> spki, PathPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ValidationTrust.CheckCounts(anchors.Length, candidates.Length, 0);
        if (policy.InitialPolicies.Length > ValidationTrust.MaxParts ||
            policy.At.Ticks % TimeSpan.TicksPerSecond != 0)
            throw new ArgumentOutOfRangeException(nameof(policy));
        using var operation = new StreamOperation(storage);
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        using var roots = new PinnedParts(anchors);
        using var issuers = new PinnedParts(candidates);
        using var initial = new PinnedParts(policy.InitialPolicies.Span);
        var row = new nuint[4 + candidates.Length];
        var accepted = new NativeBytes[policies];
        var job = storage.View();
        var at = policy.At.UtcDateTime;
        fixed (byte* leaf = target, key = spki, oid = policy.Purpose.Span)
        fixed (NativeBytes* a = roots.Descriptors, c = issuers.Descriptors, p = initial.Descriptors,
            results = accepted)
        fixed (nuint* output = row)
        {
            var trust = new NativeTrust
            {
                Anchors = a, AnchorCount = (nuint)anchors.Length,
                Candidates = c, CandidateCount = (nuint)candidates.Length,
                Purpose = new(oid, policy.Purpose.Length), KeyUsage = (uint)policy.KeyUsage,
                Year = (uint)at.Year, Month = (uint)at.Month, Day = (uint)at.Day,
                Hour = (uint)at.Hour, Minute = (uint)at.Minute, Second = (uint)at.Second
            };
            Validation.Check(NativeCrypto.TC_FFI_x509_path_check(&job, build ? 1u : 0u,
                new(leaf, target.Length), &trust, new(key, spki.Length), p, (nuint)policy.InitialPolicies.Length,
                policy.Flags, policy.SkewSeconds, policy.Limits.Native, policy.Limits.Work, output,
                (nuint)row.Length, results, (nuint)accepted.Length));
            if (row[2] > (nuint)accepted.Length || row[3] > (nuint)candidates.Length)
                throw new InvalidOperationException("Invalid path report.");
            var selected = new byte[(int)row[2]][];
            for (int i = 0; i < selected.Length; ++i)
                selected[i] = new ReadOnlySpan<byte>(accepted[i].Data, checked((int)accepted[i].Length)).ToArray();
            return new PathReport(row[1], row.AsSpan(4, (int)row[3]).ToArray(), selected, row[0]);
        }
    }

    /// <summary>Encode an unsigned request for a certificate under its validated issuer.</summary>
    /// <param name="certificate">DER certificate whose status to request or verify.</param>
    /// <param name="issuer">Validated DER issuer certificate from the same path.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="hash">Hash algorithm for the OCSP CertID.</param>
    /// <param name="nonce">Optional request nonce. Retain it for response verification.</param>
    /// <returns>DER-encoded unsigned OCSP request.</returns>
    /// <exception cref="ObjectDisposedException">The path workspace is closed.</exception>
    public byte[] OcspRequest(ReadOnlySpan<byte> certificate, ReadOnlySpan<byte> issuer,
        ParseLimits limits, DigestAlgorithm hash = DigestAlgorithm.Sha256, ReadOnlySpan<byte> nonce = default)
    {
        using var operation = new StreamOperation(storage);
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        var job = storage.View();
        fixed (byte* leaf = certificate, signer = issuer, random = nonce)
        {
            var target = new NativeBytes(leaf, certificate.Length);
            var root = new NativeBytes(signer, issuer.Length);
            var challenge = new NativeBytes(random, nonce.Length);
            nuint length = 0;
            int status = NativeCrypto.TC_FFI_x509_ocsp_request_encode(&job, hash, target, root,
                challenge, limits.Native, limits.Work, default, &length);
            if (status != FfiStatus.Limit || length == 0)
            {
                FfiStatus.CheckEncoding(status, "OCSP request");
                throw new InvalidOperationException("Unexpected OCSP sizing result.");
            }
            var result = new byte[checked((int)length)];
            fixed (byte* dest = result)
                FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_x509_ocsp_request_encode(&job, hash,
                    target, root, challenge, limits.Native, limits.Work,
                    new NativeWorkspace { Data = dest, Capacity = length }, &length), "OCSP request");
            if (length != (nuint)result.Length)
                throw new InvalidOperationException("OCSP request size changed.");
            return result;
        }
    }

    /// <summary>Verify identity, signature and freshness with the issuer from the validated path.</summary>
    /// <param name="response">Complete DER OCSP response.</param>
    /// <param name="certificate">DER certificate whose status to request or verify.</param>
    /// <param name="issuer">Validated DER issuer certificate from the same path.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="maxResponses">Limit on SingleResponse entries per OCSP response.</param>
    /// <param name="maxCertificates">Bound on responder certificates.</param>
    /// <param name="candidates">Additional certificates available to establish responder authorization.</param>
    /// <param name="nonce">Expected nonce from the request, when used.</param>
    /// <param name="skewSeconds">Permitted clock skew in seconds.</param>
    /// <param name="maxAgeSeconds">Maximum acceptable status age in seconds.</param>
    /// <returns>
    /// Authenticated status and responder details. Check Revoked before accepting the certificate.
    /// </returns>
    /// <exception cref="ArgumentException">The evaluation time includes fractional seconds.</exception>
    /// <exception cref="ValidationException">
    /// The supplied evidence failed a required validation check.
    /// </exception>
    /// <exception cref="ObjectDisposedException">The path workspace is closed.</exception>
    public VerifiedOcsp VerifyOcsp(ReadOnlySpan<byte> response, ReadOnlySpan<byte> certificate,
        ReadOnlySpan<byte> issuer, DateTimeOffset at, ParseLimits limits, nuint maxResponses,
        nuint maxCertificates = 0, ReadOnlySpan<ReadOnlyMemory<byte>> candidates = default,
        ReadOnlySpan<byte> nonce = default, uint skewSeconds = 0, uint maxAgeSeconds = 0)
    {
        if (at.Ticks % TimeSpan.TicksPerSecond != 0)
            throw new ArgumentException("Use whole seconds.", nameof(at));
        ValidationTrust.CheckCounts(1, candidates.Length, 0);
        using var operation = new StreamOperation(storage);
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        using var pins = new PinnedParts(candidates);
        var job = storage.View();
        var row = new nuint[30];
        var utc = at.UtcDateTime;
        fixed (byte* reply = response, target = certificate, root = issuer, random = nonce)
        fixed (NativeBytes* records = pins.Descriptors)
        fixed (nuint* fields = row)
        {
            var anchor = new NativeBytes(root, issuer.Length);
            var trust = new NativeTrust
            {
                Anchors = &anchor, AnchorCount = 1, Candidates = records, CandidateCount = (nuint)candidates.Length,
                Year = (uint)utc.Year, Month = (uint)utc.Month, Day = (uint)utc.Day,
                Hour = (uint)utc.Hour, Minute = (uint)utc.Minute, Second = (uint)utc.Second
            };
            NativeBytes responder;
            Validation.Check(NativeCrypto.TC_FFI_x509_ocsp_response_verify(&job, new(reply, response.Length),
                new(target, certificate.Length), &trust, new(random, nonce.Length), skewSeconds,
                maxAgeSeconds, maxResponses, maxCertificates, limits.Native, limits.Work,
                fields, (nuint)row.Length, &responder));
            bool revoked = row[0] switch
            {
                NativeConstants.X509RevocationGood => false,
                NativeConstants.X509RevocationRevoked => true,
                _ => throw new InvalidOperationException("Invalid OCSP status.")
            };
            return new VerifiedOcsp(revoked, ParsedFields.Utc(row.AsSpan(1)), ParsedFields.Utc(row.AsSpan(7)),
                row[25] == 0 ? null : ParsedFields.Utc(row.AsSpan(13)),
                revoked ? ParsedFields.Utc(row.AsSpan(19)) : null, row[27] == 0 ? null : checked((uint)row[26]),
                new ReadOnlySpan<byte>(responder.Data, checked((int)responder.Length)).ToArray(),
                row[28] != 0, row[29]);
        }
    }

    /// <summary>Clear and release the workspace.</summary>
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
    internal static partial int TC_FFI_x509_ocsp_request_encode(NativeWorkspace* job, DigestAlgorithm hash,
        NativeBytes certificate, NativeBytes issuer, NativeBytes nonce, Limits limits, nuint work,
        NativeWorkspace encoded, nuint* length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_ocsp_response_verify(NativeWorkspace* job, NativeBytes response,
        NativeBytes certificate, NativeTrust* issuer, NativeBytes nonce, uint skew, uint maxAge,
        nuint maxResponses, nuint maxCertificates, Limits limits, nuint work, nuint* row,
        nuint capacity, NativeBytes* responder);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_x509_path_workspace_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_path_workspace_size(nuint* counts, nuint count, nuint* bytes);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_path_workspace_init(NativeWorkspace* job, nuint* counts, nuint count);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_path_check(NativeWorkspace* job, uint build, NativeBytes target,
        NativeTrust* trust, NativeBytes bareSpki, NativeBytes* initial, nuint initialCount, uint flags, uint skew,
        Limits limits, nuint work, nuint* row, nuint capacity, NativeBytes* accepted, nuint acceptedCapacity);
}
