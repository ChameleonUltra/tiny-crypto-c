// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>How to combine complete and delta CRLs.</summary>
public enum DeltaPolicy : uint
{
    /// <summary>Use complete CRLs only.</summary>
    CompleteOnly = NativeConstants.X509CrlCompleteOnly,
    /// <summary>Apply a matching delta when one exists.</summary>
    IfAvailable = NativeConstants.X509CrlDeltaIfAvailable,
    /// <summary>Require a matching delta.</summary>
    Required = NativeConstants.X509CrlDeltaRequired
}

/// <summary>Determined revocation status. The index identifies a revoked member in path order.</summary>
public readonly record struct RevocationReport(nuint? CertificateIndex, ushort Reasons,
    CrlMatch? Match, nuint RemainingWork)
{
    /// <summary>True when a path member was revoked.</summary>
    public bool Revoked => CertificateIndex.HasValue;
}

public static unsafe partial class Validation
{
    /// <summary>Check a validated path, anchor-issued member first and anchor excluded.
    /// Supply zero responses or one per member in path order. An empty response means absent.
    /// Missing evidence fails the operation. Purpose and key usage apply to CRL signers.</summary>
    public static RevocationReport CheckPathRevocation(ReadOnlySpan<ReadOnlyMemory<byte>> chain,
        nuint anchorIndex, ValidationTrust trust, DateTimeOffset at,
        ReadOnlySpan<ReadOnlyMemory<byte>> responses = default, nuint maxResponses = 0,
        nuint maxCertificates = 0, DeltaPolicy delta = DeltaPolicy.CompleteOnly, uint skewSeconds = 0,
        uint maxAgeSeconds = 0, ReadOnlySpan<byte> signerPurpose = default,
        CertificateKeyUsage signerKeyUsage = CertificateKeyUsage.None, nuint work = 200_000_000,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        if (chain.IsEmpty || chain.Length > ValidationTrust.MaxParts)
            throw new ArgumentOutOfRangeException(nameof(chain));
        if (!responses.IsEmpty && responses.Length != chain.Length)
            throw new ArgumentException("Provide one response per certificate.", nameof(responses));
        using var members = new PinnedParts(chain);
        using var evidence = new PinnedParts(responses);
        var certificates = members.Descriptors;
        var replies = evidence.Descriptors;
        return WithTrust(default, trust, at, RevocationPolicy.Required, signerPurpose, signerKeyUsage,
            work, compatibility, (_, records, budget, workspace) =>
            {
                var row = new nuint[19];
                fixed (NativeBytes* path = certificates, ocsp = replies)
                fixed (nuint* fields = row)
                    Check(NativeCrypto.TC_FFI_x509_path_check_revocation(path, (nuint)certificates.Length,
                        anchorIndex, records, ocsp, (nuint)replies.Length, maxResponses, maxCertificates,
                        delta, skewSeconds, maxAgeSeconds, budget, workspace, fields, (nuint)row.Length));
                ushort reasons = checked((ushort)row[2]);
                if (row[0] == NativeConstants.X509RevocationGood && row[18] == 0)
                    return new RevocationReport(null, reasons, null, row[17]);
                if (row[0] != NativeConstants.X509RevocationRevoked || row[18] != 1 ||
                    row[1] >= (nuint)certificates.Length)
                    throw new InvalidOperationException("Invalid revocation report.");
                var match = new CrlMatch(checked((uint)row[3]), ParsedFields.Utc(row.AsSpan(5)),
                    row[4] == 0 ? null : ParsedFields.Utc(row.AsSpan(11)));
                return new RevocationReport(row[1], reasons, match, row[17]);
            });
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_path_check_revocation(NativeBytes* chain, nuint count,
        nuint anchor, NativeTrust* trust, NativeBytes* responses, nuint responseCount, nuint maxResponses,
        nuint maxCertificates, DeltaPolicy delta, uint skew, uint maxAge, nuint work,
        NativeWorkspace* workspace, nuint* row, nuint capacity);
}
