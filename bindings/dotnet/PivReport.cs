// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
namespace OpenPhysical.TinyCryptoNet;

/// <summary>Check performed on a card or object.</summary>
public enum PivCheckKind : ushort
{
    /// <summary>Mandatory object.</summary>
    MandatoryObject = NativeConstants.PivCheckMandatoryObject,
    /// <summary>Certificate path.</summary>
    CertificatePath = NativeConstants.PivCheckCertificatePath,
    /// <summary>Revocation.</summary>
    Revocation = NativeConstants.PivCheckRevocation,
    /// <summary>Certificate identifiers.</summary>
    CertificateIdentifiers = NativeConstants.PivCheckCertificateIdentifiers,
    /// <summary>Chuid.</summary>
    Chuid = NativeConstants.PivCheckChuid,
    /// <summary>Security signature.</summary>
    SecuritySignature = NativeConstants.PivCheckSecuritySignature,
    /// <summary>Security digest.</summary>
    SecurityDigest = NativeConstants.PivCheckSecurityDigest,
    /// <summary>Biometric.</summary>
    Biometric = NativeConstants.PivCheckBiometric,
    /// <summary>Printed expiration.</summary>
    PrintedExpiration = NativeConstants.PivCheckPrintedExpiration,
    /// <summary>Discovery consistency.</summary>
    DiscoveryConsistency = NativeConstants.PivCheckDiscoveryConsistency,
    /// <summary>Sm signer.</summary>
    SmSigner = NativeConstants.PivCheckSmSigner,
    /// <summary>Sm cvc.</summary>
    SmCvc = NativeConstants.PivCheckSmCvc,
    /// <summary>Key proof.</summary>
    KeyProof = NativeConstants.PivCheckKeyProof,
    /// <summary>Copy match.</summary>
    CopyMatch = NativeConstants.PivCheckCopyMatch,
}

/// <summary>Result of one check. Only Passed satisfies a requirement.</summary>
public enum PivCheckOutcome : ushort
{
    /// <summary>Passed.</summary>
    Passed = NativeConstants.PivCheckPassed,
    /// <summary>Failed.</summary>
    Failed = NativeConstants.PivCheckFailed,
    /// <summary>Not checkable.</summary>
    NotCheckable = NativeConstants.PivCheckNotCheckable,
}

/// <summary>Reason a check was unavailable or failed.</summary>
public enum PivCheckReason : ushort
{
    /// <summary>None.</summary>
    None = NativeConstants.PivReasonNone,
    /// <summary>Absent.</summary>
    Absent = NativeConstants.PivReasonAbsent,
    /// <summary>Empty.</summary>
    Empty = NativeConstants.PivReasonEmpty,
    /// <summary>Restricted.</summary>
    Restricted = NativeConstants.PivReasonRestricted,
    /// <summary>Denied.</summary>
    Denied = NativeConstants.PivReasonDenied,
    /// <summary>No evidence.</summary>
    NoEvidence = NativeConstants.PivReasonNoEvidence,
    /// <summary>Unsupported.</summary>
    Unsupported = NativeConstants.PivReasonUnsupported,
    /// <summary>Dependency.</summary>
    Dependency = NativeConstants.PivReasonDependency,
    /// <summary>Not requested.</summary>
    NotRequested = NativeConstants.PivReasonNotRequested,
    /// <summary>Limit.</summary>
    Limit = NativeConstants.PivReasonLimit,
    /// <summary>Card status.</summary>
    CardStatus = NativeConstants.PivReasonCardStatus,
    /// <summary>Oversized.</summary>
    Oversized = NativeConstants.PivReasonOversized,
}

/// <summary>One captured GET DATA result. Data excludes the status word.</summary>
public readonly record struct PivResponse(ushort Container, ReadOnlyMemory<byte> Data, ushort Status = 0x9000);

/// <summary>A zero key or container selects every matching check.</summary>
public readonly record struct PivRequirementCheck(PivCheckKind Kind, byte KeyReference = 0, ushort Container = 0);

/// <summary>One check, its outcome and the validation and card statuses behind it.</summary>
public readonly record struct PivCheck(PivCheckKind Kind, byte KeyReference, ushort Container,
    PivCheckOutcome Outcome, PivCheckReason Reason, int Status, ushort CardStatus);

/// <summary>FirstMatches follows requirement order. Accepted records the policy decision.</summary>
public sealed record PivCardReport(bool Accepted, nuint RemainingWork, PivCheck[] Checks, PivCheck?[] FirstMatches);

public static unsafe partial class Validation
{
    private delegate TResult InventoryOperation<TResult>(ushort* responses, NativeBytes* data,
        nuint count, NativeWorkspace scratch);

    private static TResult WithInventory<TResult>(ReadOnlySpan<PivResponse> records,
        InventoryOperation<TResult> operation)
    {
        NativeAbi.CheckAbi();
        if (records.Length is 0 or > HostConstants.PivInventoryMax)
            throw new ArgumentOutOfRangeException(nameof(records));
        nuint size = NativeCrypto.TC_FFI_piv_inventory_size();
        nuint alignment = NativeCrypto.TC_FFI_piv_inventory_alignment();
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("PIV inventory unavailable in this build.");
        using var scratch = new NativeWorkspaceStorage(size, alignment);
        var pairs = new ushort[2 * records.Length];
        var data = new ReadOnlyMemory<byte>[records.Length];
        for (int i = 0; i < records.Length; ++i)
        {
            pairs[2 * i] = records[i].Container;
            pairs[2 * i + 1] = records[i].Status;
            data[i] = records[i].Data;
        }
        using var pins = new PinnedParts(data);
        fixed (NativeBytes* spans = pins.Descriptors)
        fixed (ushort* responses = pairs)
            return operation(responses, spans, (nuint)records.Length, scratch.View());
    }

    /// <summary>Collect certificate issuer and serial pairs before validating trust.</summary>
    public static CrlTarget[] PivCardCrlTargets(PivApplication application, CardProfile profile,
        ReadOnlySpan<PivResponse> records, ParseLimits limits, bool includeRetired = false, int capacity = 65536)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(capacity);
        return WithInventory(records, (responses, data, count, scratch) =>
        {
            var buffer = new byte[capacity];
            var row = new nuint[2 + HostConstants.PivTargetsMax * 4];
            fixed (byte* bytes = buffer)
            fixed (nuint* layout = row)
                FfiStatus.Check(NativeCrypto.TC_FFI_piv_card_crl_targets(
                    application, profile, includeRetired ? 1u : 0u, responses, data, count,
                    limits.Native, limits.Work, scratch, new NativeWorkspace { Data = bytes, Capacity = (nuint)capacity },
                    layout, (nuint)row.Length), "PIV CRL targets");
            if (row[0] > HostConstants.PivTargetsMax)
                throw new InvalidOperationException("Invalid target count.");
            var targets = new CrlTarget[(int)row[0]];
            for (int i = 0; i < targets.Length; ++i)
                targets[i] = new CrlTarget(ParsedFields.Field(buffer, row, 2 + 4 * i).ToArray(),
                    ParsedFields.Field(buffer, row, 4 + 4 * i).ToArray());
            return targets;
        });
    }

    /// <summary>Run offline checks on a captured inventory. Inspect Accepted before relying on the report.</summary>
    public static PivCardReport CheckPivCard(PivApplication application, CardProfile profile,
        ReadOnlySpan<PivResponse> records, ReadOnlySpan<PivRequirementCheck> required,
        ValidationTrust trust, DateTimeOffset at, bool contactless = false, bool pivLegacy = false,
        RevocationPolicy revocation = RevocationPolicy.Required, nuint work = 200_000_000,
        ValidationCompatibility compatibility = ValidationCompatibility.Strict)
    {
        var (policy, row) = ReportBuffers(required);
        int length = required.Length;
        WithInventory(records, (responses, data, count, scratch) =>
            WithTrust(default, trust, at, revocation, default, CertificateKeyUsage.None, work, compatibility,
                (input, sources, budget, validation) =>
                {
                    fixed (ushort* requirements = policy)
                    fixed (nuint* layout = row)
                        Check(NativeCrypto.TC_FFI_piv_card_check(
                            application, profile, contactless ? 1u : 0u, pivLegacy ? 1u : 0u, responses,
                            data, count, requirements, (nuint)length, sources, budget, validation, scratch,
                            layout, (nuint)row.Length));
                    return true;
                }, cms: true));
        return DecodeReport(row, length);
    }

    internal static (ushort[], nuint[]) ReportBuffers(ReadOnlySpan<PivRequirementCheck> required)
    {
        if (required.Length > HostConstants.PivRequirementsMax)
            throw new ArgumentOutOfRangeException(nameof(required));
        var policy = new ushort[3 * required.Length];
        for (int i = 0; i < required.Length; ++i)
        {
            policy[3 * i] = (ushort)required[i].Kind;
            policy[3 * i + 1] = required[i].KeyReference;
            policy[3 * i + 2] = required[i].Container;
        }
        int length = required.Length;
        const int width = HostConstants.PivCheckFields;
        int start = 3 + length;
        var row = new nuint[start + HostConstants.PivRequirementsMax * width];
        return (policy, row);
    }

    internal static PivCardReport DecodeReport(nuint[] row, int length)
    {
        const int width = HostConstants.PivCheckFields;
        int start = 3 + length;
        if (row[2] > HostConstants.PivRequirementsMax)
            throw new InvalidOperationException("Invalid check count.");
        var checks = new PivCheck[(int)row[2]];
        var matches = new PivCheck?[length];
        checked
        {
            for (int i = 0; i < checks.Length; ++i)
            {
                int p = start + i * width;
                checks[i] = new PivCheck((PivCheckKind)row[p], (byte)row[p + 1], (ushort)row[p + 2],
                    (PivCheckOutcome)row[p + 3], (PivCheckReason)row[p + 4], (int)row[p + 5],
                    (ushort)row[p + 6]);
            }
            for (int i = 0; i < length; ++i)
                if (row[i + 3] != nuint.MaxValue)
                    matches[i] = checks[(int)row[i + 3]];
        }
        return new PivCardReport(row[0] == 1, row[1], checks, matches);
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_piv_inventory_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_piv_inventory_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_card_check(PivApplication application, CardProfile profile,
        uint contactless, uint pivLegacy, ushort* responses, NativeBytes* data, nuint count,
        ushort* requirements, nuint required, NativeTrust* trust, nuint work, NativeWorkspace* validation,
        NativeWorkspace scratch, nuint* layout, nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_card_crl_targets(PivApplication application, CardProfile profile,
        uint includeRetired, ushort* responses, NativeBytes* data, nuint count, Limits limits,
        nuint work, NativeWorkspace scratch, NativeWorkspace output, nuint* layout, nuint capacity);
}
