// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
namespace OpenPhysical.TinyCryptoNet;

/// <summary>Check performed on a card or object.</summary>
public enum PivCheckKind : ushort
{
    /// <summary>A required object in the selected catalog is present.</summary>
    MandatoryObject = NativeConstants.PivCheckMandatoryObject,
    /// <summary>A card certificate decodes and its path validates for the indicated key.</summary>
    CertificatePath = NativeConstants.PivCheckCertificatePath,
    /// <summary>Current CRL or OCSP evidence covers the certificate or signer path.</summary>
    Revocation = NativeConstants.PivCheckRevocation,
    /// <summary>The certificate carries the expected FASC-N and UUIDs.</summary>
    CertificateIdentifiers = NativeConstants.PivCheckCertificateIdentifiers,
    /// <summary>The cardholder unique identifier passes signature, signer and expiration checks.</summary>
    Chuid = NativeConstants.PivCheckChuid,
    /// <summary>The Security Object signature and data group map validate.</summary>
    SecuritySignature = NativeConstants.PivCheckSecuritySignature,
    /// <summary>One container matches its digest in the signed Security Object.</summary>
    SecurityDigest = NativeConstants.PivCheckSecurityDigest,
    /// <summary>A signed biometric object passes validation.</summary>
    Biometric = NativeConstants.PivCheckBiometric,
    /// <summary>The printed expiration date agrees with the signed card identifier and is current.</summary>
    PrintedExpiration = NativeConstants.PivCheckPrintedExpiration,
    /// <summary>A nonempty biometric information template group has the on-card comparison flag set.</summary>
    DiscoveryConsistency = NativeConstants.PivCheckDiscoveryConsistency,
    /// <summary>The secure messaging signer in container 5FC122 qualifies as a content signer.</summary>
    SmSigner = NativeConstants.PivCheckSmSigner,
    /// <summary>The secure messaging signer validates the session’s card-verifiable certificate.</summary>
    SmCvc = NativeConstants.PivCheckSmCvc,
    /// <summary>The indicated card key signed a fresh challenge.</summary>
    KeyProof = NativeConstants.PivCheckKeyProof,
    /// <summary>The plain response matches the inventory copy byte for byte.</summary>
    CopyMatch = NativeConstants.PivCheckCopyMatch,
}

/// <summary>Result of one check. Only Passed satisfies a requirement.</summary>
public enum PivCheckOutcome : ushort
{
    /// <summary>The check satisfies its corresponding requirement.</summary>
    Passed = NativeConstants.PivCheckPassed,
    /// <summary>The check produced a negative result. Inspect <see cref="PivCheck.Status"/> for details.</summary>
    Failed = NativeConstants.PivCheckFailed,
    /// <summary>The check could not run to completion. Inspect <see cref="PivCheck.Reason"/>.</summary>
    NotCheckable = NativeConstants.PivCheckNotCheckable,
}

/// <summary>Reason a check was unavailable or failed.</summary>
public enum PivCheckReason : ushort
{
    /// <summary>No separate reason applies. A validation failure can still appear in <see cref="PivCheck.Status"/>.</summary>
    None = NativeConstants.PivReasonNone,
    /// <summary>The card reported the requested object missing.</summary>
    Absent = NativeConstants.PivReasonAbsent,
    /// <summary>The object was present with a zero-length value.</summary>
    Empty = NativeConstants.PivReasonEmpty,
    /// <summary>An unmet access or secure messaging requirement prevented the check.</summary>
    Restricted = NativeConstants.PivReasonRestricted,
    /// <summary>The card refused the read. Inspect <see cref="PivCheck.CardStatus"/>.</summary>
    Denied = NativeConstants.PivReasonDenied,
    /// <summary>A certificate in the path lacks current OCSP or CRL evidence.</summary>
    NoEvidence = NativeConstants.PivReasonNoEvidence,
    /// <summary>The installed library cannot check this algorithm, format or object.</summary>
    Unsupported = NativeConstants.PivReasonUnsupported,
    /// <summary>A prerequisite check did not pass.</summary>
    Dependency = NativeConstants.PivReasonDependency,
    /// <summary>The caller omitted the input or the inventory plan skipped it.</summary>
    NotRequested = NativeConstants.PivReasonNotRequested,
    /// <summary>A capacity, parsing limit or work budget ran out.</summary>
    Limit = NativeConstants.PivReasonLimit,
    /// <summary>The card returned <see cref="PivCheck.CardStatus"/> in response to a key proof.</summary>
    CardStatus = NativeConstants.PivReasonCardStatus,
    /// <summary>The object exceeded the remaining inventory pool capacity.</summary>
    Oversized = NativeConstants.PivReasonOversized,
}

/// <summary>One captured GET DATA result. Data excludes the status word.</summary>
/// <param name="Container">Catalog identifier of the requested object.</param>
/// <param name="Data">Response payload without SW1 and SW2.</param>
/// <param name="Status">Card status word for GET DATA.</param>
public readonly record struct PivResponse(ushort Container, ReadOnlyMemory<byte> Data, ushort Status = 0x9000);

/// <summary>A zero key or container selects every matching check.</summary>
/// <param name="Kind">Required validation check.</param>
/// <param name="KeyReference">Slot to match, or zero for all applicable slots.</param>
/// <param name="Container">Object to match, or zero for all applicable containers.</param>
public readonly record struct PivRequirementCheck(PivCheckKind Kind, byte KeyReference = 0, ushort Container = 0);

/// <summary>One check, its outcome and the validation and card statuses behind it.</summary>
/// <param name="Kind">Check performed by the validator.</param>
/// <param name="KeyReference">Key slot involved in the check.</param>
/// <param name="Container">Object checked.</param>
/// <param name="Outcome">Only Passed satisfies a requirement.</param>
/// <param name="Reason">Why the check failed or could not run.</param>
/// <param name="Status">Underlying validation status.</param>
/// <param name="CardStatus">Status word supplied by the card.</param>
public readonly record struct PivCheck(PivCheckKind Kind, byte KeyReference, ushort Container,
    PivCheckOutcome Outcome, PivCheckReason Reason, int Status, ushort CardStatus);

/// <summary>FirstMatches follows requirement order. Accepted records the policy decision.</summary>
/// <param name="Accepted">Whether every required check passed.</param>
/// <param name="RemainingWork">Unused work units after evaluation.</param>
/// <param name="Checks">Per-object and per-key outcomes.</param>
/// <param name="FirstMatches">First matching check for each requirement in caller order.</param>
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
    /// <param name="application">Application selected on the card.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="records">Captured GET DATA payloads and status words from one card.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="includeRetired">Include retired key management slots in the target list.</param>
    /// <param name="capacity">Maximum number of targets to return.</param>
    /// <returns>Issuer and serial pairs to search for in CRLs.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The target capacity is negative.</exception>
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
    /// <param name="application">Application selected on the card.</param>
    /// <param name="profile">Credential profile used to interpret the card data.</param>
    /// <param name="records">Captured GET DATA payloads and status words from one card.</param>
    /// <param name="required">Checks that must pass for acceptance, in report order.</param>
    /// <param name="trust">Caller-selected trust anchors, candidate certificates and revocation lists.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="contactless">Whether the capture used a contactless interface.</param>
    /// <param name="pivLegacy">Select legacy PIV handling for this card.</param>
    /// <param name="revocation">Revocation evidence required by the caller.</param>
    /// <param name="work">Maximum work units for this operation.</param>
    /// <param name="compatibility">
    /// Explicit encoding and validation allowances. The default selects strict checks.
    /// </param>
    /// <returns>Individual check results and the policy decision in Accepted.</returns>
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
