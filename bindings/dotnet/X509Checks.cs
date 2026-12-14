// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

internal enum X509Match : uint
{
    Equal = HostConstants.X509MatchEqual,
    Within = HostConstants.X509MatchWithin,
    GeneralWithin = HostConstants.X509MatchGeneralWithin,
    Constraints = HostConstants.X509MatchConstraints,
    Certificate = HostConstants.X509MatchCertificate
}

public static unsafe partial class X509
{
    /// <summary>Compare two DER distinguished names using the native name matching rules.</summary>
    /// <param name="left">First DER distinguished name.</param>
    /// <param name="right">Second DER distinguished name.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="remaining">Unused work units after this check.</param>
    /// <param name="scalarCapacity">Workspace capacity in Unicode scalar values for name matching.</param>
    /// <param name="attributeCapacity">Workspace capacity in distinguished name attributes.</param>
    /// <returns>True when the names compare equal after applying the name matching rules.</returns>
    /// <remarks>Capacity is in Unicode scalars per string and scratch bytes for attributes.
    /// The call reports unspent work in remaining. Limit exhaustion throws OverflowException.</remarks>
    public static bool NamesEqual(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right,
        ParseLimits limits, out nuint remaining, int scalarCapacity = 256, int attributeCapacity = 32)
        => MatchName(X509Match.Equal, left, right, limits, out remaining, scalarCapacity, attributeCapacity);

    /// <summary>Check whether the first DER Name starts with the RDN sequence of the second.</summary>
    /// <param name="name">Complete DER distinguished name to test.</param>
    /// <param name="subtree">DER Name encoding the required sequence of leading RDNs.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="remaining">Unused work units after this check.</param>
    /// <param name="scalarCapacity">Workspace capacity in Unicode scalar values for name matching.</param>
    /// <param name="attributeCapacity">Workspace capacity in distinguished name attributes.</param>
    /// <returns>True when the name lies within the supplied subtree.</returns>
    /// <remarks>Capacity is in Unicode scalars per string and scratch bytes for attributes.
    /// The call reports unspent work in remaining. Limit exhaustion throws OverflowException.</remarks>
    public static bool IsNameWithin(ReadOnlySpan<byte> name, ReadOnlySpan<byte> subtree,
        ParseLimits limits, out nuint remaining, int scalarCapacity = 256, int attributeCapacity = 32)
        => MatchName(X509Match.Within, name, subtree, limits, out remaining, scalarCapacity, attributeCapacity);

    /// <summary>Check one tagged GeneralName against one complete GeneralSubtree SEQUENCE.</summary>
    /// <param name="name">One complete GeneralName including the choice tag.</param>
    /// <param name="subtree">One complete DER GeneralSubtree SEQUENCE.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="remaining">Unused work units after this check.</param>
    /// <param name="scalarCapacity">Workspace capacity in Unicode scalar values for name matching.</param>
    /// <param name="attributeCapacity">Workspace capacity in distinguished name attributes.</param>
    /// <returns>True when the name falls within this subtree.</returns>
    /// <remarks>Capacity is in Unicode scalars per string and scratch bytes for attributes.
    /// The call reports unspent work in remaining. Limit exhaustion throws OverflowException.</remarks>
    public static bool IsGeneralNameWithin(ReadOnlySpan<byte> name, ReadOnlySpan<byte> subtree,
        ParseLimits limits, out nuint remaining, int scalarCapacity = 256, int attributeCapacity = 32)
        => MatchName(X509Match.GeneralWithin, name, subtree, limits, out remaining, scalarCapacity, attributeCapacity);

    /// <summary>Check a single tagged GeneralName against permitted and excluded subtrees.</summary>
    /// <param name="name">One complete GeneralName including the choice tag.</param>
    /// <param name="constraints">Complete DER NameConstraints SEQUENCE.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="remaining">Unused work units after this check.</param>
    /// <param name="scalarCapacity">Workspace capacity in Unicode scalar values for name matching.</param>
    /// <param name="attributeCapacity">Workspace capacity in distinguished name attributes.</param>
    /// <returns>True when the constraints permit this name.</returns>
    /// <remarks>Capacity is in Unicode scalars per string and scratch bytes for attributes.
    /// The call reports unspent work in remaining. Limit exhaustion throws OverflowException.</remarks>
    public static bool IsGeneralNamePermitted(ReadOnlySpan<byte> name, ReadOnlySpan<byte> constraints,
        ParseLimits limits, out nuint remaining, int scalarCapacity = 256, int attributeCapacity = 32)
        => MatchName(X509Match.Constraints, name, constraints, limits, out remaining, scalarCapacity, attributeCapacity);

    /// <summary>Apply a complete NameConstraints SEQUENCE to the names in a DER certificate.</summary>
    /// <param name="certificate">Complete DER certificate.</param>
    /// <param name="constraints">Complete DER NameConstraints SEQUENCE.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="remaining">Unused work units after this check.</param>
    /// <param name="scalarCapacity">Workspace capacity in Unicode scalar values for name matching.</param>
    /// <param name="attributeCapacity">Workspace capacity in distinguished name attributes.</param>
    /// <returns>True when the supplied constraints permit the names in the certificate.</returns>
    /// <remarks>Capacity is in Unicode scalars per string and scratch bytes for attributes.
    /// The call reports unspent work in remaining. Limit exhaustion throws OverflowException.</remarks>
    public static bool IsCertificatePermitted(ReadOnlySpan<byte> certificate, ReadOnlySpan<byte> constraints,
        ParseLimits limits, out nuint remaining, int scalarCapacity = 256, int attributeCapacity = 32)
        => MatchName(X509Match.Certificate, certificate, constraints, limits, out remaining, scalarCapacity, attributeCapacity);

    private static bool MatchName(X509Match operation, ReadOnlySpan<byte> subject, ReadOnlySpan<byte> rule,
        ParseLimits limits, out nuint remaining, int scalarCapacity, int attributeCapacity)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(scalarCapacity);
        ArgumentOutOfRangeException.ThrowIfNegative(attributeCapacity);
        NativeAbi.CheckAbi();
        // Two aligned scalar buffers followed by the exact requested number of attribute bytes.
        int bytes = checked(2 * sizeof(uint) * scalarCapacity + attributeCapacity);
        var scratch = new uint[checked(bytes + (sizeof(uint) - 1)) / sizeof(uint)];
        nuint work = limits.Work;
        uint matched;
        fixed (uint* storage = scratch)
        fixed (byte* input = subject)
        fixed (byte* condition = rule)
        {
            var workspace = new NativeWorkspace { Data = storage, Capacity = (nuint)bytes };
            int status = NativeCrypto.TC_FFI_x509_name_match(operation, new NativeBytes(input, subject.Length),
                new NativeBytes(condition, rule.Length), limits.Native, &work, &workspace,
                (nuint)scalarCapacity, &matched);
            remaining = work;
            FfiStatus.CheckEncoding(status, "X.509 name matching");
            return matched != 0;
        }
    }

    [InlineArray(HostConstants.X509TimeFields)]
    internal struct TimeFields
    {
        private uint first;
    }

    internal static TimeFields UtcFields(DateTimeOffset at, [CallerArgumentExpression(nameof(at))] string parameter = "")
    {
        if (at.Ticks % TimeSpan.TicksPerSecond != 0)
            throw new ArgumentException("The evaluation time must use whole seconds.", parameter);
        var utc = at.UtcDateTime;
        TimeFields fields = default;
        fields[0] = (uint)utc.Year;
        fields[1] = (uint)utc.Month;
        fields[2] = (uint)utc.Day;
        fields[3] = (uint)utc.Hour;
        fields[4] = (uint)utc.Minute;
        fields[5] = (uint)utc.Second;
        return fields;
    }

    /// <summary>Compare whole-second instants in UTC. Returns -1 for earlier, 0 for equal and 1 for later.</summary>
    /// <param name="left">First whole-second instant.</param>
    /// <param name="right">Second whole-second instant.</param>
    /// <returns>−1, 0 or 1 when left is earlier than, equal to or later than right.</returns>
    public static int CompareTime(DateTimeOffset left, DateTimeOffset right)
    {
        NativeAbi.CheckAbi();
        var first = UtcFields(left);
        var second = UtcFields(right);
        int order;
        FfiStatus.Check(NativeCrypto.TC_FFI_x509_time_compare(&first[0], &second[0], HostConstants.X509TimeFields,
            &order), "X.509 time comparison");
        return order;
    }

    /// <summary>Convert a whole-second instant to signed seconds since 1970-01-01 00:00:00 UTC.</summary>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <returns>Signed seconds relative to the Unix epoch.</returns>
    public static long ToUnixSeconds(DateTimeOffset at)
    {
        NativeAbi.CheckAbi();
        var fields = UtcFields(at);
        long seconds;
        FfiStatus.Check(NativeCrypto.TC_FFI_x509_time_to_unix(&fields[0], HostConstants.X509TimeFields,
            &seconds), "X.509 time conversion");
        return seconds;
    }

    /// <summary>Check the inclusive validity interval of a DER certificate at a whole-second instant.
    /// Returns unspent work in remaining. Use Validation.ValidateCertificate for a trust decision.</summary>
    /// <param name="certificate">Complete DER certificate.</param>
    /// <param name="at">Whole-second instant at which to evaluate validity.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <param name="remaining">Unused work units after this check.</param>
    /// <returns>True if the instant falls between notBefore and notAfter, including both endpoints.</returns>
    public static bool IsValidAt(ReadOnlySpan<byte> certificate, DateTimeOffset at,
        ParseLimits limits, out nuint remaining)
    {
        NativeAbi.CheckAbi();
        var fields = UtcFields(at);
        nuint work = limits.Work;
        uint valid;
        fixed (byte* input = certificate)
        {
            int status = NativeCrypto.TC_FFI_x509_valid_at(new NativeBytes(input, certificate.Length),
                &fields[0], HostConstants.X509TimeFields, limits.Native, &work, &valid);
            remaining = work;
            FfiStatus.CheckEncoding(status, "X.509 certificate time check");
            return valid != 0;
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_name_match(X509Match operation, NativeBytes subject,
        NativeBytes rule, Limits limits, nuint* work, NativeWorkspace* workspace, nuint scalarCapacity,
        uint* matched);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_time_compare(uint* left, uint* right, nuint fieldCount, int* order);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_time_to_unix(uint* fields, nuint fieldCount, long* seconds);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_valid_at(NativeBytes certificate, uint* fields,
        nuint fieldCount, Limits limits, nuint* work, uint* valid);
}
