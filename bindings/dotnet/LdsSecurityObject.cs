// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>
/// Parsed LDS data-group hashes. Keep borrowed bytes unchanged and authenticate the CMS separately.
/// </summary>
public readonly unsafe ref struct LdsSecurityObject
{
    private const int LayoutEntries = 10;
    /// <summary>Maximum number of ordered input descriptors.</summary>
    public const int MaxParts = 128;

    /// <summary>Complete DER encoding.</summary>
    public ReadOnlySpan<byte> Encoded { get; }
    /// <summary>Encoded data-group hash sequence.</summary>
    public ReadOnlySpan<byte> Hashes { get; }
    /// <summary>Four digits for version 1, otherwise empty.</summary>
    public ReadOnlySpan<byte> LdsVersion { get; }
    /// <summary>Six digits for version 1, otherwise empty.</summary>
    public ReadOnlySpan<byte> UnicodeVersion { get; }
    /// <summary>Declared digest algorithm.</summary>
    public DigestAlgorithm Algorithm { get; }
    /// <summary>Bit n-1 represents group n.</summary>
    public ushort Groups { get; }
    /// <summary>LDS Security Object version.</summary>
    public byte Version { get; }

    private LdsSecurityObject(ReadOnlySpan<byte> storage, nuint* layout)
    {
        checked
        {
            Encoded = storage.Slice((int)layout[1], (int)layout[2]);
            Hashes = Encoded.Slice((int)layout[3], (int)layout[4]);
            Algorithm = (DigestAlgorithm)(uint)layout[7];
            Groups = (ushort)layout[8];
            Version = (byte)layout[9];
            LdsVersion = Version == 1 ? Encoded.Slice((int)layout[5], 4) : default;
            UnicodeVersion = Version == 1 ? Encoded.Slice((int)layout[6], 6) : default;
        }
    }

    /// <summary>Decode the data group hashes from a DER LDS Security Object.</summary>
    /// <param name="der">One complete DER LDS Security Object. Keep stable while using the result.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>A borrowed view of the algorithms and data group hashes.</returns>
    public static LdsSecurityObject Read(ReadOnlySpan<byte> der, ParseLimits limits)
        => Decode(der, default, false, limits);

    /// <summary>Parse the complete OCTET STRING. Use octets.Length bytes for fragmented content.</summary>
    /// <param name="octets">Encoded OCTET STRING containing the security object.</param>
    /// <param name="joined">
    /// Separate space for reassembled fragments. Keep this and octets stable while reading the object.
    /// </param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Security object backed by octets or the reassembly buffer.</returns>
    public static LdsSecurityObject ReadContent(ReadOnlySpan<byte> octets, Span<byte> joined,
                                                ParseLimits limits)
        => Decode(octets, joined, true, limits);

    private static LdsSecurityObject Decode(ReadOnlySpan<byte> encoded, Span<byte> joined,
                                           bool content, ParseLimits limits)
    {
        NativeAbi.CheckAbi();
        nuint* layout = stackalloc nuint[LayoutEntries];
        nuint work = limits.Work;
        fixed (byte* input = encoded)
        fixed (byte* output = joined)
            Check(NativeCrypto.TC_FFI_lds_read(input, (nuint)encoded.Length, content ? 1u : 0u,
                limits.Native, &work, output, (nuint)joined.Length, layout, LayoutEntries));
        return new LdsSecurityObject(layout[0] == 0 ? encoded : joined, layout);
    }

    /// <summary>Return a borrowed digest, or an empty span for an absent group.</summary>
    /// <param name="group">Data group number whose hash to locate.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Borrowed digest for this group or an empty span if absent.</returns>
    public ReadOnlySpan<byte> FindHash(byte group, ParseLimits limits)
        => FindHash(Encoded, group, limits);

    /// <summary>Look up a digest directly in DER. An empty span means absent.</summary>
    /// <param name="encoded">Complete DER LDS Security Object.</param>
    /// <param name="group">Data group number whose hash to locate.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>Borrowed digest for this group or an empty span if absent.</returns>
    public static ReadOnlySpan<byte> FindHash(ReadOnlySpan<byte> encoded, byte group, ParseLimits limits)
    {
        NativeAbi.CheckAbi();
        nuint* range = stackalloc nuint[2];
        nuint work = limits.Work;
        fixed (byte* der = encoded)
        {
            int status = NativeCrypto.TC_FFI_lds_hash_find(der, (nuint)encoded.Length, group,
                limits.Native, &work, range, 2);
            if (status == FfiStatus.End)
                return default;
            Check(status);
        }
        return encoded.Slice(checked((int)range[0]), checked((int)range[1]));
    }

    /// <summary>Compare ordered bytes to the recorded digest. Null means the group is absent.</summary>
    /// <param name="group">Data group number whose hash to locate.</param>
    /// <param name="parts">Encoded data group fragments in order, including the group header.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>True on a match, false on mismatch or null when the group is absent.</returns>
    public bool? CheckHash(byte group, ReadOnlySpan<ReadOnlyMemory<byte>> parts, ParseLimits limits)
        => CheckHash(Encoded, group, parts, limits);

    /// <summary>Compare a group directly in DER. Null means absent.</summary>
    /// <param name="encoded">Complete DER LDS Security Object.</param>
    /// <param name="group">Data group number whose hash to locate.</param>
    /// <param name="parts">Encoded data group fragments in order, including the group header.</param>
    /// <param name="limits">Bounds on input, decoded values, nesting and parser work.</param>
    /// <returns>True on a match, false on mismatch or null when the group is absent.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The message has too many fragments.</exception>
    public static bool? CheckHash(ReadOnlySpan<byte> encoded, byte group,
                                  ReadOnlySpan<ReadOnlyMemory<byte>> parts, ParseLimits limits)
    {
        NativeAbi.CheckAbi();
        if (parts.Length > MaxParts || (nuint)parts.Length > limits.MaxElements)
            throw new ArgumentOutOfRangeException(nameof(parts));
        using var pins = new PinnedParts(parts);
        nuint work = limits.Work;
        uint matched;
        fixed (NativeBytes* descriptors = pins.Descriptors)
        fixed (byte* der = encoded)
        {
            int status = NativeCrypto.TC_FFI_lds_hash_check(der, (nuint)encoded.Length, group,
                descriptors, (nuint)parts.Length, limits.Native, &work, &matched);
            if (status == FfiStatus.End)
                return null;
            Check(status);
        }
        return matched != 0;
    }

    private static void Check(int status) =>
        FfiStatus.CheckEncoding(status, "LDS");
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_lds_read(byte* input, nuint length, uint content,
        Limits limits, nuint* work, byte* joined, nuint capacity, nuint* layout, nuint entries);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_lds_hash_find(byte* der, nuint length, uint group,
        Limits limits, nuint* work, nuint* range, nuint entries);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_lds_hash_check(byte* der, nuint length, uint group,
        NativeBytes* parts, nuint count, Limits limits, nuint* work, uint* matched);
}
