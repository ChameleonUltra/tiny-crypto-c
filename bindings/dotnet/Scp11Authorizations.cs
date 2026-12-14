// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>The application identifier prefix rule selected by the command.</summary>
public enum Scp11AidRule : byte
{
    /// <summary>Legacy INSTALL prefix.</summary>
    LegacyInstall = NativeConstants.Scp11AidLegacyInstall,
    /// <summary>DELETE target.</summary>
    Delete = NativeConstants.Scp11AidDelete,
    /// <summary>Upgrade target.</summary>
    Upgrade = NativeConstants.Scp11AidUpgrade,
    /// <summary>Application instance.</summary>
    Application = NativeConstants.Scp11AidApplication,
    /// <summary>Executable load file.</summary>
    LoadFile = NativeConstants.Scp11AidLoadFile,
}

/// <summary>The memory ceiling to check for the new Security Domain.</summary>
public enum Scp11MemoryKind : byte
{
    /// <summary>Volatile memory.</summary>
    Volatile = NativeConstants.Scp11MemoryVolatile,
    /// <summary>Nonvolatile memory.</summary>
    Nonvolatile = NativeConstants.Scp11MemoryNonvolatile,
}

/// <summary>The encoding of a reassembled STORE DATA field.</summary>
public enum Scp11StoreDataFormat : byte
{
    /// <summary>Data group identifiers.</summary>
    Dgi = NativeConstants.Scp11StoreDataDgi,
    /// <summary>Tag, length and value fields.</summary>
    Tlv = NativeConstants.Scp11StoreDataTlv,
}

/// <summary>BF20 certificate rules. Authenticate the certificate before applying
/// its rules. Each failed check throws a Scp11Exception.</summary>
public readonly unsafe ref struct Scp11Authorizations
{
    private readonly ReadOnlySpan<byte> registry;
    private readonly ReadOnlySpan<byte> system;
    private readonly bool parsed;

    private Scp11Authorizations(ReadOnlySpan<byte> registry, ReadOnlySpan<byte> system)
    {
        this.registry = registry;
        this.system = system;
        parsed = true;
    }

    private void RequireParsed()
    {
        if (!parsed) throw new InvalidOperationException("Parse the BF20 value first.");
    }

    /// <summary>Read the authorization rules in a BF20 value.</summary>
    /// <param name="value">BF20 value octets. Keep them stable until all checks finish.</param>
    /// <returns>Authorization rules backed by the supplied bytes.</returns>
    public static Scp11Authorizations Parse(ReadOnlySpan<byte> value)
    {
        Scp11Native.CheckAbi();
        var row = new nuint[4];
        fixed (byte* encoded = value)
        fixed (nuint* fields = row)
            Scp11Transcript.Check("BF20", Scp11Native.TC_FFI_scp11_authorizations_parse(
                new(encoded, value.Length), fields, 4));
        return FromLayout(value, row);
    }

    internal static Scp11Authorizations FromLayout(ReadOnlySpan<byte> value, scoped ReadOnlySpan<nuint> row) =>
        new(ParsedFields.Field(value, row, 0), ParsedFields.Field(value, row, 2));

    /// <summary>Require the selected prefix rule to cover this application identifier.</summary>
    /// <param name="rule">Prefix rule to evaluate.</param>
    /// <param name="aid">Application identifier subject to authorization.</param>
    public void CheckAid(Scp11AidRule rule, ReadOnlySpan<byte> aid)
    {
        RequireParsed();
        fixed (byte* r = registry, s = system, a = aid)
            Scp11Transcript.Check("AID", Scp11Native.TC_FFI_scp11_authorizations_match_aid(
                new(r, registry.Length), new(s, system.Length), rule, new(a, aid.Length)));
    }

    /// <summary>Check a validated three-byte privilege field against the registry template.</summary>
    /// <param name="requested">Validated three-byte privilege field.</param>
    public void CheckPrivileges(ReadOnlySpan<byte> requested)
    {
        RequireParsed();
        fixed (byte* r = registry, p = requested)
            Scp11Transcript.Check("privileges", Scp11Native.TC_FFI_scp11_authorizations_check_privileges(
                new(r, registry.Length), new(p, requested.Length)));
    }

    /// <summary>Pass the cumulative grant in bytes or null when no grant applies.</summary>
    /// <param name="kind">Class of memory being requested.</param>
    /// <param name="effectiveGrant">Cumulative bytes granted, or null when no grant applies.</param>
    public void CheckMemory(Scp11MemoryKind kind, uint? effectiveGrant)
    {
        RequireParsed();
        uint grant = effectiveGrant.GetValueOrDefault();
        fixed (byte* s = system)
            Scp11Transcript.Check("memory", Scp11Native.TC_FFI_scp11_authorizations_check_memory(
                new(s, system.Length), kind, effectiveGrant.HasValue ? &grant : null));
    }

    /// <summary>Require every item in the complete STORE DATA field to be permitted.</summary>
    /// <param name="format">STORE DATA field encoding.</param>
    /// <param name="data">All application data covered by this authorization request.</param>
    public void CheckStoreData(Scp11StoreDataFormat format, ReadOnlySpan<byte> data)
    {
        RequireParsed();
        fixed (byte* s = system, d = data)
            Scp11Transcript.Check("STORE DATA", Scp11Native.TC_FFI_scp11_authorizations_store_data(
                new(s, system.Length), format, new(d, data.Length)));
    }
}

internal static unsafe partial class Scp11Native
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_authorizations_parse(NativeBytes value, nuint* layout,
        nuint capacity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_authorizations_match_aid(NativeBytes registry,
        NativeBytes system, Scp11AidRule rule, NativeBytes aid);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_authorizations_check_privileges(NativeBytes registry,
        NativeBytes requested);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_authorizations_check_memory(NativeBytes system,
        Scp11MemoryKind kind, uint* effectiveGrant);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_authorizations_store_data(NativeBytes system,
        Scp11StoreDataFormat format, NativeBytes data);
}
