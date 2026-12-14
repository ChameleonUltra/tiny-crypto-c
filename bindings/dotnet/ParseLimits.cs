// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Bound parsing costs for one call. Each ceiling is inclusive.</summary>
/// <param name="MaxInput">Maximum total input bytes.</param>
/// <param name="MaxValue">Maximum bytes in one value.</param>
/// <param name="MaxElements">Maximum elements per operation.</param>
/// <param name="MaxDepth">Maximum nesting depth.</param>
/// <param name="Work">Work units available to one call.</param>
public readonly record struct ParseLimits(nuint MaxInput, nuint MaxValue, nuint MaxElements,
                                          nuint MaxDepth, nuint Work)
{
    internal Limits Native => new(MaxInput, MaxValue, MaxElements, MaxDepth);
}

[StructLayout(LayoutKind.Sequential)]
internal readonly struct Limits(nuint input, nuint value, nuint elements, nuint depth)
{
    internal readonly nuint MaxInput = input;
    internal readonly nuint MaxValue = value;
    internal readonly nuint MaxElements = elements;
    internal readonly nuint MaxDepth = depth;
}

internal static class ParsedFields
{
    internal static DateTimeOffset Utc(ReadOnlySpan<nuint> fields)
        => checked(new DateTimeOffset((int)fields[0], (int)fields[1], (int)fields[2],
            (int)fields[3], (int)fields[4], (int)fields[5], TimeSpan.Zero));

    internal static ReadOnlySpan<byte> Field(ReadOnlySpan<byte> input, scoped ReadOnlySpan<nuint> row, int at)
        => row[at] == nuint.MaxValue ? default
            : input.Slice(checked((int)row[at]), checked((int)row[at + 1]));
}
