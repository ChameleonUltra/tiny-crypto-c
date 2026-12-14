// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Buffers;

namespace OpenPhysical.TinyCryptoNet;

// Pin each payload once. Callers fix the descriptor array only during the native call.
internal readonly unsafe ref struct PinnedParts
{
    private readonly MemoryHandle[] handles;

    internal NativeBytes[] Descriptors { get; }

    internal PinnedParts(ReadOnlySpan<ReadOnlyMemory<byte>> parts)
    {
        Descriptors = parts.IsEmpty ? Array.Empty<NativeBytes>() : new NativeBytes[parts.Length];
        handles = parts.IsEmpty ? Array.Empty<MemoryHandle>() : new MemoryHandle[parts.Length];
        try
        {
            for (int i = 0; i < parts.Length; ++i)
            {
                ReadOnlyMemory<byte> part = parts[i];
                handles[i] = part.Pin();
                Descriptors[i] = new NativeBytes((byte*)handles[i].Pointer, part.Length);
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        for (int i = handles.Length - 1; i >= 0; --i)
            handles[i].Dispose();
    }
}
