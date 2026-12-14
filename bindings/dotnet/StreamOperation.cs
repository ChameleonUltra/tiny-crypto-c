// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Threading;

namespace OpenPhysical.TinyCryptoNet;

// A visitor can call back directly or wait for a worker. Reject both kinds of reentry
// before reading, changing or disposing the native workspace.
internal readonly ref struct StreamOperation
{
    private readonly NativeWorkspaceStorage storage;

    internal StreamOperation(NativeWorkspaceStorage storage)
    {
        if (Monitor.IsEntered(storage) || !Monitor.TryEnter(storage))
            throw new InvalidOperationException("A stream operation is already in progress.");
        this.storage = storage;
    }

    public void Dispose() => Monitor.Exit(storage);
}
