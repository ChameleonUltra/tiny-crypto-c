// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;

namespace OpenPhysical.TinyCryptoNet;

// Shared lifecycle for byte-aligned digest, MAC and cipher workspaces.
internal sealed unsafe class IncrementalState : IDisposable
{
    internal delegate int Initialize<TConfig>(TConfig config, byte* key, nuint keyLength,
        NativeWorkspace* workspace);
    internal delegate int DataOperation(NativeWorkspace* workspace, byte* data, nuint length);
    internal delegate int TransformOperation(NativeWorkspace* workspace, byte* data,
        nuint capacity, nuint? bitLength);
    internal delegate int FinishOperation(NativeWorkspace* workspace, uint policy,
        byte* output, nuint length);

    private readonly NativeWorkspaceStorage storage;
    private readonly FinishOperation finish;
    private readonly NativeWorkspaceStorage.ClearSession clear;
    private readonly int? fixedSize;

    internal int OutputSize => fixedSize ?? throw new InvalidOperationException("Variable output size.");

    private IncrementalState(int? fixedSize, nuint workspaceSize, FinishOperation finish,
        NativeWorkspaceStorage.ClearSession clear)
    {
        this.fixedSize = fixedSize;
        this.finish = finish;
        this.clear = clear;
        storage = NativeWorkspaceStorage.CreateSession(workspaceSize, 1, clear, Check);
    }

    // Configuration may contain pinned data. Borrow it only for initialization.
    internal static IncrementalState Create<TConfig>(TConfig config, int? fixedSize, nuint workspaceSize,
        ReadOnlySpan<byte> key, Initialize<TConfig> initialize, FinishOperation finish,
        NativeWorkspaceStorage.ClearSession clear)
    {
        if (fixedSize == 0 || workspaceSize == 0)
            throw new NotSupportedException("Streaming operation is unavailable.");
        var state = new IncrementalState(fixedSize, workspaceSize, finish, clear);
        try
        {
            var workspace = state.storage.View();
            fixed (byte* data = key)
                Check(initialize(config, data, (nuint)key.Length, &workspace));
            return state;
        }
        catch
        {
            state.storage.Dispose();
            throw;
        }
    }

    internal void Process(ReadOnlySpan<byte> input, DataOperation operation)
    {
        lock (storage)
        {
            var workspace = GetWorkspace();
            fixed (byte* data = input)
                Check(operation(&workspace, data, (nuint)input.Length));
        }
    }

    internal void Transform(Span<byte> data, nuint? bitLength, TransformOperation operation)
    {
        lock (storage)
        {
            var workspace = GetWorkspace();
            fixed (byte* bytes = data)
                Check(operation(&workspace, bytes, (nuint)data.Length, bitLength));
        }
    }

    internal int Finish(Span<byte> destination, bool shortTag = false)
    {
        if (!TryFinish(destination, out int written, shortTag))
            throw new ArgumentException($"The operation needs {OutputSize} bytes.", nameof(destination));
        return written;
    }

    internal bool TryFinish(Span<byte> destination, out int bytesWritten, bool shortTag = false)
    {
        lock (storage)
        {
            var workspace = GetWorkspace();
            if (finish == null)
                throw new InvalidOperationException("This stream transforms data in place.");
            // KMAC binds the requested length to the result. Other streams have a fixed size.
            int required = fixedSize ?? destination.Length;
            if (destination.Length < required)
            {
                bytesWritten = 0;
                return false;
            }
            int status;
            fixed (byte* output = destination)
                status = finish(&workspace, shortTag ? 1u : 0u, output, (nuint)destination.Length);
            // Native ISO 9797 also consumes the stream on a padding failure.
            if (status == FfiStatus.Ok || status == FfiStatus.Error)
                storage.Dispose();
            Check(status);
            bytesWritten = required;
            return true;
        }
    }

    public void Dispose()
    {
        lock (storage)
        {
            if (storage.IsClosed)
                return;
            try
            {
                var workspace = storage.View();
                Check(clear(&workspace));
            }
            finally
            {
                storage.Dispose();
            }
        }
    }

    // The private handle stays locked and live while native code borrows its pointer.
    private NativeWorkspace GetWorkspace()
    {
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        return storage.View();
    }

    private static void Check(int status) =>
        FfiStatus.Check(status, "Streaming operation");
}
