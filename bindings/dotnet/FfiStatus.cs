// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;

namespace OpenPhysical.TinyCryptoNet;

// P/Invoke returns int32_t. Keep the values in sync with tiny_crypto/ffi.h.
internal static class FfiStatus
{
    internal const int Ok = 0;
    internal const int Argument = 1;
    internal const int Limit = 2;
    internal const int Unsupported = 3;
    internal const int Invalid = 4;
    internal const int Error = 5;
    internal const int State = 6;
    internal const int Auth = 7;
    internal const int Io = 8;
    internal const int End = 9;
    internal const int More = 10;
    internal const int InProgress = 11;
    internal const int Cancelled = 12;
    internal const int CardStatus = 13;
    internal const int Refused = 14;
    internal const int Entropy = 15;
    internal const int Revoked = 16;
    internal const int Unavailable = 17;
    internal const int Stale = 18;
    internal const int ChecksumMismatch = 19;
    internal const int SinkError = 20;
    internal const int SourceError = 21;

    internal static Exception Failure(int status, string operation, bool outputLimit = false) => status switch
    {
        Argument => new ArgumentException($"Invalid {operation} arguments or overlapping buffers."),
        Limit when outputLimit => new ArgumentException($"{operation} destination is too short."),
        Limit => new OverflowException($"{operation} resource limit exceeded."),
        Unsupported => new NotSupportedException($"{operation} unavailable in this build."),
        _ => new InvalidOperationException($"{operation} failed with native status {status}.")
    };

    internal static void Check(int status, string operation, bool outputLimit = false)
    {
        if (status != Ok)
            throw Failure(status, operation, outputLimit);
    }

    // Try operations return false only for a rejected input or mismatch.
    internal static bool TryResult(int status, string operation, bool outputLimit = false)
    {
        if (status == Invalid)
            return false;
        Check(status, operation, outputLimit);
        return true;
    }

    internal static void CheckEncoding(int status, string operation, bool outputLimit = false)
    {
        if (status is Invalid or More)
            throw new ArgumentException($"Invalid or incomplete {operation} encoding.");
        Check(status, operation, outputLimit);
    }
}
