// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Elliptic-curve key and point operations available for a work query.</summary>
public enum EcPointOperation : uint
{
    /// <summary>Add two points on the selected curve.</summary>
    Add = 1,
    /// <summary>Multiply a point by a scalar.</summary>
    Multiply = 2,
    /// <summary>Derive the public key from a private scalar.</summary>
    PublicKey = 3,
    /// <summary>Validate the public key on the selected curve.</summary>
    Validate = 4,
    /// <summary>Derive the raw ECDH shared secret.</summary>
    Ecdh = 5
}

/// <summary>Arithmetic on uncompressed SEC 1 points, encoded as 04 || X || Y.</summary>
/// <remarks>
/// Keep the destination and remaining work separate from each other and the
/// inputs. The inputs may overlap each other. Only success writes the destination.
/// Invalid widths leave the budget intact. Once arithmetic starts, the operation
/// consumes its full cost even if the result is invalid. Query each operation
/// separately with GetWork. Insufficient work raises OverflowException. A short
/// or overlapping destination raises ArgumentException.
/// </remarks>
public static unsafe partial class EcPoint
{
    /// <summary>Return the encoded point length in bytes, or zero if unavailable.</summary>
    public static int GetSize(EcCurve curve)
    {
        NativeAbi.CheckAbi();
        return checked((int)NativeCrypto.TC_FFI_ec_point_size(curve));
    }

    /// <summary>Return the native work cost for one operation, or zero if unavailable.</summary>
    public static uint GetWork(EcCurve curve, EcPointOperation operation)
    {
        NativeAbi.CheckAbi();
        return NativeCrypto.TC_FFI_ec_point_work(curve, operation);
    }

    /// <summary>Derive an uncompressed SEC 1 public key from a fixed-width, big-endian
    /// private scalar. The destination needs GetSize(curve) bytes. Returns false for
    /// an invalid scalar. Clear the caller-owned scalar after its last use.</summary>
    public static bool TryDerivePublicKey(EcCurve curve, ReadOnlySpan<byte> privateKey,
        Span<byte> destination, ref uint remaining) =>
        Compute(curve, EcPointOperation.PublicKey, privateKey, default, destination, ref remaining);

    /// <summary>Check the uncompressed encoding, coordinate ranges and curve equation.
    /// Returns false for invalid input. Authenticate the key's owner separately.</summary>
    public static bool IsValidPublicKey(EcCurve curve, ReadOnlySpan<byte> publicKey, ref uint remaining) =>
        Compute(curve, EcPointOperation.Validate, publicKey, default, default, ref remaining);

    /// <summary>Validate the peer point and derive the raw ECDH X coordinate.
    /// Supply a fixed-width, big-endian scalar. The destination needs (GetSize(curve) - 1) / 2
    /// bytes, including any leading zeros. Returns false for an invalid scalar or peer key.
    /// Apply the protocol's key derivation function and clear the scalar and secret after use.</summary>
    public static bool TryDeriveRawSecret(EcCurve curve, ReadOnlySpan<byte> privateKey,
        ReadOnlySpan<byte> peerPublicKey, Span<byte> destination, ref uint remaining) =>
        Compute(curve, EcPointOperation.Ecdh, privateKey, peerPublicKey, destination, ref remaining);

    /// <summary>Add two points. Return false for an invalid point or a sum at infinity.</summary>
    /// <exception cref="ArgumentException">The destination is too short or storage overlaps.</exception>
    /// <exception cref="NotSupportedException">Point operations are disabled for the curve.</exception>
    /// <exception cref="OverflowException">Insufficient work.</exception>
    /// <exception cref="InvalidOperationException">Native failure.</exception>
    public static bool TryAdd(EcCurve curve, ReadOnlySpan<byte> left, ReadOnlySpan<byte> right,
        Span<byte> destination, ref uint remaining) =>
        Compute(curve, EcPointOperation.Add, left, right, destination, ref remaining);

    /// <summary>
    /// Multiply a base point by a fixed-width big-endian scalar. Return false for an
    /// invalid point or scalar. The caller owns and clears the original scalar.
    /// </summary>
    /// <exception cref="ArgumentException">The destination is too short or storage overlaps.</exception>
    /// <exception cref="NotSupportedException">Point operations are disabled for the curve.</exception>
    /// <exception cref="OverflowException">Insufficient work.</exception>
    /// <exception cref="InvalidOperationException">Native failure.</exception>
    public static bool TryMultiply(EcCurve curve, ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> basePoint,
        Span<byte> destination, ref uint remaining) =>
        Compute(curve, EcPointOperation.Multiply, scalar, basePoint, destination, ref remaining);

    private static bool Compute(EcCurve curve, EcPointOperation operation, ReadOnlySpan<byte> first,
        ReadOnlySpan<byte> second, Span<byte> destination, ref uint remaining)
    {
        if (GetWork(curve, operation) == 0)
            throw new NotSupportedException($"{operation} is unavailable for {curve}.");
        int length = operation switch
        {
            EcPointOperation.Validate => 0,
            EcPointOperation.Ecdh => (GetSize(curve) - 1) / 2,
            _ => GetSize(curve)
        };
        if (destination.Length < length)
            throw new ArgumentException($"The destination needs {length} bytes.", nameof(destination));
        // Unary operations explicitly pass an empty second span to the ABI.
        bool binary = operation is EcPointOperation.Add or EcPointOperation.Multiply or EcPointOperation.Ecdh;
        if (first.IsEmpty || (binary && second.IsEmpty))
            return false;

        using var storage = new NativeWorkspaceStorage(
            NativeCrypto.TC_FFI_ec_point_workspace_size(curve),
            NativeCrypto.TC_FFI_ec_point_workspace_alignment(curve));
        var workspace = storage.View();
        fixed (byte* a = first)
        fixed (byte* b = second)
        fixed (byte* output = destination)
        fixed (uint* work = &remaining)
        {
            var result = new NativeWorkspace { Data = output, Capacity = (nuint)destination.Length };
            int status = NativeCrypto.TC_FFI_ec_point(curve, operation,
                new NativeBytes(a, first.Length), new NativeBytes(b, second.Length), result, &workspace, work);
            return FfiStatus.TryResult(status, "EC point operation");
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_ec_point_size(EcCurve curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_ec_point_workspace_size(EcCurve curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_ec_point_workspace_alignment(EcCurve curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_ec_point_work(EcCurve curve, EcPointOperation operation);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_ec_point(EcCurve curve, EcPointOperation operation,
        NativeBytes first, NativeBytes second, NativeWorkspace output, NativeWorkspace* workspace,
        uint* remaining);
}
