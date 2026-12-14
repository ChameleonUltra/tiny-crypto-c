// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Choose the encoding required by the signing key.</summary>
public enum ChallengeScheme : uint
{
    /// <summary>ECDSA over the generated digest.</summary>
    Ecdsa = NativeConstants.SignatureEcdsa,
    /// <summary>RSA PKCS #1 v1.5.</summary>
    RsaV15 = NativeConstants.SignatureRsaV15,
    /// <summary>RSA-PSS with explicit mask hash and salt length.</summary>
    RsaPss = NativeConstants.SignatureRsaPss
}

/// <summary>One proof of possession under an already validated public key.</summary>
public sealed unsafe class KeyChallenge : IDisposable
{
    private readonly NativeWorkspaceStorage storage;
    private readonly byte[] challenge;

    /// <summary>RSA encoded message or ECDSA digest. Verification and disposal clear the bytes.</summary>
    public ReadOnlyMemory<byte> Challenge => challenge;

    /// <summary>Prepare a fresh challenge from DER SubjectPublicKeyInfo. The operating system
    /// supplies randomness by default. Set the mask hash and salt length only for PSS.</summary>
    /// <param name="spki">DER SubjectPublicKeyInfo containing the verification key.</param>
    /// <param name="scheme">Signature scheme expected from the key holder.</param>
    /// <param name="hash">Digest used by the proof protocol.</param>
    /// <param name="remaining">Work units available on entry and left on return.</param>
    /// <param name="mgfHash">MGF1 hash for PSS only.</param>
    /// <param name="saltLength">Expected PSS salt length in bytes.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    /// <exception cref="ArgumentException">A public key encoding is required.</exception>
    public KeyChallenge(ReadOnlySpan<byte> spki, ChallengeScheme scheme, DigestAlgorithm hash,
        ref uint remaining, DigestAlgorithm? mgfHash = null, uint saltLength = 0, DrbgEntropy? entropy = null)
    {
        NativeAbi.CheckAbi();
        if (spki.IsEmpty)
            throw new ArgumentException("Expected SubjectPublicKeyInfo.", nameof(spki));
        nuint size = NativeCrypto.TC_FFI_key_challenge_size((nuint)spki.Length);
        if (size == 0)
            throw new NotSupportedException("Key challenges unavailable.");
        using var source = new Drbg.Source(entropy);
        Entropy descriptor = source.Descriptor;
        storage = new NativeWorkspaceStorage(size, NativeCrypto.TC_FFI_key_challenge_alignment());
        try
        {
            var job = storage.View();
            NativeBytes input;
            fixed (byte* key = spki)
            fixed (uint* work = &remaining)
                FfiStatus.CheckEncoding(NativeCrypto.TC_FFI_key_challenge_prepare(&job,
                    new(key, spki.Length), scheme, hash, (uint)mgfHash.GetValueOrDefault(), saltLength,
                    &descriptor, work, &input), "key challenge");
            challenge = new ReadOnlySpan<byte>(input.Data, checked((int)input.Length)).ToArray();
            GC.KeepAlive(storage);
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    /// <summary>Verify a proof once. The challenge closes on every result.</summary>
    /// <param name="signature">RSA signature or DER-encoded ECDSA signature over the challenge.</param>
    /// <param name="remaining">Work units available on entry and left on return.</param>
    /// <returns>True when the proof matches this challenge and key.</returns>
    /// <exception cref="ObjectDisposedException">
    /// The challenge has already been consumed or disposed.
    /// </exception>
    public bool Verify(ReadOnlySpan<byte> signature, ref uint remaining)
    {
        using var operation = new StreamOperation(storage);
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        var job = storage.View();
        try
        {
            fixed (byte* input = signature)
            fixed (uint* work = &remaining)
                return FfiStatus.TryResult(NativeCrypto.TC_FFI_key_challenge_verify(&job,
                    new(input, signature.Length), work), "key proof");
        }
        finally { Release(); }
    }

    private void Release()
    {
        Array.Clear(challenge);
        storage.Dispose();
    }

    /// <summary>Clear an abandoned proof and release its storage.</summary>
    public void Dispose()
    {
        using var operation = new StreamOperation(storage);
        if (storage.IsClosed) return;
        var job = storage.View();
        try { FfiStatus.Check(NativeCrypto.TC_FFI_key_challenge_clear(&job), "key challenge"); }
        finally { Release(); }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_key_challenge_size(nuint spkiLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_key_challenge_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_key_challenge_prepare(NativeWorkspace* job, NativeBytes spki,
        ChallengeScheme scheme, DigestAlgorithm hash, uint mgfHash, uint saltLength, Entropy* entropy,
        uint* work, NativeBytes* challenge);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_key_challenge_verify(NativeWorkspace* job,
        NativeBytes signature, uint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_key_challenge_clear(NativeWorkspace* job);
}
