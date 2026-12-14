// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>PIV secure messaging cipher suite negotiated with the card.</summary>
public enum PivSmSuite : uint
{
    /// <summary>Suite 2 uses P-256 and AES-128.</summary>
    Cs2 = 0x27,
    /// <summary>Suite 7 uses P-384 and AES-256.</summary>
    Cs7 = 0x2e
}

/// <summary>Current phase of a PIV secure messaging exchange.</summary>
public enum PivSmState : uint
{
    /// <summary>No active session.</summary>
    Idle = 0,
    /// <summary>Awaiting confirmation from the card.</summary>
    Establishing = 1,
    /// <summary>Ready to protect one command.</summary>
    Ready = 2,
    /// <summary>Awaiting the authenticated response to that command.</summary>
    Pending = 3
}

/// <summary>Client-side PIV secure messaging for one card. The caller owns transport and APDU framing.</summary>
/// <remarks>Use one session per exchange, with only one command outstanding. Clear on card removal
/// or uncertain delivery. Keep inputs stable during each call. Dispose to wipe keys and counters.
/// A wrong phase throws InvalidOperationException. Invalid arguments and short output buffers throw
/// ArgumentException. Authentication failures clear the session.</remarks>
public sealed unsafe class PivSmSession : IDisposable
{
    /// <summary>Command and response authentication tag length in bytes.</summary>
    public const int TagLengthInBytes = 8;

    // Lock the handle itself to serialize access and keep its address live through each call.
    private readonly NativeWorkspaceStorage storage;
    private bool inBegin;

    /// <summary>Allocate an idle session with private, aligned native storage.</summary>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    public PivSmSession()
    {
        NativeAbi.CheckAbi();
        nuint size = NativeCrypto.TC_FFI_piv_sm_workspace_size();
        nuint alignment = NativeCrypto.TC_FFI_piv_sm_workspace_alignment();
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("PIV secure messaging is unavailable.");
        storage = NativeWorkspaceStorage.CreateSession(size, alignment, NativeCrypto.TC_FFI_piv_sm_clear, Check);
    }

    private NativeWorkspace View()
    {
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        if (inBegin)
            throw new InvalidOperationException("Cannot reenter the session during entropy acquisition.");
        return storage.View();
    }

    private static void Check(int status)
    {
        if (status == FfiStatus.Auth)
            throw new AuthenticationTagMismatchException("PIV key confirmation or response authentication failed.");
        if (status == FfiStatus.Entropy)
            throw new CryptographicException("PIV ephemeral key generation failed.");
        if (status is FfiStatus.Invalid or FfiStatus.Error)
            throw new CryptographicException("PIV secure messaging failed.");
        FfiStatus.Check(status, "PIV secure messaging", outputLimit: true);
    }

    /// <summary>Read the current session phase.</summary>
    public PivSmState State
    {
        get
        {
            lock (storage)
            {
                var session = View();
                PivSmState state;
                Check(NativeCrypto.TC_FFI_piv_sm_get_state(&session, &state));
                return state;
            }
        }
    }

    /// <summary>Start a new exchange with an eight-byte host identifier. Write the uncompressed
    /// SEC 1 public key and return its length (65 bytes for CS2 or 97 for CS7).</summary>
    /// <param name="suite">Negotiated secure messaging suite.</param>
    /// <param name="hostId">Eight-byte host identifier.</param>
    /// <param name="publicKey">Destination for the ephemeral SEC 1 point.</param>
    /// <param name="entropy">
    /// Source that fills each requested span. Null selects the system random source.
    /// </param>
    /// <returns>Bytes written, 65 for CS2 or 97 for CS7.</returns>
    /// <remarks>By default the OS supplies fresh cryptographic randomness. A custom source must
    /// fill every requested byte without retaining the span or calling back into the session.</remarks>
    public int Begin(PivSmSuite suite, ReadOnlySpan<byte> hostId, Span<byte> publicKey,
        DrbgEntropy? entropy = null)
    {
        lock (storage)
        {
            var session = View();
            using var source = new Drbg.Source(entropy);
            Entropy descriptor = source.Descriptor;
            inBegin = true;
            try
            {
                fixed (byte* host = hostId)
                fixed (byte* output = publicKey)
                    Check(NativeCrypto.TC_FFI_piv_sm_begin(&session, suite, new(host, hostId.Length),
                        &descriptor, new() { Data = output, Capacity = (nuint)publicKey.Length }));
                return suite == PivSmSuite.Cs2 ? 65 : 97;
            }
            finally
            {
                inBegin = false;
            }
        }
    }

    /// <summary>Confirm the card key using the original CVC, nonce, cryptogram and control byte.
    /// Supply the independently authenticated public key for this exact certificate.</summary>
    /// <param name="certificate">Original encoded card CVC.</param>
    /// <param name="nonce">Card nonce from the current exchange.</param>
    /// <param name="cryptogram">Received key confirmation value.</param>
    /// <param name="cardControl">Control byte from the same response.</param>
    /// <param name="authenticatedKey">
    /// Independently verified public key for this exact card certificate.
    /// </param>
    /// <exception cref="AuthenticationTagMismatchException">Key confirmation failed. The session is idle.</exception>
    public void Finish(ReadOnlySpan<byte> certificate, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> cryptogram, byte cardControl, ReadOnlySpan<byte> authenticatedKey)
    {
        lock (storage)
        {
            var session = View();
            fixed (byte* c = certificate, n = nonce, proof = cryptogram, key = authenticatedKey)
                Check(NativeCrypto.TC_FFI_piv_sm_finish(&session, new(c, certificate.Length),
                    new(n, nonce.Length), new(proof, cryptogram.Length), cardControl,
                    new(key, authenticatedKey.Length)));
        }
    }

    /// <summary>Check whether the supplied encoded CVC matches the active session's transcript.</summary>
    /// <param name="certificate">Complete encoded card CVC to compare.</param>
    /// <returns>True if the CVC matches the peer authenticated in this session.</returns>
    public bool PeerMatches(ReadOnlySpan<byte> certificate)
    {
        lock (storage)
        {
            var session = View();
            fixed (byte* c = certificate)
                return FfiStatus.TryResult(NativeCrypto.TC_FFI_piv_sm_peer_matches(&session,
                    new(c, certificate.Length)), "PIV peer match");
        }
    }

    /// <summary>Return the padded ciphertext size, or zero for an empty command body.</summary>
    /// <param name="plaintextLength">Number of bytes before padding.</param>
    /// <returns>Bytes required after padding, or zero for an empty command.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The requested length is negative.</exception>
    public static int GetCiphertextSize(int plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        NativeAbi.CheckAbi();
        nuint size;
        Check(NativeCrypto.TC_FFI_piv_sm_ciphertext_size((nuint)plaintextLength, &size));
        return checked((int)size);
    }

    /// <summary>Protect one command and return the ciphertext length. Supply disjoint outputs
    /// for the ciphertext and eight-byte tag. Authentication covers prefix, ciphertext and
    /// suffix in order. The session then awaits one response.</summary>
    /// <param name="plaintext">Command payload to protect.</param>
    /// <param name="prefix">Authenticated bytes preceding the ciphertext.</param>
    /// <param name="suffix">Authenticated bytes following the ciphertext.</param>
    /// <param name="ciphertext">Separate output sized with GetCiphertextSize.</param>
    /// <param name="tag">Separate destination for the eight-byte authenticator.</param>
    /// <returns>Ciphertext bytes written, excluding the tag.</returns>
    public int Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> prefix,
        ReadOnlySpan<byte> suffix, Span<byte> ciphertext, Span<byte> tag)
    {
        lock (storage)
        {
            var session = View();
            int length = GetCiphertextSize(plaintext.Length);
            fixed (byte* input = plaintext, before = prefix, after = suffix)
            fixed (byte* output = ciphertext, mac = tag)
                Check(NativeCrypto.TC_FFI_piv_sm_protect(&session, new(input, plaintext.Length),
                    new(before, prefix.Length), new(after, suffix.Length),
                    new() { Data = output, Capacity = (nuint)ciphertext.Length },
                    new() { Data = mac, Capacity = (nuint)tag.Length }));
            return length;
        }
    }

    /// <summary>Authenticate prefix, ciphertext and suffix before decrypting. Return the plaintext
    /// byte count. Reserve at least the ciphertext length in a separate buffer. Retry the same response
    /// with a larger destination only while the state remains Pending.</summary>
    /// <param name="ciphertext">Encrypted response without its tag.</param>
    /// <param name="prefix">Authenticated bytes preceding the ciphertext.</param>
    /// <param name="suffix">Authenticated bytes following the ciphertext.</param>
    /// <param name="tag">Received response authenticator.</param>
    /// <param name="plaintext">Separate output with capacity for the ciphertext length.</param>
    /// <returns>Authenticated plaintext bytes after padding removal.</returns>
    /// <exception cref="AuthenticationTagMismatchException">Tag mismatch. The session is idle.</exception>
    public int Unprotect(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> prefix,
        ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> tag, Span<byte> plaintext)
    {
        lock (storage)
        {
            var session = View();
            nuint written;
            fixed (byte* input = ciphertext, before = prefix, after = suffix, mac = tag)
            fixed (byte* output = plaintext)
                Check(NativeCrypto.TC_FFI_piv_sm_unprotect(&session, new(input, ciphertext.Length),
                    new(before, prefix.Length), new(after, suffix.Length), new(mac, tag.Length),
                    new() { Data = output, Capacity = (nuint)plaintext.Length }, &written));
            return checked((int)written);
        }
    }

    /// <summary>Wipe keys and counters and return to Idle. The session can begin again.</summary>
    public void Clear()
    {
        lock (storage)
        {
            var session = View();
            Check(NativeCrypto.TC_FFI_piv_sm_clear(&session));
        }
    }

    /// <summary>Wipe and release native storage. Repeated calls are harmless.</summary>
    public void Dispose()
    {
        lock (storage)
        {
            if (storage.IsClosed) return;
            var session = View();
            try { Check(NativeCrypto.TC_FFI_piv_sm_clear(&session)); }
            finally { storage.Dispose(); }
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_piv_sm_workspace_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_piv_sm_workspace_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_ciphertext_size(nuint length, nuint* size);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_get_state(NativeWorkspace* session, PivSmState* state);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_begin(NativeWorkspace* session, PivSmSuite suite,
        NativeBytes hostId, Entropy* entropy, NativeWorkspace publicKey);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_finish(NativeWorkspace* session, NativeBytes certificate,
        NativeBytes nonce, NativeBytes cryptogram, uint cardControl, NativeBytes authenticatedKey);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_peer_matches(NativeWorkspace* session, NativeBytes certificate);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_protect(NativeWorkspace* session, NativeBytes plaintext,
        NativeBytes prefix, NativeBytes suffix, NativeWorkspace ciphertext, NativeWorkspace tag);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_unprotect(NativeWorkspace* session, NativeBytes ciphertext,
        NativeBytes prefix, NativeBytes suffix, NativeBytes tag, NativeWorkspace plaintext, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_piv_sm_clear(NativeWorkspace* session);
}
