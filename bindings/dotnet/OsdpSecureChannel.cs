// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Selects the base key for an OSDP Secure Channel.</summary>
public enum OsdpKeySource : uint
{
    /// <summary>Use the supplied 16-byte Secure Channel Base Key.</summary>
    Provisioned = 1,
    /// <summary>Use the default installation key. Supply an empty key span.</summary>
    Installation,
}

/// <summary>Owns one OSDP cryptographic session for a controller or peripheral.</summary>
/// <remarks>
/// Applications encode and validate OSDP frames, handle retries, and clear the
/// session when a peer rejects authentication. Dispose the session when finished.
/// </remarks>
public sealed class OsdpSecureChannel : IDisposable
{
    private readonly object gate = new();
    private readonly NativeWorkspaceStorage storage;

    private OsdpSecureChannel()
    {
        storage = NativeOsdp.CreateStorage();
    }

    /// <summary>Starts a controller session using a fresh eight-byte random value.</summary>
    /// <param name="source">The base-key source selected for this exchange.</param>
    /// <param name="key">The provisioned key, or an empty span for installation.</param>
    /// <param name="controllerRandom">The random value to send to the peripheral.</param>
    /// <returns>The controller session. Dispose it when the exchange ends.</returns>
    public static OsdpSecureChannel StartController(OsdpKeySource source,
        ReadOnlySpan<byte> key, ReadOnlySpan<byte> controllerRandom)
    {
        var session = new OsdpSecureChannel();
        try
        {
            NativeOsdp.StartController(session.storage, source, key, controllerRandom);
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>Starts a peripheral session and writes its 16-byte cryptogram.</summary>
    /// <param name="source">The key source selected for this exchange.</param>
    /// <param name="key">The provisioned key, or an empty span for installation.</param>
    /// <param name="controllerRandom">The eight-byte random value from the controller.</param>
    /// <param name="peripheralRandom">A fresh eight-byte random value to send with the proof.</param>
    /// <param name="peripheralProof">The destination for the peripheral's 16-byte cryptogram.</param>
    /// <returns>The peripheral session. Dispose it when the exchange ends.</returns>
    /// <exception cref="OsdpBufferTooSmallException">The proof destination is shorter than 16 bytes.</exception>
    public static OsdpSecureChannel StartPeripheral(OsdpKeySource source, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> controllerRandom, ReadOnlySpan<byte> peripheralRandom,
        Span<byte> peripheralProof)
    {
        var session = new OsdpSecureChannel();
        try
        {
            NativeOsdp.StartPeripheral(session.storage, source, key,
                controllerRandom, peripheralRandom, peripheralProof);
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>Verifies the peripheral's cryptogram and writes the controller's proof.</summary>
    /// <param name="peripheralRandom">The eight-byte peripheral random value.</param>
    /// <param name="peripheralProof">The 16-byte cryptogram received from the peripheral.</param>
    /// <param name="controllerProof">The destination for the controller's 16-byte cryptogram.</param>
    /// <exception cref="OsdpBufferTooSmallException">The output span is too short.</exception>
    /// <exception cref="OsdpAuthenticationException">Verification failed and the session was cleared.</exception>
    public void VerifyPeripheral(ReadOnlySpan<byte> peripheralRandom,
        ReadOnlySpan<byte> peripheralProof, Span<byte> controllerProof)
    {
        lock (gate)
            NativeOsdp.VerifyPeripheral(Storage(), peripheralRandom, peripheralProof, controllerProof);
    }

    /// <summary>Verifies the controller's proof and writes the initial response MAC.</summary>
    /// <param name="controllerProof">The 16-byte cryptogram received from the controller.</param>
    /// <param name="initialRmac">The destination for the 16-byte initial response MAC.</param>
    /// <exception cref="OsdpBufferTooSmallException">The output span is too short.</exception>
    /// <exception cref="OsdpAuthenticationException">Verification failed and the session was cleared.</exception>
    public void CompletePeripheral(ReadOnlySpan<byte> controllerProof, Span<byte> initialRmac)
    {
        lock (gate)
            NativeOsdp.CompletePeripheral(Storage(), controllerProof, initialRmac);
    }

    /// <summary>Verifies the initial response MAC and activates the controller.</summary>
    /// <param name="initialRmac">The 16-byte initial response MAC received from the peripheral.</param>
    /// <exception cref="OsdpAuthenticationException">Verification failed and the session was cleared.</exception>
    public void CompleteController(ReadOnlySpan<byte> initialRmac)
    {
        lock (gate)
            NativeOsdp.CompleteController(Storage(), initialRmac);
    }

    /// <summary>Gets the padded size of the ciphertext before encoding its authenticated prefix.</summary>
    /// <param name="plaintextLength">Number of plaintext bytes, or zero for authentication alone.</param>
    /// <returns>Number of ciphertext bytes.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The length is negative.</exception>
    public static int CiphertextSize(int plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        return NativeOsdp.CiphertextSize(plaintextLength);
    }

    /// <summary>Encrypts the data and authenticates the prefix followed by its ciphertext.</summary>
    /// <param name="prefix">The exact application-encoded bytes to authenticate before the ciphertext.</param>
    /// <param name="plaintext">The data to encrypt. Pass an empty span to authenticate the prefix alone.</param>
    /// <param name="ciphertext">A disjoint destination with at least <see cref="CiphertextSize"/> bytes.</param>
    /// <param name="tag">A disjoint destination for the four-byte tag.</param>
    /// <exception cref="OsdpBufferTooSmallException">The ciphertext or tag destination is too short.</exception>
    public void Seal(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext, Span<byte> tag)
    {
        lock (gate)
            NativeOsdp.Seal(Storage(), prefix, plaintext, ciphertext, tag);
    }

    /// <summary>Authenticates the prefix and ciphertext before publishing plaintext.</summary>
    /// <param name="prefix">The exact received bytes preceding the ciphertext in the MAC transcript.</param>
    /// <param name="ciphertext">The encrypted data, or an empty span for authentication alone.</param>
    /// <param name="tag">The received four-byte tag.</param>
    /// <param name="plaintext">Disjoint output with room for the ciphertext including padding.</param>
    /// <returns>The number of plaintext bytes written.</returns>
    /// <exception cref="OsdpBufferTooSmallException">The plaintext destination cannot hold the ciphertext.</exception>
    /// <exception cref="OsdpAuthenticationException">Verification failed and the session was cleared.</exception>
    public int Open(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag, Span<byte> plaintext)
    {
        lock (gate)
            return NativeOsdp.Open(Storage(), prefix, ciphertext, tag, plaintext);
    }

    /// <summary>Whether the established session uses the default installation key.</summary>
    public bool UsesInstallationKey
    {
        get
        {
            lock (gate)
                return NativeOsdp.UsesInstallationKey(Storage());
        }
    }

    /// <summary>Wipes and releases the session's key material.</summary>
    public void Dispose()
    {
        lock (gate)
            storage.Dispose();
    }

    private NativeWorkspaceStorage Storage()
    {
        ObjectDisposedException.ThrowIf(storage.IsClosed, this);
        return storage;
    }
}

/// <summary>The peer's cryptogram, initial MAC, or protected message failed authentication.</summary>
public sealed class OsdpAuthenticationException : InvalidOperationException
{
    internal OsdpAuthenticationException() : base("OSDP authentication failed. The session was cleared.")
    {
    }
}


/// <summary>An output buffer is too short. Supply a larger buffer and retry the operation.</summary>
public sealed class OsdpBufferTooSmallException : ArgumentException
{
    internal OsdpBufferTooSmallException() : base("The OSDP output buffer is too short.")
    {
    }
}
