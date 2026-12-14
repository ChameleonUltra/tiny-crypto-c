// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>Selects a GlobalPlatform secure channel protocol using two-key TDEA.</summary>
public enum ScpTdeaProtocol : uint
{
    /// <summary>Secure Channel Protocol 01.</summary>
    Scp01 = 1,
    /// <summary>Secure Channel Protocol 02.</summary>
    Scp02 = 2,
}

/// <summary>Static key material and the implementation option for a TDEA secure channel.</summary>
/// <remarks>Keep the borrowed key spans stable until the begin call returns.</remarks>
public readonly ref struct ScpTdeaConfiguration
{
    internal readonly ScpTdeaProtocol Protocol;
    internal readonly byte Implementation;
    internal readonly ReadOnlySpan<byte> Encryption, Mac, DataEncryption;

    private ScpTdeaConfiguration(ScpTdeaProtocol protocol, byte implementation,
        ReadOnlySpan<byte> encryption, ReadOnlySpan<byte> mac, ReadOnlySpan<byte> dataEncryption)
    {
        Protocol = protocol;
        Implementation = implementation;
        Encryption = encryption;
        Mac = mac;
        DataEncryption = dataEncryption;
    }

    /// <summary>Configures SCP01 for the selected security domain.</summary>
    /// <param name="implementation">The domain's SCP01 implementation option byte.</param>
    /// <param name="encryption">The 16-byte static encryption key.</param>
    /// <param name="mac">The 16-byte static MAC key.</param>
    /// <returns>Configuration that borrows the supplied key bytes.</returns>
    public static ScpTdeaConfiguration ForScp01(byte implementation, ReadOnlySpan<byte> encryption,
        ReadOnlySpan<byte> mac) => new(ScpTdeaProtocol.Scp01, implementation, encryption, mac, default);

    /// <summary>Configures SCP02 for the selected security domain.</summary>
    /// <param name="implementation">The domain's SCP02 implementation option byte.</param>
    /// <param name="encryption">The 16-byte static encryption key.</param>
    /// <param name="mac">The 16-byte static MAC key.</param>
    /// <param name="dataEncryption">The 16-byte static data encryption key.</param>
    /// <returns>Configuration that borrows the supplied key bytes.</returns>
    public static ScpTdeaConfiguration ForScp02(byte implementation, ReadOnlySpan<byte> encryption,
        ReadOnlySpan<byte> mac, ReadOnlySpan<byte> dataEncryption) =>
        new(ScpTdeaProtocol.Scp02, implementation, encryption, mac, dataEncryption);
}

/// <summary>Fresh exchange values for a TDEA secure channel handshake.</summary>
public readonly ref struct ScpTdeaChallenges
{
    internal readonly ReadOnlySpan<byte> Host, Card, SequenceCounter, ApplicationAid;

    private ScpTdeaChallenges(ReadOnlySpan<byte> host, ReadOnlySpan<byte> card,
        ReadOnlySpan<byte> sequenceCounter, ReadOnlySpan<byte> applicationAid)
    {
        Host = host;
        Card = card;
        SequenceCounter = sequenceCounter;
        ApplicationAid = applicationAid;
    }

    /// <summary>Supplies the random challenges used by SCP01.</summary>
    /// <param name="host">The fresh eight-byte host challenge.</param>
    /// <param name="card">The fresh eight-byte card challenge.</param>
    /// <returns>Inputs that borrow the challenge bytes.</returns>
    public static ScpTdeaChallenges ForScp01(ReadOnlySpan<byte> host, ReadOnlySpan<byte> card) =>
        new(host, card, default, default);

    /// <summary>Supplies the initiation values for an explicit SCP02 session.</summary>
    /// <param name="host">The fresh eight-byte host challenge.</param>
    /// <param name="card">The six-byte card challenge.</param>
    /// <param name="sequenceCounter">The card's two-byte sequence counter in wire order.</param>
    /// <returns>Inputs that borrow the challenge and sequence bytes.</returns>
    public static ScpTdeaChallenges ForScp02Explicit(ReadOnlySpan<byte> host,
        ReadOnlySpan<byte> card, ReadOnlySpan<byte> sequenceCounter) =>
        new(host, card, sequenceCounter, default);

    internal static ScpTdeaChallenges ForScp02Implicit(ReadOnlySpan<byte> sequenceCounter,
        ReadOnlySpan<byte> applicationAid) => new(default, default, sequenceCounter, applicationAid);
}

/// <summary>A command header and borrowed data field. Transport handles Le separately.</summary>
/// <param name="header">The four command header bytes.</param>
/// <param name="data">The command body.</param>
public readonly ref struct ScpTdeaCommand(ApduCommandHeader header, ReadOnlySpan<byte> data)
{
    /// <summary>The command header.</summary>
    public ApduCommandHeader Header { get; } = header;
    /// <summary>The borrowed command data.</summary>
    public ReadOnlySpan<byte> Data { get; } = data;
}

/// <summary>A native SCP01 or SCP02 operation failed.</summary>
public sealed class ScpTdeaException : InvalidOperationException
{
    internal ScpTdeaException(string operation, int status)
        : base($"{operation} returned tiny-crypto-c status {status}.")
    {
        Status = status;
    }

    /// <summary>The native FFI result. A value of 2 indicates a length or capacity limit.</summary>
    public int Status { get; }
}

/// <summary>Identifies the sender of a secure channel authentication proof.</summary>
public enum ScpProof : uint
{
    /// <summary>The host generated the proof.</summary>
    Host = 1,
    /// <summary>The card generated the proof.</summary>
    Card = 2,
}

/// <summary>Owns standalone SCP01 or SCP02 session keys. Dispose after checking the proofs.</summary>
public sealed class ScpTdeaKeys : IDisposable
{
    private readonly object gate = new();
    private readonly NativeWorkspaceStorage storage;

    private ScpTdeaKeys(NativeWorkspaceStorage storage) => this.storage = storage;

    /// <summary>Derives SCP01 keys from the challenges or SCP02 keys from the counter.</summary>
    /// <param name="configuration">Protocol, implementation and static keys.</param>
    /// <param name="challenges">Challenge and counter data from the same exchange.</param>
    /// <returns>Derived session keys. Dispose after the final proof check.</returns>
    public static ScpTdeaKeys Derive(ScpTdeaConfiguration configuration, ScpTdeaChallenges challenges) =>
        new(NativeScpTdea.Initialize(configuration, challenges, card: false, keysOnly: true));

    /// <summary>Returns the eight-byte authentication proof for the given sender.</summary>
    /// <param name="sender">Host or card whose cryptogram is being computed or checked.</param>
    /// <param name="challenges">Challenge and counter data from the same exchange.</param>
    /// <returns>Eight-byte proof for the selected party.</returns>
    /// <exception cref="ObjectDisposedException">The session keys have been disposed.</exception>
    public byte[] Cryptogram(ScpProof sender, ScpTdeaChallenges challenges)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(storage.IsClosed, this);
            byte[] result = new byte[8];
            NativeScpTdea.Proof(storage, sender, challenges, default, result);
            return result;
        }
    }

    /// <summary>Checks the sender's proof. A mismatch raises ScpTdeaException.</summary>
    /// <param name="sender">Host or card whose cryptogram is being computed or checked.</param>
    /// <param name="challenges">Challenge and counter data from the same exchange.</param>
    /// <param name="proof">Cryptogram received from the indicated sender.</param>
    /// <exception cref="ScpTdeaException">The peer proof does not match the supplied challenges.</exception>
    /// <exception cref="ObjectDisposedException">The session keys have been disposed.</exception>
    public void Verify(ScpProof sender, ScpTdeaChallenges challenges, ReadOnlySpan<byte> proof)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(storage.IsClosed, this);
            NativeScpTdea.Proof(storage, sender, challenges, proof, default);
        }
    }

    /// <summary>Wipes the keys and releases their storage.</summary>
    public void Dispose()
    {
        lock (gate)
            storage.Dispose();
    }
}

/// <summary>Owns an SCP01 or SCP02 session. Dispose it when the secure channel ends.</summary>
/// <remarks>Calls are serialized per session. Keep each input and output span disjoint.</remarks>
public sealed class ScpTdeaSession : IDisposable
{
    private readonly object gate = new();
    private readonly NativeWorkspaceStorage storage;

    private ScpTdeaSession(NativeWorkspaceStorage storage) => this.storage = storage;

    /// <summary>Checks whether the native library enables the selected protocol.</summary>
    /// <param name="protocol">The secure channel protocol to query.</param>
    /// <returns>Whether storage is available for the protocol.</returns>
    public static bool Supports(ScpTdeaProtocol protocol) => NativeScpTdea.Supports(protocol);

    /// <summary>Check the card's implementation byte for this protocol.</summary>
    /// <param name="protocol">SCP01 or SCP02 as selected by the card.</param>
    /// <param name="implementation">Card’s implementation option byte.</param>
    /// <returns>True if the installed library supports this implementation option.</returns>
    public static bool SupportsImplementation(ScpTdeaProtocol protocol, byte implementation) =>
        NativeScpTdea.SupportsImplementation(protocol, implementation);

    /// <summary>Derives the card challenge for an SCP02 implementation that uses pseudorandom challenges.</summary>
    /// <param name="commandMacKey">The 16-byte command MAC key for the challenge.</param>
    /// <param name="applicationAid">The selected security domain's 5–16 byte AID.</param>
    /// <param name="output">The destination for the six-byte challenge.</param>
    /// <exception cref="ScpTdeaException">The native library rejected the buffers or could not derive the challenge.</exception>
    /// <exception cref="NotSupportedException">The native library does not enable SCP02.</exception>
    public static void DeriveScp02CardChallenge(ReadOnlySpan<byte> commandMacKey,
        ReadOnlySpan<byte> applicationAid, Span<byte> output) =>
        NativeScpTdea.DeriveScp02CardChallenge(commandMacKey, applicationAid, output);

    /// <summary>Starts a host session and verifies the received card cryptogram.</summary>
    /// <param name="configuration">The static keys and implementation option.</param>
    /// <param name="challenges">The exchange values for the selected protocol.</param>
    /// <param name="cardCryptogram">The received eight-byte card cryptogram.</param>
    /// <returns>The host session ready to build EXTERNAL AUTHENTICATE.</returns>
    public static ScpTdeaSession BeginHost(ScpTdeaConfiguration configuration,
        ScpTdeaChallenges challenges, ReadOnlySpan<byte> cardCryptogram)
    {
        var storage = NativeScpTdea.Initialize(configuration, challenges, card: false);
        try
        {
            NativeScpTdea.VerifyCard(storage, cardCryptogram);
            return new ScpTdeaSession(storage);
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    /// <summary>Starts a card session and writes the INITIALIZE UPDATE cryptogram.</summary>
    /// <param name="configuration">The static keys and implementation option.</param>
    /// <param name="challenges">The exchange values for the selected protocol.</param>
    /// <param name="cardCryptogram">The destination for the eight-byte card cryptogram.</param>
    /// <returns>The card session awaiting EXTERNAL AUTHENTICATE.</returns>
    public static ScpTdeaSession BeginCard(ScpTdeaConfiguration configuration,
        ScpTdeaChallenges challenges, Span<byte> cardCryptogram)
    {
        var storage = NativeScpTdea.Initialize(configuration, challenges, card: true);
        try
        {
            NativeScpTdea.ReadCardProof(storage, cardCryptogram);
            return new ScpTdeaSession(storage);
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    /// <summary>Starts an implicit SCP02 host session ready for protected commands.</summary>
    /// <param name="configuration">SCP02 keys and an implicit-mode implementation option.</param>
    /// <param name="sequenceCounter">The card's two-byte sequence counter in wire order.</param>
    /// <param name="applicationAid">The implicitly selected security domain's AID.</param>
    /// <returns>The active host session.</returns>
    public static ScpTdeaSession BeginImplicitHost(ScpTdeaConfiguration configuration,
        ReadOnlySpan<byte> sequenceCounter, ReadOnlySpan<byte> applicationAid) =>
        BeginImplicit(configuration, sequenceCounter, applicationAid, card: false);

    /// <summary>Starts an implicit SCP02 card session ready to verify protected commands.</summary>
    /// <param name="configuration">SCP02 keys and an implicit-mode implementation option.</param>
    /// <param name="sequenceCounter">The card's two-byte sequence counter in wire order.</param>
    /// <param name="applicationAid">The implicitly selected security domain's AID.</param>
    /// <returns>The active card session.</returns>
    public static ScpTdeaSession BeginImplicitCard(ScpTdeaConfiguration configuration,
        ReadOnlySpan<byte> sequenceCounter, ReadOnlySpan<byte> applicationAid) =>
        BeginImplicit(configuration, sequenceCounter, applicationAid, card: true);

    private static ScpTdeaSession BeginImplicit(ScpTdeaConfiguration configuration,
        ReadOnlySpan<byte> sequenceCounter, ReadOnlySpan<byte> applicationAid, bool card) =>
        new(NativeScpTdea.Initialize(configuration,
            ScpTdeaChallenges.ForScp02Implicit(sequenceCounter, applicationAid), card));

    /// <summary>Builds EXTERNAL AUTHENTICATE with the host cryptogram and command MAC.</summary>
    /// <param name="cla">The secure messaging class byte for the target channel.</param>
    /// <param name="securityLevel">The requested GlobalPlatform security-level byte.</param>
    /// <param name="output">The destination for the 16-byte data field.</param>
    /// <returns>The command header and its borrowed output data.</returns>
    public ScpTdeaCommand BuildExternalAuthenticate(byte cla, byte securityLevel, Span<byte> output)
    {
        lock (gate)
        {
            var header = NativeScpTdea.BuildExternalAuthenticate(Storage(), cla, securityLevel, output);
            return new ScpTdeaCommand(header, output[..16]);
        }
    }

    /// <summary>Authenticates EXTERNAL AUTHENTICATE and activates the card session.</summary>
    /// <param name="command">The returned header and complete authenticated data field.</param>
    public void AcceptExternalAuthenticate(ScpTdeaCommand command)
    {
        lock (gate)
            NativeScpTdea.AcceptExternalAuthenticate(Storage(), command);
    }

    /// <summary>Activates the host session after the card confirms EXTERNAL AUTHENTICATE.</summary>
    /// <param name="statusWord">The received status word.</param>
    public void FinishExternalAuthenticate(ushort statusWord)
    {
        lock (gate)
            NativeScpTdea.FinishExternalAuthenticate(Storage(), statusWord);
    }

    /// <summary>Writes a protected short APDU through its data field.</summary>
    /// <param name="command">The clear command.</param>
    /// <param name="output">The destination for the encoded protected APDU.</param>
    /// <returns>The number of bytes written.</returns>
    public int ProtectCommand(ScpTdeaCommand command, Span<byte> output)
    {
        lock (gate)
            return NativeScpTdea.ProtectCommand(Storage(), command, output);
    }

    /// <summary>Authenticates and decrypts a protected short command APDU.</summary>
    /// <param name="apdu">The received APDU through its protected data field.</param>
    /// <param name="plaintext">The destination for the unprotected command data.</param>
    /// <returns>The decoded header and its borrowed plaintext.</returns>
    public ScpTdeaCommand UnprotectCommand(ReadOnlySpan<byte> apdu, Span<byte> plaintext)
    {
        lock (gate)
        {
            var header = NativeScpTdea.UnprotectCommand(Storage(), apdu, plaintext, out int written);
            return new ScpTdeaCommand(header, plaintext[..written]);
        }
    }

    /// <summary>Writes an SCP02 card response including status word and any response MAC.</summary>
    /// <param name="command">The decoded command that produced this response.</param>
    /// <param name="statusWord">The response status word.</param>
    /// <param name="response">The clear response data.</param>
    /// <param name="output">The destination for the encoded response.</param>
    /// <returns>The number of bytes written.</returns>
    public int ProtectResponse(ScpTdeaCommand command, ushort statusWord,
        ReadOnlySpan<byte> response, Span<byte> output)
    {
        lock (gate)
            return NativeScpTdea.ProtectResponse(Storage(), command, statusWord, response, output);
    }

    /// <summary>Verifies the received SCP02 response and extracts its data and status word.</summary>
    /// <param name="command">The original unprotected command.</param>
    /// <param name="response">The received response, including its status word.</param>
    /// <param name="plaintext">The destination for the response data.</param>
    /// <param name="statusWord">The authenticated status word on success.</param>
    /// <returns>The number of response data bytes written.</returns>
    public int UnprotectResponse(ScpTdeaCommand command, ReadOnlySpan<byte> response,
        Span<byte> plaintext, out ushort statusWord)
    {
        lock (gate)
            return NativeScpTdea.UnprotectResponse(Storage(), command, response, plaintext, out statusWord);
    }

    /// <summary>Enables SCP02 response MACs after protecting or accepting BEGIN R-MAC.</summary>
    /// <param name="command">The unprotected BEGIN R-MAC command.</param>
    public void BeginResponseMac(ScpTdeaCommand command)
    {
        lock (gate)
            NativeScpTdea.BeginResponseMac(Storage(), command);
    }

    /// <summary>Writes the current SCP02 response MAC and applies END R-MAC on the card.</summary>
    /// <param name="command">The unprotected END R-MAC command. P2=1 keeps the response MAC active.</param>
    /// <param name="output">The destination for the eight-byte MAC.</param>
    public void EndResponseMac(ScpTdeaCommand command, Span<byte> output)
    {
        lock (gate)
            NativeScpTdea.EndResponseMac(Storage(), command, output);
    }

    /// <summary>Verifies the card's END R-MAC response and applies the transition on the host.</summary>
    /// <param name="command">The original END R-MAC command. P2=1 keeps R-MAC active. P2=3 closes it.</param>
    /// <param name="statusWord">The status word from the card. Success is 0x9000.</param>
    /// <param name="received">The eight-byte response MAC returned by the card.</param>
    /// <remarks>A rejected response wipes the session keys.</remarks>
    public void FinishResponseMac(ScpTdeaCommand command, ushort statusWord, ReadOnlySpan<byte> received)
    {
        lock (gate)
            NativeScpTdea.FinishResponseMac(Storage(), command, statusWord, received);
    }

    /// <summary>Wipes session keys and rejects further messages.</summary>
    public void Abort()
    {
        lock (gate)
            NativeScpTdea.Abort(Storage());
    }

    /// <summary>Wipes the session keys and scratch storage and releases the allocation.</summary>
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
