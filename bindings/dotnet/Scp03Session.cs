// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>An SCP03 operation failed in the native library.</summary>
/// <param name="operation">Description of the operation that failed.</param>
/// <param name="status">Native FFI result code.</param>
public sealed class Scp03Exception(string operation, int status)
    : InvalidOperationException($"{operation} returned tiny-crypto-c status {status}.")
{
    /// <summary>The native FFI result code for the failed operation.</summary>
    public int Status { get; } = status;
}

/// <summary>Provisioned SCP03 settings for starting host or card sessions.</summary>
/// <remarks>
/// This value borrows the key spans. Keep their bytes stable until session creation returns.
/// </remarks>
/// <param name="implementation">SCP03 implementation option byte for the target security domain.</param>
/// <param name="encryption">Provisioned static encryption key.</param>
/// <param name="mac">Provisioned static MAC key with the same length.</param>
public readonly ref struct Scp03Configuration(
    byte implementation, ReadOnlySpan<byte> encryption, ReadOnlySpan<byte> mac)
{
    /// <summary>The SCP03 implementation option byte for the security domain.</summary>
    public byte Implementation { get; } = implementation;
    /// <summary>The borrowed static encryption key.</summary>
    public ReadOnlySpan<byte> Encryption { get; } = encryption;
    /// <summary>The borrowed static MAC key.</summary>
    public ReadOnlySpan<byte> Mac { get; } = mac;
}

internal static unsafe partial class Scp03Native
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct Configuration
    {
        internal byte Implementation;
        internal NativeBytes StaticEncryption;
        internal NativeBytes StaticMac;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Challenges
    {
        internal NativeBytes Host;
        internal NativeBytes Card;
    }

    private static readonly Lazy<bool> LayoutsMatch = new(() =>
        NativeAbi.CheckLayout<Configuration>(7, nameof(Configuration.Implementation),
            nameof(Configuration.StaticEncryption), nameof(Configuration.StaticMac)) &&
        NativeAbi.CheckLayout<Challenges>(8, nameof(Challenges.Host),
            nameof(Challenges.Card)));

    internal static void CheckAbi()
    {
        NativeAbi.CheckAbi();
        if (!LayoutsMatch.Value)
            throw new PlatformNotSupportedException("Incompatible SCP03 request layout.");
    }

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_implementation_check(byte implementation);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_scp03_session_size(nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_scp03_session_alignment(nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_session_clear(NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_host_begin(
        NativeWorkspace* workspace, Configuration* configuration, Challenges* challenges,
        NativeBytes* cardCryptogram);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_card_begin(
        NativeWorkspace* workspace, Configuration* configuration, Challenges* challenges,
        NativeWorkspace* output, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_session_response_ne(NativeWorkspace* workspace,
        uint clearNe, uint* protectedNe);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_session_abort(NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_session_begin_rmac(NativeWorkspace* workspace,
        byte responseSecurity);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_session_end_rmac(NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_host_external_command(
        NativeWorkspace* workspace, byte cla, byte level, NativeWorkspace* output, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_card_external_accept(
        NativeWorkspace* workspace, byte cla, byte ins, byte p1, byte p2, byte* data, nuint length);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_host_external_finish(
        NativeWorkspace* workspace, ushort statusWord);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_message_capacity(
        NativeWorkspace* workspace, SecureMessageOperation operation, ushort statusWord,
        nuint inputLength, nuint* required);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_command_protect(
        NativeWorkspace* workspace, byte* cla, byte ins, byte p1, byte p2,
        byte* input, nuint length, byte* output, nuint capacity, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_response_protect(
        NativeWorkspace* workspace, ushort statusWord, byte* input, nuint length,
        byte* output, nuint capacity, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_command_unprotect(
        NativeWorkspace* workspace, byte* cla, byte ins, byte p1, byte p2,
        byte* input, nuint length, byte* output, nuint capacity, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_response_unprotect(
        NativeWorkspace* workspace, ushort statusWord, byte* input, nuint length,
        byte* output, nuint capacity, nuint* written);
}

/// <summary>Owns the native state of one SCP03 host or card session.</summary>
/// <remarks>
/// Use the full native tiny-crypto-c FFI profile for the process architecture. Complete
/// EXTERNAL AUTHENTICATE before processing commands and responses in order. Dispose
/// the session after the last exchange.
/// </remarks>
public sealed unsafe class Scp03Session : IDisposable
{
    private readonly SecureChannelSession state;

    /// <summary>Determine whether the loaded native library supports the supplied AES key length.</summary>
    /// <param name="keyLength">AES key length in bytes. The supported lengths are 16, 24 and 32.</param>
    /// <returns>True when the native library supports this key length.</returns>
    /// <exception cref="PlatformNotSupportedException">The loaded native library has an incompatible ABI or structure layout.</exception>
    public static bool SupportsKeyLength(int keyLength)
    {
        Scp03Native.CheckAbi();
        return keyLength > 0 && Scp03Native.TC_FFI_scp03_session_size((nuint)keyLength) != 0;
    }

    /// <summary>Check the card's implementation byte against the enabled SCP03 modes.</summary>
    /// <param name="implementation">Card’s implementation option byte.</param>
    /// <returns>True if the installed library supports this implementation option.</returns>
    public static bool SupportsImplementation(byte implementation)
    {
        Scp03Native.CheckAbi();
        return Scp03Native.TC_FFI_scp03_implementation_check(implementation) == FfiStatus.Ok;
    }

    private Scp03Session(nuint keyLength)
    {
        nuint size = Scp03Native.TC_FFI_scp03_session_size(keyLength);
        nuint alignment = Scp03Native.TC_FFI_scp03_session_alignment(keyLength);
        if (size == 0 || alignment == 0)
            throw new Scp03Exception("SCP03 session initialization", FfiStatus.Unsupported);
        var storage = NativeWorkspaceStorage.CreateSession(size, alignment,
            Scp03Native.TC_FFI_scp03_session_clear, static status =>
            {
                if (status != FfiStatus.Ok)
                    throw new Scp03Exception("SCP03 session initialization", status);
            });
        state = new(storage, typeof(Scp03Session).FullName, "SCP03",
            static (operation, status, _) => new Scp03Exception(operation, status));
    }

    internal static void CheckInputs(ReadOnlySpan<byte> encryption, ReadOnlySpan<byte> mac,
        ReadOnlySpan<byte> hostChallenge, ReadOnlySpan<byte> cardChallenge)
    {
        Scp03Native.CheckAbi();
        if (encryption.Length != mac.Length)
            throw new ArgumentException("The encryption and MAC keys must have the same width.");
        if (hostChallenge.Length != cardChallenge.Length || hostChallenge.Length is not (8 or 16))
            throw new ArgumentException("Both challenges must have the same width, 8 or 16 bytes.");
    }

    /// <summary>Verify the card cryptogram returned by INITIALIZE UPDATE.</summary>
    /// <param name="options">Provisioned settings and static keys borrowed for this call.</param>
    /// <param name="hostChallenge">The original host challenge, 8 or 16 bytes.</param>
    /// <param name="cardChallenge">The received card challenge, with the same length as the host challenge.</param>
    /// <param name="cardCryptogram">The received card cryptogram.</param>
    /// <returns>A host session ready to write EXTERNAL AUTHENTICATE. Dispose it when finished.</returns>
    /// <exception cref="ArgumentException">The static key widths or challenge widths do not match, or the challenge width is invalid.</exception>
    /// <exception cref="Scp03Exception">The key width is unavailable or the card cryptogram or configuration is rejected.</exception>
    public static Scp03Session BeginHost(Scp03Configuration options, ReadOnlySpan<byte> hostChallenge,
        ReadOnlySpan<byte> cardChallenge,
        ReadOnlySpan<byte> cardCryptogram)
    {
        ReadOnlySpan<byte> encryption = options.Encryption;
        ReadOnlySpan<byte> mac = options.Mac;
        CheckInputs(encryption, mac, hostChallenge, cardChallenge);
        var session = new Scp03Session((nuint)encryption.Length);
        try
        {
            NativeWorkspace workspace = session.state.GetWorkspace();
            fixed (byte* enc = encryption, auth = mac, host = hostChallenge, card = cardChallenge,
                         peer = cardCryptogram)
            {
                Scp03Native.Configuration configuration = new()
                {
                    Implementation = options.Implementation,
                    StaticEncryption = new(enc, encryption.Length),
                    StaticMac = new(auth, mac.Length),
                };
                Scp03Native.Challenges challenges = new()
                {
                    Host = new(host, hostChallenge.Length),
                    Card = new(card, cardChallenge.Length),
                };
                NativeBytes cryptogram = new(peer, cardCryptogram.Length);
                session.state.Check(Scp03Native.TC_FFI_scp03_host_begin(
                    &workspace, &configuration, &challenges, &cryptogram), "SCP03 host begin");
            }
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>Start the card session and write its INITIALIZE UPDATE cryptogram.</summary>
    /// <param name="options">Provisioned settings and static keys borrowed for this call.</param>
    /// <param name="hostChallenge">The received host challenge, 8 or 16 bytes.</param>
    /// <param name="cardChallenge">The card challenge, with the same length as the host challenge.</param>
    /// <param name="output">Destination for the card cryptogram, disjoint from the input spans.</param>
    /// <param name="written">Number of cryptogram bytes written.</param>
    /// <returns>A provisional card session awaiting EXTERNAL AUTHENTICATE. Dispose it when finished.</returns>
    /// <exception cref="ArgumentException">The static key widths or challenge widths do not match, or the challenge width is invalid.</exception>
    /// <exception cref="Scp03Exception">The configuration is unavailable, the output capacity is insufficient, or initialization fails.</exception>
    public static Scp03Session BeginCard(Scp03Configuration options, ReadOnlySpan<byte> hostChallenge,
        ReadOnlySpan<byte> cardChallenge,
        Span<byte> output, out int written)
    {
        ReadOnlySpan<byte> encryption = options.Encryption;
        ReadOnlySpan<byte> mac = options.Mac;
        CheckInputs(encryption, mac, hostChallenge, cardChallenge);
        var session = new Scp03Session((nuint)encryption.Length);
        try
        {
            NativeWorkspace workspace = session.state.GetWorkspace();
            nuint count;
            fixed (byte* enc = encryption, auth = mac, host = hostChallenge, card = cardChallenge,
                         result = output)
            {
                Scp03Native.Configuration configuration = new()
                {
                    Implementation = options.Implementation,
                    StaticEncryption = new(enc, encryption.Length),
                    StaticMac = new(auth, mac.Length),
                };
                Scp03Native.Challenges challenges = new()
                {
                    Host = new(host, hostChallenge.Length),
                    Card = new(card, cardChallenge.Length),
                };
                NativeWorkspace cryptogram = new() { Data = result, Capacity = (nuint)output.Length };
                session.state.Check(Scp03Native.TC_FFI_scp03_card_begin(
                    &workspace, &configuration, &challenges, &cryptogram, &count), "SCP03 card begin");
            }
            written = checked((int)count);
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>Change local SCP03 response protection between exchanges.</summary>
    /// <remarks>
    /// The application exchanges the corresponding BEGIN R-MAC SESSION command with the peer.
    /// </remarks>
    /// <param name="responseSecurity">Response MAC (0x10) or response encryption with MAC (0x30).</param>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The security level or session state is invalid.</exception>
    public void BeginRmac(byte responseSecurity)
    {
        lock (state)
        {
            var workspace = state.GetWorkspace();
            state.Check(Scp03Native.TC_FFI_scp03_session_begin_rmac(&workspace, responseSecurity),
                "SCP03 begin R-MAC");
        }
    }

    /// <summary>Restore local response protection to the security level set at authentication.</summary>
    /// <remarks>
    /// The application exchanges the corresponding END R-MAC SESSION command with the peer.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The session cannot change response protection in its current state.</exception>
    public void EndRmac() =>
        state.Control(Scp03Native.TC_FFI_scp03_session_end_rmac, "SCP03 end R-MAC");

    /// <summary>Wipe the session keys and invalidate the session.</summary>
    /// <remarks>
    /// Dispose the session to release its native allocation.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The native operation failed.</exception>
    public void Abort() => state.Control(Scp03Native.TC_FFI_scp03_session_abort, "SCP03 abort");

    /// <summary>After protecting a command, get the short APDU response limit including protection.
    /// Check the clear limit separately after verifying the response.</summary>
    /// <param name="clearNe">Maximum clear response data requested in bytes.</param>
    /// <returns>Short APDU response limit after adding protection.</returns>
    public int ResponseNe(int clearNe) => state.ResponseNe(clearNe, Scp03Native.TC_FFI_scp03_session_response_ne);

    /// <summary>Wipe the native session buffer and release its storage.</summary>
    /// <remarks>
    /// Subsequent operations on the session throw <see cref="ObjectDisposedException"/>.
    /// </remarks>
    public void Dispose() => state.Dispose();

    /// <summary>Write the EXTERNAL AUTHENTICATE body on the host.</summary>
    /// <remarks>
    /// Send the body with the supplied CLA, instruction 0x82, the security level as P1, and zero P2. Call <see cref="FinishExternalAuthentication"/> after the reply.
    /// </remarks>
    /// <param name="cla">Class byte to send in the command header.</param>
    /// <param name="securityLevel">Requested GlobalPlatform secure messaging level.</param>
    /// <param name="output">Destination for the authentication command body.</param>
    /// <returns>Number of command body bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The header, security level, capacity or session state is invalid.</exception>
    public int WriteExternalAuthentication(byte cla, byte securityLevel, Span<byte> output)
    {
        lock (state)
        {
            var workspace = state.GetWorkspace();
            nuint written;
            fixed (byte* result = output)
            {
                NativeWorkspace body = new() { Data = result, Capacity = (nuint)output.Length };
                state.Check(Scp03Native.TC_FFI_scp03_host_external_command(
                    &workspace, cla, securityLevel, &body, &written), "SCP03 EXTERNAL AUTHENTICATE command");
            }
            return checked((int)written);
        }
    }

    /// <summary>Verify the host EXTERNAL AUTHENTICATE command and activate the card session.</summary>
    /// <param name="header">Received EXTERNAL AUTHENTICATE header.</param>
    /// <param name="body">Received EXTERNAL AUTHENTICATE command body.</param>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The command is rejected or the card is in the wrong state.</exception>
    public void AcceptExternalAuthentication(ApduCommandHeader header, ReadOnlySpan<byte> body)
    {
        lock (state)
        {
            var workspace = state.GetWorkspace();
            fixed (byte* data = body)
                state.Check(Scp03Native.TC_FFI_scp03_card_external_accept(&workspace, header.Cla, header.Ins,
                    header.P1, header.P2, data, (nuint)body.Length), "SCP03 EXTERNAL AUTHENTICATE verification");
        }
    }

    /// <summary>Activate the host session after a successful EXTERNAL AUTHENTICATE reply.</summary>
    /// <param name="statusWord">Status word from the empty response. Success requires 0x9000.</param>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The status word indicates failure or the host is in the wrong state.</exception>
    public void FinishExternalAuthentication(ushort statusWord)
    {
        lock (state)
        {
            var workspace = state.GetWorkspace();
            state.Check(Scp03Native.TC_FFI_scp03_host_external_finish(&workspace, statusWord),
                "SCP03 EXTERNAL AUTHENTICATE response");
        }
    }

    /// <summary>Measure the output capacity for an operation in the current session state.</summary>
    /// <remarks>
    /// Unprotect operations may require room for padding that the native library removes before returning.
    /// </remarks>
    /// <param name="operation">The intended command or response operation.</param>
    /// <param name="inputLength">Number of bytes in the input body.</param>
    /// <param name="statusWord">Response status word for a response operation. Ignored for commands.</param>
    /// <returns>Required output capacity in bytes.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The native operation failed.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The input length is negative.</exception>
    public int MessageCapacity(SecureMessageOperation operation, int inputLength, ushort statusWord = 0) =>
        state.MessageCapacity(operation, inputLength, statusWord, Scp03Native.TC_FFI_scp03_message_capacity);

    /// <summary>Protect a command body on the host.</summary>
    /// <remarks>
    /// Process the response before protecting the next command.
    /// </remarks>
    /// <param name="header">Clear command header. CLA is updated on success.</param>
    /// <param name="input">Clear command body, excluding Le.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep it disjoint from the input.</param>
    /// <returns>Number of protected bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The native operation failed.</exception>
    public int ProtectCommand(ref ApduCommandHeader header, ReadOnlySpan<byte> input,
        Span<byte> output) => state.ProcessCommand(ref header, input, output,
            Scp03Native.TC_FFI_scp03_command_protect, "SCP03 command protection");

    /// <summary>Authenticate and unwrap a received command body on the card.</summary>
    /// <remarks>
    /// Dispatch only after this call succeeds. Failed authentication can wipe the output buffer.
    /// </remarks>
    /// <param name="header">Received command header. CLA is updated on success.</param>
    /// <param name="input">Received command body, excluding Le.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep it disjoint from the input.</param>
    /// <returns>Number of authenticated clear bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The native operation failed.</exception>
    public int UnprotectCommand(ref ApduCommandHeader header, ReadOnlySpan<byte> input,
        Span<byte> output) => state.ProcessCommand(ref header, input, output,
            Scp03Native.TC_FFI_scp03_command_unprotect, "SCP03 command verification");

    /// <summary>Protect the response body on the card after authenticating a command.</summary>
    /// <param name="statusWord">Status word to send separately from the protected body.</param>
    /// <param name="input">Clear response body, excluding the status word.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep it disjoint from the input.</param>
    /// <returns>Number of protected bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The native operation failed.</exception>
    public int ProtectResponse(ushort statusWord, ReadOnlySpan<byte> input, Span<byte> output) =>
        state.ProcessResponse(statusWord, input, output, Scp03Native.TC_FFI_scp03_response_protect,
            "SCP03 response protection");

    /// <summary>Authenticate and unwrap the response body on the host.</summary>
    /// <remarks>
    /// Failed authentication can wipe the output buffer.
    /// </remarks>
    /// <param name="statusWord">Status word received separately from the protected body.</param>
    /// <param name="input">Received response body, excluding the status word.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep it disjoint from the input.</param>
    /// <returns>Number of authenticated clear bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp03Exception">The native operation failed.</exception>
    public int UnprotectResponse(ushort statusWord, ReadOnlySpan<byte> input, Span<byte> output) =>
        state.ProcessResponse(statusWord, input, output, Scp03Native.TC_FFI_scp03_response_unprotect,
            "SCP03 response verification");
}
