// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

internal static unsafe partial class NativeScpTdea
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Configuration
    {
        internal ScpTdeaProtocol Protocol;
        internal uint Role;
        internal byte Implementation;
        internal NativeBytes Encryption, Mac, DataEncryption;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Challenges
    {
        internal NativeBytes Host, Card, SequenceCounter, ApplicationAid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Command
    {
        internal byte Cla, Ins, P1, P2;
        internal NativeBytes Data;

        internal readonly ApduCommandHeader Header => new(Cla, Ins, P1, P2);
    }

    private static readonly Lazy<bool> LayoutsMatch = new(() =>
        NativeAbi.CheckLayout<Configuration>(9, nameof(Configuration.Protocol),
            nameof(Configuration.Role), nameof(Configuration.Implementation),
            nameof(Configuration.Encryption), nameof(Configuration.Mac), nameof(Configuration.DataEncryption)) &&
        NativeAbi.CheckLayout<Challenges>(10, nameof(Challenges.Host), nameof(Challenges.Card),
            nameof(Challenges.SequenceCounter), nameof(Challenges.ApplicationAid)) &&
        NativeAbi.CheckLayout<Command>(11, nameof(Command.Cla), nameof(Command.Ins), nameof(Command.P1),
            nameof(Command.P2), nameof(Command.Data)));

    internal static bool Supports(ScpTdeaProtocol protocol)
    {
        NativeAbi.CheckAbi();
        return TC_FFI_scp_tdea_session_size(protocol) != 0;
    }

    internal static bool SupportsImplementation(ScpTdeaProtocol protocol, byte implementation)
    {
        NativeAbi.CheckAbi();
        return TC_FFI_scp_tdea_implementation_check(protocol, implementation) == FfiStatus.Ok;
    }

    private static NativeWorkspaceStorage Allocate(ScpTdeaProtocol protocol)
    {
        nuint size = TC_FFI_scp_tdea_session_size(protocol);
        nuint alignment = TC_FFI_scp_tdea_session_alignment(protocol);
        if (size == 0 || alignment == 0)
            throw new NotSupportedException($"The native library does not enable {protocol}.");
        return NativeWorkspaceStorage.CreateSession(size, alignment,
            TC_FFI_scp_tdea_session_clear, static status =>
            {
                if (status != FfiStatus.Ok)
                    throw new ScpTdeaException("Clear TDEA session storage", status);
            });
    }

    internal static void DeriveScp02CardChallenge(ReadOnlySpan<byte> commandMacKey,
        ReadOnlySpan<byte> applicationAid, Span<byte> output)
    {
        NativeAbi.CheckAbi();

        using var storage = Allocate(ScpTdeaProtocol.Scp02);
        var workspace = storage.View();
        fixed (byte* key = commandMacKey)
        fixed (byte* aid = applicationAid)
        fixed (byte* destination = output)
        {
            Complete(storage, TC_FFI_scp02_derive_card_challenge(&workspace,
                new NativeBytes(key, commandMacKey.Length), new NativeBytes(aid, applicationAid.Length),
                Buffer(destination, output.Length)), "Derive SCP02 card challenge");
        }
    }

    internal static NativeWorkspaceStorage Initialize(ScpTdeaConfiguration config,
        ScpTdeaChallenges challenges, bool card, bool keysOnly = false)
    {
        NativeAbi.CheckAbi();
        if (!LayoutsMatch.Value)
            throw new PlatformNotSupportedException("Incompatible SCP01/SCP02 record layout.");
        var storage = Allocate(config.Protocol);
        try
        {
            var workspace = storage.View();
            fixed (byte* encryption = config.Encryption)
            fixed (byte* mac = config.Mac)
            fixed (byte* dataEncryption = config.DataEncryption)
            fixed (byte* host = challenges.Host)
            fixed (byte* peer = challenges.Card)
            fixed (byte* sequenceCounter = challenges.SequenceCounter)
            fixed (byte* applicationAid = challenges.ApplicationAid)
            {
                var nativeConfig = new Configuration
                {
                    Protocol = config.Protocol,
                    Role = card ? 2u : 1u,
                    Implementation = config.Implementation,
                    Encryption = new NativeBytes(encryption, config.Encryption.Length),
                    Mac = new NativeBytes(mac, config.Mac.Length),
                    DataEncryption = new NativeBytes(dataEncryption, config.DataEncryption.Length),
                };
                var nativeChallenges = new Challenges
                {
                    Host = new NativeBytes(host, challenges.Host.Length),
                    Card = new NativeBytes(peer, challenges.Card.Length),
                    SequenceCounter = new NativeBytes(sequenceCounter, challenges.SequenceCounter.Length),
                    ApplicationAid = new NativeBytes(applicationAid, challenges.ApplicationAid.Length),
                };
                if (keysOnly)
                    Complete(storage, TC_FFI_scp_tdea_derive_keys(&workspace, &nativeConfig, &nativeChallenges),
                        "Derive TDEA session keys");
                else
                    Complete(storage, TC_FFI_scp_tdea_session_init(&workspace, &nativeConfig, &nativeChallenges),
                        "Initialize TDEA session");
            }
            return storage;
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    internal static void VerifyCard(NativeWorkspaceStorage storage, ReadOnlySpan<byte> cryptogram)
    {
        var workspace = storage.View();
        fixed (byte* input = cryptogram)
            Complete(storage, TC_FFI_scp_tdea_host_verify(&workspace,
                new NativeBytes(input, cryptogram.Length)), "Verify card cryptogram");
    }

    internal static void ReadCardProof(NativeWorkspaceStorage storage, Span<byte> cryptogram)
    {
        var workspace = storage.View();
        fixed (byte* output = cryptogram)
            Complete(storage, TC_FFI_scp_tdea_card_cryptogram(&workspace,
                Buffer(output, cryptogram.Length)), "Write card cryptogram");
    }

    internal static ApduCommandHeader BuildExternalAuthenticate(NativeWorkspaceStorage storage,
        byte cla, byte securityLevel, Span<byte> output)
    {
        var workspace = storage.View();
        Command command;
        fixed (byte* data = output)
            Complete(storage, TC_FFI_scp_tdea_host_external_command(&workspace, cla, securityLevel,
                Buffer(data, output.Length), &command), "Build EXTERNAL AUTHENTICATE");
        return command.Header;
    }

    internal static void AcceptExternalAuthenticate(NativeWorkspaceStorage storage, ScpTdeaCommand command)
    {
        var workspace = storage.View();
        fixed (byte* data = command.Data)
        {
            var nativeCommand = EncodeCommand(command, data);
            Complete(storage, TC_FFI_scp_tdea_card_external_accept(&workspace, &nativeCommand),
                "Accept EXTERNAL AUTHENTICATE");
        }
    }

    internal static void Proof(NativeWorkspaceStorage storage, ScpProof sender,
        ScpTdeaChallenges challenges, ReadOnlySpan<byte> received, Span<byte> output)
    {
        var workspace = storage.View();
        fixed (byte* host = challenges.Host)
        fixed (byte* card = challenges.Card)
        fixed (byte* counter = challenges.SequenceCounter)
        fixed (byte* aid = challenges.ApplicationAid)
        fixed (byte* proof = received)
        fixed (byte* destination = output)
        {
            var input = new Challenges
            {
                Host = new NativeBytes(host, challenges.Host.Length),
                Card = new NativeBytes(card, challenges.Card.Length),
                SequenceCounter = new NativeBytes(counter, challenges.SequenceCounter.Length),
                ApplicationAid = new NativeBytes(aid, challenges.ApplicationAid.Length),
            };
            if (output.IsEmpty)
                Complete(storage, TC_FFI_scp_tdea_verify_cryptogram(&workspace, sender, &input,
                    new NativeBytes(proof, received.Length)), "Verify TDEA cryptogram");
            else
                Complete(storage, TC_FFI_scp_tdea_cryptogram(&workspace, sender, &input,
                    Buffer(destination, output.Length)), "Generate TDEA cryptogram");
        }
    }

    internal static void Abort(NativeWorkspaceStorage storage)
    {
        var workspace = storage.View();
        Complete(storage, TC_FFI_scp_tdea_session_abort(&workspace), "Abort secure channel");
    }

    internal static void FinishExternalAuthenticate(NativeWorkspaceStorage storage, ushort statusWord)
    {
        var workspace = storage.View();
        Complete(storage, TC_FFI_scp_tdea_host_external_finish(&workspace, statusWord),
            "Confirm EXTERNAL AUTHENTICATE");
    }

    internal static int ProtectCommand(NativeWorkspaceStorage storage, ScpTdeaCommand command,
        Span<byte> output)
    {
        var workspace = storage.View();
        nuint written;
        fixed (byte* data = command.Data)
        fixed (byte* destination = output)
        {
            var nativeCommand = EncodeCommand(command, data);
            Complete(storage, TC_FFI_scp_tdea_command_protect(&workspace, &nativeCommand,
                Buffer(destination, output.Length), &written), "Protect command");
        }
        return checked((int)written);
    }

    internal static ApduCommandHeader UnprotectCommand(NativeWorkspaceStorage storage,
        ReadOnlySpan<byte> apdu, Span<byte> plaintext, out int written)
    {
        var workspace = storage.View();
        Command command;
        fixed (byte* input = apdu)
        fixed (byte* output = plaintext)
            Complete(storage, TC_FFI_scp_tdea_command_unprotect(&workspace,
                new NativeBytes(input, apdu.Length), Buffer(output, plaintext.Length), &command),
                "Unprotect command");
        written = checked((int)command.Data.Length);
        return command.Header;
    }

    internal static int ProtectResponse(NativeWorkspaceStorage storage, ScpTdeaCommand command,
        ushort statusWord, ReadOnlySpan<byte> response, Span<byte> output)
    {
        var workspace = storage.View();
        nuint written;
        fixed (byte* data = command.Data)
        fixed (byte* input = response)
        fixed (byte* destination = output)
        {
            var nativeCommand = EncodeCommand(command, data);
            Complete(storage, TC_FFI_scp02_response_protect(&workspace, &nativeCommand,
                new NativeBytes(input, response.Length), statusWord, Buffer(destination, output.Length),
                &written), "Protect SCP02 response");
        }
        return checked((int)written);
    }

    internal static int UnprotectResponse(NativeWorkspaceStorage storage, ScpTdeaCommand command,
        ReadOnlySpan<byte> response, Span<byte> plaintext, out ushort statusWord)
    {
        var workspace = storage.View();
        nuint written;
        ushort status;
        fixed (byte* data = command.Data)
        fixed (byte* input = response)
        fixed (byte* output = plaintext)
        {
            var nativeCommand = EncodeCommand(command, data);
            Complete(storage, TC_FFI_scp02_response_unprotect(&workspace, &nativeCommand,
                new NativeBytes(input, response.Length), Buffer(output, plaintext.Length),
                &written, &status), "Unprotect SCP02 response");
        }
        statusWord = status;
        return checked((int)written);
    }

    internal static void BeginResponseMac(NativeWorkspaceStorage storage, ScpTdeaCommand command)
    {
        var workspace = storage.View();
        fixed (byte* data = command.Data)
        {
            var nativeCommand = EncodeCommand(command, data);
            Complete(storage, TC_FFI_scp02_begin_rmac(&workspace, &nativeCommand), "Begin SCP02 R-MAC");
        }
    }

    internal static void EndResponseMac(NativeWorkspaceStorage storage, ScpTdeaCommand command,
        Span<byte> output)
    {
        var workspace = storage.View();
        fixed (byte* data = command.Data)
        fixed (byte* destination = output)
        {
            var nativeCommand = EncodeCommand(command, data);
            Complete(storage, TC_FFI_scp02_card_end_rmac(&workspace, &nativeCommand,
                Buffer(destination, output.Length)), "End SCP02 R-MAC");
        }
    }

    internal static void FinishResponseMac(NativeWorkspaceStorage storage, ScpTdeaCommand command,
        ushort statusWord, ReadOnlySpan<byte> received)
    {
        var workspace = storage.View();
        fixed (byte* data = command.Data)
        fixed (byte* mac = received)
        {
            var nativeCommand = EncodeCommand(command, data);
            Complete(storage, TC_FFI_scp02_host_end_rmac(&workspace, &nativeCommand,
                statusWord, new NativeBytes(mac, received.Length)), "Verify SCP02 END R-MAC");
        }
    }

    private static Command EncodeCommand(ScpTdeaCommand command, byte* data) =>
        new()
        {
            Cla = command.Header.Cla,
            Ins = command.Header.Ins,
            P1 = command.Header.P1,
            P2 = command.Header.P2,
            Data = new NativeBytes(data, command.Data.Length),
        };

    private static NativeWorkspace Buffer(byte* data, int size) =>
        new() { Data = data, Capacity = (nuint)size };

    private static void Complete(NativeWorkspaceStorage storage, int status, string operation)
    {
        GC.KeepAlive(storage);
        if (status != FfiStatus.Ok)
            throw new ScpTdeaException(operation, status);
    }

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_implementation_check(ScpTdeaProtocol protocol, byte implementation);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial nuint TC_FFI_scp_tdea_session_size(ScpTdeaProtocol protocol);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial nuint TC_FFI_scp_tdea_session_alignment(ScpTdeaProtocol protocol);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_session_abort(NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_session_clear(NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_derive_keys(
        NativeWorkspace* workspace, Configuration* configuration, Challenges* challenges);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_cryptogram(
        NativeWorkspace* workspace, ScpProof sender, Challenges* challenges, NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_verify_cryptogram(
        NativeWorkspace* workspace, ScpProof sender, Challenges* challenges, NativeBytes proof);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_session_init(
        NativeWorkspace* workspace, Configuration* configuration, Challenges* challenges);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_card_cryptogram(
        NativeWorkspace* workspace, NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_host_verify(
        NativeWorkspace* workspace, NativeBytes cryptogram);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_host_external_command(
        NativeWorkspace* workspace, byte cla, byte securityLevel, NativeWorkspace output, Command* command);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_host_external_finish(
        NativeWorkspace* workspace, ushort statusWord);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_card_external_accept(
        NativeWorkspace* workspace, Command* command);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_command_protect(
        NativeWorkspace* workspace, Command* command, NativeWorkspace output, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp_tdea_command_unprotect(
        NativeWorkspace* workspace, NativeBytes apdu, NativeWorkspace plaintext, Command* command);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp02_response_protect(
        NativeWorkspace* workspace, Command* command, NativeBytes data, ushort statusWord, NativeWorkspace output, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp02_response_unprotect(
        NativeWorkspace* workspace, Command* command, NativeBytes response, NativeWorkspace plaintext, nuint* written, ushort* statusWord);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp02_begin_rmac(NativeWorkspace* workspace, Command* command);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp02_card_end_rmac(
        NativeWorkspace* workspace, Command* command, NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp02_host_end_rmac(
        NativeWorkspace* workspace, Command* command, ushort statusWord, NativeBytes received);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_scp02_derive_card_challenge(
        NativeWorkspace* workspace, NativeBytes commandMacKey, NativeBytes applicationAid,
        NativeWorkspace output);
}
