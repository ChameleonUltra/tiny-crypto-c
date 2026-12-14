// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

internal static unsafe partial class Scp03Native
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_scp03_keys_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_keys_clear(NativeWorkspace* storage);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_derive_keys(
        NativeWorkspace* storage, Configuration* configuration, Challenges* challenges);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_derive_card_challenge(
        NativeBytes encryption, NativeBytes counter, NativeBytes aid, NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_cryptogram(
        NativeWorkspace* storage, ScpProof sender, NativeWorkspace output);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_verify_cryptogram(
        NativeWorkspace* storage, ScpProof sender, NativeBytes proof);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_command_mac(
        NativeWorkspace* storage, NativeBytes chain, NativeBytes header, NativeBytes data,
        NativeWorkspace tag, NativeWorkspace next);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_response_mac(
        NativeWorkspace* storage, NativeBytes chain, NativeBytes data, ushort statusWord, NativeWorkspace tag);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_encrypt(
        NativeWorkspace* storage, ScpProof sender, uint counter, NativeBytes input,
        NativeWorkspace data, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp03_decrypt(
        NativeWorkspace* storage, ScpProof sender, uint counter, NativeWorkspace data, nuint* written);
}

/// <summary>Owns the keys for independent checks of one SCP03 exchange.</summary>
/// <remarks>For live exchanges use Scp03Session to track counters, authenticate messages
/// and enforce protocol order. These low-level operations leave that work to the caller.</remarks>
public sealed unsafe class Scp03Keys : IDisposable
{
    private readonly SecureChannelSession state;
    private readonly int width;

    private Scp03Keys(int width)
    {
        this.width = width;
        var size = Scp03Native.TC_FFI_scp03_keys_size();
        if (size == 0)
            throw new Scp03Exception("SCP03 keys", FfiStatus.Unsupported);
        var storage = NativeWorkspaceStorage.CreateSession(size, 1, Scp03Native.TC_FFI_scp03_keys_clear,
            static status =>
            {
                if (status != FfiStatus.Ok)
                    throw new Scp03Exception("Initialize SCP03 keys", status);
            });
        state = new(storage, typeof(Scp03Keys).FullName, "SCP03",
            static (operation, status, _) => new Scp03Exception(operation, status));
    }

    private static NativeWorkspace Buffer(byte* data, int length) =>
        new() { Data = data, Capacity = (nuint)length };

    /// <summary>Derives the keys and retains the challenges for proof checks. Dispose after use.</summary>
    /// <param name="options">SCP03 configuration and static keys for this exchange.</param>
    /// <param name="hostChallenge">Host challenge sent for this exchange.</param>
    /// <param name="cardChallenge">Card challenge returned in the same exchange.</param>
    /// <returns>Disposable session keys bound to the supplied challenges.</returns>
    public static Scp03Keys Derive(Scp03Configuration options, ReadOnlySpan<byte> hostChallenge,
        ReadOnlySpan<byte> cardChallenge)
    {
        Scp03Session.CheckInputs(options.Encryption, options.Mac, hostChallenge, cardChallenge);
        var keys = new Scp03Keys(hostChallenge.Length);
        try
        {
            var storage = keys.state.GetWorkspace();
            fixed (byte* enc = options.Encryption, mac = options.Mac, host = hostChallenge, card = cardChallenge)
            {
                Scp03Native.Configuration configuration = new()
                {
                    Implementation = options.Implementation,
                    StaticEncryption = new(enc, options.Encryption.Length),
                    StaticMac = new(mac, options.Mac.Length),
                };
                Scp03Native.Challenges challenges = new()
                {
                    Host = new(host, hostChallenge.Length),
                    Card = new(card, cardChallenge.Length),
                };
                keys.state.Check(Scp03Native.TC_FFI_scp03_derive_keys(&storage, &configuration, &challenges),
                    "Derive SCP03 keys");
            }
            return keys;
        }
        catch
        {
            keys.Dispose();
            throw;
        }
    }

    /// <summary>Derives an 8 or 16 byte card challenge from the static encryption key,
    /// three-byte sequence counter and selected Security Domain AID.</summary>
    /// <param name="encryption">Static SCP03 encryption key.</param>
    /// <param name="counter">Three-byte sequence counter from the card.</param>
    /// <param name="aid">AID of the selected Security Domain.</param>
    /// <param name="length">Requested challenge length, 8 or 16 bytes.</param>
    /// <returns>Derived card challenge in a new array.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The challenge length must be 8 or 16 bytes.</exception>
    /// <exception cref="Scp03Exception">The card challenge could not be derived.</exception>
    public static byte[] DeriveCardChallenge(ReadOnlySpan<byte> encryption, ReadOnlySpan<byte> counter,
        ReadOnlySpan<byte> aid, int length)
    {
        Scp03Native.CheckAbi();
        if (length is not (8 or 16))
            throw new ArgumentOutOfRangeException(nameof(length));
        byte[] result = new byte[length];
        fixed (byte* key = encryption, sequence = counter, application = aid, output = result)
        {
            int status = Scp03Native.TC_FFI_scp03_derive_card_challenge(
                new(key, encryption.Length), new(sequence, counter.Length), new(application, aid.Length),
                Buffer(output, length));
            if (status != FfiStatus.Ok)
                throw new Scp03Exception("Derive SCP03 card challenge", status);
        }
        return result;
    }

    /// <summary>Generates the sender's authentication proof from the retained challenges.</summary>
    /// <param name="sender">Host or card whose cryptogram is being computed or checked.</param>
    /// <returns>Authentication cryptogram for the selected party.</returns>
    public byte[] Cryptogram(ScpProof sender)
    {
        lock (state)
        {
            var storage = state.GetWorkspace();
            byte[] result = new byte[width];
            fixed (byte* output = result)
                state.Check(Scp03Native.TC_FFI_scp03_cryptogram(&storage, sender, Buffer(output, width)),
                    "Generate SCP03 cryptogram");
            return result;
        }
    }

    /// <summary>Checks the sender's proof. A mismatch raises Scp03Exception.</summary>
    /// <param name="sender">Host or card whose cryptogram is being computed or checked.</param>
    /// <param name="proof">Cryptogram received from the indicated sender.</param>
    /// <exception cref="Scp03Exception">The cryptogram does not match the session challenges.</exception>
    public void Verify(ScpProof sender, ReadOnlySpan<byte> proof)
    {
        lock (state)
        {
            var storage = state.GetWorkspace();
            fixed (byte* input = proof)
                state.Check(Scp03Native.TC_FFI_scp03_verify_cryptogram(&storage, sender, new(input, proof.Length)),
                    "Verify SCP03 cryptogram");
        }
    }

    /// <summary>Computes the command tag and next 16-byte chain. Include the encrypted
    /// body when command encryption is active. Supply an all-zero chain for EXTERNAL AUTHENTICATE.</summary>
    /// <param name="chain">Previous 16-byte chaining value. Use zeros for EXTERNAL AUTHENTICATE.</param>
    /// <param name="header">Command header as required by SCP03.</param>
    /// <param name="data">Command body after any encryption, excluding the MAC.</param>
    /// <returns>Transmitted tag and the full chaining value to retain for the next operation.</returns>
    public (byte[] Tag, byte[] NextChain) CommandMac(ReadOnlySpan<byte> chain, ApduCommandHeader header,
        ReadOnlySpan<byte> data)
    {
        lock (state)
        {
            var storage = state.GetWorkspace();
            ReadOnlySpan<byte> fields = [header.Cla, header.Ins, header.P1, header.P2];
            byte[] tag = new byte[width];
            byte[] next = new byte[NativeConstants.Scp03BlockBytes];
            fixed (byte* previous = chain, command = fields, body = data, output = tag, following = next)
                state.Check(Scp03Native.TC_FFI_scp03_command_mac(&storage, new(previous, chain.Length),
                    new(command, fields.Length), new(body, data.Length), Buffer(output, width),
                    Buffer(following, next.Length)), "Compute SCP03 command MAC");
            return (tag, next);
        }
    }

    /// <summary>Computes the response tag from the corresponding command's next chain,
    /// the response body before its tag and the two-byte status word.</summary>
    /// <param name="chain">NextChain from the corresponding command.</param>
    /// <param name="data">Response body before the tag.</param>
    /// <param name="statusWord">Response status with SW1 in the high byte.</param>
    /// <returns>Response authentication tag for this command chain.</returns>
    public byte[] ResponseMac(ReadOnlySpan<byte> chain, ReadOnlySpan<byte> data, ushort statusWord)
    {
        lock (state)
        {
            var storage = state.GetWorkspace();
            byte[] tag = new byte[width];
            fixed (byte* previous = chain, body = data, output = tag)
                state.Check(Scp03Native.TC_FFI_scp03_response_mac(&storage, new(previous, chain.Length),
                    new(body, data.Length), statusWord, Buffer(output, width)), "Compute SCP03 response MAC");
            return tag;
        }
    }

    /// <summary>Encrypts a host command or card response with a nonzero command counter.
    /// The result contains just the ciphertext. Compute the MAC separately.</summary>
    /// <param name="sender">Host for a command or card for a response.</param>
    /// <param name="counter">Nonzero command counter for this exchange.</param>
    /// <param name="plaintext">Clear message body without padding.</param>
    /// <returns>Ciphertext only. Authenticate it separately.</returns>
    public byte[] Encrypt(ScpProof sender, uint counter, ReadOnlySpan<byte> plaintext)
    {
        lock (state)
        {
            var storage = state.GetWorkspace();
            const int block = NativeConstants.Scp03BlockBytes;
            byte[] result = new byte[checked((plaintext.Length / block + 1) * block)];
            nuint written;
            fixed (byte* input = plaintext, output = result)
                state.Check(Scp03Native.TC_FFI_scp03_encrypt(&storage, sender, counter,
                    new(input, plaintext.Length), Buffer(output, result.Length), &written), "Encrypt SCP03 body");
            return written == (nuint)result.Length ? result : result[..checked((int)written)];
        }
    }

    /// <summary>Decrypts authenticated ciphertext in place and returns the plaintext length.
    /// Verify the MAC first. Discard the buffer on failure.</summary>
    /// <param name="sender">Host for a command or card for a response.</param>
    /// <param name="counter">Nonzero command counter for this exchange.</param>
    /// <param name="ciphertext">
    /// Previously authenticated ciphertext. The plaintext replaces it in place.
    /// </param>
    /// <returns>Valid plaintext length in bytes after unpadding.</returns>
    public int DecryptInPlace(ScpProof sender, uint counter, Span<byte> ciphertext)
    {
        lock (state)
        {
            var storage = state.GetWorkspace();
            nuint written;
            fixed (byte* data = ciphertext)
                state.Check(Scp03Native.TC_FFI_scp03_decrypt(&storage, sender, counter,
                    Buffer(data, ciphertext.Length), &written), "Decrypt SCP03 body");
            return checked((int)written);
        }
    }

    /// <summary>Wipes the derived keys and releases their storage.</summary>
    public void Dispose() => state.Dispose();
}
