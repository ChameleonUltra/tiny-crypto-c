// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>The elliptic curve used for SCP11 key agreement.</summary>
public enum Scp11Curve : uint
{
    /// <summary>NIST P-256.</summary>
    P256 = 256,
    /// <summary>NIST P-384.</summary>
    P384 = 384,
    /// <summary>NIST P-521.</summary>
    P521 = 521,
    /// <summary>brainpoolP256r1.</summary>
    BrainpoolP256 = 1256,
    /// <summary>brainpoolP384r1.</summary>
    BrainpoolP384 = 1384,
    /// <summary>brainpoolP512r1.</summary>
    BrainpoolP512 = 1512,
}

/// <summary>The SCP11 authentication variant.</summary>
public enum Scp11Variant : uint
{
    /// <summary>Mutual authentication with host and card static credentials.</summary>
    A = 0x11,
    /// <summary>Card authentication without a host static credential.</summary>
    B = 0x12,
    /// <summary>Mutual authentication using a static card key and card-side command authorization.</summary>
    C = 0x13,
}

/// <summary>The GlobalPlatform parameters written into an SCP11 authentication command.</summary>
/// <param name="Variant">The authentication variant.</param>
/// <param name="KeyVersion">The key version sent in APDU P1.</param>
/// <param name="KeyUsage">The negotiated protection byte. Use 0x34 for command and response MAC, or 0x3C for command and response encryption. SCP11c also accepts 0x1C for command-only encryption and 0x74 for command encryption with response MAC.</param>
/// <param name="KeyLength">AES key length in bytes. The supported lengths are 16, 24 and 32.</param>
public readonly record struct Scp11Parameters(Scp11Variant Variant, byte KeyVersion,
    byte KeyUsage, byte KeyLength);

/// <summary>Decide whether an authenticated SCP11 command may proceed.</summary>
/// <remarks>
/// The card session retains the delegate until disposal. Do not call into the session from this delegate. A rejection or exception aborts the session. An exception becomes the inner exception of the corresponding <see cref="Scp11Exception"/>.
/// </remarks>
/// <param name="header">The authenticated command header.</param>
/// <param name="authenticatedData">Authenticated clear command body, borrowed for the duration of the call.</param>
/// <returns>True to allow dispatch. False to reject and abort the session.</returns>
public delegate bool Scp11Authorize(ApduCommandHeader header, ReadOnlySpan<byte> authenticatedData);

/// <summary>An SCP11 operation failed in the native library.</summary>
/// <param name="operation">Description of the operation that failed.</param>
/// <param name="status">Native FFI result code.</param>
/// <param name="cause">An exception thrown by the authorization delegate, if present.</param>
public sealed class Scp11Exception(string operation, int status, Exception cause = null)
    : InvalidOperationException($"{operation} returned tiny-crypto-c status {status}.", cause)
{
    /// <summary>The native FFI result code for the failed operation.</summary>
    public int Status { get; } = status;
}

/// <summary>The local endpoint for key agreement and messaging.</summary>
public enum ScpRole : uint
{
    /// <summary>The host sends commands.</summary>
    Host = NativeConstants.ScpRoleHost,
    /// <summary>The card processes commands.</summary>
    Card = NativeConstants.ScpRoleCard,
}

internal static unsafe partial class Scp11Native
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct AuthCommandRequest
    {
        internal uint Curve;
        internal uint Variant;
        internal byte KeyVersion;
        internal byte KeyUsage;
        internal byte KeyLength;
        internal NativeBytes HostId;
        internal NativeBytes CaKlccId;
        internal NativeBytes EphemeralPublic;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Configuration
    {
        internal uint Curve;
        internal uint Mode;
        internal uint WorkUnits;
        internal byte KeyVersion;
        internal NativeBytes SinOrGroup;
        internal NativeBytes Sdin;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct HostRequest
    {
        internal ushort StatusWord;
        internal NativeBytes Command;
        internal NativeBytes Response;
        internal NativeBytes TrustedCard;
        internal NativeBytes StaticPrivate;
        internal NativeBytes EphemeralPrivate;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct CardRequest
    {
        internal NativeBytes Command;
        internal NativeBytes TrustedHost;
        internal NativeBytes StaticPrivate;
        internal NativeBytes EphemeralPrivate;
        internal NativeBytes CardPublic;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Policy
    {
        internal nint Authorize;
        internal nint Context;
    }

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_scp11_session_size(nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_scp11_session_alignment(nuint keyLength);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_session_clear(NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_derive_keys(
        uint curve, uint variant, uint role, NativeBytes staticPrivate, NativeBytes ephemeralPrivate,
        NativeBytes peerStatic, NativeBytes peerEphemeral, NativeBytes sharedInfo,
        NativeWorkspace output, uint* work);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_messaging_init(
        NativeWorkspace* session, uint curve, byte keyVersion, NativeBytes command,
        uint role, uint mode, NativeBytes material, NativeBytes receipt, Policy* policy);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_scp11_ec_workspace_size(uint curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_scp11_ec_workspace_alignment(uint curve);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_session_response_ne(NativeWorkspace* workspace,
        uint clearNe, uint* protectedNe);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_session_abort(NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_auth_command(
        AuthCommandRequest* request, NativeWorkspace* output, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_handshake_requirements(
        Configuration* configuration, NativeBytes* command, nuint* keyLength,
        nuint* scratchBytes, nuint* replyBytes);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_host_confirm(
        NativeWorkspace* session, NativeWorkspace* ec, Configuration* configuration,
        HostRequest* request, NativeWorkspace* scratch);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_card_reply(
        NativeWorkspace* session, NativeWorkspace* ec, Configuration* configuration,
        CardRequest* request, Policy* policy, NativeWorkspace* scratch,
        NativeWorkspace* response, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_message_capacity(
        NativeWorkspace* workspace, SecureMessageOperation operation, ushort statusWord,
        nuint inputLength, nuint* required);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_command_protect(
        NativeWorkspace* workspace, byte* cla, byte ins, byte p1, byte p2, byte* input, nuint length,
        byte* output, nuint capacity, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_response_protect(
        NativeWorkspace* workspace, ushort statusWord, byte* input, nuint length,
        byte* output, nuint capacity, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_command_unprotect(
        NativeWorkspace* workspace, byte* cla, byte ins, byte p1, byte p2, byte* input, nuint length,
        byte* output, nuint capacity, nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_scp11_response_unprotect(
        NativeWorkspace* workspace, ushort statusWord, byte* input, nuint length,
        byte* output, nuint capacity, nuint* written);

    private static readonly Lazy<bool> LayoutsMatch = new(CheckLayouts);

    internal static void CheckAbi()
    {
        NativeAbi.CheckAbi();
        if (!LayoutsMatch.Value)
            throw new PlatformNotSupportedException("Incompatible SCP11 request layout.");
    }

    private static bool CheckLayouts() =>
        NativeAbi.CheckLayout<AuthCommandRequest>(2, nameof(AuthCommandRequest.Curve),
            nameof(AuthCommandRequest.Variant), nameof(AuthCommandRequest.KeyVersion),
            nameof(AuthCommandRequest.KeyUsage), nameof(AuthCommandRequest.KeyLength),
            nameof(AuthCommandRequest.HostId), nameof(AuthCommandRequest.CaKlccId),
            nameof(AuthCommandRequest.EphemeralPublic)) &&
        NativeAbi.CheckLayout<Configuration>(3, nameof(Configuration.Curve), nameof(Configuration.Mode),
            nameof(Configuration.WorkUnits), nameof(Configuration.KeyVersion),
            nameof(Configuration.SinOrGroup), nameof(Configuration.Sdin)) &&
        NativeAbi.CheckLayout<HostRequest>(4, nameof(HostRequest.StatusWord), nameof(HostRequest.Command),
            nameof(HostRequest.Response), nameof(HostRequest.TrustedCard),
            nameof(HostRequest.StaticPrivate), nameof(HostRequest.EphemeralPrivate)) &&
        NativeAbi.CheckLayout<CardRequest>(5, nameof(CardRequest.Command), nameof(CardRequest.TrustedHost),
            nameof(CardRequest.StaticPrivate), nameof(CardRequest.EphemeralPrivate),
            nameof(CardRequest.CardPublic)) &&
        NativeAbi.CheckLayout<Policy>(6, nameof(Policy.Authorize), nameof(Policy.Context));
}

/// <summary>Owns the original command bytes for one SCP11 host handshake.</summary>
/// <remarks>
/// Send <see cref="CommandData"/> unchanged over the transport, then call <see cref="Confirm"/> once with the response.
/// </remarks>
public sealed class Scp11HostHandshake
{
    private readonly Scp11Curve curve;
    private readonly Scp11Parameters parameters;
    private readonly byte[] command;
    private int used;

    internal Scp11HostHandshake(Scp11Curve curve, Scp11Parameters parameters, byte[] command)
    {
        this.curve = curve;
        this.parameters = parameters;
        this.command = command;
    }

    /// <summary>The encoded authentication command body to send unchanged.</summary>
    public ReadOnlySpan<byte> CommandData => command;

    /// <summary>Verify the card receipt and activate an SCP11 host session.</summary>
    /// <remarks>
    /// This attempt consumes the handshake even if verification fails. The input spans are borrowed for this call.
    /// </remarks>
    /// <param name="response">The received response body without its status word.</param>
    /// <param name="statusWord">The separately received status word. Success requires 0x9000.</param>
    /// <param name="trustedCard">The authorized card static public key as an uncompressed SEC 1 point.</param>
    /// <param name="staticPrivate">The host static private scalar. Use an empty span for SCP11b.</param>
    /// <param name="ephemeralPrivate">The host ephemeral private scalar paired with the point sent in the command.</param>
    /// <param name="mode">Secure messaging MAC length in bytes. Use 8 for S8 or 16 for S16.</param>
    /// <param name="sinOrGroup">Card SIN or, for SCP11c, Card Group ID. Use an empty span when the command has no HostID.</param>
    /// <param name="sdin">Security Domain Identifier. Use an empty span when the command has no HostID.</param>
    /// <param name="workUnits">Native work budget for the handshake.</param>
    /// <returns>An active host session. Dispose it when finished.</returns>
    /// <exception cref="InvalidOperationException">This handshake has already been used.</exception>
    /// <exception cref="Scp11Exception">The response or configuration is rejected, or verification runs out of work.</exception>
    public Scp11Session Confirm(ReadOnlySpan<byte> response, ushort statusWord,
        ReadOnlySpan<byte> trustedCard, ReadOnlySpan<byte> staticPrivate, ReadOnlySpan<byte> ephemeralPrivate,
        uint mode = 8, ReadOnlySpan<byte> sinOrGroup = default, ReadOnlySpan<byte> sdin = default,
        uint workUnits = uint.MaxValue)
    {
        if (Interlocked.Exchange(ref used, 1) != 0)
            throw new InvalidOperationException("This SCP11 handshake was already used.");
        return Scp11Session.ConfirmHost(curve, parameters, command, response, statusWord,
            trustedCard, staticPrivate, ephemeralPrivate, mode, sinOrGroup, sdin, workUnits);
    }
}

/// <summary>Owns the native state of one SCP11 host or card session.</summary>
/// <remarks>
/// Use the full native tiny-crypto-c FFI profile for the process architecture. The caller
/// authorizes peer public keys and transports APDUs. Dispose the session after the last exchange.
/// </remarks>
public sealed unsafe class Scp11Session : IDisposable
{

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NativeAuthorize(void* context, byte cla, byte ins, byte p1, byte p2,
        byte* data, nuint length);

    /// <summary>Writes five equal-width AES keys in receipt, ENC, MAC, RMAC, DEK order.
    /// Leave unused keys empty. Clear the destination after use.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="variant">SCP11 variant negotiated with the peer.</param>
    /// <param name="role">Local party in the exchange.</param>
    /// <param name="staticPrivate">Local static private scalar when required.</param>
    /// <param name="ephemeralPrivate">Fresh local ephemeral private scalar.</param>
    /// <param name="peerStatic">Authenticated peer static point when required.</param>
    /// <param name="peerEphemeral">Peer ephemeral public point.</param>
    /// <param name="sharedInfo">Encoded derivation context for this transcript.</param>
    /// <param name="output">Space for five equal-width AES keys. Clear after use.</param>
    /// <param name="work">Work units available on entry and left on return.</param>
    /// <exception cref="Scp11Exception">
    /// Key derivation failed for the supplied parameters or work budget.
    /// </exception>
    public static void DeriveKeys(Scp11Curve curve, Scp11Variant variant, ScpRole role,
        ReadOnlySpan<byte> staticPrivate, ReadOnlySpan<byte> ephemeralPrivate,
        ReadOnlySpan<byte> peerStatic, ReadOnlySpan<byte> peerEphemeral, ReadOnlySpan<byte> sharedInfo,
        Span<byte> output, ref uint work)
    {
        Scp11Native.CheckAbi();
        fixed (byte* local = staticPrivate, ephemeral = ephemeralPrivate, peer = peerStatic,
                     remote = peerEphemeral, info = sharedInfo, target = output)
        fixed (uint* budget = &work)
        {
            int status = Scp11Native.TC_FFI_scp11_derive_keys((uint)curve, (uint)variant, (uint)role,
                new(local, staticPrivate.Length), new(ephemeral, ephemeralPrivate.Length),
                new(peer, peerStatic.Length), new(remote, peerEphemeral.Length),
                new(info, sharedInfo.Length), new() { Data = target, Capacity = (nuint)output.Length }, budget);
            if (status != FfiStatus.Ok)
                throw new Scp11Exception("Derive SCP11 keys", status);
        }
    }

    /// <summary>Starts messaging with confirmed keys and the authenticated receipt for this command.
    /// The session retains its own keys and authorization delegate. Dispose after use.</summary>
    /// <param name="curve">Named curve that defines the scalar and coordinate widths.</param>
    /// <param name="keyVersion">Key version from P1.</param>
    /// <param name="command">Exact command data used in the exchange.</param>
    /// <param name="role">Local party in the exchange.</param>
    /// <param name="material">Confirmed receipt, ENC, MAC, RMAC and DEK material in that order.</param>
    /// <param name="receipt">Authenticated receipt for this exact command.</param>
    /// <param name="authorize">Authorization callback retained for the session lifetime.</param>
    /// <param name="mode">Negotiated S8 or S16 width in bytes.</param>
    /// <returns>Live secure messaging session. Dispose it to clear retained keys.</returns>
    /// <exception cref="ArgumentException">The key material must contain five equal-width AES keys.</exception>
    public static Scp11Session BeginMessaging(Scp11Curve curve, byte keyVersion, ReadOnlySpan<byte> command,
        ScpRole role, ReadOnlySpan<byte> material, ReadOnlySpan<byte> receipt,
        Scp11Authorize authorize = null, uint mode = 8)
    {
        Scp11Native.CheckAbi();
        if (material.Length is not (80 or 120 or 160))
            throw new ArgumentException("Expected five equal-width AES keys.", nameof(material));
        var session = new Scp11Session((nuint)(material.Length / 5), authorize);
        try
        {
            var active = session.state.GetWorkspace();
            fixed (byte* body = command, keys = material, proof = receipt)
                session.state.Check(Scp11Native.TC_FFI_scp11_messaging_init(
                    &active, (uint)curve, keyVersion, new(body, command.Length), (uint)role, mode,
                    new(keys, material.Length), new(proof, receipt.Length),
                    session.policy == null ? null : session.policy.Descriptor), "Initialize SCP11 messaging");
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    private sealed class PolicyStorage : SafeHandleZeroOrMinusOneIsInvalid, ISecureChannelPolicy
    {
        private readonly NativeAuthorize callback;
        private Exception failure;

        internal PolicyStorage(Scp11Authorize authorize) : base(ownsHandle: true)
        {
            callback = (_, cla, ins, p1, p2, data, length) =>
            {
                try
                {
                    return authorize(new(cla, ins, p1, p2),
                        new ReadOnlySpan<byte>(data, checked((int)length))) ? FfiStatus.Ok : FfiStatus.Invalid;
                }
                catch (Exception error)
                {
                    failure = error;
                    return FfiStatus.Invalid;
                }
            };
            nint address = Marshal.GetFunctionPointerForDelegate(callback);
            var descriptor = (Scp11Native.Policy*)NativeMemory.Alloc((nuint)sizeof(Scp11Native.Policy));
            *descriptor = new() { Authorize = address, Context = 0 };
            SetHandle((nint)descriptor);
        }

        internal Scp11Native.Policy* Descriptor => (Scp11Native.Policy*)DangerousGetHandle();

        Exception ISecureChannelPolicy.TakeFailure()
        {
            Exception cause = failure;
            failure = null;
            return cause;
        }

        protected override bool ReleaseHandle()
        {
            NativeMemory.Free((void*)handle);
            GC.KeepAlive(callback);
            return true;
        }
    }

    private readonly SecureChannelSession state;
    private readonly PolicyStorage policy;

    private Scp11Session(nuint keyLength, Scp11Authorize authorize)
    {
        nuint size = Scp11Native.TC_FFI_scp11_session_size(keyLength);
        nuint alignment = Scp11Native.TC_FFI_scp11_session_alignment(keyLength);
        if (size == 0 || alignment == 0)
            throw new Scp11Exception("SCP11 session storage", FfiStatus.Unsupported);
        var storage = NativeWorkspaceStorage.CreateSession(size, alignment,
            Scp11Native.TC_FFI_scp11_session_clear, static status =>
            {
                if (status != FfiStatus.Ok)
                    throw new Scp11Exception("SCP11 session initialization", status);
            });
        try
        {
            if (authorize != null)
                policy = new PolicyStorage(authorize);
            state = new(storage, typeof(Scp11Session).FullName, "SCP11",
                static (operation, status, cause) => new Scp11Exception(operation, status, cause),
                policy);
        }
        catch
        {
            storage.Dispose();
            policy?.Dispose();
            throw;
        }
    }

    /// <summary>Determine whether the loaded native library supports the supplied AES key length.</summary>
    /// <param name="keyLength">AES key length in bytes. The supported lengths are 16, 24 and 32.</param>
    /// <returns>True when the native library supports this key length.</returns>
    /// <exception cref="PlatformNotSupportedException">The loaded native library has an incompatible ABI or structure layout.</exception>
    public static bool SupportsKeyLength(int keyLength)
    {
        Scp11Native.CheckAbi();
        return keyLength > 0 && Scp11Native.TC_FFI_scp11_session_size((nuint)keyLength) != 0;
    }

    /// <summary>Encode the authentication command body for an SCP11 host.</summary>
    /// <remarks>
    /// Validate curve membership of the ephemeral public point before calling.
    /// </remarks>
    /// <param name="curve">The key agreement curve.</param>
    /// <param name="parameters">Variant, APDU key version, key usage and AES key length.</param>
    /// <param name="ephemeralPoint">Host ephemeral public key as an uncompressed SEC 1 point.</param>
    /// <param name="hostId">Optional host identifier.</param>
    /// <param name="caKlcc">Optional CA-KLCC identifier.</param>
    /// <returns>The handshake that holds the encoded command bytes for receipt verification.</returns>
    /// <exception cref="PlatformNotSupportedException">The loaded native library has an incompatible ABI or structure layout.</exception>
    /// <exception cref="Scp11Exception">The command fields or selected curve are unsupported or invalid.</exception>
    public static Scp11HostHandshake PrepareHost(Scp11Curve curve, Scp11Parameters parameters,
        ReadOnlySpan<byte> ephemeralPoint, ReadOnlySpan<byte> hostId = default,
        ReadOnlySpan<byte> caKlcc = default)
    {
        Scp11Native.CheckAbi();
        byte[] buffer;
        nuint written;
        fixed (byte* point = ephemeralPoint, host = hostId, ca = caKlcc)
        {
            Scp11Native.AuthCommandRequest request = new()
            {
                Curve = (uint)curve,
                Variant = (uint)parameters.Variant,
                KeyVersion = parameters.KeyVersion,
                KeyUsage = parameters.KeyUsage,
                KeyLength = parameters.KeyLength,
                HostId = new(host, hostId.Length),
                CaKlccId = new(ca, caKlcc.Length),
                EphemeralPublic = new(point, ephemeralPoint.Length),
            };
            int status = Scp11Native.TC_FFI_scp11_auth_command(&request, null, &written);
            if (status != FfiStatus.Ok)
                throw new Scp11Exception("SCP11 authentication command size", status);
            buffer = new byte[checked((int)written)];
            fixed (byte* output = buffer)
            {
                NativeWorkspace prepared = new() { Data = output, Capacity = (nuint)buffer.Length };
                status = Scp11Native.TC_FFI_scp11_auth_command(&request, &prepared, &written);
            }
            if (status != FfiStatus.Ok)
                throw new Scp11Exception("SCP11 authentication command", status);
        }
        return new Scp11HostHandshake(curve, parameters, buffer);
    }

    private static NativeWorkspaceStorage EcWorkspace(Scp11Curve curve)
    {
        nuint size = Scp11Native.TC_FFI_scp11_ec_workspace_size((uint)curve);
        nuint alignment = Scp11Native.TC_FFI_scp11_ec_workspace_alignment((uint)curve);
        if (size == 0 || alignment == 0)
            throw new Scp11Exception("SCP11 EC workspace", FfiStatus.Unsupported);
        return new NativeWorkspaceStorage(size, alignment);
    }

    private static (nuint KeyLength, nuint ScratchBytes, int ReplyBytes) HandshakeRequirements(
        Scp11Curve curve, byte keyVersion, uint mode, ReadOnlySpan<byte> command,
        ReadOnlySpan<byte> sinOrGroup, ReadOnlySpan<byte> sdin)
    {
        fixed (byte* sent = command, identifier = sinOrGroup, domain = sdin)
        {
            Scp11Native.Configuration configuration = new()
            {
                Curve = (uint)curve,
                Mode = mode,
                KeyVersion = keyVersion,
                SinOrGroup = new(identifier, sinOrGroup.Length),
                Sdin = new(domain, sdin.Length),
            };
            NativeBytes wire = new(sent, command.Length);
            nuint keyLength, scratchBytes, replyBytes;
            int status = Scp11Native.TC_FFI_scp11_handshake_requirements(
                &configuration, &wire, &keyLength, &scratchBytes, &replyBytes);
            if (status != FfiStatus.Ok)
                throw new Scp11Exception("SCP11 handshake requirements", status);
            return (keyLength, scratchBytes, checked((int)replyBytes));
        }
    }

    internal static Scp11Session ConfirmHost(Scp11Curve curve, Scp11Parameters parameters,
        ReadOnlySpan<byte> command, ReadOnlySpan<byte> response, ushort statusWord,
        ReadOnlySpan<byte> trustedCard, ReadOnlySpan<byte> staticPrivate,
        ReadOnlySpan<byte> ephemeralPrivate, uint mode, ReadOnlySpan<byte> sinOrGroup,
        ReadOnlySpan<byte> sdin, uint workUnits)
    {
        var sizes = HandshakeRequirements(curve, parameters.KeyVersion, mode, command, sinOrGroup, sdin);
        using var ec = EcWorkspace(curve);
        var session = new Scp11Session(sizes.KeyLength, null);
        try
        {
            NativeWorkspace active = session.state.GetWorkspace(), elliptic = ec.View();
            using var scratch = new NativeWorkspaceStorage(sizes.ScratchBytes, 1);
            int status;
            fixed (byte* sent = command, received = response, trusted = trustedCard, stat = staticPrivate,
                         ephemeral = ephemeralPrivate, sin = sinOrGroup, domain = sdin)
            {
                Scp11Native.Configuration configuration = new()
                {
                    Curve = (uint)curve,
                    Mode = mode,
                    KeyVersion = parameters.KeyVersion,
                    WorkUnits = workUnits,
                    SinOrGroup = new(sin, sinOrGroup.Length),
                    Sdin = new(domain, sdin.Length),
                };
                Scp11Native.HostRequest request = new()
                {
                    StatusWord = statusWord,
                    Command = new(sent, command.Length),
                    Response = new(received, response.Length),
                    TrustedCard = new(trusted, trustedCard.Length),
                    StaticPrivate = new(stat, staticPrivate.Length),
                    EphemeralPrivate = new(ephemeral, ephemeralPrivate.Length),
                };
                NativeWorkspace workspace = scratch.View();
                status = Scp11Native.TC_FFI_scp11_host_confirm(
                    &active, &elliptic, &configuration, &request, &workspace);
            }
            GC.KeepAlive(ec);
            session.state.Check(status, "SCP11 host confirmation");
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>Measure the exact card authentication response body capacity.</summary>
    /// <remarks>
    /// Use the same command and settings as <see cref="CardReply"/>.
    /// </remarks>
    /// <param name="curve">The key agreement curve.</param>
    /// <param name="keyVersion">Key version received in APDU P1.</param>
    /// <param name="command">Received authentication command body.</param>
    /// <param name="mode">Secure messaging MAC length in bytes. Use 8 for S8 or 16 for S16.</param>
    /// <param name="sinOrGroup">Card SIN or, for SCP11c, Card Group ID. Use an empty span when the command has no HostID.</param>
    /// <param name="sdin">Security Domain Identifier. Use an empty span when the command has no HostID.</param>
    /// <returns>Exact reply body size in bytes, excluding the status word.</returns>
    /// <exception cref="PlatformNotSupportedException">The loaded native library has an incompatible ABI or structure layout.</exception>
    /// <exception cref="Scp11Exception">The command or configuration is rejected.</exception>
    public static int CardReplySize(Scp11Curve curve, byte keyVersion, ReadOnlySpan<byte> command,
        uint mode = 8, ReadOnlySpan<byte> sinOrGroup = default, ReadOnlySpan<byte> sdin = default)
    {
        Scp11Native.CheckAbi();
        return HandshakeRequirements(curve, keyVersion, mode, command, sinOrGroup, sdin).ReplyBytes;
    }

    /// <summary>Generate the authentication reply and open a provisional card session.</summary>
    /// <remarks>
    /// Send the written response body with status 0x9000. Authenticate the first protected command before dispatch. The input spans are borrowed for this call.
    /// </remarks>
    /// <param name="curve">The key agreement curve.</param>
    /// <param name="keyVersion">Key version received in APDU P1.</param>
    /// <param name="command">Received authentication command body.</param>
    /// <param name="trustedHost">Authorized host static public key as an uncompressed SEC 1 point. Use an empty span for SCP11b.</param>
    /// <param name="staticPrivate">The card static private scalar.</param>
    /// <param name="ephemeralPrivate">The card ephemeral private scalar for SCP11a or SCP11b. Use an empty span for SCP11c.</param>
    /// <param name="publicPoint">Uncompressed SEC 1 point for the card ephemeral key in SCP11a or SCP11b, or the card static key in SCP11c.</param>
    /// <param name="response">Reply body destination, disjoint from all inputs. Size it with <see cref="CardReplySize"/>.</param>
    /// <param name="written">Number of reply body bytes written.</param>
    /// <param name="authorize">Card command policy. SCP11c requires a policy that enforces authorization and transaction state.</param>
    /// <param name="mode">Secure messaging MAC length in bytes. Use 8 for S8 or 16 for S16.</param>
    /// <param name="sinOrGroup">Card SIN or, for SCP11c, Card Group ID. Use an empty span when the command has no HostID.</param>
    /// <param name="sdin">Security Domain Identifier. Use an empty span when the command has no HostID.</param>
    /// <param name="workUnits">Native work budget for the handshake.</param>
    /// <returns>A provisional card session. Dispose it when finished.</returns>
    /// <exception cref="PlatformNotSupportedException">The loaded native library has an incompatible ABI or structure layout.</exception>
    /// <exception cref="Scp11Exception">The command, key, configuration or policy is rejected, or the response buffer or work budget is insufficient.</exception>
    public static Scp11Session CardReply(Scp11Curve curve, byte keyVersion, ReadOnlySpan<byte> command,
        ReadOnlySpan<byte> trustedHost, ReadOnlySpan<byte> staticPrivate, ReadOnlySpan<byte> ephemeralPrivate,
        ReadOnlySpan<byte> publicPoint, Span<byte> response, out int written, Scp11Authorize authorize = null,
        uint mode = 8, ReadOnlySpan<byte> sinOrGroup = default, ReadOnlySpan<byte> sdin = default,
        uint workUnits = uint.MaxValue)
    {
        Scp11Native.CheckAbi();
        using var ec = EcWorkspace(curve);
        var sizes = HandshakeRequirements(curve, keyVersion, mode, command, sinOrGroup, sdin);
        var session = new Scp11Session(sizes.KeyLength, authorize);
        try
        {
            NativeWorkspace active = session.state.GetWorkspace(), elliptic = ec.View();
            using var scratch = new NativeWorkspaceStorage(sizes.ScratchBytes, 1);
            nuint count;
            int status;
            fixed (byte* received = command, trusted = trustedHost, stat = staticPrivate,
                         ephemeral = ephemeralPrivate, point = publicPoint, sin = sinOrGroup,
                         domain = sdin, output = response)
            {
                Scp11Native.Configuration configuration = new()
                {
                    Curve = (uint)curve,
                    Mode = mode,
                    KeyVersion = keyVersion,
                    WorkUnits = workUnits,
                    SinOrGroup = new(sin, sinOrGroup.Length),
                    Sdin = new(domain, sdin.Length),
                };
                Scp11Native.CardRequest request = new()
                {
                    Command = new(received, command.Length),
                    TrustedHost = new(trusted, trustedHost.Length),
                    StaticPrivate = new(stat, staticPrivate.Length),
                    EphemeralPrivate = new(ephemeral, ephemeralPrivate.Length),
                    CardPublic = new(point, publicPoint.Length),
                };
                NativeWorkspace workspace = scratch.View();
                NativeWorkspace reply = new() { Data = output, Capacity = (nuint)response.Length };
                status = Scp11Native.TC_FFI_scp11_card_reply(
                    &active, &elliptic, &configuration, &request,
                    session.policy == null ? null : session.policy.Descriptor,
                    &workspace, &reply, &count);
            }
            GC.KeepAlive(ec);
            session.state.Check(status, "SCP11 card reply");
            written = checked((int)count);
            return session;
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    /// <summary>Wipe the session keys and invalidate the session.</summary>
    /// <remarks>
    /// Dispose the session to release its native allocation.
    /// </remarks>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp11Exception">The native operation failed.</exception>
    public void Abort() => state.Control(Scp11Native.TC_FFI_scp11_session_abort, "SCP11 abort");

    /// <summary>After protecting a command, get the short APDU response limit including protection.
    /// Check the clear limit separately after verifying the response.</summary>
    /// <param name="clearNe">Maximum clear response data requested in bytes.</param>
    /// <returns>Short APDU response limit after adding protection.</returns>
    public int ResponseNe(int clearNe) => state.ResponseNe(clearNe, Scp11Native.TC_FFI_scp11_session_response_ne);

    /// <summary>Wipe the native session buffer and release its storage.</summary>
    /// <remarks>
    /// Subsequent operations on the session throw <see cref="ObjectDisposedException"/>.
    /// </remarks>
    public void Dispose() => state.Dispose();

    /// <summary>Measure the output capacity for an operation in the current session state.</summary>
    /// <remarks>
    /// Unprotect operations may require room for padding that the native library removes before returning.
    /// </remarks>
    /// <param name="operation">The intended command or response operation.</param>
    /// <param name="inputLength">Number of bytes in the input body.</param>
    /// <param name="statusWord">Response status word for a response operation. Ignored for commands.</param>
    /// <returns>Required output capacity in bytes.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp11Exception">The native operation failed.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The input length is negative.</exception>
    public int MessageCapacity(SecureMessageOperation operation, int inputLength, ushort statusWord = 0) =>
        state.MessageCapacity(operation, inputLength, statusWord, Scp11Native.TC_FFI_scp11_message_capacity);

    /// <summary>Protect a command body on the host.</summary>
    /// <remarks>
    /// Process the response before protecting the next command for exchanges that use response messaging.
    /// </remarks>
    /// <param name="header">Clear command header. CLA is updated on success.</param>
    /// <param name="input">Clear command body, excluding Le.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep it disjoint from the input.</param>
    /// <returns>Number of protected bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp11Exception">The native operation failed.</exception>
    public int ProtectCommand(ref ApduCommandHeader header, ReadOnlySpan<byte> input,
        Span<byte> output) => state.ProcessCommand(ref header, input, output,
            Scp11Native.TC_FFI_scp11_command_protect, "SCP11 command protection");

    /// <summary>Authenticate and unwrap a received command body on the card.</summary>
    /// <remarks>
    /// Dispatch only after this call succeeds. Failed authentication can wipe the output buffer.
    /// </remarks>
    /// <param name="header">Received command header. CLA is updated on success.</param>
    /// <param name="input">Received command body, excluding Le.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep it disjoint from the input.</param>
    /// <returns>Number of authenticated clear bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp11Exception">The native operation failed.</exception>
    public int UnprotectCommand(ref ApduCommandHeader header, ReadOnlySpan<byte> input,
        Span<byte> output) => state.ProcessCommand(ref header, input, output,
            Scp11Native.TC_FFI_scp11_command_unprotect, "SCP11 command verification");

    /// <summary>Protect the response body on the card after authenticating a command.</summary>
    /// <param name="statusWord">Status word to send separately from the protected body.</param>
    /// <param name="input">Clear response body, excluding the status word.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep it disjoint from the input.</param>
    /// <returns>Number of protected bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp11Exception">The native operation failed.</exception>
    public int ProtectResponse(ushort statusWord, ReadOnlySpan<byte> input, Span<byte> output) =>
        state.ProcessResponse(statusWord, input, output, Scp11Native.TC_FFI_scp11_response_protect,
            "SCP11 response protection");

    /// <summary>Authenticate and unwrap the response body on the host.</summary>
    /// <remarks>
    /// Failed authentication can wipe the output buffer.
    /// </remarks>
    /// <param name="statusWord">Status word received separately from the protected body.</param>
    /// <param name="input">Received response body, excluding the status word.</param>
    /// <param name="output">Output buffer. Use <see cref="MessageCapacity"/> for its capacity and keep it disjoint from the input.</param>
    /// <returns>Number of authenticated clear bytes written.</returns>
    /// <exception cref="ObjectDisposedException">The session has been disposed.</exception>
    /// <exception cref="Scp11Exception">The native operation failed.</exception>
    public int UnprotectResponse(ushort statusWord, ReadOnlySpan<byte> input, Span<byte> output) =>
        state.ProcessResponse(statusWord, input, output, Scp11Native.TC_FFI_scp11_response_unprotect,
            "SCP11 response verification");
}
