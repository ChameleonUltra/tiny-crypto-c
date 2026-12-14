// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using OpenPhysical.TinyCryptoNet;

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Workspace
{
    internal void* Data;
    internal nuint Capacity;
}

internal static unsafe partial class Native
{
    internal const string Library = "tiny-crypto-c-ffi";

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_abi_version();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial uint TC_FFI_layout_matches(
        uint record, nuint size, nuint alignment, nuint* offsets, nuint count);
}

internal static unsafe partial class Program
{
    private const int Limit = 2;
    private const int Unsupported = 3;
    private const int Invalid = 4;

    private static void Main(string[] args)
    {
        CheckProfile(args);
        Console.WriteLine($".NET FFI smoke passed ({args[1]}).");
    }

    private static void CheckProfile(string[] args)
    {
        Require(args.Length == 15 && Path.IsPathFullyQualified(args[0]) &&
                (args[1] is "enabled" or "disabled" or "card" or "full"),
            "Expected a library path, build mode and ECDSA, RSA and EC point fixtures.");
        bool enabled = args[1] != "disabled";
        bool full = args[1] == "full";
        byte[] publicKey = Convert.FromHexString(args[2]);
        byte[] digest = Convert.FromHexString(args[3]);
        byte[] signature = Convert.FromHexString(args[4]);
        Require(publicKey.Length == 65 && digest.Length == 32 && signature.Length == 64,
            "Expected an uncompressed P-256 public key, SHA-256 digest, and raw P-256 signature.");

        nint library = NativeLibrary.Load(args[0]);
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly,
            (name, _, _) => name == Native.Library ? library : 0);

        Require(Native.TC_FFI_abi_version() == 3, "Unexpected ABI version.");
        nuint workspaceSize = (nuint)sizeof(Workspace);
        nuint capacityOffset = (nuint)Marshal.OffsetOf<Workspace>(nameof(Workspace.Capacity));
        nuint* offsets = stackalloc nuint[] { 0, capacityOffset };
        Require(Native.TC_FFI_layout_matches(12, workspaceSize, (nuint)IntPtr.Size, offsets, 2) == 1,
            "Native workspace layout differs from the .NET declaration.");
        offsets[1]++;
        Require(Native.TC_FFI_layout_matches(12, workspaceSize, (nuint)IntPtr.Size, offsets, 2) == 0,
            "Native layout check accepted the wrong capacity offset.");

        CheckApdu(args[1] == "full");
        CheckTwicPrivacy(args[1] == "full");
        CheckDrbg(args[1] == "full");
        CheckGzip(args[1] == "full");
        CheckX509Signature(args[1] is "card" or "full", args[1] == "full");
        CheckX509Extensions(args[1] is "card" or "full");
        CheckPreparedCrl(args[1]);
        CheckPivProofs(args[1] == "full");
        CheckPathWorkspace(args[1] is "card" or "full", args[1] == "full");
        CheckX509Crl(args[1] is "card" or "full");
        CheckX509Ocsp(full);
        CheckX509TrustAnchors(full);
        CheckX509Lists(args[1] is "card" or "full");
        CheckX509Checks(args[1] is "card" or "full");
        CheckEcSigning(args[1], publicKey, digest, signature);
        CheckEcKeys(args[1], publicKey);
        CheckTlvReaders(enabled, args[1] is "card" or "full");
        CheckTlvTraversal(enabled, full);
        CheckPivObjects(full);
        CheckPivOids(args[1] is "card" or "full");
        CheckEacCvc(full);
        CheckPivSm(full);
        if (full) CheckPivSecure();
        CheckTwicCcl(full);
        CheckValidation(full, args[1] == "card");
        CheckRsa(args);
        if (args[1] == "card")
        {
            CheckTwicUuid(true);
            CheckAn10922(false);
            CheckAamva(false);
            CheckNexgenValidation(cardOnly: true);
            return;
        }
        CheckScp03(enabled);
        CheckScp11(enabled);
        if (enabled)
        {
            CheckDigest();
            CheckSignature(publicKey, digest, signature);
        }
        else
        {
            byte[] output = new byte[32];
            Array.Fill(output, (byte)0xa5);
            Require(Digest.GetSize(DigestAlgorithm.Sha256) == 0, "Disabled SHA-256 reported a size.");
            RequireUnsupported(() => Digest.Compute(DigestAlgorithm.Sha256, "abc"u8, output));
            Require(Array.TrueForAll(output, value => value == 0xa5), "Disabled SHA-256 wrote output.");
            RequireUnsupported(() => Ecdsa.VerifyDigest(EcCurve.P256, publicKey, digest, signature));
            RequireUnsupported(() => Ecdsa.VerifyDigest(EcCurve.P256, publicKey, digest, []));
            RequireUnsupported(() => Ecdsa.VerifyDigest(EcCurve.P256, [], [], []));
        }
        CheckIncrementalDigests(enabled, full);
        CheckBlake2(full);
        CheckIncrementalMacs(enabled, full);
        CheckKmac256(full);
        CheckIso9797(full);
        CheckGcmStream(full);
        CheckStreamCiphers(full);
        CheckAn10922(full);
        CheckCiphers(enabled, full);
        CheckSiv(full);
        CheckTlv(enabled, full);
        CheckAamva(full);
        CheckTwicUuid(full);
        CheckIdentity(full);
        CheckLds(full);
        CheckPivSecurity(full);
        CheckPivCvc(full);
        CheckDer(full);
        CheckCms(full);
        CheckEcPoints(full, args);
        if (full)
        {
            Require(Crc.Update16(0x6363, "123456789"u8) == 0xbf05, "CRC_A mismatch.");
            Require(Crc.Update32(uint.MaxValue, "123456789"u8) == 0x340bc6d9, "CRC32 mismatch.");
        }
        else
        {
            RequireUnsupported(() => Crc.Update16(0, default));
            RequireUnsupported(() => Crc.Update32(0, default));
        }
        var derived = new byte[8];
        CheckSskdf(full);
        Require(Pbkdf2.GetSize(DigestAlgorithm.Sha256) == (full ? 32 : 0), "PBKDF2 availability.");
        Require(Pbkdf2.GetSize(DigestAlgorithm.Md5) == 0, "Unexpected MD5 PBKDF2.");
        if (full)
        {
            Pbkdf2.Derive(DigestAlgorithm.Sha256, "p\0w"u8, "s\0t"u8, 3, 3, derived);
            RequireOverflow(() => Pbkdf2.Derive(DigestAlgorithm.Sha256, default, default, 3, 2, derived));
            RequireArgumentError(() => Pbkdf2.Derive(DigestAlgorithm.Sha256, default, default, 0, 3, derived));
            RequireArgumentError(() => Pbkdf2.Derive(DigestAlgorithm.Sha256, derived, default, 1, 3, derived));
            Require(derived.AsSpan().SequenceEqual(Convert.FromHexString("8918e69cefa4e5da")),
                "PBKDF2 mismatch.");
        }
        else
            RequireUnsupported(() => Pbkdf2.Derive(DigestAlgorithm.Sha256, default, default, 1, 3, derived));
        CheckHkdf(full);
        CheckKbkdf(full);
        foreach (var mode in Enum.GetValues<KeyWrapMode>())
            CheckKeyWrap(mode, full);
        foreach (var mode in Enum.GetValues<AeadMode>())
        {
            if (mode != AeadMode.EaxPrime)
                CheckPacket(mode, full, shortTag: false);
            CheckPacket(mode, full, shortTag: true);
        }
        if (full)
        {
            byte[] gcmTag = new byte[16];
            byte[] aesKey = new byte[16];
            byte[] iv = new byte[12];
            Aead.Seal(AeadMode.Gcm, aesKey, iv, [], [], [], gcmTag);
            Require(gcmTag.AsSpan().SequenceEqual(Convert.FromHexString("58e2fccefa7e3061367f1d57a4e7455a")),
                "Empty GCM packet mismatch.");
            gcmTag[0] ^= 1;
            Require(!Aead.TryOpen(AeadMode.Gcm, aesKey, iv, [], [], gcmTag, []), "Accepted wrong tag.");
            byte[] tag = new byte[32];
            Require(Mac.GetMinimumSize(MacAlgorithm.HmacSha512) == 32 &&
                Mac.GetMinimumSize(MacAlgorithm.HmacSha512, shortTag: true) == 4 &&
                Mac.GetMinimumSize(MacAlgorithm.AesDynamicCmac, shortTag: true) == 0,
                "Unexpected HMAC or CMAC minimum.");
            Require(Kmac256.GetMinimumSize() == 8 && Kmac256.GetMinimumSize(shortTag: true) == 4,
                "Unexpected KMAC256 minimum.");
            Mac.Compute(MacAlgorithm.HmacSha256, "key"u8, "data"u8, tag);
            Require(Mac.Verify(MacAlgorithm.HmacSha256, "key"u8, "data"u8, tag), "HMAC mismatch.");
            tag[0] ^= 1;
            Require(!Mac.Verify(MacAlgorithm.HmacSha256, "key"u8, "data"u8, tag), "Accepted wrong tag.");
            byte[] output = new byte[16];
            Require(Digest.Compute(DigestAlgorithm.Md5, "abc"u8, output) == 16 &&
                output.AsSpan(0, 16).SequenceEqual(Convert.FromHexString("900150983CD24FB0D6963F7D28E17F72")),
                "MD5 checksum mismatch.");
            foreach (var curve in Enum.GetValues<EcCurve>())
                Require(!Ecdsa.VerifyDigest(curve, new byte[] { 0 }, digest, signature),
                    "Accepted a malformed key.");
        }
        Require(ScpTdeaSession.Supports(ScpTdeaProtocol.Scp01) == full, "Unexpected SCP01 availability.");
        Require(ScpTdeaSession.Supports(ScpTdeaProtocol.Scp02) == full, "Unexpected SCP02 availability.");
        if (full)
        {
            OsdpSmoke.Run();
            ScpTdeaSmoke.Run();
        }
        else
        {
            RequireUnsupported(() =>
            {
                using var session = OsdpSecureChannel.StartController(
                    OsdpKeySource.Installation, ReadOnlySpan<byte>.Empty, new byte[8]);
            });
        }
    }

    private static void CheckRsa(string[] args)
    {
        byte[] modulus = Convert.FromHexString(args[5]);
        byte[] exponent = Convert.FromHexString(args[6]);
        byte[] digest = Convert.FromHexString(args[7]);
        byte[] v15 = Convert.FromHexString(args[8]);
        byte[] pss = Convert.FromHexString(args[9]);
        const DigestAlgorithm sha = DigestAlgorithm.Sha256;
        const DigestAlgorithm mgf = DigestAlgorithm.Sha1;
        byte[] salt = Convert.FromHexString("9b0ed64f308ed97fc9f1456a17aacb2eedba98a6");
        byte[] encoded = new byte[modulus.Length];
        byte[] recovered = new byte[modulus.Length + 1];
        var oaep = new RsaOptions(RsaOperation.Encrypt, sha, sha);
        if (args[1] is "full" or "card")
        {
            using var job = new RsaKeyGeneration(2048, 10, 10);
            uint work = 0;
            Require(job.StepWork > 0 && !job.Step(new byte[771], ref work), "RSA job pending");
            work = oaep.Cost([modulus, exponent]);
            Require(oaep.Execute([modulus, exponent], "test"u8, encoded, ref work) == modulus.Length,
                "RSA OAEP ciphertext width");
        }
        else
            RequireUnsupported(() => oaep.Cost([modulus, exponent]));
        if (args[1] is "enabled" or "disabled")
        {
            RequireUnsupported(() => Rsa.PreparePublicKey(modulus, exponent).Dispose());
            RequireUnsupported(() => Rsa.IsModulusSupported(2048));
            RequireUnsupported(() => Rsa.IsExponentInFipsRange(exponent));
            RequireUnsupported(() => Rsa.RawPublic(modulus, exponent, v15, recovered));
            RequireUnsupported(() => Rsa.EncodeV15Digest(sha, digest, encoded));
            RequireUnsupported(() => Rsa.EncodePssDigest(sha, sha, digest, salt, encoded));
            RequireUnsupported(() => Rsa.VerifyV15Digest(sha, modulus, exponent, digest, v15));
            RequireUnsupported(() => Rsa.VerifyPssDigest(sha, mgf, 20, modulus, exponent, digest, pss));
            return;
        }
        CheckPreparedRsa(args[1] == "full", modulus, exponent, digest, v15, pss,
            Convert.FromHexString(args[14]));
        Require(Rsa.IsModulusSupported(2048) && !Rsa.IsModulusSupported(2047), "RSA bit widths.");
        RequireArgumentError(() => Rsa.IsModulusSupported(-1));
        Require(Rsa.IsExponentInFipsRange(exponent) && Rsa.IsExponentInFipsRange([0, 1, 0, 1]) &&
                !Rsa.IsExponentInFipsRange([1, 0, 0]) && !Rsa.IsExponentInFipsRange([1, 0, 2]) &&
                !Rsa.IsExponentInFipsRange([]), "RSA exponent range.");
        Rsa.EncodeV15Digest(sha, digest, encoded);
        recovered[^1] = 0xa5;
        Require(Rsa.RawPublic(modulus, exponent, v15, recovered) == modulus.Length &&
                recovered.AsSpan(0, modulus.Length).SequenceEqual(encoded) && recovered[^1] == 0xa5,
                "Raw RSA v1.5 representative or write length.");
        RequireArgumentError(() => Rsa.RawPublic(modulus, exponent, modulus, recovered));
        RequireArgumentError(() => Rsa.RawPublic(modulus, exponent, v15, recovered.AsSpan(2)));
        RequireArgumentError(() => Rsa.RawPublic(modulus, exponent, v15, v15));
        RequireArgumentError(() => Rsa.EncodeV15Digest(sha, digest.AsSpan(1), encoded));
        RequireArgumentError(() => Rsa.EncodePssDigest(sha, sha, digest, encoded, encoded));
        RequireArgumentError(() => Rsa.EncodePssDigest(sha, sha, digest, new byte[223], encoded));
        RequireUnsupported(() => Rsa.EncodeV15Digest(sha, digest, encoded.AsSpan(1)));
        Require(recovered.AsSpan(0, modulus.Length).SequenceEqual(encoded) && recovered[^1] == 0xa5,
                "Rejected RSA operation changed output.");
        Require(Rsa.VerifyV15Digest(sha, modulus, exponent, digest, v15), "RSA v1.5 mismatch.");
        Require(!Rsa.VerifyV15Digest(sha, modulus, exponent, digest, []), "Accepted empty signature.");
        Require(!Rsa.VerifyV15Digest(sha, modulus, [], digest, v15), "Accepted empty exponent.");
        if (args[1] == "card")
        {
            Rsa.EncodePssDigest(sha, sha, digest, salt, encoded);
            Require(encoded[^1] == 0xbc, "Missing PSS trailer.");
            RequireUnsupported(() => Rsa.EncodePssDigest(sha, mgf, digest, salt, encoded));
            return;
        }
        Rsa.EncodePssDigest(sha, mgf, digest, salt, encoded);
        Require(Rsa.RawPublic(modulus, exponent, pss, recovered) == modulus.Length &&
                recovered.AsSpan(0, modulus.Length).SequenceEqual(encoded), "Raw RSA-PSS representative.");
        Require(Rsa.VerifyPssDigest(sha, mgf, 20, modulus, exponent, digest, pss), "PSS mismatch.");
        Require(!Rsa.VerifyPssDigest(sha, mgf, 21, modulus, exponent, digest, pss), "Wrong PSS salt.");
        Require(!Rsa.VerifyPssDigest(sha, sha, 20, modulus, exponent, digest, pss), "Wrong PSS MGF.");
        RequireUnsupported(() => Rsa.VerifyPssDigest(sha, DigestAlgorithm.Md5, 20, modulus,
            exponent, digest, pss));
        digest[0] ^= 1;
        Require(!Rsa.VerifyV15Digest(sha, modulus, exponent, digest, v15), "Accepted changed digest.");
        try
        {
            Rsa.VerifyV15Digest(sha, modulus, exponent, digest.AsSpan(1), v15);
            throw new InvalidOperationException("Accepted truncated digest.");
        }
        catch (ArgumentException) { }
    }

    private static void CheckPreparedRsa(bool full, byte[] modulus, byte[] exponent, byte[] digest,
        byte[] v15, byte[] pssSha1, byte[] pss)
    {
        const DigestAlgorithm sha = DigestAlgorithm.Sha256;
        const DigestAlgorithm mgf = DigestAlgorithm.Sha1;
        RequireArgumentError(() => Rsa.PreparePublicKey(modulus, [2]).Dispose());
        RequireUnsupported(() => Rsa.PreparePublicKey(modulus.AsSpan(1), exponent).Dispose());
        byte[] n = [.. modulus];
        byte[] e = [.. exponent];
        using var key = Rsa.PreparePublicKey(n, e);
        Array.Clear(n);
        Array.Clear(e);
        Require(key.PublicWork == 52, "Prepared RSA public work.");
        Require(key.VerifyV15Digest(sha, digest, v15), "Prepared v1.5 verification failed.");
        Require(key.VerifyPssDigest(sha, sha, 32, digest, pss), "Prepared PSS verification failed.");
        Require(!key.VerifyPssDigest(sha, sha, 31, digest, pss), "Accepted the wrong salt length.");
        Require(!key.VerifyV15Digest(sha, digest, []), "Accepted an empty signature.");
        RequireArgumentError(() => key.VerifyPssDigest(sha, sha, -1, digest, pss));
        RequireArgumentError(() => key.VerifyV15Digest(sha, digest.AsSpan(1), v15));
        if (full)
            Require(key.VerifyPssDigest(sha, mgf, 20, digest, pssSha1), "Prepared PSS SHA-1 MGF.");
        else
            RequireUnsupported(() => key.VerifyPssDigest(sha, mgf, 20, digest, pssSha1));

        byte[] changed = [.. digest];
        changed[0] ^= 1;
        Require(!key.VerifyV15Digest(sha, changed, v15), "Prepared v1.5 accepted a changed digest.");
        Require(!key.VerifyPssDigest(sha, sha, 32, changed, pss), "Prepared PSS accepted a changed digest.");
        Require(key.VerifyV15Digest(sha, digest, v15) && key.VerifyPssDigest(sha, sha, 32, digest, pss),
                "A rejected digest changed the prepared key.");
        key.Dispose();
        key.Dispose();
        try
        {
            key.VerifyV15Digest(sha, digest, v15);
            throw new InvalidOperationException("Verified with a disposed key.");
        }
        catch (ObjectDisposedException) { }
        try
        {
            _ = key.PublicWork;
            throw new InvalidOperationException("Read work from a disposed key.");
        }
        catch (ObjectDisposedException) { }
    }

    private static void RequireArgumentError(Action operation)
    {
        try
        {
            operation();
            throw new InvalidOperationException("Invalid arguments accepted.");
        }
        catch (ArgumentException) { }
    }

    private static void RequireOverflow(Action operation)
    {
        try { operation(); }
        catch (OverflowException) { return; }
        throw new InvalidOperationException("Expected a native resource limit.");
    }

    private static void RequireUnsupported(Action operation)
    {
        try
        {
            operation();
            throw new InvalidOperationException("Disabled operation succeeded.");
        }
        catch (NotSupportedException error) when (error is not PlatformNotSupportedException)
        {
        }
    }

    private static void CheckScp11(bool enabled)
    {
        byte[] generator = Convert.FromHexString(
            "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
        byte[] doubled = Convert.FromHexString(
            "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978" +
            "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1");
        byte[] one = new byte[32];
        byte[] two = new byte[32];
        one[^1] = 1;
        two[^1] = 2;
        Require(Scp11Session.SupportsKeyLength(16) == enabled, "Unexpected SCP11 availability.");
        var parameters = new Scp11Parameters(Scp11Variant.C, 0x11, 0x3c, 16);
        Require(Scp11Transcript.ResponseSize(Scp11Curve.P256) == (enabled ? 86 : 0),
                "Unexpected SCP11 response size.");
        if (!enabled)
        {
            try
            {
                Scp11Session.PrepareHost(Scp11Curve.P256, parameters, generator);
                throw new InvalidOperationException("Disabled SCP11 prepared a command.");
            }
            catch (Scp11Exception error) when (error.Status == Unsupported)
            {
                return;
            }
        }

        try
        {
            Scp11Session.PrepareHost(Scp11Curve.P384, parameters, generator);
            throw new InvalidOperationException("SCP11 prepared a command using a mismatched point width.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid)
        {
        }

        var handshake = Scp11Session.PrepareHost(Scp11Curve.P256, parameters, generator);
        CheckScp11Transcript(handshake.CommandData, generator, one);
        int required = Scp11Session.CardReplySize(
            Scp11Curve.P256, parameters.KeyVersion, handshake.CommandData);
        Require(required == 86, "Unexpected SCP11 P-256 reply size.");
        Span<byte> reply = stackalloc byte[required];
        int calls = 0;
        Scp11Session cardForAuthorization = null;
        using var card = Scp11Session.CardReply(Scp11Curve.P256, parameters.KeyVersion,
            handshake.CommandData, doubled, one, ReadOnlySpan<byte>.Empty, generator,
            reply, out int replyLength, (header, body) =>
            {
                ++calls;
                if (body.SequenceEqual("deny"u8))
                {
                    cardForAuthorization.ProtectResponse(0x9000, ReadOnlySpan<byte>.Empty,
                        Span<byte>.Empty);
                    throw new Exception("SCP11 reentry unexpectedly succeeded.");
                }
                return header.Ins == 0xca && body.SequenceEqual("query"u8);
            });
        cardForAuthorization = card;
        using var host = handshake.Confirm(reply[..replyLength], 0x9000, generator, two, one);
        var header = new ApduCommandHeader(0x80, 0xca, 1, 2);
        Span<byte> wire = stackalloc byte[40];
        Span<byte> output = stackalloc byte[40];
        int requiredCommand = host.MessageCapacity(SecureMessageOperation.ProtectCommand, 5);
        int length = host.ProtectCommand(ref header, "query"u8, wire[..requiredCommand]);
        Require(host.ResponseNe(256) == 256, "SCP11 protected response exceeds the short APDU limit.");
        Require(length == requiredCommand, "SCP11 command sizing did not match the protected command.");
        // The delegate must stay live after the card reply initializer returns.
        GC.Collect();
        int requiredClear = card.MessageCapacity(SecureMessageOperation.UnprotectCommand, length);
        Require(card.UnprotectCommand(ref header, wire[..length], output[..requiredClear]) == 5 &&
                output[..5].SequenceEqual("query"u8), "Unexpected SCP11 command.");
        length = card.ProtectResponse(0x9000, "answer"u8, wire);
        Require(host.UnprotectResponse(0x9000, wire[..length], output) == 6 &&
                output[..6].SequenceEqual("answer"u8), "Unexpected SCP11 response.");
        length = host.ProtectCommand(ref header, "deny"u8, wire);
        try
        {
            card.UnprotectCommand(ref header, wire[..length], output);
            throw new InvalidOperationException("SCP11 policy accepted a denied command.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid)
        {
            Require(error.InnerException?.GetType() == typeof(InvalidOperationException) &&
                    error.InnerException.Message == "Cannot reenter an SCP11 session during authorization.",
                "SCP11 did not report the authorization reentry error.");
        }
        Require(calls == 2, "SCP11 policy missed a command.");
        host.Abort();
        try
        {
            host.ProtectCommand(ref header, "denied"u8, wire);
            throw new InvalidOperationException("Aborted SCP11 session accepted a command.");
        }
        catch (Scp11Exception error) when (error.Status == Invalid)
        {
        }
        card.Dispose();
        try
        {
            card.ProtectResponse(0x9000, "denied"u8, wire);
            throw new InvalidOperationException("Disposed SCP11 session accepted a call.");
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static void CheckScp03(bool enabled)
    {
        byte[] key = Convert.FromHexString("404142434445464748494a4b4c4d4e4f");
        byte[] hostChallenge = Convert.FromHexString("0102030405060708");
        byte[] cardChallenge = Convert.FromHexString("1112131415161718");
        Require(Scp03Session.SupportsImplementation(0x60) == enabled &&
            !Scp03Session.SupportsImplementation(0x80), "Unexpected SCP03 option support.");
        Require(Scp03Session.SupportsKeyLength(key.Length) == enabled,
            "Unexpected SCP03 availability.");
        var configuration = new Scp03Configuration(0x70, key, key);
        if (!enabled)
        {
            try
            {
                using var unavailable = Scp03Session.BeginHost(configuration, hostChallenge,
                    cardChallenge, new byte[8]);
                throw new InvalidOperationException("Disabled SCP03 initialized.");
            }
            catch (Scp03Exception error) when (error.Status == Unsupported)
            {
                return;
            }
        }

        Span<byte> protectedData = stackalloc byte[64];
        Span<byte> clearData = stackalloc byte[64];
        using var card = Scp03Session.BeginCard(
            configuration, hostChallenge, cardChallenge, clearData, out int cryptogramLength);
        using var derived = Scp03Keys.Derive(configuration, hostChallenge, cardChallenge);
        derived.Verify(ScpProof.Card, clearData[..cryptogramLength]);
        Require(derived.Cryptogram(ScpProof.Card).AsSpan().SequenceEqual(clearData[..cryptogramLength]),
            "Independent SCP03 card proof differs from the session proof.");
        using var host = Scp03Session.BeginHost(
            configuration, hostChallenge, cardChallenge, clearData[..cryptogramLength]);
        int count = host.WriteExternalAuthentication(0x84, 0x03, protectedData);
        byte[] commandChain = CheckScp03Keys(derived, protectedData[..count]);
        card.AcceptExternalAuthentication(new(0x84, 0x82, 0x03, 0), protectedData[..count]);
        host.FinishExternalAuthentication(0x9000);
        host.BeginRmac(0x30);
        card.BeginRmac(0x30);

        var header = new ApduCommandHeader(0x80, 0xca, 0x01, 0x02);
        var securedHeader = header;
        try
        {
            host.ProtectCommand(ref securedHeader, "command"u8, protectedData[..1]);
            throw new InvalidOperationException("SCP03 accepted a short output buffer.");
        }
        catch (Scp03Exception error) when (error.Status == Limit)
        {
            Require(securedHeader == header, "Failed SCP03 protection changed the command header.");
        }
        count = host.ProtectCommand(ref securedHeader, "command"u8, protectedData);
        byte[] encrypted = derived.Encrypt(ScpProof.Host, 1, "command"u8);
        var (tag, next) = derived.CommandMac(commandChain, securedHeader, encrypted);
        Require(protectedData[..encrypted.Length].SequenceEqual(encrypted) &&
            protectedData[encrypted.Length..count].SequenceEqual(tag), "SCP03 protected command differs.");
        Require(derived.DecryptInPlace(ScpProof.Host, 1, encrypted) == 7 &&
            encrypted.AsSpan(0, 7).SequenceEqual("command"u8), "SCP03 command decryption.");
        Require(host.ResponseNe(256) == 256, "SCP03 protected response exceeds the short APDU limit.");
        int length = card.UnprotectCommand(ref securedHeader, protectedData[..count], clearData);
        Require(securedHeader == header && clearData[..length].SequenceEqual("command"u8),
            "Unexpected SCP03 command.");
        count = card.ProtectResponse(0x9000, "response"u8, protectedData);
        encrypted = derived.Encrypt(ScpProof.Card, 1, "response"u8);
        Require(protectedData[..encrypted.Length].SequenceEqual(encrypted) &&
            protectedData[encrypted.Length..count].SequenceEqual(derived.ResponseMac(next, encrypted, 0x9000)),
            "SCP03 protected response differs.");
        Require(derived.DecryptInPlace(ScpProof.Card, 1, encrypted) == 8 &&
            encrypted.AsSpan(0, 8).SequenceEqual("response"u8), "SCP03 response decryption.");
        length = host.UnprotectResponse(0x9000, protectedData[..count], clearData);
        Require(clearData[..length].SequenceEqual("response"u8), "Unexpected SCP03 response.");

        host.EndRmac();
        card.EndRmac();
        host.Abort();
        try
        {
            host.BeginRmac(0x30);
            throw new InvalidOperationException("Aborted SCP03 session accepted R-MAC.");
        }
        catch (Scp03Exception error) when (error.Status == Invalid)
        {
        }
        host.Dispose();
        try
        {
            host.ProtectCommand(ref securedHeader, "command"u8, protectedData);
            throw new InvalidOperationException("Disposed SCP03 session accepted a call.");
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private static void CheckKbkdf(bool full)
    {
        const MacAlgorithm mac = MacAlgorithm.HmacSha256;
        foreach (var mode in Enum.GetValues<KbkdfMode>())
            Require(Kbkdf.IsAvailable(mac, mode) == full, $"KBKDF {mode} availability.");

        byte[] output = new byte[42];
        byte[] encoded = new byte[Kbkdf.GetFixedInputSize("label"u8.Length, "context"u8.Length) + 1];
        Array.Fill(encoded, (byte)0xa5);
        if (!full)
        {
            RequireUnsupported(() => Kbkdf.DeriveCounter(mac, default, default, default, default));
            RequireUnsupported(() => Kbkdf.WriteFixedInput("label"u8, "context"u8, output.Length, encoded));
            RequireUnsupported(() => Kbkdf.DeriveCounter(mac, "key"u8, default, "fixed"u8, output));
            RequireUnsupported(() => Kbkdf.DeriveFeedback(mac, "key"u8, "iv"u8, "fixed"u8, output));
            RequireUnsupported(() => Kbkdf.DerivePipeline(mac, "key"u8, "fixed"u8, output));
            Require(Array.TrueForAll(output, b => b == 0) && Array.TrueForAll(encoded, b => b == 0xa5),
                "Disabled KBKDF wrote output.");
            return;
        }

        RequireArgumentError(() => Kbkdf.DeriveCounter(mac, default, default, "fixed"u8, output));
        RequireArgumentError(() => Kbkdf.DeriveCounter(mac, "key"u8, default, "fixed"u8, default));
        Require(Array.TrueForAll(output, b => b == 0), "Empty KBKDF key changed output.");
        int written = Kbkdf.WriteFixedInput("label"u8, "context"u8, output.Length, encoded);
        var input = encoded.AsSpan(0, written);
        byte[] expectedInput = Convert.FromHexString("6c6162656c00636f6e7465787400000150");
        Require(written == encoded.Length - 1 && encoded[^1] == 0xa5 &&
            input.SequenceEqual(expectedInput), "KBKDF fixed input mismatch.");

        // SP 800-108r1 sections 4.1-4.3, computed independently with Python hmac.digest.
        Kbkdf.DeriveCounter(mac, "key"u8, input[..6], input[6..], output, KbkdfCounterWidth.Bits24);
        Require(output.AsSpan().SequenceEqual(Convert.FromHexString(
            "b8c7afdaa4f1ef75dc2f2cd780bd53820285a0e2252800a87af69b0870a60d186c84c70a8c6a9fec7622")),
            "KBKDF split counter mismatch.");
        Kbkdf.DeriveFeedback(mac, "key"u8, "iv"u8, input, output,
            KbkdfCounterWidth.Bits16, KbkdfCounterLocation.AfterIteration);
        Require(output.AsSpan().SequenceEqual(Convert.FromHexString(
            "025560391ef428bbf1fba867265610e749bf8586101e2b88a490a5d11a86d40b3e75fd976867597c5a43")),
            "KBKDF feedback mismatch.");
        Kbkdf.DerivePipeline(mac, "key"u8, input, output);
        byte[] expected = Convert.FromHexString(
            "deea5afcc2a9011391f46b5826a93445cc145aa46b30265f565caecd712f2ea365e7c7117b7f2dd46e6e");
        Require(output.AsSpan().SequenceEqual(expected), "KBKDF double-pipeline mismatch.");
        try
        {
            Kbkdf.DerivePipeline(mac, "key"u8, input, output, KbkdfCounterWidth.Bits8);
            throw new InvalidOperationException("KBKDF accepted a counter with no location.");
        }
        catch (ArgumentException)
        {
            Require(output.AsSpan().SequenceEqual(expected), "Rejected KBKDF call changed output.");
        }
        try
        {
            Kbkdf.WriteFixedInput("other"u8, "context"u8, output.Length, input[..^1]);
            throw new InvalidOperationException("KBKDF accepted a short destination.");
        }
        catch (ArgumentException)
        {
            Require(input.SequenceEqual(expectedInput), "Rejected fixed input write changed output.");
        }
        byte[] oversized = new byte[255 * 32 + 1];
        Array.Fill(oversized, (byte)0xa5);
        RequireKbkdfFailure(() => Kbkdf.DeriveCounter(mac, "key"u8, default, "fixed"u8,
            oversized, KbkdfCounterWidth.Bits8));
        Require(Array.TrueForAll(oversized, b => b == 0xa5), "Counter exhaustion changed output.");
        RequireKbkdfFailure(() => Kbkdf.DeriveCounter(mac, "key"u8, default, output, output));
        Require(output.AsSpan().SequenceEqual(expected),
            "KBKDF failed to reject overlapping output safely.");
    }

    private static void RequireKbkdfFailure(Action operation)
    {
        try { operation(); }
        catch (InvalidOperationException) { return; }
        throw new InvalidOperationException("Expected a native KBKDF failure.");
    }

    private static void CheckSskdf(bool full)
    {
        const DigestAlgorithm sha = DigestAlgorithm.Sha256;
        byte[] output = new byte[33];
        byte[] info = "context"u8.ToArray();
        ReadOnlyMemory<byte>[] parts = [info.AsMemory(0, 2), default, info.AsMemory(2)];
        Require(Sskdf.GetSize(sha) == (full ? 32 : 0), "SSKDF availability.");
        Require(Sskdf.MaxParts == Hkdf.MaxParts, "KDF fragment limits differ.");
        if (!full)
        {
            RequireUnsupported(() => Sskdf.Derive(sha, "z"u8, default, output));
            RequireUnsupported(() => Sskdf.DeriveParts(sha, "z"u8, parts, output));
            return;
        }
        byte[] expected = new byte[output.Length];
        Sskdf.Derive(sha, "z"u8, default, expected);
        Require(expected.AsSpan(0, 8).SequenceEqual(Convert.FromHexString("f52836d57a56f3c0")),
            "SSKDF mismatch.");
        Sskdf.DeriveParts(sha, "z"u8, [], output);
        Require(output.AsSpan().SequenceEqual(expected), "SSKDF empty list mismatch.");
        Sskdf.Derive(sha, "z"u8, info, expected);
        Sskdf.DeriveParts(sha, "z"u8, parts, output);
        Require(output.AsSpan().SequenceEqual(expected), "SSKDF ordered fragments mismatch.");
        var fragments = new ReadOnlyMemory<byte>[Sskdf.MaxParts + 1];
        fragments[Sskdf.MaxParts - 1] = info;
        Array.Clear(output);
        Sskdf.DeriveParts(sha, "z"u8, fragments.AsSpan(0, Sskdf.MaxParts), output);
        Require(output.AsSpan().SequenceEqual(expected), "SSKDF last fragment lost.");
        RequireArgumentError(() => Sskdf.DeriveParts(sha, "z"u8, fragments, output));
        RequireArgumentError(() => Sskdf.DeriveParts(sha, default, parts, output));
        RequireArgumentError(() => Sskdf.DeriveParts(sha, "z"u8, parts, []));
        RequireArgumentError(() => Sskdf.DeriveParts(sha, output, parts, output));
        RequireArgumentError(() => Sskdf.DeriveParts(sha, "z"u8, [info, output], output));
        Require(output.AsSpan().SequenceEqual(expected), "Rejected SSKDF changed output.");
    }

    private static void CheckHkdf(bool full)
    {
        const DigestAlgorithm sha = DigestAlgorithm.Sha256;
        foreach (var operation in Enum.GetValues<HkdfOperation>())
        {
            Require(Hkdf.GetSize(sha, operation) == (full ? 32 : 0), $"Unexpected {operation} size.");
            Require(Hkdf.GetSize(DigestAlgorithm.Md5, operation) == 0, "HKDF reported MD5 support.");
        }

        // RFC 5869 Appendix A.1
        byte[] ikm = new byte[22];
        Array.Fill(ikm, (byte)0x0b);
        byte[] salt = Convert.FromHexString("000102030405060708090a0b0c");
        byte[] info = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9");
        ReadOnlyMemory<byte>[] parts = [ikm.AsMemory(0, 7), default, ikm.AsMemory(7)];
        byte[] prk = new byte[33];
        byte[] output = new byte[42];
        if (!full)
        {
            RequireUnsupported(() => Hkdf.Extract(sha, salt, ikm, prk));
            RequireUnsupported(() => Hkdf.Expand(sha, prk, info, output));
            RequireUnsupported(() => Hkdf.Derive(sha, salt, ikm, info, output));
            RequireUnsupported(() => Hkdf.ExtractParts(sha, salt, parts, prk));
            RequireUnsupported(() => Hkdf.DeriveParts(sha, salt, parts, info, output));
            return;
        }

        prk[^1] = 0xa5;
        int written = Hkdf.Extract(sha, salt, ikm, prk);
        Require(written == 32 && prk[^1] == 0xa5 && prk.AsSpan(0, written).SequenceEqual(
            Convert.FromHexString("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")),
            "HKDF extract mismatch.");
        byte[] expected = Convert.FromHexString(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
        Hkdf.Expand(sha, prk.AsSpan(0, written), info, output);
        Require(output.AsSpan().SequenceEqual(expected), "HKDF expand mismatch.");
        Array.Clear(output);
        Hkdf.Derive(sha, salt, ikm, info, output);
        Require(output.AsSpan().SequenceEqual(expected), "HKDF derive mismatch.");
        byte[] split = new byte[33];
        split[^1] = 0xa5;
        Require(Hkdf.ExtractParts(sha, salt, parts, split) == written && split.AsSpan().SequenceEqual(prk),
            "Multipart extract mismatch or excess write.");
        Array.Clear(output);
        Hkdf.DeriveParts(sha, salt, parts, info, output);
        Require(output.AsSpan().SequenceEqual(expected), "Multipart derive mismatch.");
        Require(Hkdf.MaxParts == 128, "Unexpected HKDF parts limit.");
        var tooMany = new ReadOnlyMemory<byte>[Hkdf.MaxParts + 1];
        RequireArgumentError(() => Hkdf.ExtractParts(sha, salt, tooMany, output));
        RequireArgumentError(() => Hkdf.DeriveParts(sha, salt, tooMany, info, output));
        RequireArgumentError(() => Hkdf.ExtractParts(sha, salt, parts, output.AsSpan(0, 31)));
        RequireArgumentError(() => Hkdf.DeriveParts(sha, salt, parts, info, []));
        RequireArgumentError(() => Hkdf.ExtractParts(sha, salt, [output], output));
        RequireArgumentError(() => Hkdf.DeriveParts(sha, salt, [ikm, output], info, output));
        Require(output.AsSpan().SequenceEqual(expected), "Invalid multipart input changed output.");
        // RFC 5869 A.1 repeats a single byte, so also test the order of distinct parts.
        Hkdf.ExtractParts(sha, salt, [info.AsMemory(0, 3), info.AsMemory(3)], split);
        Hkdf.Extract(sha, salt, info, prk);
        Require(split.AsSpan().SequenceEqual(prk), "Reordered multipart input.");
        Hkdf.ExtractParts(sha, [], [], split);
        Hkdf.Extract(sha, [], [], prk);
        Require(split.AsSpan().SequenceEqual(prk), "No parts should mean empty input.");
        Hkdf.DeriveParts(sha, [], tooMany.AsSpan(0, Hkdf.MaxParts), info, split);
        Hkdf.Derive(sha, [], [], info, prk);
        Require(split.AsSpan().SequenceEqual(prk), "Empty multipart derivation mismatch.");
        try
        {
            Hkdf.Expand(sha, prk.AsSpan(0, 31), info, output);
            throw new InvalidOperationException("HKDF accepted a short pseudorandom key.");
        }
        catch (ArgumentException)
        {
            Require(output.AsSpan().SequenceEqual(expected), "Rejected HKDF call changed output.");
        }
    }

    private static void CheckKeyWrap(KeyWrapMode mode, bool full)
    {
        byte[] kek = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        Require(KeyWrap.CanWrap(mode, kek.Length) == full, "Unexpected wrap support.");
        Require(KeyWrap.CanUnwrap(mode, kek.Length) == full, "Unexpected unwrap support.");
        if (!full)
            return;
        byte[] key = mode == KeyWrapMode.Kw
            ? Convert.FromHexString("00112233445566778899AABBCCDDEEFF")
            : "seven!!"u8.ToArray();
        byte[] wrapped = new byte[KeyWrap.GetWrappedSize(mode, key.Length)];
        Require(KeyWrap.Wrap(mode, kek, key, wrapped) == wrapped.Length, "Wrong wrapped size.");
        if (mode == KeyWrapMode.Kw)
            Require(wrapped.AsSpan().SequenceEqual(
                Convert.FromHexString("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5")), "RFC 3394");
        byte[] result = new byte[KeyWrap.GetUnwrappedCapacity(mode, wrapped.Length)];
        Require(KeyWrap.TryUnwrap(mode, kek, wrapped, result, out int written) &&
            result.AsSpan(0, written).SequenceEqual(key), "Key unwrap mismatch.");
        wrapped[0] ^= 1;
        Require(!KeyWrap.TryUnwrap(mode, kek, wrapped, result, out written) &&
            written == 0 && Array.TrueForAll(result, b => b == 0), "Key rejection failed.");
    }

    private static void CheckPacket(AeadMode mode, bool full, bool shortTag)
    {
        byte[] key = new byte[16];
        byte[] nonce = new byte[12];
        nonce[0] = (byte)mode;
        key[0] = shortTag ? (byte)1 : (byte)0;
        byte[] ciphertext = new byte[4];
        bool prime = mode == AeadMode.EaxPrime;
        byte[] aad = prime ? [] : "aad"u8.ToArray();
        byte[] tag = new byte[shortTag ? 4 : 16];
        Require(Aead.CanSeal(mode, key.Length) == full, $"Unexpected {mode} seal support.");
        Require(Aead.CanOpen(mode, key.Length) == full, $"Unexpected {mode} open support.");
        if (!full)
        {
            RequireUnsupported(() => Aead.Seal(mode, key, nonce, aad, "text"u8, ciphertext, tag, shortTag));
            return;
        }
        Aead.Seal(mode, key, nonce, aad, "text"u8, ciphertext, tag, shortTag);
        byte[] plaintext = new byte[4];
        Require(Aead.TryOpen(mode, key, nonce, aad, ciphertext, tag, plaintext, shortTag) &&
            plaintext.AsSpan().SequenceEqual("text"u8), $"{mode} round trip failed.");
        tag[0] ^= 1;
        Require(!Aead.TryOpen(mode, key, nonce, aad, ciphertext, tag, plaintext, shortTag) &&
            Array.TrueForAll(plaintext, b => b == 0), $"{mode} failed to clear plaintext.");
    }

    private static byte[] StreamingMessage()
    {
        // Bytes 00 through ff followed by 00. Cross both hash block sizes.
        var input = new byte[257];
        for (int i = 0; i < 256; ++i)
            input[i] = (byte)i;
        return input;
    }

    private static void CheckIncrementalMacs(bool enabled, bool full)
    {
        // Independent Python hmac and cryptography CMAC results for the same split message.
        var input = StreamingMessage();
        byte[] key = Convert.FromHexString("0102030405060708090a0b0c0d0e0f10");
        foreach (var algorithm in Enum.GetValues<MacAlgorithm>())
        {
            byte[] expected = Convert.FromHexString(algorithm switch
            {
                MacAlgorithm.HmacSha1 => "cec012207cb819cccc00ca1d4070f21b155f3ecc",
                MacAlgorithm.HmacSha224 => "9e7bd398c3f6aeff2def0315fd7057a4e6a802a3ec311c942fca07c5",
                MacAlgorithm.HmacSha256 =>
                    "4f46fb5a869a0d3ce33197bbbb1eeac17c8b24571faaac0bab721dbfa21fe9ec",
                MacAlgorithm.HmacSha384 =>
                    "e5f421373aa6d8b72712d9ab06470b15913243923dcf5d57d49c589c9a9bcf86" +
                    "c1e4a87a927bf8025ef201b8e27036d2",
                MacAlgorithm.HmacSha512 =>
                    "11b88397e8c24d673327957ee226c48971ee514b84349017c39b550d9eb46f1c" +
                    "929f7b5f5302a0ad07b68efe70a0b316f08732f1a7319dbcf4130e0867798e7a",
                MacAlgorithm.AesCmac or MacAlgorithm.AesDynamicCmac => "8a6dd657db36d33d28a3170131298788",
                MacAlgorithm.DesCmac => "43d4505ef078fe7e",
                _ => throw new InvalidOperationException($"Missing {algorithm} streaming vector."),
            });
            bool available = algorithm == MacAlgorithm.AesDynamicCmac ? enabled : full;
            Require(IncrementalMac.GetSize(algorithm) == (available ? expected.Length : 0),
                $"Unexpected {algorithm} streaming availability.");
            if (algorithm == MacAlgorithm.AesDynamicCmac)
            {
                Require(Mac.GetVerificationSize(algorithm) == (full ? 16 : 0), "Dynamic CMAC verification availability.");
                if (full)
                {
                    RequireArgumentError(() => new IncrementalMac(algorithm, key.AsSpan(1)));
                    RequireArgumentError(() => Mac.Verify(algorithm, key, input, expected.AsSpan(1)));
                    Require(Mac.Verify(algorithm, key, input, expected), "Dynamic CMAC verification.");
                    Require(!Mac.Verify(algorithm, key, input.AsSpan(1), expected), "Dynamic CMAC mismatch.");
                }
            }
            if (!available)
            {
                RequireUnsupported(() => { using var unused = new IncrementalMac(algorithm, key); });
                continue;
            }

            using var mac = new IncrementalMac(algorithm, key);
            Require(mac.TagLengthInBytes == expected.Length, $"Wrong {algorithm} tag length.");
            if (algorithm is MacAlgorithm.AesCmac or MacAlgorithm.DesCmac)
            {
                var tag = new byte[expected.Length];
                Mac.Compute(algorithm, key, input, tag);
                Require(tag.AsSpan().SequenceEqual(expected), $"{algorithm} one-shot tag.");
                Require(Mac.Verify(algorithm, key, input, tag), $"{algorithm} verification.");
                tag[0] ^= 1;
                Require(!Mac.Verify(algorithm, key, input, tag), $"{algorithm} mismatch.");
                CheckChainedCmac(algorithm, key, input);
            }
            else
                RequireUnsupported(() => mac.SetIv(new byte[16]));

            mac.AppendData(input.AsSpan(0, 15));
            mac.AppendData(default);
            mac.AppendData(input.AsSpan(15));
            var output = new byte[expected.Length + 1];
            Array.Fill(output, (byte)0xa5);
            Require(!mac.TryFinish(output.AsSpan(0, expected.Length - 1), out int written) &&
                written == 0 && Array.TrueForAll(output, b => b == 0xa5),
                $"{algorithm} emitted a truncated tag.");
            Require(mac.Finish(output) == expected.Length && output[^1] == 0xa5 &&
                output.AsSpan(0, expected.Length).SequenceEqual(expected),
                $"Incremental {algorithm} mismatch after retry.");
            try
            {
                mac.AppendData(default);
                throw new InvalidOperationException($"Finished {algorithm} accepted more input.");
            }
            catch (ObjectDisposedException) { }
        }

        if (!full)
            return;
        using var empty = new IncrementalMac(MacAlgorithm.HmacSha256, default);
        Require(empty.TryFinish(input, out int size) && size == 32 &&
            input.AsSpan(0, size).SequenceEqual(Convert.FromHexString(
                "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad")),
            "HMAC with empty key and message failed.");
        using var interrupted = new IncrementalMac(MacAlgorithm.AesCmac, key);
        interrupted.AppendData(input);
        interrupted.Dispose();
        try
        {
            interrupted.SetIv(new byte[16]);
            throw new InvalidOperationException("Disposed CMAC accepted an IV.");
        }
        catch (ObjectDisposedException) { }
    }

    private static void CheckChainedCmac(MacAlgorithm algorithm, byte[] key, byte[] input)
    {
        // Chained CMAC on a nonempty message equals CMAC over D_K(iv) followed by the message.
        byte[] expected = Convert.FromHexString(algorithm == MacAlgorithm.AesCmac
            ? "ed3c4bb0562f55771d063b45371b889f" : "4382835041cf55e4");
        using var mac = new IncrementalMac(algorithm, key);
        var iv = new byte[expected.Length];
        Array.Fill(iv, (byte)0xa5);
        mac.AppendData(default);
        mac.SetIv(iv);
        try
        {
            mac.SetIv(iv.AsSpan(1));
            throw new InvalidOperationException("CMAC accepted a short IV.");
        }
        catch (ArgumentException) { }
        mac.AppendData(input.AsSpan(0, 1));
        bool rejected = false;
        try
        {
            mac.SetIv(new byte[iv.Length]);
        }
        catch (InvalidOperationException) { rejected = true; }
        Require(rejected, "CMAC accepted an IV after data.");
        mac.AppendData(input.AsSpan(1));
        Require(mac.Finish(iv) == expected.Length && iv.AsSpan().SequenceEqual(expected),
            $"Rejected IV changed the {algorithm} stream.");
    }

    private static void CheckBlake2(bool full)
    {
        foreach (var algorithm in Enum.GetValues<Blake2Algorithm>())
        {
            Require(IncrementalDigest.IsSupported(algorithm) == full, "BLAKE2 availability.");
            if (!full)
            {
                RequireUnsupported(() => new IncrementalDigest(algorithm, 16));
                continue;
            }
            RequireArgumentError(() => new IncrementalDigest(algorithm, 0));
            RequireArgumentError(() => new IncrementalDigest(algorithm, 16, new byte[65]));
            using var hash = new IncrementalDigest(algorithm, 16, "key"u8);
            hash.AppendData("a"u8);
            hash.AppendData("bc"u8);
            var output = new byte[17];
            output[^1] = 0xa5;
            var expected = Convert.FromHexString(algorithm == Blake2Algorithm.Blake2b
                ? "2cf02ae16ac225ee731f9d359d8a1c38" : "94fdf6f35b9999920dcdcaee361ad435");
            Require(!hash.TryFinish(output.AsSpan(0, 15), out int count) && count == 0,
                "BLAKE2 accepted a short buffer.");
            Require(hash.Finish(output) == 16 && output[^1] == 0xa5 &&
                output.AsSpan(0, 16).SequenceEqual(expected), "BLAKE2 digest mismatch.");
        }
    }

    private static void CheckIncrementalDigests(bool enabled, bool full)
    {
        // Independent Python hashlib results.
        var input = StreamingMessage();
        foreach (var algorithm in Enum.GetValues<DigestAlgorithm>())
        {
            byte[] expected = Convert.FromHexString(algorithm switch
            {
                DigestAlgorithm.Md5 => "d42685433727eed453d0c4cb52ff6541",
                DigestAlgorithm.Sha1 => "89d6d7a79dfc4c2588e5ba3726d163faa67c4249",
                DigestAlgorithm.Sha224 => "18e30b6ab754291770ae234bbd0832f0c5fcc29ec53f04451c11e7c3",
                DigestAlgorithm.Sha256 =>
                    "54acfbfedc4d8da40f76f275e1a98f10af8ef1fb9fb39e5a67a00aabcbe6597c",
                DigestAlgorithm.Sha384 =>
                    "601cf6212265e735247e224c5a4a323acfb6cf0fbf59b11bd4e7bcf3e5cba094" +
                    "89f9d0b1a5db70d3856864b22ecd180a",
                DigestAlgorithm.Sha512 =>
                    "b00ad21342988b64ec9a44cd800a8f022a3fbcc018b95b87d35d80134f7e47f6" +
                    "db8e69b2d79301121402b2cdb029e3e592a53128cb54a648e7dd240ac1162cb2",
                _ => throw new InvalidOperationException($"Missing {algorithm} streaming vector."),
            });
            bool available = full || (enabled && algorithm == DigestAlgorithm.Sha256);
            Require(IncrementalDigest.GetSize(algorithm) == (available ? expected.Length : 0),
                $"Unexpected {algorithm} streaming availability.");
            if (!available)
            {
                RequireUnsupported(() => { using var unused = new IncrementalDigest(algorithm); });
                continue;
            }

            using var digest = new IncrementalDigest(algorithm);
            Require(digest.HashLengthInBytes == expected.Length, $"Wrong {algorithm} length.");
            digest.AppendData(input.AsSpan(0, 63));
            digest.AppendData(default);
            digest.AppendData(input.AsSpan(63, 65));
            digest.AppendData(input.AsSpan(128));

            byte[] output = new byte[expected.Length + 1];
            Array.Fill(output, (byte)0xa5);
            Require(!digest.TryFinish(default, out int written) && written == 0,
                $"{algorithm} accepted an empty destination.");
            Require(!digest.TryFinish(output.AsSpan(0, expected.Length - 1), out written) &&
                written == 0 && Array.TrueForAll(output, b => b == 0xa5),
                $"{algorithm} changed a short destination.");
            Require(digest.Finish(output) == expected.Length && output[^1] == 0xa5 &&
                output.AsSpan(0, expected.Length).SequenceEqual(expected),
                $"Incremental {algorithm} mismatch after retry.");
            try
            {
                digest.AppendData(input);
                throw new InvalidOperationException($"Finalized {algorithm} accepted more input.");
            }
            catch (ObjectDisposedException) { }
            digest.Dispose();
        }

        if (!enabled)
            return;
        using var empty = new IncrementalDigest(DigestAlgorithm.Sha256);
        try
        {
            empty.Finish(default);
            throw new InvalidOperationException("SHA-256 accepted an empty destination.");
        }
        catch (ArgumentException) { }
        Require(empty.TryFinish(input, out int length) && length == 32 &&
            input.AsSpan(0, length).SequenceEqual(Convert.FromHexString(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")),
            "Empty SHA-256 message failed after retry.");

        using var interrupted = new IncrementalDigest(DigestAlgorithm.Sha256);
        interrupted.AppendData(input);
        interrupted.Dispose();
        try
        {
            interrupted.Finish(input);
            throw new InvalidOperationException("Disposed SHA-256 returned a digest.");
        }
        catch (ObjectDisposedException) { }
    }

    private static void CheckDigest()
    {
        Require(Digest.GetSize(DigestAlgorithm.Sha256) == 32, "Unexpected SHA-256 digest size.");
        byte[] output = new byte[33];
        output[^1] = 0xa5;
        byte[] expected = Convert.FromHexString(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        Require(Digest.Compute(DigestAlgorithm.Sha256, "abc"u8, output) == 32 &&
                output.AsSpan(0, 32).SequenceEqual(expected) && output[^1] == 0xa5,
            "SHA-256 did not write exactly the known digest.");
        try
        {
            Digest.Compute(DigestAlgorithm.Sha256, "abc"u8, output.AsSpan(0, 31));
            throw new InvalidOperationException("SHA-256 accepted a short output buffer.");
        }
        catch (ArgumentException)
        {
            Require(output.AsSpan(0, 32).SequenceEqual(expected),
                "The failed digest changed the output buffer.");
        }
    }

    private static void CheckSignature(byte[] publicKey, byte[] digest, byte[] signature)
    {
        Require(Ecdsa.VerifyDigest(EcCurve.P256, publicKey, digest, signature),
            "The P-256 fixture signature did not verify.");
        RequireArgumentError(() => Ecdsa.VerifyDigest(EcCurve.P256, publicKey, [], signature));
        Require(!Ecdsa.VerifyDigest(EcCurve.P256, [], digest, signature), "Accepted empty ECDSA key.");
        Require(!Ecdsa.VerifyDigest(EcCurve.P256, publicKey, digest, []), "Accepted empty ECDSA signature.");
        signature[^1] ^= 1;
        Require(!Ecdsa.VerifyDigest(EcCurve.P256, publicKey, digest, signature),
            "P-256 verification accepted a changed signature.");
        Require(!Ecdsa.VerifyDigest(EcCurve.P256, publicKey.AsSpan(1), digest, signature),
            "P-256 verification accepted a malformed public key.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }
}
