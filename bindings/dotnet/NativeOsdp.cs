// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

internal static unsafe partial class NativeOsdp
{
    internal static NativeWorkspaceStorage CreateStorage()
    {
        NativeAbi.CheckAbi();
        nuint size = TC_FFI_osdp_sc_session_size();
        nuint alignment = TC_FFI_osdp_sc_session_alignment();
        if (size == 0 || alignment == 0)
            throw new NotSupportedException("The native library does not enable OSDP Secure Channel.");
        return NativeWorkspaceStorage.CreateSession(size, alignment, TC_FFI_osdp_sc_clear, Check);
    }

    internal static int CiphertextSize(int plaintext)
    {
        NativeAbi.CheckAbi();
        nuint ciphertext;
        Check(TC_FFI_osdp_sc_ciphertext_size((nuint)plaintext, &ciphertext));
        return checked((int)ciphertext);
    }

    internal static bool UsesInstallationKey(NativeWorkspaceStorage storage)
    {
        var workspace = storage.View();
        byte active;
        int result = TC_FFI_osdp_sc_uses_installation_key(&workspace, &active);
        GC.KeepAlive(storage);
        Check(result);
        return active != 0;
    }

    internal static void StartController(NativeWorkspaceStorage storage,
        OsdpKeySource source,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> random)
    {
        var workspace = storage.View();
        fixed (byte* keyPointer = key)
        fixed (byte* randomPointer = random)
        {
            int result = TC_FFI_osdp_sc_acu_start(&workspace,
                source,
                new NativeBytes(keyPointer, key.Length),
                new NativeBytes(randomPointer, random.Length));
            GC.KeepAlive(storage);
            Check(result);
        }
    }

    internal static void StartPeripheral(NativeWorkspaceStorage storage,
        OsdpKeySource source,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> acuRandom,
        ReadOnlySpan<byte> pdRandom,
        Span<byte> proof)
    {
        var workspace = storage.View();
        fixed (byte* keyPointer = key)
        fixed (byte* acuRandomPointer = acuRandom)
        fixed (byte* pdRandomPointer = pdRandom)
        fixed (byte* proofPointer = proof)
        {
            int result = TC_FFI_osdp_sc_pd_start(&workspace,
                source,
                new NativeBytes(keyPointer, key.Length),
                new NativeBytes(acuRandomPointer, acuRandom.Length),
                new NativeBytes(pdRandomPointer, pdRandom.Length),
                Buffer(proofPointer, proof.Length));
            GC.KeepAlive(storage);
            Check(result);
        }
    }

    internal static void VerifyPeripheral(NativeWorkspaceStorage storage,
        ReadOnlySpan<byte> random,
        ReadOnlySpan<byte> peerProof,
        Span<byte> proof)
    {
        var workspace = storage.View();
        fixed (byte* randomPointer = random)
        fixed (byte* peerProofPointer = peerProof)
        fixed (byte* proofPointer = proof)
        {
            int result = TC_FFI_osdp_sc_acu_verify(&workspace,
                new NativeBytes(randomPointer, random.Length),
                new NativeBytes(peerProofPointer, peerProof.Length),
                Buffer(proofPointer, proof.Length));
            GC.KeepAlive(storage);
            Check(result);
        }
    }

    internal static void CompletePeripheral(NativeWorkspaceStorage storage,
        ReadOnlySpan<byte> proof,
        Span<byte> rmac)
    {
        var workspace = storage.View();
        fixed (byte* proofPointer = proof)
        fixed (byte* rmacPointer = rmac)
        {
            int result = TC_FFI_osdp_sc_pd_complete(&workspace,
                new NativeBytes(proofPointer, proof.Length),
                Buffer(rmacPointer, rmac.Length));
            GC.KeepAlive(storage);
            Check(result);
        }
    }

    internal static void CompleteController(NativeWorkspaceStorage storage, ReadOnlySpan<byte> rmac)
    {
        var workspace = storage.View();
        fixed (byte* rmacPointer = rmac)
        {
            int result = TC_FFI_osdp_sc_acu_complete(&workspace, new NativeBytes(rmacPointer, rmac.Length));
            GC.KeepAlive(storage);
            Check(result);
        }
    }

    internal static void Seal(NativeWorkspaceStorage storage,
        ReadOnlySpan<byte> prefix,
        ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext,
        Span<byte> tag)
    {
        var workspace = storage.View();
        fixed (byte* prefixPointer = prefix)
        fixed (byte* plaintextPointer = plaintext)
        fixed (byte* ciphertextPointer = ciphertext)
        fixed (byte* tagPointer = tag)
        {
            int result = TC_FFI_osdp_sc_seal(&workspace,
                new NativeBytes(prefixPointer, prefix.Length),
                new NativeBytes(plaintextPointer, plaintext.Length),
                Buffer(ciphertextPointer, ciphertext.Length),
                Buffer(tagPointer, tag.Length));
            GC.KeepAlive(storage);
            Check(result);
        }
    }

    internal static int Open(NativeWorkspaceStorage storage,
        ReadOnlySpan<byte> prefix,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        Span<byte> plaintext)
    {
        var workspace = storage.View();
        fixed (byte* prefixPointer = prefix)
        fixed (byte* ciphertextPointer = ciphertext)
        fixed (byte* tagPointer = tag)
        fixed (byte* plaintextPointer = plaintext)
        {
            nuint written;
            int result = TC_FFI_osdp_sc_open(&workspace,
                new NativeBytes(prefixPointer, prefix.Length),
                new NativeBytes(ciphertextPointer, ciphertext.Length),
                new NativeBytes(tagPointer, tag.Length),
                Buffer(plaintextPointer, plaintext.Length),
                &written);
            GC.KeepAlive(storage);
            Check(result);
            return checked((int)written);
        }
    }

    private static NativeWorkspace Buffer(byte* data, int capacity) =>
        new() { Data = data, Capacity = (nuint)capacity };

    private static void Check(int result)
    {
        switch (result)
        {
            case FfiStatus.Ok: return;
            case FfiStatus.Limit: throw new OsdpBufferTooSmallException();
            case FfiStatus.State: throw new InvalidOperationException("The OSDP session is in the wrong phase for this operation.");
            case FfiStatus.Auth: throw new OsdpAuthenticationException();
            default: throw FfiStatus.Failure(result, "OSDP");
        }
    }

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_acu_start(NativeWorkspace* workspace,
        OsdpKeySource source,
        NativeBytes key,
        NativeBytes random);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_pd_start(NativeWorkspace* workspace,
        OsdpKeySource source,
        NativeBytes key,
        NativeBytes acuRandom,
        NativeBytes pdRandom,
        NativeWorkspace proof);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_acu_verify(NativeWorkspace* workspace,
        NativeBytes random,
        NativeBytes peerProof,
        NativeWorkspace proof);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_pd_complete(NativeWorkspace* workspace,
        NativeBytes proof,
        NativeWorkspace rmac);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_acu_complete(NativeWorkspace* workspace, NativeBytes rmac);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_seal(NativeWorkspace* workspace,
        NativeBytes prefix,
        NativeBytes plaintext,
        NativeWorkspace ciphertext,
        NativeWorkspace tag);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_open(NativeWorkspace* workspace,
        NativeBytes prefix,
        NativeBytes ciphertext,
        NativeBytes tag,
        NativeWorkspace plaintext,
        nuint* written);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial nuint TC_FFI_osdp_sc_session_size();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial nuint TC_FFI_osdp_sc_session_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_clear(NativeWorkspace* workspace);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_uses_installation_key(NativeWorkspace* workspace, byte* active);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    private static partial int TC_FFI_osdp_sc_ciphertext_size(nuint plaintext, nuint* ciphertext);
}
