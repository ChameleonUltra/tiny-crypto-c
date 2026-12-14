// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>An immutable, owned copy of the records in one store revision.
/// Records alone establish no trust. Each accessor returns a separate DER copy.</summary>
public sealed class X509StoreRecords
{
    internal readonly ReadOnlyMemory<byte>[] Anchors, Candidates, Crls;

    internal unsafe X509StoreRecords(NativeTrust records)
    {
        Anchors = Copy(records.Anchors, records.AnchorCount);
        Candidates = Copy(records.Candidates, records.CandidateCount);
        Crls = Copy(records.Crls, records.CrlCount);
    }

    private static unsafe ReadOnlyMemory<byte>[] Copy(NativeBytes* list, nuint count)
    {
        if (count == 0)
            return Array.Empty<ReadOnlyMemory<byte>>();
        var result = new ReadOnlyMemory<byte>[checked((int)count)];
        for (int i = 0; i < result.Length; ++i)
            result[i] = new ReadOnlySpan<byte>(list[i].Data, checked((int)list[i].Length)).ToArray();
        return result;
    }

    /// <summary>Number of trust anchors. Zero means validation has no trusted root.</summary>
    public int AnchorCount => Anchors.Length;

    /// <summary>Number of untrusted candidate certificates.</summary>
    public int CandidateCount => Candidates.Length;

    /// <summary>Number of certificate revocation lists.</summary>
    public int CrlCount => Crls.Length;

    /// <summary>Copy the anchor at a zero-based index.</summary>
    /// <param name="index">Zero-based index in this record collection.</param>
    /// <returns>Independent copy of the selected DER bytes.</returns>
    public byte[] CopyAnchor(int index) => Anchors[index].ToArray();

    /// <summary>Copy the candidate at a zero-based index.</summary>
    /// <param name="index">Zero-based index in this record collection.</param>
    /// <returns>Independent copy of the selected DER bytes.</returns>
    public byte[] CopyCandidate(int index) => Candidates[index].ToArray();

    /// <summary>Copy the revocation list at a zero-based index.</summary>
    /// <param name="index">Zero-based index in this record collection.</param>
    /// <returns>Independent copy of the selected DER bytes.</returns>
    public byte[] CopyCrl(int index) => Crls[index].ToArray();
}

/// <summary>Publishes bounded snapshots of certificate and CRL records.</summary>
/// <remarks>Calls on one store are serialized. Authorize and persist trust changes before
/// publication. Existing readers keep their original snapshot until disposal.</remarks>
public sealed unsafe class X509TrustStore : IDisposable
{
    // Locking the SafeHandle keeps its address live throughout each native call.
    private readonly NativeWorkspaceStorage storage;
    private bool closed;
    private nuint leases;

    /// <summary>Reserve slots, each holding up to bytesPerSlot combined DER bytes.
    /// Use at least two slots to replace a current publication.</summary>
    /// <param name="slots">Number of revisions that can be held concurrently.</param>
    /// <param name="bytesPerSlot">Combined DER byte limit for one revision.</param>
    /// <exception cref="NotSupportedException">The installed library lacks the selected operation.</exception>
    /// <exception cref="ArgumentOutOfRangeException">A slot count or byte capacity is zero.</exception>
    public X509TrustStore(nuint slots, nuint bytesPerSlot)
    {
        ArgumentOutOfRangeException.ThrowIfZero(slots);
        ArgumentOutOfRangeException.ThrowIfZero(bytesPerSlot);
        NativeAbi.CheckAbi();
        nuint alignment = NativeCrypto.TC_FFI_x509_store_alignment();
        if (alignment == 0)
            throw new NotSupportedException("X.509 trust snapshots are unavailable.");
        nuint size = NativeCrypto.TC_FFI_x509_store_size(slots, bytesPerSlot);
        if (size == 0)
            throw new ArgumentException("Invalid X.509 store capacity.");
        storage = NativeWorkspaceStorage.CreateSession(size, alignment,
            workspace => NativeCrypto.TC_FFI_x509_store_init(workspace, slots, bytesPerSlot),
            status => FfiStatus.Check(status, "X.509 store initialization"));
    }

    /// <summary>Copy records into a free slot. Pass null to prepare removal of all trust.
    /// Dispose the returned update to discard it if unpublished.</summary>
    /// <param name="trust">Records to copy, or null to clear trust.</param>
    /// <returns>Disposable staged update. Publish it to make this revision visible.</returns>
    /// <exception cref="OverflowException">All slots are busy or the records exceed capacity.</exception>
    public Prepared Prepare(ValidationTrust? trust)
    {
        if (trust is null)
            return new Prepared(this, null);

        return PrepareRecords(trust.Anchors, trust.Candidates, trust.Crls);
    }

    /// <summary>Stage a previously copied snapshot, including records with no trust anchors.</summary>
    /// <param name="records">Managed snapshot to copy into a free slot.</param>
    /// <returns>Disposable staged update. Publish it to make this revision visible.</returns>
    /// <exception cref="ArgumentNullException">The snapshot is null.</exception>
    public Prepared PrepareRecords(X509StoreRecords records)
    {
        ArgumentNullException.ThrowIfNull(records);
        return PrepareRecords(records.Anchors, records.Candidates, records.Crls);
    }

    /// <summary>Copy up to 32 anchors, 128 untrusted candidates and 128 CRLs into a free slot.
    /// Omit the anchors to remove trust while retaining other records. Omit all lists to clear it.</summary>
    /// <param name="anchors">Up to 32 explicitly trusted DER certificates. Empty removes trust.</param>
    /// <param name="candidates">Up to 128 untrusted DER certificates.</param>
    /// <param name="crls">Up to 128 DER revocation lists.</param>
    /// <returns>Disposable staged update. Publish it to make this revision visible.</returns>
    /// <exception cref="OverflowException">All slots are busy or the records exceed capacity.</exception>
    public Prepared PrepareRecords(ReadOnlySpan<ReadOnlyMemory<byte>> anchors = default,
        ReadOnlySpan<ReadOnlyMemory<byte>> candidates = default,
        ReadOnlySpan<ReadOnlyMemory<byte>> crls = default)
    {
        ValidationTrust.CheckCounts(anchors.Length, candidates.Length, crls.Length);
        return NativeTrust.WithRecords(anchors, candidates, crls, default, this,
            static (store, records) => new Prepared(store, records));
    }

    /// <summary>Borrow the current snapshot, or return null before the first publication.</summary>
    /// <returns>A disposable lease on the current revision, or null before first publication.</returns>
    /// <exception cref="ObjectDisposedException">The store is closed.</exception>
    public Reader? Acquire()
    {
        lock (storage)
        {
            ObjectDisposedException.ThrowIf(closed, this);
            var view = storage.View();
            nuint slot, revision;
            NativeTrust records;
            int status = NativeCrypto.TC_FFI_x509_store_acquire(&view, &slot, &revision, &records);
            if (status == FfiStatus.End)
                return null;
            FfiStatus.Check(status, "X.509 store acquisition");
            try
            {
                var reader = new Reader(this, slot, revision, records);
                leases++;
                return reader;
            }
            catch
            {
                NativeCrypto.TC_FFI_x509_store_release(&view, slot);
                throw;
            }
        }
    }

    /// <summary>Stop new operations. Existing readers can still copy their snapshot.
    /// The final lease frees the storage.</summary>
    public void Dispose()
    {
        lock (storage)
        {
            closed = true;
            if (leases == 0)
                storage.Dispose();
        }
    }

    private void EndLease()
    {
        if (--leases == 0 && closed)
            storage.Dispose();
    }

    /// <summary>A pending trust change. Publish once or dispose to discard.</summary>
    public sealed class Prepared : IDisposable
    {
        private readonly X509TrustStore store;
        private readonly nuint slot;
        private bool active;

        internal Prepared(X509TrustStore store, NativeTrust* records)
        {
            this.store = store;
            lock (store.storage)
            {
                ObjectDisposedException.ThrowIf(store.closed, store);
                var view = store.storage.View();
                nuint index;
                FfiStatus.Check(NativeCrypto.TC_FFI_x509_store_prepare(&view, records, &index),
                    "X.509 store preparation");
                slot = index;
                active = true;
                store.leases++;
            }
        }

        /// <summary>Publish if the current revision matches (initially zero). Returns false
        /// on a stale revision and leaves this update available for review or disposal.</summary>
        /// <param name="expectedRevision">
        /// Current revision expected by the writer. Use zero for first publication.
        /// </param>
        /// <returns>
        /// True on publication. A revision mismatch returns false and keeps the update staged.
        /// </returns>
        /// <exception cref="ObjectDisposedException">The pending update or the store is closed.</exception>
        public bool Publish(nuint expectedRevision)
        {
            lock (store.storage)
            {
                ObjectDisposedException.ThrowIf(!active, this);
                ObjectDisposedException.ThrowIf(store.closed, store);
                var view = store.storage.View();
                int status = NativeCrypto.TC_FFI_x509_store_publish(&view, slot, expectedRevision);
                if (status == FfiStatus.Stale)
                    return false;
                FfiStatus.Check(status, "X.509 store publication");
                active = false;
                store.EndLease();
                return true;
            }
        }

        /// <summary>Return an unpublished slot to the store.</summary>
        public void Dispose()
        {
            lock (store.storage)
            {
                if (!active)
                    return;
                var view = store.storage.View();
                FfiStatus.Check(NativeCrypto.TC_FFI_x509_store_discard(&view, slot), "X.509 store discard");
                active = false;
                store.EndLease();
            }
        }
    }

    /// <summary>Holds a snapshot across updates until disposal.</summary>
    public sealed class Reader : IDisposable
    {
        private readonly X509TrustStore store;
        private readonly nuint slot;
        private readonly NativeTrust records;
        private X509StoreRecords? snapshot;
        private ValidationTrust? trust;
        private bool released;

        internal Reader(X509TrustStore store, nuint slot, nuint revision, NativeTrust records)
        {
            this.store = store;
            this.slot = slot;
            this.records = records;
            Revision = revision;
        }

        /// <summary>Store revision at acquisition.</summary>
        public nuint Revision { get; }

        /// <summary>Return the managed snapshot, including any records without anchors.
        /// The first call copies the records. The result survives disposal.</summary>
        /// <returns>Managed copy of all records, independent of this reader’s lifetime.</returns>
        /// <exception cref="ObjectDisposedException">The reader has released this revision.</exception>
        public X509StoreRecords CopyRecords()
        {
            lock (store.storage)
            {
                ObjectDisposedException.ThrowIf(released, this);
                return snapshot ??= new X509StoreRecords(records);
            }
        }

        /// <summary>Return a cached validation set independent of this lease.
        /// Returns null if this revision has no anchors, even if other records exist.</summary>
        /// <returns>Reusable trust set or null when the revision has no anchors.</returns>
        /// <exception cref="ObjectDisposedException">The reader has released this revision.</exception>
        public ValidationTrust? CopyTrust()
        {
            lock (store.storage)
            {
                ObjectDisposedException.ThrowIf(released, this);
                if (records.AnchorCount == 0)
                    return null;
                snapshot ??= new X509StoreRecords(records);
                return trust ??= new ValidationTrust(snapshot.Anchors, snapshot.Candidates, snapshot.Crls);
            }
        }

        /// <summary>Release this snapshot so the store can reuse a retired slot.</summary>
        public void Dispose()
        {
            lock (store.storage)
            {
                if (released)
                    return;
                var view = store.storage.View();
                FfiStatus.Check(NativeCrypto.TC_FFI_x509_store_release(&view, slot), "X.509 store release");
                released = true;
                snapshot = null;
                trust = null;
                store.EndLease();
            }
        }
    }
}

internal static unsafe partial class NativeCrypto
{
    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_x509_store_size(nuint slots, nuint bytesPerSlot);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial nuint TC_FFI_x509_store_alignment();

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_store_init(NativeWorkspace* store,
        nuint slots, nuint bytesPerSlot);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_store_prepare(NativeWorkspace* store,
        NativeTrust* records, nuint* slot);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_store_discard(NativeWorkspace* store, nuint slot);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_store_publish(NativeWorkspace* store,
        nuint slot, nuint expectedRevision);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_store_acquire(NativeWorkspace* store,
        nuint* slot, nuint* revision, NativeTrust* records);

    [LibraryImport(NativeAbi.Library)]
    [UnmanagedCallConv(CallConvs = new[] { typeof(CallConvCdecl) })]
    internal static partial int TC_FFI_x509_store_release(NativeWorkspace* store, nuint slot);
}
