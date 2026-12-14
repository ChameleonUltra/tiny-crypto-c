// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
#nullable enable
using System;

namespace OpenPhysical.TinyCryptoNet;

/// <summary>A newer cancellation list superseded this reader or the proposed publication.</summary>
public sealed class TwicCclStaleException : InvalidOperationException
{
    internal TwicCclStaleException() : base("A newer TWIC list is current. Acquire it and repeat the check.") { }
}

/// <summary>Serializes updates and lookups on a bounded set of owned cancellation lists.</summary>
/// <remarks>Authenticate list contents and metadata before publication. Persist the rollback floor
/// separately. Dispose all readers and pending changes to make their slots reusable.</remarks>
public sealed unsafe class TwicCclStore : IDisposable
{
    private readonly NativeWorkspaceStorage storage;
    private bool closed;
    private nuint leases;

    /// <summary>Reserve fixed slots. At least two slots are needed to replace a current list.</summary>
    public TwicCclStore(int slots, int recordsPerSlot)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(slots);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(recordsPerSlot);
        NativeAbi.CheckAbi();
        storage = TwicCcl.Allocate(NativeCrypto.TC_FFI_twic_ccl_store_size((nuint)slots, (nuint)recordsPerSlot),
            NativeCrypto.TC_FFI_twic_ccl_store_alignment());
        try
        {
            var view = storage.View();
            TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_store_init(&view, (nuint)slots, (nuint)recordsPerSlot));
        }
        catch
        {
            storage.Dispose();
            throw;
        }
    }

    /// <summary>Stage sorted 25-byte keys in a free zero-based slot. Times are Unix seconds.
    /// The store copies the image. Dispose the result to discard an unpublished change.</summary>
    public Prepared Prepare(int slot, ReadOnlySpan<byte> image, ulong publishedAt, ulong receivedAt)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(slot);
        lock (storage)
        {
            ObjectDisposedException.ThrowIf(closed, this);
            var prepared = new Prepared(this, (nuint)slot);
            var view = storage.View();
            fixed (byte* bytes = image)
                TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_store_prepare(&view, (nuint)slot,
                    new(bytes, image.Length), publishedAt, receivedAt));
            leases++;
            return prepared;
        }
    }

    /// <summary>Acquire the current revision, or return null before the first publication.</summary>
    public Reader? Acquire()
    {
        lock (storage)
        {
            ObjectDisposedException.ThrowIf(closed, this);
            var view = storage.View();
            nuint slot, revision;
            ulong published, received;
            int status = NativeCrypto.TC_FFI_twic_ccl_store_acquire(&view, &slot, &revision, &published, &received);
            if (status == FfiStatus.Unavailable) return null;
            TwicCcl.Check(status);
            try
            {
                var reader = new Reader(this, slot, revision, published, received);
                leases++;
                return reader;
            }
            catch
            {
                NativeCrypto.TC_FFI_twic_ccl_store_release(&view, slot);
                throw;
            }
        }
    }

    /// <summary>Prevent new acquisitions and publications. The final lease wipes and frees storage.</summary>
    public void Dispose()
    {
        lock (storage)
        {
            closed = true;
            if (leases == 0) TwicCcl.Release(storage);
        }
    }

    private void EndLease()
    {
        if (--leases == 0 && closed) TwicCcl.Release(storage);
    }

    /// <summary>One staged update. A successful publication consumes it.</summary>
    public sealed class Prepared : IDisposable
    {
        private readonly TwicCclStore store;
        private readonly nuint slot;
        private bool ended;

        internal Prepared(TwicCclStore store, nuint slot)
        {
            this.store = store;
            this.slot = slot;
        }

        /// <summary>Publish against the expected revision (initially zero). A revision mismatch returns
        /// false and leaves the proposal staged. An older publication raises TwicCclStaleException.</summary>
        public bool Publish(nuint expectedRevision)
        {
            lock (store.storage)
            {
                ObjectDisposedException.ThrowIf(ended, this);
                ObjectDisposedException.ThrowIf(store.closed, store);
                var view = store.storage.View();
                int status = NativeCrypto.TC_FFI_twic_ccl_store_publish(&view, slot, expectedRevision);
                if (status == FfiStatus.Invalid) return false;
                TwicCcl.Check(status);
                ended = true;
                store.EndLease();
                return true;
            }
        }

        /// <summary>Discard the staged update unless already published.</summary>
        public void Dispose()
        {
            lock (store.storage)
            {
                if (ended) return;
                var view = store.storage.View();
                TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_store_discard(&view, slot));
                ended = true;
                store.EndLease();
            }
        }
    }

    /// <summary>One acquired list. After replacement, reacquire the current list before deciding.</summary>
    public sealed class Reader : IDisposable
    {
        private readonly TwicCclStore store;
        private readonly nuint slot;
        private bool released;

        internal Reader(TwicCclStore store, nuint slot, nuint revision, ulong published, ulong received)
        {
            this.store = store;
            this.slot = slot;
            Revision = revision;
            PublishedAt = published;
            ReceivedAt = received;
        }

        /// <summary>Zero-based storage slot held by this reader.</summary>
        public int Slot => checked((int)slot);
        /// <summary>Revision when the reader was acquired.</summary>
        public nuint Revision { get; }
        /// <summary>Trusted publication timestamp in Unix seconds.</summary>
        public ulong PublishedAt { get; }
        /// <summary>Time retrieval completed in Unix seconds.</summary>
        public ulong ReceivedAt { get; }

        /// <summary>Check an exact binary FASC-N under a read budget.</summary>
        /// <exception cref="TwicCclStaleException">The list has been replaced.</exception>
        public bool Contains(ReadOnlySpan<byte> fascn, int maxReads)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(maxReads);
            lock (store.storage)
            {
                ObjectDisposedException.ThrowIf(released, this);
                var view = store.storage.View();
                uint listed;
                fixed (byte* id = fascn)
                    TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_snapshot_contains(&view,
                        slot, new(id, fascn.Length), (nuint)maxReads, &listed));
                return listed != 0;
            }
        }

        /// <summary>Release the slot, including after a stale lookup.</summary>
        public void Dispose()
        {
            lock (store.storage)
            {
                if (released) return;
                var view = store.storage.View();
                TwicCcl.Check(NativeCrypto.TC_FFI_twic_ccl_store_release(&view, slot));
                released = true;
                store.EndLease();
            }
        }
    }
}
