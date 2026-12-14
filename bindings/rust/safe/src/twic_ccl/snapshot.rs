// SPDX-License-Identifier: GPL-2.0-or-later
use super::{ccl_status, CclError, Fascn, Publication};
#[cfg(tc_capability = "twic-ccl-index-source")]
use super::{Index, KeySource};
use crate::{span, Error};
#[cfg(tc_capability = "twic-ccl-index-source")]
use core::cell::{RefCell, RefMut};
use core::{
    cell::UnsafeCell,
    marker::PhantomData,
    mem::MaybeUninit,
    ptr::{self, NonNull},
};
use tiny_crypto_c_sys as sys;

/// Storage for a staged, current or retired list. The store borrows the slots
/// so a native reader can keep a stable reference until it is released.
pub struct SnapshotSlot<'image> {
    native: UnsafeCell<sys::TC_TWIC_CCL_snapshot>,
    image: UnsafeCell<sys::TC_bytes>,
    borrowed: PhantomData<&'image mut ()>,
}

const EMPTY_SLOT: sys::TC_TWIC_CCL_snapshot = sys::TC_TWIC_CCL_snapshot {
    index: sys::TC_TWIC_CCL_index {
        source: sys::TC_TWIC_CCL_source {
            context: ptr::null_mut(),
            count: 0,
            read: None,
        },
    },
    metadata: sys::TC_TWIC_CCL_metadata {
        published_at: 0,
        received_at: 0,
    },
    readers: 0,
    state: sys::TC_snapshot_state_TC_SNAPSHOT_FREE,
};

impl SnapshotSlot<'_> {
    /// Initialize a vacant cancellation list snapshot slot.
    pub const fn new() -> Self {
        Self {
            native: UnsafeCell::new(EMPTY_SLOT),
            image: UnsafeCell::new(sys::TC_bytes {
                data: ptr::null(),
                length: 0,
            }),
            borrowed: PhantomData,
        }
    }
}

impl Default for SnapshotSlot<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// A publication store backed by caller-owned slots.
///
/// Use two or more slots to stage a replacement while a list is current.
/// Held readers keep their slot until dropped. All store operations are
/// synchronous, and the store and its handles are confined to one thread.
///
/// ```
/// use tiny_crypto_rust::twic_ccl::{CclError, Publication, SnapshotSlot, SnapshotStore};
///
/// # fn main() -> Result<(), CclError> {
/// let verified_image = [0x11; 25];
/// let mut slots = [SnapshotSlot::new(), SnapshotSlot::new()];
/// let lists = SnapshotStore::new(&mut slots);
/// let revision = lists.revision();
/// let publication = Publication { published_at: 100, received_at: 101 };
/// let replacement = lists.prepare(&verified_image, 64, publication)?;
/// // Persist the verified image and publication floor before publishing.
/// replacement.publish(revision)?;
/// assert!(lists.acquire()?.contains(&verified_image, 1)?);
/// # Ok(())
/// # }
/// ```
pub struct SnapshotStore<'slots, 'image> {
    native: UnsafeCell<sys::TC_TWIC_CCL_store>,
    slots: &'slots [SnapshotSlot<'image>],
    #[cfg(tc_capability = "twic-ccl-index-source")]
    operation: RefCell<()>,
}

impl<'slots, 'image> SnapshotStore<'slots, 'image> {
    /// Borrow the slots and start without an active list.
    pub fn new(slots: &'slots mut [SnapshotSlot<'image>]) -> Self {
        for slot in slots.iter_mut() {
            *slot = SnapshotSlot::new();
        }
        Self {
            native: UnsafeCell::new(sys::TC_TWIC_CCL_store {
                current: ptr::null_mut(),
                revision: 0,
            }),
            slots,
            #[cfg(tc_capability = "twic-ccl-index-source")]
            operation: RefCell::new(()),
        }
    }

    /// Revision to pass when publishing a candidate.
    pub fn revision(&self) -> usize {
        // SAFETY: Only publication changes the revision, synchronously on this thread.
        unsafe { (*self.native.get()).revision }
    }

    /// Stage a sorted key image tied to a completed, authenticated import.
    ///
    /// The packed image must remain readable for the lifetime of the slots.
    /// The application checks freshness and persists the image and rollback
    /// floor before calling [PreparedSnapshot::publish].
    pub fn prepare(
        &self,
        packed_keys: &'image [u8],
        max_records: usize,
        publication: Publication,
    ) -> Result<PreparedSnapshot<'_, 'slots, 'image>, CclError> {
        #[cfg(tc_capability = "twic-ccl-index-source")]
        let _operation = self.begin_operation()?;
        let slot = self.free_slot()?;
        // SAFETY: Only a free slot can change its descriptor. The C index borrows it
        // until the slot is recycled, and its bytes are bound by 'image.
        unsafe { *slot.image.get() = span(packed_keys) };
        let mut index = MaybeUninit::uninit();
        // SAFETY: The slot holds the descriptor at a stable address and the index is fresh.
        ccl_status(unsafe {
            sys::tc_twic_ccl_index_from_memory(slot.image.get(), max_records, index.as_mut_ptr())
        })?;
        // SAFETY: A successful import initializes the entire index descriptor.
        let index = unsafe { index.assume_init() };
        self.stage(slot, &index, publication)
    }

    /// Validate and stage sorted keys from caller-owned random-access storage.
    ///
    /// The store borrows the source for its lifetime. Give each candidate its
    /// own source, which may reuse a read buffer. Keep the key at each position
    /// unchanged. Callbacks must return without panicking. Calls to prepare,
    /// acquire, publish or look up in this store from a source callback return
    /// [`Error::Argument`]. The same freshness and persistence steps as
    /// [`Self::prepare`] apply before publishing.
    ///
    /// ```
    /// use tiny_crypto_rust::twic_ccl::{
    ///     CclError, Fascn, KeySource, Publication, SnapshotSlot, SnapshotStore, SourceError,
    /// };
    ///
    /// struct Storage([[u8; 25]; 2]);
    ///
    /// impl KeySource for Storage {
    ///     fn read_key(&mut self, position: usize) -> Result<&Fascn, SourceError> {
    ///         self.0.get(position).ok_or(SourceError)
    ///     }
    /// }
    ///
    /// # fn main() -> Result<(), CclError> {
    /// let mut storage = Storage([[0x11; 25], [0x22; 25]]);
    /// let mut slots = [SnapshotSlot::new(), SnapshotSlot::new()];
    /// let store = SnapshotStore::new(&mut slots);
    /// let publication = Publication { published_at: 100, received_at: 101 };
    /// let candidate = store.prepare_source(&mut storage, 2, 64, publication)?;
    /// // Persist the verified list and publication floor before publishing.
    /// candidate.publish(store.revision())?;
    /// assert!(store.acquire()?.contains(&[0x11; 25], 2)?);
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(tc_capability = "twic-ccl-index-source")]
    pub fn prepare_source<S: KeySource>(
        &self,
        source: &'image mut S,
        count: usize,
        max_records: usize,
        publication: Publication,
    ) -> Result<PreparedSnapshot<'_, 'slots, 'image>, CclError> {
        let _operation = self.begin_operation()?;
        let slot = self.free_slot()?;
        // The slot borrows the source for 'image, independently of the index
        // descriptor, which the native snapshot copies during staging.
        let index = Index::from_source(source, count, max_records)?;
        self.stage(slot, index.native(), publication)
    }

    fn free_slot(&self) -> Result<&SnapshotSlot<'image>, CclError> {
        self.slots
            .iter()
            // SAFETY: Staging inspects initialized slot states synchronously before mutation.
            .find(|slot| unsafe {
                (*slot.native.get()).state == sys::TC_snapshot_state_TC_SNAPSHOT_FREE
            })
            .ok_or(Error::Limit.into())
    }

    fn stage<'store>(
        &'store self,
        slot: &'store SnapshotSlot<'image>,
        index: &sys::TC_TWIC_CCL_index,
        publication: Publication,
    ) -> Result<PreparedSnapshot<'store, 'slots, 'image>, CclError> {
        // SAFETY: Only the free slot is writable. Staging copies both descriptors.
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_store_prepare(slot.native.get(), index, &publication.native())
        })?;
        Ok(PreparedSnapshot {
            store: self,
            slot,
            prepared: true,
        })
    }

    #[cfg(tc_capability = "twic-ccl-index-source")]
    fn begin_operation(&self) -> Result<RefMut<'_, ()>, CclError> {
        // A source callback has exclusive access to its source. Keep other
        // operations from reentering it or replacing the slot being searched.
        self.operation
            .try_borrow_mut()
            .map_err(|_| Error::Argument.into())
    }

    /// Hold the current snapshot until the returned reader is dropped.
    pub fn acquire(&self) -> Result<Snapshot<'_, 'slots, 'image>, CclError> {
        #[cfg(tc_capability = "twic-ccl-index-source")]
        let _operation = self.begin_operation()?;
        let mut slot = ptr::null_mut();
        // SAFETY: The store owns all slots and the retained reader borrows the store.
        ccl_status(unsafe { sys::TC_TWIC_CCL_store_acquire(self.native.get(), &mut slot) })?;
        let slot = NonNull::new(slot).ok_or(Error::NativeFailure)?;
        Ok(Snapshot {
            slot,
            #[cfg(tc_capability = "twic-ccl-index-source")]
            store: self,
            #[cfg(not(tc_capability = "twic-ccl-index-source"))]
            store: PhantomData,
        })
    }
}

impl Drop for SnapshotStore<'_, '_> {
    fn drop(&mut self) {
        for slot in self.slots {
            // SAFETY: All live handles borrow the store, so only forgotten handles can remain.
            unsafe {
                *slot.native.get() = EMPTY_SLOT;
                *slot.image.get() = sys::TC_bytes {
                    data: ptr::null(),
                    length: 0,
                };
            }
        }
    }
}

/// A validated candidate. Dropping it discards an unpublished list.
pub struct PreparedSnapshot<'store, 'slots, 'image> {
    store: &'store SnapshotStore<'slots, 'image>,
    slot: &'store SnapshotSlot<'image>,
    prepared: bool,
}

impl PreparedSnapshot<'_, '_, '_> {
    /// Publish at the observed revision. Failure leaves the current list
    /// in place and discards this candidate.
    pub fn publish(mut self, revision: usize) -> Result<(), CclError> {
        #[cfg(tc_capability = "twic-ccl-index-source")]
        let _operation = self.store.begin_operation()?;
        // SAFETY: Consuming the candidate gives publication sole access to its staged slot.
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_store_publish(
                self.store.native.get(),
                revision,
                self.slot.native.get(),
            )
        })?;
        self.prepared = false;
        Ok(())
    }
}

impl Drop for PreparedSnapshot<'_, '_, '_> {
    fn drop(&mut self) {
        if self.prepared {
            // SAFETY: An unpublished handle exclusively owns its staged slot.
            unsafe { sys::TC_TWIC_CCL_store_discard(self.slot.native.get()) };
        }
    }
}

/// A retained reader for one published list. A replacement marks it stale.
pub struct Snapshot<'store, 'slots, 'image> {
    slot: NonNull<sys::TC_TWIC_CCL_snapshot>,
    #[cfg(tc_capability = "twic-ccl-index-source")]
    store: &'store SnapshotStore<'slots, 'image>,
    #[cfg(not(tc_capability = "twic-ccl-index-source"))]
    store: PhantomData<&'store SnapshotStore<'slots, 'image>>,
}

impl Snapshot<'_, '_, '_> {
    /// Look up one FASC-N. A retired reader returns [CclError::Stale].
    pub fn contains(&self, fascn: &Fascn, max_reads: usize) -> Result<bool, CclError> {
        #[cfg(tc_capability = "twic-ccl-index-source")]
        let _operation = self.store.begin_operation()?;
        let mut listed = 0;
        // SAFETY: This reader pins the index and its source throughout the lookup.
        ccl_status(unsafe {
            sys::TC_TWIC_CCL_snapshot_contains(
                self.slot.as_ptr(),
                span(fascn),
                max_reads,
                &mut listed,
            )
        })?;
        Ok(listed != 0)
    }

    /// Publication metadata associated with this reader's list.
    pub fn publication(&self) -> Publication {
        // SAFETY: The reader prevents reuse of its slot, keeping metadata immutable.
        let metadata = unsafe { &(*self.slot.as_ptr()).metadata };
        Publication {
            published_at: metadata.published_at,
            received_at: metadata.received_at,
        }
    }
}

impl Drop for Snapshot<'_, '_, '_> {
    fn drop(&mut self) {
        // SAFETY: If a callback drops another reader of this slot, the reader
        // performing the lookup still holds it.
        unsafe { sys::TC_TWIC_CCL_store_release(self.slot.as_ptr()) };
    }
}
