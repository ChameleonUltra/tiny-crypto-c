// SPDX-License-Identifier: GPL-2.0-or-later
//! Publish and read immutable X.509 certificate and trust-anchor snapshots.
//!
//! Allocate slots in caller-owned storage and keep their record arrays and DER
//! immutable for the life of the store. Use at least two slots for replacement.
//! Each old reader holds a slot until it drops. An empty publication is a
//! snapshot with no anchors. Applications authorize and persist trust changes
//! before publishing them.

use super::cursor::read_native;
use crate::{status, Error};
use core::{
    cell::UnsafeCell,
    marker::PhantomData,
    mem::MaybeUninit,
    ptr::{self, NonNull},
    slice,
};
use tiny_crypto_c_sys as sys;

pub use super::source::{AnchorRecord, CandidateSource, CertificateDer};

/// Caller-owned storage for one snapshot. Keep it in the store until it closes.
pub struct Slot {
    snapshot: UnsafeCell<sys::TC_X509_store_snapshot>,
    array: UnsafeCell<MaybeUninit<sys::TC_X509_store_array>>,
}

impl Slot {
    /// Reserve an empty slot for a record.
    pub const fn new() -> Self {
        Self {
            snapshot: UnsafeCell::new(sys::TC_X509_store_snapshot {
                source: sys::TC_X509_store_source {
                    context: ptr::null_mut(),
                    candidate_count: 0,
                    anchor_count: 0,
                    candidate: None,
                    anchor: None,
                },
                readers: 0,
                state: sys::TC_snapshot_state_TC_SNAPSHOT_FREE,
            }),
            array: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }
}

impl Default for Slot {
    fn default() -> Self {
        Self::new()
    }
}

/// A bounded store. Calls and readers stay on the same thread.
///
/// Publishing and dropping readers can happen in either order. Record slices
/// must outlive the store. A forgotten reader can hold a slot until the store
/// closes.
///
/// ```compile_fail
/// use tiny_crypto_rust::x509::store::Store;
///
/// fn shorten_records<'a, 'slots, 'records>(
///     store: &'a Store<'slots, 'static>,
/// ) -> &'a Store<'slots, 'records> {
///     store
/// }
/// ```
pub struct Store<'slots, 'records> {
    slots: &'slots [Slot],
    native: UnsafeCell<sys::TC_X509_store>,
    // Publication through a shared reference makes the record lifetime invariant.
    records: PhantomData<UnsafeCell<CandidateSource<'records>>>,
}

impl<'slots, 'records> Store<'slots, 'records> {
    /// Use the supplied slots for publishing immutable views of certificate records.
    pub fn new(slots: &'slots mut [Slot]) -> Self {
        // The exclusive borrow also lets callers reopen a previously used arena.
        for slot in slots.iter_mut() {
            *slot = Slot::new();
        }
        Self {
            slots,
            native: UnsafeCell::new(sys::TC_X509_store {
                current: ptr::null_mut(),
                revision: 0,
            }),
            records: PhantomData,
        }
    }

    /// Return the publication revision associated with this view.
    pub fn revision(&self) -> usize {
        // SAFETY: No callback or other thread mutates the store during a call.
        unsafe { (*self.native.get()).revision }
    }

    /// Publish records at the revision the caller authorized and persisted.
    ///
    /// A stale revision returns `Error::Invalid`. A full slot arena or an
    /// exhausted revision counter returns `Error::Limit`. In either case,
    /// the current snapshot and existing readers stay valid.
    ///
    /// ```compile_fail,E0597
    /// use tiny_crypto_rust::x509::store::{CandidateSource, CertificateDer, Store};
    ///
    /// fn publish_short_lived(store: &Store<'_, 'static>) {
    ///     let bytes = [0x30, 0];
    ///     let candidates = [CertificateDer::new(&bytes)];
    ///     store.publish(store.revision(), CandidateSource {
    ///         candidates: &candidates,
    ///         anchors: &[],
    ///     }).unwrap();
    /// }
    /// ```
    pub fn publish(
        &self,
        expected_revision: usize,
        records: CandidateSource<'records>,
    ) -> Result<(), Error> {
        let revision = self.revision();
        if expected_revision != revision {
            return Err(Error::Invalid);
        }
        if revision == usize::MAX {
            return Err(Error::Limit);
        }
        let slot = self
            .slots
            .iter()
            .find(|slot| {
                // SAFETY: Only an unused slot can receive new records.
                unsafe { (*slot.snapshot.get()).state == sys::TC_snapshot_state_TC_SNAPSHOT_FREE }
            })
            .ok_or(Error::Limit)?;
        let array = slot.array.get().cast::<sys::TC_X509_store_array>();
        let snapshot = slot.snapshot.get();
        // SAFETY: Both descriptors are stable in the caller's borrowed arena.
        unsafe { array.write(records.native()) };
        // SAFETY: The initialized array descriptor stays in its slot for the source lifetime.
        let source = read_native(|out| unsafe { sys::TC_X509_store_array_source(array, out) })?;
        // SAFETY: Only a free snapshot receives this source and its stable backing records.
        status(unsafe { sys::TC_X509_store_prepare(snapshot, &source) })?;
        // SAFETY: The store and prepared slot are distinct and publication is synchronous.
        let result = status(unsafe {
            sys::TC_X509_store_publish(self.native.get(), expected_revision, snapshot)
        });
        if result.is_err() {
            // SAFETY: Failed publication leaves the prepared slot owned by this call.
            status(unsafe { sys::TC_X509_store_discard(snapshot) })?;
        }
        result
    }

    /// Acquire the current snapshot, or return `None` before publication.
    pub fn acquire(&self) -> Result<Option<Read<'_>>, Error> {
        let mut snapshot = ptr::null_mut();
        // SAFETY: The store retains its current slot and writes the acquired pointer separately.
        let result = unsafe { sys::TC_X509_store_acquire(self.native.get(), &mut snapshot) };
        if result == sys::TC_result_TC_RESULT_END {
            return Ok(None);
        }
        status(result)?;
        Ok(Some(Read {
            snapshot: NonNull::new(snapshot).ok_or(Error::NativeFailure)?,
            store: PhantomData,
        }))
    }
}

/// A reader keeps its snapshot available across later publications.
pub struct Read<'store> {
    snapshot: NonNull<sys::TC_X509_store_snapshot>,
    store: PhantomData<&'store Slot>,
}

impl Read<'_> {
    /// Borrow this snapshot's record arrays until this handle is released.
    ///
    /// ```compile_fail,E0505
    /// use tiny_crypto_rust::x509::store::Read;
    ///
    /// fn release_early(reader: Read<'_>) {
    ///     let records = reader.records();
    ///     drop(reader);
    ///     assert!(records.anchors.is_empty());
    /// }
    /// ```
    pub fn records(&self) -> CandidateSource<'_> {
        // SAFETY: Only publish can set the context. It points at this slot's native
        // array, and the acquired reference keeps the slot unchanged.
        let array = unsafe {
            let context = (*self.snapshot.as_ptr()).source.context;
            &*context.cast::<sys::TC_X509_store_array>()
        };
        // SAFETY: The descriptor borrows valid Rust slices of transparent records.
        unsafe {
            CandidateSource {
                candidates: slice::from_raw_parts(array.candidates.cast(), array.candidate_count),
                anchors: slice::from_raw_parts(array.anchors.cast(), array.anchor_count),
            }
        }
    }
}

impl Drop for Read<'_> {
    fn drop(&mut self) {
        // SAFETY: Each handle is created by one successful acquire and released once.
        let _ = unsafe { sys::TC_X509_store_release(self.snapshot.as_ptr()) };
    }
}
