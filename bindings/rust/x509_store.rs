// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Publish bounded copies of certificate, anchor and CRL lists.
//!
//! Authorize and persist a replacement before publishing it. Each reader
//! keeps one immutable revision available until it drops. The store and its
//! leases stay on one thread, and lifecycle calls never invoke user callbacks.

use super::{
    ffi,
    parse::{check, workspace, Storage, BAD_LAYOUT},
    validation::{Trust, UtcTime},
};
pub use super::{parse::Error, validation::Records};
use std::mem::MaybeUninit;

/// Owns a stable native allocation. Use two or more slots for replacements.
/// Moving this handle preserves the allocation. The raw workspace pointer
/// keeps the handle and its borrowed leases neither Send nor Sync.
///
/// ```compile_fail,E0277
/// use tiny_crypto_host::x509_store::Store;
/// fn require_sync<T: Sync>() {}
/// require_sync::<Store>();
/// ```
pub struct Store {
    // Keep the allocation alive without forming another mutable slice over
    // the store while a reader might borrow DER in an occupied slot.
    _storage: Storage,
    native: ffi::TC_FFI_workspace,
}

impl Store {
    /// Total bytes for the native store, including metadata. Returns None
    /// when the profile or requested capacities cannot support this store.
    pub fn size(slots: usize, bytes_per_slot: usize) -> Option<usize> {
        // SAFETY: Scalar size query.
        let size = unsafe { ffi::TC_FFI_x509_store_size(slots, bytes_per_slot) };
        (size != 0).then_some(size)
    }

    /// Each slot holds up to `bytes_per_slot` bytes across all three lists.
    pub fn new(slots: usize, bytes_per_slot: usize) -> Result<Self, Error> {
        if slots == 0 || bytes_per_slot == 0 {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        // SAFETY: Constant query with no pointer arguments.
        let alignment = unsafe { ffi::TC_FFI_x509_store_alignment() };
        if alignment == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        let size = Self::size(slots, bytes_per_slot).ok_or(Error(ffi::TC_FFI_LIMIT))?;
        let mut storage = Storage::new(size, alignment)?;
        let native = workspace(storage.as_mut_slice());
        // SAFETY: This allocation is new, aligned and exclusive to the store.
        check(unsafe { ffi::TC_FFI_x509_store_init(&native, slots, bytes_per_slot) })?;
        Ok(Self {
            _storage: storage,
            native,
        })
    }

    /// Copy DER into a free slot. An empty publication removes all anchors.
    /// Returns TC_FFI_LIMIT if every slot is busy or the records do not fit.
    pub fn prepare(&self, records: Records<'_>) -> Result<Prepared<'_>, Error> {
        let mut slot = 0;
        records.with_native(|lists| {
            // SAFETY: All lists stay live until the copy completes. Only the
            // store mutates its metadata and free slots, on this thread.
            check(unsafe { ffi::TC_FFI_x509_store_prepare(&self.native, lists, &mut slot) })
        })?;
        Ok(Prepared {
            store: self,
            slot: Some(slot),
        })
    }

    /// None means no revision has ever been published. A published empty
    /// list still returns a reader with a revision.
    pub fn acquire(&self) -> Result<Option<Reader<'_>>, Error> {
        let (mut slot, mut revision) = (0, 0);
        let mut records = MaybeUninit::uninit();
        // SAFETY: Separate outputs and a stable allocation. Acquisition
        // changes bookkeeping without modifying any previously leased DER.
        let status = unsafe {
            ffi::TC_FFI_x509_store_acquire(
                &self.native,
                &mut slot,
                &mut revision,
                records.as_mut_ptr(),
            )
        };
        if status == ffi::TC_FFI_END {
            return Ok(None);
        }
        check(status)?;
        let lease = Lease { store: self, slot };
        // SAFETY: Successful acquisition initializes the descriptor. The
        // lists remain immutable until release. Reader drops its views before
        // its lease and exposes them only for the duration of a reader borrow.
        unsafe {
            let lists = records.assume_init();
            Ok(Some(Reader {
                revision,
                anchors: borrow_list(
                    lists.anchors,
                    lists.anchor_count,
                    ffi::TC_FFI_VALIDATION_MAX_ANCHORS,
                )?,
                candidates: borrow_list(
                    lists.candidates,
                    lists.candidate_count,
                    ffi::TC_FFI_VALIDATION_MAX_CANDIDATES,
                )?,
                crls: borrow_list(lists.crls, lists.crl_count, ffi::TC_FFI_VALIDATION_MAX_CRLS)?,
                _lease: lease,
            }))
        }
    }
}

/// A staged copy. Dropping it before publication discards the slot.
#[must_use = "publish the prepared records or discard them"]
pub struct Prepared<'store> {
    store: &'store Store,
    slot: Option<usize>,
}

impl Prepared<'_> {
    /// Publish against the revision that was approved, initially zero.
    /// TC_FFI_STALE leaves this copy staged for review. Success ends the lease.
    pub fn publish(&mut self, expected_revision: usize) -> Result<(), Error> {
        let slot = self.slot.ok_or(Error(ffi::TC_FFI_ARGUMENT))?;
        // SAFETY: This lease exclusively controls the prepared slot.
        check(unsafe {
            ffi::TC_FFI_x509_store_publish(&self.store.native, slot, expected_revision)
        })?;
        self.slot = None;
        Ok(())
    }
}

impl Drop for Prepared<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            // SAFETY: A successful publication clears the slot handle. A
            // failed publication leaves it prepared until this single discard.
            unsafe { ffi::TC_FFI_x509_store_discard(&self.store.native, slot) };
        }
    }
}

struct Lease<'store> {
    store: &'store Store,
    slot: usize,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        // SAFETY: Each successful acquisition creates one non-cloneable
        // lease. Its store still exists and its borrowed views have ended.
        unsafe { ffi::TC_FFI_x509_store_release(&self.store.native, self.slot) };
    }
}

/// One stable snapshot. Drop the reader to release its slot for reuse.
///
/// ```compile_fail,E0505
/// use tiny_crypto_host::{x509_store::Reader, validation::UtcTime};
/// fn release_early(reader: Reader<'_>, at: UtcTime) {
///     let trust = reader.trust(at);
///     drop(reader);
///     let _ = trust.validate_certificate(&[]);
/// }
/// ```
///
/// ```compile_fail,E0515
/// use tiny_crypto_host::x509_store::Reader;
/// fn retain_anchor<'a>(reader: Reader<'a>) -> &'a [u8] {
///     reader.records().anchors[0]
/// }
/// ```
pub struct Reader<'store> {
    revision: usize,
    anchors: Vec<&'store [u8]>,
    candidates: Vec<&'store [u8]>,
    crls: Vec<&'store [u8]>,
    // Fields are dropped in declaration order. Release the slot last.
    _lease: Lease<'store>,
}

impl Reader<'_> {
    /// Return the publication revision associated with this view.
    pub fn revision(&self) -> usize {
        self.revision
    }

    /// Views expire with this reader, including when a new revision exists.
    pub fn records(&self) -> Records<'_> {
        Records {
            anchors: &self.anchors,
            candidates: &self.candidates,
            crls: &self.crls,
        }
    }

    /// Start with strict validation and required revocation evidence.
    /// An empty anchor list causes validation to fail.
    pub fn trust(&self, at: UtcTime) -> Trust<'_> {
        let mut trust = Trust::new(&self.anchors, at);
        trust.candidates = &self.candidates;
        trust.crls = &self.crls;
        trust
    }
}

// The caller must hold an acquired lease for all uses of the returned slices.
unsafe fn borrow_list<'a>(
    data: *const ffi::TC_FFI_bytes,
    count: usize,
    limit: u32,
) -> Result<Vec<&'a [u8]>, Error> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > limit as usize || data.is_null() {
        return Err(BAD_LAYOUT);
    }
    // SAFETY: The acquired descriptor identifies count initialized spans.
    let records = unsafe { std::slice::from_raw_parts(data, count) };
    records
        .iter()
        .map(|record| {
            if record.data.is_null() || record.length > isize::MAX as usize {
                return Err(BAD_LAYOUT);
            }
            // SAFETY: The native store owns these immutable bytes until release.
            Ok(unsafe { std::slice::from_raw_parts(record.data, record.length) })
        })
        .collect()
}
