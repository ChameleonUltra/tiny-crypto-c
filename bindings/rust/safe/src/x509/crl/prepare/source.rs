// SPDX-License-Identifier: GPL-2.0-or-later
//! Scan a CRL from a random-access source in bounded steps.

use super::{
    prepared, status, sys, Error, HeldState, MaybeUninit, PhantomData, PrepareLimits, PreparedCrl,
    Scratch, Storage, StorageLease, Target,
};

/// The source could not read the requested bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadError;

/// A random-access source over one fixed view of a file or flash region.
///
/// Keep the bytes unchanged through the last step. The destination is
/// scratch borrowed only for this call. A callback must not panic.
pub trait Source {
    /// Complete length of the CertificateList in bytes.
    fn length(&self) -> u64;

    /// Fill the destination from offset and return the byte count.
    /// A short read fails the job with [`Error::Io`].
    fn read_at(&mut self, offset: u64, destination: &mut [u8]) -> Result<usize, ReadError>;
}

unsafe extern "C" fn read<S: Source>(
    context: *mut core::ffi::c_void,
    offset: u64,
    destination: *mut u8,
    length: usize,
) -> sys::TC_status {
    // SAFETY: The job exclusively borrows the source and its initialized window.
    // Native code calls only with a nonempty range inside that window.
    let source = unsafe { &mut *context.cast::<S>() };
    // SAFETY: The reader lends an initialized, writable window separate from the source.
    let destination = unsafe { core::slice::from_raw_parts_mut(destination, length) };
    match source.read_at(offset, destination) {
        Ok(count) if count == length => sys::TC_result_TC_RESULT_OK,
        _ => sys::TC_result_TC_RESULT_ERROR,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Whether the operation has finished or can be resumed with more work.
pub enum Progress {
    /// More work is needed. Resume with the same state.
    Pending,
    /// Refill the work budget before retrying. The job made no progress.
    NeedsWork,
    /// The operation finished and the result is available.
    Complete,
}

enum Phase {
    Scanning,
    Complete,
    Failed,
}

/// An active CRL scan, with exclusive access to source and temporary scratch.
pub struct Preparation<'record, 'scan, S> {
    held: HeldState<'record>,
    storage: StorageLease<'record>,
    targets: &'record [Target<'record>],
    phase: Phase,
    _scan: PhantomData<&'scan mut S>,
}

impl<'record, 'scan, S: Source> Preparation<'record, 'scan, S> {
    /// Read the CRL layout, issuer, extensions and signature metadata.
    ///
    /// Keep source contents stable through scanning. Dropping this job clears the
    /// native state, and finishing it releases source and temporary scratch.
    pub fn begin<const DEPTH: usize, const OIDS: usize>(
        source: &'scan mut S,
        targets: &'record [Target<'record>],
        limits: PrepareLimits,
        storage: Storage<'record>,
        scratch: &'scan mut Scratch<'_, DEPTH, OIDS>,
        work: &mut usize,
    ) -> Result<Self, Error> {
        let storage = storage.into_lease();
        let source = sys::TC_source {
            length: source.length(),
            context: core::ptr::from_mut(source).cast(),
            read: Some(read::<S>),
        };
        let workspace = storage.workspace(scratch);
        let mut job = MaybeUninit::uninit();
        // SAFETY: Native copies the source descriptor and borrows the caller's storage.
        status(unsafe {
            sys::TC_X509_crl_prepare_begin(
                &source,
                targets.as_ptr().cast(),
                targets.len(),
                &limits.native(),
                &workspace,
                work,
                job.as_mut_ptr(),
            )
        })?;
        // The native begin operation initializes the job pointer on success.
        let held = HeldState {
            // SAFETY: Successful initialization published the job handle into the held storage.
            job: unsafe { job.assume_init() },
            _storage: PhantomData,
        };
        Ok(Self {
            held,
            storage,
            targets,
            phase: Phase::Scanning,
            _scan: PhantomData,
        })
    }

    /// Scan up to `max_entries` entries and hash up to `max_bytes` bytes
    /// around the entries. Both bounds must be positive.
    ///
    /// `NeedsWork` means the preflight check made no progress. A limit or
    /// read failure during the scan ends the job. Start a new job after
    /// such a failure. The limits on source reads span all steps.
    pub fn step(
        &mut self,
        max_entries: usize,
        max_bytes: usize,
        work: &mut usize,
    ) -> Result<Progress, Error> {
        if max_entries == 0 || max_bytes == 0 {
            return Err(Error::Argument);
        }
        match self.phase {
            Phase::Complete => return Ok(Progress::Complete),
            Phase::Failed => return Err(Error::Argument),
            Phase::Scanning => {}
        }
        let before = *work;
        let mut complete = 0;
        // SAFETY: All native job borrows remain held and only this step writes to it.
        let result = status(unsafe {
            sys::TC_X509_crl_prepare_step(
                self.held.job,
                max_entries,
                max_bytes,
                work,
                &mut complete,
            )
        });
        match result {
            Ok(()) if complete == 0 => Ok(Progress::Pending),
            Ok(()) => {
                self.phase = Phase::Complete;
                Ok(Progress::Complete)
            }
            // Native charges the storage preflight before advancing the scan.
            Err(Error::Limit) if *work == before => Ok(Progress::NeedsWork),
            Err(error) => {
                self.phase = Phase::Failed;
                Err(error)
            }
        }
    }

    /// Extract the prepared record and release source and temporary scratch.
    ///
    /// Call after `Progress::Complete`. An unfinished job is dropped and
    /// returns `Error::Argument`.
    pub fn finish(self) -> Result<PreparedCrl<'record>, Error> {
        if !matches!(self.phase, Phase::Complete) {
            return Err(Error::Argument);
        }
        let mut record = MaybeUninit::uninit();
        // SAFETY: Native writes one record borrowing the retained buffers on success.
        status(unsafe { sys::TC_X509_crl_prepare_finish(self.held.job, record.as_mut_ptr()) })?;
        // SAFETY: Finish returned success and initialized the record backed by held state.
        prepared(self.held, self.storage, self.targets, unsafe {
            record.assume_init()
        })
    }
}
