// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Scan a stable CRL once for selected certificates. Check the signature,
//! issuer authorization, scope and freshness before using the matches.
use super::{
    ffi,
    parse::{
        callback_status, check, flag, narrow, span, workspace, Algorithm, Error, Layout,
        ParseLimits, Storage,
    },
    validation::UtcTime,
};
use std::ffi::c_void;

/// Serial number contents and complete issuer Name in DER.
#[derive(Clone, Copy)]
pub struct Target<'a> {
    /// Certificate serial number as encoded by the issuer.
    pub serial: &'a [u8],
    /// Issuer identifier in the original encoding.
    pub issuer: &'a [u8],
}

/// Read and entry ceilings apply across the whole scan. Refill work at each step.
pub struct Limits {
    /// Limits for processing encoded inputs.
    pub parsing: ParseLimits,
    /// Maximum number of bytes read from the source.
    pub max_read_bytes: u64,
    /// Maximum number of reads from the source.
    pub max_reads: u64,
    /// Maximum number of entries to inspect.
    pub max_entries: u64,
}

/// Borrowed issuer, validity and signature metadata for a prepared list.
pub struct Info<'a> {
    /// Issuer identifier in the original encoding.
    pub issuer: &'a [u8],
    /// Signature bytes to check against the original signed data.
    pub signature: &'a [u8],
    /// Algorithm identifier for the signature, including any parameters.
    pub signature_algorithm: Algorithm<'a>,
    /// Digest of the signed portion of the CRL.
    pub digest: &'a [u8],
    /// Extensions carried by this object.
    pub extensions: Option<&'a [u8]>,
    /// Time for which the issuer asserted this status.
    pub this_update: UtcTime,
    /// Time a newer status is expected, if supplied.
    pub next_update: Option<UtcTime>,
    /// Hash used when verifying the list signature.
    pub hash_algorithm: u32,
    /// Profile used to interpret extension metadata.
    pub extension_policy: Result<(), Error>,
}

/// Revocation metadata from the entry matching a requested certificate.
pub struct Revocation {
    /// Reason code reported by the issuer, when present.
    pub reason: u32,
    /// Revocation time reported by the issuer.
    pub revoked_at: UtcTime,
    /// Earlier time at which the key may have become invalid, if reported.
    pub invalidity_date: Option<UtcTime>,
}

/// Owns prepared revocation metadata and target matches. Check the signature before relying on the
/// results.
pub struct PreparedCrl {
    storage: Storage,
    native: ffi::TC_FFI_workspace,
}

fn pairs(targets: &[Target<'_>]) -> Result<Vec<ffi::TC_FFI_bytes>, Error> {
    if targets.len() > ffi::TC_FFI_VALIDATION_MAX_PARTS as usize {
        return Err(Error(ffi::TC_FFI_LIMIT));
    }
    Ok(targets
        .iter()
        .flat_map(|t| [span(t.serial), span(t.issuer)])
        .collect())
}

impl PreparedCrl {
    fn allocate() -> Result<Self, Error> {
        // SAFETY: These queries have no preconditions.
        let mut storage = unsafe {
            Storage::new(
                ffi::TC_FFI_x509_crl_prepare_size(),
                ffi::TC_FFI_x509_crl_prepare_alignment(),
            )?
        };
        let native = workspace(storage.as_mut_slice());
        Ok(Self { storage, native })
    }

    /// Copy the selected fields and discard the input after this call.
    pub fn prepare(
        encoded: &[u8],
        targets: &[Target<'_>],
        limits: &mut Limits,
    ) -> Result<Self, Error> {
        let job = Self::allocate()?;
        let fields = pairs(targets)?;
        // SAFETY: Targets and encoding live through this synchronous call.
        // The job owns its aligned allocation and copies all retained data.
        check(unsafe {
            ffi::TC_FFI_x509_crl_prepare_memory(
                &job.native,
                span(encoded),
                fields.as_ptr(),
                targets.len(),
                limits.parsing.native(),
                limits.max_read_bytes,
                limits.max_reads,
                limits.max_entries,
                &mut limits.parsing.work,
            )
        })?;
        Ok(job)
    }

    /// Borrow retained fields until the job is dropped.
    pub fn info(&self) -> Result<Info<'_>, Error> {
        let mut row = [0; 27];
        // SAFETY: Query reads only the live job and writes the disjoint row.
        check(unsafe {
            ffi::TC_FFI_x509_crl_prepared_info(&self.native, row.as_mut_ptr(), row.len())
        })?;
        let layout = Layout {
            input: self.storage.as_slice(),
            row: &row,
        };
        Ok(Info {
            issuer: layout.required(0)?,
            signature: layout.required(2)?,
            signature_algorithm: layout.algorithm(4)?,
            digest: layout.required(8)?,
            extensions: layout.optional(10)?,
            this_update: UtcTime::from_fields(&row[12..18])?,
            next_update: flag(row[24])?
                .then(|| UtcTime::from_fields(&row[18..24]))
                .transpose()?,
            hash_algorithm: narrow(row[25])?,
            extension_policy: check(narrow(row[26])?),
        })
    }

    /// Query by index into the original target list.
    pub fn match_target(&self, index: usize) -> Result<Option<Revocation>, Error> {
        let mut row = [0; 15];
        // SAFETY: Native code checks the index and writes only to row.
        check(unsafe {
            ffi::TC_FFI_x509_crl_prepared_match(&self.native, index, row.as_mut_ptr(), row.len())
        })?;
        if !flag(row[0])? {
            return Ok(None);
        }
        Ok(Some(Revocation {
            reason: narrow(row[1])?,
            revoked_at: UtcTime::from_fields(&row[3..9])?,
            invalidity_date: flag(row[2])?
                .then(|| UtcTime::from_fields(&row[9..15]))
                .transpose()?,
        }))
    }

    /// Verify the retained signature under a DER SubjectPublicKeyInfo.
    pub fn verify_signature(&self, spki: &[u8], work: &mut usize) -> Result<(), Error> {
        // SAFETY: Input and job are read-only. Only work is mutable.
        check(unsafe { ffi::TC_FFI_x509_crl_verify_prepared(&self.native, span(spki), work) })
    }
}

impl Drop for PreparedCrl {
    fn drop(&mut self) {
        // SAFETY: All borrowed fields have expired and storage is still live.
        unsafe {
            ffi::TC_FFI_x509_crl_prepare_clear(&self.native);
        }
    }
}

/// Incremental CRL preparation state. Call `step` until it reports completion, then `finish`.
pub struct Scan<F> {
    job: PreparedCrl,
    reader: F,
}

unsafe extern "C" fn read<F: FnMut(u64, &mut [u8]) -> std::io::Result<()>>(
    context: *mut c_void,
    offset: u64,
    destination: *mut u8,
    length: usize,
) -> i32 {
    callback_status(
        || {
            // SAFETY: Each synchronous call supplies a fresh exclusive reader borrow
            // and the native job provides a writable window in initialized storage.
            let (reader, output) = unsafe {
                (
                    &mut *context.cast::<F>(),
                    std::slice::from_raw_parts_mut(destination, length),
                )
            };
            reader(offset, output).is_ok()
        },
        ffi::TC_FFI_IO,
    )
}

impl<F: FnMut(u64, &mut [u8]) -> std::io::Result<()>> Scan<F> {
    /// The reader must fill the entire output slice or return an error.
    pub fn begin(
        mut reader: F,
        length: u64,
        targets: &[Target<'_>],
        limits: &mut Limits,
    ) -> Result<Self, Error> {
        let job = PreparedCrl::allocate()?;
        let fields = pairs(targets)?;
        // SAFETY: Native code copies target data and borrows the reader only
        // for this call. Moving the job preserves the storage address.
        check(unsafe {
            ffi::TC_FFI_x509_crl_prepare_begin(
                &job.native,
                Some(read::<F>),
                std::ptr::from_mut(&mut reader).cast(),
                length,
                fields.as_ptr(),
                targets.len(),
                limits.parsing.native(),
                limits.max_read_bytes,
                limits.max_reads,
                limits.max_entries,
                &mut limits.parsing.work,
            )
        })?;
        Ok(Self { job, reader })
    }

    /// Advance within both step ceilings. Return true once finish is possible.
    pub fn step(&mut self, entries: usize, bytes: usize, work: &mut usize) -> Result<bool, Error> {
        let mut complete = 0;
        // SAFETY: Reader and outputs are exclusively borrowed for this step.
        check(unsafe {
            ffi::TC_FFI_x509_crl_prepare_step(
                &self.job.native,
                Some(read::<F>),
                std::ptr::from_mut(&mut self.reader).cast(),
                entries,
                bytes,
                work,
                &mut complete,
            )
        })?;
        flag(complete as usize)
    }

    /// Release the source and publish the prepared fields.
    pub fn finish(self) -> Result<PreparedCrl, Error> {
        // SAFETY: Consuming the scan grants exclusive access to its job.
        check(unsafe { ffi::TC_FFI_x509_crl_prepare_finish(&self.job.native) })?;
        Ok(self.job)
    }
}
