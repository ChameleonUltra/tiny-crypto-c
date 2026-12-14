// SPDX-License-Identifier: GPL-2.0-or-later
//! Caller-owned CRL metadata for an ordered set of revocation lists.

#[cfg(tc_x509_crl_prepare)]
use super::crl_preparation::PreparedCrl;
use super::{CertificateWorkspace, UtcTime};
#[cfg(tc_x509_crl_prepare)]
use crate::DigestAlgorithm;
use crate::{span, status, tlv::Limits, Error};
use core::{marker::PhantomData, mem::MaybeUninit, slice};
use tiny_crypto_c_sys as sys;

/// Storage for one CRL's parsed fields and extension policy.
#[repr(transparent)]
pub struct RecordSlot(MaybeUninit<sys::TC_X509_crl_record>);

impl RecordSlot {
    /// Initialize a vacant CRL index entry.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

impl Default for RecordSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// CRLs in insertion order, with storage and evidence borrowed from the caller.
///
/// Check signatures, issuer authorization, freshness and applicability before
/// using the evidence to decide revocation.
pub struct Index<'storage, 'evidence> {
    records: &'storage mut [RecordSlot],
    len: usize,
    evidence: PhantomData<&'evidence [u8]>,
}

impl<'storage, 'evidence> Index<'storage, 'evidence> {
    /// Open an empty index backed by the supplied slots.
    pub fn new(records: &'storage mut [RecordSlot]) -> Self {
        Self {
            records,
            len: 0,
            evidence: PhantomData,
        }
    }

    /// Return the number of stored entries.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Return whether the collection contains no entries.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(tc_capability = "x509-crl-resolve")]
    pub(crate) fn native(&self) -> sys::TC_X509_crl_index {
        sys::TC_X509_crl_index {
            records: self.records.as_ptr().cast(),
            count: self.len,
            other_count: 0,
        }
    }

    /// Look up a zero-based record in the index.
    pub fn get(&self, index: usize) -> Option<Record<'_>> {
        let slot = self.records[..self.len].get(index)?;
        // SAFETY: Only successful insertions advance len.
        Some(Record(unsafe { slot.0.assume_init_ref() }))
    }

    /// Parse one complete DER CertificateList and retain its borrowed fields.
    ///
    /// Reuse the parser scratch after this call. A full index returns
    /// [`Error::Limit`] before charging work. Failed reads leave earlier
    /// records usable. Extension policy is recorded separately.
    ///
    /// ```compile_fail,E0597
    /// use tiny_crypto_rust::{tlv::Limits, x509::{CertificateWorkspace, crl_index::{Index, RecordSlot}}};
    /// fn hold(slots: &mut [RecordSlot], limits: Limits) {
    ///     let mut index = Index::new(slots);
    ///     {
    ///         let der = [0u8; 8];
    ///         let mut scratch = CertificateWorkspace::<8, 8>::new();
    ///         index.push_der(&der, limits, &mut scratch, &mut 4096).unwrap();
    ///     }
    ///     assert!(index.get(0).unwrap().encoded().is_some());
    /// }
    /// ```
    pub fn push_der<const DEPTH: usize, const EXTENSIONS: usize>(
        &mut self,
        encoded: &'evidence [u8],
        limits: Limits,
        workspace: &mut CertificateWorkspace<DEPTH, EXTENSIONS>,
        work: &mut usize,
    ) -> Result<(), Error> {
        let slot = self.records.get_mut(self.len).ok_or(Error::Limit)?;
        let mut native = MaybeUninit::uninit();
        // SAFETY: C writes only this unoccupied slot and borrows encoded for its fields.
        status(unsafe {
            sys::TC_X509_crl_index_init(
                &span(encoded),
                1,
                &limits.into(),
                &workspace.native(),
                work,
                slot.0.as_mut_ptr(),
                1,
                native.as_mut_ptr(),
            )
        })?;
        self.len += 1;
        Ok(())
    }

    /// Append prepared evidence with its digest and target results still borrowed.
    ///
    /// This copies one record descriptor. Keep the preparation alive while the
    /// index holds it. A full index returns [`Error::Limit`].
    ///
    /// ```compile_fail,E0505
    /// use tiny_crypto_rust::x509::{crl_index::{Index, RecordSlot}, crl_preparation::PreparedCrl};
    /// fn hold(slots: &mut [RecordSlot], prepared: PreparedCrl<'_>) {
    ///     let mut index = Index::new(slots);
    ///     index.push_prepared(&prepared).unwrap();
    ///     drop(prepared);
    ///     assert!(!index.get(0).unwrap().issuer().is_empty());
    /// }
    /// ```
    #[cfg(tc_x509_crl_prepare)]
    pub fn push_prepared(&mut self, prepared: &'evidence PreparedCrl<'_>) -> Result<(), Error> {
        let slot = self.records.get_mut(self.len).ok_or(Error::Limit)?;
        // SAFETY: The prepared record owns no pointees. The evidence lifetime pins its
        // job, metadata and target storage for the index's use of the copy.
        unsafe { core::ptr::copy_nonoverlapping(prepared.native_record(), slot.0.as_mut_ptr(), 1) };
        self.len += 1;
        Ok(())
    }
}

/// One indexed record. Its views borrow the index and the original evidence.
pub struct Record<'a>(&'a sys::TC_X509_crl_record);

impl<'a> Record<'a> {
    fn bytes(&self, field: &sys::TC_bytes) -> &'a [u8] {
        if field.length == 0 {
            return &[];
        }
        // SAFETY: Only spans from the indexed CRL or its prepared evidence reach here.
        unsafe { slice::from_raw_parts(field.data, field.length) }
    }

    /// The complete CertificateList for a DER-backed record.
    pub fn encoded(&self) -> Option<&'a [u8]> {
        (self.0.crl.encoded.length != 0).then(|| self.bytes(&self.0.crl.encoded))
    }

    /// The complete TBSCertList for a DER-backed record.
    pub fn signed_bytes(&self) -> Option<&'a [u8]> {
        (self.0.crl.tbs.length != 0).then(|| self.bytes(&self.0.crl.tbs))
    }

    /// The encoded issuer Name.
    pub fn issuer(&self) -> &'a [u8] {
        self.bytes(&self.0.crl.issuer)
    }

    /// Time for which the issuer asserted this status.
    pub fn this_update(&self) -> Result<UtcTime, Error> {
        UtcTime::from_native_ref(&self.0.crl.this_update)
    }

    /// Time a newer status is expected, if supplied.
    pub fn next_update(&self) -> Result<Option<UtcTime>, Error> {
        (self.0.crl.has_next_update != 0)
            .then(|| UtcTime::from_native_ref(&self.0.crl.next_update))
            .transpose()
    }

    /// The CRL-level extension check recorded when this entry entered the index.
    pub fn extension_policy(&self) -> Result<(), Error> {
        status(self.0.policy)
    }

    /// The retained TBSCertList digest for a prepared record.
    #[cfg(tc_x509_crl_prepare)]
    pub fn prepared_digest(&self) -> Result<Option<(DigestAlgorithm, &'a [u8])>, Error> {
        // SAFETY: DER-backed records have no prepared state. Other records borrow it.
        let prepared = match unsafe { self.0.crl.prepared.as_ref() } {
            Some(prepared) => prepared,
            None => return Ok(None),
        };
        Ok(Some((
            DigestAlgorithm::from_native(prepared.hash)?,
            self.bytes(&prepared.digest),
        )))
    }
}
