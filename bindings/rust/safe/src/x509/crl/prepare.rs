// SPDX-License-Identifier: GPL-2.0-or-later
//! Prepare a CRL for a fixed batch of certificate issuer and serial pairs.
//!
//! A prepared record contains a digest, signature and scan results. Authenticate
//! the signature and apply issuer trust, freshness and scope before using it.

use super::{name::NameWorkspace, AlgorithmIdentifier, CertificateWorkspace, UtcTime};
#[cfg(tc_capability = "x509-crl-verify-prepared")]
use super::{resolved_digest_provider, PublicKey, SignatureBudget, SignedDigest};
#[cfg(tc_x509_crl_prepare_memory)]
use crate::span;
use crate::{borrowed_span, buffer, status, tlv::Limits, DigestAlgorithm, Error};
use core::{
    marker::PhantomData,
    mem::{size_of, MaybeUninit},
    slice,
};
use tiny_crypto_c_sys as sys;

#[cfg(tc_x509_crl_prepare_source)]
#[path = "prepare/source.rs"]
pub mod source;

pub use super::CrlTarget as Target;

/// Storage unit with alignment suitable for the native preparation state.
#[repr(transparent)]
pub struct State(MaybeUninit<sys::TC_X509_crl_storage>);

impl State {
    /// Initialize fresh CRL preparation state.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }

    /// Minimum byte alignment required by the native CRL preparation state.
    /// A slice of `State` already meets this requirement.
    pub fn alignment() -> usize {
        // SAFETY: The alignment query only returns the native type's alignment.
        unsafe { sys::TC_X509_crl_prepare_alignment() }
    }

    /// Required number of state storage units for one prepared record.
    pub fn units() -> usize {
        // SAFETY: The size query takes no caller pointers and describes this build's state type.
        let bytes = unsafe { sys::TC_X509_crl_prepare_size() };
        bytes.div_ceil(size_of::<Self>())
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

/// One match-storage slot per input target.
#[repr(transparent)]
pub struct MatchSlot(MaybeUninit<sys::TC_X509_crl_match>);

impl MatchSlot {
    /// Reserve storage for one CRL target match.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

impl Default for MatchSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// Buffers retained while a prepared CRL is in use.
pub struct Storage<'a> {
    /// Persistent state reused while preparing the CRL.
    pub state: &'a mut [State],
    /// Storage for CRL metadata retained after preparation.
    pub metadata: &'a mut [u8],
    /// Storage for entries matching the requested certificates.
    pub matches: &'a mut [MatchSlot],
}

// Native preparation retains these pointers across incremental scan steps.
// Store raw spans so moving the Rust job does not retag the original mutable
// references while native code still uses their provenance.
struct StorageLease<'a> {
    state: *mut State,
    state_len: usize,
    metadata: *mut u8,
    metadata_len: usize,
    matches: *mut MatchSlot,
    matches_len: usize,
    _borrow: PhantomData<(&'a mut [State], &'a mut [u8], &'a mut [MatchSlot])>,
}

/// Temporary workspace reused between preparations.
pub struct Scratch<'a, const DEPTH: usize, const OIDS: usize> {
    /// Reusable read buffer for the CRL source.
    pub window: &'a mut [u8],
    /// Largest revoked entry whose bytes cross a read-window boundary.
    pub entry: &'a mut [u8],
    /// Largest certificateIssuer GeneralNames value for indirect CRLs.
    pub issuer: &'a mut [u8],
    /// Storage for parsing structure while scanning the list.
    pub parsing: &'a mut CertificateWorkspace<DEPTH, OIDS>,
    /// Scratch space for issuer name comparisons.
    pub names: NameWorkspace<'a>,
}

/// Limits for one complete preparation.
pub struct PrepareLimits {
    /// Limits for each metadata or revoked entry object.
    pub parsing: Limits,
    /// Maximum input size in bytes.
    pub max_input: u64,
    /// Bounds all reads, including read-ahead and rereads.
    pub max_read_bytes: u64,
    /// Maximum number of reads from the source.
    pub max_reads: u64,
    /// Maximum number of entries to inspect.
    pub max_entries: u64,
}

/// Date and reason recorded for a matched certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevokedEntry {
    /// Revocation time reported by the issuer.
    pub revoked_at: UtcTime,
    /// Earlier time at which the key may have become invalid, if reported.
    pub invalidity_date: Option<UtcTime>,
    /// RFC 5280 reason code. Zero also represents an omitted reason.
    pub reason: u8,
}

struct HeldState<'a> {
    job: *mut sys::TC_X509_crl_job,
    _storage: PhantomData<&'a mut [State]>,
}

fn copy_span(raw: &sys::TC_bytes) -> sys::TC_bytes {
    sys::TC_bytes {
        data: raw.data,
        length: raw.length,
    }
}

impl Drop for HeldState<'_> {
    fn drop(&mut self) {
        // SAFETY: The workspace stays borrowed until the record and its views expire.
        unsafe { sys::TC_X509_crl_prepare_clear(self.job) };
    }
}

/// Unauthenticated evidence copied into caller-owned storage.
pub struct PreparedCrl<'a> {
    _state: HeldState<'a>,
    metadata: &'a [u8],
    matches: &'a [MatchSlot],
    _targets: &'a [Target<'a>],
    record: sys::TC_X509_crl_record,
    digest_algorithm: DigestAlgorithm,
    digest: sys::TC_bytes,
}

impl PreparedCrl<'_> {
    #[cfg(tc_capability = "x509-crl-index")]
    pub(super) fn native_record(&self) -> &sys::TC_X509_crl_record {
        &self.record
    }

    /// Digest of the complete encoded TBSCertList and its algorithm.
    pub fn signed_digest(&self) -> (DigestAlgorithm, &[u8]) {
        // SAFETY: prepare checked the initialized digest span against the held state.
        (self.digest_algorithm, unsafe {
            slice::from_raw_parts(self.digest.data, self.digest.length)
        })
    }

    /// The copied signature payload and its parsed algorithm identifier.
    pub fn signature(&self) -> Result<(&[u8], AlgorithmIdentifier<'_>), Error> {
        let raw = &self.record.crl.signature_algorithm;
        let algorithm = sys::TC_DER_algorithm {
            oid: copy_span(&raw.oid),
            parameters: copy_span(&raw.parameters),
        };
        Ok((
            borrowed_span(self.metadata, copy_span(&self.record.crl.signature))?,
            AlgorithmIdentifier::from_native(self.metadata, algorithm)?,
        ))
    }

    /// Verify this CRL's retained signature under the supplied key.
    ///
    /// The callback receives the resolved digest algorithm, signature and key
    /// for the duration of the call. Verify those inputs and return
    /// [`Error::Invalid`] on mismatch. Avoid unwinding from the callback.
    /// Check issuer authorization, extension policy, freshness and scope
    /// before using any scan result for revocation.
    #[cfg(tc_capability = "x509-crl-verify-prepared")]
    pub fn verify_signature(
        &self,
        key: &PublicKey<'_>,
        budget: &mut SignatureBudget,
        mut verify: impl FnMut(
            &SignedDigest<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let provider = resolved_digest_provider(&mut verify);
        // SAFETY: The prepared record, key bytes and provider stay live for this call.
        status(unsafe {
            sys::TC_X509_crl_verify_prepared(
                &self.record,
                &key.native(),
                &provider,
                &mut budget.remaining,
            )
        })
    }

    /// The complete DER issuer Name.
    pub fn issuer(&self) -> Result<&[u8], Error> {
        borrowed_span(self.metadata, copy_span(&self.record.crl.issuer))
    }

    /// Time for which the issuer asserted this status.
    pub fn this_update(&self) -> Result<UtcTime, Error> {
        UtcTime::from_native_ref(&self.record.crl.this_update)
    }

    /// Time a newer status is expected, if supplied.
    pub fn next_update(&self) -> Result<Option<UtcTime>, Error> {
        (self.record.crl.has_next_update != 0)
            .then(|| UtcTime::from_native_ref(&self.record.crl.next_update))
            .transpose()
    }

    /// How native extension policy classified the CRL during preparation.
    pub fn extension_policy(&self) -> Result<(), Error> {
        status(self.record.policy)
    }

    /// Find the scan result at the corresponding input target index.
    ///
    /// Unsupported or invalid CRL extension policy returns its error.
    /// An out-of-range index returns `Error::Unsupported`.
    pub fn match_target(&self, index: usize) -> Result<Option<RevokedEntry>, Error> {
        self.extension_policy()?;
        let slot = self.matches.get(index).ok_or(Error::Unsupported)?;
        // SAFETY: Preparation initializes the match slots for every supplied target.
        let result = unsafe { slot.0.assume_init_ref() };
        if result.found == 0 {
            return Ok(None);
        }
        Ok(Some(RevokedEntry {
            revoked_at: UtcTime::from_native_ref(&result.revoked_at)?,
            invalidity_date: (result.has_invalidity_date != 0)
                .then(|| UtcTime::from_native_ref(&result.invalidity_date))
                .transpose()?,
            reason: u8::try_from(result.reason).map_err(|_| Error::NativeFailure)?,
        }))
    }
}

impl<'a> Storage<'a> {
    fn into_lease(self) -> StorageLease<'a> {
        let Self {
            state,
            metadata,
            matches,
        } = self;
        StorageLease {
            state: state.as_mut_ptr(),
            state_len: state.len(),
            metadata: metadata.as_mut_ptr(),
            metadata_len: metadata.len(),
            matches: matches.as_mut_ptr(),
            matches_len: matches.len(),
            _borrow: PhantomData,
        }
    }
}

impl StorageLease<'_> {
    fn workspace<const DEPTH: usize, const OIDS: usize>(
        &self,
        scratch: &mut Scratch<'_, DEPTH, OIDS>,
    ) -> sys::TC_X509_crl_prepare_workspace {
        sys::TC_X509_crl_prepare_workspace {
            state: sys::TC_buffer {
                data: self.state.cast(),
                capacity: self.state_len * size_of::<State>(),
            },
            window: buffer(scratch.window),
            metadata: sys::TC_buffer {
                data: self.metadata,
                capacity: self.metadata_len,
            },
            entry: buffer(scratch.entry),
            issuer: buffer(scratch.issuer),
            parsing: scratch.parsing.native(),
            names: scratch.names.native(),
            matches: self.matches.cast(),
            match_capacity: self.matches_len,
        }
    }
}

impl PrepareLimits {
    fn native(self) -> sys::TC_X509_crl_prepare_options {
        sys::TC_X509_crl_prepare_options {
            parsing: self.parsing.into(),
            max_input: self.max_input,
            max_read_bytes: self.max_read_bytes,
            max_reads: self.max_reads,
            max_entries: self.max_entries,
        }
    }
}

fn prepared<'a>(
    held: HeldState<'a>,
    storage: StorageLease<'a>,
    targets: &'a [Target<'a>],
    record: sys::TC_X509_crl_record,
) -> Result<PreparedCrl<'a>, Error> {
    // SAFETY: A successful native prepare or finish initialized the record in held state.
    let evidence = unsafe { record.crl.prepared.as_ref() }.ok_or(Error::NativeFailure)?;
    let digest = copy_span(&evidence.digest);
    let digest_end = (digest.data as usize)
        .checked_sub(storage.state as usize)
        .and_then(|offset| offset.checked_add(digest.length))
        .ok_or(Error::NativeFailure)?;
    let state_bytes = storage
        .state_len
        .checked_mul(size_of::<State>())
        .ok_or(Error::NativeFailure)?;
    if digest.length == 0
        || digest_end > state_bytes
        || evidence.matches.cast() != storage.matches
        || evidence.count != targets.len()
        || evidence.count > storage.matches_len
    {
        return Err(Error::NativeFailure);
    }
    let digest_algorithm = DigestAlgorithm::from_native(evidence.hash)?;
    // SAFETY: Preparation is complete. Native retains only the state pointer needed
    // by clear, so the initialized metadata and match buffers can be shared.
    let metadata = unsafe { slice::from_raw_parts(storage.metadata, storage.metadata_len) };
    // SAFETY: The count matches the initialized target prefix and fits the held match storage.
    let matches = unsafe { slice::from_raw_parts(storage.matches, evidence.count) };
    Ok(PreparedCrl {
        _state: held,
        metadata,
        matches,
        _targets: targets,
        record,
        digest_algorithm,
        digest,
    })
}

/// Read and scan a complete DER CRL with one work budget.
///
/// The input and temporary scratch can be reused when the call returns.
/// Keep the target descriptors, their bytes and retained storage alive
/// until dropping the prepared result.
#[cfg(tc_x509_crl_prepare_memory)]
pub fn prepare<'a, const DEPTH: usize, const OIDS: usize>(
    encoded: &[u8],
    targets: &'a [Target<'a>],
    limits: PrepareLimits,
    storage: Storage<'a>,
    scratch: &mut Scratch<'_, DEPTH, OIDS>,
    work: &mut usize,
) -> Result<PreparedCrl<'a>, Error> {
    let storage = storage.into_lease();
    let workspace = storage.workspace(scratch);
    let mut record = MaybeUninit::uninit();
    // SAFETY: All writable buffers are disjoint. No input or scratch pointer is used
    // after the synchronous C preparation returns.
    status(unsafe {
        sys::TC_X509_crl_prepare_memory(
            span(encoded),
            targets.as_ptr().cast(),
            targets.len(),
            &limits.native(),
            &workspace,
            work,
            record.as_mut_ptr(),
        )
    })?;
    let held = HeldState {
        job: workspace.state.data.cast(),
        _storage: PhantomData,
    };
    // SAFETY: Native memory preparation initializes the record on success.
    prepared(held, storage, targets, unsafe { record.assume_init() })
}

#[cfg(all(test, miri))]
mod miri_tests {
    use super::{MatchSlot, State, Storage};

    #[test]
    fn storage_lease_keeps_raw_provenance_when_moved() {
        let mut state = [State::new()];
        let mut metadata = [0u8; 1];
        let mut matches = [MatchSlot::new()];
        let lease = Storage {
            state: &mut state,
            metadata: &mut metadata,
            matches: &mut matches,
        }
        .into_lease();
        let lease = core::hint::black_box(lease);

        // SAFETY: The lease exclusively borrows at least one writable metadata byte.
        unsafe { lease.metadata.write(0x5a) };
        drop(lease);
        assert_eq!(metadata[0], 0x5a);
    }
}
