// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    discover::decode_discovered_path, read_native, DiscoveredPath, PathOptions, PathWorkspace,
    SearchWorkspace,
};
use crate::x509::{
    signature::signed_der_provider, trust_anchor::TrustAnchor, PublicKey, SignatureBudget,
    SignedMessage,
};
use crate::{span, Error};
use core::{cell::Cell, ffi::c_void, fmt, mem::MaybeUninit};
use tiny_crypto_c_sys as sys;

/// Failure to retrieve a record from a certificate source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceError {
    /// The source could not supply the requested certificate.
    Read,
    /// A configured resource bound was reached.
    Limit,
    /// The source or algorithm cannot support this request.
    Unsupported,
}

/// An error reading the source or building the path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourcePathError {
    /// Source callback failed during certificate discovery.
    Source(SourceError),
    /// Certificate path processing failed.
    Path(Error),
}

impl fmt::Display for SourcePathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(SourceError::Read) => {
                formatter.write_str("certificate source read failed")
            }
            Self::Source(SourceError::Limit) => {
                formatter.write_str("certificate source limit exceeded")
            }
            Self::Source(SourceError::Unsupported) => {
                formatter.write_str("certificate source record is unsupported")
            }
            Self::Path(error) => error.fmt(formatter),
        }
    }
}

impl core::error::Error for SourcePathError {}

/// Work shared by source reads and path validation.
pub struct SourceBudget<'a>(&'a mut usize);

impl SourceBudget<'_> {
    /// Return how much work remains available for source reads.
    pub fn remaining(&self) -> usize {
        *self.0
    }

    /// Reserve work before fetching or interpreting a record.
    pub fn charge(&mut self, units: usize) -> Result<(), SourceError> {
        let remaining = self.0.checked_sub(units);
        *self.0 = remaining.unwrap_or(0);
        remaining.map(|_| ()).ok_or(SourceError::Limit)
    }
}

/// An ordered certificate source, such as a version of a flash-backed index.
///
/// Keep the counts, ordering and returned records stable during discovery and
/// while using its result. Candidate DER and anchor fields borrow the source.
/// Memory-mapped storage can return slices directly. For block storage, pin
/// the required records in caller-owned memory before creating the source.
/// Each callback starts with one work unit already charged. Charge any
/// additional storage work before doing it. Callbacks must not panic.
pub trait CertificateSource {
    /// Return the number of candidate certificates available from the source.
    fn candidate_count(&self) -> usize;
    /// Return the number of trust anchors available from the source.
    fn anchor_count(&self) -> usize;

    /// Return a candidate certificate in DER. Candidates carry no trust.
    fn candidate(&self, index: usize, work: &mut SourceBudget<'_>) -> Result<&[u8], SourceError>;

    /// Return an explicitly trusted anchor and its local path constraints.
    fn anchor(
        &self,
        index: usize,
        work: &mut SourceBudget<'_>,
    ) -> Result<TrustAnchor<'_>, SourceError>;
}

pub(crate) struct SourceCall<'a, 'scratch, S: ?Sized> {
    source: &'a S,
    failed: Cell<Option<SourceError>>,
    anchor_changed: Cell<bool>,
    counts: [usize; 2],
    observed: Option<&'scratch Cell<Option<(usize, TrustAnchor<'a>)>>>,
    pinned: Option<&'scratch (usize, TrustAnchor<'a>)>,
}

impl<'a, 'scratch, S: CertificateSource + ?Sized> SourceCall<'a, 'scratch, S> {
    pub(crate) fn new(
        source: &'a S,
        counts: [usize; 2],
        observed: Option<&'scratch Cell<Option<(usize, TrustAnchor<'a>)>>>,
        pinned: Option<&'scratch (usize, TrustAnchor<'a>)>,
    ) -> Self {
        Self {
            source,
            failed: Cell::new(None),
            anchor_changed: Cell::new(false),
            counts,
            observed,
            pinned,
        }
    }

    pub(crate) fn native(&self) -> sys::TC_X509_store_source {
        sys::TC_X509_store_source {
            context: core::ptr::from_ref(self).cast_mut().cast(),
            candidate_count: self.counts[0],
            anchor_count: self.counts[1],
            candidate: Some(Self::candidate),
            anchor: Some(Self::anchor),
        }
    }

    #[cfg(tc_capability = "x509-crl-resolve")]
    pub(crate) fn anchor_changed(&self) -> bool {
        self.anchor_changed.get()
    }

    pub(crate) fn error(&self) -> Option<SourceError> {
        self.failed.get()
    }

    fn read<R>(
        &self,
        remaining: &mut usize,
        out: &mut MaybeUninit<R>,
        read: impl FnOnce(&'a S, &mut SourceBudget<'_>) -> Result<R, SourceError>,
    ) -> sys::TC_TLV_result {
        let mut work = SourceBudget(remaining);
        match work.charge(1).and_then(|()| read(self.source, &mut work)) {
            Ok(record) => {
                out.write(record);
                sys::TC_result_TC_RESULT_OK
            }
            Err(error) => {
                self.failed.set(self.failed.get().or(Some(error)));
                match error {
                    SourceError::Read => sys::TC_result_TC_RESULT_IO,
                    SourceError::Limit => sys::TC_result_TC_RESULT_LIMIT,
                    SourceError::Unsupported => sys::TC_result_TC_RESULT_UNSUPPORTED,
                }
            }
        }
    }

    unsafe extern "C" fn candidate(
        context: *mut c_void,
        index: usize,
        remaining: *mut usize,
        out: *mut sys::TC_bytes,
    ) -> sys::TC_TLV_result {
        // SAFETY: The synchronous search lends this adapter, work counter and output.
        let call = unsafe { &*context.cast::<Self>() };
        call.read(
            // SAFETY: The search lends the counter exclusively while waiting for the source.
            unsafe { &mut *remaining },
            // SAFETY: The candidate slot is writable but may not yet contain a certificate.
            unsafe { &mut *out.cast::<MaybeUninit<_>>() },
            |source, work| {
                if index >= call.counts[0] {
                    return Err(SourceError::Read);
                }
                source.candidate(index, work).map(span)
            },
        )
    }

    unsafe extern "C" fn anchor(
        context: *mut c_void,
        index: usize,
        remaining: *mut usize,
        out: *mut sys::TC_X509_store_anchor,
    ) -> sys::TC_TLV_result {
        // SAFETY: The synchronous search lends this adapter, work counter and output.
        let call = unsafe { &*context.cast::<Self>() };
        call.read(
            // SAFETY: The counter is lent exclusively to this source invocation.
            unsafe { &mut *remaining },
            // SAFETY: The source receives separate storage for a possibly uninitialized result.
            unsafe { &mut *out.cast::<MaybeUninit<_>>() },
            |source, work| {
                if index >= call.counts[1] {
                    return Err(SourceError::Read);
                }
                let anchor = source.anchor(index, work)?;
                if call.pinned.is_some_and(|pinned| *pinned != (index, anchor)) {
                    call.anchor_changed.set(true);
                    return Err(SourceError::Read);
                }
                if let Some(observed) = call.observed {
                    observed.set(Some((index, anchor)));
                }
                Ok(anchor.native())
            },
        )
    }
}

/// Find and validate a path using borrowed records from a caller's source.
///
/// The result keeps that source and both workspaces borrowed. The verifier
/// checks each attempted signature under its supplied issuer key. Check
/// revocation separately.
///
/// ```compile_fail,E0505
/// use tiny_crypto_rust::x509::path::{
///     discover_from_source, CertificateSource, PathOptions, PathWorkspace, SearchWorkspace,
/// };
/// fn release<S: CertificateSource>(
///     source: S,
///     target: &[u8],
///     options: &PathOptions<'_>,
///     workspace: &mut PathWorkspace<'_>,
///     search: &mut SearchWorkspace<4>,
/// ) {
///     let path = discover_from_source(target, &source, options, workspace, search, |_, _, _| {
///         unreachable!("compile-only example")
///     }).unwrap();
///     drop(source);
///     let _ = path.certificates().next();
/// }
/// ```
pub fn discover_from_source<'a, 'scratch, const N: usize, S, F>(
    target: &'a [u8],
    source: &'a S,
    options: &PathOptions<'a>,
    validation: &'scratch mut PathWorkspace<'_>,
    search: &'scratch mut SearchWorkspace<N>,
    mut verify: F,
) -> Result<DiscoveredPath<'a, 'scratch>, SourcePathError>
where
    S: CertificateSource,
    F: FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
{
    let counts = [source.candidate_count(), source.anchor_count()];
    let call = SourceCall::new(source, counts, None, None);
    let native_source = call.native();
    let native_options = options.native(signed_der_provider(&mut verify));
    let native_search = search.native();
    // SAFETY: The source adapter and validation provider stay live until path building returns.
    let report = read_native(|out| unsafe {
        sys::TC_X509_path_build(
            span(target),
            &native_source,
            &native_options,
            &validation.native,
            &native_search,
            out,
        )
    })
    .map_err(|error| {
        call.error()
            .map_or(SourcePathError::Path(error), SourcePathError::Source)
    })?;
    // SAFETY: The report borrows only the workspaces and inputs with lifetime 'a.
    unsafe {
        decode_discovered_path(
            report,
            options.max_certificates,
            native_source.anchor_count,
            validation,
            search,
        )
    }
    .map_err(SourcePathError::Path)
}
