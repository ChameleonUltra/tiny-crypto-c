// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(tc_capability = "x509-path-discover")]
use super::CandidateSource;
#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-crl-resolve"
))]
use super::{read_native, PathOptions};
use super::{valid_report, CertificateDer, PathWorkspace, ValidPath};
#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-crl-resolve"
))]
use crate::span;
#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-crl-resolve"
))]
use crate::x509::source::{CapturedAnchor, SourceRef};
#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-crl-resolve"
))]
use crate::x509::{signature::signed_der_provider, PublicKey, SignatureBudget, SignedMessage};
use crate::Error;
use core::{mem::MaybeUninit, slice};
use tiny_crypto_c_sys as sys;

/// Scratch for one discovery operation, with room for `N` path certificates.
/// The selected path borrows this scratch until the result is released.
pub struct SearchWorkspace<const N: usize> {
    path: [MaybeUninit<sys::TC_bytes>; N],
    frames: [MaybeUninit<sys::TC_X509_search_frame>; N],
}

impl<const N: usize> SearchWorkspace<N> {
    /// Initialize the search stack for the chosen maximum path depth.
    pub const fn new() -> Self {
        Self {
            path: [const { MaybeUninit::uninit() }; N],
            frames: [const { MaybeUninit::uninit() }; N],
        }
    }

    pub(crate) fn native(&mut self) -> sys::TC_X509_search_workspace {
        sys::TC_X509_search_workspace {
            path: self.path.as_mut_ptr().cast(),
            frames: self.frames.as_mut_ptr().cast(),
            capacity: N,
        }
    }
}

impl<const N: usize> Default for SearchWorkspace<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// One accepted path. Discovery borrows the input bytes and both workspaces.
pub struct DiscoveredPath<'a, 'scratch> {
    /// Zero-based index of the selected trust anchor.
    pub anchor_index: usize,
    /// Successful validation result for the discovered path.
    pub validation: ValidPath<'a, 'scratch>,
    path: &'scratch [CertificateDer<'a>],
}

impl<'a> DiscoveredPath<'a, '_> {
    /// Certificates from anchor-issued to target. The anchor is excluded.
    pub fn certificates(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.path.iter().map(CertificateDer::as_bytes)
    }
}

/// Find and validate a path for `target` using only the supplied records.
///
/// The verifier can be called on more than one branch. Check each signature
/// under the supplied issuer key and return `Error::Invalid` for a mismatch.
/// The library budgets candidate reads, name comparisons and verification
/// across all branches. A successful result borrows both workspaces and the
/// source bytes. Check revocation separately.
///
/// The verifier receives temporary views of each signature and issuer key.
///
/// ```compile_fail,E0521
/// use tiny_crypto_rust::x509::path::{
///     discover, CandidateSource, PathOptions, PathWorkspace, SearchWorkspace,
/// };
///
/// fn retain<'a>(
///     target: &'a [u8],
///     source: CandidateSource<'a>,
///     options: &PathOptions<'a>,
///     validation: &mut PathWorkspace<'_>,
///     search: &mut SearchWorkspace<2>,
/// ) {
///     let mut saved: Option<&'a [u8]> = None;
///     let _ = discover(target, source, options, validation, search, |_, key, _| {
///         saved = Some(key.encoded_key);
///         Ok(())
///     });
///     assert!(saved.is_some());
/// }
/// ```
#[cfg(tc_capability = "x509-path-discover")]
pub fn discover<'a, 'scratch, const N: usize, F>(
    target: &'a [u8],
    source: CandidateSource<'a>,
    options: &PathOptions<'a>,
    validation: &'scratch mut PathWorkspace<'_>,
    search: &'scratch mut SearchWorkspace<N>,
    verify: F,
) -> Result<DiscoveredPath<'a, 'scratch>, Error>
where
    F: FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
{
    discover_impl(
        target,
        SourceRef::Array(source),
        options,
        validation,
        search,
        None,
        verify,
    )
    .map(|(path, _)| path)
}

/// # Safety
/// The policy overlay can only tighten target constraints and may replace
/// spans with static bytes or spans into the target DER.
#[cfg(tc_capability = "x509-trust-validate")]
pub(crate) unsafe fn discover_with_budget<'a, 'scratch, const N: usize>(
    target: &'a [u8],
    source: SourceRef<'a>,
    options: &PathOptions<'a>,
    validation: &'scratch mut PathWorkspace<'_>,
    search: &'scratch mut SearchWorkspace<N>,
    work: (
        &mut SignatureBudget,
        impl FnOnce(
            &mut sys::TC_X509_path_options,
            &sys::TC_X509_path_workspace,
            &mut usize,
        ) -> Result<(), Error>,
    ),
    verify: impl FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<(DiscoveredPath<'a, 'scratch>, Option<CapturedAnchor<'a>>), Error> {
    // SAFETY: The caller supplies the overlay's target-only restrictions and spans.
    unsafe {
        discover_prepared(
            target,
            source,
            options,
            validation,
            search,
            (Some(work.0), work.1),
            verify,
        )
    }
}

#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-crl-resolve"
))]
pub(crate) fn discover_impl<'a, 'scratch, const N: usize>(
    target: &'a [u8],
    source: SourceRef<'a>,
    options: &PathOptions<'a>,
    validation: &'scratch mut PathWorkspace<'_>,
    search: &'scratch mut SearchWorkspace<N>,
    budget: Option<&mut SignatureBudget>,
    verify: impl FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<(DiscoveredPath<'a, 'scratch>, Option<CapturedAnchor<'a>>), Error> {
    // SAFETY: A no-op overlay preserves the caller's validated Rust options.
    unsafe {
        discover_prepared(
            target,
            source,
            options,
            validation,
            search,
            (budget, |_, _, _| Ok(())),
            verify,
        )
    }
}

/// The overlay obeys the same target-only and lifetime rules as discover_with_budget.
#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_capability = "x509-crl-resolve"
))]
unsafe fn discover_prepared<'a, 'scratch, const N: usize>(
    target: &'a [u8],
    source: SourceRef<'a>,
    options: &PathOptions<'a>,
    validation: &'scratch mut PathWorkspace<'_>,
    search: &'scratch mut SearchWorkspace<N>,
    _work: (
        Option<&mut SignatureBudget>,
        impl FnOnce(
            &mut sys::TC_X509_path_options,
            &sys::TC_X509_path_workspace,
            &mut usize,
        ) -> Result<(), Error>,
    ),
    mut verify: impl FnMut(
        &SignedMessage<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) -> Result<(DiscoveredPath<'a, 'scratch>, Option<CapturedAnchor<'a>>), Error> {
    let native_options = options.native(signed_der_provider(&mut verify));
    let native_search = search.native();
    #[cfg(tc_capability = "x509-trust-validate")]
    let mut native_options = native_options;
    #[cfg(tc_capability = "x509-trust-validate")]
    let (_budget, prepare) = _work;
    #[cfg(tc_capability = "x509-trust-validate")]
    let start = _budget
        .as_ref()
        .map_or(0, |budget| budget.remaining().min(options.max_work));
    #[cfg(tc_capability = "x509-trust-validate")]
    let mut remaining = start;
    let result = source.with_native(None, |native_source| {
        #[cfg(tc_capability = "x509-trust-validate")]
        if _budget.is_some() {
            prepare(&mut native_options, &validation.native, &mut remaining)?;
        }
        // SAFETY: The target, source and policy stay live, with disjoint search and path storage.
        let report = read_native(|out| unsafe {
            #[cfg(tc_capability = "x509-trust-validate")]
            if _budget.is_some() {
                return sys::tc_x509_path_build_work(
                    span(target),
                    native_source,
                    &native_options,
                    &validation.native,
                    &native_search,
                    &mut remaining,
                    out,
                );
            }
            sys::TC_X509_path_build(
                span(target),
                native_source,
                &native_options,
                &validation.native,
                &native_search,
                out,
            )
        })?;
        Ok((report, native_source.anchor_count))
    });
    #[cfg(tc_capability = "x509-trust-validate")]
    if let Some(budget) = _budget {
        // The path cap reserves only part of the caller budget. Charge work
        // used by the search even if it did not find a path.
        budget.remaining -= start.checked_sub(remaining).ok_or(Error::NativeFailure)?;
    }
    let ((report, anchor_count), anchor) = result?;
    // SAFETY: A successful native report borrows only these workspaces, target,
    // source records and options. All input data lives for 'a.
    unsafe {
        decode_discovered_path(
            report,
            options.max_certificates,
            anchor_count,
            validation,
            search,
        )
    }
    .map(|path| (path, anchor))
}

/// # Safety
/// `report` must come from a successful native search using these workspaces.
/// All input spans that the report can retain must remain live for `'a`.
pub(crate) unsafe fn decode_discovered_path<'a, 'scratch, const N: usize>(
    report: sys::TC_X509_search_report,
    max_certificates: usize,
    anchor_count: usize,
    validation: &'scratch PathWorkspace<'_>,
    search: &'scratch mut SearchWorkspace<N>,
) -> Result<DiscoveredPath<'a, 'scratch>, Error> {
    // The populated path starts at the end of the effective search capacity,
    // which can be smaller than the arena. Verify the returned suffix range.
    let start = N
        .min(max_certificates)
        .checked_sub(report.count)
        .filter(|_| report.count != 0 && report.anchor_index < anchor_count)
        .ok_or(Error::NativeFailure)?;
    let expected = search
        .path
        .as_ptr()
        .cast::<sys::TC_bytes>()
        .wrapping_add(start);
    if report.path != expected {
        return Err(Error::NativeFailure);
    }
    // SAFETY: Each initialized TC_bytes is a transparent CertificateDer borrowing
    // the target or a source candidate. The result holds the scratch borrow.
    let path: &[CertificateDer<'a>] =
        unsafe { slice::from_raw_parts(expected.cast(), report.count) };
    let target = path.last().ok_or(Error::NativeFailure)?.as_bytes();
    Ok(DiscoveredPath {
        anchor_index: report.anchor_index,
        validation: valid_report(target, report.validation, validation)?,
        path,
    })
}
