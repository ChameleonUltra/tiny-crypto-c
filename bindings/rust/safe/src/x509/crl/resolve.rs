// SPDX-License-Identifier: GPL-2.0-or-later
//! Revocation evidence for an X.509 path discovered against a held trust source.

use super::{
    crl_index::Index,
    cursor::read_native,
    path::{CertificateDer, DiscoveredPath, PathOptions, PathWorkspace, SearchWorkspace},
    signature::message_digest_provider,
    source::{CapturedAnchor, SourceRef},
    PublicKey, SignatureBudget, SignatureInput, SignedMessage, UtcTime,
};
use crate::Error;
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

#[cfg(tc_capability = "x509-revocation-ocsp")]
pub use crate::byte_part::BytePart as OcspResponse;

/// Optional DER OCSP responses in held path order, from the anchor-issued
/// member to the leaf. Use an empty response for a member covered only by CRLs.
#[cfg(tc_capability = "x509-revocation-ocsp")]
pub struct OcspEvidence<'a> {
    /// OCSP responses available for checking the path.
    pub responses: &'a [OcspResponse<'a>],
    /// Maximum number of SingleResponses in each response.
    pub max_responses: core::num::NonZeroUsize,
    /// Combined limit for embedded responder certificates and source candidates.
    /// Use zero to accept only direct issuer responses.
    pub max_certificates: usize,
}

#[cfg(tc_capability = "x509-revocation-ocsp")]
impl OcspEvidence<'_> {
    fn native(&self) -> sys::TC_X509_revocation_ocsp {
        sys::TC_X509_revocation_ocsp {
            responses: OcspResponse::native_parts(self.responses),
            count: self.responses.len(),
            max_responses: self.max_responses.get(),
            max_certificates: self.max_certificates,
        }
    }
}

/// A nonce-free DER OCSP response for the target certificate.
#[cfg(all(
    tc_capability = "x509-revocation-ocsp",
    tc_capability = "x509-trust-validate"
))]
pub struct LeafOcspEvidence<'der, 'scratch> {
    /// Complete DER-encoded OCSP response for the leaf certificate.
    pub response: &'der [u8],
    /// Scratch descriptors, one per discovered path member excluding the anchor.
    /// The check overwrites the descriptors and borrows them only for the call.
    pub slots: &'scratch mut [OcspResponse<'der>],
    /// Maximum number of SingleResponses in the response.
    pub max_responses: core::num::NonZeroUsize,
    /// Combined limit for embedded responder certificates and source candidates.
    /// Use zero to accept only direct issuer responses.
    pub max_certificates: usize,
}

#[cfg(all(
    tc_capability = "x509-revocation-ocsp",
    tc_capability = "x509-trust-validate"
))]
impl<'der> LeafOcspEvidence<'der, '_> {
    fn for_path(&mut self, count: usize) -> Result<OcspEvidence<'_>, Error> {
        let responses = self.slots.get_mut(..count).ok_or(Error::Limit)?;
        let (leaf, issuers) = responses.split_last_mut().ok_or(Error::NativeFailure)?;
        issuers.fill_with(|| OcspResponse::new(&[]));
        *leaf = OcspResponse::new(self.response);
        Ok(OcspEvidence {
            responses,
            max_responses: self.max_responses,
            max_certificates: self.max_certificates,
        })
    }
}

const fn no_ocsp() -> sys::TC_X509_revocation_ocsp {
    sys::TC_X509_revocation_ocsp {
        responses: core::ptr::null(),
        count: 0,
        max_responses: 0,
        max_certificates: 0,
    }
}

/// A validated certificate path borrowing its original trust source and caller storage.
pub struct HeldPath<'input, 'storage> {
    source: SourceRef<'input>,
    chain: &'storage [CertificateDer<'input>],
    anchor_index: usize,
    anchor: Option<CapturedAnchor<'input>>,
    at: UtcTime,
}

/// Discover a validated path and move its descriptors to caller-owned storage.
///
/// The path preserves the selected anchor, evaluation time and source for the
/// revocation check. The certificate bytes stay where the caller supplied them.
/// Reuse both workspaces when this call returns. `storage` needs one descriptor
/// per path certificate, excluding the anchor.
#[cfg(tc_capability = "x509-path-discover")]
pub fn discover<'input, 'storage, const DEPTH: usize>(
    target: &'input [u8],
    source: super::path::CandidateSource<'input>,
    options: &PathOptions<'input>,
    validation: &mut PathWorkspace<'_>,
    search: &mut SearchWorkspace<DEPTH>,
    storage: &'storage mut [CertificateDer<'input>],
    verify: impl FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<HeldPath<'input, 'storage>, Error> {
    let found = super::path::discover(target, source, options, validation, search, verify)?;
    HeldPath::retain(found, SourceRef::Array(source), None, options.at, storage)
}

/// Discover a validated path from borrowed records and retain its descriptors.
///
/// Keep the certificate source stable while using the held path. Both
/// workspaces can be reused when this call returns. `storage` needs one
/// descriptor per path certificate, excluding the anchor. A failed source
/// read returns `Error::Io`. A changed source count returns `Error::Invalid`.
#[cfg(tc_capability = "x509-path-discover-source")]
pub fn discover_from_source<'input, 'storage, const DEPTH: usize>(
    target: &'input [u8],
    source: &'input dyn super::path::CertificateSource,
    options: &PathOptions<'input>,
    validation: &mut PathWorkspace<'_>,
    search: &mut SearchWorkspace<DEPTH>,
    storage: &'storage mut [CertificateDer<'input>],
    verify: impl FnMut(&SignedMessage<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<HeldPath<'input, 'storage>, Error> {
    let source = SourceRef::callback(source);
    let (found, anchor) = super::path::discover::discover_impl(
        target, source, options, validation, search, None, verify,
    )?;
    HeldPath::retain(found, source, anchor, options.at, storage)
}

/// Evidence selection when a complete CRL and delta CRLs can cover the target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeltaPolicy {
    /// Use complete CRLs without delta lists.
    CompleteOnly,
    /// Apply a compatible delta list when available.
    IfAvailable,
    /// Require a matching delta CRL.
    Required,
}

/// Order CRLs in the same scope by number, or opt into ordering by `thisUpdate`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrderPolicy {
    /// CRL sequence number assigned by the issuer.
    Number,
    /// Order applicable CRLs by their thisUpdate time.
    ThisUpdate,
}

impl DeltaPolicy {
    pub(crate) fn native(self) -> sys::TC_X509_crl_delta_policy {
        match self {
            DeltaPolicy::CompleteOnly => sys::TC_X509_crl_delta_policy_TC_X509_CRL_COMPLETE_ONLY,
            DeltaPolicy::IfAvailable => {
                sys::TC_X509_crl_delta_policy_TC_X509_CRL_DELTA_IF_AVAILABLE
            }
            DeltaPolicy::Required => sys::TC_X509_crl_delta_policy_TC_X509_CRL_DELTA_REQUIRED,
        }
    }
}

impl OrderPolicy {
    pub(crate) fn native(self) -> sys::TC_X509_crl_order_policy {
        match self {
            OrderPolicy::Number => sys::TC_X509_crl_order_policy_TC_X509_CRL_ORDER_NUMBER,
            OrderPolicy::ThisUpdate => sys::TC_X509_crl_order_policy_TC_X509_CRL_ORDER_THIS_UPDATE,
        }
    }
}

/// Policy for CRL freshness, applicability and signer path validation.
#[derive(Clone, Copy)]
pub struct Options<'a> {
    /// Requirements for CRL signers. Use the held path's evaluation time.
    pub signer_policy: PathOptions<'a>,
    /// Limit on bytes fetched for candidate certificates.
    pub max_candidate_bytes: usize,
    /// Rule for pairing a delta CRL with a complete list.
    pub delta_policy: DeltaPolicy,
    /// Rule used to select the most recent applicable list.
    pub order_policy: OrderPolicy,
    /// Clock difference allowed by the time checks, in seconds.
    pub clock_skew_seconds: u32,
    /// Maximum evidence age in seconds. Zero disables the age bound and
    /// requires OCSP responses to supply nextUpdate when OCSP is selected.
    pub max_age_seconds: u32,
}

/// Bounded storage used during revocation resolution.
///
/// Reserve one `CRLS` entry per indexed CRL, one `NODES` entry per distinct
/// path certificate and signer dependency, including OCSP delegates without
/// nocheck, the same `DEPTH` as the search
/// workspace, and at least the validation workspace's policy capacity.
pub struct Workspace<
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
> {
    states: [u8; CRLS],
    scopes: [MaybeUninit<sys::TC_X509_revocation_scope>; CRLS],
    nodes: [MaybeUninit<sys::TC_X509_revocation_node>; NODES],
    signer_path: [MaybeUninit<sys::TC_bytes>; DEPTH],
    signer_policies: [MaybeUninit<sys::TC_bytes>; POLICIES],
}

impl<const CRLS: usize, const NODES: usize, const DEPTH: usize, const POLICIES: usize>
    Workspace<CRLS, NODES, DEPTH, POLICIES>
{
    /// Initialize empty storage for reuse by the caller.
    pub const fn new() -> Self {
        Self {
            states: [0; CRLS],
            scopes: [const { MaybeUninit::uninit() }; CRLS],
            nodes: [const { MaybeUninit::uninit() }; NODES],
            signer_path: [const { MaybeUninit::uninit() }; DEPTH],
            signer_policies: [const { MaybeUninit::uninit() }; POLICIES],
        }
    }
}

impl<const CRLS: usize, const NODES: usize, const DEPTH: usize, const POLICIES: usize> Default
    for Workspace<CRLS, NODES, DEPTH, POLICIES>
{
    fn default() -> Self {
        Self::new()
    }
}

/// Caller-owned buffers for signer validation and evidence resolution.
/// The buffers are reusable when the check returns.
pub struct Scratch<
    'work,
    'arena,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
> {
    /// Workspace for validating the issuer and selected path.
    pub validation: &'work mut PathWorkspace<'arena>,
    /// Scratch storage for exploring candidate paths.
    pub search: &'work mut SearchWorkspace<DEPTH>,
    /// Workspace for evaluating evidence from the supplied lists and responses.
    pub revocation: &'work mut Workspace<CRLS, NODES, DEPTH, POLICIES>,
}

/// An authenticated revocation decision for a validated path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Every path member has complete reason coverage.
    Good,
    /// Evidence records this certificate as revoked.
    Revoked {
        /// Position in the held path, counting from the anchor-issued member.
        certificate_index: usize,
        /// Revocation time reported by the issuer.
        revoked_at: UtcTime,
        /// Earlier time at which the key may have become invalid, if reported.
        invalidity_date: Option<UtcTime>,
        /// Reason code reported by the issuer, when present.
        reason: u8,
    },
}

pub(super) enum CoverageDecision {
    Resolved(Decision),
    #[cfg(tc_capability = "x509-trust-validate")]
    Uncovered {
        certificate_index: usize,
    },
}

impl<'input, 'storage> HeldPath<'input, 'storage> {
    pub(super) fn retain(
        found: DiscoveredPath<'input, '_>,
        source: SourceRef<'input>,
        observed: Option<CapturedAnchor<'input>>,
        at: UtcTime,
        storage: &'storage mut [CertificateDer<'input>],
    ) -> Result<Self, Error> {
        let anchor = source.retain_anchor(found.anchor_index, observed)?;
        let count = found.certificates().count();
        let chain = storage.get_mut(..count).ok_or(Error::Limit)?;
        for (slot, bytes) in chain.iter_mut().zip(found.certificates()) {
            *slot = CertificateDer::new(bytes);
        }
        Ok(HeldPath {
            source,
            chain,
            anchor_index: found.anchor_index,
            anchor,
            at,
        })
    }

    /// Return the certificates retained for this validated path.
    pub fn certificates(&self) -> &[CertificateDer<'input>] {
        self.chain
    }

    /// Return the selected trust anchor position.
    pub const fn anchor_index(&self) -> usize {
        self.anchor_index
    }

    /// Return the evaluation time for this retained path.
    pub const fn evaluation_time(&self) -> UtcTime {
        self.at
    }

    /// Authenticate applicable CRLs and resolve revocation for this path.
    ///
    /// Supply CRL signer certificates and their issuers in the source passed to
    /// discovery. The callback verifies every message or digest under its
    /// supplied key and returns `Error::Invalid` for a signature mismatch.
    /// Callback inputs expire when the callback returns. Do not unwind from it.
    /// Missing evidence returns `Error::Unsupported`. Exhausted storage or work
    /// returns `Error::Limit`. Reuse all scratch after the call returns.
    pub fn check_crls<
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
    >(
        &self,
        crls: &Index<'_, '_>,
        options: &Options<'_>,
        scratch: Scratch<'_, '_, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Decision, Error> {
        match self.resolve(crls, (options, no_ocsp()), scratch, budget, verify, false)? {
            CoverageDecision::Resolved(decision) => Ok(decision),
            #[cfg(tc_capability = "x509-trust-validate")]
            CoverageDecision::Uncovered { .. } => Err(Error::NativeFailure),
        }
    }

    /// Resolve revocation using CRLs and responses for the exact held path.
    ///
    /// Supply one response slot for each member returned by [Self::certificates].
    /// The member's issuer and any authorized responder are checked under the
    /// held source and anchor. This operation consumes nonce-free evidence.
    /// A usable OCSP GOOD fills coverage. A current CRL can still establish
    /// revocation. Unusable OCSP evidence falls back to CRLs. Missing coverage
    /// returns [Error::Unsupported] and exhausted storage or work [Error::Limit].
    ///
    /// The callback and scratch have the same contract as [Self::check_crls].
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    pub fn check_revocation_with_ocsp<
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
    >(
        &self,
        crls: &Index<'_, '_>,
        options: &Options<'_>,
        evidence: OcspEvidence<'_>,
        scratch: Scratch<'_, '_, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Decision, Error> {
        if evidence.responses.len() != self.chain.len() {
            return Err(Error::Argument);
        }
        match self.resolve(
            crls,
            (options, evidence.native()),
            scratch,
            budget,
            verify,
            false,
        )? {
            CoverageDecision::Resolved(decision) => Ok(decision),
            #[cfg(tc_capability = "x509-trust-validate")]
            CoverageDecision::Uncovered { .. } => Err(Error::NativeFailure),
        }
    }

    #[cfg(tc_capability = "x509-trust-validate")]
    pub(super) fn check_coverage<
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
    >(
        &self,
        crls: &Index<'_, '_>,
        options: &Options<'_>,
        scratch: Scratch<'_, '_, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        #[cfg(tc_capability = "x509-revocation-ocsp")] mut evidence: Option<
            LeafOcspEvidence<'_, '_>,
        >,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<CoverageDecision, Error> {
        let ocsp = no_ocsp();
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let ocsp = match evidence.as_mut() {
            Some(evidence) => evidence.for_path(self.chain.len())?.native(),
            None => ocsp,
        };
        self.resolve(crls, (options, ocsp), scratch, budget, verify, true)
    }

    fn resolve<const CRLS: usize, const NODES: usize, const DEPTH: usize, const POLICIES: usize>(
        &self,
        crls: &Index<'_, '_>,
        (options, ocsp): (&Options<'_>, sys::TC_X509_revocation_ocsp),
        scratch: Scratch<'_, '_, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
        _report_uncovered: bool,
    ) -> Result<CoverageDecision, Error> {
        if options.signer_policy.at != self.at {
            return Err(Error::Argument);
        }
        let (report, _) = self.source.with_native(self.anchor, |source| {
            let index = crls.native();
            let signer_policy = options
                .signer_policy
                .native(message_digest_provider(&mut verify));
            let search = scratch.search.native();
            let workspace = scratch.revocation;
            let options = sys::TC_X509_revocation_options {
                index: &index,
                source,
                signer_policy: &signer_policy,
                anchor_index: self.anchor_index,
                max_candidate_bytes: options.max_candidate_bytes,
                delta_policy: options.delta_policy.native(),
                order_policy: options.order_policy.native(),
                time: sys::TC_X509_revocation_time {
                    at: self.at.native(),
                    clock_skew_seconds: options.clock_skew_seconds,
                    max_age_seconds: options.max_age_seconds,
                },
                ocsp,
            };
            let scratch = sys::TC_X509_revocation_workspace {
                validation: &scratch.validation.native,
                search: &search,
                states: workspace.states.as_mut_ptr(),
                state_capacity: CRLS,
                nodes: workspace.nodes.as_mut_ptr().cast(),
                node_capacity: NODES,
                scopes: workspace.scopes.as_mut_ptr().cast(),
                scope_capacity: CRLS,
                signer_path: workspace.signer_path.as_mut_ptr().cast(),
                signer_path_capacity: DEPTH,
                signer_policies: workspace.signer_policies.as_mut_ptr().cast(),
                signer_policy_capacity: POLICIES,
            };
            // SAFETY: Only scratch and the budget are writable. All evidence and the callback
            // stay live through this synchronous call. The report owns its fields.
            read_native(|out| unsafe {
                #[cfg(tc_capability = "x509-trust-validate")]
                if _report_uncovered {
                    return sys::tc_x509_path_revocation_coverage(
                        CertificateDer::native_parts(self.chain),
                        self.chain.len(),
                        &options,
                        &scratch,
                        &mut budget.remaining,
                        out,
                    );
                }
                sys::TC_X509_path_check_revocation(
                    CertificateDer::native_parts(self.chain),
                    self.chain.len(),
                    &options,
                    &scratch,
                    &mut budget.remaining,
                    out,
                )
            })
        })?;
        match report.status {
            sys::TC_X509_revocation_status_TC_X509_REVOCATION_GOOD => {
                Ok(CoverageDecision::Resolved(Decision::Good))
            }
            #[cfg(tc_capability = "x509-trust-validate")]
            sys::TC_X509_revocation_status_TC_X509_REVOCATION_UNDETERMINED
                if _report_uncovered && report.certificate_index < self.chain.len() =>
            {
                Ok(CoverageDecision::Uncovered {
                    certificate_index: report.certificate_index,
                })
            }
            sys::TC_X509_revocation_status_TC_X509_REVOCATION_REVOKED
                if report.certificate_index < self.chain.len()
                    && report.evidence.revocation.found != 0 =>
            {
                let entry = report.evidence.revocation;
                Ok(CoverageDecision::Resolved(Decision::Revoked {
                    certificate_index: report.certificate_index,
                    revoked_at: UtcTime::from_native_ref(&entry.revoked_at)?,
                    invalidity_date: (entry.has_invalidity_date != 0)
                        .then(|| UtcTime::from_native_ref(&entry.invalidity_date))
                        .transpose()?,
                    reason: entry.reason.try_into().map_err(|_| Error::NativeFailure)?,
                }))
            }
            _ => Err(Error::NativeFailure),
        }
    }
}
