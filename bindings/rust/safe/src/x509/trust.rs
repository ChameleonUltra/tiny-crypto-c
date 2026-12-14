// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate a certificate using a held trust source and indexed CRLs.

#[cfg(tc_cms_signed_data_path)]
use super::source::CapturedAnchor;
use super::{
    crl_index::Index,
    path::{CertificateDer, PathOptions, PathWorkspace, SearchWorkspace},
    revocation::{self, CoverageDecision, Decision},
    source::SourceRef,
    PublicKey, SignatureBudget, SignatureInput, UtcTime,
};
use crate::Error;

/// Whether unavailable revocation evidence prevents acceptance.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EvidencePolicy {
    /// Require current applicable evidence for every non-anchor path member.
    #[default]
    Required,
    /// Accept a path with missing current evidence and report the first gap.
    WhenAvailable,
}

/// Rules for the target path and the distinct paths of CRL signers.
#[derive(Clone, Copy)]
pub struct Policy<'input> {
    /// Constraints and evaluation time for the target certificate path.
    pub certificate: PathOptions<'input>,
    /// Freshness, scope, ordering, and signer-path rules for CRL evidence.
    pub revocation: revocation::Options<'input>,
    /// How to handle path members without applicable revocation evidence.
    pub evidence: EvidencePolicy,
    /// Maximum certificate candidates available to path discovery.
    pub max_candidates: usize,
}

/// Stable candidate and CRL sources for one policy and evaluation time.
///
/// Construction checks basic policy limits and requires the target and CRL
/// signer policies to use the same evaluation time. The configured anchors
/// remain the application's trust decision.
pub struct Context<'input> {
    source: SourceRef<'input>,
    crls: &'input Index<'input, 'input>,
    policy: Policy<'input>,
}

/// Scratch that can be reused as soon as authentication returns.
///
/// Reserve one held path slot per path member excluding the anchor. Size
/// the validation, search and revocation workspaces for the same operation.
pub struct Scratch<
    'work,
    'arena,
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
> {
    /// Certificate path validation workspace.
    pub validation: &'work mut PathWorkspace<'arena>,
    /// Scratch storage for exploring candidate paths.
    pub search: &'work mut SearchWorkspace<DEPTH>,
    /// Caller storage retaining the selected certificate path.
    pub held_path: &'work mut [CertificateDer<'input>],
    /// Workspace for checking revocation of the selected path.
    pub revocation: &'work mut revocation::Workspace<CRLS, NODES, DEPTH, POLICIES>,
}

/// Revocation evidence at the accepted certificate's evaluation time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    /// Applicable current evidence covered every checked path member.
    Covered,
    /// No applicable current evidence covered this path member.
    Missing {
        /// Zero-based position in the certificate path.
        certificate_index: usize,
    },
}

/// A certificate accepted by the configured path and revocation policies.
#[derive(Debug)]
pub struct Authenticated<'der> {
    der: &'der [u8],
    key: PublicKey<'der>,
    at: UtcTime,
    anchor_index: usize,
    evidence: Evidence,
}

impl<'der> Authenticated<'der> {
    /// DER bytes for the accepted target certificate.
    pub const fn der(&self) -> &'der [u8] {
        self.der
    }

    /// Parsed public key carried by the accepted target certificate.
    pub const fn public_key(&self) -> PublicKey<'der> {
        self.key
    }

    /// Time used to evaluate the target path and revocation evidence.
    pub const fn evaluation_time(&self) -> UtcTime {
        self.at
    }

    /// Position of the selected anchor in the context's source.
    pub const fn anchor_index(&self) -> usize {
        self.anchor_index
    }

    /// Revocation evidence status for the accepted path.
    pub const fn evidence(&self) -> Evidence {
        self.evidence
    }
}

/// A verified certificate decision under the configured revocation policy.
pub type Outcome<'der> = OutcomeFor<Authenticated<'der>>;

/// A revocation decision for an authenticated object.
#[derive(Debug)]
pub enum OutcomeFor<Accepted> {
    /// The path passed and the configured evidence policy allowed acceptance.
    Accepted(Accepted),
    /// The certificate path could not be accepted under the evidence policy.
    Rejected(Rejection),
}

/// Why a valid certificate path failed its revocation evidence policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    /// The path passed, but required evidence did not cover this member.
    MissingEvidence {
        /// Zero-based index from the anchor-issued member of the path.
        certificate_index: usize,
    },
    /// Authenticated evidence marks this path member as revoked.
    Revoked {
        /// Zero-based index from the anchor-issued member of the path.
        certificate_index: usize,
        /// Time recorded by the issuer or responder for this revocation.
        revoked_at: UtcTime,
        /// Time the certificate became invalid, when reported.
        invalidity_date: Option<UtcTime>,
        /// Native revocation reason code.
        reason: u8,
    },
}

impl core::fmt::Display for Rejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingEvidence { certificate_index } => {
                write!(
                    f,
                    "certificate {certificate_index} lacks revocation evidence"
                )
            }
            Self::Revoked {
                certificate_index, ..
            } => {
                write!(f, "certificate {certificate_index} is revoked")
            }
        }
    }
}

impl core::error::Error for Rejection {}

impl<Accepted> OutcomeFor<Accepted> {
    /// Returns the accepted object or the revocation evidence decision.
    pub fn into_result(self) -> Result<Accepted, Rejection> {
        match self {
            Self::Accepted(value) => Ok(value),
            Self::Rejected(rejection) => Err(rejection),
        }
    }

    #[cfg(tc_cms_signed_data_path)]
    pub(crate) fn map_accepted<T>(self, f: impl FnOnce(Accepted) -> T) -> OutcomeFor<T> {
        match self {
            Self::Accepted(value) => OutcomeFor::Accepted(f(value)),
            Self::Rejected(rejection) => OutcomeFor::Rejected(rejection),
        }
    }
}

impl<'input> Context<'input> {
    /// Both policies must use the same evaluation time and positive limits.
    #[cfg(tc_capability = "x509-path-discover")]
    pub fn new(
        source: super::path::CandidateSource<'input>,
        crls: &'input Index<'input, 'input>,
        policy: Policy<'input>,
    ) -> Result<Self, Error> {
        Self::new_with_source(SourceRef::Array(source), crls, policy)
    }

    /// Use a borrowed certificate source for both certificate and CRL signer paths.
    /// The source's counts, order and records must stay stable while held.
    /// The selected anchor is checked again before it is used for CRL evidence.
    /// A changed anchor or record count returns `Error::Invalid`. A source read
    /// failure returns `Error::Io`.
    #[cfg(tc_capability = "x509-path-discover-source")]
    pub fn from_source(
        source: &'input dyn super::path::CertificateSource,
        crls: &'input Index<'input, 'input>,
        policy: Policy<'input>,
    ) -> Result<Self, Error> {
        Self::new_with_source(SourceRef::callback(source), crls, policy)
    }

    #[cfg(tc_capability = "cms-validation")]
    pub(crate) fn set_crl_order(&mut self, order: revocation::OrderPolicy) {
        self.policy.revocation.order_policy = order;
    }

    #[cfg(tc_capability = "cms-validation")]
    pub(crate) fn validation_inputs(
        &self,
    ) -> (
        SourceRef<'input>,
        &'input Index<'input, 'input>,
        Policy<'input>,
    ) {
        (self.source, self.crls, self.policy)
    }

    fn new_with_source(
        source: SourceRef<'input>,
        crls: &'input Index<'input, 'input>,
        policy: Policy<'input>,
    ) -> Result<Self, Error> {
        if policy.certificate.at != policy.revocation.signer_policy.at
            || policy.max_candidates == 0
            || policy.certificate.max_input == 0
            || policy.certificate.max_certificates == 0
            || policy.revocation.signer_policy.max_input == 0
            || policy.revocation.signer_policy.max_certificates == 0
            || policy.revocation.max_candidate_bytes == 0
        {
            return Err(Error::Argument);
        }
        Ok(Self {
            source,
            crls,
            policy,
        })
    }

    #[cfg(tc_capability = "piv-chuid-authenticate")]
    pub(crate) fn for_key_purpose<'purpose>(
        &self,
        purpose: &'purpose [u8],
        key_usage: u16,
    ) -> Result<Context<'purpose>, Error>
    where
        'input: 'purpose,
    {
        let mut policy = self.policy;
        let certificate = &mut policy.certificate;
        if certificate
            .required_eku
            .is_some_and(|required| required != purpose)
        {
            return Err(Error::Argument);
        }
        certificate.required_key_usage =
            Some(certificate.required_key_usage.unwrap_or(0) | key_usage);
        certificate.required_eku = Some(purpose);
        certificate.inhibit_any_eku = true;
        Ok(Context {
            source: self.source,
            crls: self.crls,
            policy,
        })
    }

    /// Validate the target path and check its CRL evidence under one budget.
    ///
    /// `WhenAvailable` accepts a missing current CRL and records the gap in
    /// the result. A revoked certificate, invalid evidence, unsupported
    /// evidence or exhausted limit prevents acceptance under either policy.
    /// A certificate index counts from the anchor-issued member.
    ///
    /// The callback verifies the original message or a prepared digest
    /// under the supplied key. Its views expire when it returns.
    pub fn authenticate<
        'der,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
    >(
        &self,
        der: &'der [u8],
        scratch: Scratch<'_, '_, 'der, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Outcome<'der>, Error>
    where
        'input: 'der,
    {
        // SAFETY: An empty overlay leaves the target constraints intact.
        unsafe {
            self.authenticate_with_policy(
                der,
                scratch,
                budget,
                #[cfg(tc_capability = "x509-revocation-ocsp")]
                None,
                |_, _, _| Ok(()),
                verify,
            )
        }
    }

    /// Validate the path using indexed CRLs and a DER OCSP response for the target.
    ///
    /// An applicable, authenticated response can cover the target. An unusable
    /// response leaves the target to the CRL check. Other path members use CRLs.
    /// The context's evidence policy handles any gaps. Authenticated
    /// revocation takes precedence, and exhausted storage or work returns
    /// [Error::Limit].
    /// The callback has the same contract as [Self::authenticate].
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    pub fn authenticate_with_leaf_ocsp<
        'der,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
    >(
        &self,
        der: &'der [u8],
        scratch: Scratch<'_, '_, 'der, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        evidence: revocation::LeafOcspEvidence<'_, '_>,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Outcome<'der>, Error>
    where
        'input: 'der,
    {
        // SAFETY: An empty overlay leaves the target constraints intact.
        unsafe {
            self.authenticate_with_policy(
                der,
                scratch,
                budget,
                Some(evidence),
                |_, _, _| Ok(()),
                verify,
            )
        }
    }

    /// Tighten target constraints before discovery, charging the same work cap.
    ///
    /// # Safety
    /// Change only target purpose, key usage and initial policy constraints.
    /// Replacement spans must borrow static storage or the exact target DER.
    pub(crate) unsafe fn authenticate_with_policy<
        'der,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
    >(
        &self,
        der: &'der [u8],
        scratch: Scratch<'_, '_, 'der, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        #[cfg(tc_capability = "x509-revocation-ocsp")] evidence: Option<
            revocation::LeafOcspEvidence<'_, '_>,
        >,
        prepare: impl FnOnce(
            &mut tiny_crypto_c_sys::TC_X509_path_options,
            &tiny_crypto_c_sys::TC_X509_path_workspace,
            &mut usize,
        ) -> Result<(), Error>,
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Outcome<'der>, Error>
    where
        'input: 'der,
    {
        if der.is_empty() {
            return Err(Error::Argument);
        }
        if der.len() > self.policy.certificate.max_input
            || self.source.candidate_count() > self.policy.max_candidates
        {
            return Err(Error::Limit);
        }
        // SAFETY: The caller holds the target DER and supplies a target-only policy overlay.
        let (found, anchor) = unsafe {
            super::path::discover::discover_with_budget(
                der,
                self.source,
                &self.policy.certificate,
                scratch.validation,
                scratch.search,
                (budget, prepare),
                |message, key, work| verify(SignatureInput::Message(message), key, work),
            )
        }?;
        let key = found.validation.public_key;
        let path = revocation::HeldPath::retain(
            found,
            self.source,
            anchor,
            self.policy.certificate.at,
            scratch.held_path,
        )?;
        self.check_path(
            path,
            key,
            revocation::Scratch {
                validation: scratch.validation,
                search: scratch.search,
                revocation: scratch.revocation,
            },
            budget,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            evidence,
            verify,
        )
    }

    #[cfg(tc_cms_signed_data_path)]
    pub(crate) fn cms_path_inputs(&self) -> (SourceRef<'input>, PathOptions<'input>, usize) {
        (
            self.source,
            self.policy.certificate,
            self.policy.max_candidates,
        )
    }

    #[cfg(tc_cms_signed_data_path)]
    pub(crate) fn retain_cms_path<'der, 'storage>(
        &self,
        path: crate::x509::path::DiscoveredPath<'der, '_>,
        anchor: Option<CapturedAnchor<'der>>,
        storage: &'storage mut [CertificateDer<'der>],
    ) -> Result<revocation::HeldPath<'der, 'storage>, Error>
    where
        'input: 'der,
    {
        revocation::HeldPath::retain(
            path,
            self.source,
            anchor,
            self.policy.certificate.at,
            storage,
        )
    }

    pub(crate) fn check_path<
        'der,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
    >(
        &self,
        path: revocation::HeldPath<'der, '_>,
        key: PublicKey<'der>,
        scratch: revocation::Scratch<'_, '_, CRLS, NODES, DEPTH, POLICIES>,
        budget: &mut SignatureBudget,
        #[cfg(tc_capability = "x509-revocation-ocsp")] evidence: Option<
            revocation::LeafOcspEvidence<'_, '_>,
        >,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Outcome<'der>, Error> {
        let der = path
            .certificates()
            .last()
            .ok_or(Error::NativeFailure)?
            .as_bytes();
        let at = path.evaluation_time();
        let evidence = match path.check_coverage(
            self.crls,
            &self.policy.revocation,
            scratch,
            budget,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            evidence,
            verify,
        )? {
            CoverageDecision::Resolved(Decision::Good) => Evidence::Covered,
            CoverageDecision::Uncovered { certificate_index } => {
                if self.policy.evidence == EvidencePolicy::Required {
                    return Ok(Outcome::Rejected(Rejection::MissingEvidence {
                        certificate_index,
                    }));
                }
                Evidence::Missing { certificate_index }
            }
            CoverageDecision::Resolved(Decision::Revoked {
                certificate_index,
                revoked_at,
                invalidity_date,
                reason,
            }) => {
                return Ok(Outcome::Rejected(Rejection::Revoked {
                    certificate_index,
                    revoked_at,
                    invalidity_date,
                    reason,
                }))
            }
        };
        Ok(Outcome::Accepted(Authenticated {
            der,
            key,
            at,
            anchor_index: path.anchor_index(),
            evidence,
        }))
    }
}
