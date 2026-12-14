// SPDX-License-Identifier: GPL-2.0-or-later
use super::Workspace;
use crate::{
    cms::{path::SignedDataRequest, AttributeEncoding, SignerEncoding, VerificationPolicy},
    span, status,
    x509::{
        crl_index::Index,
        message_digest_provider,
        revocation::OrderPolicy,
        trust::{self, EvidencePolicy, Policy},
        Certificate, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Compatibility choices shared by certificate, CMS and card validation.
/// Defaults require numbered CRLs, DER and explicit rsaEncryption parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidationCompatibility {
    /// Rank applicable CRLs by number or by thisUpdate.
    pub crl_order: OrderPolicy,
    /// Framing of SignedData and SignerInfo.
    pub cms_envelope: SignerEncoding,
    /// Encoding and ordering of signed attributes.
    pub cms_attributes: AttributeEncoding,
    /// Accept an absent rsaEncryption parameters field.
    pub allow_absent_rsa_parameters: bool,
}

impl Default for ValidationCompatibility {
    fn default() -> Self {
        Self {
            crl_order: OrderPolicy::Number,
            cms_envelope: SignerEncoding::Der,
            cms_attributes: AttributeEncoding::Der,
            allow_absent_rsa_parameters: false,
        }
    }
}

impl ValidationCompatibility {
    fn flags(self) -> sys::TC_validation_compatibility {
        let mut flags = sys::TC_validation_compatibility_TC_COMPAT_STRICT;
        if self.crl_order == OrderPolicy::ThisUpdate {
            flags |= sys::TC_validation_compatibility_TC_COMPAT_CRL_THIS_UPDATE;
        }
        if self.cms_envelope != SignerEncoding::Der {
            flags |= sys::TC_validation_compatibility_TC_COMPAT_CMS_BER_ENVELOPE;
        }
        if self.cms_attributes != AttributeEncoding::Der {
            flags |= sys::TC_validation_compatibility_TC_COMPAT_CMS_BER_ATTRIBUTES;
        }
        if self.allow_absent_rsa_parameters {
            flags |= sys::TC_validation_compatibility_TC_COMPAT_CMS_ABSENT_RSA_PARAMETERS;
        }
        flags
    }
}

/// A certificate accepted under the context's trust and evidence policy.
/// The parsed fields borrow the original DER and survive workspace reuse.
#[derive(Debug)]
pub struct CertificateReport<'der> {
    /// Certificate bytes borrowed from the decoded object.
    pub certificate: Certificate<'der>,
    /// Time at which to evaluate the supplied evidence.
    pub at: UtcTime,
    /// Zero-based index of the selected trust anchor.
    pub anchor_index: usize,
    /// False when optional evidence was missing for a path member.
    pub revocation_checked: bool,
}

impl<'der> CertificateReport<'der> {
    pub(crate) fn from_native(
        encoded: &'der [u8],
        report: sys::TC_X509_validation_report,
    ) -> Result<Self, Error> {
        Ok(Self {
            certificate: Certificate::from_native(encoded, report.certificate)?,
            at: UtcTime::from_native(report.at)?,
            anchor_index: report.anchor_index,
            revocation_checked: report.revocation_checked != 0,
        })
    }
}

/// Evidence coverage for the accepted SignedData signer path.
#[derive(Debug, Eq, PartialEq)]
pub struct CmsReport {
    /// False when optional evidence was missing for a path member.
    pub revocation_checked: bool,
}

/// Borrowed trust snapshot and policy for native X.509 and CMS validation.
///
/// Both paths share parsing limits, evaluation time, maximum input bytes and
/// maximum certificates. Use zero clock skew and zero maximum evidence age.
/// Each operation uses at most the smaller of the two path work limits and
/// charges the caller's budget even on failure. Keep the source, CRLs, and
/// signed bytes stable through the acceptance decision.
pub struct Context<'input> {
    trust: trust::Context<'input>,
    verification: VerificationPolicy,
}

impl<'input> Context<'input> {
    /// Use the supplied anchors, untrusted candidates and indexed CRLs.
    #[cfg(tc_capability = "x509-path-discover")]
    pub fn new(
        source: crate::x509::path::CandidateSource<'input>,
        crls: &'input Index<'input, 'input>,
        policy: Policy<'input>,
        verification: VerificationPolicy,
    ) -> Result<Self, Error> {
        Self::from_trust(trust::Context::new(source, crls, policy)?, verification)
    }

    /// Read certificates from a stable external source during each operation.
    #[cfg(tc_capability = "x509-path-discover-source")]
    pub fn from_source(
        source: &'input dyn crate::x509::path::CertificateSource,
        crls: &'input Index<'input, 'input>,
        policy: Policy<'input>,
        verification: VerificationPolicy,
    ) -> Result<Self, Error> {
        Self::from_trust(
            trust::Context::from_source(source, crls, policy)?,
            verification,
        )
    }

    /// Reuse an existing trust policy. Reject incompatible path limits and
    /// freshness requirements before starting any validation.
    pub fn from_trust(
        trust: trust::Context<'input>,
        verification: VerificationPolicy,
    ) -> Result<Self, Error> {
        let (_, _, policy) = trust.validation_inputs();
        let cert = policy.certificate;
        let signer = policy.revocation.signer_policy;
        if cert.parsing != signer.parsing
            || cert.max_input != signer.max_input
            || cert.max_certificates != signer.max_certificates
            || cert.clock_skew_seconds != 0
            || signer.clock_skew_seconds != 0
            || policy.revocation.clock_skew_seconds != 0
            || policy.revocation.max_age_seconds != 0
        {
            return Err(Error::Argument);
        }
        verification.native()?;
        Ok(Self {
            trust,
            verification,
        })
    }

    /// Return the effective choices from the CRL and CMS policies.
    pub fn compatibility(&self) -> ValidationCompatibility {
        ValidationCompatibility {
            crl_order: self.trust.validation_inputs().2.revocation.order_policy,
            cms_envelope: self.verification.signer,
            cms_attributes: self.verification.attributes.encoding,
            allow_absent_rsa_parameters: self.verification.allow_absent_rsa_parameters,
        }
    }

    /// Replace all four compatibility choices while retaining the attribute
    /// OIDs, unknown attribute policy, trust anchors and evidence requirements.
    /// BER signed attributes require BER verification support.
    pub fn with_compatibility(mut self, policy: ValidationCompatibility) -> Result<Self, Error> {
        self.trust.set_crl_order(policy.crl_order);
        self.verification.signer = policy.cms_envelope;
        self.verification.attributes.encoding = policy.cms_attributes;
        self.verification.allow_absent_rsa_parameters = policy.allow_absent_rsa_parameters;
        self.verification.native()?;
        Ok(self)
    }

    /// Evaluation time shared by certificate and CRL signer paths.
    pub fn evaluation_time(&self) -> UtcTime {
        self.trust.validation_inputs().2.certificate.at
    }

    #[cfg(tc_capability = "piv-card-certificate-validation")]
    pub(crate) fn requires_certificate_eku(&self) -> bool {
        let (_, _, policy) = self.trust.validation_inputs();
        policy.certificate.required_eku.is_some()
    }

    /// Validate DER, its issuer path and current CRL evidence (RFC 5280 §6).
    /// The verifier must authenticate each message or digest under the supplied key.
    pub fn validate_certificate<'der>(
        &self,
        encoded: &'der [u8],
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<CertificateReport<'der>, Error> {
        if encoded.is_empty() {
            return Err(Error::Argument);
        }
        self.with_native(workspace, budget, verify, |context, work| {
            let mut report = MaybeUninit::uninit();
            // SAFETY: Only VALID initializes the report. Its spans borrow encoded.
            status(unsafe {
                sys::TC_X509_validate(span(encoded), context, work, report.as_mut_ptr())
            })?;
            // SAFETY: The validation result above guarantees an initialized report.
            CertificateReport::from_native(encoded, unsafe { report.assume_init() })
        })
    }

    /// Validate SignedData, its selected signer path and current CRL evidence.
    /// The verifier must authenticate both signed messages and prehashed digests.
    pub fn validate_cms(
        &self,
        request: SignedDataRequest<'_, '_>,
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<CmsReport, Error> {
        request.check()?;
        self.with_native(workspace, budget, verify, |context, work| {
            let mut checked = 0;
            // SAFETY: The request and detached spans outlive this synchronous call.
            status(unsafe {
                sys::TC_CMS_validate(&request.native(), context, work, &mut checked)
            })?;
            Ok(CmsReport {
                revocation_checked: checked != 0,
            })
        })
    }

    // Keep all native pointers scoped to this synchronous call. Moving a Rust
    // Context between operations cannot invalidate any of the descriptors.
    pub(crate) fn with_native<T>(
        &self,
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
        invoke: impl FnOnce(&sys::TC_validation_context, &mut usize) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let limit = budget.remaining().min(self.work_limit());
        let mut work = limit;
        let provider = message_digest_provider(&mut verify);
        let result = self.with_descriptor(workspace.credential(), &provider, |context| {
            invoke(context, &mut work)
        });
        budget.charge(limit.checked_sub(work).ok_or(Error::NativeFailure)?)?;
        result
    }

    fn work_limit(&self) -> usize {
        let (_, _, policy) = self.trust.validation_inputs();
        policy
            .certificate
            .max_work
            .min(policy.revocation.signer_policy.max_work)
    }

    // Both policy descriptors stay live until the native check completes.
    // Validation phases run serially and share the arena, verifier and one work counter.
    #[cfg(tc_capability = "piv-card-check")]
    pub(crate) fn with_card_contexts<T>(
        &self,
        content: &Self,
        workspace: &mut Workspace<'_>,
        budget: &mut SignatureBudget,
        mut verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
        invoke: impl FnOnce(
            &sys::TC_validation_context,
            &sys::TC_validation_context,
            &mut usize,
        ) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let limit = budget
            .remaining()
            .min(self.work_limit())
            .min(content.work_limit());
        let mut work = limit;
        let provider = message_digest_provider(&mut verify);
        let storage = workspace.credential();
        let result = self.with_descriptor(storage, &provider, |card| {
            content.with_descriptor(storage, &provider, |signer| invoke(card, signer, &mut work))
        });
        budget.charge(limit.checked_sub(work).ok_or(Error::NativeFailure)?)?;
        result
    }

    fn with_descriptor<T>(
        &self,
        workspace: &sys::TC_CMS_credential_workspace,
        provider: &sys::TC_X509_signature_provider,
        invoke: impl FnOnce(&sys::TC_validation_context) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (source, crls, policy) = self.trust.validation_inputs();
        let signer = policy.revocation.signer_policy;
        let result = source.with_native(None, |certificates| {
            let index = crls.native();
            let trust = sys::TC_validation_trust {
                certificates,
                crls: &index,
            };
            let crl_signer = constraints(&signer);
            let certificate = constraints(&policy.certificate);
            let mut options = sys::TC_validation_options {
                at: policy.certificate.at.native(),
                parsing: policy.certificate.parsing.into(),
                signatures: sys::TC_X509_signature_provider {
                    context: provider.context,
                    verify: provider.verify,
                    verify_digest: provider.verify_digest,
                },
                max_certificates: policy.certificate.max_certificates,
                max_input: policy.certificate.max_input,
                max_candidates: policy.max_candidates,
                max_candidate_bytes: policy.revocation.max_candidate_bytes,
                certificate,
                crl_signer,
                verification: self
                    .verification
                    .attributes
                    .native(sys::TC_CMS_envelope_encoding_TC_CMS_ENVELOPE_DER),
                delta_policy: policy.revocation.delta_policy.native(),
                order_policy: OrderPolicy::Number.native(),
                revocation: match policy.evidence {
                    EvidencePolicy::Required => {
                        sys::TC_validation_revocation_TC_VALIDATION_REVOCATION_REQUIRED
                    }
                    EvidencePolicy::WhenAvailable => {
                        sys::TC_validation_revocation_TC_VALIDATION_REVOCATION_WHEN_AVAILABLE
                    }
                },
            };
            // SAFETY: The native policy setter only writes the compatibility fields
            // of this initialized, exclusively borrowed descriptor.
            status(unsafe {
                sys::TC_validation_options_set_compatibility(
                    &mut options,
                    // MSVC uses signed C enums. The setter takes a uint32_t mask.
                    self.compatibility().flags() as _,
                )
            })?;
            let mut context = MaybeUninit::uninit();
            // SAFETY: The stack descriptors, verifier and exclusive workspace remain
            // borrowed until invoke returns. Success initializes the context.
            status(unsafe {
                sys::TC_validation_context_init(&trust, &options, workspace, context.as_mut_ptr())
            })?;
            // SAFETY: The context was initialized and its borrowed descriptors outlive invoke.
            invoke(unsafe { context.assume_init_ref() })
        });
        result.map(|(report, _)| report)
    }
}

fn constraints(
    policy: &crate::x509::path::PathOptions<'_>,
) -> sys::TC_validation_certificate_policy {
    // The composed context supplies one provider for both paths.
    let path = policy.native(sys::TC_X509_signature_provider {
        verify: None,
        verify_digest: None,
        context: core::ptr::null_mut(),
    });
    sys::TC_validation_certificate_policy {
        initial_policies: path.initial_policies,
        initial_policy_count: path.initial_policy_count,
        anchor_names: path.anchor_names,
        // Credential preflight distinguishes an absent purpose from an empty OID.
        purpose: crate::optional_span(policy.required_eku),
        key_usage: path.key_usage,
        flags: path.flags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{tlv::Limits, x509::path::PathOptions};

    #[test]
    fn compatibility_switches_are_independent() {
        let strict = ValidationCompatibility::default();
        assert_eq!(
            strict.flags(),
            sys::TC_validation_compatibility_TC_COMPAT_STRICT
        );
        let mut policy = strict;
        policy.crl_order = OrderPolicy::ThisUpdate;
        assert_eq!(
            policy.flags(),
            sys::TC_validation_compatibility_TC_COMPAT_CRL_THIS_UPDATE
        );
        policy = strict;
        policy.allow_absent_rsa_parameters = true;
        assert_eq!(
            policy.flags(),
            sys::TC_validation_compatibility_TC_COMPAT_CMS_ABSENT_RSA_PARAMETERS
        );
        #[cfg(tc_capability = "cms-verify-ber")]
        {
            policy = strict;
            policy.cms_envelope = SignerEncoding::Ber;
            assert_eq!(
                policy.flags(),
                sys::TC_validation_compatibility_TC_COMPAT_CMS_BER_ENVELOPE
            );
            policy = strict;
            policy.cms_attributes = AttributeEncoding::BerDefiniteOrder;
            assert_eq!(
                policy.flags(),
                sys::TC_validation_compatibility_TC_COMPAT_CMS_BER_ATTRIBUTES
            );
        }
    }

    #[test]
    fn absent_purpose_is_distinct_from_an_empty_oid() {
        let limits = Limits {
            max_input: 1024,
            max_value: 1024,
            max_elements: 32,
            max_depth: 8,
        };
        let at = UtcTime::new(2026, 1, 1, 0, 0, 0).unwrap();
        let mut policy = PathOptions::new(at, limits, 3, 1024, 1000);
        assert!(constraints(&policy).purpose.data.is_null());
        policy.required_eku = Some(&[]);
        let empty = constraints(&policy);
        assert!(!empty.purpose.data.is_null());
        assert_eq!(empty.purpose.length, 0);
        assert_ne!(
            empty.flags & sys::TC_X509_PATH_REQUIRE_EXTENDED_KEY_USAGE,
            0
        );
        let oid = b"\x2b\x06\x01\x05\x05\x07\x03\x02";
        policy.required_eku = Some(oid);
        let selected = constraints(&policy);
        assert_eq!(selected.purpose.data, oid.as_ptr());
        assert_eq!(selected.purpose.length, oid.len());
    }
}
