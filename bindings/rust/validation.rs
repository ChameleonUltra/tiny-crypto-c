// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Host X.509 and CMS validation with an explicit UTC evaluation time.
use super::{
    cms, ffi,
    identity::ChuidProfile,
    parse::{check, span, spans, workspace, Error, Layout, ParseLimits, Storage},
    piv_objects::{biometric::Format, PivApplication},
};

/// Verify ordered segments under the supplied DER AlgorithmIdentifier and
/// SubjectPublicKeyInfo. The empty slice represents an empty message.
pub fn verify_message(
    parts: &[&[u8]],
    algorithm: &[u8],
    signature: &[u8],
    spki: &[u8],
    work: &mut usize,
) -> Result<(), Error> {
    if parts.len() > ffi::TC_FFI_VALIDATION_MAX_PARTS as usize {
        return Err(Error(ffi::TC_FFI_LIMIT));
    }
    let segments = spans(parts);
    // SAFETY: Descriptors and their slices stay live for the call. Only the
    // exclusively borrowed budget can be written.
    check(unsafe {
        ffi::TC_FFI_x509_verify_message(
            segments.as_ptr(),
            segments.len(),
            span(algorithm),
            span(signature),
            span(spki),
            work,
        )
    })
}

/// Verify a precomputed digest. Supply the complete DER AlgorithmIdentifier
/// and SubjectPublicKeyInfo and the signature without its BIT STRING wrapper.
pub fn verify_digest(
    digest: &[u8],
    algorithm: &[u8],
    signature: &[u8],
    spki: &[u8],
    work: &mut usize,
) -> Result<(), Error> {
    // SAFETY: All spans borrow live inputs disjoint from the mutable budget.
    check(unsafe {
        ffi::TC_FFI_x509_verify_digest(
            span(digest),
            span(algorithm),
            span(signature),
            span(spki),
            work,
        )
    })
}

/// Check one issuer link using the issuer's DER Name and SubjectPublicKeyInfo.
/// Check the issuer's authorization and the chain to a trusted anchor separately.
pub fn check_issuer(
    certificate: &[u8],
    issuer_name: &[u8],
    spki: &[u8],
    limits: &mut ParseLimits,
) -> Result<(), Error> {
    // SAFETY: All inputs live through this call. Only the work counter is writable.
    check(unsafe {
        ffi::TC_FFI_x509_issuer_check(
            span(certificate),
            span(issuer_name),
            span(spki),
            limits.native(),
            &mut limits.work,
        )
    })
}

/// Check a DER certificate's signature with the issuer certificate's public key.
///
/// Set `limits.max_depth` to at most 32. Each input costs one unit per byte
/// before parsing, then verification consumes additional work. `limits.work`
/// holds the remaining budget even on failure.
/// Use [Trust::validate_certificate] for path, trust, validity and revocation checks.
pub fn verify_signature(
    certificate: &[u8],
    issuer: &[u8],
    limits: &mut ParseLimits,
) -> Result<(), Error> {
    // SAFETY: Both DER spans remain readable during the call. The exclusive
    // limits borrow keeps the writable counter disjoint from the inputs.
    check(unsafe {
        ffi::TC_FFI_x509_verify_signature(
            span(certificate),
            span(issuer),
            limits.native(),
            &mut limits.work,
        )
    })
}

/// Trusted evaluation time in whole seconds. Native validation checks calendar bounds.
#[derive(Clone, Copy, Debug)]
pub struct UtcTime {
    /// Calendar year.
    pub year: u16,
    /// Month number, starting with January as 1.
    pub month: u8,
    /// Day of the month, starting at 1.
    pub day: u8,
    /// Hour on the 24-hour clock.
    pub hour: u8,
    /// Minutes past the hour.
    pub minute: u8,
    /// Seconds past the minute.
    pub second: u8,
}

#[derive(Clone, Copy, Debug)]
/// Policy for requiring revocation evidence during certificate validation.
pub enum Revocation {
    /// Require the configured evidence for successful verification.
    Required = ffi::TC_FFI_REVOCATION_REQUIRED as isize,
    /// Accept missing CRLs and expose the coverage gap in the report.
    WhenAvailable = ffi::TC_FFI_REVOCATION_WHEN_AVAILABLE as isize,
}

#[derive(Debug, PartialEq, Eq)]
/// Results of the configured checks and the work remaining.
pub struct Report {
    /// The chosen anchor for certificate validation. CMS omits this index.
    pub anchor_index: Option<usize>,
    /// Whether revocation evidence was checked during validation.
    pub revocation_checked: bool,
    /// Work units left after the operation.
    pub remaining: usize,
}

#[derive(Clone, Copy, Debug)]
/// Credential profile used to select certificate purpose and identifier rules.
pub enum CardProfile {
    /// Federal Personal Identity Verification (PIV) profile.
    Piv = ffi::TC_FFI_CARD_PIV as isize,
    /// Legacy TWIC profile.
    TwicLegacy = ffi::TC_FFI_CARD_TWIC_LEGACY as isize,
    /// NEXGEN TWIC profile.
    TwicNexgen = ffi::TC_FFI_CARD_TWIC_NEXGEN as isize,
    /// PIV-Interoperable profile.
    PivI = ffi::TC_FFI_CARD_PIVI as isize,
    /// Commercial identity verification profile.
    Civ = ffi::TC_FFI_CARD_CIV as isize,
}

#[derive(Clone, Copy, Debug)]
/// Expected key slot and card identity to match against certificate fields.
pub enum CardKey<'a> {
    /// 9E. The profile selects the accepted card authentication EKU.
    CardAuthentication,
    /// 9A. Use the GUID from the CHUID and an empty trust purpose.
    PivAuthentication {
        /// Card GUID to match against the certificate identity.
        card_guid: &'a [u8; 16],
        /// Whether to apply TWIC reader rules for equivalent identifiers.
        twic_reader_policy: bool,
    },
}

/// DER response for the leaf. CRLs still cover issuer revocation.
pub struct OcspEvidence<'a> {
    /// Complete DER-encoded OCSP response for the leaf certificate.
    pub response: &'a [u8],
    /// Maximum number of OCSP single responses to inspect.
    pub max_responses: usize,
    /// Upper bound on the number of certificates processed.
    pub max_certificates: usize,
}

/// Identifiers borrow the original DER certificate.
#[derive(Debug, PartialEq, Eq)]
pub struct CardCertificateReport<'a> {
    /// Validation result for this operation.
    pub validation: Report,
    /// Federal Agency Smart Credential Number.
    pub fascn: Option<&'a [u8]>,
    /// Encoded OID contents, excluding the ASN.1 tag and length.
    pub fascn_oid: Option<&'a [u8]>,
    /// Card UUID in URN form.
    pub uuid_urn: Option<&'a [u8]>,
    /// Optional cardholder UUID in URN form.
    pub cardholder_uuid_urn: Option<&'a [u8]>,
}

impl PivApplication {
    /// Choose the signed CHUID schema for this application and card profile.
    pub fn chuid_profile(
        self,
        profile: CardProfile,
        piv_legacy: bool,
    ) -> Result<ChuidProfile, Error> {
        let mut selected = 0;
        // SAFETY: The only output is a live, distinct selector.
        check(unsafe {
            ffi::TC_FFI_piv_card_chuid_profile(
                self as u32,
                profile as u32,
                piv_legacy.into(),
                &mut selected,
            )
        })?;
        match selected {
            ffi::TC_FFI_CHUID_PIV => Ok(ChuidProfile::Piv),
            ffi::TC_FFI_CHUID_PIV_SP800_73_4 => Ok(ChuidProfile::PivSp800_73_4),
            ffi::TC_FFI_CHUID_TWIC_SIGNED => Ok(ChuidProfile::TwicSigned),
            _ => Err(super::parse::BAD_LAYOUT),
        }
    }
}

/// A biometric BC value and the policy for its signed record.
pub struct Biometric<'a> {
    /// Encoded biometric record to authenticate.
    pub value: &'a [u8],
    /// Record format to apply to the biometric data.
    pub format: Format,
    /// Expected signature profile for this biometric.
    pub signature_kind: cms::PivCmsKind,
    /// Require the validity interval to cover the evaluation time.
    pub require_current: bool,
}

/// Hash input excludes the container's tag and length.
pub enum SecurityCheck<'a> {
    /// Authenticate the signed Security Object.
    Authenticate,
    /// Compare the supplied object with its authenticated digest.
    Digest(u16, &'a [u8]),
    /// Check the selected inventory against authenticated digests.
    Inventory {
        /// Object identifiers and their encoded contents to check against the signed inventory.
        objects: &'a [(u16, &'a [u8])],
        /// Unsigned CHUID data to check against the Security Object.
        unsigned_chuid: bool,
    },
}

/// The certificate and CHUID are validated before either dependent check.
pub struct Credential<'a> {
    /// Credential profile used to interpret this record.
    pub profile: CardProfile,
    /// CHUID bytes to check against the signing certificate.
    pub signed_chuid: &'a [u8],
    /// Object syntax selected for the CHUID.
    pub schema: ChuidProfile,
    /// Whether to apply TWIC reader rules for equivalent identifiers.
    pub twic_reader_policy: bool,
    /// Optional biometric evidence to evaluate.
    pub biometric: Option<Biometric<'a>>,
    /// Authentication requested for the Security Object.
    pub security: Option<(&'a [u8], SecurityCheck<'a>)>,
}

/// DER certificates in issuer-to-signer order, before revocation checks.
#[derive(Debug, PartialEq, Eq)]
pub struct CmsPath {
    /// Certificate path returned for the selected signer.
    pub certificates: Vec<Vec<u8>>,
    /// Zero-based index of the selected trust anchor.
    pub anchor_index: usize,
    /// Work units left after the operation.
    pub remaining: usize,
}

/// Select the original ContentInfo, or a single SignerInfo with the digest
/// independently computed over the content and the optional certificates field.
pub enum CmsPathInput<'a> {
    /// Select a signer from a complete CMS ContentInfo.
    ContentInfo(&'a [u8]),
    /// Supply a SignerInfo and its verification inputs directly.
    Signer {
        /// Full encoding borrowed from the input.
        encoded: &'a [u8],
        /// Digest of the detached content covered by the signature.
        digest: &'a [u8],
        /// Certificates supplied with the selected SignerInfo.
        certificates: &'a [u8],
    },
}

enum Target<'a> {
    Certificate,
    Credential(&'a Credential<'a>),
    ContentSigner(CardProfile),
    Card(&'a ffi::TC_FFI_card_certificate_request, &'a mut [usize; 8]),
    Cms(&'a CmsRequest<'a>),
}

/// Per-call exceptions. Combining flags preserves all other verification checks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidationCompatibility(pub(crate) u32);

impl ValidationCompatibility {
    /// Use canonical encodings and CRL number ordering.
    pub const STRICT: Self = Self(ffi::TC_FFI_COMPAT_STRICT);
    /// Order CRLs by their issuance time when the selected policy permits it.
    pub const CRL_THIS_UPDATE: Self = Self(ffi::TC_FFI_COMPAT_CRL_THIS_UPDATE);
    /// Permit BER framing of CMS envelopes independently of attribute encoding.
    pub const CMS_BER_ENVELOPE: Self = Self(ffi::TC_FFI_COMPAT_CMS_BER_ENVELOPE);
    /// Permit BER framing of signed attributes under the selected compatibility profile.
    pub const CMS_BER_ATTRIBUTES: Self = Self(ffi::TC_FFI_COMPAT_CMS_BER_ATTRIBUTES);
    /// Accept an omitted RSA algorithm parameter where the profile permits it.
    pub const CMS_ABSENT_RSA_PARAMETERS: Self = Self(ffi::TC_FFI_COMPAT_CMS_ABSENT_RSA_PARAMETERS);
}

impl core::ops::BitOr for ValidationCompatibility {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Borrowed DER records. Include CRL signers in candidates even when trusted.
pub struct Trust<'a> {
    /// Trust anchors explicitly selected by the caller.
    pub anchors: &'a [&'a [u8]],
    /// Untrusted certificates available for path construction.
    pub candidates: &'a [&'a [u8]],
    /// Certificate revocation lists available for checking the path.
    pub crls: &'a [&'a [u8]],
    /// Time at which to evaluate the supplied evidence.
    pub at: UtcTime,
    /// How to handle missing revocation evidence.
    pub revocation: Revocation,
    /// Explicit policy exceptions, with zero selecting strict verification.
    pub compatibility: ValidationCompatibility,
    /// Optional extended key usage OID value.
    pub purpose: &'a [u8],
    /// Key usage required of the target certificate.
    pub key_usage: u16,
    /// Work budget available to this operation.
    pub work: usize,
}

/// One signer and the expected content type OID value.
pub struct CmsRequest<'a> {
    /// Expected content type as OID value bytes.
    pub expected_type: &'a [u8],
    /// Signer selection used for this request.
    pub signer: Option<&'a [u8]>,
    /// Zero-based position in the SignerInfos set.
    pub signer_index: usize,
    /// Detached content parts concatenated in the supplied order.
    pub detached: &'a [&'a [u8]],
    /// Attribute identifier profile used to recognize signed fields.
    pub attribute_oids: cms::AttributeOids,
    /// Treatment of attributes outside the selected profile.
    pub other_attributes: cms::OtherAttributes,
}

impl<'a> CmsRequest<'a> {
    fn descriptor(&self, parts: &[ffi::TC_FFI_bytes]) -> ffi::TC_FFI_cms_request {
        ffi::TC_FFI_cms_request {
            expected_type: span(self.expected_type),
            signer: span(self.signer.unwrap_or_default()),
            detached: parts.as_ptr(),
            detached_count: parts.len(),
            signer_index: self.signer_index,
            attribute_oids: self.attribute_oids as u32,
            other_attributes: self.other_attributes as u32,
        }
    }

    fn check(&self) -> Result<(), Error> {
        if self.detached.len() > ffi::TC_FFI_VALIDATION_MAX_PARTS as usize {
            return Err(Error(ffi::TC_FFI_LIMIT));
        }
        if self.signer == Some(&[]) {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        Ok(())
    }

    /// Select the first signer. Trust supplies the validation policy.
    pub fn new(expected_type: &'a [u8]) -> Self {
        Self {
            expected_type,
            signer: None,
            signer_index: 0,
            detached: &[],
            attribute_oids: cms::AttributeOids::Cms,
            other_attributes: cms::OtherAttributes::SkipListed,
        }
    }
}

/// Borrowed DER lists, separate from the evaluation time and validation policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Records<'a> {
    /// Trust anchors explicitly selected by the caller.
    pub anchors: &'a [&'a [u8]],
    /// Untrusted certificates available for path construction.
    pub candidates: &'a [&'a [u8]],
    /// Certificate revocation lists available for checking the path.
    pub crls: &'a [&'a [u8]],
}

impl Records<'_> {
    pub(crate) fn with_native(
        self,
        invoke: impl FnOnce(&mut ffi::TC_FFI_trust) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.anchors.len() > ffi::TC_FFI_VALIDATION_MAX_ANCHORS as usize
            || self.candidates.len() > ffi::TC_FFI_VALIDATION_MAX_CANDIDATES as usize
            || self.crls.len() > ffi::TC_FFI_VALIDATION_MAX_CRLS as usize
        {
            return Err(Error(ffi::TC_FFI_LIMIT));
        }
        let roots = spans(self.anchors);
        let candidates = spans(self.candidates);
        let crls = spans(self.crls);
        invoke(&mut ffi::TC_FFI_trust {
            anchors: roots.as_ptr(),
            anchor_count: roots.len(),
            candidates: candidates.as_ptr(),
            candidate_count: candidates.len(),
            crls: crls.as_ptr(),
            crl_count: crls.len(),
            purpose: span(&[]),
            key_usage: 0,
            year: 0,
            month: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            revocation: 0,
            compatibility: 0,
        })
    }
}

impl<'a> Trust<'a> {
    /// Select only the DER lists for a store publication.
    pub fn records(&self) -> Records<'a> {
        Records {
            anchors: self.anchors,
            candidates: self.candidates,
            crls: self.crls,
        }
    }

    /// Require CRL coverage for every path member by default.
    pub fn new(anchors: &'a [&'a [u8]], at: UtcTime) -> Self {
        Self {
            anchors,
            candidates: &[],
            crls: &[],
            at,
            revocation: Revocation::Required,
            compatibility: ValidationCompatibility::STRICT,
            purpose: &[],
            key_usage: 0,
            work: 200_000_000,
        }
    }

    /// Validate a DER certificate against this policy, evaluation time and trust anchors.
    pub fn validate_certificate(&self, encoded: &[u8]) -> Result<Report, Error> {
        self.validate(encoded, Target::Certificate)
    }

    /// Check the DER content signer against the card profile, path, time and revocation policy.
    pub fn validate_content_signer(
        &self,
        signer: &[u8],
        profile: CardProfile,
    ) -> Result<Report, Error> {
        self.validate(signer, Target::ContentSigner(profile))
    }

    /// Verify the signature and build its path before revocation checks.
    pub fn build_cms_path(
        &self,
        input: CmsPathInput<'_>,
        request: &CmsRequest<'_>,
    ) -> Result<CmsPath, Error> {
        request.check()?;
        let (encoded, digest, certificates) = match input {
            CmsPathInput::ContentInfo(encoded) => (encoded, &[][..], &[][..]),
            CmsPathInput::Signer {
                encoded,
                digest,
                certificates,
            } if !digest.is_empty() => (encoded, digest, certificates),
            _ => return Err(Error(ffi::TC_FFI_ARGUMENT)),
        };
        let parts = spans(request.detached);
        let message = request.descriptor(&parts);
        let mut report = ffi::TC_FFI_validation_report {
            anchor_index: usize::MAX,
            remaining: 0,
            revocation_checked: 0,
        };
        let mut members: [_; ffi::TC_FFI_VALIDATION_MAX_CANDIDATES as usize] =
            core::array::from_fn(|_| span(&[]));
        self.with_native(|trust, scratch| {
            // SAFETY: All byte spans and descriptors stay live. Output slots are disjoint.
            unsafe {
                ffi::TC_FFI_cms_path_build(
                    span(encoded),
                    &message,
                    span(digest),
                    span(certificates),
                    trust,
                    self.work,
                    scratch,
                    &mut report,
                    members.as_mut_ptr(),
                    members.len(),
                )
            }
        })?;
        let mut chain = Vec::new();
        for member in members.iter().take_while(|m| m.length != 0) {
            // SAFETY: A successful call returns DER views into the still-borrowed
            // signer, encoded message, certificates or trust records.
            chain.push(unsafe { core::slice::from_raw_parts(member.data, member.length) }.to_vec());
        }
        Ok(CmsPath {
            certificates: chain,
            anchor_index: report.anchor_index,
            remaining: report.remaining,
        })
    }

    /// Verify the selected CMS signer and validate its certificate against this trust policy.
    pub fn validate_cms(&self, encoded: &[u8], request: &CmsRequest<'_>) -> Result<Report, Error> {
        request.check()?;
        self.validate(encoded, Target::Cms(request))
    }

    /// Check the DER 9E certificate, signed CHUID and selected dependent objects.
    /// The anchor identifies the card path. Revocation coverage includes all checked paths.
    pub fn validate_credential(
        &self,
        card: &[u8],
        request: &Credential<'_>,
    ) -> Result<Report, Error> {
        self.validate(card, Target::Credential(request))
    }

    /// Validate a single card certificate at the configured time under the selected profile.
    pub fn validate_card_certificate<'der>(
        &self,
        encoded: &'der [u8],
        profile: CardProfile,
        key: CardKey<'_>,
        ocsp: Option<OcspEvidence<'_>>,
    ) -> Result<CardCertificateReport<'der>, Error> {
        let (key_reference, card_guid, reader) = match key {
            CardKey::CardAuthentication => {
                (ffi::TC_FFI_CARD_KEY_CARD_AUTHENTICATION, span(&[]), false)
            }
            CardKey::PivAuthentication {
                card_guid,
                twic_reader_policy,
            } => (
                ffi::TC_FFI_CARD_KEY_PIV_AUTHENTICATION,
                span(card_guid),
                twic_reader_policy,
            ),
        };
        let (ocsp, max_responses, max_certificates) = match ocsp {
            Some(evidence) if evidence.response.is_empty() => {
                return Err(Error(ffi::TC_FFI_ARGUMENT))
            }
            Some(evidence) => (
                span(evidence.response),
                evidence.max_responses,
                evidence.max_certificates,
            ),
            None => (span(&[]), 0, 0),
        };
        let request = ffi::TC_FFI_card_certificate_request {
            card_guid,
            ocsp,
            max_responses,
            max_certificates,
            profile: profile as u32,
            key_reference,
            twic_reader_policy: reader.into(),
        };
        let mut row = [0; 8];
        let validation = self.validate(encoded, Target::Card(&request, &mut row))?;
        let layout = Layout {
            input: encoded,
            row: &row,
        };
        Ok(CardCertificateReport {
            validation,
            fascn: layout.optional(0)?,
            fascn_oid: layout.optional(2)?,
            uuid_urn: layout.optional(4)?,
            cardholder_uuid_urn: layout.optional(6)?,
        })
    }

    // Keep the borrowed descriptors and their backing storage live for one native call.
    pub(crate) fn with_native(
        &self,
        invoke: impl FnOnce(&ffi::TC_FFI_trust, &ffi::TC_FFI_workspace) -> i32,
    ) -> Result<(), Error> {
        if self.anchors.is_empty() {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        self.records().with_native(|trust| {
            // SAFETY: constant queries with no pointer arguments.
            let (size, alignment) = unsafe {
                (
                    ffi::TC_FFI_validation_size(),
                    ffi::TC_FFI_validation_alignment(),
                )
            };
            let mut storage = Storage::new(size, alignment)?;
            let scratch = workspace(storage.as_mut_slice());
            trust.purpose = span(self.purpose);
            trust.key_usage = self.key_usage.into();
            trust.year = self.at.year.into();
            trust.month = self.at.month.into();
            trust.day = self.at.day.into();
            trust.hour = self.at.hour.into();
            trust.minute = self.at.minute.into();
            trust.second = self.at.second.into();
            trust.revocation = self.revocation as u32;
            trust.compatibility = self.compatibility.0;
            check(invoke(trust, &scratch))
        })
    }

    fn validate(&self, encoded: &[u8], target: Target<'_>) -> Result<Report, Error> {
        let mut report = ffi::TC_FFI_validation_report {
            anchor_index: usize::MAX,
            remaining: 0,
            revocation_checked: 0,
        };
        self.with_native(|trust, scratch| match target {
            Target::Credential(request) => {
                let (value, format, kind, current) = match &request.biometric {
                    Some(b) if !b.value.is_empty() => {
                        (b.value, b.format, b.signature_kind, b.require_current)
                    }
                    Some(_) => return ffi::TC_FFI_ARGUMENT,
                    None => (&[][..], Format::Unknown, cms::PivCmsKind::Biometric, false),
                };
                let security = request.security.as_ref().map_or(&[][..], |(data, _)| *data);
                if request.security.is_some() && security.is_empty() {
                    return ffi::TC_FFI_ARGUMENT;
                }
                let one;
                let (objects, single, unsigned): (&[(u16, &[u8])], bool, bool) =
                    match &request.security {
                        Some((
                            _,
                            SecurityCheck::Inventory {
                                objects,
                                unsigned_chuid,
                            },
                        )) => {
                            if objects.is_empty() {
                                return ffi::TC_FFI_ARGUMENT;
                            }
                            (*objects, false, *unsigned_chuid)
                        }
                        Some((_, SecurityCheck::Digest(container, data))) => {
                            one = [(*container, *data)];
                            (&one, true, false)
                        }
                        _ => (&[], false, false),
                    };
                if objects.len() > ffi::constants::LDS_MAX_GROUPS as usize {
                    return ffi::TC_FFI_LIMIT;
                }
                let (ids, parts): (Vec<_>, Vec<_>) =
                    objects.iter().map(|(id, bytes)| (*id, span(bytes))).unzip();
                // SAFETY: All descriptors and borrowed inputs stay live. Scratch and report
                // are exclusively borrowed and do not alias those inputs.
                unsafe {
                    ffi::TC_FFI_piv_credential_validate(
                        span(encoded),
                        request.profile as u32,
                        span(request.signed_chuid),
                        request.schema as u32,
                        request.twic_reader_policy.into(),
                        span(value),
                        format as u32,
                        kind as u32,
                        current.into(),
                        span(security),
                        ids.as_ptr(),
                        parts.as_ptr(),
                        parts.len(),
                        single.into(),
                        unsigned.into(),
                        trust,
                        self.work,
                        scratch,
                        &mut report,
                    )
                }
            }
            Target::ContentSigner(profile) => {
                // SAFETY: the signer and trust records remain live. Scratch and report are separate.
                unsafe {
                    ffi::TC_FFI_piv_content_signer_validate(
                        span(encoded),
                        profile as u32,
                        trust,
                        self.work,
                        scratch,
                        &mut report,
                    )
                }
            }
            Target::Card(request, row) => {
                // SAFETY: input slices live through the call and all three outputs are independent.
                unsafe {
                    ffi::TC_FFI_piv_card_certificate_validate(
                        span(encoded),
                        request,
                        row.as_mut_ptr(),
                        row.len(),
                        trust,
                        self.work,
                        scratch,
                        &mut report,
                    )
                }
            }
            Target::Cms(request) => {
                let parts = spans(request.detached);
                let message = request.descriptor(&parts);
                // SAFETY: descriptors and borrowed bytes live through the call. Scratch and report are separate.
                unsafe {
                    ffi::TC_FFI_cms_validate(
                        span(encoded),
                        &message,
                        trust,
                        self.work,
                        scratch,
                        &mut report,
                    )
                }
            }
            Target::Certificate => {
                // SAFETY: the same bounds and lifetimes hold for certificate validation.
                unsafe {
                    ffi::TC_FFI_x509_validate(span(encoded), trust, self.work, scratch, &mut report)
                }
            }
        })?;
        Ok(Report {
            anchor_index: (report.anchor_index != usize::MAX).then_some(report.anchor_index),
            revocation_checked: report.revocation_checked != 0,
            remaining: report.remaining,
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(u32)]
/// Rules for combining complete and delta revocation lists.
pub enum DeltaPolicy {
    #[default]
    /// Use complete CRLs without delta lists.
    CompleteOnly = ffi::constants::X509_CRL_COMPLETE_ONLY as u32,
    /// Apply a compatible delta list when available.
    IfAvailable = ffi::constants::X509_CRL_DELTA_IF_AVAILABLE as u32,
    /// Require a matching delta CRL.
    Required = ffi::constants::X509_CRL_DELTA_REQUIRED as u32,
}

#[derive(Default)]
/// Limits and freshness rules for processing revocation evidence.
pub struct RevocationOptions<'a> {
    /// Empty or one response per chain member. An empty member means no response.
    pub responses: &'a [&'a [u8]],
    /// Maximum number of OCSP single responses to inspect.
    pub max_responses: usize,
    /// Upper bound on the number of certificates processed.
    pub max_certificates: usize,
    /// Select whether and when to process a delta CRL.
    pub delta: DeltaPolicy,
    /// Clock difference allowed by the time checks, in seconds.
    pub skew_seconds: u32,
    /// Maximum accepted age of revocation evidence, in seconds.
    pub max_age_seconds: u32,
}

#[derive(Debug)]
/// Path position and issuer-reported details for a revoked certificate.
pub struct RevokedMember {
    /// Zero-based position in the certificate path.
    pub certificate_index: usize,
    /// Reason code reported by the issuer, when present.
    pub reason: u32,
    /// Revocation time reported by the issuer.
    pub revoked_at: UtcTime,
    /// Earlier time at which the key may have become invalid, if reported.
    pub invalidity_date: Option<UtcTime>,
}

#[derive(Debug)]
/// Result of evaluating revocation evidence for a certificate path.
pub struct RevocationReport {
    /// Revoked path member, if found.
    pub revoked: Option<RevokedMember>,
    /// Revocation reasons covered by the supplied evidence.
    pub reasons: u16,
    /// Work units left after the operation.
    pub remaining: usize,
}

impl Trust<'_> {
    /// Resolve revocation for an already validated chain, anchor-issued first,
    /// with the anchor excluded. Purpose and key usage apply to CRL signers.
    /// Requires Revocation::Required. Missing evidence returns an error.
    pub fn check_path_revocation(
        &self,
        chain: &[&[u8]],
        anchor_index: usize,
        options: &RevocationOptions<'_>,
    ) -> Result<RevocationReport, Error> {
        use super::parse::{flag, narrow, BAD_LAYOUT};
        let max = ffi::TC_FFI_VALIDATION_MAX_PARTS as usize;
        if chain.len() > max || options.responses.len() > max {
            return Err(Error(ffi::TC_FFI_LIMIT));
        }
        let members = spans(chain);
        let responses = spans(options.responses);
        let mut row = [0; 19];
        self.with_native(|trust, storage| {
            // SAFETY: Both descriptor lists and their backing slices stay live.
            // Validation scratch and the output row are exclusively borrowed.
            unsafe {
                ffi::TC_FFI_x509_path_check_revocation(
                    members.as_ptr(),
                    members.len(),
                    anchor_index,
                    trust,
                    responses.as_ptr(),
                    responses.len(),
                    options.max_responses,
                    options.max_certificates,
                    options.delta as u32,
                    options.skew_seconds,
                    options.max_age_seconds,
                    self.work,
                    storage,
                    row.as_mut_ptr(),
                    row.len(),
                )
            }
        })?;
        let revoked = match (narrow::<i32>(row[0])?, flag(row[18])?) {
            (ffi::constants::X509_REVOCATION_GOOD, false) => None,
            (ffi::constants::X509_REVOCATION_REVOKED, true) if row[1] < chain.len() => {
                Some(RevokedMember {
                    certificate_index: row[1],
                    reason: narrow(row[3])?,
                    revoked_at: UtcTime::from_fields(&row[5..11])?,
                    invalidity_date: flag(row[4])?
                        .then(|| UtcTime::from_fields(&row[11..17]))
                        .transpose()?,
                })
            }
            _ => return Err(BAD_LAYOUT),
        };
        Ok(RevocationReport {
            revoked,
            reasons: narrow(row[2])?,
            remaining: row[17],
        })
    }
}
