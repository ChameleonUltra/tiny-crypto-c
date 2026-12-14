// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate a Security Object under its CHUID signer and check mapped data.

use super::{
    chuid_authentication::AuthenticatedChuid,
    objects::{security::DataGroupMap, span_descriptor, ContainerEncoding},
    signed_objects::SecurityEnvelope,
};
use crate::{
    borrowed_span, buffer,
    cms::{
        path::{
            trust::{authenticate_signed_data_with_policy, Outcome},
            SignedDataRequest,
        },
        AttributeOids, SignerEncoding,
    },
    span, status,
    x509::{
        trust::{Authenticated, OutcomeFor},
        PublicKey, SignatureBudget, SignatureInput,
    },
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

pub use crate::cms::path::trust::{Options, Scratch};

#[cfg(tc_piv_security_digest)]
pub use crate::byte_part::BytePart as DataPart;

#[cfg(tc_piv_security_digest)]
mod inventory;
#[cfg(tc_piv_security_digest)]
pub use inventory::{AuthenticatedInventory, InventoryObject};

// TWIC Part 2 v5 section 4.6.5 identifies the unsigned CHUID in the group map.
#[cfg(any(
    tc_twic_unsigned_chuid_validation,
    tc_capability = "twic-legacy-authenticate-live"
))]
pub(super) const UNSIGNED_CHUID_CONTAINER: u16 = 0x3002;

/// A Security Object signed by the authenticated CHUID signer. Its LDS group
/// numbers match the outer map.
pub struct AuthenticatedSecurity<'input, 'content> {
    envelope: SecurityEnvelope<'input>,
    signer: Authenticated<'input>,
    lds_der: &'content [u8],
    #[cfg(tc_piv_security_digest)]
    lds: sys::TC_LDS_security_object,
    #[cfg(tc_piv_security_digest)]
    limits: crate::tlv::Limits,
    #[cfg(tc_piv_security_digest)]
    profile: super::certificate_profile::Profile,
    #[cfg(tc_twic_unsigned_chuid_validation)]
    signed_card: super::chuid_authentication::ChuidIdentity<'input>,
}

impl<'input, 'content> AuthenticatedSecurity<'input, 'content> {
    /// The original Security Object, including its outer map.
    pub const fn encoded(&self) -> &'input [u8] {
        self.envelope.encoded()
    }

    /// The checked outer map. It stays outside the CMS signature.
    pub const fn mapping(&self) -> DataGroupMap<'input> {
        self.envelope.object().mapping
    }

    /// Original attached CMS octets from the card response.
    pub const fn content_octets(&self) -> &'input [u8] {
        self.envelope.cms().content_octets()
    }

    /// The signed LDS structure in DER. Constructed BER content can borrow the
    /// join buffer supplied to authentication.
    pub const fn lds_der(&self) -> &'content [u8] {
        self.lds_der
    }

    /// Return the authenticated signer and trust evidence.
    pub const fn signer(&self) -> &Authenticated<'input> {
        &self.signer
    }

    #[cfg(tc_piv_security_digest)]
    pub(super) fn metered_mapping(
        &self,
        budget: &mut SignatureBudget,
    ) -> Result<DataGroupMap<'input>, Error> {
        let mapping = self.mapping();
        // Each record is three bytes and the parsed map has at most 16 records.
        budget.charge(mapping.encoded().len())?;
        Ok(mapping)
    }

    /// Compare the signed LDS digest for the container's declared group.
    ///
    /// Supply the exact container value bytes in order. For a 53 or 7E
    /// container, pass its value. For TWIC printed information, supply the
    /// decrypted value. Check the required containers and their application
    /// semantics before relying on a match.
    #[cfg(tc_piv_security_digest)]
    pub fn check_digest<const N: usize>(
        &self,
        container_id: u16,
        parts: &[DataPart<'_>],
        frames: &mut crate::tlv::Frames<N>,
        budget: &mut SignatureBudget,
    ) -> Result<DigestCheck, Error> {
        if parts.is_empty() {
            return Err(Error::Argument);
        }
        let Some(group) = self.metered_mapping(budget)?.group_for(container_id) else {
            return Ok(DigestCheck::Unmapped);
        };
        self.check_mapped_group(group, parts, frames, budget)
    }

    /// Check a group obtained from this object's validated mapping.
    #[cfg(tc_piv_security_digest)]
    pub(super) fn check_mapped_group<const N: usize>(
        &self,
        group: u8,
        parts: &[DataPart<'_>],
        frames: &mut crate::tlv::Frames<N>,
        budget: &mut SignatureBudget,
    ) -> Result<DigestCheck, Error> {
        let mut matched = 0;
        // SAFETY: The authenticated LDS and requested parts borrow immutable bytes.
        status(unsafe {
            sys::tc_piv_security_hash_check(
                &self.lds,
                group.into(),
                DataPart::native_parts(parts),
                parts.len(),
                &self.limits.into(),
                frames.native(),
                &mut budget.remaining,
                &mut matched,
            )
        })?;
        match matched {
            0 => Ok(DigestCheck::Mismatch),
            1 => Ok(DigestCheck::Match),
            _ => Err(Error::NativeFailure),
        }
    }
}

/// The result of checking one container value against the signed LDS digest.
#[cfg(any(tc_piv_security_digest, tc_capability = "piv-credential-validation"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestCheck {
    /// The object matches the authenticated digest.
    Match,
    /// The computed digest differs from the signed value.
    Mismatch,
    /// The object has no data group mapping.
    Unmapped,
}

/// The original Security Object in the selected container encoding.
pub struct Request<'input> {
    /// Full encoding borrowed from the input.
    pub encoded: &'input [u8],
    /// Framing rules applied while decoding the signed data.
    pub encoding: ContainerEncoding,
}

/// Authenticate attached Security Object content and reconcile its outer map.
/// The CHUID card profile governs both the CMS and LDS digest algorithms.
///
/// The operation uses the CHUID's exact signer, trust context and evaluation
/// time. Original CMS octets are verified before reading or joining the LDS
/// content. DER and single-chunk BER borrow the original bytes. For multiple
/// BER chunks, supply a join buffer at least as large as the encoded OCTET
/// STRING. An empty buffer suffices for contiguous content.
///
/// The callback receives temporary signatures under their supplied keys.
/// A single budget covers parsing, authentication and CRL resolution.
pub fn authenticate<
    'input,
    'content,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    chuid: &AuthenticatedChuid<'input>,
    request: Request<'input>,
    options: &Options,
    content: &'content mut [u8],
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<OutcomeFor<AuthenticatedSecurity<'input, 'content>>, Error>
where
    'input: 'content,
{
    let trust = chuid.trust_context();
    let path = trust.cms_path_inputs().1;
    let limits = path.parsing;
    if request.encoded.len() > limits.max_input {
        return Err(Error::Limit);
    }
    budget.charge(request.encoded.len())?;
    let profile = chuid.profile();
    let mut verification = options.verification;
    verification.attributes.oids = if profile.is_twic() {
        AttributeOids::PivTwic
    } else {
        AttributeOids::Piv
    };
    let options = Options {
        verification,
        max_candidate_bytes: options.max_candidate_bytes,
    };
    // SAFETY: The path frame storage is exclusively borrowed for each decoder call.
    let envelope = unsafe {
        SecurityEnvelope::read_with_frames(
            request.encoded,
            request.encoding,
            verification,
            limits,
            &scratch.trust.validation.native.frames,
            &mut budget.remaining,
        )
    }?;
    super::signed_objects::check_digest_profile(profile, envelope.cms().digest_oid)?;
    let signer = chuid.signer().der();
    let cms = SignedDataRequest {
        encoded: envelope.cms().encoded(),
        signer_index: 0,
        expected_content_type_oid: envelope.cms().content_type_oid(),
        detached_content: &[],
        signer_certificate: Some(signer),
    };
    let card_not_after = chuid.card_not_after().native();
    // SAFETY: The native policy only borrows the pinned signer and static policy OIDs.
    let verified = unsafe {
        authenticate_signed_data_with_policy(
            trust,
            cms,
            &options,
            Scratch {
                trust: crate::x509::trust::Scratch {
                    validation: &mut *scratch.trust.validation,
                    search: scratch.trust.search,
                    held_path: scratch.trust.held_path,
                    revocation: scratch.trust.revocation,
                },
                signer: scratch.signer,
                signature: scratch.signature,
            },
            budget,
            |path, workspace, work| {
                status(sys::tc_piv_apply_content_signer_policy(
                    span(signer),
                    profile.native(),
                    &card_not_after,
                    path,
                    workspace,
                    work,
                ))
            },
            verify,
        )
    }?;
    let signer = match verified {
        Outcome::Accepted(accepted) => accepted.into_signer(),
        Outcome::Rejected(rejection) => return Ok(OutcomeFor::Rejected(rejection)),
    };

    let framing = match verification.signer {
        SignerEncoding::Der => sys::TC_TLV_profile_TC_TLV_DER,
        #[cfg(tc_capability = "cms-verify-ber")]
        SignerEncoding::Ber => sys::TC_TLV_profile_TC_TLV_BER,
    };
    let octets = envelope.cms().content_octets();
    let frames = &scratch.trust.validation.native.frames;
    let mut raw = MaybeUninit::uninit();
    // SAFETY: LDS decoding preserves the original octets and joins chunks only in content.
    let lds = unsafe {
        status(sys::tc_lds_read_content_profile(
            span(octets),
            framing,
            &limits.into(),
            sys::TC_TLV_frames {
                data: frames.data,
                capacity: frames.capacity,
            },
            &mut budget.remaining,
            buffer(content),
            raw.as_mut_ptr(),
        ))?;
        raw.assume_init()
    };
    if envelope.object().mapping.group_mask() != lds.groups
        || (profile.is_twic()
            // SAFETY: The policy query receives only the selected profile and parsed hash by value.
            && unsafe { sys::tc_piv_digest_allowed(profile.native(), lds.hash) } == 0)
    {
        return Err(Error::Invalid);
    }
    let lds_der = borrowed_span(octets, span_descriptor(&lds.encoded))
        .or_else(|_| borrowed_span(content, span_descriptor(&lds.encoded)))?;
    Ok(OutcomeFor::Accepted(AuthenticatedSecurity {
        envelope,
        signer,
        lds_der,
        #[cfg(tc_piv_security_digest)]
        lds,
        #[cfg(tc_piv_security_digest)]
        limits,
        #[cfg(tc_piv_security_digest)]
        profile,
        #[cfg(tc_twic_unsigned_chuid_validation)]
        signed_card: chuid.chuid().into(),
    }))
}
