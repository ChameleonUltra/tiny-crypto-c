// SPDX-License-Identifier: GPL-2.0-or-later
//! Check CMS envelopes and preserve the original card bytes for later verification.

use crate::{
    borrowed_span,
    cms::{AttributeOids, VerificationPolicy},
    read_status, span, status,
    tlv::{Frames, Limits},
    Error,
};
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

#[cfg(all(tc_capability = "piv-cms-security", tc_piv_security))]
use super::objects::security::SecurityObject;
#[cfg(any(
    all(tc_capability = "piv-cms-security", tc_piv_security),
    all(tc_capability = "piv-cms-chuid", tc_piv_chuid_signature)
))]
use super::objects::ContainerEncoding;
#[cfg(all(tc_capability = "piv-cms-chuid", tc_piv_chuid_signature))]
use super::objects::{Chuid, ChuidProfile};

#[cfg(tc_capability = "piv-chuid-authenticate")]
pub(super) fn check_digest_profile(
    profile: super::certificate_profile::Profile,
    oid: &[u8],
) -> Result<(), Error> {
    if profile.is_twic()
        // SAFETY: The policy query only reads this borrowed digest identifier.
        && unsafe { sys::tc_piv_digest_oid_allowed(profile.native(), span(oid)) } == 0
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// A structurally checked CHUID ContentInfo and its embedded signer certificate.
#[cfg(tc_capability = "piv-cms-chuid")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChuidCms<'input> {
    encoded: &'input [u8],
    content_type_oid: &'input [u8],
    #[cfg(tc_capability = "piv-chuid-authenticate")]
    pub(super) digest_oid: &'input [u8],
    signer_certificate: &'input [u8],
}

#[cfg(tc_capability = "piv-cms-chuid")]
impl<'input> ChuidCms<'input> {
    /// Check the detached CHUID CMS profile. The default policy uses PIV identifiers.
    pub fn read<const N: usize>(
        encoded: &'input [u8],
        policy: VerificationPolicy,
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut usize,
    ) -> Result<Self, Error> {
        ParsedCms::read(encoded, CHUID_KIND, policy, limits, frames, work)?.chuid()
    }

    /// The complete ContentInfo.
    pub const fn encoded(&self) -> &'input [u8] {
        self.encoded
    }

    /// The eContentType OID value, preserving its original identifier.
    pub const fn content_type_oid(&self) -> &'input [u8] {
        self.content_type_oid
    }

    /// The certificate carried in the envelope. Verify its signature, purpose and trust.
    pub const fn signer_certificate(&self) -> &'input [u8] {
        self.signer_certificate
    }
}

/// Signed attribute requirements for a detached biometric CMS object.
#[cfg(tc_capability = "piv-cms-biometric")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BiometricSignature {
    /// Require both the FASC-N and card GUID.
    Standard,
    /// Explicit FIPS 201-1 compatibility permits an omitted GUID.
    Fips201_1,
}

#[cfg(tc_capability = "piv-cms-biometric")]
impl BiometricSignature {
    pub(super) const fn native(self) -> sys::TC_PIV_CMS_kind {
        match self {
            Self::Standard => sys::TC_PIV_CMS_kind_TC_PIV_CMS_BIOMETRIC,
            Self::Fips201_1 => sys::TC_PIV_CMS_kind_TC_PIV_CMS_BIOMETRIC_FIPS201_1,
        }
    }
}

/// A structurally checked detached biometric CMS object.
#[cfg(tc_capability = "piv-cms-biometric")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BiometricCms<'input> {
    encoded: &'input [u8],
    content_type_oid: &'input [u8],
    #[cfg(tc_piv_biometric_authentication)]
    pub(super) digest_oid: &'input [u8],
    signer_certificate: Option<&'input [u8]>,
}

#[cfg(tc_capability = "piv-cms-biometric")]
impl<'input> BiometricCms<'input> {
    /// Check the detached profile and borrow its CMS bytes and any signer.
    pub fn read<const N: usize>(
        encoded: &'input [u8],
        signature: BiometricSignature,
        policy: VerificationPolicy,
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut usize,
    ) -> Result<Self, Error> {
        ParsedCms::read(encoded, signature.native(), policy, limits, frames, work)?.biometric()
    }

    /// Full encoding borrowed from the input.
    pub const fn encoded(&self) -> &'input [u8] {
        self.encoded
    }

    /// Return the content type OID value, excluding the tag and length.
    pub const fn content_type_oid(&self) -> &'input [u8] {
        self.content_type_oid
    }

    /// Return the embedded signer certificate when provided.
    pub const fn signer_certificate(&self) -> Option<&'input [u8]> {
        self.signer_certificate
    }
}

#[cfg(tc_piv_biometric_authentication)]
pub(super) struct BiometricIdentifiers<'a> {
    pub(super) fascn: &'a [u8],
    pub(super) uuid: &'a [u8],
}

#[cfg(tc_piv_biometric_authentication)]
pub(super) unsafe fn read_bound_biometric_cms<'input>(
    encoded: &'input [u8],
    signature: BiometricSignature,
    policy: VerificationPolicy,
    limits: Limits,
    frames: &sys::TC_TLV_frames,
    work: &mut usize,
    identifiers: BiometricIdentifiers<'_>,
) -> Result<BiometricCms<'input>, Error> {
    let kind = signature.native();
    // The caller owns exclusive workspace storage through both native calls.
    // SAFETY: The caller lends the frame array exclusively for parsing and comparison.
    let parsed =
        unsafe { ParsedCms::read_with_frames(encoded, kind, policy, limits, frames, work) }?;
    let mut matched = 0;
    // SAFETY: Parsing released its frames and the parsed spans still borrow encoded.
    status(unsafe {
        sys::TC_PIV_CMS_identifiers_match(
            &parsed.raw,
            kind,
            span(identifiers.fascn),
            span(identifiers.uuid),
            &limits.into(),
            sys::TC_TLV_frames {
                data: frames.data,
                capacity: frames.capacity,
            },
            work,
            &mut matched,
        )
    })?;
    if matched != 1 {
        return Err(Error::Invalid);
    }
    parsed.biometric()
}

/// A structurally checked Security Object ContentInfo and its attached OCTET STRING.
#[cfg(tc_capability = "piv-cms-security")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityCms<'input> {
    encoded: &'input [u8],
    content_type_oid: &'input [u8],
    #[cfg(tc_capability = "piv-security-authenticate")]
    pub(super) digest_oid: &'input [u8],
    content_octets: &'input [u8],
}

#[cfg(tc_capability = "piv-cms-security")]
impl<'input> SecurityCms<'input> {
    /// Check the attached Security Object CMS profile. The default policy uses PIV identifiers.
    pub fn read<const N: usize>(
        encoded: &'input [u8],
        policy: VerificationPolicy,
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut usize,
    ) -> Result<Self, Error> {
        ParsedCms::read(encoded, SECURITY_KIND, policy, limits, frames, work)?.security()
    }

    /// The complete ContentInfo.
    pub const fn encoded(&self) -> &'input [u8] {
        self.encoded
    }

    /// The signed content type OID contents.
    pub const fn content_type_oid(&self) -> &'input [u8] {
        self.content_type_oid
    }

    /// The original OCTET STRING encoding, including any BER chunks.
    pub const fn content_octets(&self) -> &'input [u8] {
        self.content_octets
    }
}

/// A signed CHUID's original card response, detached content and checked envelope.
/// Use the signer certificate and exact signed bytes to authenticate the object.
#[cfg(all(tc_capability = "piv-cms-chuid", tc_piv_chuid_signature))]
pub struct ChuidEnvelope<'input> {
    encoded: &'input [u8],
    profile: ChuidProfile,
    chuid: Chuid<'input>,
    cms: ChuidCms<'input>,
    signed_content: [&'input [u8]; 2],
}

#[cfg(all(tc_capability = "piv-cms-chuid", tc_piv_chuid_signature))]
impl<'input> ChuidEnvelope<'input> {
    /// Read the selected CHUID profile and match the signed identifiers when present.
    pub fn read<const N: usize>(
        encoded: &'input [u8],
        encoding: ContainerEncoding,
        profile: ChuidProfile,
        policy: VerificationPolicy,
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut usize,
    ) -> Result<Self, Error> {
        // SAFETY: The typed workspace exclusively borrows its initialized capacity.
        unsafe {
            Self::read_with_frames(
                encoded,
                encoding,
                profile,
                policy,
                limits,
                &frames.native(),
                work,
            )
        }
    }

    /// # Safety
    /// The native frames must refer to exclusively borrowed scratch valid for this call.
    pub(crate) unsafe fn read_with_frames(
        encoded: &'input [u8],
        encoding: ContainerEncoding,
        profile: ChuidProfile,
        policy: VerificationPolicy,
        limits: Limits,
        frames: &sys::TC_TLV_frames,
        work: &mut usize,
    ) -> Result<Self, Error> {
        let chuid = Chuid::read(encoded, encoding, profile)?;
        let signature = chuid.signature.ok_or(Error::Invalid)?;
        // SAFETY: The caller supplies exclusive frames and CHUID keeps the CMS encoding live.
        let parsed = unsafe {
            ParsedCms::read_with_frames(signature.cms, CHUID_KIND, policy, limits, frames, work)
        }?;
        let mut matched = 0;
        // SAFETY: CMS parsing released the frames and both sets of identifiers remain readable.
        status(unsafe {
            sys::TC_PIV_CMS_identifiers_match(
                &parsed.raw,
                CHUID_KIND,
                span(chuid.fascn),
                span(chuid.card_uuid),
                &limits.into(),
                sys::TC_TLV_frames {
                    data: frames.data,
                    capacity: frames.capacity,
                },
                work,
                &mut matched,
            )
        })?;
        if matched != 1 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            encoded,
            profile,
            chuid,
            cms: parsed.chuid()?,
            signed_content: signature.signed_content,
        })
    }

    /// The original input in the selected container encoding.
    pub const fn encoded(&self) -> &'input [u8] {
        self.encoded
    }
    /// Return the profile used for this credential.
    pub const fn profile(&self) -> ChuidProfile {
        self.profile
    }
    /// Return the CHUID associated with this credential.
    pub const fn chuid(&self) -> &Chuid<'input> {
        &self.chuid
    }
    /// Borrow the parsed CMS signature envelope.
    pub const fn cms(&self) -> &ChuidCms<'input> {
        &self.cms
    }
    /// Hash both original detached segments in order, including the final error-detection TLV.
    pub const fn signed_content(&self) -> [&'input [u8]; 2] {
        self.signed_content
    }
}

/// A Security Object's original card response, map and checked attached envelope.
#[cfg(all(tc_capability = "piv-cms-security", tc_piv_security))]
pub struct SecurityEnvelope<'input> {
    encoded: &'input [u8],
    object: SecurityObject<'input>,
    cms: SecurityCms<'input>,
}

#[cfg(all(tc_capability = "piv-cms-security", tc_piv_security))]
impl<'input> SecurityEnvelope<'input> {
    /// Match the outer Security Object format and the attached CMS envelope.
    /// The outer mapping requires a separate check against the signed LDS groups.
    pub fn read<const N: usize>(
        encoded: &'input [u8],
        encoding: ContainerEncoding,
        policy: VerificationPolicy,
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut usize,
    ) -> Result<Self, Error> {
        // SAFETY: The decoder borrows the caller's exclusive frame storage.
        unsafe { Self::read_with_frames(encoded, encoding, policy, limits, &frames.native(), work) }
    }

    /// # Safety
    /// frames must describe exclusive writable storage for this call.
    pub(crate) unsafe fn read_with_frames(
        encoded: &'input [u8],
        encoding: ContainerEncoding,
        policy: VerificationPolicy,
        limits: Limits,
        frames: &sys::TC_TLV_frames,
        work: &mut usize,
    ) -> Result<Self, Error> {
        let object = SecurityObject::read(encoded, encoding)?;
        // SAFETY: The caller lends exclusive frames and the CMS span borrows the input object.
        let cms = unsafe {
            ParsedCms::read_with_frames(object.cms, SECURITY_KIND, policy, limits, frames, work)
        }?
        .security()?;
        Ok(Self {
            encoded,
            object,
            cms,
        })
    }

    /// The original input in the selected container encoding.
    pub const fn encoded(&self) -> &'input [u8] {
        self.encoded
    }
    /// Return the Security Object containing the data group mapping.
    pub const fn object(&self) -> &SecurityObject<'input> {
        &self.object
    }
    /// Borrow the parsed CMS signature envelope.
    pub const fn cms(&self) -> &SecurityCms<'input> {
        &self.cms
    }
}

#[cfg(tc_capability = "piv-cms-chuid")]
const CHUID_KIND: sys::TC_PIV_CMS_kind = sys::TC_PIV_CMS_kind_TC_PIV_CMS_CHUID;
#[cfg(tc_capability = "piv-cms-security")]
const SECURITY_KIND: sys::TC_PIV_CMS_kind = sys::TC_PIV_CMS_kind_TC_PIV_CMS_SECURITY;

struct ParsedCms<'input> {
    input: &'input [u8],
    raw: sys::TC_PIV_CMS_object,
}

impl<'input> ParsedCms<'input> {
    fn read<const N: usize>(
        input: &'input [u8],
        kind: sys::TC_PIV_CMS_kind,
        policy: VerificationPolicy,
        limits: Limits,
        frames: &mut Frames<N>,
        work: &mut usize,
    ) -> Result<Self, Error> {
        // SAFETY: The typed frame buffer guarantees the native descriptor's exclusive extent.
        unsafe { Self::read_with_frames(input, kind, policy, limits, &frames.native(), work) }
    }

    unsafe fn read_with_frames(
        input: &'input [u8],
        kind: sys::TC_PIV_CMS_kind,
        mut policy: VerificationPolicy,
        limits: Limits,
        frames: &sys::TC_TLV_frames,
        work: &mut usize,
    ) -> Result<Self, Error> {
        if policy.attributes.oids == AttributeOids::Cms {
            policy.attributes.oids = AttributeOids::Piv;
        }
        if policy.attributes.oids == AttributeOids::PivTwic
            && !cfg!(tc_capability = "piv-cms-twic-oids")
        {
            return Err(Error::Unsupported);
        }
        let native_policy = policy.native()?;
        let mut raw = MaybeUninit::uninit();
        // SAFETY: Input and policy are borrowed for the call, and frames and output use separate storage.
        let result = unsafe {
            sys::TC_PIV_CMS_read(
                span(input),
                kind,
                &native_policy,
                &limits.into(),
                sys::TC_TLV_frames {
                    data: frames.data,
                    capacity: frames.capacity,
                },
                work,
                raw.as_mut_ptr(),
            )
        };
        read_status(result)?;
        Ok(Self {
            input,
            // SAFETY: OK guarantees the output is initialized. Its spans borrow input.
            raw: unsafe { raw.assume_init() },
        })
    }

    #[cfg(tc_capability = "piv-chuid-authenticate")]
    fn digest_oid(&self) -> Result<&'input [u8], Error> {
        borrowed_span(
            self.input,
            sys::TC_bytes {
                data: self.raw.signer.digest_algorithm.oid.data,
                length: self.raw.signer.digest_algorithm.oid.length,
            },
        )
    }

    #[cfg(tc_capability = "piv-cms-chuid")]
    fn chuid(self) -> Result<ChuidCms<'input>, Error> {
        Ok(ChuidCms {
            encoded: self.input,
            #[cfg(tc_capability = "piv-chuid-authenticate")]
            digest_oid: self.digest_oid()?,
            content_type_oid: borrowed_span(self.input, self.raw.envelope.content_type)?,
            signer_certificate: borrowed_span(self.input, self.raw.certificate)?,
        })
    }

    #[cfg(tc_capability = "piv-cms-biometric")]
    fn biometric(self) -> Result<BiometricCms<'input>, Error> {
        Ok(BiometricCms {
            encoded: self.input,
            #[cfg(tc_piv_biometric_authentication)]
            digest_oid: self.digest_oid()?,
            content_type_oid: borrowed_span(self.input, self.raw.envelope.content_type)?,
            signer_certificate: if self.raw.certificate.length == 0 {
                None
            } else {
                Some(borrowed_span(self.input, self.raw.certificate)?)
            },
        })
    }

    #[cfg(tc_capability = "piv-cms-security")]
    fn security(self) -> Result<SecurityCms<'input>, Error> {
        Ok(SecurityCms {
            encoded: self.input,
            #[cfg(tc_capability = "piv-security-authenticate")]
            digest_oid: self.digest_oid()?,
            content_type_oid: borrowed_span(self.input, self.raw.envelope.content_type)?,
            content_octets: borrowed_span(self.input, self.raw.envelope.content)?,
        })
    }
}
