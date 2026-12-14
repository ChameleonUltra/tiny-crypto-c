// SPDX-License-Identifier: GPL-2.0-or-later
use super::read_policy;
#[cfg(any(tc_cms_verify, tc_cms_signer_path, tc_piv_cms))]
use crate::Error;
use tiny_crypto_c_sys as sys;

/// Framing and ordering rules for the signedAttrs field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributeEncoding {
    /// RFC 5652 framing with DER SET OF ordering.
    #[cfg(any(
        tc_capability = "cms-attributes-der",
        tc_cms_verify,
        tc_cms_signer_path,
        tc_piv_cms
    ))]
    Der,
    /// Preserve the signer's original BER order. Every length must be definite.
    #[cfg(any(
        tc_capability = "cms-attributes-ber-definite",
        tc_capability = "cms-verify-ber"
    ))]
    BerDefiniteOrder,
}

/// Identifier sets interpreted by the signed-attribute reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributeOids {
    /// Recognize CMS attribute identifiers.
    Cms,
    /// CMS and PIV identifiers. The TWIC FASC-N alias is rejected.
    Piv,
    /// CMS and PIV identifiers plus the TWIC FASC-N alias.
    PivTwic,
}

/// Handling of attributes outside the interpreted identifier set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OtherAttributes {
    /// Reject unrecognized attributes.
    Reject,
    /// Skip cmsAlgorithmProtection, signingCertificate and signingCertificateV2
    /// when each has a single SEQUENCE value.
    SkipListed,
    /// Also skip unknown types with nonempty value sets. Repeated types and
    /// unsupported card aliases still fail.
    SkipAll,
}

/// Explicit signed-attribute compatibility policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttributePolicy {
    /// Framing rules applied while decoding the signed data.
    pub encoding: AttributeEncoding,
    /// Attribute identifier profile used to recognize signed fields.
    pub oids: AttributeOids,
    /// Treatment of attributes outside the selected profile.
    pub other_attributes: OtherAttributes,
}

impl AttributePolicy {
    /// Use CMS identifiers and allow skipping the listed standard attributes.
    pub const fn new(encoding: AttributeEncoding) -> Self {
        Self {
            encoding,
            oids: AttributeOids::Cms,
            other_attributes: OtherAttributes::SkipListed,
        }
    }

    pub(crate) fn native(
        self,
        envelope: sys::TC_CMS_envelope_encoding,
    ) -> sys::TC_CMS_verification_policy {
        let mut policy = read_policy(envelope);
        policy.attributes = match self.encoding {
            #[cfg(any(
                tc_capability = "cms-attributes-der",
                tc_cms_verify,
                tc_cms_signer_path,
                tc_piv_cms
            ))]
            AttributeEncoding::Der => sys::TC_CMS_attribute_encoding_TC_CMS_ATTRIBUTES_DER,
            #[cfg(any(
                tc_capability = "cms-attributes-ber-definite",
                tc_capability = "cms-verify-ber"
            ))]
            AttributeEncoding::BerDefiniteOrder => {
                sys::TC_CMS_attribute_encoding_TC_CMS_ATTRIBUTES_BER_DEFINITE_ORDER
            }
        };
        policy.attribute_oids = match self.oids {
            AttributeOids::Cms => sys::TC_CMS_attribute_oids_TC_CMS_ATTRIBUTE_OIDS_CMS,
            AttributeOids::Piv => sys::TC_CMS_attribute_oids_TC_CMS_ATTRIBUTE_OIDS_PIV,
            AttributeOids::PivTwic => sys::TC_CMS_attribute_oids_TC_CMS_ATTRIBUTE_OIDS_PIV_TWIC,
        };
        policy.other_attributes = match self.other_attributes {
            OtherAttributes::Reject => sys::TC_CMS_other_attributes_TC_CMS_OTHER_ATTRIBUTES_REJECT,
            OtherAttributes::SkipListed => {
                sys::TC_CMS_other_attributes_TC_CMS_OTHER_ATTRIBUTES_SKIP_LISTED
            }
            OtherAttributes::SkipAll => {
                sys::TC_CMS_other_attributes_TC_CMS_OTHER_ATTRIBUTES_SKIP_ALL
            }
        };
        policy
    }
}

/// Framing of the encoded SignerInfo.
#[cfg(any(tc_cms_verify, tc_cms_signer_path, tc_piv_cms))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignerEncoding {
    /// Require canonical DER encoding.
    Der,
    /// BER framing, including constructed OCTET STRINGs.
    #[cfg(tc_capability = "cms-verify-ber")]
    Ber,
}

/// Explicit compatibility policy for a single signer.
#[cfg(any(tc_cms_verify, tc_cms_signer_path, tc_piv_cms))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationPolicy {
    /// Encoding rules for SignerInfo.
    pub signer: SignerEncoding,
    /// Rules for checking signed attributes.
    pub attributes: AttributePolicy,
    /// Accept absent parameters on the rsaEncryption algorithm identifier.
    pub allow_absent_rsa_parameters: bool,
}

#[cfg(any(tc_cms_verify, tc_cms_signer_path, tc_piv_cms))]
impl Default for VerificationPolicy {
    fn default() -> Self {
        Self {
            signer: SignerEncoding::Der,
            attributes: AttributePolicy::new(AttributeEncoding::Der),
            allow_absent_rsa_parameters: false,
        }
    }
}

#[cfg(any(tc_cms_verify, tc_cms_signer_path, tc_piv_cms))]
impl VerificationPolicy {
    pub(crate) fn native(self) -> Result<sys::TC_CMS_verification_policy, Error> {
        let envelope = match self.signer {
            SignerEncoding::Der => sys::TC_CMS_envelope_encoding_TC_CMS_ENVELOPE_DER,
            #[cfg(tc_capability = "cms-verify-ber")]
            SignerEncoding::Ber => sys::TC_CMS_envelope_encoding_TC_CMS_ENVELOPE_BER,
        };
        if !cfg!(tc_capability = "cms-verify-ber")
            && self.attributes.encoding != AttributeEncoding::Der
        {
            return Err(Error::Unsupported);
        }
        let mut policy = self.attributes.native(envelope);
        if self.allow_absent_rsa_parameters {
            policy.rsa_parameters = sys::TC_CMS_rsa_parameters_TC_CMS_RSA_PARAMETERS_ALLOW_ABSENT;
        }
        Ok(policy)
    }
}
