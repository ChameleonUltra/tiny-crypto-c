// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

//! Certificate authorization rules for SCP11 card policies.

use crate::{borrowed_span, optional_borrowed_span, span, status, Error};
use core::{mem::MaybeUninit, ptr};
use tiny_crypto_c_sys as sys;

/// One BF20 prefix rule. The card policy selects the rule for the command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::unnecessary_cast,
    reason = "bindgen uses signed C enums on MSVC"
)]
#[repr(u32)]
pub enum AidRule {
    /// AID permission for a legacy installation request.
    LegacyInstall = sys::TC_SCP11_aid_rule_TC_SCP11_AID_LEGACY_INSTALL as u32,
    /// AID permission to delete an object.
    Delete = sys::TC_SCP11_aid_rule_TC_SCP11_AID_DELETE as u32,
    /// AID permission for an upgrade request.
    Upgrade = sys::TC_SCP11_aid_rule_TC_SCP11_AID_UPGRADE as u32,
    /// Permission applying to an application AID.
    Application = sys::TC_SCP11_aid_rule_TC_SCP11_AID_APPLICATION as u32,
    /// Permission applying to an executable load file AID.
    LoadFile = sys::TC_SCP11_aid_rule_TC_SCP11_AID_LOAD_FILE as u32,
}

/// Which memory ceiling applies to the Security Domain grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::unnecessary_cast,
    reason = "bindgen uses signed C enums on MSVC"
)]
#[repr(u32)]
pub enum MemoryKind {
    /// Memory released on power loss.
    Volatile = sys::TC_SCP11_memory_kind_TC_SCP11_MEMORY_VOLATILE as u32,
    /// Persistent storage on the card.
    Nonvolatile = sys::TC_SCP11_memory_kind_TC_SCP11_MEMORY_NONVOLATILE as u32,
}

/// Encoding of a complete, reassembled STORE DATA field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::unnecessary_cast,
    reason = "bindgen uses signed C enums on MSVC"
)]
#[repr(u32)]
pub enum StoreDataFormat {
    /// Data group identifier framing.
    Dgi = sys::TC_SCP11_store_data_format_TC_SCP11_STORE_DATA_DGI as u32,
    /// Tag, length and value framing.
    Tlv = sys::TC_SCP11_store_data_format_TC_SCP11_STORE_DATA_TLV as u32,
}

/// Borrowed BF20 rules. The card policy decides which checks each command
/// requires and applies the Security Domain's own restrictions too.
#[derive(Clone, Copy)]
pub struct Authorizations<'a> {
    registry: &'a [u8],
    system: &'a [u8],
}

impl<'a> Authorizations<'a> {
    /// Parse the value of a BF20 field. The source certificate must be authorized
    /// before its restrictions are used to make decisions.
    pub fn parse(value: &'a [u8]) -> Result<Self, Error> {
        let mut parsed = MaybeUninit::uninit();
        // SAFETY: The input stays readable and the descriptor is exclusively borrowed.
        let parsed = unsafe {
            status(sys::TC_SCP11_authorizations_parse(
                span(value),
                parsed.as_mut_ptr(),
            ))?;
            parsed.assume_init()
        };
        Self::from_native(value, parsed)
    }

    fn from_native(value: &'a [u8], parsed: sys::TC_SCP11_authorizations) -> Result<Self, Error> {
        Ok(Self {
            registry: optional_borrowed_span(value, parsed.registry)?.unwrap_or(&[]),
            system: optional_borrowed_span(value, parsed.system)?.unwrap_or(&[]),
        })
    }

    fn native(&self) -> sys::TC_SCP11_authorizations {
        sys::TC_SCP11_authorizations {
            registry: span(self.registry),
            system: span(self.system),
        }
    }

    /// Require a matching prefix under the selected rule.
    pub fn check_aid(&self, rule: AidRule, aid: &[u8]) -> Result<(), Error> {
        // SAFETY: Both borrowed input spans remain readable during the call.
        status(unsafe {
            sys::TC_SCP11_authorizations_match_aid(
                &self.native(),
                rule as sys::TC_SCP11_aid_rule,
                span(aid),
            )
        })
    }

    /// Require the BF20 grant to cover the validated three-byte privilege field.
    pub fn check_privileges(&self, requested: [u8; 3]) -> Result<(), Error> {
        // SAFETY: The native check only reads the rules and privilege field.
        status(unsafe {
            sys::TC_SCP11_authorizations_check_privileges(&self.native(), span(&requested))
        })
    }

    /// Check the effective cumulative grant in bytes. Use None when no grant
    /// was requested or inherited.
    pub fn check_memory(
        &self,
        kind: MemoryKind,
        effective_grant: Option<u32>,
    ) -> Result<(), Error> {
        let grant = effective_grant.as_ref().map_or(ptr::null(), ptr::from_ref);
        // SAFETY: The optional grant pointer is readable until this call returns.
        status(unsafe {
            sys::TC_SCP11_authorizations_check_memory(
                &self.native(),
                kind as sys::TC_SCP11_memory_kind,
                grant,
            )
        })
    }

    /// Require every item in a reassembled STORE DATA field to be allowed.
    pub fn check_store_data(&self, format: StoreDataFormat, data: &[u8]) -> Result<(), Error> {
        // SAFETY: The native check only reads the borrowed rules and data.
        status(unsafe {
            sys::TC_SCP11_authorizations_store_data(
                &self.native(),
                format as sys::TC_SCP11_store_data_format,
                span(data),
            )
        })
    }
}

/// One SCP11-specific critical X.509 extension.
pub enum CertificateExtension<'a> {
    /// Extension carrying the peer's permissions.
    Authorization(Authorizations<'a>),
    /// Extension identifying the certificate subject.
    SubjectId(&'a [u8]),
}

impl<'a> CertificateExtension<'a> {
    /// Decode X.509 extension OID and extnValue contents. Validate the
    /// certificate path before relying on the decoded values.
    pub fn parse(oid: &[u8], critical: bool, value: &'a [u8]) -> Result<Self, Error> {
        let mut parsed = MaybeUninit::uninit();
        // SAFETY: The input bytes stay readable and the descriptor is exclusively borrowed.
        let parsed = unsafe {
            status(sys::TC_SCP11_x509_extension_parse(
                span(oid),
                i32::from(critical),
                span(value),
                parsed.as_mut_ptr(),
            ))?;
            parsed.assume_init()
        };
        match parsed.kind {
            sys::TC_SCP11_x509_extension_kind_TC_SCP11_X509_AUTHORIZATION => Ok(
                Self::Authorization(Authorizations::from_native(value, parsed.authorizations)?),
            ),
            sys::TC_SCP11_x509_extension_kind_TC_SCP11_X509_SUBJECT_ID => {
                Ok(Self::SubjectId(borrowed_span(value, parsed.subject_id)?))
            }
            _ => Err(Error::NativeFailure),
        }
    }
}
