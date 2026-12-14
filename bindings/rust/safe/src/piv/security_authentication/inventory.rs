// SPDX-License-Identifier: GPL-2.0-or-later
use super::{Authenticated, AuthenticatedSecurity, DataPart, DigestCheck, Error, SignatureBudget};
use crate::{piv::certificate_profile::Profile, tlv::Frames};

#[cfg(tc_twic_unsigned_chuid_validation)]
use crate::piv::{
    chuid_authentication::{check_binding, CardCertificate, ChuidIdentity},
    objects::{Chuid, ChuidProfile, ContainerEncoding},
};

/// One container value in a Security Object inventory.
#[derive(Clone, Copy)]
pub struct InventoryObject<'a> {
    /// Identifier of the data object on the card.
    pub container_id: u16,
    /// Ordered value segments as supplied to [AuthenticatedSecurity::check_digest].
    pub parts: &'a [DataPart<'a>],
}

/// Every mapped container matched its signed digest exactly once.
/// The caller must still check which containers its application requires.
pub struct AuthenticatedInventory<'a> {
    security: &'a AuthenticatedSecurity<'a, 'a>,
    objects: &'a [InventoryObject<'a>],
}

impl AuthenticatedSecurity<'_, '_> {
    /// Verify the complete inventory in any order using one shared work budget.
    ///
    /// Missing, extra, duplicate or mismatched values return [Error::Invalid].
    /// The result borrows the authenticated object and all supplied segments.
    pub fn check_inventory<'a, const N: usize>(
        &'a self,
        objects: &'a [InventoryObject<'a>],
        frames: &mut Frames<N>,
        budget: &mut SignatureBudget,
    ) -> Result<AuthenticatedInventory<'a>, Error> {
        if objects.is_empty() {
            return Err(Error::Argument);
        }
        if objects.len() > u16::BITS as usize {
            return Err(Error::Limit);
        }
        if objects.len() != self.mapping().group_mask().count_ones() as usize {
            return Err(Error::Invalid);
        }
        // The validated map pairs each container with a unique group. Equal
        // counts and distinct mapped inputs therefore cover the whole LDS.
        for (index, object) in objects.iter().enumerate() {
            if object.parts.is_empty() {
                return Err(Error::Argument);
            }
            if objects[..index]
                .iter()
                .any(|other| other.container_id == object.container_id)
            {
                return Err(Error::Invalid);
            }
        }
        for object in objects {
            if self.check_digest(object.container_id, object.parts, frames, budget)?
                != DigestCheck::Match
            {
                return Err(Error::Invalid);
            }
        }
        Ok(AuthenticatedInventory {
            security: self,
            objects,
        })
    }
}

impl<'a> AuthenticatedInventory<'a> {
    /// The verified container values in caller order.
    pub const fn objects(&self) -> &'a [InventoryObject<'a>] {
        self.objects
    }

    /// Credential profile used for the CHUID and Security Object.
    pub const fn profile(&self) -> Profile {
        self.security.profile
    }

    /// Authenticated content signer, its evaluation time and revocation evidence.
    pub const fn signer(&self) -> &'a Authenticated<'a> {
        self.security.signer()
    }

    /// Validate the unsigned TWIC CHUID against container 3002 and the card
    /// certificate used for the signed CHUID. Both CHUIDs must share the same
    /// FASC-N and GUID, even if the certificate omits the GUID. The profile and
    /// evaluation time must agree. The fields borrow the supplied encoding.
    #[cfg(tc_twic_unsigned_chuid_validation)]
    pub fn validate_unsigned_chuid<'input>(
        &self,
        encoded: &'input [u8],
        encoding: ContainerEncoding,
        card: &CardCertificate<'_>,
        budget: &mut SignatureBudget,
    ) -> Result<Chuid<'input>, Error> {
        let at = self.signer().evaluation_time();
        if encoded.is_empty()
            || !self.profile().is_twic()
            || self.profile() != card.identity().profile()
            || at != card.certificate().evaluation_time()
        {
            return Err(Error::Argument);
        }
        if encoded.len() > self.security.limits.max_input {
            return Err(Error::Limit);
        }

        // TWIC Part 2 v5 sections 4.6.1 and 4.6.5 bind the exact value, including
        // any segments crossing a TLV boundary.
        let object = self
            .objects
            .iter()
            .find(|entry| entry.container_id == super::UNSIGNED_CHUID_CONTAINER)
            .ok_or(Error::Invalid)?;
        let mut rest = encoded;
        for part in object.parts {
            let bytes = part.as_bytes();
            let (prefix, remaining) = rest.split_at_checked(bytes.len()).ok_or(Error::Invalid)?;
            budget.charge(bytes.len())?;
            if prefix != bytes {
                return Err(Error::Invalid);
            }
            rest = remaining;
        }
        if !rest.is_empty() {
            return Err(Error::Invalid);
        }
        let chuid = Chuid::read(encoded, encoding, ChuidProfile::TwicUnsigned)?;
        self.security
            .signed_card
            .check(&ChuidIdentity::from(&chuid), budget)?;
        check_binding(card.identity(), &chuid, at, budget)?;
        Ok(chuid)
    }
}
