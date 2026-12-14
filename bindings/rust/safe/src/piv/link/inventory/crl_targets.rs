// SPDX-License-Identifier: GPL-2.0-or-later
use super::Inventory;
use crate::{
    borrowed_span, buffer, status,
    tlv::Limits,
    x509::{CertificateWorkspace, CrlTarget},
    Error,
};
use core::{mem::MaybeUninit, slice};
use tiny_crypto_c_sys as sys;

/// Storage for one unique issuer and serial number pair.
#[repr(transparent)]
pub struct CrlTargetSlot(MaybeUninit<sys::TC_X509_crl_target>);

impl CrlTargetSlot {
    /// Reserve an empty slot for one certificate revocation target.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

impl Default for CrlTargetSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// GZIP scratch, parser frames and extension OIDs for one certificate at a time.
pub struct CrlTargetWorkspace<const DEPTH: usize, const OIDS: usize> {
    native: MaybeUninit<sys::TC_PIV_crl_target_workspace>,
    parser: CertificateWorkspace<DEPTH, OIDS>,
    /// Also collect retired key management certificates. Defaults to false.
    pub include_retired: bool,
}

impl<const DEPTH: usize, const OIDS: usize> CrlTargetWorkspace<DEPTH, OIDS> {
    /// Initialize scratch space for extracting revocation targets from the inventory.
    pub const fn new() -> Self {
        Self {
            native: MaybeUninit::zeroed(),
            parser: CertificateWorkspace::new(),
            include_retired: false,
        }
    }
}

impl<const DEPTH: usize, const OIDS: usize> Default for CrlTargetWorkspace<DEPTH, OIDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl Inventory<'_> {
    /// Collect distinct issuer and serial pairs for CRL preparation.
    ///
    /// These are unauthenticated lookup inputs. Unreadable objects contribute
    /// no targets. A missing target cannot establish revocation status.
    /// Reserve `certificates` for the sum of all decompressed certificate sizes.
    /// The result borrows it, the inventory and the initialized prefix of
    /// `slots`. Scratch is reusable immediately. A limit error can consume
    /// work and modify buffers, but never returns a partial list.
    ///
    /// ```compile_fail,E0506
    /// use tiny_crypto_rust::{piv::inventory::{Inventory, CrlTargetSlot, CrlTargetWorkspace}, tlv::Limits};
    /// fn overwrite(card: &Inventory<'_>, limits: Limits) {
    ///     let mut scratch = CrlTargetWorkspace::<16, 32>::new();
    ///     let mut slots = [const { CrlTargetSlot::new() }; 8];
    ///     let mut der = [0; 4096];
    ///     let targets = card.crl_targets(limits, &mut scratch, &mut der, &mut slots, &mut 65536).unwrap();
    ///     der[0] = 1;
    ///     let _ = targets[0].serial();
    /// }
    /// ```
    pub fn crl_targets<'a, const DEPTH: usize, const OIDS: usize>(
        &'a self,
        limits: Limits,
        scratch: &mut CrlTargetWorkspace<DEPTH, OIDS>,
        certificates: &'a mut [u8],
        slots: &'a mut [CrlTargetSlot],
        work: &mut usize,
    ) -> Result<&'a [CrlTarget<'a>], Error> {
        // SAFETY: All fields are integer arrays, lengths or raw pointers. Rebind the
        // descriptors after every move. The reader retains no scratch pointers.
        let native = unsafe { scratch.native.assume_init_mut() };
        native.certificates = buffer(certificates);
        native.parsing = scratch.parser.native();
        native.include_retired = scratch.include_retired.into();
        let mut count = 0;
        // SAFETY: The inventory stays borrowed and the output slots have exclusive capacity.
        status(unsafe {
            sys::TC_PIV_card_crl_targets(
                &self.native,
                &limits.into(),
                native,
                work,
                slots.as_mut_ptr().cast(),
                slots.len(),
                &mut count,
            )
        })?;
        let initialized = slots.get(..count).ok_or(Error::NativeFailure)?;
        let pool = self.pool();
        for slot in initialized {
            // SAFETY: A successful native read initialized exactly this prefix.
            let target = unsafe { slot.0.assume_init_ref() };
            for field in [&target.serial, &target.issuer] {
                let span = || sys::TC_bytes {
                    data: field.data,
                    length: field.length,
                };
                borrowed_span(pool, span()).or_else(|_| borrowed_span(certificates, span()))?;
            }
        }
        // SAFETY: CrlTarget and CrlTargetSlot are transparent over TC_X509_crl_target.
        // Both possible backing buffers remain borrowed for the result.
        Ok(unsafe { slice::from_raw_parts(initialized.as_ptr().cast(), count) })
    }
}
