// SPDX-License-Identifier: GPL-2.0-or-later
//! Check a complete inventory under separate card and content trust policies.
//! A successful call returns observations. For an acceptance decision use
//! [Report::accepts] with explicit requirements including the expected keys.
//! TWIC cancelled-card list processing is a separate application decision.
use super::{
    inventory::{Inventory, Options, Slot},
    CardError, Link, Transport,
};
use crate::{
    buffer, optional_span,
    piv::{card_report::Report, certificate_profile::Profile, objects::ChuidProfile},
    status,
    validation::{self, Context},
    x509::{PublicKey, SignatureBudget, SignatureInput},
    Error,
};
use core::{mem::MaybeUninit, ptr};
use tiny_crypto_c_sys as sys;

/// Trust inputs and evidence. The contexts must agree on evaluation time.
/// The card policy uses native per-slot purposes. Leave its required EKU unset.
pub struct Request<'a> {
    /// Credential profile used to interpret this record.
    pub profile: Profile,
    /// Trust context for card authentication.
    pub card: &'a Context<'a>,
    /// Trust policy for signed card content.
    pub content: &'a Context<'a>,
    /// Ordinary PIV CHUID rules. The default is SP 800-73-5.
    pub piv_chuid: Option<ChuidProfile>,
    /// Compare every entry from an independent, unsecured read of this application.
    /// The caller keeps the same physical card present across both reads.
    pub plain_copies: Option<&'a Inventory<'a>>,
    /// Exact CVC from the current secure messaging handshake.
    pub sm_card_cvc: Option<&'a [u8]>,
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    /// Per-slot OCSP responses and processing limits.
    pub ocsp: Option<Ocsp<'a>>,
}

impl<'a> Request<'a> {
    /// Set the card and content signer trust contexts for the selected profile.
    pub fn new(profile: Profile, card: &'a Context<'a>, content: &'a Context<'a>) -> Self {
        Self {
            profile,
            card,
            content,
            piv_chuid: None,
            plain_copies: None,
            sm_card_cvc: None,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            ocsp: None,
        }
    }
}

/// Bounded DER OCSP responses for the four active certificate slots.
#[cfg(tc_capability = "x509-revocation-ocsp")]
pub struct Ocsp<'a> {
    /// OCSP evidence for the PIV authentication certificate.
    pub piv_authentication: Option<&'a [u8]>,
    /// OCSP evidence for the digital signature certificate.
    pub digital_signature: Option<&'a [u8]>,
    /// OCSP evidence for the key management certificate.
    pub key_management: Option<&'a [u8]>,
    /// OCSP evidence for the card authentication certificate.
    pub card_authentication: Option<&'a [u8]>,
    /// Maximum number of OCSP single responses to inspect.
    pub max_responses: core::num::NonZeroUsize,
    /// Upper bound on the number of certificates processed.
    pub max_certificates: usize,
}

#[cfg(tc_capability = "x509-revocation-ocsp")]
impl Ocsp<'_> {
    fn native(&self) -> Result<sys::TC_PIV_card_check_ocsp, Error> {
        let mut responses = core::array::from_fn(|_| optional_span(None));
        for (slot, evidence) in [
            (
                sys::TC_PIV_CARD_SLOT_PIV_AUTHENTICATION,
                self.piv_authentication,
            ),
            (
                sys::TC_PIV_CARD_SLOT_DIGITAL_SIGNATURE,
                self.digital_signature,
            ),
            (sys::TC_PIV_CARD_SLOT_KEY_MANAGEMENT, self.key_management),
            (
                sys::TC_PIV_CARD_SLOT_CARD_AUTHENTICATION,
                self.card_authentication,
            ),
        ] {
            if evidence.is_some_and(<[u8]>::is_empty) {
                return Err(Error::Argument);
            }
            responses[slot as usize] = optional_span(evidence);
        }
        Ok(sys::TC_PIV_card_check_ocsp {
            responses,
            max_responses: self.max_responses.get(),
            max_certificates: self.max_certificates,
        })
    }
}

/// Reusable native storage. The retained views are private to this operation.
pub struct Workspace {
    check: MaybeUninit<sys::TC_PIV_card_check_workspace>,
    report: MaybeUninit<sys::TC_PIV_card_report>,
}

impl Workspace {
    /// Storage size required in bytes for this build.
    pub const BYTES: usize = core::mem::size_of::<Self>();
    /// Initialize empty storage for reuse by the caller.
    pub const fn new() -> Self {
        Self {
            check: MaybeUninit::uninit(),
            report: MaybeUninit::uninit(),
        }
    }
}

impl Default for Workspace {
    fn default() -> Self {
        Self::new()
    }
}

/// Both trust paths share the validation arena. Decoded certificates and
/// Security Object content must stay intact through any key proofs.
pub struct Scratch<'a, 'arena> {
    /// Caller-provided storage reused during processing.
    pub workspace: &'a mut Workspace,
    /// Workspace for checking a candidate path.
    pub validation: &'a mut validation::Workspace<'arena>,
    /// Caller-owned certificate workspace for inventory validation.
    pub certificates: &'a mut [u8],
    /// Scratch space for the signed data group digest list.
    pub lds_content: &'a mut [u8],
}

impl Inventory<'_> {
    /// Check a retained snapshot. The resulting report exposes only scalar entries.
    /// The verifier must authenticate each supplied input against its key and must
    /// not panic. Work is capped by the smallest limit across both trust policies.
    pub fn check<'r>(
        &'r self,
        request: Request<'r>,
        scratch: &'r mut Scratch<'_, '_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<Report<'r>, Error> {
        let raw = self.run_check(ptr::null(), request, scratch, budget, verify)?;
        Report::from_native(raw)
    }

    fn run_check<'r>(
        &self,
        link: *const sys::TC_PIV_link,
        request: Request<'_>,
        scratch: &'r mut Scratch<'_, '_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<&'r mut sys::TC_PIV_card_report, Error> {
        if request.card.requires_certificate_eku()
            || request.card.evaluation_time() != request.content.evaluation_time()
            || request.sm_card_cvc.is_some_and(<[u8]>::is_empty)
            || request.plain_copies.is_some_and(|copies| {
                ptr::eq(self, copies)
                    || copies.native.link.secured != 0
                    || copies.native.link.application != self.native.link.application
                    || copies.native.link.profile != self.native.link.profile
            })
        {
            return Err(Error::Argument);
        }
        let (plain_copies, plain_copy_count) =
            request.plain_copies.map_or((ptr::null(), 0), |copies| {
                (copies.native.objects.cast_const(), copies.native.count)
            });
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let evidence = request.ocsp.as_ref().map(Ocsp::native).transpose()?;
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let ocsp = evidence.as_ref().map_or(ptr::null(), ptr::from_ref);
        #[cfg(not(tc_capability = "x509-revocation-ocsp"))]
        let ocsp = ptr::null();
        let check = scratch.workspace.check.as_mut_ptr();
        let out = scratch.workspace.report.as_mut_ptr();
        // SAFETY: Only the two buffer descriptors are inputs. The union holds native scratch.
        unsafe {
            (&raw mut (*check).certificates).write(buffer(scratch.certificates));
            (&raw mut (*check).lds_content).write(buffer(scratch.lds_content));
        }
        request.card.with_card_contexts(
            request.content,
            scratch.validation,
            budget,
            verify,
            |card, content, work| {
                let native = sys::TC_PIV_card_check_request {
                    inventory: &self.native,
                    link,
                    profile: request.profile.native(),
                    card,
                    content,
                    ocsp,
                    sm_card_cvc: optional_span(request.sm_card_cvc),
                    plain_copies,
                    plain_copy_count,
                    piv_card_chuid: request.piv_chuid.map_or(
                        sys::TC_PIV_CHUID_profile_TC_CHUID_PROFILE_PIV,
                        ChuidProfile::native,
                    ),
                };
                // SAFETY: All input spans remain borrowed and the output buffers are exclusive.
                status(unsafe { sys::TC_PIV_card_check(&native, check, work, out) })
            },
        )?;
        // SAFETY: The native check initializes the entire report on success. Both trust
        // adapters have now finished their deferred source checks.
        Ok(unsafe { scratch.workspace.report.assume_init_mut() })
    }
}

/// Storage and a separate inventory work counter for a fresh read.
pub struct Read<'a> {
    /// Selection and size limits for the inventory read.
    pub options: Options,
    /// Storage for individual inventory entries.
    pub slots: &'a mut [Slot],
    /// Shared byte storage for captured objects.
    pub pool: &'a mut [u8],
    /// Budget available for reads and inventory processing.
    pub work: &'a mut usize,
}

#[cfg(tc_piv_ordinary_key_proof)]
mod proof;

/// Exclusive access to the link and the inventory it checked. Only this
/// state may append key proofs. A retained [Report] cannot initiate them.
pub struct Checked<'a, 'link, T: Transport> {
    #[cfg(tc_piv_ordinary_key_proof)]
    link: &'a mut Link<'link, T>,
    raw: &'a mut sys::TC_PIV_card_report,
    #[cfg(tc_piv_ordinary_key_proof)]
    policy: super::key_proof::Policy,
    #[cfg(not(tc_piv_ordinary_key_proof))]
    _link: &'a mut Link<'link, T>,
}

impl<'a, 'link, T: Transport> Checked<'a, 'link, T> {
    /// Inspect the completed check before any proof or PIN operation.
    pub fn report(&self) -> Report<'_> {
        Report::from_native(self.raw).expect("checked on construction")
    }
}

impl<'link, T: Transport> Link<'link, T> {
    /// Read and check on this link, then inspect the report and optionally
    /// prove keys before releasing the inventory. Keep callbacks panic-free.
    /// Return owned checks or an acceptance decision from the callback.
    ///
    /// ```compile_fail,E0515
    /// use tiny_crypto_rust::piv::{card_check::Checked, card_report::Report, Transport};
    /// fn leak<'a, T: Transport>(checked: Checked<'a, '_, T>) -> Report<'a> {
    ///     checked.report()
    /// }
    /// ```
    pub fn with_checked_card<R>(
        &mut self,
        read: Read<'_>,
        request: Request<'_>,
        scratch: &mut Scratch<'_, '_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
        run: impl FnOnce(Checked<'_, 'link, T>) -> Result<R, CardError>,
    ) -> Result<R, CardError> {
        let inventory = self.read_inventory(read.options, read.slots, read.pool, read.work)?;
        let raw =
            inventory.run_check(self.workspace.0.as_ptr(), request, scratch, budget, verify)?;
        Report::from_native(raw)?;
        run(Checked {
            #[cfg(tc_piv_ordinary_key_proof)]
            policy: Checked::<T>::proof_policy(raw)?,
            raw,
            #[cfg(tc_piv_ordinary_key_proof)]
            link: self,
            #[cfg(not(tc_piv_ordinary_key_proof))]
            _link: self,
        })
    }
}

#[cfg(all(tc_capability = "piv-inventory", tc_piv_sm_link))]
impl<'link, T: Transport> super::secure::ProtectedLink<'_, 'link, T> {
    /// Keep this protected link bound through the read, checks and proofs.
    pub fn with_checked_card<R>(
        &mut self,
        read: Read<'_>,
        request: Request<'_>,
        scratch: &mut Scratch<'_, '_>,
        budget: &mut SignatureBudget,
        verify: impl FnMut(
            SignatureInput<'_>,
            &PublicKey<'_>,
            &mut SignatureBudget,
        ) -> Result<(), Error>,
        run: impl FnOnce(Checked<'_, 'link, T>) -> Result<R, CardError>,
    ) -> Result<R, CardError> {
        self.require_ready()?;
        self.link
            .with_checked_card(read, request, scratch, budget, verify, run)
    }
}
