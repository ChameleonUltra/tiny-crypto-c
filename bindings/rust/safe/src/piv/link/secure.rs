// SPDX-License-Identifier: GPL-2.0-or-later
use super::{CardError, Link, Transport};
use crate::{borrowed_span, buffer, execution::with_random, span, status, Entropy, Error};
use core::{marker::PhantomData, mem::MaybeUninit};
use tiny_crypto_c_sys as sys;

pub use crate::piv::secure_messaging::{SessionStorage, Suite, Workspace};
#[cfg(tc_piv_vci)]
mod vci;
#[cfg(tc_piv_vci)]
pub use vci::{VciDiscovery, VciMode, VciPolicy, DISCOVERY_RESPONSE_BYTES};

/// Buffer size for the largest key establishment response.
pub const KEY_RESPONSE_BYTES: usize =
    sys::tc_rust_piv_sm_sizes_TC_RUST_PIV_SM_KEY_RESPONSE as usize;
/// Protected command scratch for the commands exposed by this link.
pub const COMMAND_SCRATCH_BYTES: usize =
    sys::tc_rust_piv_sm_sizes_TC_RUST_PIV_SM_COMMAND_SCRATCH as usize;

/// Caller storage for the handshake and protected link.
pub struct SecureScratch<'a> {
    /// State retained across secure messages.
    pub session: &'a mut SessionStorage,
    /// Scratch storage for cryptographic operations.
    pub crypto: &'a mut Workspace,
    /// Buffer for the key agreement reply.
    pub key_response: &'a mut [u8],
    /// Original authentication command sent by the host.
    pub command: &'a mut [u8],
}

/// A PIV link for commands that must use secure messaging.
pub struct ProtectedLink<'a, 'link, T: Transport> {
    pub(super) link: &'a mut Link<'link, T>,
}

// The guard stores raw pointers because C retains them for the protected link.
// Its lifetime marker keeps the caller's scratch exclusively borrowed without
// retaining mutable references that native writes would invalidate.
struct ScratchLease<'a> {
    session: *mut sys::TC_PIV_SM,
    crypto: *mut sys::TC_PIV_SM_workspace,
    command: sys::TC_buffer,
    _scratch: PhantomData<(&'a mut SessionStorage, &'a mut Workspace, &'a mut [u8])>,
}

impl<'a> ScratchLease<'a> {
    fn new(
        session: &'a mut SessionStorage,
        crypto: &'a mut Workspace,
        command: &'a mut [u8],
    ) -> Self {
        Self {
            session: session.native_ptr(),
            crypto: crypto.native_ptr(),
            command: buffer(command),
            _scratch: PhantomData,
        }
    }
}

struct Binding<'a, 'link, T: Transport> {
    link: &'a mut Link<'link, T>,
    scratch: ScratchLease<'a>,
}

impl<T: Transport> Drop for Binding<'_, '_, T> {
    fn drop(&mut self) {
        // SAFETY: The binding still holds the link and scratch lease while detaching them.
        unsafe { sys::tc_piv_link_unsecure_scoped(self.link.workspace.0.as_mut_ptr()) };
    }
}

impl<'link, T: Transport> Link<'link, T> {
    /// Establish secure messaging on the selected PIV application and run
    /// protected commands within `run`.
    ///
    /// Supply the eight-byte host identifier and a cryptographic entropy source.
    /// The validator receives the card's exact CVC. Check its identity and
    /// authorization, then return the authenticated SEC 1 point as a slice of
    /// that CVC. The link confirms possession before calling
    /// `run`. Authentication failure ends the handshake before any protected
    /// command is sent. A transport failure during establishment stops the link
    /// and clears the handshake scratch.
    ///
    /// Once bound, the session is cleared on return or unwinding, along with
    /// the link's VCI and cached PIN status. The PIV application stays selected.
    /// Reuse the scratch after this method returns. Subsequent ordinary link
    /// commands use plaintext while the transport remains available.
    pub fn with_secure_messaging<R>(
        &mut self,
        suite: Suite,
        host_id: &[u8; 8],
        entropy: &mut impl Entropy,
        scratch: SecureScratch<'_>,
        validate: impl for<'cvc> FnOnce(&'cvc [u8]) -> Result<&'cvc [u8], Error>,
        run: impl FnOnce(&mut ProtectedLink<'_, 'link, T>) -> Result<R, CardError>,
    ) -> Result<R, CardError> {
        if scratch.command.len() < COMMAND_SCRATCH_BYTES {
            return Err(Error::Limit.into());
        }
        let SecureScratch {
            session,
            crypto,
            key_response,
            command,
        } = scratch;
        let binding = Binding {
            link: self,
            scratch: ScratchLease::new(session, crypto, command),
        };
        let mut raw_peer = MaybeUninit::uninit();
        let call = sys::tc_piv_sm_key_call {
            session: binding.scratch.session,
            workspace: binding.scratch.crypto,
            peer: raw_peer.as_mut_ptr(),
            response: buffer(key_response),
            suite: suite.native(),
        };
        let mut key_exchange = MaybeUninit::uninit();
        let key_exchange = key_exchange.as_mut_ptr();
        with_random(entropy, |random| {
            binding.link.drive(
                // SAFETY: The binding pins scratch and the key response while the exchange runs.
                |link, exchange, send| unsafe {
                    sys::tc_piv_sm_key_request_begin(
                        link,
                        &call,
                        host_id.as_ptr(),
                        random,
                        key_exchange,
                        exchange,
                        send,
                    )
                },
                // SAFETY: The response, callback and peer output remain live through completion.
                |link, outcome| unsafe {
                    let (result, answer) = super::raw_answer(&outcome);
                    sys::tc_piv_sm_key_request_finish(link, &call, key_exchange, result, answer)
                },
            )
        })??;
        // SAFETY: Success initializes the peer with spans into key_response.
        let mut peer = unsafe { raw_peer.assume_init() };
        let certificate = borrowed_span(key_response, peer.certificate)?;
        let key = validate(certificate)?;
        let key = borrowed_span(certificate, span(key)).map_err(|_| Error::Argument)?;
        peer.certificate = span(certificate);
        // SAFETY: The checked key borrows the peer certificate, separate from session scratch.
        status(unsafe {
            sys::TC_PIV_SM_finish(
                binding.scratch.session,
                &peer,
                span(key),
                binding.scratch.crypto,
            )
        })?;
        // SAFETY: The binding retains both exclusive buffers until its destructor detaches them.
        let secured = unsafe {
            sys::TC_PIV_link_secure(
                binding.link.workspace.0.as_mut_ptr(),
                binding.scratch.crypto,
                sys::TC_buffer {
                    data: binding.scratch.command.data,
                    capacity: binding.scratch.command.capacity,
                },
            )
        };
        binding.link.check(secured)?;
        run(&mut ProtectedLink {
            link: &mut *binding.link,
        })
    }
}

impl<T: Transport> ProtectedLink<'_, '_, T> {
    #[cfg(any(
        tc_capability = "piv-get-data",
        tc_capability = "piv-verify-status",
        tc_capability = "piv-pin-verify",
        tc_capability = "piv-inventory",
        tc_piv_key_proof,
        tc_piv_vci
    ))]
    pub(super) fn require_ready(&self) -> Result<(), CardError> {
        let state = self.link.state();
        if state.secured == 0
            || state.application != sys::TC_PIV_application_id_TC_PIV_APPLICATION_PIV
        {
            return Err(CardError::Refused);
        }
        Ok(())
    }

    /// Read the PIV catalog through the current protected session.
    #[cfg(tc_capability = "piv-inventory")]
    pub fn read_inventory<'read>(
        &mut self,
        options: super::inventory::Options,
        slots: &'read mut [super::inventory::Slot],
        pool: &'read mut [u8],
        work: &mut usize,
    ) -> Result<super::inventory::Inventory<'read>, CardError> {
        self.require_ready()?;
        self.link.read_inventory(options, slots, pool, work)
    }

    /// Read one PIV data object over the protected link.
    #[cfg(tc_capability = "piv-get-data")]
    pub fn get_data<'response>(
        &mut self,
        tag: &[u8],
        response: &'response mut [u8],
    ) -> Result<super::DataObject<'response>, CardError> {
        self.require_ready()?;
        self.link.get_piv_data(tag, response)
    }

    /// Query verification status over the protected link.
    #[cfg(tc_capability = "piv-verify-status")]
    pub fn verify_status(
        &mut self,
        reference: super::Reference,
    ) -> Result<super::Verification, CardError> {
        self.require_ready()?;
        self.link.verify_status(reference)
    }

    /// Verify a PIN over the protected link with the same retry floor as Link.
    #[cfg(tc_capability = "piv-pin-verify")]
    pub fn verify_pin(
        &mut self,
        reference: crate::piv::PinReference,
        digits: &[u8],
        minimum_retries: u8,
    ) -> Result<super::PinVerification, CardError> {
        self.require_ready()?;
        self.link.verify_pin(reference, digits, minimum_retries)
    }

    /// Prove key possession using the current secure messaging session.
    /// Contactless PIV Authentication and Digital Signature require an open VCI.
    #[cfg(tc_piv_ordinary_key_proof)]
    pub fn prove_key(
        &mut self,
        request: super::key_proof::Request<'_, '_>,
        entropy: &mut impl Entropy,
        workspace: &mut super::key_proof::Workspace,
        work: &mut super::key_proof::WorkBudget,
        verify: impl FnMut(
            &crate::x509::SignedDigest<'_>,
            &crate::x509::PublicKey<'_>,
            &mut crate::x509::SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<(), CardError> {
        self.require_ready()?;
        self.link
            .prove_key(request, entropy, workspace, work, verify)
    }

    /// Verify Federal PIV evidence and 9E possession on this protected link.
    /// Establish VCI and verify the PIN first when required by the mapped objects.
    #[cfg(tc_capability = "piv-federal-authenticate")]
    pub fn authenticate_federal_piv<
        'input,
        'temporary,
        const FRAMES: usize,
        const OIDS: usize,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
        const CANDIDATES: usize,
    >(
        &mut self,
        reads: impl Into<super::federal_authentication::RequestedReads<'input, 'temporary>>,
        policy: super::federal_authentication::Policy<'input>,
        scratch: super::federal_authentication::Scratch<
            '_,
            '_,
            'input,
            FRAMES,
            OIDS,
            CRLS,
            NODES,
            DEPTH,
            POLICIES,
            CANDIDATES,
        >,
        execution: super::federal_authentication::Execution<
            '_,
            impl Entropy,
            impl FnMut() -> Result<crate::x509::UtcTime, Error>,
        >,
        verify: impl FnMut(
            crate::x509::SignatureInput<'_>,
            &crate::x509::PublicKey<'_>,
            &mut crate::x509::SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<
        super::federal_authentication::AuthenticatedCredential<'input>,
        super::federal_authentication::AuthenticationError,
    > {
        self.require_ready()
            .map_err(super::federal_authentication::AuthenticationError::Link)?;
        self.link
            .authenticate_federal_piv(reads, policy, scratch, execution, verify)
    }

    /// Authenticate Federal PIV with per-key OCSP evidence on the protected link.
    /// Establish VCI and verify the PIN first when required by the mapped objects.
    #[cfg(all(
        tc_capability = "piv-federal-authenticate",
        tc_capability = "x509-revocation-ocsp"
    ))]
    pub fn authenticate_federal_piv_with_ocsp<
        'input,
        'temporary,
        const FRAMES: usize,
        const OIDS: usize,
        const CRLS: usize,
        const NODES: usize,
        const DEPTH: usize,
        const POLICIES: usize,
        const CANDIDATES: usize,
    >(
        &mut self,
        reads: impl Into<super::federal_authentication::RequestedReads<'input, 'temporary>>,
        policy: super::federal_authentication::Policy<'input>,
        scratch: super::federal_authentication::Scratch<
            '_,
            '_,
            'input,
            FRAMES,
            OIDS,
            CRLS,
            NODES,
            DEPTH,
            POLICIES,
            CANDIDATES,
        >,
        execution: super::federal_authentication::Execution<
            '_,
            impl Entropy,
            impl FnMut() -> Result<crate::x509::UtcTime, Error>,
        >,
        ocsp: super::federal_authentication::CertificateOcsp<'_, '_>,
        verify: impl FnMut(
            crate::x509::SignatureInput<'_>,
            &crate::x509::PublicKey<'_>,
            &mut crate::x509::SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<
        super::federal_authentication::AuthenticatedCredential<'input>,
        super::federal_authentication::AuthenticationError,
    > {
        self.require_ready()
            .map_err(super::federal_authentication::AuthenticationError::Link)?;
        self.link
            .authenticate_federal_piv_with_ocsp(reads, policy, scratch, execution, ocsp, verify)
    }

    /// Prove TWIC NEXGEN Card Authentication on the protected PIV alternate route.
    #[cfg(tc_twic_nexgen_key_proof)]
    pub fn prove_twic_nexgen_key(
        &mut self,
        certificate: &crate::x509::Certificate<'_>,
        algorithm: super::key_proof::NexgenAlgorithm,
        entropy: &mut impl Entropy,
        workspace: &mut super::key_proof::Workspace,
        work: &mut super::key_proof::WorkBudget,
        verify: impl FnMut(
            &crate::x509::SignedDigest<'_>,
            &crate::x509::PublicKey<'_>,
            &mut crate::x509::SignatureBudget,
        ) -> Result<(), Error>,
    ) -> Result<(), CardError> {
        self.require_ready()?;
        self.link.prove_twic_nexgen_key(
            super::key_proof::NexgenRequest {
                certificate,
                route: super::key_proof::NexgenRoute::PivAlternate,
                algorithm,
            },
            entropy,
            workspace,
            work,
            verify,
        )
    }

    /// Check that the live session authenticated this exact CVC.
    pub fn peer_matches(&self, certificate: &[u8]) -> bool {
        // SAFETY: The secure binding keeps the peer live for the certificate comparison.
        unsafe {
            sys::TC_PIV_link_sm_peer_matches(self.link.workspace.0.as_ptr(), span(certificate)) != 0
        }
    }
}

#[cfg(all(test, miri))]
mod miri_tests {
    use super::{ScratchLease, SessionStorage, Workspace};
    use core::mem::ManuallyDrop;

    #[test]
    fn scratch_lease_keeps_raw_provenance_when_moved() {
        let mut session = ManuallyDrop::new(SessionStorage::new());
        let mut crypto = ManuallyDrop::new(Workspace::new());
        let mut command = [0u8; 1];
        let lease = ScratchLease::new(&mut session, &mut crypto, &mut command);
        let lease = core::hint::black_box(lease);

        // SAFETY: The lease retains exclusive access to the one-byte command array.
        unsafe { lease.command.data.write(0x5a) };
        drop(lease);
        assert_eq!(command[0], 0x5a);
    }
}
