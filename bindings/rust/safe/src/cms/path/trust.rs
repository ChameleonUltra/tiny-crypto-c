// SPDX-License-Identifier: GPL-2.0-or-later
//! Authenticate SignedData under an X.509 context's trust and CRL policy.

use super::{
    find_path_with_budget, SignedDataRequest, SignerPathOptions, SignerWorkspace, Workspace,
};
use crate::{
    cms::VerificationPolicy,
    x509::{
        revocation,
        trust::{Authenticated, Context, OutcomeFor},
        PublicKey, SignatureBudget, SignatureInput,
    },
    Error,
};
use tiny_crypto_c_sys as sys;

/// Limits and encoding policy specific to the CMS envelope.
pub struct Options {
    /// Signature verification policy for this signer.
    pub verification: VerificationPolicy,
    /// Total encoded bytes of the embedded collection and external candidates.
    pub max_candidate_bytes: usize,
}

/// Reusable X.509 and CMS scratch. Size the candidate index for the combined
/// embedded and external certificates.
pub struct Scratch<
    'work,
    'arena,
    'input,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
> {
    /// Workspace used to check the certificate trust path.
    pub trust: crate::x509::trust::Scratch<'work, 'arena, 'input, CRLS, NODES, DEPTH, POLICIES>,
    /// Scratch space for the selected signer.
    pub signer: &'work mut SignerWorkspace<CANDIDATES>,
    /// An empty buffer suffices for contiguous signatures.
    pub signature: &'work mut [u8],
}

/// A SignedData signer accepted for the exact envelope and content supplied.
pub struct AuthenticatedSignedData<'input, 'parts> {
    request: SignedDataRequest<'input, 'parts>,
    signer: Authenticated<'input>,
}

impl<'input, 'parts> AuthenticatedSignedData<'input, 'parts> {
    /// Return the original request with its authenticated input slices.
    pub const fn request(&self) -> SignedDataRequest<'input, 'parts> {
        self.request
    }

    /// Return the authenticated signer and trust evidence.
    pub const fn signer(&self) -> &Authenticated<'input> {
        &self.signer
    }

    #[cfg(tc_capability = "piv-chuid-authenticate")]
    pub(crate) fn into_signer(self) -> Authenticated<'input> {
        self.signer
    }
}

/// A SignedData decision under the context's revocation policy.
pub type Outcome<'input, 'parts> = OutcomeFor<AuthenticatedSignedData<'input, 'parts>>;

/// Validate the selected signer's exact SignedData and its certificate path,
/// then apply the context's CRL policy to that path.
///
/// Put CRL signer certificates and their issuers in the context's source,
/// including records also carried in the CMS. Its certificate policy specifies
/// the signer's required key usage, purpose, time and trust anchors. Its
/// candidate count bounds embedded and external candidates together. The
/// callback verifies temporary certificate or CRL message views and CMS or
/// prepared CRL digests under the supplied key. All work uses the same budget.
///
/// The accepted value borrows the original message and source bytes. The
/// supplied workspaces are reusable on return.
pub fn authenticate_signed_data<
    'input,
    'parts,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    context: &Context<'input>,
    request: SignedDataRequest<'input, 'parts>,
    options: &Options,
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    budget: &mut SignatureBudget,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<Outcome<'input, 'parts>, Error> {
    authenticate(
        context,
        request,
        options,
        scratch,
        budget,
        |_, _, _| Ok(()),
        verify,
    )
}

#[cfg(tc_capability = "piv-chuid-authenticate")]
/// # Safety
///
/// The preparation callback may change the target signing purpose, policy
/// requirements and key usage. Any replacement spans must borrow the pinned signer
/// DER or static bytes. The callback must preserve the other native options
/// and the workspace's allocation and borrowing invariants.
pub(crate) unsafe fn authenticate_signed_data_with_policy<
    'input,
    'parts,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    context: &Context<'input>,
    request: SignedDataRequest<'input, 'parts>,
    options: &Options,
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    budget: &mut SignatureBudget,
    prepare: impl FnOnce(
        &mut sys::TC_X509_path_options,
        &sys::TC_X509_path_workspace,
        &mut usize,
    ) -> Result<(), Error>,
    verify: impl FnMut(SignatureInput<'_>, &PublicKey<'_>, &mut SignatureBudget) -> Result<(), Error>,
) -> Result<Outcome<'input, 'parts>, Error> {
    if request.signer_certificate.is_none() {
        return Err(Error::Argument);
    }
    authenticate(context, request, options, scratch, budget, prepare, verify)
}

fn authenticate<
    'input,
    'parts,
    const CRLS: usize,
    const NODES: usize,
    const DEPTH: usize,
    const POLICIES: usize,
    const CANDIDATES: usize,
>(
    context: &Context<'input>,
    request: SignedDataRequest<'input, 'parts>,
    options: &Options,
    scratch: Scratch<'_, '_, 'input, CRLS, NODES, DEPTH, POLICIES, CANDIDATES>,
    budget: &mut SignatureBudget,
    prepare: impl FnOnce(
        &mut sys::TC_X509_path_options,
        &sys::TC_X509_path_workspace,
        &mut usize,
    ) -> Result<(), Error>,
    mut verify: impl FnMut(
        SignatureInput<'_>,
        &PublicKey<'_>,
        &mut SignatureBudget,
    ) -> Result<(), Error>,
) -> Result<Outcome<'input, 'parts>, Error> {
    request.check()?;
    if options.max_candidate_bytes == 0 {
        return Err(Error::Argument);
    }
    let (source, path, max_candidates) = context.cms_path_inputs();
    let options = SignerPathOptions {
        path,
        verification: options.verification,
        max_candidates,
        max_candidate_bytes: options.max_candidate_bytes,
    };
    let (found, anchor) = find_path_with_budget(
        request,
        source,
        &options,
        Workspace {
            validation: scratch.trust.validation,
            search: scratch.trust.search,
            signer: scratch.signer,
            signature: scratch.signature,
        },
        budget,
        prepare,
        &mut verify,
    )?;
    let key = found.validation.public_key;
    let path = context.retain_cms_path(found, anchor, scratch.trust.held_path)?;
    let outcome = context.check_path(
        path,
        key,
        revocation::Scratch {
            validation: scratch.trust.validation,
            search: scratch.trust.search,
            revocation: scratch.trust.revocation,
        },
        budget,
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        None,
        verify,
    )?;
    Ok(outcome.map_accepted(|signer| AuthenticatedSignedData { request, signer }))
}
