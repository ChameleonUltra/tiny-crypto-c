// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(
    tc_capability = "x509-name-general-within",
    tc_capability = "x509-name-constraints-check"
))]
use super::GeneralNameValue;
#[cfg(tc_capability = "x509-name-general-within")]
use super::SubtreeValue;
#[cfg(tc_capability = "x509-name-constraints-check")]
use crate::tlv::Frames;
use crate::Error;
#[cfg(any(
    tc_capability = "x509-name-equal",
    tc_capability = "x509-name-within",
    tc_capability = "x509-name-general-within",
    tc_capability = "x509-name-constraints-check"
))]
use crate::{span, status, tlv::Limits};
use tiny_crypto_c_sys as sys;

/// Scratch for comparing two distinguished names.
///
/// The scalar slices must have equal lengths. Each holds the prepared
/// code points of the largest attribute value. Reserve one byte in
/// `matched_attributes` per attribute in the largest RDN.
pub struct NameWorkspace<'a> {
    left: &'a mut [u32],
    right: &'a mut [u32],
    matched_attributes: &'a mut [u8],
}

impl<'a> NameWorkspace<'a> {
    /// Borrow separate scalar buffers and an attribute match table for comparing names.
    pub fn new(
        left: &'a mut [u32],
        right: &'a mut [u32],
        matched_attributes: &'a mut [u8],
    ) -> Result<Self, Error> {
        if left.len() != right.len() {
            return Err(Error::Argument);
        }
        Ok(Self {
            left,
            right,
            matched_attributes,
        })
    }

    pub(in crate::x509) fn native(&mut self) -> sys::TC_X509_name_workspace {
        sys::TC_X509_name_workspace {
            left: self.left.as_mut_ptr(),
            right: self.right.as_mut_ptr(),
            scalar_capacity: self.left.len(),
            matched: self.matched_attributes.as_mut_ptr(),
            attribute_capacity: self.matched_attributes.len(),
        }
    }
}

/// Compare complete DER Names under the X.509 distinguished-name matching rules.
///
/// `work` is the remaining work budget and may decrease on failure.
#[cfg(tc_capability = "x509-name-equal")]
pub fn equal(
    left: &[u8],
    right: &[u8],
    limits: Limits,
    workspace: &mut NameWorkspace<'_>,
    work: &mut usize,
) -> Result<bool, Error> {
    let mut matched = 0;
    // SAFETY: Both names stay readable while the workspace and comparison flag are exclusive.
    status(unsafe {
        sys::TC_X509_name_equal(
            span(left),
            span(right),
            &limits.into(),
            &workspace.native(),
            work,
            &mut matched,
        )
    })?;
    Ok(matched != 0)
}

/// Check if a complete DER Name is within a subtree given as a complete DER Name.
///
/// `work` is the remaining work budget and may decrease on failure.
#[cfg(tc_capability = "x509-name-within")]
pub fn within(
    name: &[u8],
    subtree: &[u8],
    limits: Limits,
    workspace: &mut NameWorkspace<'_>,
    work: &mut usize,
) -> Result<bool, Error> {
    let mut matched = 0;
    // SAFETY: The name and subtree remain borrowed separately from comparison scratch.
    status(unsafe {
        sys::TC_X509_name_within(
            span(name),
            span(subtree),
            &limits.into(),
            &workspace.native(),
            work,
            &mut matched,
        )
    })?;
    Ok(matched != 0)
}

#[cfg(any(
    tc_capability = "x509-name-general-within",
    tc_capability = "x509-name-constraints-check"
))]
fn general_value(value: GeneralNameValue<'_>) -> sys::TC_X509_general_name {
    sys::TC_X509_general_name {
        type_: value.kind as _,
        encoded: span(&[]),
        value: span(value.contents),
    }
}

/// Check whether a GeneralName value is within one subtree.
///
/// Supply name scratch for a directoryName. The matcher returns
/// `Error::Unsupported` for unsupported name forms or non-default
/// distances. `work` may decrease on failure.
#[cfg(tc_capability = "x509-name-general-within")]
pub fn general_within(
    name: GeneralNameValue<'_>,
    subtree: SubtreeValue<'_>,
    limits: Limits,
    workspace: Option<&mut NameWorkspace<'_>>,
    work: &mut usize,
) -> Result<bool, Error> {
    let workspace = workspace.map(NameWorkspace::native);
    let name = general_value(name);
    let subtree = sys::TC_X509_general_subtree {
        base: general_value(subtree.base),
        minimum: subtree.minimum,
        maximum: subtree.maximum.unwrap_or_default(),
        has_maximum: subtree.maximum.is_some().into(),
    };
    let mut matched = 0;
    // SAFETY: The name descriptors borrow live inputs and the match flag is local.
    status(unsafe {
        sys::TC_X509_general_name_within(
            &name,
            &subtree,
            &limits.into(),
            workspace
                .as_ref()
                .map_or(core::ptr::null(), core::ptr::from_ref),
            work,
            &mut matched,
        )
    })?;
    Ok(matched != 0)
}

/// The permitted and excluded GeneralSubtrees contents from one issuer.
///
/// Empty slices indicate absent lists. The slices omit their SEQUENCE wrappers.
#[cfg(tc_capability = "x509-name-constraints-check")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConstraintLists<'a> {
    /// Allowed name subtrees.
    pub permitted: &'a [u8],
    /// Name subtrees excluded by the issuer.
    pub excluded: &'a [u8],
}

#[cfg(all(
    tc_capability = "x509-name-constraints-check",
    tc_capability = "x509-extension-name-constraints"
))]
impl<'a> From<crate::x509::extension::NameConstraints<'a>> for ConstraintLists<'a> {
    fn from(value: crate::x509::extension::NameConstraints<'a>) -> Self {
        Self {
            permitted: value.permitted.unwrap_or_default(),
            excluded: value.excluded.unwrap_or_default(),
        }
    }
}

/// Apply one issuer's constraints to a GeneralName value.
///
/// Supply name scratch for a directoryName. Apply each issuer's lists separately
/// to intersect the permitted sets. `work` may decrease on failure.
#[cfg(tc_capability = "x509-name-constraints-check")]
pub fn check_constraints<const N: usize>(
    name: GeneralNameValue<'_>,
    constraints: ConstraintLists<'_>,
    limits: Limits,
    frames: &mut Frames<N>,
    workspace: Option<&mut NameWorkspace<'_>>,
    work: &mut usize,
) -> Result<bool, Error> {
    check_with_scratch(
        constraints,
        frames,
        workspace,
        // SAFETY: The lists retain their backing bytes while scratch and the verdict are exclusive.
        |lists, scratch, permitted| unsafe {
            sys::TC_X509_name_constraints_check(
                &general_value(name),
                lists,
                &limits.into(),
                scratch,
                work,
                permitted,
            )
        },
    )
}

/// Apply one issuer's constraints to the subject and every subject alternative name.
///
/// Without subjectAltName, the check includes email addresses in the subject.
/// Repeat for each relevant issuer. Path validation handles the self-issued exception.
#[cfg(all(
    tc_capability = "x509-certificate-read",
    tc_capability = "x509-name-constraints-check"
))]
pub fn check_certificate_names<const N: usize>(
    certificate: &crate::x509::Certificate<'_>,
    constraints: ConstraintLists<'_>,
    limits: Limits,
    frames: &mut Frames<N>,
    workspace: &mut NameWorkspace<'_>,
    work: &mut usize,
) -> Result<bool, Error> {
    check_with_scratch(
        constraints,
        frames,
        Some(workspace),
        // SAFETY: The certificate and lists outlive this check and the workspace is exclusive.
        |lists, scratch, permitted| unsafe {
            sys::TC_X509_certificate_names_check(
                &certificate.native(),
                lists,
                &limits.into(),
                scratch,
                work,
                permitted,
            )
        },
    )
}

#[cfg(tc_capability = "x509-name-constraints-check")]
fn check_with_scratch<const N: usize>(
    constraints: ConstraintLists<'_>,
    frames: &mut Frames<N>,
    workspace: Option<&mut NameWorkspace<'_>>,
    check: impl FnOnce(
        &sys::TC_X509_name_constraints,
        &sys::TC_X509_constraint_workspace,
        &mut core::ffi::c_int,
    ) -> sys::TC_TLV_result,
) -> Result<bool, Error> {
    let workspace = workspace.map(NameWorkspace::native);
    let scratch = sys::TC_X509_constraint_workspace {
        frames: frames.native(),
        names: workspace
            .as_ref()
            .map_or(core::ptr::null(), core::ptr::from_ref),
    };
    let constraints = sys::TC_X509_name_constraints {
        permitted: span(constraints.permitted),
        excluded: span(constraints.excluded),
    };
    let mut permitted = 0;
    status(check(&constraints, &scratch, &mut permitted))?;
    Ok(permitted != 0)
}
