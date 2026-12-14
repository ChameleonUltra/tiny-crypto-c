// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Check a captured inventory against an explicit set of requirements.
use super::super::{
    parse::{flag, workspace, ParseLimits, Storage},
    validation::Trust,
    x509_crl_prepare::Target,
};
use super::{
    check, constants, ffi, layout_enum, narrow, span, CardProfile, Error, Layout, PivApplication,
    BAD_LAYOUT,
};

layout_enum!(
    /// Check performed on a card or object.
    CheckKind {
        MandatoryObject = PIV_CHECK_MANDATORY_OBJECT,
        CertificatePath = PIV_CHECK_CERTIFICATE_PATH,
        Revocation = PIV_CHECK_REVOCATION,
        CertificateIdentifiers = PIV_CHECK_CERTIFICATE_IDENTIFIERS,
        Chuid = PIV_CHECK_CHUID,
        SecuritySignature = PIV_CHECK_SECURITY_SIGNATURE,
        SecurityDigest = PIV_CHECK_SECURITY_DIGEST,
        Biometric = PIV_CHECK_BIOMETRIC,
        PrintedExpiration = PIV_CHECK_PRINTED_EXPIRATION,
        DiscoveryConsistency = PIV_CHECK_DISCOVERY_CONSISTENCY,
        SmSigner = PIV_CHECK_SM_SIGNER,
        SmCvc = PIV_CHECK_SM_CVC,
        KeyProof = PIV_CHECK_KEY_PROOF,
        CopyMatch = PIV_CHECK_COPY_MATCH,
    }
);

layout_enum!(
    /// Result of one check. Only Passed satisfies a requirement.
    CheckOutcome {
        Passed = PIV_CHECK_PASSED,
        Failed = PIV_CHECK_FAILED,
        NotCheckable = PIV_CHECK_NOT_CHECKABLE,
    }
);

layout_enum!(
    /// Reason a check was unavailable or failed.
    CheckReason {
        None = PIV_REASON_NONE,
        Absent = PIV_REASON_ABSENT,
        Empty = PIV_REASON_EMPTY,
        Restricted = PIV_REASON_RESTRICTED,
        Denied = PIV_REASON_DENIED,
        NoEvidence = PIV_REASON_NO_EVIDENCE,
        Unsupported = PIV_REASON_UNSUPPORTED,
        Dependency = PIV_REASON_DEPENDENCY,
        NotRequested = PIV_REASON_NOT_REQUESTED,
        Limit = PIV_REASON_LIMIT,
        CardStatus = PIV_REASON_CARD_STATUS,
        Oversized = PIV_REASON_OVERSIZED,
    }
);

/// One GET DATA reply. Data excludes the two-byte status.
#[derive(Clone, Copy)]
pub struct Response<'a> {
    pub container: u16,
    pub status: u16,
    pub data: &'a [u8],
}

/// A zero key or container selects every matching entry.
#[derive(Clone, Copy)]
pub struct Requirement {
    pub kind: CheckKind,
    pub key_reference: u8,
    pub container: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct Check {
    pub kind: CheckKind,
    pub key_reference: u8,
    pub container: u16,
    pub outcome: CheckOutcome,
    pub reason: CheckReason,
    pub status: i32,
    pub card_status: u16,
}

pub struct Report {
    /// All requirements matched and all matching checks passed.
    pub accepted: bool,
    pub remaining: usize,
    pub checks: Vec<Check>,
    /// One result per requirement in the supplied order.
    pub first_matches: Vec<Option<Check>>,
}

pub struct Inventory<'a> {
    pub application: PivApplication,
    pub profile: CardProfile,
    pub responses: &'a [Response<'a>],
}

struct Inputs {
    pairs: Vec<u16>,
    data: Vec<ffi::TC_FFI_bytes>,
    scratch: Storage,
}

impl Inventory<'_> {
    fn inputs(&self) -> Result<Inputs, Error> {
        if self.responses.len() > ffi::TC_FFI_PIV_INVENTORY_MAX as usize {
            return Err(Error(ffi::TC_FFI_LIMIT));
        }
        // SAFETY: Both layout queries are argument-free.
        let (size, alignment) = unsafe {
            (
                ffi::TC_FFI_piv_inventory_size(),
                ffi::TC_FFI_piv_inventory_alignment(),
            )
        };
        Ok(Inputs {
            pairs: self
                .responses
                .iter()
                .flat_map(|r| [r.container, r.status])
                .collect(),
            data: self.responses.iter().map(|r| span(r.data)).collect(),
            scratch: Storage::new(size, alignment)?,
        })
    }

    /// Collect issuer and serial pairs before checking trust. Targets borrow output.
    pub fn crl_targets<'out>(
        &self,
        limits: ParseLimits,
        include_retired: bool,
        output: &'out mut [u8],
    ) -> Result<Vec<Target<'out>>, Error> {
        let mut inputs = self.inputs()?;
        let mut row = [0; 2 + 4 * ffi::TC_FFI_PIV_TARGETS_MAX as usize];
        // SAFETY: Inputs borrow self. Scratch, result bytes and offsets are disjoint.
        check(unsafe {
            ffi::TC_FFI_piv_card_crl_targets(
                self.application as u32,
                self.profile as u32,
                include_retired.into(),
                inputs.pairs.as_ptr(),
                inputs.data.as_ptr(),
                inputs.data.len(),
                limits.native(),
                limits.work,
                workspace(inputs.scratch.as_mut_slice()),
                workspace(output),
                row.as_mut_ptr(),
                row.len(),
            )
        })?;
        if row[0] > ffi::TC_FFI_PIV_TARGETS_MAX as usize {
            return Err(BAD_LAYOUT);
        }
        let fields = Layout {
            input: output,
            row: &row,
        };
        (0..row[0])
            .map(|i| {
                Ok(Target {
                    serial: fields.required(2 + 4 * i)?,
                    issuer: fields.required(4 + 4 * i)?,
                })
            })
            .collect()
    }

    /// An Ok report can contain failed or unavailable checks. Inspect accepted.
    pub fn check(
        &self,
        trust: &Trust<'_>,
        required: &[Requirement],
        contactless: bool,
        piv_legacy: bool,
    ) -> Result<Report, Error> {
        let mut inputs = self.inputs()?;
        let (rules, mut row) = Report::buffers(required)?;
        trust.with_native(|sources, validation| {
            // SAFETY: Per-response pairs and requirement triples live through the call.
            // Both workspaces and the result array are separate exclusive buffers.
            unsafe {
                ffi::TC_FFI_piv_card_check(
                    self.application as u32,
                    self.profile as u32,
                    contactless.into(),
                    piv_legacy.into(),
                    inputs.pairs.as_ptr(),
                    inputs.data.as_ptr(),
                    inputs.data.len(),
                    rules.as_ptr(),
                    required.len(),
                    sources,
                    trust.work,
                    validation,
                    workspace(inputs.scratch.as_mut_slice()),
                    row.as_mut_ptr(),
                    row.len(),
                )
            }
        })?;
        Report::decode(&row, required.len())
    }
}

impl Report {
    pub(super) fn buffers(required: &[Requirement]) -> Result<(Vec<u16>, Vec<usize>), Error> {
        const MAX: usize = ffi::TC_FFI_PIV_REQUIREMENTS_MAX as usize;
        const WIDTH: usize = ffi::TC_FFI_PIV_CHECK_FIELDS as usize;
        if required.len() > MAX {
            return Err(Error(ffi::TC_FFI_LIMIT));
        }
        let rules: Vec<_> = required
            .iter()
            .flat_map(|r| [r.kind as u16, u16::from(r.key_reference), r.container])
            .collect();
        let start = 3 + required.len();
        let row = vec![0; start + MAX * WIDTH];
        Ok((rules, row))
    }

    pub(super) fn decode(row: &[usize], count: usize) -> Result<Self, Error> {
        const MAX: usize = ffi::TC_FFI_PIV_REQUIREMENTS_MAX as usize;
        const WIDTH: usize = ffi::TC_FFI_PIV_CHECK_FIELDS as usize;
        let start = 3 + count;
        if row[2] > MAX {
            return Err(BAD_LAYOUT);
        }
        let mut checks = Vec::with_capacity(row[2]);
        for item in row[start..].chunks_exact(WIDTH).take(row[2]) {
            checks.push(Check {
                kind: item[0].try_into()?,
                key_reference: narrow(item[1])?,
                container: narrow(item[2])?,
                outcome: item[3].try_into()?,
                reason: item[4].try_into()?,
                status: narrow(item[5])?,
                card_status: narrow(item[6])?,
            });
        }
        let mut first_matches = Vec::with_capacity(count);
        for &index in &row[3..start] {
            first_matches.push(if index == usize::MAX {
                None
            } else {
                Some(*checks.get(index).ok_or(BAD_LAYOUT)?)
            });
        }
        Ok(Report {
            accepted: flag(row[0])?,
            remaining: row[1],
            checks,
            first_matches,
        })
    }
}
