// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Read a catalog through a caller-provided transport. Drop the inventory
//! when finished to wipe its pool, including any restricted objects.
use super::super::{
    drbg::fill_entropy,
    parse::{flag, wipe, workspace, Storage},
    piv_link::Link,
    piv_proof::KeyPolicy,
    validation::Trust,
};
use super::{
    check, constants, ffi, layout_enum, narrow,
    report::{Report, Requirement},
    Error, Layout, BAD_LAYOUT,
};

layout_enum!(
    /// Result of a single catalog read.
    ObjectState {
        Present = PIV_OBJECT_PRESENT,
        Empty = PIV_OBJECT_EMPTY,
        Absent = PIV_OBJECT_ABSENT,
        Restricted = PIV_OBJECT_RESTRICTED,
        Denied = PIV_OBJECT_DENIED,
        Oversized = PIV_OBJECT_OVERSIZED,
        Skipped = PIV_OBJECT_SKIPPED,
    }
);

/// One inventory entry. Payloads borrow the inventory pool.
pub struct Entry<'a> {
    pub container: u16,
    pub state: ObjectState,
    pub status: u16,
    pub secured: bool,
    pub encoded: Option<&'a [u8]>,
    pub value: Option<&'a [u8]>,
}

const WIDTH: usize = ffi::TC_FFI_PIV_OBJECT_FIELDS as usize;
const MAX: usize = ffi::TC_FFI_PIV_INVENTORY_MAX as usize;

#[derive(Clone, Copy)]
pub struct Plan {
    pub pool_bytes: usize,
    pub max_object_bytes: usize,
    pub include_pairing_code: bool,
    pub work: usize,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            pool_bytes: constants::PIV_INVENTORY_POOL_BYTES as usize,
            max_object_bytes: 0,
            include_pairing_code: false,
            work: 200_000_000,
        }
    }
}

pub struct Capture {
    pool: Storage,
    row: Vec<usize>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        wipe(self.pool.as_mut_slice());
    }
}

impl Capture {
    pub fn remaining(&self) -> usize {
        self.row[1]
    }
    pub fn used(&self) -> usize {
        self.row[2]
    }

    pub fn entries(&self) -> impl ExactSizeIterator<Item = Result<Entry<'_>, Error>> {
        self.row[3..]
            .chunks_exact(WIDTH)
            .take(self.row[0])
            .map(|row| {
                let fields = Layout {
                    input: &self.pool.as_slice()[..self.used()],
                    row,
                };
                Ok(Entry {
                    container: narrow(row[0])?,
                    state: row[1].try_into()?,
                    status: narrow(row[2])?,
                    secured: flag(row[3])?,
                    encoded: fields.optional(4)?,
                    value: fields.optional(6)?,
                })
            })
    }

    pub fn find(&self, container: u16) -> Result<Option<Entry<'_>>, Error> {
        for item in self.entries() {
            let entry = item?;
            if entry.container == container {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}

/// Combine keys with the bitwise OR operator.
#[derive(Clone, Copy)]
pub struct ProofKeys(u32);
impl ProofKeys {
    pub const DIGITAL_SIGNATURE: Self = Self(constants::PIV_CARD_PROVE_DIGITAL_SIGNATURE as u32);
    pub const PIV_AUTHENTICATION: Self = Self(constants::PIV_CARD_PROVE_PIV_AUTHENTICATION as u32);
    pub const CARD_AUTHENTICATION: Self =
        Self(constants::PIV_CARD_PROVE_CARD_AUTHENTICATION as u32);
}

impl core::ops::BitOr for ProofKeys {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

pub struct ProofPlan<'a> {
    pub keys: ProofKeys,
    pub policy: KeyPolicy,
    pub requirements: &'a [Requirement],
    pub proof_work: u32,
    pub piv_legacy: bool,
    pub pool_bytes: usize,
}

impl<F: FnMut(&[u8], &mut [u8]) -> Option<usize>> Link<F> {
    pub fn inventory(&mut self, plan: Plan) -> Result<Capture, Error> {
        if plan.pool_bytes == 0 {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        let mut capture = Capture {
            pool: Storage::new(plan.pool_bytes, 1)?,
            row: vec![0; 3 + MAX * WIDTH],
        };
        let flags = if plan.include_pairing_code {
            constants::PIV_INVENTORY_PAIRING_CODE as u32
        } else {
            0
        };
        // SAFETY: The link and its transport remain live. Capture owns both writable regions.
        check(unsafe {
            ffi::TC_FFI_piv_inventory_read(
                &self.native(),
                flags,
                plan.max_object_bytes,
                plan.work,
                workspace(capture.pool.as_mut_slice()),
                capture.row.as_mut_ptr(),
                capture.row.len(),
            )
        })?;
        if capture.row[0] > MAX || capture.used() > plan.pool_bytes {
            return Err(BAD_LAYOUT);
        }
        Ok(capture)
    }

    /// Run every phase on the same link. Inspect accepted for the policy decision.
    pub fn prove_keys<E: FnMut(&mut [u8]) -> bool>(
        &mut self,
        plan: ProofPlan<'_>,
        trust: &Trust<'_>,
        entropy: &mut E,
    ) -> Result<Report, Error> {
        // SAFETY: Layout queries have no pointer parameters.
        let (size, align) = unsafe {
            (
                ffi::TC_FFI_piv_inventory_size(),
                ffi::TC_FFI_piv_inventory_alignment(),
            )
        };
        if size == 0 {
            return Err(Error(ffi::TC_FFI_UNSUPPORTED));
        }
        let total = size
            .checked_add(plan.pool_bytes)
            .ok_or(Error(ffi::TC_FFI_LIMIT))?;
        let mut scratch = Storage::new(total, align)?;
        let (rules, mut row) = Report::buffers(plan.requirements)?;
        let source = ffi::TC_FFI_entropy {
            fill: Some(fill_entropy::<E>),
            context: core::ptr::from_mut(entropy).cast(),
        };
        trust.with_native(|inputs, validation| {
            // SAFETY: Both callbacks are synchronously borrowed. All outputs and
            // workspaces are exclusive for the whole inventory and proof operation.
            unsafe {
                ffi::TC_FFI_piv_inventory_prove(
                    &self.native(),
                    plan.policy.fields().as_ptr(),
                    plan.keys.0,
                    &source,
                    plan.proof_work,
                    plan.piv_legacy.into(),
                    rules.as_ptr(),
                    plan.requirements.len(),
                    inputs,
                    trust.work,
                    validation,
                    workspace(scratch.as_mut_slice()),
                    row.as_mut_ptr(),
                    row.len(),
                )
            }
        })?;
        Report::decode(&row, plan.requirements.len())
    }
}
