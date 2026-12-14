// SPDX-License-Identifier: GPL-2.0-or-later
//! Caller-owned scratch for credential validation.
//!
//! Select `validation-workspace` to size and initialize storage. The profile
//! selects capacities only. Trust, evidence and algorithm policies belong to
//! the operation that uses the workspace.
//!
//! Select `cms-validation` with `validation-workspace`, `x509-certificate-read`,
//! `x509-trust-validate`, `x509-crl-index`, `x509-crl-resolve` and either
//! `x509-path-discover` or `x509-path-discover-source`. Choose matching
//! SignedData and digest hashes, for example `cms-signed-data-path-sha256`
//! and `cms-verify-digest-sha256`. The digest selection controls the hashes
//! accepted by composed CMS validation.
//!
//! ```
//! use tiny_crypto_rust::validation::{Capacity, Profile, Storage, Workspace};
//!
//! # fn main() -> Result<(), tiny_crypto_rust::Error> {
//! let mut capacity = Capacity::preset(Profile::Micro)?;
//! capacity.certificates = 12;
//! let mut storage: Vec<_> = std::iter::repeat_with(Storage::new)
//!     .take(capacity.storage_len()?)
//!     .collect();
//! let mut workspace = Workspace::new(&capacity, &mut storage)?;
//! assert_eq!(workspace.credential().path_capacity, capacity.path);
//! # Ok(())
//! # }
//! ```

#[cfg(tc_capability = "cms-validation")]
mod context;
#[cfg(tc_capability = "cms-validation")]
pub use context::{CertificateReport, CmsReport, Context, ValidationCompatibility};

use crate::{status, Error};
use core::mem::{align_of, size_of, size_of_val, MaybeUninit};
use tiny_crypto_c_sys as sys;

/// Native validation storage presets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    /// Smallest validation workspace profile.
    Micro,
    /// Intermediate validation workspace profile.
    Mini,
    /// Larger validation profile for host applications.
    Desktop,
}

/// Array element counts, except for the signature buffer measured in bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capacity {
    /// Maximum number of nested processing frames.
    pub frames: usize,
    /// Capacity for extension identifiers used to detect duplicates.
    pub extension_oids: usize,
    /// Capacity for Unicode scalars used in name comparison.
    pub name_scalars: usize,
    /// Capacity for attributes used in name comparison.
    pub name_attributes: usize,
    /// Number of policy tree nodes available.
    pub policy_nodes: usize,
    /// Capacity for links between policy tree nodes.
    pub policy_edges: usize,
    /// Capacity for expected policy identifiers.
    pub policy_expected: usize,
    /// Capacity for issuer-to-subject policy mappings.
    pub policy_mappings: usize,
    /// Capacity for accepted policy identifiers.
    pub policies: usize,
    /// Maximum number of certificates in one path.
    pub path: usize,
    /// Candidate certificates available during signer discovery.
    pub certificates: usize,
    /// Byte capacity available for signature verification.
    pub signature_bytes: usize,
    /// Capacity for CRL metadata entries.
    pub crls: usize,
    /// Capacity for tracking revocation evidence.
    pub revocation_nodes: usize,
}

impl Capacity {
    /// Start with a native preset and adjust counts before sizing the arena.
    pub fn preset(profile: Profile) -> Result<Self, Error> {
        let profile = match profile {
            Profile::Micro => sys::TC_validation_profile_TC_VALIDATION_MICRO,
            Profile::Mini => sys::TC_validation_profile_TC_VALIDATION_MINI,
            Profile::Desktop => sys::TC_validation_profile_TC_VALIDATION_DESKTOP,
        };
        let mut output = MaybeUninit::uninit();
        // SAFETY: Success initializes all counts in the caller-owned record.
        status(unsafe { sys::TC_validation_capacity_init(profile, output.as_mut_ptr()) })?;
        // SAFETY: The chosen profile supplied a complete capacity record.
        let raw = unsafe { output.assume_init() };
        Ok(Self {
            frames: raw.frames,
            extension_oids: raw.oids,
            name_scalars: raw.name_scalars,
            name_attributes: raw.name_attributes,
            policy_nodes: raw.policy_nodes,
            policy_edges: raw.policy_edges,
            policy_expected: raw.policy_expected,
            policy_mappings: raw.policy_mappings,
            policies: raw.policies,
            path: raw.path,
            certificates: raw.certificates,
            signature_bytes: raw.signature_bytes,
            crls: raw.crls,
            revocation_nodes: raw.revocation_nodes,
        })
    }

    fn native(&self) -> sys::TC_validation_capacity {
        sys::TC_validation_capacity {
            frames: self.frames,
            oids: self.extension_oids,
            name_scalars: self.name_scalars,
            name_attributes: self.name_attributes,
            policy_nodes: self.policy_nodes,
            policy_edges: self.policy_edges,
            policy_expected: self.policy_expected,
            policy_mappings: self.policy_mappings,
            policies: self.policies,
            path: self.path,
            certificates: self.certificates,
            signature_bytes: self.signature_bytes,
            crls: self.crls,
            revocation_nodes: self.revocation_nodes,
        }
    }

    /// Native array bytes including padding. The descriptor is separate.
    /// Invalid counts return [Error::Argument] and overflow returns [Error::Limit].
    pub fn arena_bytes(&self) -> Result<usize, Error> {
        let mut bytes = 0;
        // SAFETY: Both arguments remain live and disjoint for the sizing call.
        status(unsafe { sys::TC_validation_workspace_size(&self.native(), &mut bytes) })?;
        Ok(bytes)
    }

    /// Number of [Storage] elements for [Workspace::new], including the descriptor.
    pub fn storage_len(&self) -> Result<usize, Error> {
        let count = self.arena_bytes()?.div_ceil(size_of::<Storage>()) + DESCRIPTOR_SLOTS;
        if count > isize::MAX as usize / size_of::<Storage>() {
            return Err(Error::Limit);
        }
        Ok(count)
    }
}

/// One aligned element of a validation workspace. Static arrays can use
/// `[const { Storage::new() }; N]`.
#[repr(transparent)]
pub struct Storage(MaybeUninit<sys::TC_validation_storage>);

impl Storage {
    /// Initialize storage for the selected validation profile.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }

    /// Native alignment requirement in bytes.
    pub fn alignment() -> usize {
        // SAFETY: This query takes no arguments and touches no caller storage.
        unsafe { sys::TC_validation_workspace_alignment() }
    }
}

impl Default for Storage {
    fn default() -> Self {
        Self::new()
    }
}

const DESCRIPTOR_SLOTS: usize =
    size_of::<sys::TC_validation_workspace>().div_ceil(size_of::<Storage>());
const _: () = assert!(align_of::<Storage>() >= align_of::<sys::TC_validation_workspace>());

/// An exclusive borrow of the descriptor and all scratch arrays. The handle
/// can move while the storage stays in place. Reuse it for one operation at a time.
///
/// ```compile_fail
/// use tiny_crypto_rust::validation::{Capacity, Storage, Workspace};
///
/// fn overlap(capacity: &Capacity, storage: &mut [Storage]) {
///     let mut first = Workspace::new(capacity, storage).unwrap();
///     let _second = Workspace::new(capacity, storage).unwrap();
///     first.credential();
/// }
/// ```
pub struct Workspace<'arena> {
    native: &'arena sys::TC_validation_workspace,
}

impl<'arena> Workspace<'arena> {
    /// Initialize using [Capacity::storage_len] elements. A short slice
    /// returns [Error::Limit]. Initialization leaves the scratch bytes untouched.
    pub fn new(capacity: &Capacity, storage: &'arena mut [Storage]) -> Result<Self, Error> {
        // The descriptor contains a pointer to its own path field. Place it
        // directly in the aligned prefix so moving the handle keeps it valid.
        let (prefix, arena) = storage
            .split_at_mut_checked(DESCRIPTOR_SLOTS)
            .ok_or(Error::Limit)?;
        let descriptor = prefix.as_mut_ptr().cast::<sys::TC_validation_workspace>();
        let buffer = sys::TC_buffer {
            data: arena.as_mut_ptr().cast(),
            capacity: size_of_val(arena),
        };
        // SAFETY: The prefix covers the descriptor, and the two regions are disjoint.
        status(unsafe {
            sys::TC_validation_workspace_init(&capacity.native(), buffer, descriptor)
        })?;
        // Only success initializes the descriptor. Its arrays borrow the rest
        // of the same exclusive storage for the lifetime of the handle.
        Ok(Self {
            // SAFETY: The aligned descriptor was initialized and the backing borrow remains live.
            native: unsafe { &*descriptor },
        })
    }

    /// Borrow the native descriptor for a validation call. Its pointers
    /// remain valid only while the caller-owned storage is borrowed.
    pub fn credential(&mut self) -> &sys::TC_CMS_credential_workspace {
        &self.native.credential
    }
}
