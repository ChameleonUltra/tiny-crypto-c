// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Build or validate one certificate path. Check revocation separately.
use super::{
    ffi,
    parse::{check, span, spans, workspace, Error, ParseLimits, Storage, BAD_LAYOUT},
    validation::{Records, UtcTime},
};

/// Element capacities for one reusable arena.
#[derive(Debug, Copy, Clone)]
pub struct Capacity {
    pub frames: usize,
    pub oids: usize,
    pub name_scalars: usize,
    pub name_attributes: usize,
    pub policy_nodes: usize,
    pub policy_edges: usize,
    pub policy_expected: usize,
    pub policy_mappings: usize,
    pub policies: usize,
    pub path: usize,
}

impl Default for Capacity {
    fn default() -> Self {
        Self {
            frames: 32,
            oids: 128,
            name_scalars: 1024,
            name_attributes: 128,
            policy_nodes: 256,
            policy_edges: 512,
            policy_expected: 512,
            policy_mappings: 128,
            policies: 128,
            path: 16,
        }
    }
}

/// Nonempty purpose and nonzero key usage require the corresponding extensions.
pub struct Policy<'a> {
    pub at: UtcTime,
    pub limits: ParseLimits,
    pub purpose: &'a [u8],
    pub key_usage: u16,
    pub flags: u32,
    pub skew_seconds: u32,
    pub initial_policies: &'a [&'a [u8]],
}

impl Policy<'_> {
    pub fn new(at: UtcTime, limits: ParseLimits) -> Self {
        Self {
            at,
            limits,
            purpose: &[],
            key_usage: 0,
            flags: 0,
            skew_seconds: 0,
            initial_policies: &[],
        }
    }
}

/// Selected intermediates in anchor-to-target order and copied accepted OID contents.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    pub anchor_index: usize,
    pub intermediate_indices: Vec<usize>,
    pub policies: Vec<Vec<u8>>,
    pub work_used: usize,
}

/// Owns aligned storage. The allocation stays fixed when this owner moves.
pub struct Workspace {
    _storage: Storage,
    native: ffi::TC_FFI_workspace,
    policies: usize,
}

impl Workspace {
    pub fn new(c: Capacity) -> Result<Self, Error> {
        let counts = [
            c.frames,
            c.oids,
            c.name_scalars,
            c.name_attributes,
            c.policy_nodes,
            c.policy_edges,
            c.policy_expected,
            c.policy_mappings,
            c.policies,
            c.path,
        ];
        let mut size = 0;
        // SAFETY: Counts and result are separate and valid throughout the call.
        check(unsafe {
            ffi::TC_FFI_x509_path_workspace_size(counts.as_ptr(), counts.len(), &mut size)
        })?;
        // SAFETY: The alignment query has no preconditions.
        let mut storage =
            Storage::new(size, unsafe { ffi::TC_FFI_x509_path_workspace_alignment() })?;
        let native = workspace(storage.as_mut_slice());
        // SAFETY: Storage has the requested alignment and size, and is retained by the owner.
        check(unsafe {
            ffi::TC_FFI_x509_path_workspace_init(&native, counts.as_ptr(), counts.len())
        })?;
        Ok(Self {
            _storage: storage,
            native,
            policies: c.policies,
        })
    }
    pub fn size(&self) -> usize {
        self.native.capacity
    }
    /// Search candidates for a path to a configured DER anchor certificate.
    pub fn build(
        &mut self,
        target: &[u8],
        anchors: &[&[u8]],
        candidates: &[&[u8]],
        policy: &Policy<'_>,
    ) -> Result<Report, Error> {
        self.run(true, target, anchors, candidates, &[], policy)
    }
    /// Apply a root certificate's controls to the ordered intermediates, root-issued first.
    pub fn validate(
        &mut self,
        target: &[u8],
        anchor: &[u8],
        intermediates: &[&[u8]],
        policy: &Policy<'_>,
    ) -> Result<Report, Error> {
        self.run(false, target, &[anchor], intermediates, &[], policy)
    }
    /// Use an explicitly trusted DER Name and SubjectPublicKeyInfo without certificate controls.
    pub fn validate_bare(
        &mut self,
        target: &[u8],
        name: &[u8],
        spki: &[u8],
        intermediates: &[&[u8]],
        policy: &Policy<'_>,
    ) -> Result<Report, Error> {
        if spki.is_empty() {
            return Err(Error(ffi::TC_FFI_ARGUMENT));
        }
        self.run(false, target, &[name], intermediates, spki, policy)
    }
    fn run(
        &mut self,
        build: bool,
        target: &[u8],
        anchors: &[&[u8]],
        candidates: &[&[u8]],
        spki: &[u8],
        policy: &Policy<'_>,
    ) -> Result<Report, Error> {
        if policy.initial_policies.len() > ffi::TC_FFI_VALIDATION_MAX_PARTS as usize
            || candidates.len() > ffi::TC_FFI_VALIDATION_MAX_CANDIDATES as usize
        {
            return Err(Error(ffi::TC_FFI_LIMIT));
        }
        let initial = spans(policy.initial_policies);
        let mut accepted = Vec::new();
        accepted.resize_with(self.policies, || span(&[]));
        let mut row = vec![0; 4 + candidates.len()];
        let records = Records {
            anchors,
            candidates,
            crls: &[],
        };
        records.with_native(|trust| {
            [
                trust.year,
                trust.month,
                trust.day,
                trust.hour,
                trust.minute,
                trust.second,
            ] = policy.at.fields();
            trust.key_usage = policy.key_usage.into();
            trust.purpose = span(policy.purpose);
            // SAFETY: The workspace is exclusive. All DER inputs and policy
            // slices stay alive until their borrowed result fields are copied.
            check(unsafe {
                ffi::TC_FFI_x509_path_check(
                    &self.native,
                    u32::from(build),
                    span(target),
                    trust,
                    span(spki),
                    initial.as_ptr(),
                    initial.len(),
                    policy.flags,
                    policy.skew_seconds,
                    policy.limits.native(),
                    policy.limits.work,
                    row.as_mut_ptr(),
                    row.len(),
                    accepted.as_mut_ptr(),
                    accepted.len(),
                )
            })
        })?;
        let selected = row[4..].get(..row[3]).ok_or(BAD_LAYOUT)?;
        let mut policies = Vec::new();
        for oid in accepted.get(..row[2]).ok_or(BAD_LAYOUT)? {
            if oid.data.is_null() || oid.length == 0 || oid.length > isize::MAX as usize {
                return Err(BAD_LAYOUT);
            }
            // SAFETY: Each accepted OID borrows an input DER slice or static storage.
            policies.push(unsafe { std::slice::from_raw_parts(oid.data, oid.length) }.to_vec());
        }
        Ok(Report {
            anchor_index: row[1],
            intermediate_indices: selected.to_vec(),
            policies,
            work_used: row[0],
        })
    }
}

/// Bound responder search and freshness for one OCSP response.
pub struct OcspPolicy<'a> {
    pub at: UtcTime,
    pub limits: ParseLimits,
    pub max_responses: usize,
    pub max_certificates: usize,
    pub candidates: &'a [&'a [u8]],
    pub nonce: &'a [u8],
    pub skew_seconds: u32,
    pub max_age_seconds: u32,
}

/// Authenticated certificate status. A delegated responder without nocheck
/// needs a separate revocation check before relying on a good result.
#[derive(Debug)]
pub struct VerifiedOcsp {
    pub revoked: bool,
    pub produced_at: UtcTime,
    pub this_update: UtcTime,
    pub next_update: Option<UtcTime>,
    pub revoked_at: Option<UtcTime>,
    pub reason: Option<u32>,
    pub responder: Option<Vec<u8>>,
    pub responder_nocheck: bool,
    pub remaining: usize,
}

impl Workspace {
    /// Generate a request for one DER certificate under its validated issuer.
    pub fn ocsp_request(
        &mut self,
        certificate: &[u8],
        issuer: &[u8],
        limits: ParseLimits,
        hash: super::hashing::Algorithm,
        nonce: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let encode = |buf: &mut [u8], length: &mut usize| {
            // SAFETY: Inputs are borrowed throughout. The output and length are exclusive.
            unsafe {
                ffi::TC_FFI_x509_ocsp_request_encode(
                    &self.native,
                    hash as u32,
                    span(certificate),
                    span(issuer),
                    span(nonce),
                    limits.native(),
                    limits.work,
                    workspace(buf),
                    length,
                )
            }
        };
        let mut length = 0;
        let status = encode(&mut [], &mut length);
        if status != ffi::TC_FFI_LIMIT || length == 0 {
            check(status)?;
            return Err(BAD_LAYOUT);
        }
        let mut result = vec![0; length];
        check(encode(&mut result, &mut length))?;
        if result.len() != length {
            return Err(BAD_LAYOUT);
        }
        Ok(result)
    }

    /// Verify identity, signature and freshness using the validated path issuer.
    pub fn verify_ocsp(
        &mut self,
        response: &[u8],
        certificate: &[u8],
        issuer: &[u8],
        policy: &OcspPolicy<'_>,
    ) -> Result<VerifiedOcsp, Error> {
        use super::parse::{flag, narrow};
        let mut row = [0; 30];
        let mut delegate = span(&[]);
        Records {
            anchors: &[issuer],
            candidates: policy.candidates,
            crls: &[],
        }
        .with_native(|trust| {
            [
                trust.year,
                trust.month,
                trust.day,
                trust.hour,
                trust.minute,
                trust.second,
            ] = policy.at.fields();
            // SAFETY: The job and both outputs are exclusive. All input DER stays
            // live while reading the borrowed delegate certificate below.
            check(unsafe {
                ffi::TC_FFI_x509_ocsp_response_verify(
                    &self.native,
                    span(response),
                    span(certificate),
                    trust,
                    span(policy.nonce),
                    policy.skew_seconds,
                    policy.max_age_seconds,
                    policy.max_responses,
                    policy.max_certificates,
                    policy.limits.native(),
                    policy.limits.work,
                    row.as_mut_ptr(),
                    row.len(),
                    &mut delegate,
                )
            })
        })?;
        let revoked = match narrow::<i32>(row[0])? {
            ffi::constants::X509_REVOCATION_GOOD => false,
            ffi::constants::X509_REVOCATION_REVOKED => true,
            _ => return Err(BAD_LAYOUT),
        };
        let responder = if delegate.length == 0 {
            None
        } else {
            if delegate.data.is_null() || delegate.length > isize::MAX as usize {
                return Err(BAD_LAYOUT);
            }
            // SAFETY: This nonempty certificate borrows the response or a candidate.
            Some(unsafe { std::slice::from_raw_parts(delegate.data, delegate.length) }.to_vec())
        };
        Ok(VerifiedOcsp {
            revoked,
            produced_at: UtcTime::from_fields(&row[1..7])?,
            this_update: UtcTime::from_fields(&row[7..13])?,
            next_update: flag(row[25])?
                .then(|| UtcTime::from_fields(&row[13..19]))
                .transpose()?,
            revoked_at: revoked
                .then(|| UtcTime::from_fields(&row[19..25]))
                .transpose()?,
            reason: flag(row[27])?.then(|| narrow(row[26])).transpose()?,
            responder,
            responder_nocheck: flag(row[28])?,
            remaining: row[29],
        })
    }
}
