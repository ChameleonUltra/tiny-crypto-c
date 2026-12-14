// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
//! Policy for proofs under validated card credentials.
use super::{
    ffi,
    validation::{CardProfile, UtcTime},
};

#[derive(Clone, Copy, Debug)]
/// Permitted encoding for RSA proof signatures.
pub enum RsaPadding {
    /// RSA signature with PKCS #1 v1.5 encoding.
    Pkcs1V15 = ffi::constants::PIV_RSA_PKCS1_V15 as isize,
    /// RSA-PSS signature with explicit mask digest and salt length.
    Pss = ffi::constants::PIV_RSA_PSS as isize,
}

#[derive(Clone, Copy, Debug)]
/// Permitted key sizes and algorithms for checking possession.
pub struct KeyPolicy {
    /// Time at which to evaluate the supplied evidence.
    pub at: UtcTime,
    /// Credential profile used to interpret this record.
    pub profile: CardProfile,
    /// Padding mode for the RSA signature.
    pub rsa_padding: RsaPadding,
    /// Whether this profile permits legacy 1024-bit RSA keys.
    pub allow_rsa1024: bool,
}

impl KeyPolicy {
    pub(crate) fn fields(self) -> [u32; 9] {
        let [year, month, day, hour, minute, second] = self.at.fields();
        [
            year,
            month,
            day,
            hour,
            minute,
            second,
            self.profile as u32,
            self.rsa_padding as u32,
            u32::from(self.allow_rsa1024),
        ]
    }
}

use super::{
    drbg::fill_entropy,
    hashing::Algorithm,
    key_challenge::Scheme,
    parse::{check, span, Error, ParseLimits, BAD_LAYOUT},
};

#[derive(Clone, Copy, Debug)]
/// Card key slot challenged by the proof.
pub enum ProofKey {
    /// PIV authentication key in slot 9A.
    PivAuthentication = ffi::constants::PIV_KEY_PIV_AUTHENTICATION as isize,
    /// Digital signature key in slot 9C.
    DigitalSignature = ffi::constants::PIV_KEY_DIGITAL_SIGNATURE as isize,
    /// Card authentication key in slot 9E.
    CardAuthentication = ffi::constants::PIV_KEY_CARD_AUTHENTICATION as isize,
}

#[derive(Clone, Copy, Debug)]
/// Application route for a NEXGEN card authentication request.
pub enum NexgenRoute {
    /// Request proof from the TWIC application.
    TwicApplication = ffi::constants::TWIC_NEXGEN_PROOF_TWIC_APPLICATION as isize,
    /// Request proof using the alternate PIV application route.
    PivAlternate = ffi::constants::TWIC_NEXGEN_PROOF_PIV_ALTERNATE as isize,
}

#[derive(Clone, Copy, Debug)]
/// Key and signature combination for the NEXGEN proof.
pub enum NexgenAlgorithm {
    /// Use ECDSA with a P-384 key.
    EcdsaP384 = ffi::constants::TWIC_NEXGEN_PROOF_ECDSA_P384 as isize,
    /// Use a 2048-bit RSA key with PKCS #1 v1.5.
    Rsa2048Pkcs1V15 = ffi::constants::TWIC_NEXGEN_PROOF_RSA_2048_PKCS1_V15 as isize,
    /// Use a 2048-bit RSA key with PSS padding.
    Rsa2048Pss = ffi::constants::TWIC_NEXGEN_PROOF_RSA_2048_PSS as isize,
}

#[derive(Clone, Copy, Debug)]
/// Negotiated card algorithm and verifier settings for this key.
pub struct Parameters {
    /// Algorithm reference sent to the card for GENERAL AUTHENTICATE.
    pub algorithm: u8,
    /// Signature scheme for the challenge.
    pub scheme: Scheme,
    /// Digest algorithm selected for the card proof.
    pub digest: Algorithm,
}

fn proof_hash(hash: u32) -> Result<Algorithm, Error> {
    match hash {
        ffi::TC_FFI_SHA256 => Ok(Algorithm::Sha256),
        ffi::TC_FFI_SHA384 => Ok(Algorithm::Sha384),
        _ => Err(BAD_LAYOUT),
    }
}

impl KeyPolicy {
    /// Check key usage and select the proof parameters at the policy time.
    pub fn select(self, certificate: &[u8], limits: &mut ParseLimits) -> Result<Parameters, Error> {
        let mut fields = [0; 5];
        // SAFETY: The certificate and policy fields remain live. The row and work are exclusive.
        check(unsafe {
            ffi::TC_FFI_piv_key_parameters_select(
                span(certificate),
                self.fields().as_ptr(),
                limits.native(),
                &mut limits.work,
                fields.as_mut_ptr(),
                fields.len(),
            )
        })?;
        let scheme = match fields[1] as i32 {
            ffi::constants::SIGNATURE_ECDSA => Scheme::Ecdsa,
            ffi::constants::SIGNATURE_RSA_V15 => Scheme::RsaV15,
            ffi::constants::SIGNATURE_RSA_PSS => Scheme::RsaPss {
                mgf_hash: proof_hash(fields[3])?,
                salt_length: fields[4],
            },
            _ => return Err(BAD_LAYOUT),
        };
        Ok(Parameters {
            algorithm: u8::try_from(fields[0]).map_err(|_| BAD_LAYOUT)?,
            scheme,
            digest: proof_hash(fields[2])?,
        })
    }
}

fn proof<E: FnMut(&mut [u8]) -> bool>(
    entropy: &mut E,
    limits: &mut ParseLimits,
    invoke: impl FnOnce(&ffi::TC_FFI_entropy, ffi::TC_FFI_limits, &mut u32) -> i32,
) -> Result<(), Error> {
    let source = ffi::TC_FFI_entropy {
        fill: Some(fill_entropy::<E>),
        context: std::ptr::from_mut(entropy).cast(),
    };
    let mut work = u32::try_from(limits.work).map_err(|_| Error(ffi::TC_FFI_LIMIT))?;
    let result = invoke(&source, limits.native(), &mut work);
    limits.work = work as usize;
    check(result)
}

impl<F: FnMut(&[u8], &mut [u8]) -> Option<usize>> super::piv_link::Link<F> {
    /// Verify possession under a validated certificate. Fill every entropy request
    /// with fresh cryptographic randomness or return false.
    pub fn prove_key<E: FnMut(&mut [u8]) -> bool>(
        &mut self,
        certificate: &[u8],
        policy: KeyPolicy,
        key: ProofKey,
        limits: &mut ParseLimits,
        entropy: &mut E,
    ) -> Result<(), Error> {
        proof(entropy, limits, |source, bounds, work| {
            // SAFETY: The link is exclusive. Entropy, policy and certificate
            // are borrowed only for this synchronous proof.
            unsafe {
                ffi::TC_FFI_piv_key_prove(
                    &self.native(),
                    span(certificate),
                    policy.fields().as_ptr(),
                    key as u32,
                    bounds,
                    source,
                    work,
                )
            }
        })
    }

    /// Verify NEXGEN card authentication after checking issuance and TWIC identity.
    pub fn prove_nexgen_key<E: FnMut(&mut [u8]) -> bool>(
        &mut self,
        certificate: &[u8],
        route: NexgenRoute,
        algorithm: NexgenAlgorithm,
        limits: &mut ParseLimits,
        entropy: &mut E,
    ) -> Result<(), Error> {
        proof(entropy, limits, |source, bounds, work| {
            // SAFETY: The link is exclusive. Entropy and certificate remain
            // live and disjoint from the native scratch and work counter.
            unsafe {
                ffi::TC_FFI_twic_nexgen_key_prove(
                    &self.native(),
                    span(certificate),
                    route as u32,
                    algorithm as u32,
                    bounds,
                    source,
                    work,
                )
            }
        })
    }
}
