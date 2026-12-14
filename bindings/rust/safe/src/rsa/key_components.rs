// SPDX-License-Identifier: GPL-2.0-or-later
use crate::span;
use tiny_crypto_c_sys as sys;

/// Borrowed big-endian components for a two-prime RSA key.
pub struct PrivateKeyComponents<'a, const N: usize, const H: usize> {
    modulus: &'a [u8; N],
    public_exponent: &'a [u8],
    private_exponent: &'a [u8],
    p: &'a [u8],
    q: &'a [u8],
}

impl<'a, const N: usize, const H: usize> PrivateKeyComponents<'a, N, H> {
    /// Borrow the components of an imported key. Validation is a separate operation.
    pub fn from_components(
        modulus: &'a [u8; N],
        public_exponent: &'a [u8],
        private_exponent: &'a [u8],
        p: &'a [u8],
        q: &'a [u8],
    ) -> Self {
        Self {
            modulus,
            public_exponent,
            private_exponent,
            p,
            q,
        }
    }

    pub(super) fn native(&self) -> sys::TC_RSA_private_key {
        sys::TC_RSA_private_key {
            public_key: sys::TC_RSA_public_key {
                modulus: span(self.modulus),
                exponent: span(self.public_exponent),
            },
            d: span(self.private_exponent),
            p: span(self.p),
            q: span(self.q),
            crt: core::ptr::null(),
        }
    }

    #[cfg(any(tc_rsa_sign_v15_crt, tc_rsa_sign_pss_crt, tc_rsa_decrypt_oaep_crt))]
    pub(super) fn with_crt<T>(
        &self,
        values: CrtValues<'_>,
        operation: impl FnOnce(&sys::TC_RSA_private_key) -> T,
    ) -> T {
        let crt = values.native();
        let mut key = self.native();
        key.crt = &crt;
        operation(&key)
    }
}

/// Borrowed big-endian CRT exponents and inverse.
#[cfg(any(
    tc_rsa_validate_crt,
    tc_rsa_derive_crt,
    tc_rsa_sign_v15_crt,
    tc_rsa_sign_pss_crt,
    tc_rsa_decrypt_oaep_crt
))]
#[derive(Clone, Copy)]
pub struct CrtValues<'a> {
    /// Private exponent reduced modulo p − 1.
    pub dp: &'a [u8],
    /// Private exponent reduced modulo q − 1.
    pub dq: &'a [u8],
    /// Multiplicative inverse of q modulo p.
    pub q_inverse: &'a [u8],
}

#[cfg(any(
    tc_rsa_validate_crt,
    tc_rsa_sign_v15_crt,
    tc_rsa_sign_pss_crt,
    tc_rsa_decrypt_oaep_crt
))]
impl CrtValues<'_> {
    pub(super) fn native(self) -> sys::TC_RSA_crt {
        sys::TC_RSA_crt {
            dp: span(self.dp),
            dq: span(self.dq),
            q_inverse: span(self.q_inverse),
        }
    }
}

/// Fixed-width CRT values. Dropping the value clears all three buffers.
#[cfg(tc_rsa_derive_crt)]
pub struct CrtComponents<const H: usize> {
    dp: [u8; H],
    dq: [u8; H],
    q_inverse: [u8; H],
}

#[cfg(tc_rsa_derive_crt)]
impl<const H: usize> CrtComponents<H> {
    /// Allocate zero-initialized buffers for CRT derivation.
    pub const fn new() -> Self {
        Self {
            dp: [0; H],
            dq: [0; H],
            q_inverse: [0; H],
        }
    }

    /// Borrow the CRT values for validation or a later key operation.
    pub fn as_values(&self) -> CrtValues<'_> {
        CrtValues {
            dp: &self.dp,
            dq: &self.dq,
            q_inverse: &self.q_inverse,
        }
    }

    fn native(&mut self) -> sys::TC_RSA_crt_output {
        sys::TC_RSA_crt_output {
            dp: crate::buffer(&mut self.dp),
            dq: crate::buffer(&mut self.dq),
            q_inverse: crate::buffer(&mut self.q_inverse),
        }
    }
}

#[cfg(tc_rsa_derive_crt)]
impl<const H: usize> Default for CrtComponents<H> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(tc_rsa_derive_crt)]
impl<const H: usize> Drop for CrtComponents<H> {
    fn drop(&mut self) {
        // SAFETY: Drop owns all three CRT byte arrays and clears exactly this object.
        unsafe { sys::TC_secure_zero((self as *mut Self).cast(), core::mem::size_of::<Self>()) };
    }
}

/// Allowed public exponent range for private-key validation.
#[cfg(tc_rsa_validate_key)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ExponentPolicy {
    /// Require an odd exponent above 2^16 and below 2^256.
    #[default]
    Fips,
    /// Accept any odd exponent from 3 up to the modulus.
    AnyOdd,
}

#[cfg(tc_rsa_validate_key)]
impl ExponentPolicy {
    fn native(self) -> sys::TC_RSA_exponent_policy {
        match self {
            Self::Fips => sys::TC_RSA_exponent_policy_TC_RSA_EXPONENT_FIPS,
            Self::AnyOdd => sys::TC_RSA_exponent_policy_TC_RSA_EXPONENT_ANY_ODD,
        }
    }
}

/// Miller-Rabin rounds performed on each factor.
#[cfg(tc_rsa_validate_key)]
pub const VALIDATION_ROUNDS: usize = sys::TC_RSA_VALIDATION_ROUNDS as usize;

macro_rules! inspection {
    ($validate:literal, $check_crt:literal, $derive:literal, $bits:literal, $n:literal, $h:literal,
     $validate_words:ident, $crt_words:ident, $check_work:ident, $derive_work:ident) => {
        impl PrivateKeyComponents<'_, $n, $h> {
            /// Temporary limbs required for private-key validation.
            #[cfg(tc_capability = $validate)]
            pub const fn validate_workspace_words() -> usize {
                sys::$validate_words as usize
            }

            /// Budget for the component check and all allowed RNG requests per factor.
            #[cfg(tc_capability = $validate)]
            pub fn validation_work(
                attempts_per_factor: core::num::NonZeroUsize,
            ) -> Result<u32, crate::Error> {
                let units =
                    // SAFETY: The module supplies its configured modulus size and a nonzero attempt count.
                    unsafe { sys::TC_RSA_validation_work($bits, attempts_per_factor.get()) };
                (units != 0).then_some(units).ok_or(crate::Error::Limit)
            }

            /// Check the private key equations, factor bounds, and primality under the
            /// chosen public-exponent policy. Keep imported key bytes stable after validation.
            #[cfg(tc_capability = $validate)]
            pub fn validate(
                &self,
                policy: ExponentPolicy,
                scratch: &mut [super::WorkspaceWord],
                work: &mut super::WorkBudget,
                attempts_per_factor: core::num::NonZeroUsize,
                entropy: &mut impl crate::Entropy,
            ) -> Result<(), crate::Error> {
                crate::execution::with_entropy(
                    entropy,
                    attempts_per_factor.get(),
                    work,
                    // SAFETY: The entropy context and trial scratch are exclusive for this validation.
                    |execution| unsafe {
                        sys::TC_RSA_validate_private_key(
                            &self.native(),
                            policy.native(),
                            &super::workspace(scratch),
                            execution,
                        )
                    },
                )
            }

            /// Temporary limbs required for CRT derivation or validation.
            #[cfg(any(tc_capability = $check_crt, tc_capability = $derive))]
            pub const fn crt_workspace_words() -> usize {
                sys::$crt_words as usize
            }

            /// Work units for checking CRT values.
            #[cfg(tc_capability = $check_crt)]
            pub const fn validate_crt_work() -> u32 {
                sys::$check_work as u32
            }

            /// Check the CRT values against an already validated private key.
            #[cfg(tc_capability = $check_crt)]
            pub fn validate_crt(
                &self,
                values: CrtValues<'_>,
                scratch: &mut [super::WorkspaceWord],
                work: &mut super::WorkBudget,
            ) -> Result<(), crate::Error> {
                // SAFETY: The factors and CRT components stay readable outside the validation workspace.
                crate::status(unsafe {
                    sys::TC_RSA_validate_crt(
                        &self.native(),
                        &values.native(),
                        &super::workspace(scratch),
                        &mut work.0,
                    )
                })
            }

            /// Work units for deriving CRT values.
            #[cfg(tc_capability = $derive)]
            pub const fn derive_crt_work() -> u32 {
                sys::$derive_work as u32
            }

            /// Derive the CRT values from an already validated private key.
            /// The output changes only when all three values were derived.
            #[cfg(tc_capability = $derive)]
            pub fn derive_crt(
                &self,
                output: &mut CrtComponents<$h>,
                scratch: &mut [super::WorkspaceWord],
                work: &mut super::WorkBudget,
            ) -> Result<(), crate::Error> {
                // SAFETY: The three CRT outputs are distinct arrays separate from input and scratch.
                crate::status(unsafe {
                    sys::TC_RSA_derive_crt(
                        &self.native(),
                        &output.native(),
                        &super::workspace(scratch),
                        &mut work.0,
                    )
                })
            }
        }
    };
}

inspection!(
    "rsa1024-validate-key",
    "rsa1024-validate-crt",
    "rsa1024-derive-crt",
    1024,
    128,
    64,
    tc_rust_rsa_inspection_values_TC_RSA_VALIDATE_1024_WORDS,
    tc_rust_rsa_inspection_values_TC_RSA_CRT_1024_WORDS,
    tc_rust_rsa_inspection_values_TC_RSA_VALIDATE_CRT_1024_WORK,
    tc_rust_rsa_inspection_values_TC_RSA_DERIVE_CRT_1024_WORK
);

inspection!(
    "rsa2048-validate-key",
    "rsa2048-validate-crt",
    "rsa2048-derive-crt",
    2048,
    256,
    128,
    tc_rust_rsa_inspection_values_TC_RSA_VALIDATE_2048_WORDS,
    tc_rust_rsa_inspection_values_TC_RSA_CRT_2048_WORDS,
    tc_rust_rsa_inspection_values_TC_RSA_VALIDATE_CRT_2048_WORK,
    tc_rust_rsa_inspection_values_TC_RSA_DERIVE_CRT_2048_WORK
);

inspection!(
    "rsa3072-validate-key",
    "rsa3072-validate-crt",
    "rsa3072-derive-crt",
    3072,
    384,
    192,
    tc_rust_rsa_inspection_values_TC_RSA_VALIDATE_3072_WORDS,
    tc_rust_rsa_inspection_values_TC_RSA_CRT_3072_WORDS,
    tc_rust_rsa_inspection_values_TC_RSA_VALIDATE_CRT_3072_WORK,
    tc_rust_rsa_inspection_values_TC_RSA_DERIVE_CRT_3072_WORK
);

inspection!(
    "rsa4096-validate-key",
    "rsa4096-validate-crt",
    "rsa4096-derive-crt",
    4096,
    512,
    256,
    tc_rust_rsa_inspection_values_TC_RSA_VALIDATE_4096_WORDS,
    tc_rust_rsa_inspection_values_TC_RSA_CRT_4096_WORDS,
    tc_rust_rsa_inspection_values_TC_RSA_VALIDATE_CRT_4096_WORK,
    tc_rust_rsa_inspection_values_TC_RSA_DERIVE_CRT_4096_WORK
);
