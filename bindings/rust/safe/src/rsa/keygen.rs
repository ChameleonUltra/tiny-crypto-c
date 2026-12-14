// SPDX-License-Identifier: GPL-2.0-or-later
use super::{workspace, Entropy, WorkBudget, WorkspaceWord};
use crate::{execution::with_random, status, Error};
use core::{marker::PhantomData, ptr::NonNull};
use tiny_crypto_c_sys as sys;

/// Caller-owned storage for the generated RSA key components.
pub struct KeyParts<const MODULUS: usize, const PRIME: usize> {
    modulus: [u8; MODULUS],
    exponent: [u8; 3],
    private_exponent: [u8; MODULUS],
    p: [u8; PRIME],
    q: [u8; PRIME],
}

impl<const M: usize, const P: usize> KeyParts<M, P> {
    /// Create empty component buffers for key generation.
    pub const fn new() -> Self {
        Self {
            modulus: [0; M],
            exponent: [0; 3],
            private_exponent: [0; M],
            p: [0; P],
            q: [0; P],
        }
    }

    /// Borrow the modulus and exponent in big-endian form.
    pub fn public_components(&self) -> (&[u8; M], &[u8; 3]) {
        (&self.modulus, &self.exponent)
    }

    /// Borrow the private exponent and the prime factors in big-endian form.
    pub fn private_components(&self) -> (&[u8; M], &[u8; P], &[u8; P]) {
        (&self.private_exponent, &self.p, &self.q)
    }
}

impl<const M: usize, const P: usize> Default for KeyParts<M, P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const M: usize, const P: usize> Drop for KeyParts<M, P> {
    fn drop(&mut self) {
        // SAFETY: All byte fields are owned and writable for the duration of this borrow.
        unsafe { sys::TC_secure_zero((self as *mut Self).cast(), core::mem::size_of::<Self>()) }
    }
}

/// Operation-wide ceilings on candidate selection and entropy requests.
pub struct GenerationLimits {
    /// Upper bound on candidate prime attempts.
    pub candidate_attempts: u32,
    /// Upper bound on requests to the entropy source.
    pub random_requests: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Whether the operation has finished or can be resumed with more work.
pub enum Progress {
    /// More work is needed. Resume with the same state.
    Pending,
    /// The operation finished and the result is available.
    Complete,
    /// The operation was cancelled.
    Cancelled,
}

enum Phase {
    Active,
    Complete,
    Stopped,
}

/// Owns the native generation state and exclusively borrows scratch and output.
/// Dropping it clears any retained prime candidates.
pub struct Generator<'a, const M: usize, const P: usize> {
    state: sys::TC_RSA_keygen_state,
    output: NonNull<KeyParts<M, P>>,
    phase: Phase,
    borrowed: PhantomData<(&'a mut [WorkspaceWord], &'a mut KeyParts<M, P>)>,
}

unsafe extern "C" fn cancelled<F: FnMut() -> bool>(
    context: *mut core::ffi::c_void,
) -> core::ffi::c_int {
    // SAFETY: The closure is scoped to a single synchronous step call.
    let cancel = unsafe { &mut *context.cast::<F>() };
    i32::from(cancel())
}

fn bytes<const N: usize>(field: *mut [u8; N]) -> sys::TC_buffer {
    sys::TC_buffer {
        data: field.cast(),
        capacity: N,
    }
}

impl<'a, const M: usize, const P: usize> Generator<'a, M, P> {
    pub(super) fn start(
        bits: usize,
        output: &'a mut KeyParts<M, P>,
        scratch: &'a mut [WorkspaceWord],
        limits: GenerationLimits,
    ) -> Result<Self, Error> {
        let output = NonNull::from(output);
        let ptr = output.as_ptr();
        // SAFETY: Each field has a distinct range. Native init copies the descriptors
        // and borrows the output buffers through their raw pointers.
        let fields = unsafe {
            sys::TC_RSA_keygen_output {
                modulus: bytes(&raw mut (*ptr).modulus),
                exponent: bytes(&raw mut (*ptr).exponent),
                d: bytes(&raw mut (*ptr).private_exponent),
                p: bytes(&raw mut (*ptr).p),
                q: bytes(&raw mut (*ptr).q),
            }
        };
        let workspace = workspace(scratch);
        // SAFETY: The C contract requires a zeroed initial state. It contains integers
        // and raw pointers, for which zero is valid.
        let mut state = unsafe { core::mem::zeroed() };
        // SAFETY: The state and workspace are exclusive and every output borrow survives generation.
        status(unsafe {
            sys::TC_RSA_keygen_init(
                &mut state,
                bits,
                &fields,
                sys::TC_RSA_keygen_limits {
                    candidate_attempts: limits.candidate_attempts,
                    random_requests: limits.random_requests,
                },
                &workspace,
            )
        })?;
        Ok(Self {
            state,
            output,
            phase: Phase::Active,
            borrowed: PhantomData,
        })
    }

    /// Advance generation using the supplied entropy and work budget. Read the output only after
    /// completion.
    pub fn step<R: Entropy>(
        &mut self,
        entropy: &mut R,
        budget: &mut WorkBudget,
    ) -> Result<Progress, Error> {
        self.step_until(entropy, budget, || false)
    }

    /// Advance within the supplied work budget. The cancellation callback
    /// runs between native work units and must be panic-free.
    pub fn step_until<R: Entropy, F: FnMut() -> bool>(
        &mut self,
        entropy: &mut R,
        budget: &mut WorkBudget,
        mut cancel: F,
    ) -> Result<Progress, Error> {
        if !matches!(self.phase, Phase::Active) {
            return Err(Error::Argument);
        }
        // SAFETY: Native code borrows the entropy and cancellation contexts for this call.
        let result = with_random(entropy, |random| unsafe {
            sys::TC_RSA_keygen_step(
                &mut self.state,
                random,
                Some(cancelled::<F>),
                (&mut cancel as *mut F).cast(),
                &mut budget.0,
            )
        });
        match result {
            Ok(sys::TC_result_TC_RESULT_IN_PROGRESS) => Ok(Progress::Pending),
            Ok(sys::TC_result_TC_RESULT_OK) => {
                self.phase = Phase::Complete;
                Ok(Progress::Complete)
            }
            Ok(sys::TC_result_TC_RESULT_CANCELLED) => {
                self.phase = Phase::Stopped;
                Ok(Progress::Cancelled)
            }
            result => {
                self.phase = Phase::Stopped;
                status(result?)?;
                unreachable!("native success is handled above");
            }
        }
    }

    /// Release the borrows and return the completed key.
    pub fn finish(self) -> Result<&'a KeyParts<M, P>, Error> {
        if !matches!(self.phase, Phase::Complete) {
            return Err(Error::Argument);
        }
        let output = self.output;
        drop(self);
        // SAFETY: The caller-owned output is fully initialized and C has released it.
        Ok(unsafe { output.as_ref() })
    }
}

impl<const M: usize, const P: usize> Drop for Generator<'_, M, P> {
    fn drop(&mut self) {
        // SAFETY: The workspace is still exclusively borrowed until this destructor returns.
        unsafe { sys::TC_RSA_keygen_clear(&mut self.state) }
    }
}
