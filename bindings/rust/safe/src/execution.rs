// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_c_sys as sys;

#[cfg(tc_has_execution)]
/// Maximum remaining work that a bounded operation may consume.
pub struct WorkBudget(pub(crate) sys::TC_work_budget);

#[cfg(tc_has_execution)]
impl WorkBudget {
    /// Create a budget of `units` which successive operations can charge.
    pub const fn new(units: u32) -> Self {
        Self(sys::TC_work_budget { remaining: units })
    }

    /// Return unspent work units available for subsequent operations.
    pub const fn remaining(&self) -> u32 {
        self.0.remaining
    }
}

/// Error from a caller-provided entropy source.
#[cfg(tc_has_entropy)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyError;

#[cfg(tc_has_entropy)]
/// Source of fresh random bytes. Fill the entire requested buffer before reporting success.
pub trait Entropy {
    /// Fill the entire buffer with cryptographically secure random bytes.
    /// Keep implementations panic-free when called from native operations.
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), EntropyError>;
}

#[cfg(tc_has_transient_entropy)]
struct EntropyCall<'a, R> {
    source: &'a mut R,
    failed: bool,
}

#[cfg(tc_has_transient_entropy)]
unsafe extern "C" fn fill<R: Entropy>(
    context: *mut core::ffi::c_void,
    output: *mut u8,
    length: usize,
) -> sys::TC_status {
    // SAFETY: C borrows this callback context and one disjoint output window for the call.
    let call = unsafe { &mut *context.cast::<EntropyCall<'_, R>>() };
    // SAFETY: The callback supplies a writable window disjoint from the entropy source.
    let result = unsafe { fill_entropy(call.source, output, length) };
    call.failed |= result != sys::TC_result_TC_RESULT_OK;
    result
}

#[cfg(tc_has_entropy)]
pub(crate) unsafe fn fill_entropy(
    source: &mut impl Entropy,
    output: *mut u8,
    length: usize,
) -> sys::TC_status {
    if length == 0 {
        return sys::TC_result_TC_RESULT_OK;
    }
    // SAFETY: Initialize native scratch before exposing it as a Rust byte slice.
    unsafe { output.write_bytes(0, length) };
    // SAFETY: The entire output range is initialized and exclusively lent by C.
    let bytes = unsafe { core::slice::from_raw_parts_mut(output, length) };
    if source.fill(bytes).is_err() {
        sys::TC_result_TC_RESULT_ENTROPY
    } else {
        sys::TC_result_TC_RESULT_OK
    }
}

#[cfg(tc_has_transient_entropy)]
pub(crate) fn with_random<R: Entropy, T>(
    source: &mut R,
    invoke: impl FnOnce(sys::TC_random_source) -> T,
) -> Result<T, crate::Error> {
    let mut call = EntropyCall {
        source,
        failed: false,
    };
    let result = invoke(sys::TC_random_source {
        fill: Some(fill::<R>),
        context: (&mut call as *mut EntropyCall<'_, R>).cast(),
    });
    if call.failed {
        Err(crate::Error::Entropy)
    } else {
        Ok(result)
    }
}

#[cfg(any(
    tc_ec_generate,
    tc_ec_sign_random,
    tc_rsa_raw_private,
    tc_rsa_validate_key,
    tc_rsa_sign_v15,
    tc_rsa_sign_pss,
    tc_rsa_encrypt_oaep,
    tc_rsa_decrypt_oaep
))]
pub(crate) fn with_entropy<R: Entropy>(
    source: &mut R,
    attempts: usize,
    budget: &mut WorkBudget,
    invoke: impl FnOnce(&mut sys::TC_execution) -> sys::TC_status,
) -> Result<(), crate::Error> {
    let result = with_random(source, |random| {
        let mut execution = sys::TC_execution {
            random,
            random_attempts: attempts,
            work: sys::TC_work_budget {
                remaining: budget.remaining(),
            },
        };
        let result = invoke(&mut execution);
        budget.0 = execution.work;
        result
    })?;
    crate::status(result)
}
