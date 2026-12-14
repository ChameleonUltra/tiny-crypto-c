// SPDX-License-Identifier: GPL-2.0-or-later

/// Supply the platform multiplier for the `hardware` GHASH build.
///
/// Invoke once in the final application or its platform crate. Pass a safe
/// function of type `fn(&[u8; 16], &[u8; 16]) -> [u8; 16]`. The inputs are
/// the accumulator block and the hash subkey, in the byte and bit order of
/// NIST SP 800-38D section 6.3.
///
/// Prepare the accelerator before any AES-GCM operation. The function must
/// return the complete product synchronously and keep no copy of the inputs.
/// Keep processing time and memory access patterns independent of the inputs.
/// Serialize access to shared hardware when callers can overlap. The native
/// hook has no error return, so the provider must complete without panicking.
#[macro_export]
macro_rules! define_ghash_provider {
    ($multiply:path $(,)?) => {
        const _: () = {
            type Block = [u8; 16];
            const MULTIPLY: fn(&Block, &Block) -> Block = $multiply;

            #[unsafe(export_name = "TC_AES_GCM_hardware_multiply")]
            unsafe extern "C" fn multiply(result: *mut u8, left: *const u8, right: *const u8) {
                // SAFETY: C provides three distinct 16-byte arrays for this synchronous call.
                let (left, right) = unsafe { (&*left.cast::<Block>(), &*right.cast::<Block>()) };
                let product = MULTIPLY(left, right);
                // SAFETY: Write the complete array without borrowing the output before initialization.
                unsafe { result.cast::<Block>().write(product) };
            }
        };
    };
}
