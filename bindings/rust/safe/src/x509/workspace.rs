// SPDX-License-Identifier: GPL-2.0-or-later
use crate::tlv::Frames;
use core::mem::MaybeUninit;
use tiny_crypto_c_sys as sys;

/// Scratch for certificate and trust-anchor readers.
///
/// Reserve one frame per constructed level and one OID slot per extension
/// or policy in the largest list. Results borrow the DER, so scratch can be
/// reused when the read or iteration finishes.
pub struct CertificateWorkspace<const DEPTH: usize, const EXTENSIONS: usize> {
    frames: Frames<DEPTH>,
    extension_oids: [MaybeUninit<sys::TC_bytes>; EXTENSIONS],
    #[cfg(tc_x509_anchor_list)]
    anchor_descriptor: MaybeUninit<sys::TC_X509_workspace>,
}

impl<const DEPTH: usize, const EXTENSIONS: usize> CertificateWorkspace<DEPTH, EXTENSIONS> {
    /// Initialize buffers for reading certificates at the chosen capacities.
    pub const fn new() -> Self {
        Self {
            frames: Frames::new(),
            extension_oids: [const { MaybeUninit::uninit() }; EXTENSIONS],
            #[cfg(tc_x509_anchor_list)]
            anchor_descriptor: MaybeUninit::uninit(),
        }
    }

    pub(crate) fn native(&mut self) -> sys::TC_X509_workspace {
        sys::TC_X509_workspace {
            frames: self.frames.native(),
            extension_oids: self.extension_oids.as_mut_ptr().cast(),
            extension_capacity: EXTENSIONS,
        }
    }

    #[cfg(tc_x509_anchor_list)]
    pub(super) fn bind_anchor_reader(&mut self) -> &sys::TC_X509_workspace {
        // The iterator retains a pointer to this descriptor and keeps the
        // workspace exclusively borrowed until iteration ends.
        let descriptor = self.native();
        self.anchor_descriptor.write(descriptor)
    }
}

impl<const DEPTH: usize, const EXTENSIONS: usize> Default
    for CertificateWorkspace<DEPTH, EXTENSIONS>
{
    fn default() -> Self {
        Self::new()
    }
}
