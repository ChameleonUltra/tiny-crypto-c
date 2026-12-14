// SPDX-License-Identifier: GPL-2.0-or-later
use super::trust_anchor::TrustAnchor;
use tiny_crypto_c_sys as sys;

#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_cms_signer_path,
    tc_x509_store_snapshot
))]
mod array {
    use super::{sys, TrustAnchor};
    pub use crate::byte_part::BytePart as CertificateDer;
    use core::marker::PhantomData;

    /// An immutable anchor descriptor that borrows its DER and policy bytes.
    #[repr(transparent)]
    pub struct AnchorRecord<'a>(sys::TC_X509_store_anchor, PhantomData<&'a [u8]>);

    // SAFETY: Every anchor pointer borrows immutable DER or policy data for 'a.
    unsafe impl Send for AnchorRecord<'_> {}
    // SAFETY: Path searches share only read access to the anchor and its spans.
    unsafe impl Sync for AnchorRecord<'_> {}

    impl<'a> AnchorRecord<'a> {
        /// Register the given trust anchor with its default controls.
        pub fn new(anchor: TrustAnchor<'a>) -> Self {
            Self(anchor.native(), PhantomData)
        }
    }

    /// Ordered records for path discovery. Candidates are untrusted certificates.
    /// Each anchor represents a local trust decision.
    #[derive(Clone, Copy)]
    pub struct CandidateSource<'a> {
        /// Untrusted certificates available for path construction.
        pub candidates: &'a [CertificateDer<'a>],
        /// Trust anchors explicitly selected by the caller.
        pub anchors: &'a [AnchorRecord<'a>],
    }

    impl CandidateSource<'_> {
        pub(crate) fn native(&self) -> sys::TC_X509_store_array {
            sys::TC_X509_store_array {
                candidates: CertificateDer::native_parts(self.candidates),
                candidate_count: self.candidates.len(),
                anchors: self.anchors.as_ptr().cast(),
                anchor_count: self.anchors.len(),
            }
        }
    }
}

#[cfg(any(tc_cms_signer_path, tc_x509_store_snapshot))]
pub use array::CertificateDer;
#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_cms_signer_path,
    tc_x509_store_snapshot
))]
pub use array::{AnchorRecord, CandidateSource};

#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_cms_signer_path,
    all(
        tc_capability = "x509-path-discover-source",
        tc_capability = "x509-crl-resolve"
    )
))]
#[derive(Clone, Copy)]
pub(crate) enum SourceRef<'a> {
    #[cfg(any(tc_capability = "x509-path-discover", tc_cms_signer_path))]
    Array(CandidateSource<'a>),
    #[cfg(all(
        tc_capability = "x509-path-discover-source",
        tc_capability = "x509-crl-resolve"
    ))]
    Callback(&'a dyn super::path::CertificateSource, [usize; 2]),
}

#[cfg(all(
    tc_capability = "x509-path-discover-source",
    tc_capability = "x509-crl-resolve"
))]
pub(crate) type CapturedAnchor<'a> = (usize, TrustAnchor<'a>);

#[cfg(all(
    any(tc_capability = "x509-path-discover", tc_cms_signer_path),
    not(all(
        tc_capability = "x509-path-discover-source",
        tc_capability = "x509-crl-resolve"
    ))
))]
pub(crate) type CapturedAnchor<'a> = core::marker::PhantomData<&'a ()>;

#[cfg(any(
    tc_capability = "x509-path-discover",
    tc_cms_signer_path,
    all(
        tc_capability = "x509-path-discover-source",
        tc_capability = "x509-crl-resolve"
    )
))]
impl<'a> SourceRef<'a> {
    #[cfg(all(
        tc_capability = "x509-path-discover-source",
        tc_capability = "x509-crl-resolve"
    ))]
    pub(crate) fn callback(source: &'a dyn super::path::CertificateSource) -> Self {
        Self::Callback(source, [source.candidate_count(), source.anchor_count()])
    }

    #[cfg(tc_capability = "x509-trust-validate")]
    pub(crate) fn candidate_count(self) -> usize {
        match self {
            #[cfg(any(tc_capability = "x509-path-discover", tc_cms_signer_path))]
            Self::Array(source) => source.candidates.len(),
            #[cfg(all(
                tc_capability = "x509-path-discover-source",
                tc_capability = "x509-crl-resolve"
            ))]
            Self::Callback(_, counts) => counts[0],
        }
    }

    // The native descriptor borrows a stack adapter. Return only report values
    // or spans into stable input records, never the descriptor or its context.
    pub(crate) fn with_native<T>(
        self,
        _pinned: Option<CapturedAnchor<'a>>,
        invoke: impl FnOnce(&sys::TC_X509_store_source) -> Result<T, crate::Error>,
    ) -> Result<(T, Option<CapturedAnchor<'a>>), crate::Error> {
        #[cfg(any(tc_capability = "x509-path-discover", tc_cms_signer_path))]
        use crate::status;
        #[cfg(all(
            tc_capability = "x509-path-discover-source",
            tc_capability = "x509-crl-resolve"
        ))]
        use crate::Error;
        match self {
            #[cfg(any(tc_capability = "x509-path-discover", tc_cms_signer_path))]
            Self::Array(source) => {
                let array = source.native();
                let mut native = core::mem::MaybeUninit::uninit();
                #[cfg(tc_capability = "x509-path-discover")]
                let make_source = sys::TC_X509_store_array_source;
                #[cfg(not(tc_capability = "x509-path-discover"))]
                let make_source = sys::tc_x509_store_array_source;
                // SAFETY: The array descriptor stays live through the synchronous source invocation.
                status(unsafe { make_source(&array, native.as_mut_ptr()) })?;
                // SAFETY: The successful adapter call initialized the native source.
                Ok((invoke(&unsafe { native.assume_init() })?, None))
            }
            #[cfg(all(
                tc_capability = "x509-path-discover-source",
                tc_capability = "x509-crl-resolve"
            ))]
            Self::Callback(source, counts) => {
                use super::path::{source::SourceCall, SourceError};
                let current_counts = || [source.candidate_count(), source.anchor_count()];
                if counts != current_counts() {
                    return Err(Error::Invalid);
                }
                let observed = core::cell::Cell::new(None);
                let call = SourceCall::new(source, counts, Some(&observed), _pinned.as_ref());
                let result = invoke(&call.native());
                if call.anchor_changed() {
                    return Err(Error::Invalid);
                }
                if let Some(failure) = call.error() {
                    return Err(match failure {
                        SourceError::Read => Error::Io,
                        SourceError::Limit => Error::Limit,
                        SourceError::Unsupported => Error::Unsupported,
                    });
                }
                if counts != current_counts() {
                    return Err(Error::Invalid);
                }
                Ok((result?, observed.get()))
            }
        }
    }

    #[cfg(tc_capability = "x509-crl-resolve")]
    pub(crate) fn retain_anchor(
        self,
        _index: usize,
        observed: Option<CapturedAnchor<'a>>,
    ) -> Result<Option<CapturedAnchor<'a>>, crate::Error> {
        match (self, observed) {
            #[cfg(any(tc_capability = "x509-path-discover", tc_cms_signer_path))]
            (Self::Array(_), None) => Ok(None),
            #[cfg(all(
                tc_capability = "x509-path-discover-source",
                tc_capability = "x509-crl-resolve"
            ))]
            (Self::Callback(..), Some(anchor)) if anchor.0 == _index => Ok(Some(anchor)),
            _ => Err(crate::Error::NativeFailure),
        }
    }
}
