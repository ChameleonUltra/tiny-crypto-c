// SPDX-License-Identifier: GPL-2.0-or-later
//! Borrow the data-group map and CMS value from a PIV or TWIC Security Object.

use super::{read_status, span_descriptor, ContainerEncoding};
use crate::{borrowed_span, span, Error};
use core::{iter::FusedIterator, mem::MaybeUninit};
use tiny_crypto_c_sys as ffi;

/// One container and its corresponding LDS data group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MappingEntry {
    /// LDS data group number, in the range 1 through 16.
    pub group: u8,
    /// The two-byte card container identifier.
    pub container_id: u16,
}

/// The validated mapping field of a Security Object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataGroupMap<'a> {
    encoded: &'a [u8],
    groups: u16,
}

impl<'a> DataGroupMap<'a> {
    /// The original encoded `BA` value.
    pub const fn encoded(&self) -> &'a [u8] {
        self.encoded
    }

    /// The mask of present groups. Bit zero represents group 1.
    pub const fn group_mask(&self) -> u16 {
        self.groups
    }

    /// Visit entries in card order until the native reader reaches the end.
    /// A read error is yielded once and terminates iteration.
    /// Use `group_mask().count_ones()` for the validated group count.
    pub fn entries(&self) -> impl FusedIterator<Item = Result<MappingEntry, Error>> + 'a {
        let encoded = self.encoded;
        let mut next = Some(0);
        core::iter::from_fn(move || {
            // Only a successful read schedules another record.
            let index = next.take()?;
            let mut entry = MaybeUninit::uninit();
            // SAFETY: encoded remains borrowed and entry is separate writable storage.
            let result = unsafe {
                ffi::tc_piv_security_mapping_at(span(encoded), index, entry.as_mut_ptr())
            };
            if result == ffi::TC_result_TC_RESULT_END {
                return None;
            }
            Some(read_status(result).map(|()| {
                // SAFETY: the native reader initializes entry on success.
                let entry = unsafe { entry.assume_init() };
                next = Some(index + 1);
                MappingEntry {
                    group: entry.group,
                    container_id: entry.container,
                }
            }))
        })
        .fuse()
    }

    /// Find the data group mapped to a container identifier.
    pub fn group_for(&self, container_id: u16) -> Option<u8> {
        let object = ffi::TC_PIV_security_object {
            mapping: span(self.encoded),
            cms: span(&[]),
            groups: self.groups,
        };
        let mut group = 0;
        // The native parser validated the map. The backing bytes remain immutable.
        #[cfg(tc_capability = "piv-credential-validation")]
        let find = ffi::TC_PIV_security_group_find;
        // The standalone reader exports only the shared internal lookup.
        #[cfg(not(tc_capability = "piv-credential-validation"))]
        let find = ffi::tc_piv_security_group_find;
        // SAFETY: The object borrows its original encoding and group is a separate output.
        let result = unsafe { find(&object, container_id, &mut group) };
        (result == ffi::TC_result_TC_RESULT_OK).then_some(group as u8)
    }
}

/// The structurally valid fields of a Security Object.
///
/// Authenticate the CMS and reconcile its LDS group numbers before using the
/// map to check a card object's digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityObject<'a> {
    /// Mapping from card object identifiers to signed data groups.
    pub mapping: DataGroupMap<'a>,
    /// The encoded CMS value of the `BB` field.
    pub cms: &'a [u8],
}

impl ContainerEncoding {
    pub(in crate::piv) const fn security_encoding(self) -> ffi::TC_PIV_security_encoding {
        match self {
            ContainerEncoding::Contents => ffi::TC_PIV_security_encoding_TC_PIV_SECURITY_CONTENTS,
            ContainerEncoding::Container => ffi::TC_PIV_security_encoding_TC_PIV_SECURITY_CONTAINER,
        }
    }
}

impl<'a> SecurityObject<'a> {
    /// Check the tag sequence and map entries and borrow the original values.
    ///
    /// ```no_run
    /// use tiny_crypto_rust::{
    ///     piv::objects::{security::SecurityObject, ContainerEncoding},
    ///     Error,
    /// };
    ///
    /// fn inspect_group(response: &[u8], container_id: u16) -> Result<Option<u8>, Error> {
    ///     let object = SecurityObject::read(response, ContainerEncoding::Container)?;
    ///     Ok(object.mapping.group_for(container_id))
    /// }
    /// ```
    pub fn read(input: &'a [u8], encoding: ContainerEncoding) -> Result<Self, Error> {
        let encoding = encoding.security_encoding();
        let mut raw = MaybeUninit::uninit();
        // SAFETY: input borrows live bytes and raw is a separate writable value.
        read_status(unsafe { ffi::TC_PIV_security_read(span(input), encoding, raw.as_mut_ptr()) })?;
        // SAFETY: the reader initializes raw on success.
        Self::from_native(input, unsafe { raw.assume_init_ref() })
    }

    pub(in crate::piv) fn from_native(
        input: &'a [u8],
        raw: &ffi::TC_PIV_security_object,
    ) -> Result<Self, Error> {
        Ok(Self {
            mapping: DataGroupMap {
                encoded: borrowed_span(input, span_descriptor(&raw.mapping))?,
                groups: raw.groups,
            },
            cms: borrowed_span(input, span_descriptor(&raw.cms))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_end_terminates_even_with_a_stale_group_mask() {
        // Supply a stale count directly so a count-bounded iterator would overrun.
        let map = DataGroupMap {
            encoded: &[1, 0xdb, 0],
            groups: 0b11,
        };
        let mut entries = map.entries();
        assert_eq!(entries.next().unwrap().unwrap().group, 1);
        assert_eq!(entries.next(), None);
        assert_eq!(entries.next(), None);
    }

    #[test]
    fn mapping_error_is_reported_once_and_stops_iteration() {
        // The public reader rejects invalid maps. Exercise the iterator directly
        // with an invalid second group followed by another valid entry.
        let map = DataGroupMap {
            encoded: &[1, 0xdb, 0, 0, 0x30, 1, 3, 0x60, 0x30],
            groups: 0b111,
        };
        let mut entries = map.entries();
        assert_eq!(
            entries.next(),
            Some(Ok(MappingEntry {
                group: 1,
                container_id: 0xdb00
            }))
        );
        assert_eq!(entries.next(), Some(Err(Error::Invalid)));
        assert_eq!(entries.next(), None);
        assert_eq!(entries.next(), None);
    }
}
