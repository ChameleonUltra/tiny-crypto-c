// SPDX-License-Identifier: GPL-2.0-or-later
//! Read a card catalog into caller-owned storage.

use super::{CardError, Link, Transport};
use crate::{buffer, optional_borrowed_span, piv::catalog::Entry, Error};
use core::{marker::PhantomData, mem::MaybeUninit, ptr, slice};
use tiny_crypto_c_sys as sys;

#[cfg(tc_capability = "piv-card-crl-targets")]
mod crl_targets;
#[cfg(tc_capability = "piv-card-crl-targets")]
pub use crl_targets::{CrlTargetSlot, CrlTargetWorkspace};

/// Storage for one catalog entry. Size the array with the catalog's length.
#[repr(transparent)]
pub struct Slot(MaybeUninit<sys::TC_PIV_object>);

impl Slot {
    /// Reserve an empty slot for a record.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

impl Default for Slot {
    fn default() -> Self {
        Self::new()
    }
}

/// Access options and response space for one catalog read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Options {
    /// Allow the PIV Pairing Code container when its access rule is met.
    pub include_pairing_code: bool,
    /// Limit the space offered to one object, plus framing. Zero uses the remaining pool.
    pub max_object_bytes: usize,
}

/// How the card answered or why the reader skipped an object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Data was read and retained.
    Present,
    /// The response contained an empty object.
    Empty,
    /// The requested object was absent.
    Absent,
    /// Access to the object requires additional authorization.
    Restricted,
    /// The card denied access.
    Denied,
    /// The object exceeded the configured size bound.
    Oversized,
    /// The selection policy omitted this object.
    Skipped,
}

/// One catalog entry with its result and views of the retained response.
pub struct Object<'a> {
    /// Index entry for the current item.
    pub entry: Entry,
    /// Result of attempting to read the object.
    pub state: State,
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Value borrowed from the original encoding.
    pub value: &'a [u8],
    /// Card status word, when an exchange completed.
    pub status: Option<u16>,
    /// Whether secure messaging protected this exchange.
    pub secured: bool,
}

/// Objects and access decisions from one catalog read.
///
/// Dropping the inventory wipes its retained responses and slot array.
/// The pool may contain PIN-gated objects or secrets.
pub struct Inventory<'a> {
    pub(super) native: sys::TC_PIV_inventory,
    storage: PhantomData<(&'a mut [Slot], &'a mut [u8])>,
}

impl Inventory<'_> {
    /// Return the number of stored entries.
    pub fn len(&self) -> usize {
        self.native.count
    }

    /// Return whether the collection contains no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return the byte count occupied by the inventory.
    pub fn retained_bytes(&self) -> usize {
        self.native.pool_used
    }

    /// Return an object by its position in the catalog.
    pub fn get(&self, index: usize) -> Result<Option<Object<'_>>, Error> {
        if index >= self.len() {
            return Ok(None);
        }
        // SAFETY: A successful read initializes exactly count slots.
        self.object(unsafe { &*self.native.objects.add(index) })
            .map(Some)
    }

    /// Look up an object by container ID.
    pub fn find(&self, container_id: u16) -> Result<Option<Object<'_>>, Error> {
        // SAFETY: The native lookup returns a retained descriptor or null.
        unsafe { sys::TC_PIV_inventory_find(&self.native, container_id).as_ref() }
            .map(|object| self.object(object))
            .transpose()
    }

    /// Visit the captured objects in catalog order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Result<Object<'_>, Error>> + '_ {
        (0..self.len()).map(|index| self.get(index)?.ok_or(Error::NativeFailure))
    }

    fn object(&self, raw: &sys::TC_PIV_object) -> Result<Object<'_>, Error> {
        // SAFETY: The native descriptor points to a static catalog entry.
        let entry = unsafe { raw.info.as_ref() }
            .and_then(Entry::from_native)
            .ok_or(Error::NativeFailure)?;
        let state = match sys::TC_PIV_object_state::from(raw.state) {
            sys::TC_PIV_object_state_TC_PIV_OBJECT_PRESENT => State::Present,
            sys::TC_PIV_object_state_TC_PIV_OBJECT_EMPTY => State::Empty,
            sys::TC_PIV_object_state_TC_PIV_OBJECT_ABSENT => State::Absent,
            sys::TC_PIV_object_state_TC_PIV_OBJECT_RESTRICTED => State::Restricted,
            sys::TC_PIV_object_state_TC_PIV_OBJECT_DENIED => State::Denied,
            sys::TC_PIV_object_state_TC_PIV_OBJECT_OVERSIZED => State::Oversized,
            sys::TC_PIV_object_state_TC_PIV_OBJECT_SKIPPED => State::Skipped,
            _ => return Err(Error::NativeFailure),
        };
        let pool = self.pool();
        Ok(Object {
            entry,
            state,
            encoded: object_bytes(pool, &raw.encoded)?,
            value: object_bytes(pool, &raw.value)?,
            status: (raw.status != 0).then_some(raw.status),
            secured: raw.secured != 0,
        })
    }

    fn pool(&self) -> &[u8] {
        if self.native.pool_used == 0 {
            &[]
        } else {
            // SAFETY: The result borrows only the retained prefix of the response pool.
            unsafe { slice::from_raw_parts(self.native.pool, self.native.pool_used) }
        }
    }
}

fn object_bytes<'a>(pool: &'a [u8], bytes: &sys::TC_bytes) -> Result<&'a [u8], Error> {
    optional_borrowed_span(
        pool,
        sys::TC_bytes {
            data: bytes.data,
            length: bytes.length,
        },
    )
    .map(Option::unwrap_or_default)
}

impl Drop for Inventory<'_> {
    fn drop(&mut self) {
        // SAFETY: All object views borrow this inventory and have ended before drop.
        unsafe { sys::TC_PIV_inventory_clear(&mut self.native) };
    }
}

impl<T: Transport> Link<'_, T> {
    /// Read the selected application's catalog using the link's access state.
    ///
    /// Provide one slot per catalog entry and space for a full response.
    /// The read charges one work unit per entry and per retained pool byte.
    /// An aborted read wipes the partial inventory.
    ///
    /// ```compile_fail,E0506
    /// use tiny_crypto_rust::piv::{inventory::{Options, Slot}, Link, Transport};
    /// fn overwrite<T: Transport>(link: &mut Link<'_, T>) {
    ///     let mut slots = [const { Slot::new() }; 36];
    ///     let mut pool = [0; 512];
    ///     let inventory = link.read_inventory(Options::default(), &mut slots, &mut pool, &mut 200).unwrap();
    ///     pool[0] = 1;
    ///     let _ = inventory.get(0);
    /// }
    /// ```
    pub fn read_inventory<'a>(
        &mut self,
        options: Options,
        slots: &'a mut [Slot],
        pool: &'a mut [u8],
        work: &mut usize,
    ) -> Result<Inventory<'a>, CardError> {
        let plan = sys::TC_PIV_inventory_plan {
            flags: if options.include_pairing_code {
                sys::TC_PIV_INVENTORY_PAIRING_CODE
            } else {
                0
            },
            max_object_bytes: options.max_object_bytes,
        };
        let mut native = sys::TC_PIV_inventory {
            objects: slots.as_mut_ptr().cast(),
            capacity: slots.len(),
            count: 0,
            pool: ptr::null_mut(),
            pool_used: 0,
            link: sys::TC_PIV_link_info {
                interface: sys::TC_PIV_interface_TC_PIV_CONTACT,
                application: sys::TC_PIV_application_id_TC_PIV_APPLICATION_NONE,
                profile: sys::TC_PIV_card_profile_TC_PIV_CARD,
                secured: 0,
                sm_lost: 0,
                vci: 0,
                pin_verified: 0,
                sm_suite: 0,
            },
        };
        let mut state = MaybeUninit::uninit();
        let state = state.as_mut_ptr();
        // SAFETY: The plan, pool, work and output remain live throughout the inventory loop.
        let result = unsafe {
            sys::tc_piv_inventory_init(
                self.workspace.0.as_mut_ptr(),
                &plan,
                buffer(pool),
                work,
                &mut native,
                state,
            )
        };
        self.check(result)?;
        while self.drive_optional(
            // SAFETY: The initialized state retains its buffers and the driver owns transmission storage.
            |link, exchange, send| unsafe {
                let mut sends = 0;
                let result = sys::tc_piv_inventory_begin(link, state, exchange, send, &mut sends);
                (result, sends != 0)
            },
            // SAFETY: The same state consumes the completed exchange before its buffers are reused.
            |link, outcome| unsafe {
                let (result, answer) = super::raw_answer(&outcome);
                sys::tc_piv_inventory_finish(link, state, result, answer)
            },
        )? {}
        Ok(Inventory {
            native,
            storage: PhantomData,
        })
    }
}
