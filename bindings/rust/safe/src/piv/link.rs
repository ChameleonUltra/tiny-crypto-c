// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(tc_capability = "piv-card-check")]
pub mod card_check;
#[cfg(any(
    tc_capability = "piv-federal-authenticate",
    tc_capability = "twic-nexgen-authenticate-live",
    tc_capability = "twic-legacy-authenticate-live"
))]
mod credential_objects;
#[cfg(tc_capability = "piv-federal-authenticate")]
pub mod federal_authentication;
#[cfg(tc_piv_inventory)]
pub mod inventory;
#[cfg(tc_piv_key_proof)]
pub mod key_proof;
#[cfg(tc_capability = "twic-legacy-authenticate-live")]
pub mod legacy_authentication;
#[cfg(tc_capability = "twic-nexgen-authenticate")]
pub mod nexgen_authentication;
#[cfg(tc_piv_sm_link)]
/// Establish and manage secure messaging on an existing card link.
pub mod secure;
#[cfg(any(
    tc_capability = "twic-nexgen-authenticate",
    tc_capability = "twic-legacy-authenticate-live"
))]
mod twic_authentication;
#[cfg(any(tc_capability = "piv-select", tc_capability = "twic-select"))]
use super::Application;
use super::CardLimits;
#[cfg(tc_capability = "piv-link-state")]
use super::CardProfile;
#[cfg(tc_piv_verify)]
use super::PinReference;
#[cfg(any(tc_capability = "twic-select", tc_capability = "twic-get-data"))]
use super::TwicCompatibility;
#[cfg(tc_piv_data)]
use crate::borrowed_span;
use crate::card_transport::native_transport;
pub use crate::card_transport::{
    LengthFormat, Transport, TransportError, SHORT_COMMAND_SCRATCH_BYTES,
};
#[cfg(any(tc_piv_data, tc_piv_verify))]
use crate::span;
use crate::{buffer, status, Error};
#[cfg(tc_capability = "piv-link-state")]
use core::num::NonZeroU16;
use core::{
    marker::PhantomData,
    mem::MaybeUninit,
    num::{NonZeroU32, NonZeroUsize},
};
use tiny_crypto_c_sys as sys;

#[cfg(any(
    tc_capability = "piv-federal-authenticate",
    tc_capability = "twic-nexgen-authenticate",
    tc_capability = "twic-legacy-authenticate-live"
))]
trait TrustCheck {
    type Error;

    fn rejected(self, rejection: crate::x509::trust::Rejection) -> Self::Error;
}

#[cfg(any(
    tc_capability = "piv-federal-authenticate",
    tc_capability = "twic-nexgen-authenticate",
    tc_capability = "twic-legacy-authenticate-live"
))]
fn accepted<T, Check: TrustCheck>(
    outcome: crate::x509::trust::OutcomeFor<T>,
    check: Check,
) -> Result<T, Check::Error> {
    outcome.into_result().map_err(|error| check.rejected(error))
}

/// Scratch bytes for an extended-length link with the configured capabilities.
pub const EXTENDED_COMMAND_SCRATCH_BYTES: usize =
    sys::tc_rust_piv_sizes_TC_RUST_PIV_EXTENDED_SCRATCH as usize;

/// Card interface, used to enforce contactless access rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interface {
    /// Commands use the physical contact interface.
    Contact,
    /// Commands use the contactless interface.
    Contactless,
}

impl Interface {
    fn native(self) -> sys::TC_PIV_interface {
        match self {
            Self::Contact => sys::TC_PIV_interface_TC_PIV_CONTACT,
            Self::Contactless => sys::TC_PIV_interface_TC_PIV_CONTACTLESS,
        }
    }
}

/// Interface, APDU limits and exchange budget for one card link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkOptions {
    /// Physical interface used for this connection.
    pub interface: Interface,
    /// Length encoding for command APDUs.
    pub format: LengthFormat,
    /// Total transmissions, including GET RESPONSE and retry queries.
    pub exchanges: NonZeroUsize,
    /// Resource bounds for exchanges on this link.
    pub limits: CardLimits,
    /// Requested response data bytes. The default is 256.
    pub response_bytes: Option<NonZeroU32>,
}

impl LinkOptions {
    /// Use the default response length and no card-specific limits.
    pub fn new(interface: Interface, format: LengthFormat, exchanges: NonZeroUsize) -> Self {
        Self {
            interface,
            format,
            exchanges,
            limits: CardLimits::default(),
            response_bytes: None,
        }
    }
}

/// Failures that can occur while communicating with a card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CardError {
    /// The card answered with this status word.
    Status(u16),
    /// Link state, access rules or the retry floor prevent the operation.
    Refused,
    /// The transport failed or the link stopped. Delivery may be uncertain.
    Transport,
    /// Invalid data, configuration, or a resource limit.
    Library(Error),
}

impl From<Error> for CardError {
    fn from(error: Error) -> Self {
        Self::Library(error)
    }
}

impl core::fmt::Display for CardError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Status(word) => write!(f, "card status {word:04X}"),
            Self::Refused => f.write_str("card operation refused"),
            Self::Transport => f.write_str("card transport failed or link stopped"),
            Self::Library(error) => error.fmt(f),
        }
    }
}

impl core::error::Error for CardError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Library(error) => Some(error),
            _ => None,
        }
    }
}

/// Caller-owned storage for one initialized link.
pub struct LinkWorkspace(MaybeUninit<sys::TC_PIV_link>);

impl LinkWorkspace {
    /// Initialize reusable APDU exchange storage.
    pub const fn new() -> Self {
        Self(MaybeUninit::uninit())
    }
}

impl Default for LinkWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

/// A card link that borrows its workspace, transport and command scratch.
/// Dropping the link clears its state and wipes the command scratch.
pub struct Link<'a, T: Transport> {
    workspace: &'a mut LinkWorkspace,
    #[cfg(any(tc_piv_select, tc_piv_key_proof, tc_piv_sm_link, tc_piv_inventory))]
    transport: *mut T,
    borrowed: PhantomData<(&'a mut T, &'a mut [u8])>,
}

#[cfg(any(tc_piv_select, tc_piv_key_proof, tc_piv_sm_link, tc_piv_inventory))]
type ExchangeOutcome = Result<sys::TC_APDU_response, sys::TC_APDU_result>;

#[cfg(any(tc_piv_select, tc_piv_key_proof, tc_piv_sm_link, tc_piv_inventory))]
struct PendingExchange<F: FnOnce(ExchangeOutcome) -> sys::TC_PIV_result>(Option<F>);

#[cfg(any(tc_piv_select, tc_piv_key_proof, tc_piv_sm_link, tc_piv_inventory))]
impl<F: FnOnce(ExchangeOutcome) -> sys::TC_PIV_result> Drop for PendingExchange<F> {
    fn drop(&mut self) {
        if let Some(finish) = self.0.take() {
            finish(Err(sys::TC_result_TC_RESULT_ERROR));
        }
    }
}

#[cfg(any(tc_piv_select, tc_piv_key_proof, tc_piv_sm_link, tc_piv_inventory))]
fn raw_answer(outcome: &ExchangeOutcome) -> (sys::TC_APDU_result, *const sys::TC_APDU_response) {
    match outcome {
        Ok(answer) => (sys::TC_result_TC_RESULT_OK, core::ptr::from_ref(answer)),
        Err(result) => (*result, core::ptr::null()),
    }
}

#[cfg(tc_capability = "piv-pin-verify")]
struct PaddedPin([u8; sys::TC_PIV_VERIFY_PIN_BYTES as usize]);

#[cfg(tc_capability = "piv-pin-verify")]
impl Drop for PaddedPin {
    fn drop(&mut self) {
        // SAFETY: The owner grants exclusive access to exactly the padded array.
        unsafe { sys::TC_secure_zero(self.0.as_mut_ptr().cast(), self.0.len()) }
    }
}

#[cfg(any(
    tc_capability = "piv-select",
    tc_capability = "piv-get-data",
    tc_piv_verify
))]
const PIV_APPLICATION: sys::TC_PIV_application_id =
    sys::TC_PIV_application_id_TC_PIV_APPLICATION_PIV;
#[cfg(any(tc_capability = "twic-select", tc_capability = "twic-get-data"))]
const TWIC_APPLICATION: sys::TC_PIV_application_id =
    sys::TC_PIV_application_id_TC_PIV_APPLICATION_TWIC;

impl<'a, T: Transport> Link<'a, T> {
    /// Open a link with no application selected.
    ///
    /// A short link needs [SHORT_COMMAND_SCRATCH_BYTES]. An extended link
    /// needs [EXTENDED_COMMAND_SCRATCH_BYTES] or its configured command limit
    /// if smaller.
    pub fn new(
        workspace: &'a mut LinkWorkspace,
        transport: &'a mut T,
        scratch: &'a mut [u8],
        options: LinkOptions,
    ) -> Result<Self, Error> {
        let raw = sys::TC_PIV_link_options {
            channel: sys::TC_APDU_channel_options {
                format: options.format.native(),
                flags: 0,
                exchanges: options.exchanges.get(),
                max_command_bytes: options.limits.command_bytes.map_or(0, NonZeroUsize::get),
                max_response_bytes: options.limits.response_bytes.map_or(0, NonZeroUsize::get),
            },
            interface: options.interface.native(),
            response_ne: options.response_bytes.map_or(0, NonZeroU32::get),
        };
        let native = native_transport(transport);
        #[cfg(any(tc_piv_select, tc_piv_key_proof, tc_piv_sm_link, tc_piv_inventory))]
        let transport = native.context.cast();
        // SAFETY: The link retains the exclusively borrowed transport and scratch until drop.
        status(unsafe {
            sys::TC_PIV_link_init(workspace.0.as_mut_ptr(), native, &raw, buffer(scratch))
        })?;
        Ok(Self {
            workspace,
            #[cfg(any(tc_piv_select, tc_piv_key_proof, tc_piv_sm_link, tc_piv_inventory))]
            transport,
            borrowed: PhantomData,
        })
    }

    #[cfg(any(tc_piv_select, tc_piv_sm_link, tc_piv_key_proof, tc_piv_inventory))]
    fn check(&self, result: sys::TC_PIV_result) -> Result<(), CardError> {
        match result {
            // SAFETY: The link stays initialized while its card status is read.
            sys::TC_result_TC_RESULT_CARD_STATUS => Err(CardError::Status(unsafe {
                sys::tc_piv_link_status(self.workspace.0.as_ptr())
            })),
            sys::TC_result_TC_RESULT_REFUSED => Err(CardError::Refused),
            sys::TC_result_TC_RESULT_ERROR => Err(CardError::Transport),
            other => status(other).map_err(CardError::from),
        }
    }

    #[cfg(any(
        tc_piv_data,
        tc_capability = "piv-link-state",
        tc_piv_vci,
        all(tc_piv_sm_link, tc_capability = "piv-inventory"),
        all(tc_piv_sm_link, tc_piv_key_proof),
        all(tc_piv_sm_link, tc_piv_verify)
    ))]
    fn state(&self) -> sys::TC_PIV_link_info {
        let mut info = MaybeUninit::uninit();
        // SAFETY: The live link getter fills the entire local info record.
        unsafe {
            sys::tc_piv_link_info_get(self.workspace.0.as_ptr(), info.as_mut_ptr());
            info.assume_init()
        }
    }

    #[cfg(tc_capability = "piv-link-state")]
    /// Status of the last completed command when available.
    pub fn last_status(&self) -> Option<NonZeroU16> {
        // SAFETY: The shared workspace holds the initialized link until drop.
        NonZeroU16::new(unsafe { sys::TC_PIV_link_status(self.workspace.0.as_ptr()) })
    }

    #[cfg(tc_capability = "piv-link-state")]
    /// Read the access state maintained by the link.
    pub fn info(&self) -> Result<LinkInfo, Error> {
        let state = self.state();
        Ok(LinkInfo {
            interface: match state.interface {
                sys::TC_PIV_interface_TC_PIV_CONTACT => Interface::Contact,
                sys::TC_PIV_interface_TC_PIV_CONTACTLESS => Interface::Contactless,
                _ => return Err(Error::NativeFailure),
            },
            selected: match state.application {
                sys::TC_PIV_application_id_TC_PIV_APPLICATION_NONE => None,
                _ => Some(CardProfile::from_native(state.profile)?),
            },
            pin_verified: state.pin_verified != 0,
            secure_messaging: state.secured != 0,
            secure_messaging_lost: state.sm_lost != 0,
            virtual_contact: state.vci != 0,
            advertised_suite: (state.sm_suite != 0).then_some(state.sm_suite),
        })
    }

    #[cfg(any(tc_piv_select, tc_piv_key_proof, tc_piv_sm_link))]
    fn drive(
        &mut self,
        begin: impl FnOnce(
            *mut sys::TC_PIV_link,
            &mut sys::TC_APDU_exchange,
            *mut sys::TC_APDU_transmission,
        ) -> sys::TC_PIV_result,
        finish: impl FnOnce(*mut sys::TC_PIV_link, ExchangeOutcome) -> sys::TC_PIV_result,
    ) -> Result<(), CardError> {
        self.drive_optional(
            |link, exchange, send| (begin(link, exchange, send), true),
            finish,
        )
        .map(|_| ())
    }

    #[cfg(any(tc_piv_select, tc_piv_key_proof, tc_piv_sm_link, tc_piv_inventory))]
    fn drive_optional(
        &mut self,
        begin: impl FnOnce(
            *mut sys::TC_PIV_link,
            &mut sys::TC_APDU_exchange,
            *mut sys::TC_APDU_transmission,
        ) -> (sys::TC_PIV_result, bool),
        finish: impl FnOnce(*mut sys::TC_PIV_link, ExchangeOutcome) -> sys::TC_PIV_result,
    ) -> Result<bool, CardError> {
        let link = self.workspace.0.as_mut_ptr();
        // Unwind drops the APDU exchange before publishing the operation failure.
        let mut pending = PendingExchange(None);
        let mut exchange = crate::card_transport::Exchange::new();
        let mut send = MaybeUninit::uninit();
        let (result, sends) = begin(link, exchange.native(), send.as_mut_ptr());
        self.check(result)?;
        if !sends {
            return Ok(false);
        }
        pending.0 = Some(|result| finish(link, result));
        // SAFETY: The native driver is paused and the link still exclusively borrows transport.
        let result = unsafe { exchange.run(&mut *self.transport, send.assume_init()) };
        drop(exchange);
        self.check(pending.0.take().unwrap()(result))?;
        Ok(true)
    }

    #[cfg(tc_piv_select)]
    fn select(
        &mut self,
        application: sys::TC_PIV_application_id,
        flags: core::ffi::c_uint,
        response: &mut [u8],
    ) -> Result<sys::TC_PIV_application, CardError> {
        let mut properties = MaybeUninit::uninit();
        let properties_ptr = properties.as_mut_ptr();
        let (data, capacity) = (response.as_mut_ptr(), response.len());
        self.drive(
            // SAFETY: The response and properties remain exclusively borrowed through drive.
            |link, exchange, send| unsafe {
                sys::tc_piv_select_begin(
                    link,
                    application,
                    flags,
                    sys::TC_buffer { data, capacity },
                    properties_ptr,
                    exchange,
                    send,
                )
            },
            // SAFETY: The exchange has released its write access to the SELECT response.
            |link, outcome| unsafe {
                let (result, answer) = raw_answer(&outcome);
                sys::tc_piv_select_finish(
                    link,
                    application,
                    flags,
                    sys::TC_buffer { data, capacity },
                    properties_ptr,
                    result,
                    answer,
                )
            },
        )?;
        // SAFETY: Successful SELECT completion initializes the properties record.
        Ok(unsafe { properties.assume_init() })
    }

    /// Select the PIV application and read its properties.
    #[cfg(tc_capability = "piv-select")]
    pub fn select_piv<'r>(&mut self, response: &'r mut [u8]) -> Result<Application<'r>, CardError> {
        let application = self.select(PIV_APPLICATION, 0, response)?;
        Ok(Application::from_native(response, application)?)
    }

    /// Select the TWIC application and read its properties.
    #[cfg(tc_capability = "twic-select")]
    pub fn select_twic<'r>(
        &mut self,
        compatibility: TwicCompatibility,
        response: &'r mut [u8],
    ) -> Result<Application<'r>, CardError> {
        let application = self.select(TWIC_APPLICATION, compatibility.native(), response)?;
        Ok(Application::from_native(response, application)?)
    }

    /// Select PIV before issuing the enabled data or verification commands.
    #[cfg(all(
        not(tc_capability = "piv-select"),
        any(tc_capability = "piv-get-data", tc_piv_verify)
    ))]
    pub fn prepare_piv(&mut self, response: &mut [u8]) -> Result<(), CardError> {
        self.select(PIV_APPLICATION, 0, response).map(|_| ())
    }

    /// Select TWIC before issuing the enabled data commands.
    #[cfg(all(not(tc_capability = "twic-select"), tc_capability = "twic-get-data"))]
    pub fn prepare_twic(
        &mut self,
        compatibility: TwicCompatibility,
        response: &mut [u8],
    ) -> Result<(), CardError> {
        self.select(TWIC_APPLICATION, compatibility.native(), response)
            .map(|_| ())
    }

    #[cfg(tc_piv_data)]
    fn get_data<'r>(
        &mut self,
        application: sys::TC_PIV_application_id,
        encoded_tag: &[u8],
        response: &'r mut [u8],
    ) -> Result<DataObject<'r>, CardError> {
        if self.state().application != application {
            return Err(CardError::Refused);
        }
        let mut object = MaybeUninit::uninit();
        let mut wire = MaybeUninit::uninit();
        let mut command_data = [0u8; sys::TC_PIV_GET_DATA_COMMAND_BYTES as usize];
        let (object_ptr, wire_ptr) = (object.as_mut_ptr(), wire.as_mut_ptr());
        let (data, capacity) = (response.as_mut_ptr(), response.len());
        self.drive(
            // SAFETY: The wire descriptor and command bytes stay live throughout the exchange.
            |link, exchange, send| unsafe {
                sys::tc_piv_get_data_begin(
                    link,
                    span(encoded_tag),
                    sys::TC_buffer { data, capacity },
                    object_ptr,
                    wire_ptr,
                    buffer(&mut command_data),
                    exchange,
                    send,
                )
            },
            // SAFETY: Completion reuses the same output pointers after the exchange stops.
            |link, outcome| unsafe {
                let (result, answer) = raw_answer(&outcome);
                sys::tc_piv_get_data_finish(
                    link,
                    span(encoded_tag),
                    sys::TC_buffer { data, capacity },
                    object_ptr,
                    wire_ptr,
                    result,
                    answer,
                )
            },
        )?;
        // SAFETY: Successful GET DATA completion writes the object descriptor.
        let raw = unsafe { object.assume_init() };
        let form = match sys::TC_PIV_object_form::from(raw.form) {
            sys::TC_PIV_object_form_TC_PIV_FORM_CONTAINER => ObjectForm::Container,
            sys::TC_PIV_object_form_TC_PIV_FORM_TEMPLATE => ObjectForm::Template,
            sys::TC_PIV_object_form_TC_PIV_FORM_NONE => ObjectForm::NoData,
            _ => return Err(Error::NativeFailure.into()),
        };
        let (encoded, value) = if form == ObjectForm::NoData {
            (&[][..], &[][..])
        } else {
            (
                borrowed_span(response, raw.encoded)?,
                borrowed_span(response, raw.value)?,
            )
        };
        Ok(DataObject {
            form,
            encoded,
            value,
            status_word: raw.status,
        })
    }

    /// Read one object from the selected PIV application.
    #[cfg(tc_capability = "piv-get-data")]
    pub fn get_piv_data<'r>(
        &mut self,
        encoded_tag: &[u8],
        response: &'r mut [u8],
    ) -> Result<DataObject<'r>, CardError> {
        self.get_data(PIV_APPLICATION, encoded_tag, response)
    }

    /// Read one object from the selected TWIC application.
    #[cfg(tc_capability = "twic-get-data")]
    pub fn get_twic_data<'r>(
        &mut self,
        encoded_tag: &[u8],
        response: &'r mut [u8],
    ) -> Result<DataObject<'r>, CardError> {
        self.get_data(TWIC_APPLICATION, encoded_tag, response)
    }

    #[cfg(tc_piv_verify)]
    fn verify_command(
        &mut self,
        reference: u8,
        data: &[u8],
        answer: &mut MaybeUninit<sys::TC_PIV_reference_status>,
    ) -> Result<(), CardError> {
        let mut wire = MaybeUninit::uninit();
        let wire_ptr = wire.as_mut_ptr();
        let answer_ptr = answer.as_mut_ptr();
        let mut output = [0u8; sys::TC_PIV_VERIFY_ANSWER_BYTES as usize];
        let (response, capacity) = (output.as_mut_ptr(), output.len());
        self.drive(
            // SAFETY: The answer, wire descriptor and response have distinct live storage.
            |link, exchange, send| unsafe {
                sys::tc_piv_verify_begin(
                    link,
                    reference,
                    span(data),
                    sys::TC_buffer {
                        data: response,
                        capacity,
                    },
                    answer_ptr,
                    wire_ptr,
                    exchange,
                    send,
                )
            },
            // SAFETY: The completed exchange lends its response back to the original command.
            |link, outcome| unsafe {
                let (result, received) = raw_answer(&outcome);
                sys::tc_piv_verify_finish(
                    link,
                    reference,
                    sys::TC_buffer {
                        data: response,
                        capacity,
                    },
                    answer_ptr,
                    wire_ptr,
                    result,
                    received,
                    (!data.is_empty()).into(),
                )
            },
        )
    }

    /// Query verification state without supplying a PIN or pairing code.
    #[cfg(tc_capability = "piv-verify-status")]
    pub fn verify_status(&mut self, reference: Reference) -> Result<Verification, CardError> {
        let mut answer = MaybeUninit::uninit();
        self.verify_command(reference.native(), &[], &mut answer)?;
        // SAFETY: A successful query fills the reference status.
        Ok(Verification::from_native(unsafe { answer.assume_init() }))
    }

    /// Query the card, then submit 6–8 ASCII digits at most once.
    ///
    /// Submission requires a known retry count at or above
    /// `minimum_retries` (2–15). An already verified reference needs no PIN
    /// submission. A transport failure can leave delivery uncertain.
    #[cfg(tc_capability = "piv-pin-verify")]
    pub fn verify_pin(
        &mut self,
        reference: PinReference,
        digits: &[u8],
        minimum_retries: u8,
    ) -> Result<PinVerification, CardError> {
        let reference = reference.native();
        let minimum = minimum_retries.into();
        let mut answer = MaybeUninit::uninit();
        // SAFETY: The digit slice and writable answer are disjoint from the active link.
        let checked = unsafe {
            sys::tc_piv_pin_check(
                self.workspace.0.as_mut_ptr(),
                reference,
                span(digits),
                minimum,
                answer.as_mut_ptr(),
            )
        };
        self.check(checked)?;
        self.verify_command(reference, &[], &mut answer)?;
        // SAFETY: The completed status query has initialized the reference status.
        let query = unsafe { answer.assume_init_ref() };
        if query.verified != 0 {
            return Ok(PinVerification::AlreadyVerified);
        }
        // SAFETY: The status remains initialized and shared until this check returns.
        self.check(unsafe { sys::tc_piv_pin_retry_check(query, minimum) })?;
        let mut padded = PaddedPin([0; sys::TC_PIV_VERIFY_PIN_BYTES as usize]);
        // SAFETY: The checked input length fits the native fixed-width PIN buffer.
        unsafe { sys::tc_piv_pin_pad(span(digits), padded.0.as_mut_ptr()) };
        self.verify_command(reference, &padded.0, &mut answer)?;
        Ok(PinVerification::Submitted)
    }
}

impl<T: Transport> Drop for Link<'_, T> {
    fn drop(&mut self) {
        // SAFETY: The link still exclusively borrows its scratch storage and transport.
        unsafe { sys::TC_PIV_link_clear(self.workspace.0.as_mut_ptr()) };
    }
}

/// Access state tracked for the selected application.
#[cfg(tc_capability = "piv-link-state")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkInfo {
    /// Physical interface used for this connection.
    pub interface: Interface,
    /// Application currently selected on the card.
    pub selected: Option<CardProfile>,
    /// Whether this link has established PIN verification.
    pub pin_verified: bool,
    /// Whether the link currently uses secure messaging.
    pub secure_messaging: bool,
    /// Whether the secure channel was lost during an exchange.
    pub secure_messaging_lost: bool,
    /// Whether a virtual contact interface is active.
    pub virtual_contact: bool,
    /// Secure messaging suite advertised by the card.
    pub advertised_suite: Option<u8>,
}

/// Framing of a successful GET DATA response.
#[cfg(tc_piv_data)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectForm {
    /// The card returned a 53 wrapper.
    Container,
    /// The card returned the requested tag.
    Template,
    /// The TWIC card returned success with no data bytes.
    NoData,
}

/// Borrowed GET DATA response with any trailing padding removed.
#[cfg(tc_piv_data)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataObject<'a> {
    /// Framing used for the returned object.
    pub form: ObjectForm,
    /// Full encoding borrowed from the input.
    pub encoded: &'a [u8],
    /// Value borrowed from the original encoding.
    pub value: &'a [u8],
    /// Two-byte response status SW1 and SW2, with SW1 in the high byte.
    pub status_word: u16,
}

/// Reference to query with a data-free PIV VERIFY command.
#[cfg(tc_capability = "piv-verify-status")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reference {
    /// Cardholder PIN verification.
    Pin(PinReference),
    /// Reference data for virtual contact pairing.
    PairingCode,
}

#[cfg(tc_capability = "piv-verify-status")]
impl Reference {
    fn native(self) -> u8 {
        match self {
            Self::Pin(pin) => pin.native(),
            Self::PairingCode => 0x98,
        }
    }
}

/// Verification state reported by the card.
#[cfg(tc_capability = "piv-verify-status")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verification {
    /// Reference verification succeeded.
    Verified,
    /// Reference verification has yet to succeed.
    Unverified {
        /// Attempts left, or `None` when the card omitted the count.
        retries: Option<u8>,
    },
}

#[cfg(tc_capability = "piv-verify-status")]
impl Verification {
    fn from_native(raw: sys::TC_PIV_reference_status) -> Self {
        if raw.verified != 0 {
            Self::Verified
        } else {
            Self::Unverified {
                retries: (raw.retries_known != 0).then_some(raw.retries as u8),
            }
        }
    }
}

/// How a PIV PIN verification completed successfully.
#[cfg(tc_capability = "piv-pin-verify")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PinVerification {
    /// The existing verification state satisfied this request.
    AlreadyVerified,
    /// Reference data was submitted to the card.
    Submitted,
}
