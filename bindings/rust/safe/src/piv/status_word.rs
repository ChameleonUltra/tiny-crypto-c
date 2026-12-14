// SPDX-License-Identifier: GPL-2.0-or-later
use tiny_crypto_c_sys as sys;

/// Command whose status word is being interpreted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Select an application.
    Select,
    /// Read a card data object.
    GetData,
    /// Check reference data or query verification status.
    Verify,
    /// Run the card's authentication operation.
    GeneralAuthenticate,
}

/// Meaning of a status word in its application and command context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatusMeaning {
    /// Command completed successfully.
    Success,
    /// The read reached the end of the object.
    EndOfObject,
    /// The supplied reference data failed verification.
    VerificationFailed {
        /// Attempts left, or `None` when the card omitted the count.
        retries: Option<u8>,
    },
    /// The card does not support the requested secure messaging.
    SecureMessagingUnsupported,
    /// Security requirements for the command were unmet.
    SecurityStatus,
    /// The card blocked further attempts.
    Blocked,
    /// Expected secure messaging objects were absent.
    SecureMessagingMissing,
    /// Secure messaging verification or framing failed.
    SecureMessagingIncorrect,
    /// The card rejected the command data.
    WrongData,
    /// The card does not implement the requested operation.
    NotSupported,
    /// The card could not find the requested object.
    NotFound,
    /// Available card storage is insufficient.
    NoMemory,
    /// The command parameter bytes were invalid.
    WrongParameters,
    /// The selected key or reference data was unavailable.
    ReferenceNotFound,
    /// Unclassified status. Inspect the raw response word.
    Other,
}

/// Interpret a status word returned by the PIV application.
#[cfg(tc_capability = "piv-status")]
pub fn classify_piv_status(word: u16, command: Command) -> StatusMeaning {
    classify(
        word,
        command,
        sys::TC_PIV_application_id_TC_PIV_APPLICATION_PIV,
    )
}

/// Interpret a status word returned by the TWIC application.
#[cfg(tc_capability = "twic-status")]
pub fn classify_twic_status(word: u16, command: Command) -> StatusMeaning {
    classify(
        word,
        command,
        sys::TC_PIV_application_id_TC_PIV_APPLICATION_TWIC,
    )
}

fn classify(word: u16, command: Command, application: sys::TC_PIV_application_id) -> StatusMeaning {
    let command = match command {
        Command::Select => sys::TC_PIV_command_TC_PIV_COMMAND_SELECT,
        Command::GetData => sys::TC_PIV_command_TC_PIV_COMMAND_GET_DATA,
        Command::Verify => sys::TC_PIV_command_TC_PIV_COMMAND_VERIFY,
        Command::GeneralAuthenticate => sys::TC_PIV_command_TC_PIV_COMMAND_GENERAL_AUTHENTICATE,
    };
    let mut retries = core::ffi::c_uint::MAX;
    // SAFETY: The classifier takes scalar inputs and a dedicated retry-count output.
    match unsafe { sys::TC_PIV_status_classify(word, command, application, &mut retries) } {
        sys::TC_PIV_status_TC_PIV_SW_SUCCESS => StatusMeaning::Success,
        sys::TC_PIV_status_TC_PIV_SW_END_OF_OBJECT => StatusMeaning::EndOfObject,
        sys::TC_PIV_status_TC_PIV_SW_VERIFY_FAILED => StatusMeaning::VerificationFailed {
            retries: u8::try_from(retries).ok(),
        },
        sys::TC_PIV_status_TC_PIV_SW_SM_UNSUPPORTED => StatusMeaning::SecureMessagingUnsupported,
        sys::TC_PIV_status_TC_PIV_SW_SECURITY_STATUS => StatusMeaning::SecurityStatus,
        sys::TC_PIV_status_TC_PIV_SW_BLOCKED => StatusMeaning::Blocked,
        sys::TC_PIV_status_TC_PIV_SW_SM_MISSING => StatusMeaning::SecureMessagingMissing,
        sys::TC_PIV_status_TC_PIV_SW_SM_INCORRECT => StatusMeaning::SecureMessagingIncorrect,
        sys::TC_PIV_status_TC_PIV_SW_WRONG_DATA => StatusMeaning::WrongData,
        sys::TC_PIV_status_TC_PIV_SW_NOT_SUPPORTED => StatusMeaning::NotSupported,
        sys::TC_PIV_status_TC_PIV_SW_NOT_FOUND => StatusMeaning::NotFound,
        sys::TC_PIV_status_TC_PIV_SW_NO_MEMORY => StatusMeaning::NoMemory,
        sys::TC_PIV_status_TC_PIV_SW_WRONG_P1P2 => StatusMeaning::WrongParameters,
        sys::TC_PIV_status_TC_PIV_SW_REFERENCE_NOT_FOUND => StatusMeaning::ReferenceNotFound,
        _ => StatusMeaning::Other,
    }
}
