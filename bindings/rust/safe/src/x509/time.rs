// SPDX-License-Identifier: GPL-2.0-or-later
#[cfg(any(
    tc_x509_time,
    tc_x509_path,
    tc_capability = "x509-ocsp-verify",
    tc_piv_key_proof
))]
use crate::status;
use crate::Error;
use tiny_crypto_c_sys as sys;

/// Validated Gregorian UTC time with one-second precision.
///
/// Years run from 1 through 9999. These fields can represent UTC civil time
/// with seconds in the range 0 through 59.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UtcTime {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl UtcTime {
    /// Validate the supplied Gregorian date and UTC clock fields.
    #[cfg(any(
        tc_x509_time,
        tc_x509_path,
        tc_capability = "x509-ocsp-verify",
        tc_piv_key_proof
    ))]
    pub fn new(
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Result<Self, Error> {
        let time = Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
        };
        // SAFETY: The checker accepts a complete time record by shared reference.
        status(unsafe { sys::tc_x509_time_check(&time.native()) })?;
        Ok(time)
    }

    /// Calendar date as year, month and day.
    pub const fn date(self) -> (u16, u8, u8) {
        (self.year, self.month, self.day)
    }

    /// Clock time as hour, minute and second.
    pub const fn time(self) -> (u8, u8, u8) {
        (self.hour, self.minute, self.second)
    }

    #[cfg(any(
        tc_x509_certificate,
        tc_cms_attributes,
        tc_capability = "x509-crl-read",
        tc_capability = "x509-ocsp-read",
        tc_capability = "x509-ocsp-verify"
    ))]
    pub(crate) fn from_native(time: sys::TC_X509_time) -> Result<Self, Error> {
        Self::from_native_ref(&time)
    }

    #[cfg(any(
        tc_x509_certificate,
        tc_piv_certificate_identity,
        tc_cms_attributes,
        tc_x509_crl_prepare,
        tc_capability = "x509-crl-read",
        tc_capability = "x509-crl-index",
        tc_capability = "x509-ocsp-read",
        tc_capability = "x509-ocsp-verify"
    ))]
    pub(crate) fn from_native_ref(time: &sys::TC_X509_time) -> Result<Self, Error> {
        Ok(Self {
            year: u16::try_from(time.year).map_err(|_| Error::NativeFailure)?,
            month: time.month,
            day: time.day,
            hour: time.hour,
            minute: time.minute,
            second: time.second,
        })
    }

    #[cfg(any(
        tc_x509_time,
        tc_x509_path,
        tc_x509_certificate_native,
        tc_capability = "x509-ocsp-verify"
    ))]
    pub(crate) fn native(self) -> sys::TC_X509_time {
        sys::TC_X509_time {
            year: self.year.into(),
            month: self.month,
            day: self.day,
            hour: self.hour,
            minute: self.minute,
            second: self.second,
        }
    }

    /// Seconds since 1970-01-01 00:00:00 UTC. Earlier dates are negative.
    #[cfg(tc_capability = "x509-time-unix")]
    pub fn to_unix_seconds(self) -> i64 {
        let mut seconds = 0;
        // SAFETY: The validated time is borrowed and the result has a separate integer slot.
        status(unsafe { sys::TC_X509_time_to_unix(&self.native(), &mut seconds) })
            .expect("validated UTC time");
        seconds
    }

    /// Test an inclusive validity period. Reversed endpoints return [Error::Invalid].
    #[cfg(tc_capability = "x509-time-valid-at")]
    pub fn is_within(self, starts_at: Self, ends_at: Self) -> Result<bool, Error> {
        self.is_within_bounds(starts_at, ends_at)
    }

    #[cfg(any(tc_capability = "x509-time-valid-at", tc_piv_biometric_authentication))]
    pub(crate) fn is_within_bounds(self, starts_at: Self, ends_at: Self) -> Result<bool, Error> {
        let mut within = 0;
        // SAFETY: The time window is read synchronously and the verdict is a local output.
        status(unsafe {
            sys::tc_x509_time_window(
                &self.native(),
                0,
                &starts_at.native(),
                &ends_at.native(),
                &mut within,
            )
        })?;
        Ok(within != 0)
    }
}

#[cfg(tc_capability = "x509-time-compare")]
impl Ord for UtcTime {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        let mut order = 0;
        // SAFETY: The two UTC values stay readable while C fills the ordering result.
        status(unsafe { sys::TC_X509_time_compare(&self.native(), &other.native(), &mut order) })
            .expect("validated UTC times");
        order.cmp(&0)
    }
}

#[cfg(tc_capability = "x509-time-compare")]
impl PartialOrd for UtcTime {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
