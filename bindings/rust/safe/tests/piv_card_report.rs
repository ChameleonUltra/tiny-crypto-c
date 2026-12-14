// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(tc_piv_card_report)]

use core::num::{NonZeroU16, NonZeroU8};
use tiny_crypto_c_sys as sys;
use tiny_crypto_rust::{
    piv::card_report::{Kind, Outcome, Reason, Report, Requirement, Status},
    Error,
};

#[cfg(all(
    tc_piv_certificate_identity,
    tc_capability = "piv-object-chuid",
    tc_capability = "piv-object-chuid-legacy"
))]
#[test]
fn chuid_rules_follow_application_and_credential() {
    use tiny_crypto_rust::piv::{
        certificate_profile::Profile,
        objects::{ChuidApplication as App, ChuidProfile as Chuid},
    };

    for profile in [Profile::Piv, Profile::PivI, Profile::Civ] {
        for rules in [Chuid::Piv, Chuid::PivSp80073_4] {
            assert_eq!(Chuid::for_card(App::Piv, profile, rules), Ok(rules));
            assert_eq!(
                Chuid::for_card(App::Twic, profile, rules),
                Err(Error::Argument)
            );
        }
    }
    #[cfg(all(
        tc_capability = "twic-certificate-profile",
        tc_capability = "twic-object-chuid-signed",
        tc_capability = "twic-application"
    ))]
    for profile in [Profile::TwicLegacy, Profile::TwicNexgen] {
        assert_eq!(
            Chuid::for_card(App::Piv, profile, Chuid::Piv),
            Ok(Chuid::PivSp80073_4)
        );
        assert_eq!(
            Chuid::for_card(App::Twic, profile, Chuid::Piv),
            Ok(Chuid::TwicSigned)
        );
        assert_eq!(
            Chuid::for_card(App::Twic, profile, Chuid::TwicSigned),
            Err(Error::Argument)
        );
    }
}

#[cfg(all(
    tc_capability = "twic-certificate-profile",
    tc_capability = "twic-application",
    tc_capability = "piv-object-chuid",
    not(tc_capability = "twic-object-chuid-signed")
))]
#[test]
fn missing_signed_reader_cannot_select_another_chuid_profile() {
    use tiny_crypto_rust::piv::{
        certificate_profile::Profile,
        objects::{ChuidApplication, ChuidProfile},
    };
    assert_eq!(
        ChuidProfile::for_card(
            ChuidApplication::Twic,
            Profile::TwicNexgen,
            ChuidProfile::Piv
        ),
        Err(Error::Unsupported)
    );
}

fn report() -> sys::TC_PIV_card_report {
    // The native report starts with zeroed storage. Its views stay empty.
    let mut native: sys::TC_PIV_card_report = unsafe { core::mem::zeroed() };
    native.count = 3;
    native.checks[0] = sys::TC_PIV_check {
        kind: sys::TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_PATH as u8,
        outcome: sys::TC_PIV_check_outcome_TC_PIV_CHECK_PASSED as u8,
        status: sys::TC_result_TC_RESULT_OK,
        reason: sys::TC_PIV_check_reason_TC_PIV_REASON_NONE as u8,
        container: 0x0500,
        key_reference: 0x9e,
        card_status: 0,
    };
    native.checks[1] = sys::TC_PIV_check {
        kind: sys::TC_PIV_check_kind_TC_PIV_CHECK_CERTIFICATE_PATH as u8,
        outcome: sys::TC_PIV_check_outcome_TC_PIV_CHECK_FAILED as u8,
        status: sys::TC_result_TC_RESULT_REVOKED,
        reason: sys::TC_PIV_check_reason_TC_PIV_REASON_NONE as u8,
        container: 0x0101,
        key_reference: 0x9a,
        card_status: 0,
    };
    native.checks[2] = sys::TC_PIV_check {
        kind: sys::TC_PIV_check_kind_TC_PIV_CHECK_KEY_PROOF as u8,
        outcome: sys::TC_PIV_check_outcome_TC_PIV_CHECK_NOT_CHECKABLE as u8,
        status: sys::TC_result_TC_RESULT_UNAVAILABLE,
        reason: sys::TC_PIV_check_reason_TC_PIV_REASON_DENIED as u8,
        container: 0x0500,
        key_reference: 0x9e,
        card_status: 0x6982,
    };
    native
}

#[test]
fn find_returns_the_first_match_while_acceptance_requires_every_match() {
    let native = report();
    let report = Report::from_native(&native).unwrap();
    let path = Requirement::new(Kind::CertificatePath);
    let authentication = path.for_key(NonZeroU8::new(0x9e).unwrap());
    let proof = Requirement::new(Kind::KeyProof);
    let missing = Requirement::new(Kind::Chuid);
    assert_eq!(report.iter().len(), 3);
    assert_eq!(report.find(&path).unwrap().outcome, Outcome::Passed);
    let revoked = report
        .find(&path.for_container(NonZeroU16::new(0x0101).unwrap()))
        .unwrap();
    assert_eq!(revoked.status, Status::Revoked);
    assert_eq!(revoked.outcome, Outcome::Failed);
    assert_eq!(revoked.key_reference, NonZeroU8::new(0x9a));
    let denied = report.find(&proof).unwrap();
    assert_eq!(denied.outcome, Outcome::NotCheckable);
    assert_eq!(denied.reason, Reason::Denied);
    assert_eq!(denied.card_status, NonZeroU16::new(0x6982));
    assert_eq!(report.find(&missing), None);
    assert!(report.accepts(core::slice::from_ref(&authentication)));
    assert!(!report.accepts(&[path]));
    assert!(!report.accepts(&[authentication.clone(), proof]));
    assert!(!report.accepts(&[authentication, missing]));
    assert!(!report.accepts(&[]));
}

#[test]
fn reject_invalid_native_counts_and_unknown_entry_values() {
    let mut native = report();
    native.count = native.checks.len() + 1;
    assert!(matches!(Report::from_native(&native), Err(Error::Invalid)));
    native.count = 1;
    native.checks[0].outcome = u8::MAX;
    assert!(matches!(Report::from_native(&native), Err(Error::Invalid)));
}
