// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;
#[path = "nexgen_replay.rs"]
mod nexgen_replay;
use nexgen_replay::{hex, FixtureEntropy, Replay};
use tiny_crypto_rust::{
    piv::{
        card_check::{Read, Request, Scratch, Workspace},
        card_report::{Kind, Requirement},
        inventory::{Options, Slot},
        key_proof, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, TwicCompatibility,
        SHORT_COMMAND_SCRATCH_BYTES,
    },
    validation,
};

pub fn check_nexgen(
    directory: &std::path::Path,
    context: &validation::Context<'_>,
    validation: &mut validation::Workspace<'_>,
) {
    let transcript = std::fs::read_to_string(directory.join("apdu-contact.txt")).unwrap();
    let lines = transcript.lines().filter(|line| !line.starts_with('#'));
    // The first twelve catalog objects and the 9E proof use the same
    // synthetic card certificate. Exclude the intervening PIV selection.
    let inventory = lines
        .clone()
        .take_while(|line| !line.starts_with("00cb3fff035c01e1"));
    let proof = lines
        .skip_while(|line| !line.starts_with("1087079e"))
        .take(3);
    let steps: Vec<_> = inventory
        .chain(proof)
        .map(|line| {
            let (command, answer) = line.split_once(' ').unwrap();
            (hex(command), hex(answer))
        })
        .collect();
    let seed = [(0..32).map(|i| 0x5a ^ i).collect()];
    let mut native = NativeVerifier::default();
    for (tamper, revoked) in [
        (false, false),
        (true, false),
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        (false, true),
    ] {
        let mut responses = steps.clone();
        if tamper {
            responses.last_mut().unwrap().1[0] ^= 1;
        }
        let mut transport = Replay(responses.into_iter());
        let mut entropy = FixtureEntropy(seed.iter());
        let mut storage = LinkWorkspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let options = LinkOptions::new(
            Interface::Contact,
            LengthFormat::Short,
            256.try_into().unwrap(),
        );
        let mut link = Link::new(&mut storage, &mut transport, &mut command, options).unwrap();
        link.select_twic(TwicCompatibility::Strict, &mut [0; 256])
            .unwrap();
        let mut verifier = NativeVerifier::default();
        let mut read_work = MAX_WORK;
        let mut slots = [const { Slot::new() }; 12];
        let mut pool = vec![0; 64 * 1024];
        let mut budget = SignatureBudget::new(MAX_WORK);
        let mut workspace = Workspace::new();
        let request = Request::new(Profile::TwicNexgen, context, context);
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let response = std::fs::read(directory.join("card-ocsp-revoked.der")).unwrap();
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let request = if revoked {
            let mut request = request;
            request.ocsp = Some(tiny_crypto_rust::piv::card_check::Ocsp {
                piv_authentication: None,
                digital_signature: None,
                key_management: None,
                card_authentication: Some(&response),
                max_responses: 4.try_into().unwrap(),
                max_certificates: 8,
            });
            request
        } else {
            request
        };
        let passed = link
            .with_checked_card(
                Read {
                    options: Options::default(),
                    slots: &mut slots,
                    pool: &mut pool,
                    work: &mut read_work,
                },
                request,
                &mut Scratch {
                    workspace: &mut workspace,
                    validation,
                    certificates: &mut [0; 4096],
                    lds_content: &mut [0; 4096],
                },
                &mut budget,
                |signed, key, work| match signed {
                    SignatureInput::Message(message) => verifier.verify_message(message, key, work),
                    SignatureInput::Digest(digest) => verifier.verify_digest(digest, key, work),
                },
                |checked| {
                    let key = 0x9e.try_into().unwrap();
                    let cert = Requirement::new(Kind::CertificatePath).for_key(key);
                    let proof = Requirement::new(Kind::KeyProof).for_key(key);
                    let revocation = Requirement::new(Kind::Revocation).for_key(key);
                    assert_eq!(
                        checked.report().accepts(core::slice::from_ref(&revocation)),
                        !revoked
                    );
                    assert!(!checked.report().accepts(core::slice::from_ref(&proof)));
                    let report = checked.prove_keys(
                        &[key_proof::Slot::CardAuthentication],
                        &mut entropy,
                        &mut key_proof::Workspace::new(),
                        &mut key_proof::WorkBudget::new(1_000_000),
                        |signed, key, budget| native.verify_digest(signed, key, budget),
                    )?;
                    assert_eq!(
                        report.accepts(core::slice::from_ref(&proof)),
                        !tamper && !revoked
                    );
                    Ok(report.accepts(&[cert, revocation, proof]))
                },
            )
            .unwrap();
        assert_eq!(passed, !tamper && !revoked);
        assert!(budget.remaining() < MAX_WORK);
        drop(link);
        assert_eq!(transport.0.len(), if revoked { 3 } else { 0 });
        assert_eq!(entropy.0.len(), usize::from(revoked));
    }
}
