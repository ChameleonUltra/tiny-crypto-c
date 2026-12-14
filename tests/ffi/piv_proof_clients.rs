// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    decode_hex,
    host::{
        ffi::TC_FFI_UNSUPPORTED,
        hashing::Algorithm,
        key_challenge::Scheme,
        parse::{Error, ParseLimits},
        piv_link::{Link, Options},
        piv_objects::PivApplication,
        piv_proof::{KeyPolicy, NexgenAlgorithm, NexgenRoute, ProofKey, RsaPadding},
        validation::{CardProfile, UtcTime},
    },
};

pub fn check(base: &std::path::Path, enabled: bool) {
    let directory = base.join("twic/synthetic/nexgen");
    let card = std::fs::read(directory.join("card.der")).unwrap();
    let policy = KeyPolicy {
        at: UtcTime {
            year: 2026,
            month: 9,
            day: 9,
            hour: 0,
            minute: 0,
            second: 0,
        },
        profile: CardProfile::TwicNexgen,
        rsa_padding: RsaPadding::Pkcs1V15,
        allow_rsa1024: false,
    };
    let mut limits = ParseLimits {
        max_input: 4096,
        max_value: 4096,
        max_elements: 1024,
        max_depth: 16,
        work: 2_000_000,
    };
    let params = policy.select(&card, &mut limits);
    if !enabled {
        assert_eq!(params.err(), Some(Error(TC_FFI_UNSUPPORTED)));
        return;
    }
    let params = params.unwrap();
    assert!(matches!(params.scheme, Scheme::RsaV15));
    assert_eq!(params.digest, Algorithm::Sha256);
    let source = std::fs::read_to_string(directory.join("apdu-contact.txt")).unwrap();
    let lines = source.lines().collect::<Vec<_>>();
    let mut transcript = std::collections::VecDeque::new();
    for i in [91, 106, 107, 108] {
        let (command, reply) = lines[i].split_once(' ').unwrap();
        transcript.push_back((decode_hex(command), decode_hex(reply)));
    }
    let mut proofs = Vec::new();
    for (file, algorithm) in [
        ("key-proof-pkcs1v15.txt", NexgenAlgorithm::Rsa2048Pkcs1V15),
        ("key-proof-pss.txt", NexgenAlgorithm::Rsa2048Pss),
    ] {
        let proof = std::fs::read_to_string(directory.join(file)).unwrap();
        let frames = proof.lines().map(decode_hex).collect::<Vec<_>>();
        transcript.push_back((frames[3].clone(), vec![0x90, 0]));
        transcript.push_back((frames[4].clone(), frames[5].clone()));
        transcript.push_back((decode_hex("00c0000008"), frames[6].clone()));
        let random = frames.into_iter().take(2).filter(|v| !v.is_empty());
        proofs.push((algorithm, random));
    }
    let transport = |command: &[u8], response: &mut [u8]| {
        let (expected, reply) = transcript.pop_front()?;
        assert_eq!(command, expected);
        response.get_mut(..reply.len())?.copy_from_slice(&reply);
        Some(reply.len())
    };
    let mut link = Link::new(transport, Options::new(16)).unwrap();
    link.select(PivApplication::Piv, false, &mut [0; 4096])
        .unwrap();
    link.prove_key(
        &card,
        policy,
        ProofKey::CardAuthentication,
        &mut limits,
        &mut |out| {
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = 0x5a ^ i as u8;
            }
            true
        },
    )
    .unwrap();
    for (algorithm, mut random) in proofs {
        link.prove_nexgen_key(
            &card,
            NexgenRoute::PivAlternate,
            algorithm,
            &mut limits,
            &mut |out| {
                assert!(out.iter().all(|&byte| byte == 0));
                out.copy_from_slice(&random.next().unwrap());
                true
            },
        )
        .unwrap();
        assert!(random.next().is_none());
    }
    drop(link);
    assert!(transcript.is_empty());
}
