// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::host::{
    ffi::{TC_FFI_INVALID, TC_FFI_IO, TC_FFI_UNSUPPORTED},
    parse::{Error, ParseLimits},
    x509_crl_prepare::{Limits, PreparedCrl, Scan, Target},
};

pub fn check(base: &std::path::Path, mode: &str) {
    let folder = base.join("twic/synthetic/nexgen");
    let encoded = std::fs::read(folder.join("issuer-crl.der")).unwrap();
    let issuer = std::fs::read(folder.join("issuer.der")).unwrap();
    let spki = &issuer[133..427];
    let targets = [Target {
        serial: &[1],
        issuer: &encoded[24..60],
    }];
    let limits = || Limits {
        parsing: ParseLimits {
            max_input: 4096,
            max_value: 4096,
            max_elements: 1024,
            max_depth: 16,
            work: 200000,
        },
        max_read_bytes: 8192,
        max_reads: 512,
        max_entries: 32,
    };
    let read = |offset: u64, out: &mut [u8]| {
        let at = offset as usize;
        out.copy_from_slice(&encoded[at..at + out.len()]);
        Ok(())
    };
    let unsupported = Some(Error(TC_FFI_UNSUPPORTED));
    let mut scan = Scan::begin(read, encoded.len() as u64, &targets, &mut limits());
    let memory = PreparedCrl::prepare(&encoded, &targets, &mut limits());
    if !matches!(mode, "card" | "full") {
        assert_eq!(scan.err(), unsupported);
        assert_eq!(memory.err(), unsupported);
        return;
    }
    assert_eq!(
        Scan::begin(
            |_, _| Err(std::io::ErrorKind::UnexpectedEof.into()),
            encoded.len() as u64,
            &targets,
            &mut limits()
        )
        .err(),
        Some(Error(TC_FFI_IO))
    );
    let scanner = scan.as_mut().unwrap();
    assert!((0..encoded.len()).any(|_| scanner.step(1, 16, &mut 200000).unwrap()));
    let job = scan.unwrap().finish().unwrap();
    let info = job.info().unwrap();
    assert_eq!(info.issuer, targets[0].issuer);
    assert_eq!(info.digest.len(), 32);
    info.extension_policy.unwrap();
    assert!(job.match_target(0).unwrap().is_none());
    assert_eq!(job.match_target(1).err(), unsupported);
    if mode == "full" {
        job.verify_signature(spki, &mut 2000000).unwrap();
        let retained = memory.unwrap();
        assert_eq!(retained.info().unwrap().digest, info.digest);
        retained.verify_signature(spki, &mut 2000000).unwrap();
        let mut changed = encoded.clone();
        *changed.last_mut().unwrap() ^= 1;
        let bad = PreparedCrl::prepare(&changed, &targets, &mut limits()).unwrap();
        assert_eq!(
            bad.verify_signature(spki, &mut 2000000),
            Err(Error(TC_FFI_INVALID))
        );
    } else {
        assert_eq!(memory.err(), unsupported);
        assert_eq!(job.verify_signature(spki, &mut 2000000).err(), unsupported);
    }
}
