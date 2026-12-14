// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
use super::{
    decode_hex,
    ffi::{TC_FFI_INVALID, TC_FFI_LIMIT, TC_FFI_UNSUPPORTED},
    x509_checks::{valid_at, Error, NameWorkspace, ParseLimits, UtcTime},
};
use core::cmp::Ordering;

const CERTIFICATE: &[u8] = include_bytes!("../vectors/twic/synthetic/nexgen/card.der");
const LIMITS: ParseLimits = ParseLimits {
    max_input: 4096,
    max_value: 4096,
    max_elements: 512,
    max_depth: 24,
    work: 200_000,
};

pub fn check(mode: &str) {
    let active = matches!(mode, "card" | "full");
    check_clock(active);
    let uppercase = decode_hex("300c310a300806035504030c0141");
    let lowercase = decode_hex("300c310a300806035504030c0161");
    let longer = decode_hex("3018310a300806035504030c0141310a300806035504030c0142");
    let host = decode_hex("820c7777772e746573742e6f7267");
    let domain = decode_hex("8208746573742e6f7267");
    let subtree = decode_hex("300b82092e746573742e6f7267");
    let permit = decode_hex("300fa00d300b82092e746573742e6f7267");
    let exclude = decode_hex(
        "3028a1263024a4223020311e301c06035504030c1553796e746865746963204e455847454e2063617264",
    );
    let mut names = NameWorkspace::new().unwrap();
    let mut limits = LIMITS;
    let cases = [
        names.equal(&uppercase, &lowercase, &mut limits),
        names.within(&longer, &uppercase, &mut limits),
        names.general_within(&host, &subtree, &mut limits),
        names.check_constraints(&host, &permit, &mut limits),
        names.check_certificate_names(CERTIFICATE, &permit, &mut limits),
    ];
    if !active {
        assert_eq!(cases, [Err(Error(TC_FFI_UNSUPPORTED)); 5]);
        return;
    }
    assert_eq!(cases, [Ok(true); 5]);
    assert!(limits.work < LIMITS.work);
    assert_eq!(names.equal(&uppercase, &longer, &mut limits), Ok(false));
    assert_eq!(names.within(&uppercase, &longer, &mut limits), Ok(false));
    assert_eq!(
        names.general_within(&domain, &subtree, &mut limits),
        Ok(false)
    );
    assert_eq!(
        names.check_constraints(&domain, &permit, &mut limits),
        Ok(false)
    );
    assert_eq!(
        names.check_certificate_names(CERTIFICATE, &exclude, &mut limits),
        Ok(false)
    );

    let invalid = Error(TC_FFI_INVALID);
    let two_names = [host.as_slice(), domain.as_slice()].concat();
    let two_rules = subtree.repeat(2);
    assert_eq!(
        names.general_within(&two_names, &subtree, &mut limits),
        Err(invalid)
    );
    assert_eq!(
        names.general_within(&host, &two_rules, &mut limits),
        Err(invalid)
    );
    assert_eq!(
        names.equal(&uppercase, &[0x30, 1, 0], &mut limits),
        Err(invalid)
    );
    let mut broken = longer;
    *broken.last_mut().unwrap() = 0xc0;
    assert_eq!(names.equal(&uppercase, &broken, &mut limits), Err(invalid));

    let exhausted = Error(TC_FFI_LIMIT);
    let mut empty = ParseLimits { work: 0, ..LIMITS };
    assert_eq!(
        names.equal(&uppercase, &lowercase, &mut empty),
        Err(exhausted)
    );
    assert_eq!(
        names.general_within(&host, &subtree, &mut empty),
        Err(exhausted)
    );
    assert_eq!(
        names.check_certificate_names(CERTIFICATE, &permit, &mut empty),
        Err(exhausted)
    );
    assert_eq!(empty.work, 0);
    let mut small = NameWorkspace::with_capacity(1, 1).unwrap();
    assert_eq!(
        small.check_certificate_names(CERTIFICATE, &exclude, &mut limits),
        Err(exhausted)
    );
    assert_eq!(
        NameWorkspace::with_capacity(usize::MAX, 1).err(),
        Some(exhausted)
    );
    assert_eq!(
        NameWorkspace::with_capacity(1, usize::MAX).err(),
        Some(exhausted)
    );
}

fn check_clock(active: bool) {
    let end = UtcTime {
        year: 2028,
        month: 1,
        day: 1,
        hour: 0,
        minute: 0,
        second: 0,
    };
    let later = UtcTime { second: 1, ..end };
    let mut limits = LIMITS;
    if !active {
        let unsupported = Error(TC_FFI_UNSUPPORTED);
        assert_eq!(end.compare(later), Err(unsupported));
        assert_eq!(end.to_unix_seconds(), Err(unsupported));
        assert_eq!(valid_at(CERTIFICATE, end, &mut limits), Err(unsupported));
        return;
    }
    assert_eq!(end.compare(later), Ok(Ordering::Less));
    assert_eq!(end.compare(end), Ok(Ordering::Equal));
    assert_eq!(later.compare(end), Ok(Ordering::Greater));
    assert_eq!(end.to_unix_seconds(), Ok(1_830_297_600));
    let previous = UtcTime {
        year: 1969,
        month: 12,
        day: 31,
        hour: 23,
        minute: 59,
        second: 59,
    };
    assert_eq!(previous.to_unix_seconds(), Ok(-1));
    let invalid = UtcTime {
        year: 2027,
        month: 2,
        day: 29,
        ..end
    };
    assert_eq!(invalid.compare(end), Err(Error(TC_FFI_INVALID)));
    assert_eq!(invalid.to_unix_seconds(), Err(Error(TC_FFI_INVALID)));
    assert_eq!(
        valid_at(CERTIFICATE, invalid, &mut limits),
        Err(Error(TC_FFI_INVALID))
    );

    let start = UtcTime { year: 2024, ..end };
    assert_eq!(valid_at(CERTIFICATE, start, &mut limits), Ok(true));
    assert_eq!(valid_at(CERTIFICATE, end, &mut limits), Ok(true));
    assert_eq!(valid_at(CERTIFICATE, later, &mut limits), Ok(false));
    assert_eq!(valid_at(CERTIFICATE, previous, &mut limits), Ok(false));
    assert!(limits.work < LIMITS.work);
    let mut trailing = CERTIFICATE.to_vec();
    trailing.push(0);
    assert_eq!(
        valid_at(&trailing, end, &mut limits),
        Err(Error(TC_FFI_INVALID))
    );
    limits.work = 0;
    assert_eq!(
        valid_at(CERTIFICATE, end, &mut limits),
        Err(Error(TC_FFI_LIMIT))
    );
}
