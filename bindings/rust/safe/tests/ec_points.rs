// SPDX-License-Identifier: GPL-2.0-or-later

#![cfg(tc_capability = "brainpool-p256-point-ops")]

use tiny_crypto_rust::ec::{brainpool_p256 as curve, KeyWorkspace, Operation, WorkBudget};
use tiny_crypto_rust::Error;

// Share the ICAO Doc 9303 Part 11 Appendix G.1 inputs with the C and C++ tests.
fn fixture<const N: usize>(name: &str) -> [u8; N] {
    let header = include_str!("../../../../tests/ec/point_vectors.h");
    let (_, bytes) = header.split_once(&format!("{name}[] = {{")).unwrap();
    let (bytes, _) = bytes.split_once('}').unwrap();
    bytes
        .split(',')
        .map(|s| u8::from_str_radix(s.trim().strip_prefix("0x").unwrap(), 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

#[test]
fn icao_mapped_generator_and_point_contracts() {
    let base = fixture("mapped_generator");
    let scalar = curve::PrivateKey::from_bytes(fixture("terminal_private"));
    let mut workspace = KeyWorkspace::new();
    let mul = curve::work_units(Operation::PointMultiply).unwrap();
    let add = curve::work_units(Operation::PointAdd).unwrap();
    let mut budget = WorkBudget::new(3 * mul + 2 * add);
    let public = curve::point_multiply(&scalar, &base, &mut workspace, &mut budget).unwrap();
    assert_eq!(public.as_bytes(), &fixture("terminal_public"));
    let mut two = [0; curve::COORDINATE_BYTES];
    two[two.len() - 1] = 2;
    let doubled = curve::point_multiply(
        &curve::PrivateKey::from_bytes(two),
        &base,
        &mut workspace,
        &mut budget,
    )
    .unwrap();
    let sum = curve::point_add(&base, &base, &mut workspace, &mut budget).unwrap();
    assert_eq!(sum.as_bytes(), doubled.as_bytes());
    let zero = curve::PrivateKey::from_bytes([0; curve::COORDINATE_BYTES]);
    assert!(matches!(
        curve::point_multiply(&zero, &base, &mut workspace, &mut budget),
        Err(Error::Invalid)
    ));
    let mut off_curve = base;
    off_curve[1..].fill(0);
    assert!(matches!(
        curve::point_add(&base, &off_curve, &mut workspace, &mut budget),
        Err(Error::Invalid)
    ));
    assert_eq!(budget.remaining(), 0);
    assert!(matches!(
        curve::point_add(&base, &base, &mut workspace, &mut budget),
        Err(Error::Limit)
    ));
}
