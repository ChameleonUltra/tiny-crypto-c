// SPDX-License-Identifier: GPL-2.0-or-later

use std::io::ErrorKind;
use std::path::Path;

/// Read a shared C fixture from the checkout. Cargo packages omit native test fixtures.
pub fn read_text(relative: &str) -> Option<String> {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests");
    let file = tests.join(relative);
    match std::fs::read_to_string(&file) {
        Ok(contents) => Some(contents),
        Err(error)
            if error.kind() == ErrorKind::NotFound
                && !tests.join("rust/check_format_selectors.py").is_file() =>
        {
            eprintln!("checkout fixture unavailable: {}", file.display());
            None
        }
        Err(error) => panic!("{}: {error}", file.display()),
    }
}

/// Read comma-separated hexadecimal and decimal bytes shared with a C test.
#[cfg(any(
    tc_cms_signed_data,
    tc_cms_signers,
    tc_capability = "gzip-decode",
    tc_capability = "piv-object-fingerprint",
    tc_capability = "x509-name-distinguished-read",
    tc_capability = "x509-name-equal",
    tc_capability = "x509-name-within"
))]
pub fn read_bytes(relative: &str) -> Option<Vec<u8>> {
    Some(
        read_text(relative)?
            .lines()
            .skip(1)
            .flat_map(|line| line.split(','))
            .map(str::trim)
            .filter(|field| !field.is_empty())
            .map(|field| {
                if let Some(hex) = field.strip_prefix("0x") {
                    u8::from_str_radix(hex, 16).unwrap()
                } else {
                    field.parse().unwrap()
                }
            })
            .collect(),
    )
}
