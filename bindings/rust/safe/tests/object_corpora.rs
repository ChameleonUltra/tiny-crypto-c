// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(feature = "full")]

#[path = "support/cavp.rs"]
mod cavp;

use std::{env, path::Path, process::Command};
use tiny_crypto_rust::{
    tlv::{Der, EventKind, Frames, Iso7816, Limits},
    x509::{read_certificate, CertificateWorkspace},
    Error,
};

// Reuse the native runners' decoding, inventory checks and expected results.
// Run Python once per corpus, keeping the vector directory strictly a data input.
fn replay(suite: &str, directory: &str, mut check: impl FnMut(&str, &[u8], serde_json::Value)) {
    let root = env::var_os("TINY_CRYPTO_VECTOR_ROOT").expect("set TINY_CRYPTO_VECTOR_ROOT");
    let root = Path::new(&root)
        .canonicalize()
        .expect("missing vector directory");
    let python = if cfg!(windows) { "python" } else { "python3" };
    let script = r#"
import json, sys
from pathlib import Path
from corpus import cases

for name, data, expected in cases(Path(sys.argv[1])):
    print(json.dumps([name, data.hex(), expected]))
"#;
    let output = Command::new(python)
        .current_dir(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../tests")
                .join(suite),
        )
        .args(["-B", "-c", script])
        .arg(root.join(directory))
        .output()
        .expect("start Python corpus reader");
    assert!(
        output.status.success(),
        "{suite}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.stdout.is_empty(), "{suite} yielded no fixtures");
    for line in std::str::from_utf8(&output.stdout).unwrap().lines() {
        let (name, hex, expected): (String, String, _) = serde_json::from_str(line).unwrap();
        check(&name, &cavp::decode_hex(&hex, &name), expected);
    }
}

const LIMITS: Limits = Limits {
    max_input: 65535,
    max_value: 65535,
    max_elements: 8192,
    max_depth: 32,
};

#[test]
#[ignore = "requires the checked-out X.509 corpus and Python"]
fn certificate_views() {
    let mut workspace = CertificateWorkspace::<32, 256>::new();
    replay("x509", "x509", |name, data, expected| {
        let (accepted, bits): (bool, Option<u32>) = serde_json::from_value(expected).unwrap();
        let result = read_certificate(data, LIMITS, &mut workspace);
        if !accepted {
            assert_eq!(result, Err(Error::Invalid), "{name}");
            return;
        }
        let certificate = result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert_eq!(certificate.encoded().as_ptr(), data.as_ptr(), "{name}");
        assert_eq!(certificate.encoded().len(), data.len(), "{name}");
        if let Some(bits) = bits {
            assert_eq!(
                certificate.public_key().bits.map_or(0, |n| n.get()),
                bits,
                "{name}"
            );
        }
    });
}

#[test]
#[ignore = "requires the checked-out TLV corpus and Python"]
fn framing_and_card_fields() {
    let mut frames = Frames::<32>::new();
    replay("tlv", "", |name, data, expected| {
        if expected.is_null() {
            let mut count = 0;
            Der::walk(data, LIMITS, &mut frames, |_| count += 1)
                .unwrap_or_else(|error| panic!("{name}: {error:?}"));
            assert!(count > 0, "{name}");
            return;
        }
        // Assertions stay outside the C callback so a failure can unwind safely.
        let mut events = Vec::new();
        Iso7816::walk(data, LIMITS, &mut frames, |event| events.push(event))
            .unwrap_or_else(|error| panic!("{name}: {error:?}"));
        let fields: Vec<(String, usize, String, String)> =
            serde_json::from_value(expected).unwrap();
        for (field, depth, tag, value) in fields {
            let tag = cavp::decode_hex(&tag, name);
            let mut matches = events.iter().filter_map(|event| match event.kind {
                EventKind::Begin(header) if event.depth == depth && header.tag() == tag => {
                    let start = event.offset + event.bytes.len();
                    Some(&data[start..start + header.value_len().unwrap()])
                }
                _ => None,
            });
            assert_eq!(
                matches.next(),
                Some(cavp::decode_hex(&value, name).as_slice()),
                "{name}: {field}"
            );
            assert!(matches.next().is_none(), "{name}: duplicate {field}");
        }
    });
}
