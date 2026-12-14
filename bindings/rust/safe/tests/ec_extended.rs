// SPDX-License-Identifier: GPL-2.0-or-later

#![cfg(all(
    tc_capability = "p521-derive-public-key",
    tc_capability = "p521-validate-public-key",
    tc_capability = "p521-ecdh",
    tc_capability = "p521-ecdsa-verify-prehashed",
    tc_capability = "brainpool-p256-derive-public-key",
    tc_capability = "brainpool-p256-validate-public-key",
    tc_capability = "brainpool-p256-ecdh",
    tc_capability = "brainpool-p256-ecdsa-verify-prehashed",
    tc_capability = "brainpool-p384-derive-public-key",
    tc_capability = "brainpool-p384-validate-public-key",
    tc_capability = "brainpool-p384-ecdh",
    tc_capability = "brainpool-p384-ecdsa-verify-prehashed",
    tc_capability = "brainpool-p512-derive-public-key",
    tc_capability = "brainpool-p512-validate-public-key",
    tc_capability = "brainpool-p512-ecdh",
    tc_capability = "brainpool-p512-ecdsa-verify-prehashed"
))]

#[path = "support/cavp.rs"]
mod cavp;

mod enabled {
    use super::cavp;
    use serde_json::Value;
    use tiny_crypto_rust::ec::{self, WorkBudget};

    macro_rules! check_curve {
        ($module:ident, $generator:literal) => {{
            use ec::$module::{COORDINATE_BYTES, PUBLIC_KEY_BYTES};
            let hex = |value| cavp::decode_hex(value, stringify!($module));
            let mut scalar = [0; COORDINATE_BYTES];
            scalar[COORDINATE_BYTES - 1] = 1;
            let private = ec::$module::PrivateKey::from_bytes(scalar);
            let mut key_workspace = ec::KeyWorkspace::new();
            let mut budget = WorkBudget::new(u32::MAX);
            let public =
                ec::$module::derive_public_key(&private, &mut key_workspace, &mut budget).unwrap();
            let generator: [u8; PUBLIC_KEY_BYTES] = hex($generator).try_into().unwrap();
            assert_eq!(public.as_sec1(), &generator);

            let mut budget = WorkBudget::new(u32::MAX);
            ec::$module::validate_public_key(&public, &mut key_workspace, &mut budget).unwrap();
            let mut budget = WorkBudget::new(u32::MAX);
            let shared =
                ec::$module::agree(&private, &public, &mut key_workspace, &mut budget).unwrap();
            assert_eq!(
                shared.as_bytes(),
                &public.as_sec1()[1..1 + COORDINATE_BYTES]
            );
        }};
    }

    macro_rules! check_signature {
        ($module:ident, $file:literal, $digest:literal) => {{
            use ec::$module::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
            let hex = |value| cavp::decode_hex(value, $file);
            let text = cavp::corpus(concat!("wycheproof/testvectors_v1/", $file));
            let corpus: Value =
                serde_json::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", $file));
            let group = &corpus["testGroups"][0];
            let vector = group["tests"]
                .as_array()
                .unwrap()
                .iter()
                .find(|test| test["result"] == "valid")
                .unwrap();
            let key: [u8; PUBLIC_KEY_BYTES] =
                hex(group["publicKey"]["uncompressed"].as_str().unwrap())
                    .try_into()
                    .unwrap();
            let key = ec::$module::PublicKey::from_sec1(key).unwrap();
            let signature: [u8; SIGNATURE_BYTES] =
                hex(vector["sig"].as_str().unwrap()).try_into().unwrap();
            let digest = hex($digest);
            let mut verify_workspace = ec::VerificationWorkspace::new();
            let mut budget = WorkBudget::new(u32::MAX);
            ec::$module::verify_prehashed(
                &key,
                &digest,
                &signature,
                &mut verify_workspace,
                &mut budget,
            )
            .unwrap();
            assert_eq!(
                ec::$module::verify_prehashed(
                    &key,
                    &digest,
                    &[0; SIGNATURE_BYTES],
                    &mut verify_workspace,
                    &mut WorkBudget::new(u32::MAX),
                ),
                Err(tiny_crypto_rust::Error::Invalid)
            );
        }};
    }

    #[test]
    fn extended_curves_match_published_vectors() {
        check_curve!(p521, "0400C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650");
        check_curve!(brainpool_p256, "048BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997");
        check_curve!(brainpool_p384, "041D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315");
        check_curve!(brainpool_p512, "0481AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F8227DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892");
    }

    // Exercise the packaged crates with one signature per curve. The full
    // ECDSA suite checks every case in these files.
    #[test]
    #[ignore = "requires the checked-out Wycheproof corpus"]
    fn extended_curves_verify_published_signatures() {
        check_signature!(p521, "ecdsa_secp521r1_sha512_p1363_test.json", "43f800fbeaf9238c58af795bcdad04bc49cd850c394d3382953356b023210281757b30e19218a37cbd612086fbc158caa8b4e1acb2ec00837e5d941f342fb3cc");
        check_signature!(
            brainpool_p256,
            "ecdsa_brainpoolP256r1_sha256_p1363_test.json",
            "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023"
        );
        check_signature!(brainpool_p384, "ecdsa_brainpoolP384r1_sha384_p1363_test.json", "f9b127f0d81ebcd17b7ba0ea131c660d340b05ce557c82160e0f793de07d38179023942871acb7002dfafdfffc8deace");
        check_signature!(brainpool_p512, "ecdsa_brainpoolP512r1_sha512_p1363_test.json", "43f800fbeaf9238c58af795bcdad04bc49cd850c394d3382953356b023210281757b30e19218a37cbd612086fbc158caa8b4e1acb2ec00837e5d941f342fb3cc");
    }
}
