// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later

use super::{
    decode_hex, ffi,
    scp11::{AuthCommand, CardKeys, Curve, HostKeys, Settings, Transcript, Variant},
    scp_aes::{Error, Mode, Operation, Protocol, ResponseSecurity, Scp03, Session},
};

const INVALID: Error = Error(ffi::TC_FFI_INVALID);
const UNSUPPORTED: Error = Error(ffi::TC_FFI_UNSUPPORTED);
const LIMIT: Error = Error(ffi::TC_FFI_LIMIT);
const ARGUMENT: Error = Error(ffi::TC_FFI_ARGUMENT);

pub fn check(mode: &str) {
    let enabled = matches!(mode, "enabled" | "full");
    for protocol in [Protocol::Scp03, Protocol::Scp11] {
        assert_eq!(protocol.session_layout(16).is_some(), enabled);
        assert_eq!(protocol.session_layout(17), None);
    }
    check_03(enabled);
    check_11(enabled);
}

fn exchange(host: &mut Session<'_>, card: &mut Session<'_>) {
    let header = [0x80, 0xca, 1, 2];
    let mut wire_header = header;
    let query = b"query";
    let mut wire = [0xa5; 64];
    let mut clear = [0; 64];
    let capacity = host
        .message_capacity(Operation::ProtectCommand, 0, query.len())
        .unwrap();
    let n = host
        .protect_command(&mut wire_header, query, &mut wire[..capacity])
        .unwrap();
    assert_eq!(n, capacity);
    assert_eq!(host.response_ne(257), Err(ARGUMENT));
    assert_eq!(host.response_ne(256), Ok(256));
    assert_eq!(card.response_ne(6), Err(INVALID));
    let size = card
        .message_capacity(Operation::UnprotectCommand, 0, n)
        .unwrap();
    let count = card
        .unprotect_command(&mut wire_header, &wire[..n], &mut clear[..size])
        .unwrap();
    assert_eq!(wire_header, header);
    assert_eq!(&clear[..count], query);

    let reply = b"answer";
    let size = card
        .message_capacity(Operation::ProtectResponse, 0x9000, reply.len())
        .unwrap();
    let n = card
        .protect_response(0x9000, reply, &mut wire[..size])
        .unwrap();
    assert_eq!(n, size);
    let size = host
        .message_capacity(Operation::UnprotectResponse, 0x9000, n)
        .unwrap();
    let count = host
        .unprotect_response(0x9000, &wire[..n], &mut clear[..size])
        .unwrap();
    assert_eq!(&clear[..count], reply);
}

fn check_03(enabled: bool) {
    assert_eq!(Scp03::check_implementation(0x60).is_ok(), enabled);
    assert!(Scp03::check_implementation(0x80).is_err());
    let encryption = decode_hex("000102030405060708090a0b0c0d0e0f");
    let mac = decode_hex("101112131415161718191a1b1c1d1e1f");
    let setup = Scp03 {
        implementation: 0x60,
        static_encryption: &encryption,
        static_mac: &mac,
        host_challenge: &encryption[..8],
        card_challenge: &encryption[8..],
    };
    let mut proof = [0xa5; 16];
    if !enabled {
        assert!(matches!(setup.begin_card(&mut proof), Err(UNSUPPORTED)));
        assert!(matches!(setup.begin_host(&proof), Err(UNSUPPORTED)));
        assert_eq!(proof, [0xa5; 16]);
        return;
    }
    {
        use super::scp_aes::Proof;
        let mut keys = setup.derive_keys().unwrap();
        let mut tag = [0; 8];
        keys.cryptogram(Proof::Card, &mut tag).unwrap();
        assert_eq!(tag.as_slice(), decode_hex("6e3e560916763faa"));
        keys.verify(Proof::Card, &tag).unwrap();
        tag[0] ^= 1;
        assert_eq!(keys.verify(Proof::Card, &tag), Err(INVALID));
        let mut wire = [0; 16];
        let n = keys.encrypt(Proof::Host, 1, b"test", &mut wire).unwrap();
        let n = keys.decrypt(Proof::Host, 1, &mut wire[..n]).unwrap();
        assert_eq!(&wire[..n], b"test");
    }
    let (mut card, n) = setup.begin_card(&mut proof).unwrap();
    assert_eq!(&proof[..n], decode_hex("6e3e560916763faa"));
    proof[0] ^= 1;
    assert!(matches!(setup.begin_host(&proof[..n]), Err(INVALID)));
    proof[0] ^= 1;
    let mut host = setup.begin_host(&proof[..n]).unwrap();
    let mut command = [0; 32];
    let n = host.external_command(0x84, 0x03, &mut command).unwrap();
    card.external_accept([0x84, 0x82, 0x03, 0], &command[..n])
        .unwrap();
    host.external_finish(0x9000).unwrap();
    for protection in [ResponseSecurity::Mac, ResponseSecurity::Encryption] {
        host.begin_rmac(protection).unwrap();
        card.begin_rmac(protection).unwrap();
        let mut header = [0x80, 0xca, 1, 2];
        assert_eq!(
            host.protect_command(&mut header, b"query", &mut [0; 1]),
            Err(LIMIT)
        );
        assert_eq!(header, [0x80, 0xca, 1, 2]);
        exchange(&mut host, &mut card);
        host.end_rmac().unwrap();
        card.end_rmac().unwrap();
    }
    host.abort().unwrap();
    assert_eq!(host.begin_rmac(ResponseSecurity::Mac), Err(INVALID));
    card.clear().unwrap();
}

fn check_certificates() {
    use super::scp11_certificates::{
        CertificateExtension, CertificateFormat, CertificateStore, GpAnchor, GpCertificate,
        GpUsage, Implementation,
    };
    let options = Implementation::parse(&[0xfb, 7]).unwrap();
    assert_eq!(
        (options.variants, options.capabilities, options.mode),
        (7, 46, Mode::S16)
    );
    let encoded = decode_hex("bf2106300100300101");
    let store = CertificateStore::parse(&encoded, 2).unwrap();
    assert_eq!(store.format, CertificateFormat::X509);
    assert_eq!(store.chain().unwrap(), [&encoded[3..6], &encoded[6..]]);
    assert_eq!(CertificateStore::parse(&encoded, 1).err(), Some(LIMIT));
    let oid = decode_hex("2a864886fc6b64000a020002");
    assert!(matches!(
        CertificateExtension::parse(&oid, true, &[4, 1, 3]),
        Ok(CertificateExtension::SubjectId([3]))
    ));
    assert_eq!(
        CertificateExtension::parse(&oid, false, &[4, 1, 3]).err(),
        Some(INVALID)
    );
    let mut fixture = include_str!("scp11-gp.hex").lines().map(decode_hex);
    let cert = fixture.next().unwrap();
    let issuer = fixture.next().unwrap();
    let parsed = GpCertificate::parse(&cert).unwrap();
    assert_eq!(parsed.usage, GpUsage::KeyAgreement);
    assert_eq!(parsed.signed_data, &cert[4..cert.len() - 67]);
    assert_eq!(parsed.effective_date, None);
    let mut work = u32::MAX;
    let hash = super::hashing::Algorithm::Sha256;
    parsed
        .verify_signature(Curve::P256, hash, &issuer, &mut work)
        .unwrap();
    assert!(work < u32::MAX);
    assert_eq!(
        parsed.verify_signature(Curve::P256, hash, &issuer, &mut 0),
        Err(LIMIT)
    );
    let mut gp = vec![0xbf, 0x21, 0x81, 0xa5];
    gp.extend_from_slice(&cert);
    let store = CertificateStore::parse(&gp, 1).unwrap();
    let anchor = GpAnchor {
        curve: Curve::P256,
        identifier: &[2],
        public_key: &issuer,
    };
    let leaf = store
        .authorize_gp(anchor, &[3], 20311231, &mut work)
        .unwrap();
    assert_eq!(leaf.subject, &[3]);
    assert_eq!(leaf.public_key, issuer);
    assert_eq!(
        store.authorize_gp(anchor, &[3], 20320101, &mut work).err(),
        Some(INVALID)
    );
}

fn check_11(enabled: bool) {
    use super::scp11::{AidRule, Authorizations, MemoryKind, StoreDataFormat};
    let value = decode_hex("e30c9005a000000151c503800000ef0b820201008b0200de8c0153");
    let parsed = Authorizations::parse(&value);
    if enabled {
        check_certificates();
        let rules = parsed.unwrap();
        assert_eq!(
            Authorizations::parse(&value[..value.len() - 1]).err(),
            Some(INVALID)
        );
        let aid = decode_hex("a00000015142");
        rules.check_aid(AidRule::Application, &aid).unwrap();
        assert_eq!(rules.check_aid(AidRule::Delete, &aid), Err(INVALID));
        rules.check_privileges([0x80, 0, 0]).unwrap();
        assert_eq!(rules.check_privileges([0x80, 0, 1]), Err(INVALID));
        rules.check_memory(MemoryKind::Volatile, Some(256)).unwrap();
        assert_eq!(rules.check_memory(MemoryKind::Volatile, None), Err(INVALID));
        rules
            .check_store_data(StoreDataFormat::Tlv, &[0x53, 0])
            .unwrap();
        assert_eq!(
            rules.check_store_data(StoreDataFormat::Tlv, &[0x54, 0]),
            Err(INVALID)
        );
    } else {
        assert_eq!(parsed.err(), Some(UNSUPPORTED));
    }
    // Fixed P-256 points G and 2G for the local transcript only.
    let g = decode_hex(concat!(
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
    ));
    let twice = decode_hex(concat!(
        "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
        "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
    ));
    let mut one = [0; 32];
    one[31] = 1;
    let mut two = one;
    two[31] = 2;
    let curve = Curve::P256;
    assert_eq!(curve.ec_layout().is_some(), enabled);
    let auth = AuthCommand {
        curve,
        variant: Variant::C,
        key_version: 0x11,
        key_usage: 0x3c,
        key_length: 16,
        host_id: &[],
        ca_klcc_id: &[],
        ephemeral_public: &g,
    };
    if !enabled {
        assert_eq!(auth.encoded_size(), Err(UNSUPPORTED));
        return;
    }
    let mut command = vec![0; auth.encoded_size().unwrap()];
    let sent = auth.encode(&mut command).unwrap();
    let transcript = Transcript::new(curve, auth.key_version, sent);
    let settings = Settings {
        mode: Mode::S8,
        work_units: u32::MAX,
        sin_or_group: &[],
        sdin: &[],
    };
    let requirements = transcript.requirements(settings).unwrap();
    assert_eq!(
        (
            requirements.key_length,
            requirements.scratch_bytes,
            requirements.reply_bytes
        ),
        (16, 67, 86)
    );
    let card_keys = CardKeys {
        trusted_host: &twice,
        static_private: &one,
        ephemeral_private: &[],
        card_public: &g,
    };
    let host_keys = HostKeys {
        trusted_card: &g,
        static_private: &two,
        ephemeral_private: &one,
    };
    let mut response = vec![0xa5; requirements.reply_bytes];
    assert!(matches!(
        transcript.card_reply(settings, card_keys, None, &mut response),
        Err(ARGUMENT)
    ));
    assert_eq!(response, [0xa5; 86]);
    let mut calls = 0;
    let policy = |header: [u8; 4], data: &[u8]| {
        calls += 1;
        header == [0x80, 0xca, 1, 2] && data == b"query"
    };
    let (card, n) = transcript
        .card_reply(settings, card_keys, Some(Box::new(policy)), &mut response)
        .unwrap();
    assert_eq!(n, response.len());
    use super::scp11::{Agreement, Role};
    let mut material = [0; 80];
    let mut work = u32::MAX;
    let agreement = Agreement {
        curve,
        variant: Variant::C,
        role: Role::Host,
        static_private: &two,
        ephemeral_private: &one,
        peer_static: &g,
        peer_ephemeral: &[],
    };
    agreement
        .derive_into(&[0x3c, 0x88, 16], &mut material, &mut work)
        .unwrap();
    assert!(work < u32::MAX);
    assert!(transcript
        .verify_receipt(&material[..16], &response)
        .unwrap());
    let receipt = curve.parse_response(&response).unwrap().receipt;
    let mut sender = transcript
        .messaging(Role::Host, Mode::S8, &material, receipt, None)
        .unwrap();
    let mut peer = transcript
        .messaging(
            Role::Card,
            Mode::S8,
            &material,
            receipt,
            Some(Box::new(|_, body| body == b"query")),
        )
        .unwrap();
    material.fill(0);
    exchange(&mut sender, &mut peer);
    response[n - 1] ^= 1;
    assert!(matches!(
        transcript.host_confirm(settings, host_keys, &response, 0x9000),
        Err(INVALID)
    ));
    response[n - 1] ^= 1;
    assert!(matches!(
        transcript.host_confirm(
            Settings {
                work_units: 0,
                ..settings
            },
            host_keys,
            &response,
            0x9000
        ),
        Err(LIMIT)
    ));
    let mut host = transcript
        .host_confirm(settings, host_keys, &response, 0x9000)
        .unwrap();
    assert_eq!(host.begin_rmac(ResponseSecurity::Mac), Err(ARGUMENT));
    // Moving the session must preserve the native callback and its context.
    let mut card = Box::new(card);
    exchange(&mut host, &mut card);
    let mut header = [0x80, 0xca, 1, 2];
    let mut wire = [0; 64];
    let n = host
        .protect_command(&mut header, b"deny", &mut wire)
        .unwrap();
    let mut out = [0xa5; 64];
    assert_eq!(
        card.unprotect_command(&mut header, &wire[..n], &mut out),
        Err(INVALID)
    );
    assert_eq!(
        card.protect_response(0x9000, b"denied", &mut wire),
        Err(INVALID)
    );
    drop(card);
    assert_eq!(calls, 2);
    host.abort().unwrap();
    assert_eq!(
        host.protect_command(&mut header, b"deny", &mut wire),
        Err(INVALID)
    );

    let auth = AuthCommand {
        variant: Variant::B,
        ..auth
    };
    let sent = auth.encode(&mut command).unwrap();
    let transcript = Transcript::new(curve, auth.key_version, sent);
    let card_keys = CardKeys {
        trusted_host: &[],
        ephemeral_private: &two,
        card_public: &twice,
        ..card_keys
    };
    let host_keys = HostKeys {
        static_private: &[],
        ..host_keys
    };
    let settings = Settings {
        mode: Mode::S16,
        ..settings
    };
    let (mut card, n) = transcript
        .card_reply(settings, card_keys, None, &mut response)
        .unwrap();
    let mut host = transcript
        .host_confirm(settings, host_keys, &response[..n], 0x9000)
        .unwrap();
    exchange(&mut host, &mut card);
}
