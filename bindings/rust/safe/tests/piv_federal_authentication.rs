// SPDX-License-Identifier: GPL-2.0-or-later
#![cfg(all(
    tc_capability = "piv-federal-authenticate",
    tc_capability = "piv-select",
    tc_capability = "piv-pin-verify",
    tc_capability = "piv-key-proof-rsa2048-pkcs1v15",
    tc_capability = "rsa2048-pkcs1v15-verify-sha256",
    tc_rsa_verify_pss,
    tc_rsa_pss_public = "3072",
    tc_capability = "x509-signature-native-message",
    tc_capability = "x509-signature-native-digest",
    tc_capability = "x509-path-discover",
    tc_capability = "x509-trust-anchor-from-certificate",
    tc_capability = "piv-security-digest-sha256",
    tc_capability = "tlv-read-iso7816",
    tc_capability = "sha256"
))]

use core::num::NonZeroUsize;
#[cfg(tc_capability = "piv-federal-authenticate-pin")]
use tiny_crypto_rust::piv::federal_authentication::PivAuthentication;
#[cfg(tc_federal_biometric)]
use tiny_crypto_rust::piv::federal_authentication::{
    AuthenticatedCredential, BiometricBuffer, BiometricReads,
};
use tiny_crypto_rust::{
    cms::path::{
        trust::{Options, Scratch as CmsScratch},
        SignerWorkspace,
    },
    gzip,
    piv::{
        federal_authentication::{AuthenticationError, Check, Execution, Policy, Reads, Scratch},
        key_proof::{RsaPadding, WorkBudget, Workspace as ProofWorkspace},
        CardError, Interface, LengthFormat, Link, LinkOptions, LinkWorkspace, PinReference,
        Transport, TransportError, SHORT_COMMAND_SCRATCH_BYTES,
    },
    tlv::{Iso7816, Limits},
    x509::{
        crl_index::{Index, RecordSlot},
        path::{
            AnchorRecord, CandidateSource, CertificateDer, PathCapacity, PathOptions, PathStorage,
            PathWorkspace, SearchWorkspace,
        },
        revocation::{self, DeltaPolicy, OrderPolicy},
        trust::{
            Context, Evidence, EvidencePolicy, Policy as TrustPolicy, Scratch as TrustScratch,
        },
        trust_anchor::from_certificate_der,
        CertificateWorkspace, NativeVerifier, PublicKey, SignatureBudget, SignatureInput, UtcTime,
    },
    Entropy, EntropyError, Error,
};
#[cfg(tc_capability = "x509-revocation-ocsp")]
use tiny_crypto_rust::{
    piv::federal_authentication::CertificateOcsp,
    x509::revocation::{LeafOcspEvidence, OcspResponse},
};

const LIMITS: Limits = Limits {
    max_input: 16_384,
    max_value: 16_384,
    max_elements: 256,
    max_depth: 24,
};
const CAPACITY: PathCapacity = PathCapacity {
    frames: 24,
    extension_oids: 32,
    name_scalars: 128,
    name_attributes: 16,
    policy_nodes: 64,
    policy_edges: 128,
    policy_expected: 128,
    policy_mappings: 16,
    policies: 32,
    certificates: 3,
};
const WORK: usize = 20_000_000;

#[cfg(tc_capability = "x509-revocation-ocsp")]
fn leaf_ocsp<'der, 'scratch>(
    response: &'der [u8],
    slots: &'scratch mut [OcspResponse<'der>],
) -> LeafOcspEvidence<'der, 'scratch> {
    LeafOcspEvidence {
        response,
        slots,
        max_responses: NonZeroUsize::new(16).unwrap(),
        max_certificates: 4,
    }
}

fn check_card2_mapping(mapping: tiny_crypto_rust::piv::objects::security::DataGroupMap<'_>) {
    let ids: Vec<_> = mapping
        .entries()
        .map(|entry| entry.unwrap().container_id)
        .collect();
    assert_eq!(
        ids,
        [0xdb00, 0x3000, 0x6010, 0x3001, 0x6030, 0x6050, 0x6060]
    );
}

fn hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

struct RecordedEntropy<'a>(&'a [u8], usize);

impl Entropy for RecordedEntropy<'_> {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        let (bytes, remaining) = self.0.split_at_checked(output.len()).ok_or(EntropyError)?;
        output.copy_from_slice(bytes);
        self.0 = remaining;
        self.1 += 1;
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    Good,
    #[cfg(tc_federal_biometric)]
    Biometrics,
    #[cfg(tc_federal_biometric)]
    BiometricsWithoutPin,
    #[cfg(tc_federal_biometric)]
    TamperedBiometric,
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    GoodOcsp,
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    WrongOcsp,
    #[cfg(all(
        tc_capability = "x509-revocation-ocsp",
        tc_capability = "piv-federal-authenticate-pin"
    ))]
    WrongPinOcsp,
    NoPin,
    #[cfg(tc_capability = "piv-federal-authenticate-pin")]
    PinRequestedWithoutPin,
    WrongDigest,
    WrongChuidDigest,
    UnknownDigestTarget,
    WrongProof,
    GzipOutputLimit,
    PlainContactless,
}

#[cfg(all(
    tc_federal_biometric,
    tc_capability = "piv-biometric-authenticate-fingerprint"
))]
const FIRST_BIOMETRIC: (u16, u32) = (0x6010, 0x5fc103);
#[cfg(all(
    tc_federal_biometric,
    not(tc_capability = "piv-biometric-authenticate-fingerprint")
))]
const FIRST_BIOMETRIC: (u16, u32) = (0x6030, 0x5fc108);

#[cfg(tc_federal_biometric)]
fn check_biometrics(receipt: &AuthenticatedCredential<'_>, trace: &str) {
    use tiny_crypto_rust::piv::{biometric_authentication::RecordFormat, objects::cbeff::Envelope};

    for (tag, biometric, format) in [
        #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
        (
            "5fc103",
            receipt.fingerprint().unwrap(),
            RecordFormat::FingerprintTemplate,
        ),
        #[cfg(tc_capability = "piv-biometric-authenticate-face-piv")]
        (
            "5fc108",
            receipt.face().unwrap(),
            RecordFormat::PivFaceImage,
        ),
    ] {
        let prefix = format!("object {tag} ");
        let response = hex(trace
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap());
        let outer = Iso7816::read(&response, LIMITS).unwrap();
        let obj = Iso7816::read(outer.value(), LIMITS).unwrap();
        let original = Envelope::read(obj.value()).unwrap();
        assert_eq!(biometric.format(), format);
        assert_eq!(biometric.record(), original.record);
        assert_eq!(biometric.signed_content(), original.signed_content);
        assert_eq!(biometric.signer().der(), receipt.chuid().signer().der());
        assert_eq!(biometric.signer().evidence(), Evidence::Covered);
    }
}

struct Replay<'a> {
    trace: &'a str,
    challenge: &'a [u8],
    proof: &'a [u8],
    mode: Mode,
    pin: Vec<u8>,
    verified: bool,
    sent: Vec<u32>,
    pending: Vec<u8>,
    offset: usize,
    proof_command: Vec<u8>,
    proof_commands: usize,
}

impl Replay<'_> {
    fn reply(output: &mut [u8], data: &[u8], status: [u8; 2]) -> Result<usize, TransportError> {
        let len = data.len() + 2;
        let output = output.get_mut(..len).ok_or(TransportError)?;
        output[..data.len()].copy_from_slice(data);
        output[data.len()..].copy_from_slice(&status);
        Ok(len)
    }

    fn chunk(&mut self, output: &mut [u8], max: u8) -> Result<usize, TransportError> {
        let length = if max == 0 { 256 } else { usize::from(max) };
        let end = (self.offset + length).min(self.pending.len());
        let remaining = self.pending.len() - end;
        let status = if remaining == 0 {
            [0x90, 0]
        } else {
            [0x61, u8::try_from(remaining).unwrap_or(0)]
        };
        let result = Self::reply(output, &self.pending[self.offset..end], status)?;
        self.offset = end;
        Ok(result)
    }

    fn begin(
        &mut self,
        output: &mut [u8],
        data: Vec<u8>,
        max: u8,
    ) -> Result<usize, TransportError> {
        self.pending = data;
        self.offset = 0;
        self.chunk(output, max)
    }
}

impl Transport for Replay<'_> {
    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, TransportError> {
        match command {
            [0, 0xa4, 4, 0, 11, 0xa0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0, 0] => {
                let value = self
                    .trace
                    .lines()
                    .find_map(|line| line.strip_prefix("select "))
                    .ok_or(TransportError)?;
                Self::reply(response, &hex(value), [0x90, 0])
            }
            [0, 0x20, 0, 0x80] => Self::reply(
                response,
                &[],
                if self.verified {
                    [0x90, 0]
                } else {
                    [0x63, 0xc7]
                },
            ),
            [0, 0x20, 0, 0x80, 8, pin @ ..] if pin == self.pin => {
                self.verified = true;
                Self::reply(response, &[], [0x90, 0])
            }
            [0, 0xcb, 0x3f, 0xff, outer, 0x5c, tag_len, rest @ ..]
                if usize::from(*tag_len) + 1 == rest.len() && *outer == *tag_len + 2 =>
            {
                let (le, tag) = rest.split_last().ok_or(TransportError)?;
                let id = tag
                    .iter()
                    .fold(0u32, |id, &byte| (id << 8) | u32::from(byte));
                self.sent.push(id);
                if matches!(id, 0x5fc103 | 0x5fc108 | 0x5fc109) && !self.verified {
                    return Self::reply(response, &[], [0x69, 0x82]);
                }
                let prefix = format!("object {id:x} ");
                let encoded = self
                    .trace
                    .lines()
                    .find_map(|line| line.strip_prefix(&prefix))
                    .ok_or(TransportError)?;
                let mut value = hex(encoded);
                if self.mode == Mode::WrongDigest && id == 0x5fc107 {
                    *value.last_mut().ok_or(TransportError)? ^= 1;
                }
                if self.mode == Mode::WrongChuidDigest && id == 0x5fc106 {
                    // Swap the first two group numbers while keeping the signed LDS intact.
                    assert_eq!(&value[4..12], &[0xba, 0x15, 1, 0xdb, 0, 2, 0x30, 0]);
                    value.swap(6, 9);
                }
                if self.mode == Mode::UnknownDigestTarget && id == 0x5fc106 {
                    // The first BA entry maps group 1 to DB00.
                    assert_eq!(&value[4..9], &[0xba, 0x15, 1, 0xdb, 0]);
                    value[7] = 0xda;
                }
                #[cfg(tc_federal_biometric)]
                if self.mode == Mode::TamperedBiometric && id == FIRST_BIOMETRIC.1 {
                    *value.last_mut().ok_or(TransportError)? ^= 1;
                }
                self.begin(response, value, *le)
            }
            [0, 0xc0, 0, 0, max] if self.offset < self.pending.len() => self.chunk(response, *max),
            [cla @ (0 | 0x10), 0x87, 0x07, 0x9e, len, rest @ ..] => {
                self.proof_commands += 1;
                let len = usize::from(*len);
                let data = rest.get(..len).ok_or(TransportError)?;
                self.proof_command.extend_from_slice(data);
                if *cla == 0x10 {
                    if rest.len() != len {
                        return Err(TransportError);
                    }
                    return Self::reply(response, &[], [0x90, 0]);
                }
                let outer =
                    Iso7816::read(&self.proof_command, LIMITS).map_err(|_| TransportError)?;
                let command_value = outer
                    .value()
                    .strip_prefix(&[0x82, 0])
                    .ok_or(TransportError)?;
                let challenge = Iso7816::read(command_value, LIMITS).map_err(|_| TransportError)?;
                if rest.len() != len + 1
                    || outer.header().tag() != [0x7c]
                    || outer.encoded().len() != self.proof_command.len()
                    || challenge.header().tag() != [0x81]
                    || challenge.encoded().len() != command_value.len()
                    || challenge.value() != self.challenge
                {
                    return Err(TransportError);
                }
                let mut proof = self.proof.to_vec();
                if self.mode == Mode::WrongProof {
                    *proof.last_mut().ok_or(TransportError)? ^= 1;
                }
                self.begin(response, proof, rest[len])
            }
            _ => Err(TransportError),
        }
    }
}

#[test]
#[ignore = "requires captured Federal PIV SD 33 Card 2 objects and proof"]
fn checks_genuine_federal_piv_objects_and_9e_proof_on_one_link() {
    let root = std::path::PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").unwrap());
    let read = |name: &str| std::fs::read(root.join(name)).unwrap();
    let trace =
        std::fs::read_to_string(root.join("piv/sm_captures/fixtures/sd33_card2.txt")).unwrap();
    let mut proof_record = trace
        .lines()
        .find_map(|line| line.strip_prefix("authenticate 07 9e 81 "))
        .unwrap()
        .split_ascii_whitespace();
    let challenge = hex(proof_record.next().unwrap());
    let proof = hex(proof_record.next().unwrap());
    let pin = trace
        .lines()
        .find_map(|line| line.strip_prefix("reference 80 "))
        .unwrap()
        .split_ascii_whitespace()
        .next()
        .map(hex)
        .unwrap();
    let digits = pin.split(|&byte| byte == 0xff).next().unwrap();

    let issuer = read("x509/ocsp/sd33/card01_issuer.der");
    let crl = read("x509/crl/sd33/RSA3072IssuingCA.crl");
    let expected_card = read("x509/piv/sd33/card01_card_auth_cert.der");
    let mut parser = CertificateWorkspace::<24, 32>::new();
    // SD 33 publishes the issuing CA without its root.
    let anchors = [AnchorRecord::new(
        from_certificate_der(&issuer, LIMITS, &mut parser).unwrap(),
    )];
    let candidates = [CertificateDer::new(&issuer)];
    let source = CandidateSource {
        candidates: &candidates,
        anchors: &anchors,
    };
    let mut slots = [RecordSlot::new()];
    let mut index = Index::new(&mut slots);
    index
        .push_der(&crl, LIMITS, &mut parser, &mut { WORK })
        .unwrap();
    let at = UtcTime::new(2026, 9, 29, 18, 0, 0).unwrap();
    let trust = TrustPolicy {
        certificate: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, WORK),
        revocation: revocation::Options {
            signer_policy: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, WORK),
            max_candidate_bytes: LIMITS.max_input,
            delta_policy: DeltaPolicy::CompleteOnly,
            order_policy: OrderPolicy::Number,
            clock_skew_seconds: 0,
            max_age_seconds: 0,
        },
        evidence: EvidencePolicy::Required,
        max_candidates: 8,
    };
    let card_trust = Context::new(source, &index, trust).unwrap();
    // The recorded GZIP certificate fits as encoded but exceeds this limit as DER.
    const GZIP_OUTPUT_LIMIT: usize = 1600;
    assert!(expected_card.len() > GZIP_OUTPUT_LIMIT);
    let mut limited_policy = trust;
    limited_policy.certificate.parsing.max_input = GZIP_OUTPUT_LIMIT;
    let limited_card_trust = Context::new(source, &index, limited_policy).unwrap();
    let content_trust = Context::new(source, &index, trust).unwrap();
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    let empty = Index::new(&mut []);
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    let ocsp_trust = Context::new(source, &empty, trust).unwrap();
    #[cfg(tc_capability = "x509-revocation-ocsp")]
    let (response, wrong) = (
        read("x509/ocsp/sd33/card01_response.der"),
        read("x509/ocsp/sd33/card02_response.der"),
    );

    for mode in [
        Mode::Good,
        #[cfg(tc_federal_biometric)]
        Mode::Biometrics,
        #[cfg(tc_federal_biometric)]
        Mode::BiometricsWithoutPin,
        #[cfg(tc_federal_biometric)]
        Mode::TamperedBiometric,
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        Mode::GoodOcsp,
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        Mode::WrongOcsp,
        #[cfg(all(
            tc_capability = "x509-revocation-ocsp",
            tc_capability = "piv-federal-authenticate-pin"
        ))]
        Mode::WrongPinOcsp,
        Mode::NoPin,
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        Mode::PinRequestedWithoutPin,
        Mode::WrongDigest,
        Mode::WrongChuidDigest,
        Mode::UnknownDigestTarget,
        Mode::WrongProof,
        Mode::GzipOutputLimit,
        Mode::PlainContactless,
    ] {
        let mut transport = Replay {
            trace: &trace,
            challenge: &challenge,
            proof: &proof,
            mode,
            pin: pin.clone(),
            verified: false,
            sent: Vec::new(),
            pending: Vec::new(),
            offset: 0,
            proof_command: Vec::new(),
            proof_commands: 0,
        };
        let mut workspace = LinkWorkspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let interface = if mode == Mode::PlainContactless {
            Interface::Contactless
        } else {
            Interface::Contact
        };
        let mut link = Link::new(
            &mut workspace,
            &mut transport,
            &mut command,
            LinkOptions::new(
                interface,
                LengthFormat::Short,
                NonZeroUsize::new(256).unwrap(),
            ),
        )
        .unwrap();
        link.select_piv(&mut [0; 256]).unwrap();
        let skip_pin = matches!(mode, Mode::NoPin | Mode::PlainContactless);
        #[cfg(tc_federal_biometric)]
        let skip_pin = skip_pin || mode == Mode::BiometricsWithoutPin;
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let skip_pin = skip_pin || mode == Mode::PinRequestedWithoutPin;
        if !skip_pin {
            link.verify_pin(PinReference::Application, digits, 3)
                .unwrap();
        }

        let mut arena = (0..CAPACITY.storage_len().unwrap())
            .map(|_| PathStorage::new())
            .collect::<Vec<_>>();
        let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
        let mut search = SearchWorkspace::<3>::new();
        let mut revocation = revocation::Workspace::<1, 4, 3, 32>::new();
        let mut held = [const { CertificateDer::new(&[]) }; 3];
        let mut signer = SignerWorkspace::<8>::new();
        let mut native = NativeVerifier::default();
        let mut entropy = RecordedEntropy(&challenge[challenge.len() - 32..], 0);
        let mut mapped = vec![0; LIMITS.max_input];
        let mut card_bytes = [0; 2048];
        let mut card_der = [0xa5; 4096];
        let mut chuid = [0; 4096];
        let mut security = [0; 4096];
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let mut piv_response = [0; 2048];
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let mut piv_der = [0; 4096];
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let pin_requested = mode == Mode::PinRequestedWithoutPin;
        #[cfg(all(
            tc_capability = "x509-revocation-ocsp",
            tc_capability = "piv-federal-authenticate-pin"
        ))]
        let pin_requested = pin_requested || mode == Mode::WrongPinOcsp;
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let mut card_slots = [const { OcspResponse::new(&[]) }; 3];
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let card_ocsp = match mode {
            Mode::GoodOcsp => Some(leaf_ocsp(&response, &mut card_slots)),
            Mode::WrongOcsp => Some(leaf_ocsp(&wrong, &mut card_slots)),
            #[cfg(tc_capability = "piv-federal-authenticate-pin")]
            Mode::WrongPinOcsp => Some(leaf_ocsp(&response, &mut card_slots)),
            _ => None,
        };
        #[cfg(all(
            tc_capability = "x509-revocation-ocsp",
            tc_capability = "piv-federal-authenticate-pin"
        ))]
        let mut pin_slots = [const { OcspResponse::new(&[]) }; 3];
        #[cfg(all(
            tc_capability = "x509-revocation-ocsp",
            tc_capability = "piv-federal-authenticate-pin"
        ))]
        let pin_ocsp = (mode == Mode::WrongPinOcsp).then(|| leaf_ocsp(&wrong, &mut pin_slots));
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let pin_trust = &card_trust;
        #[cfg(all(
            tc_capability = "x509-revocation-ocsp",
            tc_capability = "piv-federal-authenticate-pin"
        ))]
        let pin_trust = if pin_ocsp.is_some() {
            &ocsp_trust
        } else {
            pin_trust
        };
        let mode_card_trust = if mode == Mode::GzipOutputLimit {
            &limited_card_trust
        } else {
            &card_trust
        };
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let mode_card_trust = if card_ocsp.is_some() {
            &ocsp_trust
        } else {
            mode_card_trust
        };
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let authenticate = Link::authenticate_federal_piv_with_ocsp;
        #[cfg(not(tc_capability = "x509-revocation-ocsp"))]
        let authenticate = Link::authenticate_federal_piv;
        let reads = Reads {
            certificate: &mut card_bytes,
            decoded_certificate: &mut card_der,
            #[cfg(tc_capability = "piv-federal-authenticate-pin")]
            piv_authentication: pin_requested.then_some(PivAuthentication {
                trust: pin_trust,
                rsa_padding: RsaPadding::Pkcs1v15,
                response: &mut piv_response,
                decoded_certificate: &mut piv_der,
            }),
            chuid: &mut chuid,
            security: &mut security,
            joined_lds: &mut [],
            mapped: &mut mapped,
        };
        #[cfg(all(
            tc_federal_biometric,
            tc_capability = "piv-biometric-authenticate-fingerprint"
        ))]
        let mut fingerprint = vec![0; LIMITS.max_input];
        #[cfg(all(
            tc_federal_biometric,
            tc_capability = "piv-biometric-authenticate-face-piv"
        ))]
        let mut face = vec![0; LIMITS.max_input];
        #[cfg(tc_federal_biometric)]
        let request_biometrics = matches!(
            mode,
            Mode::Biometrics | Mode::BiometricsWithoutPin | Mode::TamperedBiometric
        );
        #[cfg(all(tc_federal_biometric, tc_capability = "x509-revocation-ocsp"))]
        let request_biometrics = request_biometrics || mode == Mode::GoodOcsp;
        #[cfg(tc_federal_biometric)]
        let reads = reads.with_biometrics(BiometricReads {
            #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
            fingerprint: request_biometrics.then_some(BiometricBuffer::new(&mut fingerprint)),
            #[cfg(tc_capability = "piv-biometric-authenticate-face-piv")]
            face: request_biometrics.then_some(BiometricBuffer::new(&mut face)),
        });
        let result = authenticate(
            &mut link,
            reads,
            Policy {
                card: mode_card_trust,
                content: &content_trust,
                rsa_padding: RsaPadding::Pkcs1v15,
                cms: Options {
                    verification: Default::default(),
                    max_candidate_bytes: LIMITS.max_input,
                },
            },
            Scratch {
                certificate: &mut parser,
                gzip: &mut gzip::Workspace::new(),
                proof: &mut ProofWorkspace::new(),
                cms: CmsScratch {
                    trust: TrustScratch {
                        validation: &mut validation,
                        search: &mut search,
                        revocation: &mut revocation,
                        held_path: &mut held,
                    },
                    signer: &mut signer,
                    signature: &mut [],
                },
            },
            Execution {
                signature_work: &mut SignatureBudget::new(WORK),
                proof_work: &mut WorkBudget::new(1_000_000),
                gzip_work: &mut gzip::WorkBudget::new(1_000_000),
                entropy: &mut entropy,
                now: || Ok(at),
            },
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            CertificateOcsp {
                card_authentication: card_ocsp,
                #[cfg(tc_capability = "piv-federal-authenticate-pin")]
                piv_authentication: pin_ocsp,
            },
            |input: SignatureInput<'_>, key: &PublicKey<'_>, work: &mut SignatureBudget| match input
            {
                SignatureInput::Message(message) => native.verify_message(message, key, work),
                SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
            },
        );
        match mode {
            #[cfg(tc_federal_biometric)]
            Mode::Biometrics => check_biometrics(&result.unwrap(), &trace),
            #[cfg(tc_federal_biometric)]
            Mode::BiometricsWithoutPin => assert!(matches!(
                result, Err(AuthenticationError::Read { container, error: CardError::Refused })
                if container == FIRST_BIOMETRIC.0
            )),
            #[cfg(tc_federal_biometric)]
            Mode::TamperedBiometric => assert!(matches!(
                result, Err(AuthenticationError::Digest { container, error: Error::Invalid })
                if container == FIRST_BIOMETRIC.0
            )),
            Mode::Good => {
                let receipt = result.unwrap();
                assert_eq!(receipt.card().certificate().der(), expected_card);
                assert_eq!(receipt.card().certificate().evidence(), Evidence::Covered);
                assert_eq!(receipt.chuid().signer().evidence(), Evidence::Covered);
                assert_eq!(receipt.security().signer().evidence(), Evidence::Covered);
                check_card2_mapping(receipt.security().mapping());
                #[cfg(all(
                    tc_federal_biometric,
                    tc_capability = "piv-biometric-authenticate-fingerprint"
                ))]
                assert!(receipt.fingerprint().is_none());
                #[cfg(all(
                    tc_federal_biometric,
                    tc_capability = "piv-biometric-authenticate-face-piv"
                ))]
                assert!(receipt.face().is_none());
            }
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            Mode::GoodOcsp => {
                let receipt = result.unwrap();
                #[cfg(tc_federal_biometric)]
                check_biometrics(&receipt, &trace);
                assert_eq!(receipt.card().certificate().der(), expected_card);
                assert_eq!(receipt.card().certificate().evidence(), Evidence::Covered);
            }
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            Mode::WrongOcsp => assert!(matches!(
                result,
                Err(AuthenticationError::Trust {
                    check: Check::CardCertificate,
                    rejection: tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                        certificate_index: 0,
                    }
                })
            )),
            #[cfg(all(
                tc_capability = "x509-revocation-ocsp",
                tc_capability = "piv-federal-authenticate-pin"
            ))]
            Mode::WrongPinOcsp => assert!(matches!(
                result,
                Err(AuthenticationError::Trust {
                    check: Check::PivAuthentication,
                    rejection: tiny_crypto_rust::x509::trust::Rejection::MissingEvidence {
                        certificate_index: 0,
                    }
                })
            )),
            #[cfg(tc_capability = "piv-federal-authenticate-pin")]
            Mode::PinRequestedWithoutPin => assert!(matches!(
                result,
                Err(AuthenticationError::PinProof(CardError::Refused))
            )),
            Mode::NoPin => assert!(matches!(
                result,
                Err(AuthenticationError::Read {
                    container: 0x6010,
                    error: CardError::Refused
                })
            )),
            Mode::WrongDigest => assert!(matches!(
                result,
                Err(AuthenticationError::Digest {
                    container: 0xdb00,
                    error: Error::Invalid
                })
            )),
            Mode::WrongChuidDigest => assert!(matches!(
                result,
                Err(AuthenticationError::Digest {
                    container: 0x3000,
                    error: Error::Invalid
                })
            )),
            Mode::UnknownDigestTarget => assert!(matches!(
                result,
                Err(AuthenticationError::Read {
                    container: 0xda00,
                    error: CardError::Library(Error::Unsupported)
                })
            )),
            Mode::WrongProof => assert!(matches!(
                result,
                Err(AuthenticationError::Proof(CardError::Library(
                    Error::Invalid
                )))
            )),
            Mode::GzipOutputLimit => {
                assert!(matches!(
                    result,
                    Err(AuthenticationError::Validation {
                        check: Check::CardCertificate,
                        error: Error::Limit,
                    })
                ));
                assert!(card_der[GZIP_OUTPUT_LIMIT..]
                    .iter()
                    .all(|&byte| byte == 0xa5));
            }
            Mode::PlainContactless => assert!(matches!(
                result,
                Err(AuthenticationError::Link(CardError::Refused))
            )),
        }
        drop(link);
        let proved_9e = match mode {
            Mode::Good | Mode::WrongProof => true,
            #[cfg(tc_federal_biometric)]
            Mode::Biometrics => true,
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            Mode::GoodOcsp => true,
            #[cfg(all(
                tc_capability = "x509-revocation-ocsp",
                tc_capability = "piv-federal-authenticate-pin"
            ))]
            Mode::WrongPinOcsp => true,
            _ => false,
        };
        assert_eq!(entropy.1, usize::from(proved_9e));
        match mode {
            #[cfg(tc_federal_biometric)]
            Mode::Biometrics => {
                assert!(transport.proof_commands >= 1);
                for tag in [0x5fc103, 0x5fc108] {
                    assert_eq!(transport.sent.iter().filter(|&&id| id == tag).count(), 1);
                }
            }
            #[cfg(tc_federal_biometric)]
            Mode::BiometricsWithoutPin => {
                assert_eq!(transport.proof_commands, 0);
                assert!(transport.sent.is_empty());
            }
            #[cfg(tc_federal_biometric)]
            Mode::TamperedBiometric => {
                assert_eq!(transport.proof_commands, 0);
                assert_eq!(transport.sent.last(), Some(&FIRST_BIOMETRIC.1));
            }
            Mode::Good | Mode::WrongProof => {
                assert!(transport.proof_commands >= 1);
                assert_eq!(
                    transport.sent,
                    [
                        0x5fc101, 0x5fc102, 0x5fc106, 0x5fc107, 0x5fc103, 0x5fc109, 0x5fc108, 0x7e,
                        0x5fc10c
                    ]
                );
            }
            Mode::WrongChuidDigest | Mode::UnknownDigestTarget => {
                assert_eq!(transport.proof_commands, 0);
                assert_eq!(transport.sent, [0x5fc101, 0x5fc102, 0x5fc106]);
            }
            Mode::NoPin | Mode::WrongDigest => {
                assert_eq!(transport.proof_commands, 0);
                assert_eq!(transport.sent, [0x5fc101, 0x5fc102, 0x5fc106, 0x5fc107]);
            }
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            Mode::GoodOcsp => assert!(transport.proof_commands >= 1),
            #[cfg(tc_capability = "x509-revocation-ocsp")]
            Mode::WrongOcsp => {
                assert_eq!(transport.proof_commands, 0);
                assert_eq!(transport.sent, [0x5fc101]);
            }
            #[cfg(all(
                tc_capability = "x509-revocation-ocsp",
                tc_capability = "piv-federal-authenticate-pin"
            ))]
            Mode::WrongPinOcsp => {
                assert!(transport.proof_commands >= 1);
                assert!(transport.sent.contains(&0x5fc105));
            }
            Mode::GzipOutputLimit => {
                assert_eq!(transport.proof_commands, 0);
                assert_eq!(transport.sent, [0x5fc101]);
            }
            #[cfg(tc_capability = "piv-federal-authenticate-pin")]
            Mode::PinRequestedWithoutPin => {
                assert_eq!(transport.proof_commands, 0);
                assert!(transport.sent.is_empty());
            }
            Mode::PlainContactless => {
                assert_eq!(transport.proof_commands, 0);
                assert!(transport.sent.is_empty());
            }
        }
    }
}

#[cfg(all(
    tc_piv_vci,
    tc_capability = "piv-sm-cs7",
    tc_capability = "piv-cvc-signer-authenticate",
    tc_capability = "piv-cvc-verify-p384",
    tc_capability = "piv-cvc-read",
    tc_capability = "piv-object-certificate-sm-signer-decode",
    tc_capability = "p384-ecdsa-verify-prehashed",
    tc_capability = "sha384"
))]
mod protected {
    use super::*;
    use std::{
        fs,
        io::{BufRead, BufReader, Write},
        path::{Path, PathBuf},
        process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    };
    use tiny_crypto_rust::{
        ec::KeyWorkspace,
        piv::{
            cvc::{
                authenticate_signer, Certificate, Chain, SignerProfile, Subject, VerificationCurve,
            },
            objects::certificate::{decode, DecodeProfile, RECOMMENDED_ENCODED_BYTES},
            secure::{
                SecureScratch, VciMode, COMMAND_SCRATCH_BYTES, DISCOVERY_RESPONSE_BYTES,
                KEY_RESPONSE_BYTES,
            },
            secure_messaging::{SessionStorage, Suite, Workspace},
        },
        x509::trust::OutcomeFor,
    };

    struct SimulatorBuild(PathBuf);

    impl SimulatorBuild {
        fn new() -> Self {
            let parent = Path::new(env!("CARGO_TARGET_TMPDIR"));
            fs::create_dir_all(parent).expect("create Cargo's integration test scratch directory");
            for suffix in 0.. {
                let path = parent.join(format!(
                    "piv-card-transport-{}-{suffix}",
                    std::process::id()
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!(
                        "create simulator build directory {}: {error}",
                        path.display()
                    ),
                }
            }
            unreachable!()
        }

        fn executable(&self) -> PathBuf {
            let checkout = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
            assert!(
                checkout.join("tests/support/piv_card_transport.c").is_file(),
                "use a complete tiny-crypto-c checkout or set PIV_TEST_CARD_TRANSPORT to a built simulator"
            );
            let cmake = std::env::var_os("CMAKE").unwrap_or_else(|| "cmake".into());
            let configure = Command::new(&cmake)
                // This separate simulator build always requests Release below.
                .env("CMAKE_CONFIGURATION_TYPES", "Release")
                .arg("-S")
                .arg(checkout)
                .arg("-B")
                .arg(&self.0)
                .args(["-DCMAKE_BUILD_TYPE=Release", "-DTINY_CRYPTO_BUILD_TESTS=ON"])
                .status()
                .expect("run CMake to configure the PIV simulator");
            assert!(
                configure.success(),
                "configure the PIV simulator: {configure}"
            );
            let build = Command::new(&cmake)
                .arg("--build")
                .arg(&self.0)
                .args([
                    "--config",
                    "Release",
                    "--target",
                    "piv_card_transport",
                    "--parallel",
                    "4",
                ])
                .status()
                .expect("run CMake to build the PIV simulator");
            assert!(build.success(), "build the PIV simulator: {build}");
            let filename = format!("piv_card_transport{}", std::env::consts::EXE_SUFFIX);
            [
                self.0.join(&filename),
                self.0.join("Release").join(&filename),
            ]
            .into_iter()
            .find(|path| path.is_file())
            .unwrap_or_else(|| panic!("find {filename} in {}", self.0.display()))
        }
    }

    impl Drop for SimulatorBuild {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct SimulatorChild(Child);

    impl Drop for SimulatorChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct Simulator {
        input: ChildStdin,
        output: BufReader<ChildStdout>,
        plain_reads: usize,
        protected_proofs: usize,
    }

    impl Transport for Simulator {
        fn exchange(&mut self, command: &[u8], output: &mut [u8]) -> Result<usize, TransportError> {
            match command {
                [0, 0xcb, ..] => self.plain_reads += 1,
                [0x0c, 0x87, 0x07, 0x9e, ..] => self.protected_proofs += 1,
                #[cfg(tc_capability = "piv-federal-authenticate-pin")]
                [0x0c, 0x87, 0x07, 0x9a, ..] => self.protected_proofs += 1,
                _ => {}
            }
            for byte in command {
                write!(self.input, "{byte:02x}").map_err(|_| TransportError)?;
            }
            writeln!(self.input).map_err(|_| TransportError)?;
            self.input.flush().map_err(|_| TransportError)?;
            let mut response = String::new();
            self.output
                .read_line(&mut response)
                .map_err(|_| TransportError)?;
            let encoded = response.trim_end();
            if encoded.len() % 2 != 0 || !encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(TransportError);
            }
            let bytes = hex(encoded);
            if bytes.len() < 2 || bytes.len() > output.len() {
                return Err(TransportError);
            }
            output[..bytes.len()].copy_from_slice(&bytes);
            Ok(bytes.len())
        }
    }

    #[test]
    #[ignore = "requires the SD 33 fixtures and a native PIV simulator build"]
    fn checks_federal_piv_over_the_captured_cs7_and_vci_session() {
        let root = std::path::PathBuf::from(std::env::var_os("TINY_CRYPTO_VECTOR_ROOT").unwrap());
        let fixture = root.join("piv/sm_captures/fixtures/sd33_card2.txt");
        let read = |name: &str| std::fs::read(root.join(name)).unwrap();
        let trace = std::fs::read_to_string(&fixture).unwrap();
        let mut session = trace
            .lines()
            .find_map(|line| line.strip_prefix("session 2e "))
            .unwrap()
            .split_ascii_whitespace();
        let scalar = hex(session.next().unwrap());
        let host: [u8; 8] = hex(session.next().unwrap()).try_into().unwrap();
        let reference = |prefix: &str| {
            trace
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .unwrap()
                .split_ascii_whitespace()
                .next()
                .map(hex)
                .unwrap()
        };
        let pairing: [u8; 8] = reference("reference 98 ").try_into().unwrap();
        let pin = reference("reference 80 ");
        let digits = pin.split(|&byte| byte == 0xff).next().unwrap();
        let challenge = trace
            .lines()
            .find_map(|line| line.strip_prefix("authenticate 07 9e 81 "))
            .unwrap()
            .split_ascii_whitespace()
            .next()
            .map(hex)
            .unwrap();

        let build;
        let executable = match std::env::var_os("PIV_TEST_CARD_TRANSPORT") {
            Some(path) => PathBuf::from(path),
            None => {
                build = SimulatorBuild::new();
                build.executable()
            }
        };
        let mut child = SimulatorChild(
            Command::new(&executable)
                .arg(&fixture)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap_or_else(|error| panic!("start {}: {error}", executable.display())),
        );
        let mut transport = Simulator {
            input: child.0.stdin.take().unwrap(),
            output: BufReader::new(child.0.stdout.take().unwrap()),
            plain_reads: 0,
            protected_proofs: 0,
        };
        let mut workspace = LinkWorkspace::new();
        let mut command = [0; SHORT_COMMAND_SCRATCH_BYTES];
        let mut link = Link::new(
            &mut workspace,
            &mut transport,
            &mut command,
            LinkOptions::new(
                Interface::Contactless,
                LengthFormat::Short,
                NonZeroUsize::new(256).unwrap(),
            ),
        )
        .unwrap();
        link.select_piv(&mut [0; 256]).unwrap();
        let mut sm_der = [0; 4096];
        let mut sm_response = [0; 4096];
        let sm_object = link
            .get_piv_data(&[0x5f, 0xc1, 0x22], &mut sm_response)
            .unwrap();
        let sm_decoded = decode(
            sm_object.encoded,
            DecodeProfile::PivSmSigner,
            RECOMMENDED_ENCODED_BYTES,
            &mut gzip::Workspace::new(),
            &mut gzip::WorkBudget::new(1_000_000),
            &mut sm_der,
        )
        .unwrap();

        let rsa_issuer = read("x509/ocsp/sd33/card01_issuer.der");
        let rsa_crl = read("x509/crl/sd33/RSA3072IssuingCA.crl");
        let sm_issuer = read("x509/ocsp/sd33/card04_issuer.der");
        let sm_crl = read("x509/crl/sd33/ECCP384IssuingCA.crl");
        let card_cvc = read("piv/vci_trust_anchors/card-2-direct/secure-messaging-cvc-7f21.bin");
        let Subject::Card(uuid) = Certificate::read(&card_cvc).unwrap().subject else {
            panic!("expected the captured Card 2 UUID");
        };
        let uuid = *uuid;
        let mut parser = CertificateWorkspace::<24, 32>::new();
        let rsa_anchors = [AnchorRecord::new(
            from_certificate_der(&rsa_issuer, LIMITS, &mut parser).unwrap(),
        )];
        let rsa_candidates = [CertificateDer::new(&rsa_issuer)];
        let rsa_source = CandidateSource {
            candidates: &rsa_candidates,
            anchors: &rsa_anchors,
        };
        let sm_anchors = [AnchorRecord::new(
            from_certificate_der(&sm_issuer, LIMITS, &mut parser).unwrap(),
        )];
        let sm_candidates = [CertificateDer::new(&sm_issuer)];
        let sm_source = CandidateSource {
            candidates: &sm_candidates,
            anchors: &sm_anchors,
        };
        let mut rsa_slots = [RecordSlot::new()];
        let mut rsa_index = Index::new(&mut rsa_slots);
        rsa_index
            .push_der(&rsa_crl, LIMITS, &mut parser, &mut { WORK })
            .unwrap();
        let mut sm_slots = [RecordSlot::new()];
        let mut sm_index = Index::new(&mut sm_slots);
        sm_index
            .push_der(&sm_crl, LIMITS, &mut parser, &mut { WORK })
            .unwrap();
        let at = UtcTime::new(2026, 9, 29, 18, 0, 0).unwrap();
        let policy = TrustPolicy {
            certificate: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, WORK),
            revocation: revocation::Options {
                signer_policy: PathOptions::new(at, LIMITS, 3, LIMITS.max_input, WORK),
                max_candidate_bytes: LIMITS.max_input,
                delta_policy: DeltaPolicy::CompleteOnly,
                order_policy: OrderPolicy::Number,
                clock_skew_seconds: 0,
                max_age_seconds: 0,
            },
            evidence: EvidencePolicy::Required,
            max_candidates: 8,
        };
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let key_index = Index::new(&mut []);
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let card_trust = Context::new(rsa_source, &key_index, policy).unwrap();
        #[cfg(not(tc_capability = "x509-revocation-ocsp"))]
        let card_trust = Context::new(rsa_source, &rsa_index, policy).unwrap();
        let content_trust = Context::new(rsa_source, &rsa_index, policy).unwrap();
        let sm_trust = Context::new(sm_source, &sm_index, policy).unwrap();

        let mut arena = (0..CAPACITY.storage_len().unwrap())
            .map(|_| PathStorage::new())
            .collect::<Vec<_>>();
        let mut validation = PathWorkspace::new(CAPACITY, &mut arena).unwrap();
        let mut search = SearchWorkspace::<3>::new();
        let mut revocation = revocation::Workspace::<1, 4, 3, 32>::new();
        let mut held = [const { CertificateDer::new(&[]) }; 3];
        let mut native = NativeVerifier::default();
        let OutcomeFor::Accepted(sm_signer) = authenticate_signer(
            sm_decoded.certificate.as_ref(),
            SignerProfile::Piv,
            &sm_trust,
            TrustScratch {
                validation: &mut validation,
                search: &mut search,
                revocation: &mut revocation,
                held_path: &mut held,
            },
            &mut SignatureBudget::new(WORK),
            |input, key, work| verify_native(&mut native, input, key, work),
        )
        .unwrap() else {
            panic!("5FC122 signer requires CRL coverage")
        };
        assert_eq!(sm_signer.trust().evidence(), Evidence::Covered);

        let mut signer = SignerWorkspace::<8>::new();
        let mut session_entropy = RecordedEntropy(&scalar, 0);
        let proof_bytes = &challenge[challenge.len() - 32..];
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let proof_bytes = {
            let challenge_9a = reference("authenticate 07 9a 81 ");
            [proof_bytes, &challenge_9a[challenge_9a.len() - 32..]].concat()
        };
        let mut proof_entropy = RecordedEntropy(proof_bytes.as_ref(), 0);
        let mut cvc_engine = NativeVerifier::default();
        #[cfg(all(
            tc_federal_biometric,
            tc_capability = "piv-biometric-authenticate-fingerprint"
        ))]
        let mut fingerprint = vec![0; LIMITS.max_input];
        #[cfg(all(
            tc_federal_biometric,
            tc_capability = "piv-biometric-authenticate-face-piv"
        ))]
        let mut face = vec![0; LIMITS.max_input];
        let mut receipt_reads = [0; 16_384];
        let mut card_bytes = [0; 2048];
        let mut card_der = [0; 4096];
        let mut chuid = [0; 4096];
        let mut security = [0; 4096];
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let mut piv_response = [0; 2048];
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        let mut piv_der = [0; 4096];
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let ocsp_response = read("x509/ocsp/sd33/card01_response.der");
        #[cfg(tc_capability = "x509-revocation-ocsp")]
        let mut card_slots = [const { OcspResponse::new(&[]) }; 3];
        #[cfg(all(
            tc_capability = "x509-revocation-ocsp",
            tc_capability = "piv-federal-authenticate-pin"
        ))]
        let mut pin_slots = [const { OcspResponse::new(&[]) }; 3];
        let receipt = link
            .with_secure_messaging(
                Suite::Cs7,
                &host,
                &mut session_entropy,
                SecureScratch {
                    session: &mut SessionStorage::new(),
                    crypto: &mut Workspace::new(),
                    command: &mut [0; COMMAND_SCRATCH_BYTES],
                    key_response: &mut [0; KEY_RESPONSE_BYTES],
                },
                |peer| {
                    let verified = Chain::direct(peer).verify_authenticated(
                        &sm_signer,
                        VerificationCurve::P384,
                        LIMITS,
                        &mut KeyWorkspace::new(),
                        &mut SignatureBudget::new(WORK),
                        |message, key, work| cvc_engine.verify_message(message, key, work),
                    )?;
                    if !matches!(verified.certificate().subject, Subject::Card(id) if id == &uuid) {
                        return Err(Error::Invalid);
                    }
                    Ok(verified.certificate().public_key)
                },
                |protected| {
                    let mut response = [0; DISCOVERY_RESPONSE_BYTES];
                    let mode = protected
                        .read_vci_discovery(&mut response)?
                        .establish(Some(&pairing))?;
                    assert_eq!(mode, VciMode::Paired);
                    protected.verify_pin(PinReference::Application, digits, 3)?;
                    use tiny_crypto_rust::piv::secure::ProtectedLink;
                    #[cfg(tc_capability = "x509-revocation-ocsp")]
                    let authenticate = ProtectedLink::authenticate_federal_piv_with_ocsp;
                    #[cfg(not(tc_capability = "x509-revocation-ocsp"))]
                    let authenticate = ProtectedLink::authenticate_federal_piv;
                    let reads = Reads {
                        certificate: &mut card_bytes,
                        decoded_certificate: &mut card_der,
                        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
                        piv_authentication: Some(PivAuthentication {
                            trust: &card_trust,
                            rsa_padding: RsaPadding::Pkcs1v15,
                            response: &mut piv_response,
                            decoded_certificate: &mut piv_der,
                        }),
                        chuid: &mut chuid,
                        security: &mut security,
                        joined_lds: &mut [],
                        mapped: &mut receipt_reads,
                    };
                    #[cfg(tc_federal_biometric)]
                    let reads = reads.with_biometrics(BiometricReads {
                        #[cfg(tc_capability = "piv-biometric-authenticate-fingerprint")]
                        fingerprint: Some(BiometricBuffer::new(&mut fingerprint)),
                        #[cfg(tc_capability = "piv-biometric-authenticate-face-piv")]
                        face: Some(BiometricBuffer::new(&mut face)),
                    });
                    Ok(authenticate(
                        protected,
                        reads,
                        Policy {
                            card: &card_trust,
                            content: &content_trust,
                            rsa_padding: RsaPadding::Pkcs1v15,
                            cms: Options {
                                verification: Default::default(),
                                max_candidate_bytes: LIMITS.max_input,
                            },
                        },
                        Scratch {
                            certificate: &mut parser,
                            gzip: &mut gzip::Workspace::new(),
                            proof: &mut ProofWorkspace::new(),
                            cms: CmsScratch {
                                trust: TrustScratch {
                                    validation: &mut validation,
                                    search: &mut search,
                                    revocation: &mut revocation,
                                    held_path: &mut held,
                                },
                                signer: &mut signer,
                                signature: &mut [],
                            },
                        },
                        Execution {
                            signature_work: &mut SignatureBudget::new(WORK),
                            proof_work: &mut WorkBudget::new(1_000_000),
                            gzip_work: &mut gzip::WorkBudget::new(1_000_000),
                            entropy: &mut proof_entropy,
                            now: || Ok(at),
                        },
                        #[cfg(tc_capability = "x509-revocation-ocsp")]
                        CertificateOcsp {
                            card_authentication: Some(leaf_ocsp(&ocsp_response, &mut card_slots)),
                            #[cfg(tc_capability = "piv-federal-authenticate-pin")]
                            piv_authentication: Some(leaf_ocsp(&ocsp_response, &mut pin_slots)),
                        },
                        |input: SignatureInput<'_>,
                         key: &PublicKey<'_>,
                         work: &mut SignatureBudget| {
                            verify_native(&mut native, input, key, work)
                        },
                    ))
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(receipt.card().certificate().evidence(), Evidence::Covered);
        assert_eq!(receipt.chuid().chuid().card_uuid, &uuid);
        #[cfg(tc_federal_biometric)]
        check_biometrics(&receipt, &trace);
        assert_eq!(receipt.security().signer().evidence(), Evidence::Covered);
        check_card2_mapping(receipt.security().mapping());
        #[cfg(tc_capability = "piv-federal-authenticate-pin")]
        {
            let piv = receipt.piv_authentication().unwrap();
            assert_eq!(piv.der(), read("x509/piv/sd33/card01_piv_auth_cert.der"));
            assert_eq!(piv.evidence(), Evidence::Covered);
        }
        let proof_count = 1 + usize::from(cfg!(tc_capability = "piv-federal-authenticate-pin"));
        drop(link);
        assert_eq!(transport.plain_reads, 1);
        assert_eq!(transport.protected_proofs, proof_count);
        assert_eq!(session_entropy.1, 1);
        assert_eq!(proof_entropy.1, proof_count);
        drop(transport);
        assert!(child.0.wait().unwrap().success());
    }

    fn verify_native(
        native: &mut NativeVerifier,
        input: SignatureInput<'_>,
        key: &PublicKey<'_>,
        work: &mut SignatureBudget,
    ) -> Result<(), Error> {
        match input {
            SignatureInput::Message(message) => native.verify_message(message, key, work),
            SignatureInput::Digest(digest) => native.verify_digest(digest, key, work),
        }
    }
}
