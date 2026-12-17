//! A software NSM and a software KMS, for tests. NOT PART OF A RELEASE BUILD: the
//! key below is public, so anyone can sign any document with it.

use crate::attest::{Nsm, IMAGE_PCR, ROLE_PCR};
use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Digest as DocDigest, ErrorCode};
use aws_nitro_enclaves_nsm_api::api::{Request, Response};
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::encrypt::Encrypter;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Padding;
use openssl::symm::{encrypt, Cipher};
use openssl::x509::extension::BasicConstraints;
use openssl::x509::{X509Name, X509};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// CI looks for this text in the release binary and must not find it.
pub const TEST_ROOT_NAME: &str = "KEEPER TEST ROOT - NOT A SECRET";

pub const TEST_IMAGE: [u8; 48] = [0x11; 48];
pub const TEST_HOST_ROLE: [u8; 48] = [0x33; 48];
const HOST_ROLE_PCR: u16 = 3;
const DAY: i64 = 24 * 60 * 60;

fn test_root_key() -> PKey<Private> {
    let scalar = Sha384::digest(TEST_ROOT_NAME);
    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    let scalar = BigNum::from_slice(&scalar).unwrap();
    let mut point = EcPoint::new(&group).unwrap();
    let mut context = BigNumContext::new().unwrap();
    point.mul_generator2(&group, &scalar, &mut context).unwrap();
    let key = EcKey::from_private_components(&group, &scalar, &point).unwrap();
    PKey::from_ec_key(key).unwrap()
}

pub fn test_root() -> X509 {
    let key = test_root_key();
    let name = name(TEST_ROOT_NAME);
    certificate(&name, &key, &name, &key, true, (0, 4_000_000_000), None)
}

#[cfg(feature = "seed-maker")]
pub fn server_certificate(host: &str) -> (X509, PKey<Private>) {
    let key = new_key();
    let cert = certificate(
        &name(host),
        &key,
        &name(TEST_ROOT_NAME),
        &test_root_key(),
        false,
        (now() - DAY, now() + DAY),
        Some(host),
    );
    (cert, key)
}

fn new_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn name(text: &str) -> X509Name {
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", text).unwrap();
    name.build()
}

fn certificate(
    subject: &X509Name,
    key: &PKey<Private>,
    issuer: &X509Name,
    issuer_key: &PKey<Private>,
    is_ca: bool,
    (from, until): (i64, i64),
    dns: Option<&str>,
) -> X509 {
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(rand::random::<u32>() >> 1).unwrap();
    let serial = Asn1Integer::from_bn(&serial).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(subject).unwrap();
    builder.set_issuer_name(issuer).unwrap();
    builder.set_pubkey(key).unwrap();
    let time = |at| Asn1Time::from_unix(at).unwrap();
    builder.set_not_before(&time(from)).unwrap();
    builder.set_not_after(&time(until)).unwrap();
    let mut constraints = BasicConstraints::new();
    if is_ca {
        constraints.critical().ca();
    }
    let constraints = constraints.build().unwrap();
    builder.append_extension(constraints).unwrap();
    if let Some(host) = dns {
        let san = openssl::x509::extension::SubjectAlternativeName::new()
            .dns(host)
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
    }
    builder.sign(issuer_key, MessageDigest::sha384()).unwrap();
    builder.build()
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_secs() as i64
}

/// Behaves like `/dev/nsm` of one sandbox, with a certificate of its own.
pub struct FakeNsm {
    pcrs: Mutex<BTreeMap<u16, (Vec<u8>, bool)>>,
    key: PKey<Private>,
    leaf: X509,
    bundle: Vec<X509>,
    /// Added to the signed time.
    pub time_offset_ms: i64,
    pub offline: AtomicBool,
}

impl FakeNsm {
    pub fn new(image: [u8; 48]) -> FakeNsm {
        FakeNsm::valid_between(image, (now() - DAY, now() + DAY))
    }

    /// With a leaf certificate that is valid only in this time, in Unix seconds.
    pub fn valid_between(image: [u8; 48], leaf_time: (i64, i64)) -> FakeNsm {
        let root_key = test_root_key();
        let (zone_key, key) = (new_key(), new_key());
        let (root_name, zone_name) = (name(TEST_ROOT_NAME), name("zone"));
        let long = (0, 4_000_000_000);
        let zone = certificate(&zone_name, &zone_key, &root_name, &root_key, true, long, None);
        let leaf_name = name("sandbox");
        let leaf = certificate(&leaf_name, &key, &zone_name, &zone_key, false, leaf_time, None);
        let mut pcrs = BTreeMap::new();
        for index in 0..32 {
            // The low ones are set by the machine and cannot be extended.
            pcrs.insert(index, (vec![0; 48], index < 16));
        }
        pcrs.insert(IMAGE_PCR, (image.to_vec(), true));
        pcrs.insert(HOST_ROLE_PCR, (TEST_HOST_ROLE.to_vec(), true));
        FakeNsm {
            pcrs: Mutex::new(pcrs),
            key,
            leaf,
            bundle: vec![test_root(), zone],
            time_offset_ms: 0,
            offline: AtomicBool::default(),
        }
    }

    /// A sandbox that has locked its role.
    pub fn with_role(image: [u8; 48], role: &str) -> FakeNsm {
        let nsm = FakeNsm::new(image);
        crate::attest::measure_and_lock(&nsm, ROLE_PCR, role.as_bytes()).unwrap();
        nsm
    }

    fn attest(&self, user_data: Bytes, nonce: Bytes, public_key: Bytes) -> Vec<u8> {
        let pcrs = self.pcrs.lock().unwrap();
        let pcrs = pcrs.iter().map(|(index, pcr)| (*index as usize, pcr.0.clone()));
        let millis = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let document = AttestationDoc::new(
            "fake".into(),
            DocDigest::SHA384,
            (millis.as_millis() as i64 + self.time_offset_ms) as u64,
            pcrs.collect(),
            self.leaf.to_der().unwrap(),
            self.bundle.iter().map(|ca| ca.to_der().unwrap()).collect(),
            user_data.map(ByteBuf::into_vec),
            nonce.map(ByteBuf::into_vec),
            public_key.map(ByteBuf::into_vec),
        );
        self.sign(&document.to_binary())
    }

    /// Any payload as a COSE_Sign1 from this sandbox's key.
    pub fn sign(&self, payload: &[u8]) -> Vec<u8> {
        let protected = ByteBuf::from([0xa1, 0x01, 0x38, 0x22]);
        let payload = ByteBuf::from(payload);
        let signed = ("Signature1", &protected, ByteBuf::new(), &payload);
        let digest = Sha384::digest(serde_cbor::to_vec(&signed).unwrap());
        let signature = EcdsaSig::sign(&digest, &self.key.ec_key().unwrap()).unwrap();
        let mut bytes = signature.r().to_vec_padded(48).unwrap();
        bytes.extend(signature.s().to_vec_padded(48).unwrap());
        let unprotected = BTreeMap::<u8, u8>::new();
        serde_cbor::to_vec(&(protected, unprotected, payload, ByteBuf::from(bytes))).unwrap()
    }

    /// The sandbox's own certificate, to check our COSE code against AWS's.
    pub fn leaf(&self) -> &X509 {
        &self.leaf
    }
}

type Bytes = Option<ByteBuf>;

impl Nsm for FakeNsm {
    fn call(&self, request: Request) -> Response {
        if self.offline.load(Ordering::SeqCst) {
            return Response::Error(ErrorCode::InvalidOperation);
        }
        let mut pcrs = self.pcrs.lock().unwrap();
        match request {
            Request::DescribePCR { index } => match pcrs.get(&index) {
                Some((data, lock)) => Response::DescribePCR { lock: *lock, data: data.clone() },
                None => Response::Error(ErrorCode::InvalidIndex),
            },
            Request::ExtendPCR { index, data } => match pcrs.get_mut(&index) {
                Some((value, false)) => {
                    let extended = Sha384::digest([&value[..], &data].concat());
                    *value = extended.to_vec();
                    Response::ExtendPCR { data: value.clone() }
                }
                _ => Response::Error(ErrorCode::ReadOnlyIndex),
            },
            Request::LockPCR { index } => match pcrs.get_mut(&index) {
                Some((_, lock @ false)) => {
                    *lock = true;
                    Response::LockPCR
                }
                _ => Response::Error(ErrorCode::ReadOnlyIndex),
            },
            Request::Attestation { user_data, nonce, public_key } => {
                drop(pcrs);
                Response::Attestation { document: self.attest(user_data, nonce, public_key) }
            }
            Request::GetRandom => {
                Response::GetRandom { random: (0..32).map(|_| rand::random()).collect() }
            }
            _ => Response::Error(ErrorCode::InvalidOperation),
        }
    }
}

/// A key in KMS with the policy of the plan: an approved image, our host's role,
/// and the front role, for the right network and purpose.
pub struct FakeKms {
    pub approved_images: BTreeSet<[u8; 48]>,
    /// The encryption context the key policy asks for.
    pub context: (String, String),
}

impl FakeKms {
    pub fn new(chain_id: u64) -> FakeKms {
        FakeKms {
            approved_images: [TEST_IMAGE].into(),
            context: (chain_id.to_string(), "seed".into()),
        }
    }

    /// `Decrypt` with a recipient document: `CiphertextForRecipient`, or denied.
    pub fn decrypt(&self, document: &[u8], context: (&str, &str), seed: &[u8]) -> Option<Vec<u8>> {
        let (_, _, payload, _): (ByteBuf, serde_cbor::Value, ByteBuf, ByteBuf) =
            serde_cbor::from_slice(document).ok()?;
        let claims = AttestationDoc::from_binary(&payload).ok()?;
        let pcr = |index: u16| claims.pcrs.get(&index.into()).map(|pcr| pcr.to_vec());
        let image: [u8; 48] = pcr(IMAGE_PCR)?.try_into().ok()?;
        let allowed = self.approved_images.contains(&image)
            && pcr(HOST_ROLE_PCR)? == TEST_HOST_ROLE
            && pcr(ROLE_PCR)? == crate::attest::extended_once(b"front")
            && (self.context.0.as_str(), self.context.1.as_str()) == context;
        let key = PKey::public_key_from_der(&claims.public_key?).ok()?;
        (allowed && key.rsa().is_ok()).then(|| seal_like_kms(&key, seed))
    }
}

/// CMS EnvelopedData as KMS writes it: RSA-OAEP with SHA-256, AES-256-CBC.
pub fn seal_like_kms(recipient: &PKey<openssl::pkey::Public>, secret: &[u8]) -> Vec<u8> {
    let (key, iv): ([u8; 32], [u8; 16]) = (rand::random(), rand::random());
    let mut sealer = Encrypter::new(recipient).unwrap();
    sealer.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    sealer.set_rsa_oaep_md(MessageDigest::sha256()).unwrap();
    sealer.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
    let mut sealed_key = vec![0; sealer.encrypt_len(&key).unwrap()];
    let length = sealer.encrypt(&key, &mut sealed_key).unwrap();
    sealed_key.truncate(length);
    let content = encrypt(Cipher::aes_256_cbc(), &key, Some(&iv), secret).unwrap();

    // Preserve the BER framing of the SDK's real response. Substitute only the
    // recipient identifier, wrapped key, IV and content. OpenSSL checks the result.
    let sample: serde_json::Value =
        serde_json::from_str(include_str!("../vectors/kms-answer.json")).unwrap();
    let mut cms = hex::decode(sample["ciphertextForRecipient"].as_str().unwrap()).unwrap();
    cms[33..65].copy_from_slice(&crate::wire::sha256(&recipient.public_key_to_der().unwrap()));
    cms[131..387].copy_from_slice(&sealed_key);
    cms[415..431].copy_from_slice(&iv);
    cms[435..483].copy_from_slice(&content);
    cms
}

// --- The binary, outside a sandbox: `keeper <settings file> net <ip>/30 <host> <role>`

pub const RUN_DIR: &str = "/tmp";

#[cfg(target_os = "linux")]
pub fn boot(
    clock: &crate::attest::Clock,
) -> Result<(crate::keeper::Settings, crate::boot::BootLine, std::io::Stdout), crate::wire::Refusal>
{
    clock.check(&*device(), i64::MAX)?;
    let words: Vec<String> = std::env::args().skip(1).collect();
    let (settings, line) = words.split_first().ok_or(crate::wire::Refusal::Failed)?;
    let settings = crate::boot::read_settings(settings)?;
    let line = crate::boot::BootLine::parse(&line.join(" "))?;
    Ok((settings, line, std::io::stdout()))
}

pub fn device() -> Arc<dyn Nsm> {
    Arc::new(FakeNsm::new(TEST_IMAGE))
}
