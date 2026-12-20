//! The Nitro Secure Module (NSM): our measurements, our proofs, the signed time,
//! and the check of the other side's proof. PROTOCOL.md section 4.

use crate::wire::{encode, Refusal, MAX_DOCUMENT};
use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Request, Response};
use aws_nitro_enclaves_nsm_api::driver::{nsm_exit, nsm_init, nsm_process_request};
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::X509VerifyParam;
use openssl::x509::{X509StoreContext, X509};
use serde::de::IgnoredAny;
use serde_bytes::{ByteBuf, Bytes};
use serde_cbor::tags::Tagged;
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const IMAGE_PCR: u16 = 0;
/// Extended with the assignment, in a person sandbox only.
pub const ASSIGNMENT_PCR: u16 = 16;
/// Extended with the role, at boot.
pub const ROLE_PCR: u16 = 17;

/// The purpose is the document's `user_data`. One purpose per use, so a document
/// made for one can never serve for another.
pub const PURPOSE_PERSON: &[u8] = b"handoff-v3-sandbox";
pub const PURPOSE_FRONT: &[u8] = b"handoff-v3-front";
pub const PURPOSE_SEED: &[u8] = b"keeper-seed-v1";
const PURPOSE_CLOCK: &[u8] = b"keeper-clock-v1";

/// The quote inside a person's identity evidence. Node chooses `report_data`,
/// so the text in front of it has to keep this apart from every other purpose.
pub fn identity_purpose(report_data: &[u8; 32]) -> Vec<u8> {
    encode(&[b"vana-fd/identity/v1", report_data])
}

pub fn csr_purpose(digest: &[u8; 32]) -> Vec<u8> {
    encode(&[b"vana-fd/tls-csr/v1", digest])
}

const MAX_CERTIFICATE: usize = 1024;
const MAX_CHAIN: usize = 8;

/// The only trusted root in a release build.
#[cfg(not(feature = "fake-nsm"))]
fn trusted_root() -> Result<X509, ErrorStack> {
    X509::from_pem(include_bytes!("aws-nitro-root.pem"))
}
#[cfg(feature = "fake-nsm")]
fn trusted_root() -> Result<X509, ErrorStack> {
    Ok(crate::testing::test_root())
}

pub trait Nsm: Send + Sync {
    fn call(&self, request: Request) -> Response;
}

/// `/dev/nsm`.
pub struct Device;

impl Nsm for Device {
    fn call(&self, request: Request) -> Response {
        let fd = nsm_init();
        let response = nsm_process_request(fd, request);
        nsm_exit(fd);
        response
    }
}

pub fn measurement(nsm: &dyn Nsm, index: u16) -> Result<Vec<u8>, Refusal> {
    match nsm.call(Request::DescribePCR { index }) {
        Response::DescribePCR { data, .. } if data.len() == 48 => Ok(data),
        _ => Err(Refusal::Failed),
    }
}

/// The value of a PCR that was extended once, with `data`.
pub fn extended_once(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update([0u8; 48]);
    hasher.update(data);
    hasher.finalize().into()
}

/// Extends a PCR once and locks it, then reads it back. Any doubt is an error.
pub fn measure_and_lock(nsm: &dyn Nsm, index: u16, data: &[u8]) -> Result<(), Refusal> {
    let expected = extended_once(data);
    let extended = nsm.call(Request::ExtendPCR { index, data: data.to_vec() });
    require(matches!(extended, Response::ExtendPCR { data } if data == expected), Refusal::Failed)?;
    let locked = nsm.call(Request::LockPCR { index });
    require(matches!(locked, Response::LockPCR), Refusal::Failed)?;
    let now = nsm.call(Request::DescribePCR { index });
    let right = matches!(now, Response::DescribePCR { lock: true, data } if data == expected);
    require(right, Refusal::Failed)
}

pub fn random(nsm: &dyn Nsm) -> Result<Vec<u8>, Refusal> {
    match nsm.call(Request::GetRandom) {
        Response::GetRandom { random } if random.len() >= 32 => Ok(random),
        _ => Err(Refusal::Failed),
    }
}

/// A signed document about this sandbox.
pub fn document(
    nsm: &dyn Nsm,
    purpose: &[u8],
    nonce: Option<&[u8]>,
    public_key: Option<&[u8]>,
) -> Result<Vec<u8>, Refusal> {
    let bytes = |value: &[u8]| ByteBuf::from(value.to_vec());
    let request = Request::Attestation {
        user_data: Some(bytes(purpose)),
        nonce: nonce.map(bytes),
        public_key: public_key.map(bytes),
    };
    match nsm.call(request) {
        Response::Attestation { document } if document.len() <= MAX_DOCUMENT => Ok(document),
        _ => Err(Refusal::Failed),
    }
}

// --- The clock

/// How far off the guest's wall clock may be between checks.
pub const ALLOWED_DRIFT_MS: i64 = 5_000;

/// The time for every security decision: Nitro's, from the last clock document, moved
/// on by the kernel's monotonic clock. The wall clock comes from the host and has no
/// say here. It is corrected for Node's sake only.
#[derive(Default)]
pub struct Clock(Mutex<Option<(i64, Instant)>>);

impl Clock {
    pub fn now_ms(&self) -> Result<i64, Refusal> {
        let (signed, at) = self.0.lock().unwrap().ok_or(Refusal::Clock)?;
        Ok(signed + at.elapsed().as_millis() as i64)
    }

    /// Asks Nitro for the time. Then sets the wall clock if it is off by more than
    /// `allowed_ms`. Returns what is left of the difference.
    pub fn check(&self, nsm: &dyn Nsm, allowed_ms: i64) -> Result<i64, Refusal> {
        let drift = self.wall_clock_drift(nsm)?;
        if drift.abs() <= allowed_ms {
            return Ok(drift);
        }
        let now = self.now_ms()?;
        let now = libc::timespec { tv_sec: now / 1000, tv_nsec: (now % 1000) * 1_000_000 };
        // SAFETY: `now` outlives the call, which only reads it.
        let set = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &now) } == 0;
        let drift = self.wall_clock_drift(nsm)?;
        (set && drift.abs() <= allowed_ms).then_some(drift).ok_or(Refusal::Clock)
    }

    /// The document comes straight from our own NSM, which we trust for our
    /// measurements too, so its signature is not checked.
    fn wall_clock_drift(&self, nsm: &dyn Nsm) -> Result<i64, Refusal> {
        let ours = document(nsm, PURPOSE_CLOCK, None, None)?;
        let received = Instant::now();
        let signed = CoseSign1::parse(&ours)?.document()?.timestamp as i64;
        *self.0.lock().unwrap() = Some((signed, received));
        let wall = SystemTime::now().duration_since(UNIX_EPOCH);
        Ok(wall.map_or(0, |wall| wall.as_millis() as i64) - self.now_ms()?)
    }
}

// --- The check of the other side's document

/// What the other side's document has to say.
pub struct Expected<'a> {
    /// Our own PCR0: both sides run the same image.
    pub image: &'a [u8],
    pub role: &'a str,
    /// Only a person sandbox has one.
    pub assignment: Option<&'a [u8; 32]>,
    pub nonce: &'a [u8; 32],
    pub purpose: &'a [u8],
}

/// Checks a document in the order of PROTOCOL.md and returns its X25519 key.
/// The first failure is the answer.
pub fn check(document: &[u8], expected: &Expected, clock: &Clock) -> Result<[u8; 32], Refusal> {
    let claims = authenticated(document, expected.image, clock.now_ms()?)?;
    let pcr = |index: u16| claims.pcrs.get(&index.into()).map(|value| value.as_slice());
    if let Some(assignment) = expected.assignment {
        let bound = pcr(ASSIGNMENT_PCR) == Some(&extended_once(assignment));
        require(bound, Refusal::UserBinding)?;
    }
    let role = pcr(ROLE_PCR) == Some(&extended_once(expected.role.as_bytes()));
    require(role, Refusal::WrongRole)?;
    require(is(&claims.nonce, expected.nonce), Refusal::Nonce)?;
    require(is(&claims.user_data, expected.purpose), Refusal::WrongPurpose)?;
    let key = claims.public_key.ok_or(Refusal::NoPk)?;
    key.as_slice().try_into().map_err(|_| Refusal::NoPk)
}

pub(crate) fn authenticated(
    document: &[u8],
    expected_image: &[u8],
    now_ms: i64,
) -> Result<AttestationDoc, Refusal> {
    let cose = CoseSign1::parse(document)?;
    let claims = cose.document()?;
    let leaf = check_chain(&claims, now_ms)?;
    cose.check_signature(&leaf)?;

    let pcr = |index: u16| claims.pcrs.get(&index.into()).map(|value| value.as_slice());
    let image = pcr(IMAGE_PCR).unwrap_or_default();
    require(image.iter().any(|byte| *byte != 0), Refusal::DebugMode)?;
    require(image == expected_image, Refusal::ImageNotApproved)?;
    Ok(claims)
}

fn require(holds: bool, otherwise: Refusal) -> Result<(), Refusal> {
    holds.then_some(()).ok_or(otherwise)
}

fn is(field: &Option<ByteBuf>, value: &[u8]) -> bool {
    field.as_ref().is_some_and(|field| field.as_slice() == value)
}

/// A COSE_Sign1 structure (RFC 9052), the envelope of every document.
struct CoseSign1 {
    protected: ByteBuf,
    payload: ByteBuf,
    signature: ByteBuf,
}

/// The protected header `{1: -35}`: ECDSA with SHA-384, the only one Nitro uses.
const ES384: &[u8] = &[0xa1, 0x01, 0x38, 0x22];
const COSE_SIGN1_TAG: u64 = 18;

impl CoseSign1 {
    fn parse(document: &[u8]) -> Result<CoseSign1, Refusal> {
        // The second part, the unprotected header, is not signed and not used.
        type Parts = (ByteBuf, BTreeMap<u8, IgnoredAny>, Option<ByteBuf>, ByteBuf);
        require(document.len() <= MAX_DOCUMENT, Refusal::CoseParse)?;
        let parsed: Tagged<Parts> =
            serde_cbor::from_slice(document).map_err(|_| Refusal::CoseParse)?;
        require(matches!(parsed.tag, None | Some(COSE_SIGN1_TAG)), Refusal::CoseParse)?;
        let (protected, _, payload, signature) = parsed.value;
        Ok(CoseSign1 { protected, payload: payload.ok_or(Refusal::Payload)?, signature })
    }

    fn document(&self) -> Result<AttestationDoc, Refusal> {
        AttestationDoc::from_binary(&self.payload).map_err(|_| Refusal::DocParse)
    }

    fn check_signature(&self, signer: &X509) -> Result<(), Refusal> {
        require(self.protected == ES384, Refusal::CoseSignature)?;
        require(self.signature.len() == 96, Refusal::CoseSignature)?;
        let empty = Bytes::new(b"");
        let signed = ("Signature1", &self.protected, empty, &self.payload);
        let signed = serde_cbor::to_vec(&signed).map_err(|_| Refusal::CoseSignature)?;
        let valid = || -> Result<bool, ErrorStack> {
            let key = signer.public_key()?.ec_key()?;
            let (r, s) = self.signature.split_at(48);
            let signature =
                EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?;
            Ok(key.group().curve_name() == Some(Nid::SECP384R1)
                && signature.verify(&Sha384::digest(&signed), &key)?)
        };
        require(valid().unwrap_or(false), Refusal::CoseSignature)
    }
}

/// Returns the leaf certificate if it leads to the trusted root at `now_ms`.
fn check_chain(claims: &AttestationDoc, now_ms: i64) -> Result<X509, Refusal> {
    let count = claims.cabundle.len();
    let mut all = claims.cabundle.iter().chain([&claims.certificate]);
    let fits = (1..=MAX_CHAIN).contains(&count) && all.all(|der| der.len() <= MAX_CERTIFICATE);
    require(fits, Refusal::Chain)?;

    let leads_to_root = || -> Result<(X509, bool), Refusal> {
        let leaf = X509::from_der(&claims.certificate)?;
        let mut between = Stack::new()?;
        for der in &claims.cabundle {
            between.push(X509::from_der(der)?)?;
        }
        let mut roots = X509StoreBuilder::new()?;
        roots.add_cert(trusted_root()?)?;
        let mut rules = X509VerifyParam::new()?;
        rules.set_time(now_ms / 1000);
        roots.set_param(&rules)?;
        let valid = X509StoreContext::new()?
            .init(&roots.build(), &leaf, &between, |context| context.verify_cert())?;
        Ok((leaf, valid))
    };
    match leads_to_root() {
        Ok((leaf, true)) => Ok(leaf),
        _ => Err(Refusal::Chain),
    }
}

/// Operator check. Authenticate the exact bytes we return, including PEM
/// whitespace. The measured front chooses the key and the DNS name.
pub fn verify_csr(input: &[u8], image: &[u8; 48]) -> Result<String, Refusal> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Bundle {
        csr: String,
        #[serde(with = "hex::serde")]
        attestation_document: Vec<u8>,
    }
    let Bundle { csr, attestation_document } = serde_json::from_slice(input)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| Refusal::Clock)?;
    let now = now.as_millis() as u64;
    let claims = authenticated(&attestation_document, image, now as i64)?;
    let role = claims.pcrs.get(&usize::from(ROLE_PCR)).map(|value| value.as_slice());
    require(role == Some(&extended_once(b"front")), Refusal::WrongRole)?;
    require(claims.timestamp.abs_diff(now) <= 600_000, Refusal::Clock)?;
    let purpose = csr_purpose(&crate::wire::sha256(csr.as_bytes()));
    require(is(&claims.user_data, &purpose), Refusal::WrongPurpose)?;
    let req = openssl::x509::X509Req::from_pem(csr.as_bytes())?;
    let key = req.public_key()?;
    require(req.verify(&key)?, Refusal::AuthenticationFailed)?;
    Ok(csr)
}
