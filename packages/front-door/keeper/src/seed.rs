//! The seed: how it is fetched, checked, and turned into keys.
//! ../vectors/README.md fixes the derivation, PROTOCOL.md section 7 the fetching.

use crate::attest::{self, Nsm, PURPOSE_SEED};
use crate::cms::Sealed;
use crate::wire::{encode, read_by, Refusal};
use base64::{engine::general_purpose::STANDARD, Engine};
use hkdf::Hkdf;
use k256::ecdsa::SigningKey;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const RELAY_WAIT: Duration = Duration::from_secs(10);
const RETRY_EVERY: Duration = Duration::from_secs(2);
const MAX_RELAY_ANSWER: usize = 64 * 1024;

/// The one value that opens everyone's keys. It has no way out of this file.
pub struct Seed {
    value: Zeroizing<[u8; 32]>,
    /// From the image's settings. Part of every derived key.
    chain_id: String,
}

pub struct DerivedKey {
    pub key: Zeroizing<[u8; 32]>,
    pub signature_chain: [[u8; 65]; 2],
}

impl Seed {
    fn derive(&self, parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
        let fixed: [&[u8]; 2] = [b"vana-fd/v1", self.chain_id.as_bytes()];
        let info = encode(&[&fixed, parts].concat());
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(None, self.value.as_ref())
            .expand(&info, key.as_mut())
            .expect("32 bytes is a valid HKDF length");
        key
    }

    pub fn commitment(&self) -> [u8; 32] {
        *self.derive(&[b"commit"])
    }

    fn evidence_root(&self) -> Result<Vec<u8>, Refusal> {
        Ok(public_key(&signing_key(&self.derive(&[b"kms-root"]))?))
    }

    /// The key for a path, and the evidence that it came from this seed. The two
    /// signing keys are made here, used once, and wiped.
    pub fn key(&self, path: &str, app_id: &[u8; 20]) -> Result<DerivedKey, Refusal> {
        let purpose = purpose(path).ok_or(Refusal::NotAllowed)?;
        let key = self.derive(&[b"key", path.as_bytes()]);
        let app_root = signing_key(&self.derive(&[b"app-root"]))?;
        let kms_root = signing_key(&self.derive(&[b"kms-root"]))?;

        let key_claim = format!("{purpose}:{}", hex::encode(public_key(&signing_key(&key)?)));
        let root_claim = [b"dstack-kms-issued:", &app_id[..], &public_key(&app_root)].concat();
        let signature_chain =
            [sign(&app_root, key_claim.as_bytes())?, sign(&kms_root, &root_claim)?];
        Ok(DerivedKey { key, signature_chain })
    }
}

/// The only paths that give a key, each with its one purpose. `None` for the rest.
pub fn purpose(path: &str) -> Option<&'static str> {
    let segments: Vec<&str> = path.split('/').collect();
    match segments[..] {
        ["users", id, "wallet", "ethereum", "secp256k1", version]
            if is_user(id) && is_epoch(version) =>
        {
            Some("vana.ps-enclave.wallet.v1")
        }
        ["users", id, "secrets", "master-signature" | "drk", version]
            if is_user(id) && is_epoch(version) =>
        {
            Some("vana.ps-enclave.sealing.v1")
        }
        ["mcp", "ingress", "state", "v1"] => Some("vana.mcp.ingress.state.v1"),
        ["front", "state-lookup", "v1"] => Some("vana.front-door.state-lookup.v1"),
        ["front", "tokens", "v1"] => Some("vana.front-door.tokens.v1"),
        ["front", "tls", name, "v1"] if is_host_name(name) => Some("vana.front-door.tls.v1"),
        _ => None,
    }
}

/// `0x` and 64 lowercase hex characters.
fn is_user(id: &str) -> bool {
    let is_hex = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    id.strip_prefix("0x").is_some_and(|hex| hex.len() == 64 && hex.bytes().all(is_hex))
}

/// `v1` to `v999999999`, without leading zeros.
fn is_epoch(version: &str) -> bool {
    version.strip_prefix('v').is_some_and(|number| {
        (1..=9).contains(&number.len())
            && !number.starts_with('0')
            && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn is_host_name(name: &str) -> bool {
    let letter = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (1..=253).contains(&name.len())
        && name.bytes().all(|byte| letter(byte) || matches!(byte, b'.' | b'-'))
        && name.bytes().next().is_some_and(letter)
        && name.bytes().last().is_some_and(letter)
}

fn signing_key(scalar: &[u8; 32]) -> Result<SigningKey, Refusal> {
    SigningKey::from_bytes(scalar.into()).map_err(|_| Refusal::Failed)
}

fn public_key(key: &SigningKey) -> Vec<u8> {
    key.verifying_key().to_encoded_point(true).as_bytes().to_vec()
}

/// `r | s | recovery id` over the Keccak-256 hash, with the RFC 6979 nonce.
fn sign(key: &SigningKey, message: &[u8]) -> Result<[u8; 65], Refusal> {
    let digest = Keccak256::digest(message);
    let (signature, recovery) =
        key.sign_prehash_recoverable(&digest).map_err(|_| Refusal::Failed)?;
    let mut link = [0; 65];
    link[..64].copy_from_slice(&signature.to_bytes());
    link[64] = recovery.to_byte();
    Ok(link)
}

/// The maker has no pinned commitment yet. Never give it a usable Seed.
pub fn public_values(
    key: &PKey<Private>,
    cms: &[u8],
    chain_id: u64,
) -> Result<([u8; 32], Vec<u8>), Refusal> {
    let sealed = Sealed::parse(cms).ok_or(Refusal::Failed)?;
    let seed = Seed { value: sealed.open(key), chain_id: chain_id.to_string() };
    Ok((seed.commitment(), seed.evidence_root()?))
}

/// Opens what KMS encrypted for `key`, and accepts only the seed that the image
/// names. The commitment alone decides.
///
/// If the host could tell bad padding from a wrong seed, it could change the bytes
/// and learn the seed from the answers, across restarts and fresh keys. `Sealed`
/// has no such answer to give. See PROTOCOL.md section 7.
pub fn open_seed(
    key: &PKey<Private>,
    cms: &[u8],
    chain_id: u64,
    commitment: &[u8; 32],
) -> Result<Seed, Refusal> {
    let parsed = Sealed::parse(cms);
    let valid = parsed.is_some();
    let sealed = parsed.unwrap_or_else(Sealed::dummy);
    let seed = Seed { value: sealed.open(key), chain_id: chain_id.to_string() };
    let matches = openssl::memcmp::eq(&seed.commitment(), commitment);
    (valid & matches).then_some(seed).ok_or(Refusal::SeedCommitmentMismatch)
}

/// One attempt. Even a denial or a broken envelope goes through RSA, AES,
/// the commitment and a root derivation. Only the final verdict leaves.
pub fn check(
    nsm: &dyn Nsm,
    host: SocketAddr,
    chain_id: u64,
    commitment: &[u8; 32],
    root: &[u8; 33],
) -> Result<(), Refusal> {
    let (key, response) = request(nsm, host, "/v1/kms/decrypt")?;
    let cms = match relay(&response) {
        Relayed::Answer(cms) => cms,
        _ => Vec::new(),
    };
    let checked = open_seed(&key, &cms, chain_id, commitment);
    let accepted = checked.is_ok();
    let seed =
        checked.unwrap_or(Seed { value: Zeroizing::new([0; 32]), chain_id: chain_id.to_string() });
    let matches = openssl::memcmp::eq(&seed.evidence_root()?, root);
    (accepted & matches).then_some(()).ok_or(Refusal::Failed)
}

/// Asks the host to relay one KMS decryption after another until one answers.
/// An answer is final, good or bad. Nothing here can make a seed.
pub fn fetch(
    nsm: &dyn Nsm,
    host: SocketAddr,
    chain_id: u64,
    commitment: &[u8; 32],
) -> Result<Seed, Refusal> {
    loop {
        let (key, response) = request(nsm, host, "/v1/kms/decrypt")?;
        match relay(&response) {
            Relayed::Answer(cms) => return open_seed(&key, &cms, chain_id, commitment),
            Relayed::Denied => return Err(Refusal::NoSeed),
            Relayed::Unavailable => std::thread::sleep(RETRY_EVERY),
        }
    }
}

enum Relayed {
    Answer(Vec<u8>),
    Denied,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KmsAnswer {
    ciphertext_for_recipient: String,
}

/// A new recipient for each attempt, including retries.
pub fn request(
    nsm: &dyn Nsm,
    host: SocketAddr,
    path: &str,
) -> Result<(PKey<Private>, String), Refusal> {
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let public = key.public_key_to_der()?;
    let document = attest::document(nsm, PURPOSE_SEED, None, Some(&public))?;
    let body = json!({ "blob": "seed", "attestationDocument": STANDARD.encode(document) });
    let response = post(host, path, &body.to_string()).unwrap_or_default();
    Ok((key, response))
}

fn relay(answer: &str) -> Relayed {
    let status = answer.strip_prefix("HTTP/1.1 ").and_then(|rest| rest.get(..3));
    match status {
        Some("200") => {}
        Some(status) if !status.starts_with('5') => return Relayed::Denied,
        _ => return Relayed::Unavailable,
    }
    let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    // Not our JSON: an empty answer, which opens to the same refusal as any other.
    let cms = serde_json::from_str::<KmsAnswer>(body)
        .ok()
        .and_then(|answer| STANDARD.decode(answer.ciphertext_for_recipient).ok());
    Relayed::Answer(cms.unwrap_or_default())
}

fn post(host: SocketAddr, path: &str, body: &str) -> Result<String, Refusal> {
    let deadline = Instant::now() + RELAY_WAIT;
    let stream = TcpStream::connect_timeout(&host, RELAY_WAIT)?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: host\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    (&stream).write_all(request.as_bytes())?;
    let mut answer = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        match read_by(&stream, &mut chunk, Some(deadline))? {
            0 => return String::from_utf8(answer).map_err(|_| Refusal::Failed),
            count => answer.extend(&chunk[..count]),
        }
        if answer.len() > MAX_RELAY_ANSWER {
            return Err(Refusal::Failed);
        }
    }
}
