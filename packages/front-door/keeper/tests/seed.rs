//! Rows 11 to 13 of the attack table: who gets the seed, and which seed is taken.

mod common;
#[path = "common/relay.rs"]
mod relay;

use common::*;
use keeper::attest::{self, PURPOSE_FRONT, PURPOSE_SEED};
use keeper::handoff::{FRONT, PERSON};
use keeper::seed::open_seed;
use keeper::testing::{seal_like_kms, FakeKms, FakeNsm, TEST_IMAGE};
use keeper::wire::Refusal;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use relay::{kms_answer, relay};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SEED: [u8; 32] = [5; 32];
const CONTEXT: (&str, &str) = ("14800", "seed");

/// Boots a front door against this host and returns its final seed status.
fn boot(answer: impl Fn(Vec<u8>) -> (u16, String) + Send + 'static) -> (Sandbox, String) {
    let host = relay(SocketAddr::from(([127, 0, 0, 1], 0)), answer);
    let front = keeper(FRONT, FakeNsm::new(TEST_IMAGE), 2_000);
    let worker = front.keeper.clone();
    keeper::spawn("seed", move || worker.fetch_seed(host));
    let mut node = Node::connect(&front.api);
    let give_up = Instant::now() + Duration::from_secs(20);
    loop {
        let status = node.call("status", json!({})).unwrap();
        if status["seed"] != "waiting" {
            let refusal = status["refusal"].as_str().unwrap_or("ready").to_string();
            return (front, refusal);
        }
        assert!(Instant::now() < give_up, "the seed never came");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn refuses_people(front: &Sandbox) {
    let person = person();
    let refusal = assign(front, person.address).err();
    assert_eq!(refusal, Some(Refusal::NoSeed));
    let path = json!({ "path": "front/tokens/v1" });
    let derived = Node::connect(&front.api).call("deriveKey", path);
    assert_eq!(derived, Err("no-seed".into()));
}

#[test]
fn the_right_seed_comes_through_the_relay() {
    let calls = AtomicU32::new(0);
    let (front, status) = boot(move |document| {
        // KMS is down at first; the keeper asks again with a new document.
        if calls.fetch_add(1, SeqCst) == 0 {
            return (503, String::new());
        }
        let cms = FakeKms::new(CHAIN).decrypt(&document, CONTEXT, &SEED);
        (200, kms_answer(&cms.expect("KMS must allow this document")))
    });
    assert_eq!(status, "ready");
    let person = person();
    assert!(assign(&front, person.address).is_ok());
    // Row 12: nothing replaces a seed, not even the same one.
    let again = front.keeper.set_seed(Ok(seed(&SEED, CHAIN)));
    assert_eq!(again, Err(Refusal::SeedAlreadySet));
}

#[test]
fn row_11_kms_answers_only_an_approved_front_door() {
    let kms = FakeKms::new(CHAIN);
    let public = rsa_key().public_key_to_der().unwrap();
    let ask = |image, role: &str, context| {
        let nsm = FakeNsm::with_role(image, role);
        let document = attest::document(&nsm, PURPOSE_SEED, None, Some(&public)).unwrap();
        kms.decrypt(&document, context, &SEED).is_some()
    };
    assert!(ask(TEST_IMAGE, FRONT, CONTEXT));
    assert!(!ask(TEST_IMAGE, PERSON, CONTEXT));
    assert!(!ask(OTHER_IMAGE, FRONT, CONTEXT));
    assert!(!ask([0; 48], FRONT, CONTEXT));
    assert!(!ask(TEST_IMAGE, FRONT, ("1480", "seed")));
    assert!(!ask(TEST_IMAGE, FRONT, ("14800", "state-credentials")));
    // A handoff document holds no RSA key, an identity document no key at all.
    let nsm = FakeNsm::with_role(TEST_IMAGE, FRONT);
    let handoff = attest::document(&nsm, PURPOSE_FRONT, None, Some(&[9; 32])).unwrap();
    assert!(kms.decrypt(&handoff, CONTEXT, &SEED).is_none());
    let purpose = attest::identity_purpose(&[1; 32]);
    let identity = attest::document(&nsm, &purpose, None, None).unwrap();
    assert!(kms.decrypt(&identity, CONTEXT, &SEED).is_none());

    // "Another approved image on the same key" is not "the wrong key": the policy
    // alone lets it in. Then it depends on the commitment in that image.
    let mut shared = FakeKms::new(CHAIN);
    shared.approved_images.insert(OTHER_IMAGE);
    let nsm = FakeNsm::with_role(OTHER_IMAGE, FRONT);
    let document = attest::document(&nsm, PURPOSE_SEED, None, Some(&public)).unwrap();
    let cms = shared.decrypt(&document, CONTEXT, &SEED).unwrap();
    assert!(open_seed(rsa_key(), &cms, CHAIN, &commitment_of(&SEED, CHAIN)).is_ok());
    let other_commitment = commitment_of(&[6; 32], CHAIN);
    let refusal = open_seed(rsa_key(), &cms, CHAIN, &other_commitment).err();
    assert_eq!(refusal, Some(Refusal::SeedCommitmentMismatch));
}

#[test]
fn row_12_a_swapped_or_injected_seed() {
    // Swapped: KMS opens another blob. Injected: the host encrypts its own.
    let (front, status) = boot(|document| {
        let cms = FakeKms::new(CHAIN).decrypt(&document, CONTEXT, &[6; 32]);
        (200, kms_answer(&cms.unwrap()))
    });
    assert_eq!(status, "seed-commitment-mismatch");
    refuses_people(&front);
}

#[test]
fn row_12_no_seed() {
    let (front, status) = boot(|_| (404, String::new()));
    assert_eq!(status, "no-seed");
    refuses_people(&front);
}

#[test]
fn the_seed_of_another_network_is_refused() {
    let commitment = commitment_of(&SEED, 1480);
    let cms = seal_like_kms(&public(rsa_key()), &SEED);
    assert!(open_seed(rsa_key(), &cms, 1480, &commitment).is_ok());
    let refusal = open_seed(rsa_key(), &cms, 14800, &commitment).err();
    assert_eq!(refusal, Some(Refusal::SeedCommitmentMismatch));
}

#[test]
fn row_13_an_answer_made_for_an_earlier_front_door() {
    let first: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
    let keep = first.clone();
    let (_front, status) = boot(move |document| {
        let cms = FakeKms::new(CHAIN).decrypt(&document, CONTEXT, &SEED).unwrap();
        *keep.lock().unwrap() = Some(cms.clone());
        (200, kms_answer(&cms))
    });
    assert_eq!(status, "ready");
    let old = first.lock().unwrap().clone().unwrap();
    let (front, status) = boot(move |_| (200, kms_answer(&old)));
    assert_eq!(status, "seed-commitment-mismatch");
    refuses_people(&front);
}

#[test]
fn row_13_two_first_boots_make_no_seed() {
    // There is no blob yet. Both front doors stop; neither makes one up.
    for _ in 0..2 {
        let (front, status) = boot(|_| (404, String::new()));
        assert_eq!(status, "no-seed");
        refuses_people(&front);
    }
}

/// AES-CBC has no integrity check. If the keeper said "bad padding" in other
/// words than "wrong seed", the host could read the seed byte by byte from the
/// answers: the seed is the same on every boot. So every answer is the same.
#[test]
fn a_changed_kms_answer_is_no_padding_oracle() {
    let commitment = commitment_of(&SEED, CHAIN);
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let cms = seal_like_kms(&public(&key), &SEED);
    assert!(open_seed(&key, &cms, CHAIN, &commitment).is_ok());
    // The IV sits before the last 48 bytes (ciphertext) and their 2-byte head.
    let iv = cms.len() - 48 - 2 - 16;
    let last_before_padding = cms.len() - 17;
    let mut opened_anyway = 0;
    for position in [iv + 15, last_before_padding, cms.len() - 1] {
        for change in 1..=255u8 {
            let mut changed = cms.clone();
            changed[position] ^= change;
            // OpenSSL itself does tell these apart.
            let parsed = openssl::cms::CmsContentInfo::from_der(&changed).unwrap();
            opened_anyway += parsed.decrypt_without_cert_check(&key).is_ok() as u32;
            let refusal = open_seed(&key, &changed, CHAIN, &commitment).err();
            assert_eq!(refusal, Some(Refusal::SeedCommitmentMismatch));
        }
    }
    assert!((1..765).contains(&opened_anyway), "the test lost its point");
}
