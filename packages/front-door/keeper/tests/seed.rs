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

#[test]
fn relay_retries_an_outage_but_stops_on_denial() {
    let calls = Arc::new(AtomicU32::new(0));
    let seen = calls.clone();
    let (front, status) = boot(move |_| match seen.fetch_add(1, SeqCst) {
        0 => (502, String::new()),
        _ => (403, String::new()),
    });
    assert_eq!(status, "no-seed");
    assert_eq!(calls.load(SeqCst), 2);
    refuses_people(&front);
}

#[test]
fn the_commitment_alone_decides_for_a_well_formed_envelope() {
    let key = rsa_key();
    let commitment = commitment_of(&SEED, CHAIN);
    let cms = seal_like_kms(&public(key), &SEED);
    // An independent CMS implementation can open the software KMS response.
    let parsed = openssl::cms::CmsContentInfo::from_der(&cms).unwrap();
    assert_eq!(parsed.decrypt_without_cert_check(key).unwrap(), SEED);
    assert!(open_seed(key, &cms, CHAIN, &commitment).is_ok());

    let refuse = |bytes: &[u8]| {
        assert_eq!(
            open_seed(key, bytes, CHAIN, &commitment).err(),
            Some(Refusal::SeedCommitmentMismatch)
        );
    };
    let change = |at: usize| {
        let mut changed = cms.clone();
        changed[at] ^= 1;
        changed
    };
    // Offsets in the AWS sample. The last ten bytes close five BER containers.
    let content = cms.len() - 10 - 48;
    let iv = content - 4 - 16;
    let wrong = seal_like_kms(&public(key), &[6; 32]);
    refuse(&wrong);
    refuse(&change(iv));
    refuse(&change(131)); // wrapped key
                          // Flipping the last byte of block two changes the seed and deterministically
                          // breaks the third block's padding. A normal CMS decoder rejects that padding.
    let broken = change(content + 31);
    let parsed = openssl::cms::CmsContentInfo::from_der(&broken).unwrap();
    assert!(parsed.decrypt_without_cert_check(key).is_err());
    refuse(&broken);
    let mut cut = cms.clone();
    cut.remove(content);
    refuse(&cut);
    refuse(&change(0)); // unexpected shape
    refuse(&[&cms[..], &[0]].concat());

    // Changing just the third block leaves the same seed. No padding check may veto it.
    let padding_only = change(content + 47);
    assert!(open_seed(key, &padding_only, CHAIN, &commitment).is_ok());
    let wrong_commitment = commitment_of(&[6; 32], CHAIN);
    assert_eq!(
        open_seed(key, &padding_only, CHAIN, &wrong_commitment).err(),
        Some(Refusal::SeedCommitmentMismatch)
    );
    // A change to the IV affects exactly the corresponding byte of the candidate.
    let mut candidate = SEED;
    candidate[0] ^= 1;
    assert!(open_seed(key, &change(iv), CHAIN, &commitment_of(&candidate, CHAIN)).is_ok());
}

#[test]
fn kms_content_framings_are_exact() {
    let key = rsa_key();
    let commitment = commitment_of(&SEED, CHAIN);
    let sample = seal_like_kms(&public(key), &SEED);
    let (prefix, rest) = sample.split_at(431); // end of the IV in the AWS fixture
    let data = &rest[4..52];
    let opens = |cms: &[u8]| open_seed(key, cms, CHAIN, &commitment).map(|seed| seed.commitment());
    let definite = |bytes: &[u8]| [prefix, &[0x80, bytes.len() as u8], bytes, &[0; 8]].concat();
    let parts = |chunks: &[&[u8]]| {
        let mut cms = [prefix, &[0xa0, 0x80]].concat();
        for chunk in chunks {
            cms.extend([4, chunk.len() as u8]);
            cms.extend_from_slice(chunk);
        }
        cms.extend([0; 10]);
        cms
    };
    assert_eq!(opens(&sample), Ok(commitment));
    assert_eq!(opens(&definite(data)), Ok(commitment));
    assert_eq!(opens(&parts(&[&data[..1], &data[1..33], &data[33..]])), Ok(commitment));

    let long = [data, &[0]].concat();
    for bytes in [&data[..47], &long[..]] {
        for cms in [definite(bytes), parts(&[&bytes[..32], &bytes[32..]])] {
            assert_eq!(opens(&cms), Err(Refusal::SeedCommitmentMismatch));
        }
    }
    assert_eq!(opens(&parts(&[data, &[]])), Err(Refusal::SeedCommitmentMismatch));
    for (mut cms, length) in [(definite(data), 432), (parts(&[data]), 434)] {
        cms.push(0);
        assert_eq!(opens(&cms), Err(Refusal::SeedCommitmentMismatch));
        cms.pop();
        cms[length] -= 1;
        assert_eq!(opens(&cms), Err(Refusal::SeedCommitmentMismatch));
    }
}

fn one_shot(program: &str, host: SocketAddr, commitment: &str, root: &str) -> (i32, String) {
    let output = std::process::Command::new(program)
        .args([&host.to_string(), &CHAIN.to_string(), commitment, root])
        .output()
        .unwrap();
    assert!(output.stderr.is_empty());
    (output.status.code().unwrap(), String::from_utf8(output.stdout).unwrap())
}

#[test]
fn maker_prints_only_public_values_the_keeper_accepts() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let sample = std::array::from_fn::<_, 32, _>(|i| i as u8);
    let host = relay(SocketAddr::from(([127, 0, 0, 1], 0)), move |document| {
        let cms = FakeKms::new(CHAIN).decrypt(&document, CONTEXT, &sample).unwrap();
        (
            200,
            json!({"ciphertext":"YmxvYg==", "ciphertextForRecipient":STANDARD.encode(cms)})
                .to_string(),
        )
    });
    let (status, line) = one_shot(env!("CARGO_BIN_EXE_seed-maker"), host, "", "");
    assert_eq!(status, 0);
    let result: serde_json::Value = serde_json::from_str(&line).unwrap();
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../vectors/derivation.json")).unwrap();
    let network = &vectors["networks"][1];
    assert_eq!(
        result,
        json!({
            "chainId": CHAIN,
            "ciphertext": "YmxvYg==",
            "seedCommitment": network["seedCommitment"]["value"],
            "kmsRootPubkey": network["kmsRoot"]["publicKey"],
        })
    );
    let commitment =
        hex::decode(result["seedCommitment"].as_str().unwrap()).unwrap().try_into().unwrap();
    let cms = seal_like_kms(&public(rsa_key()), &sample);
    assert!(open_seed(rsa_key(), &cms, CHAIN, &commitment).is_ok());
}

#[test]
fn checker_has_one_refusal() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../vectors/derivation.json")).unwrap();
    let network = &vectors["networks"][1];
    let commitment = network["seedCommitment"]["value"].as_str().unwrap();
    let root = network["kmsRoot"]["publicKey"].as_str().unwrap();
    for case in [
        "good",
        "padding",
        "denied",
        "temporary",
        "json",
        "base64",
        "empty",
        "shape",
        "cut",
        "key",
        "iv",
        "content",
        "wrong seed",
        "commitment",
        "root",
    ] {
        let host = relay(SocketAddr::from(([127, 0, 0, 1], 0)), move |document| {
            let sample = std::array::from_fn::<_, 32, _>(|i| i as u8);
            let seed = if case == "wrong seed" { SEED } else { sample };
            let mut cms = FakeKms::new(CHAIN).decrypt(&document, CONTEXT, &seed).unwrap();
            match case {
                "denied" => return (403, String::new()),
                "temporary" => return (502, String::new()),
                "json" => return (200, "{".into()),
                "base64" => return (200, json!({"ciphertextForRecipient":"!"}).to_string()),
                "empty" => cms.clear(),
                "shape" => cms[0] ^= 1,
                "cut" => cms.truncate(450),
                "key" => cms[131] ^= 1,
                "iv" => cms[415] ^= 1,
                "content" => cms[466] ^= 1,
                "padding" => cms[482] ^= 1,
                _ => {}
            }
            (200, kms_answer(&cms))
        });
        let bad_commitment = "00".repeat(32);
        let bad_root = "00".repeat(33);
        let output = one_shot(
            env!("CARGO_BIN_EXE_seed-check"),
            host,
            if case == "commitment" { &bad_commitment } else { commitment },
            if case == "root" { &bad_root } else { root },
        );
        let expected =
            if matches!(case, "good" | "padding") { (0, "ok\n") } else { (1, "refused\n") };
        assert_eq!((output.0, output.1.as_str()), expected, "{case}");
    }
}
