//! The fixed values: the handoff's own, S1's derivation, and the names.

mod common;

use keeper::attest::{extended_once, identity_purpose};
use keeper::channel::Direction;
use keeper::handoff::{open_share, transcript, Opening, SessionKeys};
use keeper::seed::{purpose, Seed};
use keeper::wire::{encode, hash, sha256, Refusal};
use serde_json::Value;

fn read(path: &str) -> Value {
    let path = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().expect("a hex string")).unwrap()
}

fn array(value: &Value) -> [u8; 32] {
    bytes(value).try_into().unwrap()
}

#[test]
fn handoff() {
    use hpke::{kem::X25519HkdfSha256, Deserializable, Kem};
    let v = read("vectors/handoff-v3.json");
    let input = &v["input"];
    let opening = Opening {
        assignment: array(&input["assignment"]),
        nonce_f: array(&input["nonceF"]),
        nonce_s: array(&input["nonceS"]),
    };
    let person_key = array(&v["personPublicKey"]);
    let (doc_s, doc_f) = (bytes(&input["docS"]), bytes(&input["docF"]));
    assert_eq!(opening.t1(), array(&v["t1"]["hash"]));
    let t2 = opening.t2(&person_key, &doc_s);
    assert_eq!(t2, array(&v["t2"]["hash"]));
    let tr = transcript(&t2, &doc_f);
    assert_eq!(tr, array(&v["tr"]["hash"]));
    let parts: [&[u8]; 2] = [&t2, &sha256(&doc_f)];
    assert_eq!(encode(&parts), bytes(&v["tr"]["encoded"]));
    assert_eq!(hash(&parts), tr);
    for part in ["t1", "t2", "tr"] {
        let encoded = bytes(&v[part]["encoded"]);
        assert_eq!(sha256(&encoded), array(&v[part]["hash"]));
    }

    let pcr = &v["pcr"];
    assert_eq!(extended_once(&opening.assignment)[..], bytes(&pcr["assignment"]));
    assert_eq!(extended_once(b"front")[..], bytes(&pcr["front"]));
    assert_eq!(extended_once(b"user")[..], bytes(&pcr["user"]));

    let (a, b) = (array(&input["a"]), array(&input["b"]));
    let private = |name: &str| {
        let raw = bytes(&input[name]);
        <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(&raw).unwrap()
    };
    let person = private("personPrivateKey");
    let front = private("frontPrivateKey");
    let (sealed_a, sealed_b) = (bytes(&v["sealedA"]), bytes(&v["sealedB"]));
    assert_eq!(*open_share(&person, &tr, &sealed_a).unwrap(), a);
    assert_eq!(*open_share(&front, &tr, &sealed_b).unwrap(), b);
    let swapped = open_share(&front, &tr, &sealed_a).map(|_| ());
    assert_eq!(swapped, Err(Refusal::AuthenticationFailed));

    let keys = SessionKeys::new(&a, &b, &tr);
    let streams = v["streams"].as_array().unwrap();
    assert_eq!(streams.len(), 4);
    for stream in streams {
        let text = |name: &str| stream[name].as_str().unwrap();
        let key = *keys.key(text("label"), text("direction"));
        assert_eq!(key, array(&stream["key"]));
        let (mut sealer, mut opener) = (Direction::new(&key), Direction::new(&key));
        for record in stream["records"].as_array().unwrap() {
            let plaintext = record["plaintext"].as_str().unwrap().as_bytes();
            let sealed = bytes(&record["record"]);
            assert_eq!(sealer.seal(plaintext).unwrap(), sealed);
            assert_eq!(opener.open(&sealed).unwrap()[..], *plaintext);
        }
    }
}

#[test]
fn derivation() {
    let v = read("../vectors/derivation.json");
    let value = array(&v["seed"]);
    let pcr0 = bytes(&v["composeHash"]["pcr0"]);
    assert_eq!(sha256(&pcr0), array(&v["composeHash"]["value"]));
    let identity = &v["identityUserData"];
    let user_data = identity_purpose(&array(&identity["reportData"]));
    assert_eq!(user_data, bytes(&identity["value"]));
    let networks = v["networks"].as_array().unwrap();
    assert_eq!(networks.len(), 2);
    for network in networks {
        let chain_id = network["chainId"].as_u64().unwrap();
        let app_id: [u8; 20] = bytes(&network["appId"]).try_into().unwrap();
        let seed: Seed = common::seed(&value, chain_id);
        assert_eq!(seed.commitment(), array(&network["seedCommitment"]["value"]));
        for key in network["keys"].as_array().unwrap() {
            let path = key["path"].as_str().unwrap();
            assert_eq!(purpose(path), key["purpose"].as_str(), "{path}");
            let derived = seed.key(path, &app_id).unwrap();
            assert_eq!(*derived.key, array(&key["key"]), "{path}");
            for (link, expected) in derived.signature_chain.iter().zip([0, 1]) {
                assert_eq!(link[..], bytes(&key["signatureChain"][expected]));
            }
        }
        for path in v["refusedPaths"].as_array().unwrap() {
            let refusal = seed.key(path.as_str().unwrap(), &app_id).err();
            assert_eq!(refusal, Some(Refusal::NotAllowed), "{path}");
        }
    }
}

#[test]
fn paths_at_their_limits() {
    let user = format!("users/0x{}", "ab".repeat(32));
    assert!(purpose(&format!("{user}/secrets/drk/v999999999")).is_some());
    let names = [
        ("a", true),
        ("mcp-dev.vana.org", true),
        (&"a".repeat(253), true),
        (&"a".repeat(254), false),
        ("-a", false),
        ("a.", false),
        ("a b", false),
        ("é", false),
    ];
    for (name, allowed) in names {
        let found = purpose(&format!("front/tls/{name}/v1")).is_some();
        assert_eq!(found, allowed, "{name}");
    }
}

/// The names in Rust are the names in the TypeScript contract.
#[test]
fn refusal_names() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../src/contracts/keeper.ts");
    let contract = std::fs::read_to_string(path).unwrap();
    let list = contract.split("REFUSAL_REASONS = [").nth(1).unwrap();
    let list = list.split("] as const").next().unwrap();
    let names = list.split('"').skip(1).step_by(2).filter(|name| !name.contains(' '));
    let mut count = 0;
    for name in names {
        assert_eq!(Refusal::from_peer(name.as_bytes()).name(), name);
        count += 1;
    }
    assert_eq!(count, 23);
    assert_eq!(Refusal::from_peer(b"something else"), Refusal::Failed);
    assert_eq!(Refusal::from_peer(b"\xff\"\n"), Refusal::Failed);
}
