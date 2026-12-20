#![cfg(all(feature = "fake-nsm", feature = "seed-maker"))]
mod common;
#[path = "common/relay.rs"]
mod relay;
use base64::{engine::general_purpose::STANDARD, Engine};
use keeper::{
    maker,
    testing::{self, FakeKms, FakeNsm, TEST_IMAGE},
};
use openssl::ssl::{SslAcceptor, SslMethod};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::net::UnixStream,
    process::{Command, Stdio},
};

const CHAIN: u64 = 14800;
const MAKER: [u8; 48] = [0x22; 48];

fn setup(case: &'static str) -> Result<Value, keeper::wire::Refusal> {
    let arn = format!("arn:aws:kms:us-test-1:{}:key/example", "0".repeat(12));
    let guest_arn = arn.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (mut guest, mut host) = UnixStream::pair().unwrap();
    let server = std::thread::spawn(move || {
        let mut body = String::new();
        BufReader::new(&host).read_line(&mut body).unwrap();
        let request: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(request["KeyId"], arn);
        assert_eq!(request["NumberOfBytes"], 32);
        assert_eq!(request["EncryptionContext"], json!({"network":"14800","purpose":"seed"}));
        let headers = json!({"Authorization":"AWS4-HMAC-SHA256 test","X-Amz-Date":"20261217T000000Z","X-Amz-Security-Token":"token"});
        writeln!(host, "{headers}").unwrap();
        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        if case == "swap" {
            server.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2)).unwrap();
        }
        let (cert, key) = testing::server_certificate(if case == "name" {
            "other.example.com"
        } else {
            "kms.us-test-1.amazonaws.com"
        });
        server.set_certificate(&cert).unwrap();
        server.set_private_key(&key).unwrap();
        let socket = listener.accept().unwrap().0;
        let Ok(mut tls) = server.build().accept(socket) else { return };
        let mut reader = BufReader::new(&mut tls);
        let mut line = String::new();
        while !line.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut line).unwrap() > 0);
        }
        assert!(line.starts_with("POST / HTTP/1.1\r\nHost: kms.us-test-1.amazonaws.com\r\n"));
        let mut bytes = vec![0; body.len() - 1];
        reader.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, body.trim_end().as_bytes());
        let doc =
            STANDARD.decode(request["Recipient"]["AttestationDocument"].as_str().unwrap()).unwrap();
        let seed = if case == "swap" { [6; 32] } else { [5; 32] };
        let mut kms = FakeKms::new(CHAIN);
        kms.approved_images = [MAKER].into();
        let cms = kms.decrypt(&doc, ("14800", "seed"), &seed).unwrap();
        let arn = if case == "key" { format!("{arn}-other") } else { arn };
        let answer = json!({
            "KeyId": arn, "CiphertextBlob": "YmxvYg==",
            "Plaintext": if case=="plaintext" {"unexpected"} else {""},
            "CiphertextForRecipient": STANDARD.encode(cms)
        })
        .to_string();
        let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{answer}", answer.len());
        if case == "swap" {
            // The host can wrap its own seed to the public recipient but cannot authenticate a TLS record.
            tls.get_mut().write_all(reply.as_bytes()).unwrap();
        } else {
            tls.write_all(reply.as_bytes()).unwrap();
        }
    });
    let mut nsm = FakeNsm::new(MAKER);
    if case == "expired" {
        nsm.time_offset_ms = 172_800_000;
    }
    let roots = if case == "root" {
        include_bytes!("../src/aws-nitro-root.pem").to_vec()
    } else {
        testing::test_root().to_pem().unwrap()
    };
    let mut settings = common::settings(2000);
    settings.seed_commitment = [0; 32];
    let result = maker::make(&nsm, &settings, &guest_arn, addr, &roots, &mut guest);
    server.join().unwrap();
    result
}

fn run_verifier(output: &Value, image: [u8; 48]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_seed-verify"))
        .arg(hex::encode(image))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{output}").unwrap();
    child.wait_with_output().unwrap()
}

fn verify(output: &Value, image: [u8; 48]) -> Option<Value> {
    let result = run_verifier(output, image);
    assert!(result.stderr.is_empty());
    if result.status.success() {
        Some(serde_json::from_slice(&result.stdout).unwrap())
    } else {
        assert!(result.stdout.is_empty());
        None
    }
}

#[test]
fn verified_maker_output_opens_in_the_keeper() {
    let output = setup("good").unwrap();
    let values = verify(&output, MAKER).unwrap();
    let blob = STANDARD.decode(values["ciphertext"].as_str().unwrap()).unwrap();
    assert_eq!(values["chainId"], CHAIN);
    assert_eq!(values["encryptionContext"], json!({"network":"14800","purpose":"seed"}));
    assert_eq!(values["kmsRootPubkey"].as_str().unwrap().len(), 66);
    assert!(!output.to_string().contains(&hex::encode([5; 32])));
    assert!(!output.to_string().contains(&STANDARD.encode([5; 32])));
    let host = relay::relay("127.0.0.1:0".parse().unwrap(), move |doc| {
        if blob != b"blob" {
            return (403, String::new());
        }
        let cms = FakeKms::new(CHAIN).decrypt(&doc, ("14800", "seed"), &[5; 32]).unwrap();
        (200, relay::kms_answer(&cms))
    });
    let commitment =
        hex::decode(values["seedCommitment"].as_str().unwrap()).unwrap().try_into().unwrap();
    let front = FakeNsm::with_role(TEST_IMAGE, "front");
    assert!(keeper::seed::fetch(&front, host, CHAIN, &commitment).is_ok());
}

#[test]
fn kms_peer_and_answer_must_match_the_image() {
    for case in ["swap", "root", "name", "expired", "key", "plaintext"] {
        assert!(setup(case).is_err(), "{case}");
    }
}

#[test]
fn verify_rejects_any_change_or_another_image() {
    let output = setup("good").unwrap();
    assert!(verify(&output, TEST_IMAGE).is_none());
    for name in [
        "chainId",
        "encryptionContext",
        "seedCommitment",
        "keyId",
        "kmsRootPubkey",
        "dynamoPublicKey",
        "ciphertext",
    ] {
        let mut changed = output.clone();
        changed["values"][name] = json!("changed");
        assert!(verify(&changed, MAKER).is_none(), "{name}");
    }
    let mut changed = output.clone();
    let mut doc = STANDARD.decode(output["attestationDocument"].as_str().unwrap()).unwrap();
    *doc.last_mut().unwrap() ^= 1;
    changed["attestationDocument"] = json!(STANDARD.encode(doc));
    assert!(verify(&changed, MAKER).is_none());
}

#[test]
fn offline_seal_opens_only_after_an_approved_boot() {
    let values = verify(&setup("good").unwrap(), MAKER).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_seal-dynamo"))
        .args([values["dynamoPublicKey"].as_str().unwrap(), "us-east-1", "state"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let keys = r#"{"accessKeyId":"AAAAAAAAAAAAAAAAAAAA","secretAccessKey":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}"#;
    writeln!(child.stdin.take().unwrap(), "{keys}").unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success());
    let blob = String::from_utf8(result.stdout).unwrap();
    assert!(!blob.contains("BBBBBBBBBBBBBBBBBBBB"));
    let host = relay::relay("127.0.0.1:0".parse().unwrap(), move |doc| {
        match FakeKms::new(CHAIN).decrypt(&doc, ("14800", "seed"), &[5; 32]) {
            Some(cms) => (200, relay::kms_answer(&cms)),
            None => (403, String::new()),
        }
    });
    let args = |name: &str, blob: &str| json!({"region":"us-east-1","tableName":name,"blob":blob});
    let valid = args("state", blob.trim());
    for (role, image, reason) in
        [("front", common::OTHER_IMAGE, "no-seed"), ("user", TEST_IMAGE, "not-allowed")]
    {
        let guest = common::keeper(role, FakeNsm::new(image), 2000);
        if role == "front" {
            guest.keeper.fetch_seed(host);
        }
        let mut node = common::Node::connect(&guest.api);
        assert_eq!(node.call("openDynamo", valid.clone()), Err(reason.into()));
    }
    let front = common::keeper("front", FakeNsm::new(TEST_IMAGE), 2000);
    front.keeper.fetch_seed(host);
    let mut node = common::Node::connect(&front.api);
    assert_eq!(
        node.call("openDynamo", valid).unwrap(),
        serde_json::from_str::<Value>(keys).unwrap()
    );
    assert!(node.call("openDynamo", args("other", blob.trim())).is_err());
    assert!(node.call("openDynamo", args("state", &blob[..30])).is_err());
}

#[test]
fn verifier_refuses_an_authenticated_legacy_ceremony() {
    let mut output = setup("good").unwrap();
    let values = &mut output["values"];
    values.as_object_mut().unwrap().remove("dynamoPublicKey");
    let hash = keeper::wire::sha256(format!("keeper-seed-output-v1:{values}").as_bytes());
    let doc = keeper::attest::document(&FakeNsm::new(MAKER), &hash, None, None).unwrap();
    output["attestationDocument"] = json!(STANDARD.encode(doc));
    let result = run_verifier(&output, MAKER);
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8(result.stderr).unwrap().contains("dynamoPublicKey"));
}

#[test]
fn maker_refuses_an_existing_commitment_before_requesting_a_signature() {
    let mut host = std::io::Cursor::new(Vec::new());
    let result = maker::make(
        &FakeNsm::new(MAKER),
        &common::settings(2000),
        "unused",
        "127.0.0.1:0".parse().unwrap(),
        &[],
        &mut host,
    );
    assert_eq!(result, Err(keeper::wire::Refusal::SeedAlreadySet));
    assert!(host.into_inner().is_empty());
}

#[test]
fn sealer_explains_a_missing_verified_key() {
    let output = Command::new(env!("CARGO_BIN_EXE_seal-dynamo"))
        .args(["", "us-east-1", "state"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr).unwrap().contains("dynamoPublicKey"));
}
