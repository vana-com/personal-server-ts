//! The local API: which role may ask what, and what the answers look like.

mod common;

use common::*;
use keeper::channel::End;
use keeper::handoff::PERSON;
use keeper::testing::{FakeNsm, TEST_IMAGE};
use keeper::wire::{sha256, Refusal};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;

fn refused(answer: Result<Value, String>) -> String {
    answer.expect_err("must be refused")
}

#[test]
fn each_role_has_its_own_operations() {
    let front = front();
    let mut node = Node::connect(&front.api);
    for op in ["assignment", "ready", "refuse", "seed", "openBlob", ""] {
        let args = json!({ "sessionId": "x", "reason": "failed" });
        assert_eq!(refused(node.call(op, args)), "not-allowed", "{op}");
    }
    let person = keeper(PERSON, FakeNsm::new(TEST_IMAGE), 2_000);
    let mut node = Node::connect(&person.api);
    for op in ["deriveKey", "info", "assign", "release"] {
        let args = json!({ "path": "front/tokens/v1", "sessionId": "x" });
        assert_eq!(refused(node.call(op, args)), "not-allowed", "{op}");
    }
    let status = node.call("status", json!({})).unwrap();
    assert_eq!(status["role"], "user");
    assert_eq!(status["seed"], "waiting");
}

#[test]
fn a_front_door_answers_in_the_shape_of_the_contract() {
    let front = front();
    let mut node = Node::connect(&front.api);
    let status = node.call("status", json!({})).unwrap();
    let pcr0 = format!("0x{}", hex::encode(TEST_IMAGE));
    let expected = json!({ "role": "front", "pcr0": pcr0, "seed": "ready", "clockDriftMs": 0 });
    assert_eq!(status, expected);

    let derived = node.call("deriveKey", json!({ "path": "front/tokens/v1" })).unwrap();
    assert_eq!(derived["key"].as_str().unwrap().len(), 64);
    let chain = derived["signatureChain"].as_array().unwrap();
    assert!(chain.len() == 2 && chain.iter().all(|link| link.as_str().unwrap().len() == 130));
    for args in [
        json!({ "path": "commit" }),
        json!({}),
        json!({ "path": "front/tokens/v1", "purpose": "x" }),
        json!({ "path": 1 }),
    ] {
        assert_eq!(refused(node.call("deriveKey", args)), "not-allowed");
    }

    let report = "ab".repeat(32);
    let info = node.call("info", json!({ "reportData": report })).unwrap();
    assert_eq!(info["appId"], format!("0x{}", "fd".repeat(20)));
    let compose = format!("0x{}", hex::encode(sha256(&TEST_IMAGE)));
    assert_eq!(info["composeHash"], compose);
    let document = info["attestationDocument"].as_str().unwrap();
    assert!(document.contains(&hex::encode("vana-fd/identity/v1")));
    assert!(document.contains(&"ab".repeat(32)));
    for wrong in ["", "ab", &report[2..], &format!("0x{report}"), &format!("{report}ab")] {
        let answer = node.call("info", json!({ "reportData": wrong }));
        assert_eq!(refused(answer), "not-allowed");
    }
}

#[test]
fn only_nodes_group_gets_to_the_sockets() {
    let front = front();
    let mode = |path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(front.api.parent().unwrap()), 0o710);
    assert_eq!(mode(&front.api), 0o660);
    let person = person();
    let waiting = front.keeper.assign(person.address, SECRET).unwrap();
    for socket in &waiting.session.sockets {
        assert_eq!(mode(socket), 0o660);
    }
    let sockets = waiting.session.sockets.clone();
    waiting.session.end(End::Released);
    assert!(sockets.iter().all(|socket| !socket.exists()));
}

#[test]
fn bad_lines_do_not_stop_the_api() {
    let front = front();
    let mut raw = UnixStream::connect(&front.api).unwrap();
    for line in [
        "",
        "{}",
        "[]",
        "null",
        "{\"id\":1}",
        "\u{fffd}",
        "{\"id\":-1,\"op\":\"status\",\"args\":{}}",
    ] {
        raw.write_all(format!("{line}\n").as_bytes()).unwrap();
    }
    raw.write_all(b"{\"id\":7,\"op\":\"status\",\"args\":{}}\n").unwrap();
    let mut answer = [0; 8];
    raw.read_exact(&mut answer).unwrap();
    assert!(Node::connect(&front.api).call("status", json!({})).is_ok());
    // A line without an end is cut off, not collected for ever.
    assert!(raw.write_all(&vec![b'x'; 3 << 20]).is_err());
    assert!(Node::connect(&front.api).call("status", json!({})).is_ok());
}

/// A person sandbox whose Node the test plays itself.
fn quiet_person(timeout_ms: u64) -> (Sandbox, SocketAddr, Node) {
    let person = keeper(PERSON, FakeNsm::new(TEST_IMAGE), timeout_ms);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = person.keeper.clone();
    keeper::spawn("person", move || server.serve_person(listener));
    let node = Node::connect(&person.api);
    (person, address, node)
}

fn answer_steps(node: &mut Node, steps: &Value, own: &str, name: &str) {
    for step in steps.as_array().unwrap() {
        let id = if step["session"] == "own" { own } else { "other" };
        let mut args = json!({ "sessionId": id });
        if let Some(reason) = step.get("reason") {
            args["reason"] = reason.clone();
        }
        let answer = node.call(step["op"].as_str().unwrap(), args);
        let answer = match answer {
            Ok(Value::Null) => "ok".to_owned(),
            Err(why) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(answer, step["answer"].as_str().unwrap(), "{name}: {step}");
    }
}

#[test]
fn the_keeper_answers_as_the_typescript_fake_does() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/person-answers.json");
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 12);
    let front = front();
    std::thread::scope(|scope| {
        for case in cases {
            let front = &front;
            scope.spawn(move || {
                let name = case["name"].as_str().unwrap();
                let (_person, address, mut node) = quiet_person(1_500);
                answer_steps(&mut node, &case["before"], "", name);
                let assigned = scope.spawn(move || assign(front, address));
                let assignment = node.call("assignment", json!({})).unwrap();
                let secret: Value = serde_json::from_slice(SECRET).unwrap();
                assert_eq!(assignment["secret"], secret);
                let own = assignment["session"]["sessionId"].as_str().unwrap();

                answer_steps(&mut node, &case["during"], own, name);
                let result = assigned.join().unwrap();
                let outcome = result.as_ref().map_or_else(|why| why.name(), |_| "ok".into());
                assert_eq!(outcome, case["front"].as_str().unwrap(), "{name}");
                let mut end = result.is_err().then(|| node.next_event());
                answer_steps(&mut node, &case["late"], own, name);
                if end.is_none() && !case["end"].is_null() {
                    end = Some(node.next_event());
                }
                match end {
                    Some(event) => {
                        assert_eq!(event["event"], "session-end", "{name}");
                        assert_eq!(event["sessionId"], own, "{name}");
                        assert_eq!(event["reason"], case["end"], "{name}");
                    }
                    None => {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        node.call("status", json!({})).unwrap();
                        assert!(node.events.is_empty() && case["end"].is_null(), "{name}");
                    }
                }
                // The secret is handed over once.
                let again = node.call("assignment", json!({}));
                assert_eq!(again, Err("already-assigned".into()), "{name}");
            });
        }
    });
}

#[test]
fn both_sides_have_the_same_session_and_hear_of_its_end() {
    let front = front();
    let mut front_node = Node::connect(&front.api);
    front_node.call("status", json!({})).unwrap();
    let person = person();
    let mut live = assign(&front, person.address).unwrap();
    assert_eq!(live.ask("hello").unwrap(), "hello");
    let id = json!({ "sessionId": live.session.id });
    front_node.call("release", id.clone()).unwrap();
    front_node.call("release", id).unwrap();
    let event = front_node.next_event();
    let expected =
        json!({ "event": "session-end", "sessionId": live.session.id, "reason": "released" });
    assert_eq!(event, expected);
    assert!(matches!(person.next(), Seen::Secret(_)));
    assert_eq!(person.next(), Seen::Ended("peer-closed".into()));
}

#[test]
fn a_secret_up_to_a_megabyte_fits() {
    let front = front();
    let of_size = |size: usize| [b"\"", &vec![b'x'; size - 2][..], b"\""].concat();
    let person = person();
    let largest = of_size(1 << 20);
    assert!(front.keeper.assign(person.address, &largest).is_ok());
    let Seen::Secret(secret) = person.next() else {
        panic!("no secret");
    };
    assert_eq!(secret.as_bytes(), largest);
    let refused = front.keeper.assign(self::person().address, &of_size((1 << 20) + 1));
    assert_eq!(refused.err(), Some(Refusal::Failed));
}

/// Ten megabytes both ways on both connections at once.
/// `two_keepers.rs` watches the keeper's memory.
#[test]
fn ten_megabytes_through_the_channel() {
    const SIZE: usize = 10 << 20;
    let (front, person) = (front(), person());
    let mut live = assign(&front, person.address).unwrap();
    let data: Vec<u8> = (0..SIZE).map(|at| (at * 31 + at / 251) as u8).collect();
    std::thread::scope(|scope| {
        for stream in [&live.requests, &live.callbacks] {
            let (data, mut writer, mut reader) = (&data, stream, stream);
            scope.spawn(move || writer.write_all(data).unwrap());
            scope.spawn(move || {
                let mut back = vec![0; SIZE];
                reader.read_exact(&mut back).unwrap();
                assert!(back == *data, "bytes changed on the way");
            });
        }
    });
    assert_eq!(live.ask("after that").unwrap(), "after that");
}

#[test]
fn a_stalled_node_cannot_delay_clock_shutdown() {
    use std::sync::{atomic::Ordering, mpsc};
    use std::time::Duration;

    let front = front();
    let people = [person(), person(), person()];
    let [marker, first, second] = people.each_ref().map(|p| assign(&front, p.address).unwrap());

    // Hand the API a connection whose outgoing buffer is already full. Node
    // sends a release to prove registration, but never reads a single byte.
    let (mut node, mut writer) = UnixStream::pair().unwrap();
    writer.set_nonblocking(true).unwrap();
    for chunk in [&[0; 8192][..], &[0]] {
        let error = loop {
            if let Err(error) = writer.write_all(chunk) {
                break error;
            }
        };
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }
    writer.set_nonblocking(false).unwrap();
    let keeper = front.keeper.clone();
    let (closed, disconnected) = mpsc::channel();
    std::thread::spawn(move || {
        keeper.serve_node(writer).unwrap();
        let _ = closed.send(());
    });
    let release = json!({"id": 1, "op": "release", "args": {"sessionId": marker.session.id}});
    writeln!(node, "{release}").unwrap();
    assert_eq!(marker.end(), End::Released);

    front.nsm.offline.store(true, Ordering::SeqCst);
    let keeper = front.keeper.clone();
    let (done, shutdown) = mpsc::channel();
    std::thread::spawn(move || {
        keeper.check_clock();
        let _ = done.send(());
    });
    shutdown.recv_timeout(Duration::from_secs(2)).expect("clock shutdown blocked on Node");
    for live in [first, second] {
        assert_eq!(live.session.ended(), Some(End::Clock));
    }
    disconnected.recv_timeout(Duration::from_secs(8)).expect("stalled Node still connected");
}

#[test]
fn only_a_front_can_attest_a_csr_digest() {
    let front = front();
    let mut node = Node::connect(&front.api);
    let args = json!({ "reportData": "ab".repeat(32) });
    let doc = node.call("attestCsr", args.clone()).unwrap();
    assert!(doc.as_str().unwrap().contains(&hex::encode("vana-fd/tls-csr/v1")));
    assert_eq!(refused(node.call("attestCsr", json!({"reportData": "ab"}))), "not-allowed");
    let person = person();
    assert_eq!(refused(Node::connect(&person.inner.api).call("attestCsr", args)), "not-allowed");
}

#[test]
fn csr_verifier_returns_only_the_exact_request_of_a_recent_approved_front() {
    use keeper::attest::{csr_purpose, document, verify_csr};
    use openssl::{hash::MessageDigest, x509::X509Req};
    let mut req = X509Req::builder().unwrap();
    req.set_pubkey(rsa_key()).unwrap();
    req.sign(rsa_key(), MessageDigest::sha256()).unwrap();
    let csr = String::from_utf8(req.build().to_pem().unwrap()).unwrap();
    let digest = sha256(csr.as_bytes());
    let front = front();
    let proof = Node::connect(&front.api)
        .call("attestCsr", json!({"reportData": hex::encode(digest)}))
        .unwrap();
    let bundle = |csr: &str, proof: &Value| {
        serde_json::to_vec(&json!({"csr":csr, "attestationDocument":proof})).unwrap()
    };
    let input = bundle(&csr, &proof);
    // Exercise stdin/stdout with the test root. No bytes reach stdout on failure.
    let run = |image: &[u8]| {
        use std::process::{Command, Stdio};
        let mut command = Command::new(env!("CARGO_BIN_EXE_csr-verify"))
            .arg(hex::encode(image))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        command.stdin.take().unwrap().write_all(&input).unwrap();
        command.wait_with_output().unwrap()
    };
    let good = run(&TEST_IMAGE);
    assert!(good.status.success());
    assert_eq!(good.stdout, csr.as_bytes());
    let bad = run(&OTHER_IMAGE);
    assert!(!bad.status.success());
    assert!(bad.stdout.is_empty());
    assert_eq!(verify_csr(&input, &OTHER_IMAGE), Err(Refusal::ImageNotApproved));
    assert_eq!(verify_csr(&bundle(csr.trim(), &proof), &TEST_IMAGE), Err(Refusal::WrongPurpose));
    let signed = |nsm: &FakeNsm, purpose: &[u8]| {
        let doc = document(nsm, purpose, None, None).unwrap();
        bundle(&csr, &json!(hex::encode(doc)))
    };
    let purpose = csr_purpose(&digest);
    let user = FakeNsm::with_role(TEST_IMAGE, PERSON);
    assert_eq!(verify_csr(&signed(&user, &purpose), &TEST_IMAGE), Err(Refusal::WrongRole));
    let mut old = FakeNsm::with_role(TEST_IMAGE, "front");
    old.time_offset_ms = -601_000;
    assert_eq!(verify_csr(&signed(&old, &purpose), &TEST_IMAGE), Err(Refusal::Clock));
    let identity = keeper::attest::identity_purpose(&digest);
    assert_eq!(verify_csr(&signed(&front.nsm, &identity), &TEST_IMAGE), Err(Refusal::WrongPurpose));
    let mut corrupt = hex::decode(proof.as_str().unwrap()).unwrap();
    *corrupt.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_csr(&bundle(&csr, &json!(hex::encode(corrupt))), &TEST_IMAGE),
        Err(Refusal::CoseSignature)
    );
}
