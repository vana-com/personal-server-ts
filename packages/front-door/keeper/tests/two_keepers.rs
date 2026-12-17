//! The real program, twice on one Linux machine: a front door and a person
//! sandbox, each starting its own Node. HTTP/2 runs both ways between the two.
#![cfg(target_os = "linux")]

mod common;
#[path = "common/relay.rs"]
mod relay;

use common::{commitment_of, CHAIN};
use keeper::testing::FakeKms;
use relay::{kms_answer, relay};
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn two_node_programs_speak_http2_through_two_keepers() {
    let seed = [5; 32];
    let host = relay(SocketAddr::from(([127, 0, 0, 1], 0)), move |document| {
        let kms = FakeKms::new(CHAIN);
        let cms = kms.decrypt(&document, ("14800", "seed"), &seed);
        (200, kms_answer(&cms.expect("KMS must allow this document")))
    });
    let dir = common::socket_dir().path;
    std::fs::create_dir_all(&dir).unwrap();
    let node = |name: &str| {
        let script = format!("{}/tests/node/{name}.mjs", env!("CARGO_MANIFEST_DIR"));
        let program = std::env::var("NODE").unwrap_or("/usr/bin/node".into());
        [program, script]
    };
    let settings = json!({
        "chainId": CHAIN,
        "appId": "fd".repeat(20),
        "seedCommitment": hex::encode(commitment_of(&seed, CHAIN)),
        "hostPort": host.port(),
        "nodeUser": unsafe { libc::getuid() },
        "frontCommand": node("front"),
        "userCommand": node("person"),
    });
    let path = dir.join("keeper.json");
    std::fs::write(&path, settings.to_string()).unwrap();
    let start = |address: &str, role: &str| {
        Command::new(env!("CARGO_BIN_EXE_keeper"))
            .arg(&path)
            .args(["net", &format!("{address}/30"), "127.0.0.1", role])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    };

    let mut person = start("127.0.0.2", "user");
    let output = person.stdout.take().unwrap();
    let mut lines = BufReader::new(output).lines().map_while(Result::ok);
    let person = Running(person);
    assert!(lines.any(|line| line == "ok"), "the person sandbox did not start");
    let _rest = std::thread::spawn(move || lines.for_each(|line| println!("person: {line}")));

    let mut front = start("127.0.0.1", "front");
    let output = front.stdout.take().unwrap();
    let front = Running(front);
    let mut passed = false;
    for line in BufReader::new(output).lines().map_while(Result::ok) {
        println!("front: {line}");
        passed |= line == "all checks passed";
    }
    // Node has ended, so its keeper has: the sandbox would stop here.
    let mut front = front;
    assert_eq!(front.0.wait().unwrap().code(), Some(1));
    assert!(passed, "see the lines above");
    // 120 MB went through the other keeper. None of it may have piled up.
    let status = std::fs::read_to_string(format!("/proc/{}/status", person.0.id())).unwrap();
    let peak = status.lines().find_map(|line| line.strip_prefix("VmHWM:")).unwrap();
    println!("peak memory of a keeper: {}", peak.trim());
    let peak: u32 = peak.split_whitespace().next().unwrap().parse().unwrap();
    assert!(peak < 24 * 1024, "{peak} kB");
    let _ = std::fs::remove_dir_all(dir);
}

/// A front door serves one person after another for weeks.
#[test]
fn nothing_of_an_ended_session_stays_in_a_front_door() {
    let session_threads = || {
        let tasks = std::fs::read_dir("/proc/self/task").unwrap().flatten();
        let names = tasks.filter_map(|task| std::fs::read_to_string(task.path().join("comm")).ok());
        names.filter(|name| name.starts_with("keeper-session")).count()
    };
    let front = common::front();
    for round in 0..20 {
        let person = common::person();
        let waiting = front.keeper.assign(person.address, common::SECRET).unwrap();
        let session = waiting.session.clone();
        waiting.run();
        if round % 2 == 0 {
            // Without this, Node never came for its sockets.
            let _ = std::os::unix::net::UnixStream::connect(&session.sockets[0]).unwrap();
        }
        session.end(keeper::channel::End::Released);
    }
    let give_up = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while session_threads() > 0 {
        assert!(std::time::Instant::now() < give_up, "{} threads are left", session_threads());
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
