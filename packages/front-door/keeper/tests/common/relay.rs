//! The launcher's KMS relay, as a very small HTTP server.
#![allow(dead_code)]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};

/// `answer` gets the attestation document and returns a status and a body.
pub fn relay(
    bind: SocketAddr,
    answer: impl Fn(Vec<u8>) -> (u16, String) + Send + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind(bind).unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut length = 0;
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|count| count > 2) {
                if let Some(value) = line.strip_prefix("Content-Length: ") {
                    length = value.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["blob"], "seed");
            let document = STANDARD.decode(body["attestationDocument"].as_str().unwrap()).unwrap();
            let (status, body) = answer(document);
            let head = format!("HTTP/1.1 {status} x\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = reader.get_mut().write_all((head + &body).as_bytes());
        }
    });
    address
}

pub fn kms_answer(cms: &[u8]) -> String {
    json!({ "ciphertextForRecipient": STANDARD.encode(cms) }).to_string()
}
