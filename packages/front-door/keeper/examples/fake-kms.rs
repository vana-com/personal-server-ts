//! The Linux check puts this program on PATH as the launcher's KMS command.
use base64::{engine::general_purpose::STANDARD, Engine};
use keeper::testing::FakeKms;
use serde_json::{json, Value};

fn main() {
    let path = std::env::args().find_map(|s| s.strip_prefix("file://").map(String::from)).unwrap();
    let input: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let document = input["Recipient"]["AttestationDocument"].as_str().unwrap();
    let context = &input["EncryptionContext"];
    let network = context["network"].as_str().unwrap();
    let purpose = context["purpose"].as_str().unwrap();
    let cms = FakeKms::new(14800)
        .decrypt(&STANDARD.decode(document).unwrap(), (network, purpose), &[0x42; 32])
        .unwrap();
    println!("{}", json!({"CiphertextForRecipient": STANDARD.encode(cms)}));
}
