//! csr-verify EXPECTED_PCR0 < bundle.json > verified.csr
use std::io::{Read, Write};

fn verify() -> Option<String> {
    let image = hex::decode(std::env::args().nth(1)?).ok()?;
    let mut input = Vec::new();
    std::io::stdin().take(65537).read_to_end(&mut input).ok()?;
    if input.len() > 65536 {
        return None;
    }
    keeper::attest::verify_csr(&input, &image.try_into().ok()?).ok()
}

fn main() {
    let Some(csr) = verify() else {
        eprintln!("CSR verification failed");
        std::process::exit(1);
    };
    std::io::stdout().write_all(csr.as_bytes()).unwrap();
}
