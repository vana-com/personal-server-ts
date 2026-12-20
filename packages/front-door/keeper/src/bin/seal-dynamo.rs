//! Offline operator tool. Plaintext enters only on stdin.
use std::io::Read;
use zeroize::Zeroizing;

fn seal() -> Option<String> {
    let args: Vec<_> = std::env::args().collect();
    let [_, public, region, table] = args.as_slice() else { return None };
    let public = hex::decode(public).ok()?.try_into().ok()?;
    let mut input = Zeroizing::new(Vec::with_capacity(4097));
    std::io::stdin().take(4097).read_to_end(&mut input).ok()?;
    if input.len() > 4096 {
        return None;
    }
    keeper::seed::seal_dynamo(&public, region, table, &input).ok()
}

fn main() {
    let Some(blob) = seal() else {
        eprintln!("Expected seal-dynamo PUBLIC_KEY REGION TABLE and IAM key JSON on stdin.");
        eprintln!("Use the verified dynamoPublicKey. If it is missing, do not recreate the seed.");
        std::process::exit(1);
    };
    println!("{blob}");
}
