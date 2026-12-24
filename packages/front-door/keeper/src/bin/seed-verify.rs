use std::io::Read;

fn main() {
    let mut input = Vec::new();
    let image = std::env::args().nth(1).and_then(|s| hex::decode(s).ok());
    let Some(values) = image.and_then(|pcr| {
        std::io::stdin().take(65537).read_to_end(&mut input).ok()?;
        if input.len() > 65536 {
            return None;
        }
        match keeper::maker::verify(&input, &pcr.try_into().ok()?) {
            Err(keeper::wire::Refusal::NoPk) => {
                eprintln!("Missing or invalid dynamoPublicKey. Existing seeds are unsupported.");
                eprintln!("Do not generate a replacement seed.");
                None
            }
            result => result.ok(),
        }
    }) else {
        std::process::exit(1)
    };
    println!("{values}");
}
