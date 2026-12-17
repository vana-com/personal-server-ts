use std::io::Read;

fn main() {
    let mut input = Vec::new();
    let image = std::env::args().nth(1).and_then(|s| hex::decode(s).ok());
    let Some(values) = image.and_then(|pcr| {
        std::io::stdin().take(65537).read_to_end(&mut input).ok()?;
        if input.len() > 65536 {
            return None;
        }
        keeper::maker::verify(&input, &pcr.try_into().ok()?).ok()
    }) else {
        std::process::exit(1)
    };
    println!("{values}");
}
