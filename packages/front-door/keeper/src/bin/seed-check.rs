use keeper::{one_shot, seed, wire::Refusal};

fn main() -> std::process::ExitCode {
    one_shot::run(|nsm, input| {
        let mut root = [0; 33];
        hex::decode_to_slice(input.root, &mut root).map_err(|_| Refusal::Failed)?;
        seed::check(nsm, input.host, input.chain, &input.commitment, &root)?;
        Ok("ok".into())
    })
}
