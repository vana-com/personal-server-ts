#[cfg(target_os = "linux")]
fn run() -> Result<(), keeper::wire::Refusal> {
    use keeper::{
        attest::{Clock, Device},
        boot,
        handoff::FRONT,
        maker,
        wire::Refusal,
    };
    use std::io::Write;
    let (settings, line, mut host) = boot::boot(&Clock::default())?;
    if line.role != FRONT {
        return Err(Refusal::WrongRole);
    }
    let arn = std::fs::read_to_string("/etc/seed-key-arn")?;
    let roots = std::fs::read("/etc/amazon-roots.pem")?;
    let result = maker::make(
        &Device,
        settings.chain_id,
        arn.trim(),
        (line.host, settings.host_port).into(),
        &roots,
        &mut host,
    )?;
    Ok(writeln!(host, "{result}")?)
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    if run().is_ok() {
        return;
    }
    std::process::exit(1)
}
