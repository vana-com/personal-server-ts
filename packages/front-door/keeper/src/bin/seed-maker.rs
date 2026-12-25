#[cfg(target_os = "linux")]
fn run() -> Result<(), keeper::wire::Refusal> {
    use keeper::{
        attest::{Clock, Device},
        boot,
        handoff::FRONT,
        maker,
        wire::Refusal,
    };
    use std::io::{Read, Write};
    let (settings, line, mut host) = boot::boot(&Clock::default())?;
    if line.role != FRONT {
        return Err(Refusal::WrongRole);
    }
    let arn = std::fs::read_to_string("/etc/seed-key-arn")?;
    let roots = std::fs::read("/etc/amazon-roots.pem")?;
    let result = maker::make(
        &Device,
        &settings,
        arn.trim(),
        (line.host, settings.host_port).into(),
        &roots,
        &mut host,
    );
    match &result {
        Ok(output) => writeln!(host, "{output}")?,
        Err(Refusal::SeedAlreadySet) => writeln!(host, "seed-already-set")?,
        Err(why) => return Err(*why),
    }
    // Ending process 1 stops the kernel, and the line could be lost with it.
    // The host closes the stream once it has read it.
    let _ = host.read(&mut [0]);
    result.map(|_| ())
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    #[cfg(target_os = "linux")]
    if run().is_ok() {
        return;
    }
    std::process::exit(1)
}
