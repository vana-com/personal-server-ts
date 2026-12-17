use crate::attest::Nsm;
use crate::wire::Refusal;
#[cfg(any(target_os = "linux", feature = "fake-nsm"))]
use crate::{
    attest::{measure_and_lock, ROLE_PCR},
    handoff::FRONT,
};

use std::net::SocketAddr;
use std::process::ExitCode;

pub struct Input {
    pub host: SocketAddr,
    pub chain: u64,
    pub commitment: [u8; 32],
    pub root: String,
}

type Job = fn(&dyn Nsm, Input) -> Result<String, Refusal>;

pub fn run(job: Job) -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    start(job).unwrap_or(ExitCode::FAILURE)
}

#[cfg(any(target_os = "linux", feature = "fake-nsm"))]
fn finish(
    nsm: &dyn Nsm,
    input: Input,
    mut output: impl std::io::Write,
    job: Job,
) -> Result<ExitCode, Refusal> {
    let result = measure_and_lock(nsm, ROLE_PCR, FRONT.as_bytes()).and_then(|()| job(nsm, input));
    let (line, code) = match result {
        Ok(line) => (line, ExitCode::SUCCESS),
        Err(_) => ("refused".into(), ExitCode::FAILURE),
    };
    writeln!(output, "{line}")?;
    Ok(code)
}

#[cfg(all(target_os = "linux", not(feature = "fake-nsm")))]
fn start(job: Job) -> Result<ExitCode, Refusal> {
    use crate::attest::{Clock, Device};
    let (settings, line, host) = crate::boot::boot(&Clock::default())?;
    if line.role != FRONT {
        return Err(Refusal::WrongRole);
    }
    let input = Input {
        host: (line.host, settings.host_port).into(),
        chain: settings.chain_id,
        commitment: settings.seed_commitment,
        root: std::fs::read_to_string("/etc/kms-root").unwrap_or_default().trim().to_owned(),
    };
    finish(&Device, input, host, job)
}

#[cfg(feature = "fake-nsm")]
fn start(job: Job) -> Result<ExitCode, Refusal> {
    let mut args = std::env::args().skip(1);
    let input = Input {
        host: args.next().unwrap().parse().unwrap(),
        chain: args.next().unwrap().parse().unwrap(),
        commitment: hex::decode(args.next().unwrap()).unwrap().try_into().unwrap_or_default(),
        root: args.next().unwrap(),
    };
    finish(&*crate::testing::device(), input, std::io::stdout(), job)
}

#[cfg(all(not(target_os = "linux"), not(feature = "fake-nsm")))]
fn start(_: Job) -> Result<ExitCode, Refusal> {
    Err(Refusal::NotAllowed)
}
