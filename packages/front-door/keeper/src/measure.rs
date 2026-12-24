//! Experimental images only. After boot a test host can send one 32-byte
//! challenge on the boot socket. A slow reader stalls only this thread.
use crate::attest::{document, Device};
use crate::wire::Refusal;
use std::fs::{read_to_string, File};
use std::io::{Read, Write};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

static EVENTS: OnceLock<SyncSender<String>> = OnceLock::new();

pub(crate) fn note(event: String) {
    if let Some(sender) = EVENTS.get() {
        let _ = sender.try_send(event);
    }
}

fn counter(text: &str, name: &str) -> Result<u64, Refusal> {
    text.lines()
        .find_map(|line| line.strip_prefix(name))
        .and_then(|tail| tail.split_whitespace().next()?.parse().ok())
        .ok_or(Refusal::Failed)
}

pub fn sample(mut host: File) -> Result<(), Refusal> {
    let (send, events) = sync_channel(64);
    let _ = EVENTS.set(send);
    let mut nonce = [0; 32];
    host.read_exact(&mut nonce)?;
    let proof = document(&Device, b"experimental-sample-v1", Some(&nonce), None)?;
    writeln!(host, "proof {}", hex::encode(proof))?;
    loop {
        let free = counter(&read_to_string("/proc/meminfo")?, "MemAvailable:")?;
        let kills = counter(&read_to_string("/proc/vmstat")?, "oom_kill ")?;
        writeln!(host, "memory {free} {kills}")?;
        let next = Instant::now() + Duration::from_millis(20);
        while let Ok(event) = events.recv_timeout(next.saturating_duration_since(Instant::now())) {
            writeln!(host, "{event}")?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_require_the_named_value() {
        let info = "MemFree: 1 kB\nMemAvailable: 202 kB\n";
        assert_eq!(counter(info, "MemAvailable:"), Ok(202));
        assert_eq!(counter("oom_kill 3\n", "oom_kill "), Ok(3));
        assert!(counter("oom_kill -1", "oom_kill ").is_err());
        assert!(counter(info, "oom_kill ").is_err());
    }
}
