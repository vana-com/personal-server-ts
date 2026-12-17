//! Broken input of every kind, for a fixed time per parser (`FUZZ_SECONDS`, 5 by
//! default). Nothing may panic, hang or be accepted. A failure prints its seed;
//! run it again with `FUZZ_SEED`.

mod common;

use common::*;
use keeper::attest::{self, check, Expected, PURPOSE_FRONT};
use keeper::channel::Direction;
use keeper::handoff::FRONT;
use keeper::seed::{open_seed, purpose};
use keeper::testing::{seal_like_kms, FakeNsm, TEST_IMAGE};
use keeper::wire::{Conn, Frame};
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::io::Write;
use std::net::{Shutdown, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

fn rounds(name: &str, most: u32, mut round: impl FnMut(&mut StdRng)) {
    let number = |name: &str| std::env::var(name).ok().and_then(|text| text.parse().ok());
    let seed = number("FUZZ_SEED").unwrap_or_else(rand::random);
    println!("{name}: FUZZ_SEED={seed}");
    let mut random = StdRng::seed_from_u64(seed);
    let end = Instant::now() + Duration::from_secs(number("FUZZ_SECONDS").unwrap_or(5));
    let mut count = 0;
    while Instant::now() < end && count < most {
        round(&mut random);
        count += 1;
    }
    println!("{name}: {count} rounds");
}

/// A few of: flip, overwrite, insert, remove, repeat, cut, a huge length.
fn mutate(random: &mut StdRng, input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..random.gen_range(1..=4) {
        if out.is_empty() {
            return out;
        }
        let at = random.gen_range(0..out.len());
        let end = (at + random.gen_range(1..=16)).min(out.len());
        match random.gen_range(0..7) {
            0 => out[at] ^= 1 << random.gen_range(0..8),
            1 => out[at] = random.gen(),
            2 => out.insert(at, random.gen()),
            3 => drop(out.drain(at..end)),
            4 => {
                let part = out[at..end].to_vec();
                out.splice(at..at, part);
            }
            5 => out.truncate(at),
            _ => out[at..end].fill(0xff),
        }
    }
    out
}

#[test]
fn documents() {
    let nonce = [3; 32];
    let nsm = FakeNsm::with_role(TEST_IMAGE, FRONT);
    let good = attest::document(&nsm, PURPOSE_FRONT, Some(&nonce), Some(&[1; 32])).unwrap();
    let parts: (
        serde_bytes::ByteBuf,
        serde_cbor::Value,
        serde_bytes::ByteBuf,
        serde_bytes::ByteBuf,
    ) = serde_cbor::from_slice(&good).unwrap();
    let expected = Expected {
        image: &TEST_IMAGE,
        role: FRONT,
        assignment: None,
        nonce: &nonce,
        purpose: PURPOSE_FRONT,
    };
    rounds("documents", u32::MAX, |random| {
        let broken = mutate(random, &good);
        let verdict = check(&broken, &expected, attest::clock_ms());
        assert!(broken == good || verdict.is_err());
        // Signed by a true key, so that the mutation gets past the signature.
        // It may hit a part that is not checked; it must not panic.
        let signed = nsm.sign(&mutate(random, &parts.2));
        let _ = check(&signed, &expected, attest::clock_ms());
    });
}

#[test]
fn frames() {
    let mut good = Vec::new();
    for (kind, size) in [(4u8, 60u32), (5, 6), (11, 100), (12, 900), (14, 115), (15, 80)] {
        good.extend((size + 1).to_be_bytes());
        good.push(kind);
        good.extend(vec![b'x'; size as usize]);
    }
    let mut opener = Direction::new(&[0; 32]);
    rounds("frames", u32::MAX, |random| {
        // A socket pair: thousands of TCP connections a second use up the ports.
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        let conn = Conn(TcpStream::from(OwnedFd::from(receiver)));
        sender.write_all(&mutate(random, &good)).unwrap();
        sender.shutdown(Shutdown::Write).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Ok((frame, payload)) = conn.receive_any(Some(deadline)) {
            assert!(payload.len() <= good.len() + 64);
            assert!(frame != Frame::Record || opener.open(&payload).is_err());
        }
        assert!(Instant::now() < deadline);
    });
}

/// Whole handoffs through a host that mutates one frame.
#[test]
fn handoffs() {
    let front = front_with(FakeNsm::new(TEST_IMAGE), 300);
    // A sandbox lives as long as its process, so each round leaves threads behind.
    rounds("handoffs", 400, |random| {
        let person = person_with(FakeNsm::new(TEST_IMAGE), 300);
        let mut inner = StdRng::seed_from_u64(random.gen());
        let (conn, index) = (inner.gen_range(0..2), inner.gen_range(0..3));
        let way = if inner.gen() { Way::Up } else { Way::Down };
        let address = host(
            vec![person.address],
            Box::new(move |mut passing| {
                if passing.is(conn, way, index) {
                    passing.payload = mutate(&mut inner, &passing.payload);
                }
                Some(vec![passing])
            }),
        );
        if let Ok(mut live) = assign(&front, address) {
            // The mutation missed, or it hit a frame after the handoff.
            let _ = live.ask("x");
        }
    });
}

#[test]
fn kms_answers() {
    let commitment = commitment_of(&[5; 32], CHAIN);
    let good = seal_like_kms(&public(rsa_key()), &[5; 32]);
    rounds("kms answers", u32::MAX, |random| {
        let broken = mutate(random, &good);
        // Some bytes carry no meaning, as the recipient's ID: the seed is right
        // then, or there is none.
        if let Ok(seed) = open_seed(rsa_key(), &broken, CHAIN, &commitment) {
            assert_eq!(seed.commitment(), commitment);
        }
    });
}

#[test]
fn paths() {
    let good = [
        format!("users/0x{}/wallet/ethereum/secp256k1/v1", "ab".repeat(32)),
        format!("users/0x{}/secrets/drk/v12", "ab".repeat(32)),
        "front/tls/front.example/v1".into(),
        "mcp/ingress/state/v1".into(),
    ];
    rounds("paths", u32::MAX, |random| {
        let pick = random.gen_range(0..good.len());
        let broken = mutate(random, good[pick].as_bytes());
        let broken = String::from_utf8_lossy(&broken);
        if purpose(&broken).is_some() {
            let plain = |byte: u8| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"/.-".contains(&byte)
            };
            assert!(broken.bytes().all(plain), "{broken:?}");
        }
    });
}
