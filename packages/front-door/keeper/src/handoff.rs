//! The handoff: both sides prove themselves, agree on keys, then the front door
//! gives the secret. PROTOCOL.md sections 3 and 4. The order of steps matters.

use crate::attest::{self, Clock, Expected, Nsm, PURPOSE_FRONT, PURPOSE_PERSON};
use crate::channel::{Channel, Direction};
use crate::wire::{encode, hash, sha256, Conn, Frame, Refusal, MAX_SECRET, SEALED_SHARE};
use hkdf::Hkdf;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const FRONT: &str = "front";
pub const PERSON: &str = "user";
const VERSION: &[u8] = b"handoff-v3";
const FIRST_FRAME_WAIT: Duration = Duration::from_secs(2);
const TO_PERSON: &str = "fd->sb";
const TO_FRONT: &str = "sb->fd";

type Kem = hpke::kem::X25519HkdfSha256;
type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
type Aead = hpke::aead::AesGcm256;
type Kdf = hpke::kdf::HkdfSha256;
type Share = Zeroizing<[u8; 32]>;

/// This sandbox: where its proofs come from, the image it runs, and the time.
pub struct Me {
    pub nsm: Arc<dyn Nsm>,
    pub image: Vec<u8>,
    pub clock: Clock,
}

/// A finished handoff: two encrypted connections between the same two sandboxes.
pub struct Link {
    pub assignment: [u8; 32],
    pub requests: Channel,
    pub callbacks: Channel,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct A2 {
    v: u8,
    #[serde(with = "hex::serde")]
    assignment: [u8; 32],
    #[serde(with = "hex::serde", rename = "nonceF")]
    nonce_f: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkRequest {
    #[serde(with = "hex::serde")]
    assignment: [u8; 32],
}

// --- Transcript and keys

/// What both sides know before the front door proves itself.
pub struct Opening {
    pub assignment: [u8; 32],
    pub nonce_f: [u8; 32],
    pub nonce_s: [u8; 32],
}

impl Opening {
    pub fn t1(&self) -> [u8; 32] {
        hash(&[VERSION, b"sandbox", &self.assignment, &self.nonce_f])
    }

    pub fn t2(&self, person_key: &[u8; 32], person_document: &[u8]) -> [u8; 32] {
        let document = sha256(person_document);
        let Opening { assignment, nonce_f, nonce_s } = self;
        hash(&[VERSION, b"front", assignment, nonce_f, nonce_s, person_key, &document])
    }
}

pub fn transcript(t2: &[u8; 32], front_document: &[u8]) -> [u8; 32] {
    hash(&[t2, &sha256(front_document)])
}

/// The session's key material, `a | b | tr`.
pub struct SessionKeys(Zeroizing<Vec<u8>>);

impl SessionKeys {
    pub fn new(a: &[u8; 32], b: &[u8; 32], transcript: &[u8; 32]) -> SessionKeys {
        SessionKeys(Zeroizing::new([&a[..], b, transcript].concat()))
    }

    pub fn key(&self, label: &str, direction: &str) -> Zeroizing<[u8; 32]> {
        let info = encode(&[VERSION, label.as_bytes(), direction.as_bytes()]);
        let mut key = Zeroizing::new([0; 32]);
        let expanded = Hkdf::<Sha256>::new(None, &self.0).expand(&info, key.as_mut());
        expanded.expect("32 bytes is a valid HKDF length");
        key
    }

    /// One connection, seen from the side that sends in direction `to`.
    fn channel(&self, conn: Conn, label: &str, to: &str) -> Channel {
        let from = if to == TO_PERSON { TO_FRONT } else { TO_PERSON };
        let [outgoing, incoming] = [to, from].map(|way| Direction::new(&self.key(label, way)));
        Channel { conn, outgoing, incoming }
    }
}

pub fn seal_share(to: &[u8; 32], info: &[u8], share: &[u8; 32]) -> Result<Vec<u8>, Refusal> {
    let seal = || {
        let to = <Kem as hpke::Kem>::PublicKey::from_bytes(to)?;
        hpke::single_shot_seal::<Aead, Kdf, Kem, _>(
            &OpModeS::Base,
            &to,
            info,
            share,
            b"",
            &mut OsRng,
        )
    };
    let (encapsulated, sealed) = seal().map_err(|_| Refusal::Failed)?;
    Ok([&encapsulated.to_bytes()[..], &sealed].concat())
}

pub fn open_share(key: &PrivateKey, info: &[u8], sealed: &[u8]) -> Result<Share, Refusal> {
    let open = || {
        let (encapsulated, sealed) = sealed.split_at(32);
        let encapsulated = <Kem as hpke::Kem>::EncappedKey::from_bytes(encapsulated)?;
        let mode = OpModeR::Base;
        hpke::single_shot_open::<Aead, Kdf, Kem>(&mode, key, &encapsulated, info, sealed, b"")
    };
    if sealed.len() != SEALED_SHARE {
        return Err(Refusal::AuthenticationFailed);
    }
    let opened = Zeroizing::new(open().map_err(|_| Refusal::AuthenticationFailed)?);
    let mut share = Share::default();
    share.copy_from_slice(&opened);
    Ok(share)
}

fn new_key_pair() -> (PrivateKey, [u8; 32]) {
    let (private, public) = Kem::gen_keypair(&mut OsRng);
    (private, public.to_bytes().into())
}

/// Splits `u32 length | first | rest`.
fn split_prefixed(payload: &[u8]) -> Result<(&[u8], &[u8]), Refusal> {
    let (length, rest) = payload.split_first_chunk().ok_or(Refusal::Failed)?;
    rest.split_at_checked(u32::from_be_bytes(*length) as usize).ok_or(Refusal::Failed)
}

fn join_prefixed(first: &[u8], rest: &[u8]) -> Vec<u8> {
    [&(first.len() as u32).to_be_bytes()[..], first, rest].concat()
}

/// Runs the rest of a handoff. If it fails, every connection in the list hears why
/// and is closed, so nothing half finished stays behind.
fn all_or_nothing<T>(
    first: &Conn,
    run: impl FnOnce(&mut Vec<Conn>) -> Result<T, Refusal>,
) -> Result<T, Refusal> {
    let mut opened = vec![first.another_handle()?];
    run(&mut opened).inspect_err(|why| opened.iter().for_each(|conn| conn.refuse(*why)))
}

// --- Front door

/// Gives `secret` to the person sandbox at `person`. Returns once that sandbox's
/// Node has said it is ready.
pub fn give(me: &Me, person: SocketAddr, secret: &[u8], by: Instant) -> Result<Link, Refusal> {
    if secret.len() > MAX_SECRET {
        return Err(Refusal::Failed);
    }
    let requests = dial(person, by)?;
    all_or_nothing(&requests.another_handle()?, |opened| {
        let (assignment, keys, mut requests) = agree_as_front(me, requests, by)?;

        let callbacks = dial(person, by)?;
        opened.push(callbacks.another_handle()?);
        callbacks.send(Frame::Link, &serde_json::to_vec(&LinkRequest { assignment })?)?;
        let mut callbacks = keys.channel(callbacks, "callbacks", TO_PERSON);
        callbacks.send(b"link")?;
        callbacks.expect(b"link-ok", by)?;

        // Only now is it certain that one sandbox holds both connections.
        requests.send(secret)?;
        match &requests.receive(by)?[..] {
            b"ready" => Ok(Link { assignment, requests, callbacks }),
            b"refused:bad-secret" => Err(Refusal::BadSecret),
            _ => Err(Refusal::Failed),
        }
    })
}

fn dial(person: SocketAddr, by: Instant) -> Result<Conn, Refusal> {
    let left = by.saturating_duration_since(Instant::now());
    Conn::new(TcpStream::connect_timeout(&person, left)?, left)
}

/// A2 to C2. The person sandbox is checked before it gets a key share, and has
/// confirmed the shared keys when this returns.
fn agree_as_front(
    me: &Me,
    requests: Conn,
    by: Instant,
) -> Result<([u8; 32], SessionKeys, Channel), Refusal> {
    let a2 = A2 { v: 1, assignment: rand::random(), nonce_f: rand::random() };
    requests.send(Frame::A2, &serde_json::to_vec(&a2)?)?;

    let d2 = requests.receive(Frame::D2, by)?;
    let (nonce_s, document) = d2.split_first_chunk().ok_or(Refusal::Failed)?;
    let opening = Opening { assignment: a2.assignment, nonce_f: a2.nonce_f, nonce_s: *nonce_s };
    let expected = Expected {
        image: &me.image,
        role: PERSON,
        assignment: Some(&opening.assignment),
        nonce: &opening.t1(),
        purpose: PURPOSE_PERSON,
    };
    let person_key = attest::check(document, &expected, &me.clock)?;

    let (private, public) = new_key_pair();
    let t2 = opening.t2(&person_key, document);
    let my_document = attest::document(&*me.nsm, PURPOSE_FRONT, Some(&t2), Some(&public))?;
    let tr = transcript(&t2, &my_document);
    let a = Share::new(rand::random());
    let sealed_a = seal_share(&person_key, &tr, &a)?;
    requests.send(Frame::F2, &join_prefixed(&my_document, &sealed_a))?;

    let c2 = requests.receive(Frame::C2, by)?;
    let (sealed_b, confirm) = split_prefixed(&c2)?;
    let b = open_share(&private, &tr, sealed_b)?;
    let keys = SessionKeys::new(&a, &b, &tr);
    let mut requests = keys.channel(requests, "requests", TO_PERSON);
    if requests.incoming.open(confirm)?[..] != *b"confirm" {
        return Err(Refusal::Failed);
    }
    Ok((opening.assignment, keys, requests))
}

// --- Person sandbox

/// A new connection and its first frame.
pub type Arrival = (Conn, Frame, Vec<u8>);

/// Accepts connections for the sandbox's whole life, one first frame at a time.
pub fn arrivals(listener: TcpListener) -> Receiver<Arrival> {
    let (sender, receiver) = sync_channel(4);
    crate::spawn("arrivals", move || {
        for stream in listener.incoming().flatten() {
            let Ok(conn) = Conn::new(stream, FIRST_FRAME_WAIT) else { continue };
            let first = conn.receive_any(Some(Instant::now() + FIRST_FRAME_WAIT));
            if let Ok((frame, payload)) = first {
                let _ = sender.send((conn, frame, payload));
            }
        }
    });
    receiver
}

/// The answer to everyone who comes at the wrong time.
pub fn turn_away((conn, frame, _): Arrival) {
    let late = frame == Frame::A2;
    conn.refuse(if late { Refusal::AlreadyAssigned } else { Refusal::NotWaiting });
}

/// Takes part in the one handoff of this sandbox's life: the first A2, well formed
/// or not. The caller still has to answer the secret with `ready`, in time.
pub fn receive(
    me: &Me,
    arrivals: &Receiver<Arrival>,
    time: Duration,
) -> Result<(Link, Zeroizing<Vec<u8>>, Instant), Refusal> {
    let (requests, a2) = loop {
        match arrivals.recv().map_err(|_| Refusal::Failed)? {
            (conn, Frame::A2, payload) => break (conn, payload),
            other => turn_away(other),
        }
    };
    let by = Instant::now() + time;
    all_or_nothing(&requests.another_handle()?, |opened| {
        let (assignment, keys, mut requests) = agree_as_person(me, requests, &a2, by)?;

        // The first LINK is final. Until it comes, everyone else is turned away.
        let (callbacks, link) = loop {
            let left = by.saturating_duration_since(Instant::now());
            match arrivals.recv_timeout(left).map_err(|_| Refusal::Failed)? {
                (conn, Frame::Link, payload) => break (conn, payload),
                other => turn_away(other),
            }
        };
        opened.push(callbacks.another_handle()?);
        if serde_json::from_slice::<LinkRequest>(&link)?.assignment != assignment {
            return Err(Refusal::NotWaiting);
        }
        let mut callbacks = keys.channel(callbacks, "callbacks", TO_FRONT);
        callbacks.expect(b"link", by)?;
        callbacks.send(b"link-ok")?;

        let secret = requests.receive(by)?;
        Ok((Link { assignment, requests, callbacks }, secret, by))
    })
}

/// A2 to C2. The front door is checked before it gets a key share.
fn agree_as_person(
    me: &Me,
    requests: Conn,
    a2: &[u8],
    by: Instant,
) -> Result<([u8; 32], SessionKeys, Channel), Refusal> {
    let A2 { v: 1, assignment, nonce_f } = serde_json::from_slice(a2)? else {
        return Err(Refusal::Failed);
    };
    let opening = Opening { assignment, nonce_f, nonce_s: rand::random() };
    attest::measure_and_lock(&*me.nsm, attest::ASSIGNMENT_PCR, &assignment)?;
    let (private, public) = new_key_pair();
    let t1 = opening.t1();
    let my_document = attest::document(&*me.nsm, PURPOSE_PERSON, Some(&t1), Some(&public))?;
    requests.send(Frame::D2, &[&opening.nonce_s[..], &my_document].concat())?;

    let f2 = requests.receive(Frame::F2, by)?;
    let (document, sealed_a) = split_prefixed(&f2)?;
    let t2 = opening.t2(&public, &my_document);
    let expected = Expected {
        image: &me.image,
        role: FRONT,
        assignment: None,
        nonce: &t2,
        purpose: PURPOSE_FRONT,
    };
    let front_key = attest::check(document, &expected, &me.clock)?;

    let tr = transcript(&t2, document);
    let a = open_share(&private, &tr, sealed_a)?;
    let b = Share::new(rand::random());
    let keys = SessionKeys::new(&a, &b, &tr);
    let mut requests = keys.channel(requests, "requests", TO_FRONT);
    let confirm = requests.outgoing.seal(b"confirm")?;
    let c2 = join_prefixed(&seal_share(&front_key, &tr, &b)?, &confirm);
    requests.conn.send(Frame::C2, &c2)?;
    Ok((assignment, keys, requests))
}
