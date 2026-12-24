//! Refusal names, the byte encoding and the frames. PROTOCOL.md sections 1 to 3.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

/// Why something was refused: `REFUSAL_REASONS` in ../src/contracts/keeper.ts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Refusal {
    CoseParse,
    Payload,
    DocParse,
    Chain,
    CoseSignature,
    DebugMode,
    ImageNotApproved,
    UserBinding,
    Nonce,
    WrongRole,
    WrongPurpose,
    NoPk,
    AlreadyAssigned,
    NotWaiting,
    SeedCommitmentMismatch,
    SeedAlreadySet,
    NoSeed,
    Sequence,
    AuthenticationFailed,
    Clock,
    BadSecret,
    Failed,
    NotAllowed,
}

/// What goes wrong around a handoff - a socket, a library, bad JSON - ends it, and
/// says no more than `failed`.
macro_rules! failed {
    ($($error:ty),*) => {$(
        impl From<$error> for Refusal {
            fn from(_: $error) -> Refusal {
                Refusal::Failed
            }
        }
    )*};
}
failed!(std::io::Error, serde_json::Error, openssl::error::ErrorStack);

impl Refusal {
    pub fn name(self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(name)) => name,
            _ => "failed".into(),
        }
    }

    /// A name the other side sent. It is not authenticated, so unknown text
    /// never goes further than here.
    pub fn from_peer(name: &[u8]) -> Refusal {
        let name = String::from_utf8_lossy(name).into_owned();
        serde_json::from_value(name.into()).unwrap_or(Refusal::Failed)
    }
}

/// `enc(parts)`: each part after its length. Two lists never give the same bytes.
pub fn encode(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend((part.len() as u32).to_be_bytes());
        out.extend(*part);
    }
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `H(parts)`.
pub fn hash(parts: &[&[u8]]) -> [u8; 32] {
    sha256(&encode(parts))
}

pub const MAX_DOCUMENT: usize = 16 * 1024;
/// One HPKE-sealed 32-byte share: encapsulated key, share, tag.
pub const SEALED_SHARE: usize = 32 + 32 + 16;
/// A record's counter and tag.
pub const RECORD_OVERHEAD: usize = 8 + 16;
pub const MAX_SECRET: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    Record,
    Error,
    A2,
    D2,
    F2,
    C2,
    Link,
}

/// Every frame, its byte on the wire and its longest payload.
const FRAMES: [(Frame, u8, usize); 7] = [
    (Frame::Record, 4, RECORD_OVERHEAD + MAX_SECRET),
    (Frame::Error, 5, 64),
    (Frame::A2, 11, 256),
    (Frame::D2, 12, 32 + MAX_DOCUMENT),
    (Frame::F2, 13, 4 + MAX_DOCUMENT + SEALED_SHARE),
    (Frame::C2, 14, 4 + SEALED_SHARE + RECORD_OVERHEAD + b"confirm".len()),
    (Frame::Link, 15, 128),
];

/// One TCP connection, frame by frame.
pub struct Conn(pub TcpStream);

impl Conn {
    /// `write_limit` holds until `no_write_limit`.
    pub fn new(stream: TcpStream, write_limit: Duration) -> Result<Conn, Refusal> {
        stream.set_nodelay(true)?;
        stream.set_write_timeout(Some(write_limit))?;
        Ok(Conn(stream))
    }

    /// For bytes that wait on the reader at the other end, as any stream does.
    pub fn no_write_limit(&self) -> Result<(), Refusal> {
        Ok(self.0.set_write_timeout(None)?)
    }

    pub fn another_handle(&self) -> Result<Conn, Refusal> {
        Ok(Conn(self.0.try_clone()?))
    }

    pub fn send(&self, frame: Frame, payload: &[u8]) -> Result<(), Refusal> {
        let length = (1 + payload.len() as u32).to_be_bytes();
        let kind = FRAMES.iter().find(|known| known.0 == frame).map_or(0, |known| known.1);
        Ok((&self.0).write_all(&[&length[..], &[kind], payload].concat())?)
    }

    /// The next frame, whatever its type. No deadline means wait for ever.
    pub fn receive_any(&self, deadline: Option<Instant>) -> Result<(Frame, Vec<u8>), Refusal> {
        let mut head = [0; 5];
        self.read_exact(&mut head, deadline)?;
        let [length @ .., kind] = head;
        let length = u32::from_be_bytes(length) as usize;
        let known = FRAMES.iter().find(|known| known.1 == kind);
        match known {
            Some((frame, _, max)) if (1..=max + 1).contains(&length) => {
                let mut payload = vec![0; length - 1];
                self.read_exact(&mut payload, deadline)?;
                Ok((*frame, payload))
            }
            _ => Err(Refusal::NotWaiting),
        }
    }

    /// The next frame, which must be `wanted`.
    pub fn receive(&self, wanted: Frame, deadline: Instant) -> Result<Vec<u8>, Refusal> {
        match self.receive_any(Some(deadline))? {
            (frame, payload) if frame == wanted => Ok(payload),
            (Frame::Error, name) => Err(Refusal::from_peer(&name)),
            _ => Err(Refusal::NotWaiting),
        }
    }

    /// Tells the other side why, if it still listens, and hangs up.
    pub fn refuse(&self, why: Refusal) {
        let _ = self.send(Frame::Error, why.name().as_bytes());
        let _ = self.0.shutdown(Shutdown::Both);
    }

    fn read_exact(&self, mut buffer: &mut [u8], deadline: Option<Instant>) -> Result<(), Refusal> {
        while !buffer.is_empty() {
            match read_by(&self.0, buffer, deadline)? {
                0 => return Err(Refusal::Failed),
                count => buffer = &mut buffer[count..],
            }
        }
        Ok(())
    }
}

/// One read that gives up at the deadline, so that a slow sender cannot stretch
/// it. 0 is the end of the stream.
pub fn read_by(
    mut stream: &TcpStream,
    buffer: &mut [u8],
    deadline: Option<Instant>,
) -> Result<usize, Refusal> {
    loop {
        let left = deadline.map(|at| at.saturating_duration_since(Instant::now()));
        // A limit of zero is an error, and so ends this too.
        stream.set_read_timeout(left)?;
        match stream.read(buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            result => return Ok(result?),
        }
    }
}
