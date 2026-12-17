//! Encrypted records, and the session that moves bytes between Node's two local
//! sockets and the two encrypted connections. PROTOCOL.md sections 5 and 6.

use crate::handoff::Link;
use crate::wire::{Conn, Frame, Refusal};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use std::fs::Permissions;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{chown, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

/// The most plaintext in one record once Node's bytes flow.
const MAX_CHUNK: usize = 64 * 1024;

/// One direction of one connection, at one of its ends. The counter is the nonce,
/// so it only ever goes up, and the receiver accepts nothing but the next one.
pub struct Direction {
    /// One cipher. A Vec lets us wipe the allocation safely after its destructor runs.
    cipher: Vec<Aes256Gcm>,
    counter: u64,
}

impl Drop for Direction {
    fn drop(&mut self) {
        // On x86 the runtime-selected POLYVAL backend stores its key in a union
        // with no destructor. Clear the entire allocation, including that key.
        self.cipher.clear();
        self.cipher.spare_capacity_mut().zeroize();
    }
}

impl Direction {
    pub fn new(key: &[u8; 32]) -> Direction {
        Direction { cipher: vec![Aes256Gcm::new(key.into())], counter: 0 }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.counter.to_be_bytes());
        nonce
    }

    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, Refusal> {
        let sealed = self.cipher[0].encrypt(Nonce::from_slice(&self.nonce()), plaintext);
        let record = [&self.counter.to_be_bytes()[..], &sealed.map_err(|_| Refusal::Failed)?];
        self.counter = self.counter.checked_add(1).ok_or(Refusal::Sequence)?;
        Ok(record.concat())
    }

    pub fn open(&mut self, record: &[u8]) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        let (counter, sealed) = record.split_first_chunk().ok_or(Refusal::AuthenticationFailed)?;
        if u64::from_be_bytes(*counter) != self.counter {
            return Err(Refusal::Sequence);
        }
        let plaintext = self.cipher[0].decrypt(Nonce::from_slice(&self.nonce()), sealed);
        let plaintext = plaintext.map_err(|_| Refusal::AuthenticationFailed)?;
        self.counter = self.counter.checked_add(1).ok_or(Refusal::Sequence)?;
        Ok(Zeroizing::new(plaintext))
    }
}

/// One encrypted connection.
pub struct Channel {
    pub conn: Conn,
    pub outgoing: Direction,
    pub incoming: Direction,
}

impl Channel {
    pub fn send(&mut self, plaintext: &[u8]) -> Result<(), Refusal> {
        self.conn.send(Frame::Record, &self.outgoing.seal(plaintext)?)
    }

    pub fn receive(&mut self, deadline: Instant) -> Result<Zeroizing<Vec<u8>>, Refusal> {
        self.incoming.open(&self.conn.receive(Frame::Record, deadline)?)
    }

    pub fn expect(&mut self, text: &[u8], deadline: Instant) -> Result<(), Refusal> {
        (self.receive(deadline)?[..] == *text).then_some(()).ok_or(Refusal::Failed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Released,
    PeerClosed,
    Tampered(Refusal),
    Clock,
}

impl End {
    /// `SessionEnd` in ../src/contracts/keeper.ts.
    pub fn name(self) -> &'static str {
        match self {
            End::Released => "released",
            End::PeerClosed => "peer-closed",
            End::Tampered(_) => "tampered",
            End::Clock => "clock",
        }
    }
}

/// Where Node finds its sockets. Only root and Node's group get in.
#[derive(Clone)]
pub struct SocketDir {
    pub path: PathBuf,
    pub group: u32,
}

impl SocketDir {
    pub fn create(&self) -> Result<(), Refusal> {
        std::fs::create_dir_all(&self.path)?;
        self.open_to_group(&self.path, 0o710)
    }

    pub fn listen(&self, name: &str) -> Result<(PathBuf, UnixListener), Refusal> {
        let path = self.path.join(name);
        let listener = UnixListener::bind(&path)?;
        self.open_to_group(&path, 0o660)?;
        Ok((path, listener))
    }

    fn open_to_group(&self, path: &Path, mode: u32) -> Result<(), Refusal> {
        chown(path, None, Some(self.group))?;
        Ok(std::fs::set_permissions(path, Permissions::from_mode(mode))?)
    }
}

/// Hears once why a session ended.
pub type OnEnd = Box<dyn Fn(&Session, End) + Send + Sync>;

/// One person's session. Both connections live and die together.
pub struct Session {
    pub id: String,
    pub sockets: [PathBuf; 2],
    remotes: [Conn; 2],
    locals: Mutex<Vec<UnixStream>>,
    ended: OnceLock<End>,
    on_end: OnEnd,
}

/// A session whose sockets exist but which moves no bytes yet.
pub struct Waiting {
    pub session: Arc<Session>,
    pub link: Link,
    listeners: [UnixListener; 2],
}

impl Waiting {
    pub fn new(link: Link, dir: &SocketDir, on_end: OnEnd) -> Result<Waiting, Refusal> {
        let id = hex::encode(link.assignment);
        let (requests_path, requests) = dir.listen(&format!("{}.requests", &id[..16]))?;
        let (callbacks_path, callbacks) = dir.listen(&format!("{}.callbacks", &id[..16]))?;
        let remotes = [link.requests.conn.another_handle()?, link.callbacks.conn.another_handle()?];
        let session = Session {
            id,
            sockets: [requests_path, callbacks_path],
            remotes,
            locals: Mutex::default(),
            ended: OnceLock::new(),
            on_end,
        };
        Ok(Waiting { session: Arc::new(session), link, listeners: [requests, callbacks] })
    }

    /// Starts moving bytes, with two threads per connection.
    pub fn run(self) {
        let channels = [self.link.requests, self.link.callbacks];
        for (channel, listener) in channels.into_iter().zip(self.listeners) {
            let session = self.session.clone();
            crate::spawn("session", move || {
                let end = session.carry(channel, listener).unwrap_or(End::PeerClosed);
                session.end(end);
            });
        }
    }
}

impl Session {
    pub fn ended(&self) -> Option<End> {
        self.ended.get().copied()
    }

    /// Ends everything, once. The first reason is the one reported.
    pub fn end(&self, end: End) {
        if self.ended.set(end).is_err() {
            return;
        }
        self.remotes.iter().for_each(|remote| drop(remote.0.shutdown(Shutdown::Both)));
        for local in self.locals.lock().unwrap().drain(..) {
            let _ = local.shutdown(Shutdown::Both);
        }
        for socket in &self.sockets {
            // Wakes a thread that still waits for Node to connect.
            drop(UnixStream::connect(socket));
            drop(std::fs::remove_file(socket));
        }
        (self.on_end)(self, end);
    }

    /// Takes Node's one connection to a socket, and moves bytes until either end.
    fn carry(self: &Arc<Self>, channel: Channel, node: UnixListener) -> Result<End, Refusal> {
        let local = node.accept()?.0;
        drop(node);
        self.locals.lock().unwrap().push(local.try_clone()?);
        // `end` sets the reason before it goes through `locals`: none is missed.
        if let Some(end) = self.ended() {
            return Ok(end);
        }
        let Channel { conn, outgoing, incoming } = channel;
        conn.no_write_limit()?;
        let (sending, from_node) = (conn.another_handle()?, local.try_clone()?);
        let session = self.clone();
        crate::spawn("session-send", move || session.end(send_all(from_node, sending, outgoing)));
        Ok(receive_all(conn, incoming, local))
    }
}

fn send_all(mut node: UnixStream, conn: Conn, mut outgoing: Direction) -> End {
    let mut buffer = Zeroizing::new(vec![0; MAX_CHUNK]);
    while let Ok(count @ 1..) = node.read(&mut buffer) {
        match outgoing.seal(&buffer[..count]) {
            Ok(record) if conn.send(Frame::Record, &record).is_err() => return End::PeerClosed,
            Ok(_) => {}
            Err(why) => return End::Tampered(why),
        }
    }
    End::Released
}

/// Node only ever gets bytes that passed the check.
fn receive_all(conn: Conn, mut incoming: Direction, mut node: UnixStream) -> End {
    loop {
        let record = match conn.receive_any(None) {
            Ok((Frame::Record, record)) => record,
            Ok((Frame::Error, _)) | Err(Refusal::Failed) => return End::PeerClosed,
            _ => return End::Tampered(Refusal::NotWaiting),
        };
        match incoming.open(&record) {
            Ok(bytes) if node.write_all(&bytes).is_err() => return End::Released,
            Ok(_) => {}
            Err(why) => return End::Tampered(why),
        }
    }
}
