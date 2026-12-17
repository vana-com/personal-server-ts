//! Keepers in this process, a Node stand-in for each, and a host in between that
//! can do what it likes with the frames.
#![allow(dead_code)]

use keeper::attest::{measure_and_lock, Clock, ROLE_PCR};
use keeper::channel::{End, Session, SocketDir};
use keeper::handoff::{Me, FRONT, PERSON};
use keeper::keeper::{Keeper, Settings};
use keeper::seed::{open_seed, Seed};
use keeper::testing::{seal_like_kms, FakeNsm, TEST_IMAGE};
use keeper::wire::{Conn, Frame, Refusal};
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

pub const CHAIN: u64 = 14800;
pub const SECRET: &[u8] = br#"{"v":1,"owner":"0xabc"}"#;
pub const OTHER_IMAGE: [u8; 48] = [0x22; 48];

/// A panic in a keeper thread must fail the run, not vanish with the thread.
pub fn no_silent_panics() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let usual = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            usual(info);
            if thread::current().name().unwrap_or("").starts_with("keeper-") {
                std::process::abort();
            }
        }));
    });
}

pub fn rsa_key() -> &'static PKey<Private> {
    static KEY: OnceLock<PKey<Private>> = OnceLock::new();
    KEY.get_or_init(|| PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap())
}

pub fn public(key: &PKey<Private>) -> PKey<openssl::pkey::Public> {
    PKey::public_key_from_der(&key.public_key_to_der().unwrap()).unwrap()
}

/// What an image would carry for this seed. `vectors.rs` checks it is right.
pub fn commitment_of(seed: &[u8; 32], chain_id: u64) -> [u8; 32] {
    let chain = chain_id.to_string();
    let info = keeper::wire::encode(&[b"vana-fd/v1", chain.as_bytes(), b"commit"]);
    let mut out = [0; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, seed).expand(&info, &mut out).unwrap();
    out
}

pub fn seed(value: &[u8; 32], chain_id: u64) -> Seed {
    let cms = seal_like_kms(&public(rsa_key()), value);
    open_seed(rsa_key(), &cms, chain_id, &commitment_of(value, chain_id)).unwrap()
}

pub fn settings(handoff_timeout_ms: u64) -> Settings {
    Settings {
        chain_id: CHAIN,
        app_id: [0xfd; 20],
        seed_commitment: commitment_of(&[5; 32], CHAIN),
        host_port: 1,
        handoff_timeout_ms,
        node_user: unsafe { libc::getgid() },
        front_command: vec![],
        user_command: vec![],
    }
}

pub fn socket_dir() -> SocketDir {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let name = format!("kpr-{}-{}", std::process::id(), NEXT.fetch_add(1, SeqCst));
    SocketDir { path: std::env::temp_dir().join(name), group: unsafe { libc::getgid() } }
}

pub struct Sandbox {
    pub keeper: Arc<Keeper>,
    pub nsm: Arc<FakeNsm>,
    pub api: PathBuf,
    dir: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn test_clock() -> &'static Clock {
    static CLOCK: OnceLock<Clock> = OnceLock::new();
    CLOCK.get_or_init(|| {
        let clock = Clock::default();
        clock.check(&FakeNsm::new(TEST_IMAGE), i64::MAX).unwrap();
        clock
    })
}

pub fn keeper(role: &'static str, nsm: FakeNsm, timeout_ms: u64) -> Sandbox {
    no_silent_panics();
    measure_and_lock(&nsm, ROLE_PCR, role.as_bytes()).unwrap();
    let nsm = Arc::new(nsm);
    let image = keeper::attest::measurement(&*nsm, 0).unwrap();
    let clock = Clock::default();
    clock.check(&*nsm, i64::MAX).unwrap();
    let me = Me { nsm: nsm.clone(), image, clock };
    let dir = socket_dir();
    let keeper = Arc::new(Keeper::new(me, role, settings(timeout_ms), dir.clone()));
    keeper.serve_api().unwrap();
    Sandbox { keeper, nsm, api: dir.path.join("api"), dir: dir.path }
}

/// A front door that has its seed.
pub fn front() -> Sandbox {
    front_with(FakeNsm::new(TEST_IMAGE), 2_000)
}

pub fn front_with(nsm: FakeNsm, timeout_ms: u64) -> Sandbox {
    let front = keeper(FRONT, nsm, timeout_ms);
    front.keeper.set_seed(Ok(seed(&[5; 32], CHAIN))).unwrap();
    front
}

/// Node's end of a keeper's local API.
pub struct Node {
    reader: BufReader<UnixStream>,
    next: u64,
    pub events: Vec<Value>,
}

impl Node {
    pub fn connect(api: &PathBuf) -> Node {
        let stream = UnixStream::connect(api).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        Node { reader: BufReader::new(stream), next: 0, events: vec![] }
    }

    pub fn call(&mut self, op: &str, args: Value) -> Result<Value, String> {
        self.next += 1;
        let request = json!({ "id": self.next, "op": op, "args": args });
        let line = format!("{request}\n");
        self.reader.get_mut().write_all(line.as_bytes()).unwrap();
        loop {
            let mut line = self.read_line();
            if line.get("event").is_some() {
                self.events.push(line);
                continue;
            }
            assert_eq!(line["id"], self.next);
            return match line.get("error") {
                Some(why) => Err(why.as_str().unwrap().into()),
                None => Ok(line["ok"].take()),
            };
        }
    }

    pub fn next_event(&mut self) -> Value {
        if self.events.is_empty() {
            return self.read_line();
        }
        self.events.remove(0)
    }

    fn read_line(&mut self) -> Value {
        let mut line = String::new();
        self.reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
}

/// What a person's Node saw.
#[derive(Debug, PartialEq)]
pub enum Seen {
    Refused(String),
    Secret(String),
    Ended(String),
}

/// A person sandbox whose Node says `ready` and echoes both connections.
pub struct PersonBox {
    pub address: SocketAddr,
    pub seen: Receiver<Seen>,
    pub inner: Sandbox,
}

impl PersonBox {
    pub fn next(&self) -> Seen {
        self.seen.recv_timeout(Duration::from_secs(15)).unwrap()
    }
}

pub fn person() -> PersonBox {
    person_with(FakeNsm::new(TEST_IMAGE), 2_000)
}

pub fn person_with(nsm: FakeNsm, timeout_ms: u64) -> PersonBox {
    let inner = keeper(PERSON, nsm, timeout_ms);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = inner.keeper.clone();
    keeper::spawn("person", move || server.serve_person(listener));
    let (sender, seen) = channel();
    let mut node = Node::connect(&inner.api);
    thread::spawn(move || {
        node.reader.get_mut().set_read_timeout(None).unwrap();
        let assigned = match node.call("assignment", json!({})) {
            Ok(assigned) => assigned,
            Err(why) => return drop(sender.send(Seen::Refused(why))),
        };
        let _ = sender.send(Seen::Secret(assigned["secret"].to_string()));
        let session = &assigned["session"];
        for socket in ["requestsSocket", "callbacksSocket"] {
            echo(UnixStream::connect(session[socket].as_str().unwrap()).unwrap());
        }
        let id = json!({ "sessionId": session["sessionId"] });
        let _ = node.call("ready", id);
        let end = node.next_event()["reason"].as_str().unwrap().to_string();
        let _ = sender.send(Seen::Ended(end));
    });
    PersonBox { address, seen, inner }
}

fn echo(mut stream: UnixStream) {
    thread::spawn(move || {
        let mut buffer = vec![0; 256 * 1024];
        while let Ok(count @ 1..) = stream.read(&mut buffer) {
            if stream.write_all(&buffer[..count]).is_err() {
                return;
            }
        }
    });
}

/// A running session, with the front door's Node on both sockets.
pub struct Live {
    pub session: Arc<Session>,
    pub requests: UnixStream,
    pub callbacks: UnixStream,
}

pub fn assign(front: &Sandbox, address: SocketAddr) -> Result<Live, Refusal> {
    let waiting = front.keeper.assign(address, SECRET)?;
    let session = waiting.session.clone();
    waiting.run();
    let connect = |path| {
        let stream = UnixStream::connect(path).unwrap();
        let limit = Some(Duration::from_secs(3));
        stream.set_read_timeout(limit).unwrap();
        stream
    };
    Ok(Live {
        requests: connect(&session.sockets[0]),
        callbacks: connect(&session.sockets[1]),
        session,
    })
}

impl Live {
    /// Sends a message and reads the echo. `None`: the session is dead.
    pub fn ask(&mut self, text: &str) -> Option<String> {
        exchange(&mut self.requests, text)
    }

    pub fn ask_back(&mut self, text: &str) -> Option<String> {
        exchange(&mut self.callbacks, text)
    }

    pub fn end(&self) -> End {
        let give_up = Instant::now() + Duration::from_secs(5);
        loop {
            match self.session.ended() {
                Some(end) => return end,
                None if Instant::now() > give_up => panic!("the session is still alive"),
                None => thread::sleep(Duration::from_millis(2)),
            }
        }
    }
}

fn exchange(stream: &mut UnixStream, text: &str) -> Option<String> {
    stream.write_all(text.as_bytes()).ok()?;
    let mut answer = vec![0; text.len()];
    stream.read_exact(&mut answer).ok()?;
    Some(String::from_utf8(answer).unwrap())
}

// --- The host

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// Front door to person.
    Up,
    /// Person to front door.
    Down,
}

/// One frame on its way. `index` counts frames per connection and direction.
#[derive(Clone, Debug)]
pub struct Passing {
    /// 0 is the requests connection, 1 the callbacks connection.
    pub conn: usize,
    pub way: Way,
    pub index: usize,
    pub frame: Frame,
    pub payload: Vec<u8>,
}

impl Passing {
    pub fn is(&self, conn: usize, way: Way, index: usize) -> bool {
        (self.conn, self.way, self.index) == (conn, way, index)
    }

    pub fn on(self, way: Way) -> Passing {
        Passing { way, ..self }
    }
}

/// `None` cuts the connection. A frame in the list goes out the way it says.
pub type Hook = Box<dyn FnMut(Passing) -> Option<Vec<Passing>> + Send>;

/// A host that passes everything through `hook`. Connection n goes to
/// `targets[n]`, or to the last one.
pub fn host(targets: Vec<SocketAddr>, hook: Hook) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let hook = Arc::new(Mutex::new(hook));
    thread::spawn(move || {
        for (number, front) in listener.incoming().flatten().enumerate() {
            let target = targets[number.min(targets.len() - 1)];
            let Ok(person) = TcpStream::connect(target) else {
                continue;
            };
            let limit = Duration::from_secs(5);
            let ends = [front, person].map(|end| Arc::new(Conn::new(end, limit).unwrap()));
            for way in [Way::Up, Way::Down] {
                let (hook, ends) = (hook.clone(), ends.clone());
                thread::spawn(move || relay(number, way, &hook, &ends));
            }
        }
    });
    address
}

fn relay(conn: usize, way: Way, hook: &Mutex<Hook>, [front, person]: &[Arc<Conn>; 2]) {
    let from = if way == Way::Up { front } else { person };
    let cut = || {
        let _ = front.0.shutdown(Shutdown::Both);
        let _ = person.0.shutdown(Shutdown::Both);
    };
    for index in 0.. {
        let Ok((frame, payload)) = from.receive_any(None) else {
            return cut();
        };
        let passing = Passing { conn, way, index, frame, payload };
        // Sending under the lock keeps frames from two threads whole.
        let mut hook = hook.lock().unwrap();
        let Some(out) = hook(passing) else {
            return cut();
        };
        for passing in out {
            let to = if passing.way == Way::Up { person } else { front };
            let _ = to.send(passing.frame, &passing.payload);
        }
    }
}
