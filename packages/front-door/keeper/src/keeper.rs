//! The keeper's state, and the local API that Node uses over a Unix socket:
//! one JSON object per line, as in ../src/contracts/keeper.ts.
//!
//! What this boundary is for: front-door Node is trusted for every key. It can ask
//! for any person's keys, token, state and TLS keys and DynamoDB credentials.
//! The seed, evidence signing keys and DynamoDB unsealing key stay here.

use crate::attest::{self, identity_purpose};
use crate::channel::{End, Session, SocketDir, Waiting};
use crate::handoff::{self, Arrival, Me, FRONT};
use crate::seed::{self, Seed};
use crate::wire::{sha256, Refusal, MAX_SECRET};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering::SeqCst};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const PERSON_PORT: u16 = 7000;
/// The secret, plus room for the JSON around it.
const MAX_LINE: usize = MAX_SECRET + 4096;

/// Settings baked into the image, so PCR0 covers them.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub chain_id: u64,
    #[serde(with = "hex::serde")]
    pub app_id: [u8; 20],
    #[serde(with = "hex::serde")]
    pub seed_commitment: [u8; 32],
    /// The host's control port, at the far end of the front door's link.
    pub host_port: u16,
    /// The limit for a whole handoff, from A2 to `ready`.
    #[serde(default = "ten_seconds")]
    pub handoff_timeout_ms: u64,
    /// Node's user and group, and its command line in each role.
    pub node_user: u32,
    pub front_command: Vec<String>,
    pub user_command: Vec<String>,
}

fn ten_seconds() -> u64 {
    10_000
}

enum SeedState {
    Waiting,
    Ready(Arc<Seed>),
    Refused(Refusal),
}

/// JSON text. It may hold a person's secret or a key, so it is wiped.
type Answer = Result<Zeroizing<String>, Refusal>;

pub struct Keeper {
    me: Me,
    role: &'static str,
    settings: Settings,
    sockets: SocketDir,
    seed: Mutex<SeedState>,
    clock_drift_ms: AtomicI64,
    clock_lost: AtomicBool,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    /// Node's connections to the local API, for events.
    nodes: Mutex<Vec<Arc<Mutex<UnixStream>>>>,
    /// Person sandbox: the one handoff, between its thread and Node's calls.
    assigned: Sender<Answer>,
    assignment: Mutex<Option<Receiver<Answer>>>,
    delivered: OnceLock<Weak<Session>>,
    /// The session, from the secret's arrival until Node says `ready` or `refuse`.
    undecided: Mutex<Option<(Waiting, Instant)>>,
}

impl Keeper {
    pub fn new(me: Me, role: &'static str, settings: Settings, sockets: SocketDir) -> Keeper {
        let (assigned, assignment) = channel();
        Keeper {
            me,
            role,
            settings,
            sockets,
            seed: Mutex::new(SeedState::Waiting),
            clock_drift_ms: AtomicI64::default(),
            clock_lost: AtomicBool::default(),
            sessions: Mutex::default(),
            nodes: Mutex::default(),
            assigned,
            assignment: Mutex::new(Some(assignment)),
            delivered: OnceLock::new(),
            undecided: Mutex::default(),
        }
    }

    fn handoff_time(&self) -> Duration {
        Duration::from_millis(self.settings.handoff_timeout_ms)
    }

    // --- Seed (front door) and clock

    /// Fetches the seed through the host. Runs on its own thread.
    pub fn fetch_seed(&self, host: SocketAddr) {
        let Settings { chain_id, seed_commitment, .. } = &self.settings;
        let seed = seed::fetch(&*self.me.nsm, host, *chain_id, seed_commitment);
        if let Err(why) = self.set_seed(seed) {
            log("seed-refused", &why.name());
        }
    }

    /// The first outcome, good or bad, is final.
    pub fn set_seed(&self, seed: Result<Seed, Refusal>) -> Result<(), Refusal> {
        let mut state = self.seed.lock().unwrap();
        let SeedState::Waiting = *state else {
            return Err(Refusal::SeedAlreadySet);
        };
        let refusal = seed.as_ref().err().copied();
        *state = seed.map_or_else(SeedState::Refused, |seed| SeedState::Ready(Arc::new(seed)));
        refusal.map_or(Ok(()), Err)
    }

    fn seed(&self) -> Result<Arc<Seed>, Refusal> {
        match &*self.seed.lock().unwrap() {
            SeedState::Ready(seed) => Ok(seed.clone()),
            _ => Err(Refusal::NoSeed),
        }
    }

    /// Compares the clock with Nitro's signed time and corrects it. If that fails,
    /// every session ends and no new one starts.
    pub fn check_clock(&self) {
        match self.me.clock.check(&*self.me.nsm, attest::ALLOWED_DRIFT_MS) {
            Ok(drift) => self.clock_drift_ms.store(drift, SeqCst),
            Err(why) => {
                self.clock_lost.store(true, SeqCst);
                #[cfg(feature = "measure")]
                crate::measure::note("clock-lost".into());
                log("clock-lost", &why.name());
                let sessions: Vec<_> = self.sessions.lock().unwrap().values().cloned().collect();
                sessions.iter().for_each(|session| session.end(End::Clock));
            }
        }
    }

    // --- Handoffs and sessions

    /// The whole handoff to one person sandbox. The caller starts the session.
    pub fn assign(self: &Arc<Self>, person: SocketAddr, secret: &[u8]) -> Result<Waiting, Refusal> {
        if self.clock_lost.load(SeqCst) {
            return Err(Refusal::Clock);
        }
        // A front door without the right seed has no business with a person.
        self.seed()?;
        let link = handoff::give(&self.me, person, secret, Instant::now() + self.handoff_time());
        self.prepare(link.inspect_err(|why| log("handoff-refused", &why.name()))?)
    }

    /// The person sandbox's one handoff, then a refusal for everyone else, for ever.
    pub fn serve_person(self: &Arc<Self>, listener: TcpListener) {
        let arrivals = handoff::arrivals(listener);
        if let Err(why) = self.receive_assignment(&arrivals) {
            log("handoff-refused", &why.name());
            let _ = self.assigned.send(Err(why));
        }
        arrivals.iter().for_each(handoff::turn_away);
    }

    fn receive_assignment(self: &Arc<Self>, from: &Receiver<Arrival>) -> Result<(), Refusal> {
        let (link, secret, deadline) = handoff::receive(&self.me, from, self.handoff_time())?;
        let secret: &RawValue = serde_json::from_slice(&secret)?;
        let waiting = self.prepare(link)?;
        let session = waiting.session.clone();
        let described = describe(&session).to_string();
        let text = ["{\"session\":", &described, ",\"secret\":", secret.get(), "}"].concat();
        *self.undecided.lock().unwrap() = Some((waiting, deadline));
        let _ = self.delivered.set(Arc::downgrade(&session));
        let _ = self.assigned.send(Ok(Zeroizing::new(text)));
        let keeper = self.clone();
        crate::spawn("time-limit", move || {
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            if let Some((waiting, _)) = keeper.undecided.lock().unwrap().take() {
                let _ = answer_front(waiting, Err(Refusal::Failed));
            }
        });
        Ok(())
    }

    /// Node's `ready` or `refuse`. It counts only for the living session that Node was
    /// given. Anything else ends that session, also when it is running already.
    fn decide(&self, session_id: &str, decision: Result<(), Refusal>) -> Answer {
        let session = self.delivered.get().ok_or(Refusal::NotWaiting)?;
        let session = session.upgrade().ok_or(Refusal::Failed)?;
        let mut undecided = self.undecided.lock().unwrap();
        let in_time = undecided.as_ref().is_none_or(|(_, deadline)| Instant::now() < *deadline);
        let counts = in_time && session.id == session_id && session.ended().is_none();
        let decision = if counts { decision } else { Err(Refusal::Failed) };
        if let Some((waiting, _)) = undecided.take() {
            answer_front(waiting, decision)?;
        } else if decision.is_err() {
            session.end(End::PeerClosed);
        }
        counts.then(nothing).ok_or(Refusal::Failed)
    }

    fn prepare(self: &Arc<Self>, link: handoff::Link) -> Result<Waiting, Refusal> {
        let keeper = Arc::downgrade(self);
        let on_end = move |session: &Session, end: End| {
            let detail = if let End::Tampered(why) = end { why.name() } else { "ok".into() };
            log(&format!("session-{}", end.name()), &detail);
            let Some(keeper) = keeper.upgrade() else { return };
            keeper.sessions.lock().unwrap().remove(&session.id);
            let event =
                json!({ "event": "session-end", "sessionId": session.id, "reason": end.name() })
                    .to_string();
            // Never hold the registry lock across I/O. Clock loss must close
            // every session without waiting for Node to read even one event.
            let nodes = keeper.nodes.lock().unwrap().clone();
            let notify = move || nodes.iter().for_each(|node| write_line(node, &[&event]));
            if end == End::Clock {
                crate::spawn("clock-event", notify);
            } else {
                notify();
            }
        };
        let waiting = Waiting::new(link, &self.sockets, Box::new(on_end))?;
        let session = waiting.session.clone();
        self.sessions.lock().unwrap().insert(session.id.clone(), session);
        // `check_clock` sets this before it goes through `sessions`: none is missed.
        if self.clock_lost.load(SeqCst) {
            waiting.session.end(End::Clock);
            return Err(Refusal::Clock);
        }
        Ok(waiting)
    }

    // --- Local API

    /// Serves Node's connections. Only Node's group can open the socket.
    pub fn serve_api(self: &Arc<Self>) -> Result<(), Refusal> {
        self.sockets.create()?;
        let (_, listener) = self.sockets.listen("api")?;
        let keeper = self.clone();
        crate::spawn("api", move || {
            for node in listener.incoming().flatten() {
                let keeper = keeper.clone();
                crate::spawn("api-connection", move || {
                    let _ = keeper.serve_node(node);
                });
            }
        });
        Ok(())
    }

    /// Serve a single accepted connection to the local API.
    pub fn serve_node(self: &Arc<Self>, mut node: UnixStream) -> Result<(), Refusal> {
        let writer = Arc::new(Mutex::new(node.try_clone()?));
        self.nodes.lock().unwrap().push(writer.clone());
        // One buffer that is wiped, not a BufReader, which would keep parts of secrets.
        let mut buffer = Zeroizing::new(vec![0; MAX_LINE]);
        let mut filled = 0;
        while let Ok(count @ 1..) = node.read(&mut buffer[filled..]) {
            let mut start = 0;
            for at in filled..filled + count {
                if buffer[at] != b'\n' {
                    continue;
                }
                let line = Zeroizing::new(buffer[start..=at].to_vec());
                start = at + 1;
                // A thread per call: `assign` and `assignment` take their time.
                let (keeper, writer) = (self.clone(), writer.clone());
                crate::spawn("api-call", move || keeper.answer(&line, &writer));
            }
            filled += count;
            buffer.copy_within(start..filled, 0);
            buffer[filled - start..filled].zeroize();
            filled -= start;
        }
        self.nodes.lock().unwrap().retain(|other| !Arc::ptr_eq(other, &writer));
        Ok(())
    }

    fn answer(self: &Arc<Self>, line: &[u8], writer: &Mutex<UnixStream>) {
        let Ok(Request { id, op, args }) = serde_json::from_slice(line) else { return };
        let mut started = None;
        match self.run(op, args, &mut started) {
            Ok(value) => write_line(writer, &[&format!("{{\"id\":{id},\"ok\":"), &value, "}"]),
            Err(why) => write_line(writer, &[&json!({ "id": id, "error": why }).to_string()]),
        }
        // Only now can `session-end` follow: Node knows the session.
        if let Some(waiting) = started {
            waiting.run();
        }
    }

    fn run(self: &Arc<Self>, op: &str, args: &RawValue, started: &mut Option<Waiting>) -> Answer {
        let args: Args = serde_json::from_str(args.get()).map_err(|_| Refusal::NotAllowed)?;
        match (self.role == FRONT, op) {
            (_, "status") => Ok(text(self.status())),
            (true, "openDynamo") => self.seed()?.open_dynamo(
                given(args.region)?,
                given(args.table_name)?,
                given(args.blob)?,
            ),
            (true, "deriveKey") => {
                let derived = self.seed()?.key(given(args.path)?, &self.settings.app_id)?;
                let key = Zeroizing::new(hex::encode(&derived.key[..]));
                let chain = json!(derived.signature_chain.map(hex::encode)).to_string();
                let parts = ["{\"key\":\"", &key, "\",\"signatureChain\":", &chain, "}"];
                Ok(Zeroizing::new(parts.concat()))
            }
            (true, "info" | "attestCsr") => {
                let mut report_data = [0; 32];
                hex::decode_to_slice(given(args.report_data)?, &mut report_data)
                    .map_err(|_| Refusal::NotAllowed)?;
                if op == "attestCsr" {
                    let purpose = attest::csr_purpose(&report_data);
                    let document = attest::document(&*self.me.nsm, &purpose, None, None)?;
                    return Ok(text(json!(hex::encode(document))));
                }
                let purpose = identity_purpose(&report_data);
                let document = attest::document(&*self.me.nsm, &purpose, None, None)?;
                Ok(text(json!({
                    "appId": hex_0x(&self.settings.app_id),
                    "composeHash": hex_0x(&sha256(&self.me.image)),
                    "attestationDocument": hex_0x(&document),
                })))
            }
            (true, "assign") => {
                let person = SocketAddr::from((given(args.slot.as_ref())?.address, PERSON_PORT));
                #[cfg(feature = "measure")]
                let start = Instant::now();
                let waiting = self.assign(person, given(args.secret)?.get().as_bytes())?;
                #[cfg(feature = "measure")]
                crate::measure::note(format!(
                    "handoff {} {}",
                    person.ip(),
                    start.elapsed().as_micros()
                ));
                Ok(text(describe(&started.insert(waiting).session)))
            }
            (true, "release") => {
                let session = self.sessions.lock().unwrap().get(given(args.session_id)?).cloned();
                session.iter().for_each(|session| session.end(End::Released));
                Ok(nothing())
            }
            (false, "assignment") => {
                #[cfg(feature = "measure")]
                crate::measure::note("waiting".into());
                let assignment = self.assignment.lock().unwrap().take();
                let assignment = assignment.ok_or(Refusal::AlreadyAssigned)?;
                assignment.recv().map_err(|_| Refusal::Failed)?
            }
            (false, "ready") => self.decide(given(args.session_id)?, Ok(())),
            (false, "refuse") => self.decide(given(args.session_id)?, Err(given(args.reason)?)),
            _ => Err(Refusal::NotAllowed),
        }
    }

    fn status(&self) -> Value {
        let (seed, refusal) = match *self.seed.lock().unwrap() {
            SeedState::Waiting => ("waiting", None),
            SeedState::Ready(_) => ("ready", None),
            SeedState::Refused(why) => ("refused", Some(why)),
        };
        let refusal = refusal.or(self.clock_lost.load(SeqCst).then_some(Refusal::Clock));
        let mut status = json!({
            "role": self.role,
            "pcr0": hex_0x(&self.me.image),
            "seed": seed,
            "clockDriftMs": self.clock_drift_ms.load(SeqCst),
        });
        if let Some(why) = refusal {
            status["refusal"] = json!(why);
        }
        status
    }
}

#[derive(Deserialize)]
struct Request<'a> {
    id: u64,
    op: &'a str,
    #[serde(borrow)]
    args: &'a RawValue,
}

/// The arguments of every operation. Each takes the ones it needs.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Args<'a> {
    path: Option<&'a str>,
    region: Option<&'a str>,
    table_name: Option<&'a str>,
    blob: Option<&'a str>,
    report_data: Option<&'a str>,
    session_id: Option<&'a str>,
    reason: Option<Refusal>,
    slot: Option<Slot>,
    #[serde(borrow)]
    secret: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct Slot {
    address: Ipv4Addr,
}

fn given<T>(argument: Option<T>) -> Result<T, Refusal> {
    argument.ok_or(Refusal::NotAllowed)
}

fn describe(session: &Session) -> Value {
    let [requests, callbacks] = &session.sockets;
    json!({ "sessionId": session.id, "requestsSocket": requests, "callbacksSocket": callbacks })
}

fn hex_0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn text(value: Value) -> Zeroizing<String> {
    Zeroizing::new(value.to_string())
}

/// The answer of an operation that returns nothing.
fn nothing() -> Zeroizing<String> {
    text(Value::Null)
}

/// Tells the front door what Node decided. Starts the session if that was `ready`,
/// and ends it otherwise.
fn answer_front(mut waiting: Waiting, decision: Result<(), Refusal>) -> Result<(), Refusal> {
    let sent = waiting.link.requests.send(match decision {
        Ok(()) => b"ready",
        Err(Refusal::BadSecret) => b"refused:bad-secret",
        Err(_) => b"refused:failed",
    });
    match decision.and(sent) {
        Ok(()) => waiting.run(),
        Err(why) => {
            log("handoff-refused", &why.name());
            waiting.session.end(End::PeerClosed);
        }
    }
    sent
}

/// Write borrowed parts under one lock so the secret needs no further copy.
fn write_line(node: &Mutex<UnixStream>, parts: &[&str]) {
    let mut node = node.lock().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    for part in parts.iter().chain(["\n"].iter()) {
        let mut bytes = part.as_bytes();
        while !bytes.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            let written = node.set_write_timeout(Some(left)).and_then(|()| node.write(bytes));
            let Ok(count @ 1..) = written else {
                // Wake the reader too, so serve_node removes this connection.
                let _ = node.shutdown(Shutdown::Both);
                return;
            };
            bytes = &bytes[count..];
        }
    }
}

/// The console belongs to the host. Only fixed event names and refusal names go
/// there: never an ID, an address or an error text.
pub fn log(event: &str, detail: &str) {
    #[cfg(any(target_os = "linux", test))]
    if let Some(events) = crate::events::EVENTS.get() {
        crate::events::send(events, event, detail);
        return;
    }
    println!("keeper {event} {detail}");
}
