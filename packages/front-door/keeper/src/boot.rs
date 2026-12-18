//! What process 1 does in a Nitro sandbox before anything else runs, and how it
//! starts Node. Linux only. The image puts `ip`, `modprobe` and Node in place.

use crate::attest::{self, Device};
use crate::handoff::{FRONT, PERSON};
use crate::keeper::{log, Settings};
use crate::wire::Refusal;
use std::ffi::CStr;
use std::fs::{File, Permissions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::FromRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

/// Holds Node's sockets. In memory, like everything here.
pub const RUN_DIR: &str = "/run";
const SETTINGS: &str = "/etc/keeper.json";
const NSM_DEVICE: &str = "/dev/nsm";
const MODULES: &str = "virtio_pci virtio_net vmw_vsock_virtio_transport nsm";
const HOST_CID: u32 = 2;
const BOOT_PORT: u32 = 5000;
const EVENT_PORT: u32 = 5001;
const BOOT_WAIT: Duration = Duration::from_secs(30);

/// The host's one line: `net <our address>/30 <its address> <front|user>`.
#[derive(Debug, PartialEq, Eq)]
pub struct BootLine {
    pub address: Ipv4Addr,
    pub host: Ipv4Addr,
    pub role: &'static str,
}

impl BootLine {
    /// The host is not trusted: anything but this exact form stops the boot.
    pub fn parse(line: &str) -> Result<BootLine, Refusal> {
        let words: Vec<&str> = line.trim_end().split(' ').collect();
        let ["net", address, host, role] = words[..] else {
            return Err(Refusal::Failed);
        };
        let address = address.strip_suffix("/30").ok_or(Refusal::Failed)?;
        Ok(BootLine {
            address: address.parse().map_err(|_| Refusal::Failed)?,
            host: host.parse().map_err(|_| Refusal::Failed)?,
            role: [FRONT, PERSON]
                .into_iter()
                .find(|known| *known == role)
                .ok_or(Refusal::WrongRole)?,
        })
    }
}

pub fn read_settings(path: &str) -> Result<Settings, Refusal> {
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

/// Everything up to a configured network. The role is not locked yet.
/// The host waits on the returned stream for `ok`.
pub fn boot(clock: &attest::Clock) -> Result<(Settings, BootLine, File), Refusal> {
    if std::process::id() != 1 {
        return Err(Refusal::NotAllowed);
    }
    mount(c"proc", c"/proc")?;
    mount(c"sysfs", c"/sys")?;
    mount(c"devtmpfs", c"/dev")?;
    mount(c"tmpfs", c"/run")?;
    mount(c"tmpfs", c"/tmp")?;
    // A driver may be built in. If one is really missing, a step below fails.
    let _ = run("/usr/sbin/modprobe", &format!("-a {MODULES}"));
    hide_memory()?;
    // The HTTPS listener runs as the Node user.
    std::fs::write("/proc/sys/net/ipv4/ip_unprivileged_port_start", "443")?;
    keep_nsm_to_root()?;
    // The kernel's generator makes every key here. Mix in randomness that the
    // host has no hand in.
    let random = attest::random(&Device)?;
    std::fs::write("/dev/urandom", random)?;
    clock.check(&Device, 100)?;

    let settings = read_settings(SETTINGS)?;
    let mut host = host_stream()?;
    host.write_all(b"init\n")?;
    let mut line = String::new();
    BufReader::new(host.try_clone()?.take(128)).read_line(&mut line)?;
    let line = BootLine::parse(&line)?;

    run("/usr/sbin/ip", "link set lo up")?;
    run("/usr/sbin/ip", &format!("addr add {}/30 dev eth0", line.address))?;
    run("/usr/sbin/ip", "link set eth0 up")?;
    run("/usr/sbin/ip", &format!("route add default via {}", line.host))?;
    Ok((settings, line, host))
}

fn mount(kind: &CStr, target: &CStr) -> Result<(), Refusal> {
    let none = std::ptr::null();
    // SAFETY: all strings end in NUL and outlive the call; null data is allowed.
    let result = unsafe {
        libc::mount(
            kind.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            none,
        )
    };
    // The kernel may have mounted /dev itself.
    let busy = std::io::Error::last_os_error().raw_os_error() == Some(libc::EBUSY);
    (result == 0 || busy).then_some(()).ok_or(Refusal::Failed)
}

/// No core dumps, for Node too, and no /proc/1/mem for anyone but root.
fn hide_memory() -> Result<(), Refusal> {
    let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `none` outlives the call; PR_SET_DUMPABLE takes plain integers.
    let hidden = unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &none) == 0
            && libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    };
    hidden.then_some(()).ok_or(Refusal::Failed)
}

/// Linux creates /dev/nsm with mode 0666. Node could then ask for a document of
/// its own making and get the seed from KMS with it.
fn keep_nsm_to_root() -> Result<(), Refusal> {
    std::fs::set_permissions(NSM_DEVICE, Permissions::from_mode(0o600))?;
    let device = std::fs::metadata(NSM_DEVICE)?;
    let private = device.uid() == 0 && device.mode() & 0o777 == 0o600;
    private.then_some(()).ok_or(Refusal::Failed)
}

/// Connects to the launcher on the host, which may need a moment.
fn host_stream() -> Result<File, Refusal> {
    let give_up = Instant::now() + BOOT_WAIT;
    while Instant::now() < give_up {
        if let Some(stream) = connect_host(BOOT_PORT, 0) {
            return Ok(stream);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    Err(Refusal::Failed)
}

fn connect_host(port: u32, flags: libc::c_int) -> Option<File> {
    // SAFETY: address is a valid sockaddr_vm for its length. The file owns
    // the new descriptor and closes it on failure.
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | flags, 0);
        if fd < 0 {
            return None;
        }
        let stream = File::from_raw_fd(fd);
        let mut address: libc::sockaddr_vm = std::mem::zeroed();
        address.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        address.svm_cid = HOST_CID;
        address.svm_port = port;
        let size = std::mem::size_of_val(&address) as libc::socklen_t;
        let connected = libc::connect(fd, (&raw const address).cast(), size) == 0;
        // Writes before a nonblocking connect completes can be dropped.
        (connected
            || (flags & libc::SOCK_NONBLOCK != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINPROGRESS)))
        .then_some(stream)
    }
}

/// `words` are split on spaces. No shell is involved.
fn run(program: &str, words: &str) -> Result<(), Refusal> {
    let status = Command::new(program).args(words.split(' ')).status();
    let done = status.is_ok_and(|status| status.success());
    done.then_some(()).ok_or(Refusal::Failed)
}

/// Starts Node as its own user with two addresses and an optional event socket.
pub fn start_node(
    settings: &Settings,
    role: &str,
    api: &str,
    host: SocketAddr,
) -> Result<Child, Refusal> {
    let command = match role {
        FRONT => &settings.front_command,
        _ => &settings.user_command,
    };
    let (program, arguments) = command.split_first().ok_or(Refusal::Failed)?;
    let mut node = Command::new(program);
    node.args(arguments)
        .env_clear()
        .env("KEEPER_SOCKET", api)
        .env("HOST_CONTROL_URL", format!("http://{host}"))
        .current_dir("/tmp")
        .uid(settings.node_user)
        .gid(settings.node_user);
    // Diagnostics never wait for a host or require a reader. The software
    // keeper runs outside a sandbox and keeps its local stdout.
    if !cfg!(feature = "fake-nsm") {
        if let Some(events) = connect_host(EVENT_PORT, libc::SOCK_NONBLOCK) {
            if let Ok(child) = events.try_clone() {
                crate::events::pass_to(&mut node, child);
            }
            let _ = crate::events::EVENTS.set(events);
        }
    }
    // SAFETY: prctl is async-signal-safe and touches no memory of ours.
    unsafe {
        node.pre_exec(|| match libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
    Ok(node.spawn()?)
}

/// Cleans up after every child, as process 1 must, until Node itself ends.
pub fn wait_for(node: Child) -> Result<(), Refusal> {
    loop {
        let mut status = 0;
        // SAFETY: status is writable until waitpid returns.
        let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
        if pid == node.id() as i32 || pid < 0 {
            if pid > 0 && status == 0 {
                return Ok(());
            }
            log("node-ended", "failed");
            return Err(Refusal::Failed);
        }
    }
}
