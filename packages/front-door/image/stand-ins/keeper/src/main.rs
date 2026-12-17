//! STAND-IN for the keeper. Protects nothing. It does what the launcher and the
//! image build need to be tested on real hardware: it speaks the boot line,
//! locks the role, starts Node, and answers the first frame of a handoff with
//! this sandbox's attestation document, so that PCR0 can be read.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::{thread, time::Duration};

fn main() {
    let mut host = loop {
        match vsock(2, 5000) {
            Ok(host) => break host,
            Err(_) => thread::sleep(Duration::from_millis(2)),
        }
    };
    if let Err(error) = run(&mut host) {
        let _ = writeln!(host, "err {error}");
    }
    // Returning ends PID 1, and with it the sandbox.
}

fn run(host: &mut File) -> io::Result<()> {
    writeln!(host, "init")?;
    let mut line = String::new();
    BufReader::new(host.try_clone()?).read_line(&mut line)?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let &["net", address, gateway, role @ ("front" | "user")] = &words[..] else {
        return Err(io::ErrorKind::InvalidInput.into());
    };

    lock_role(role)?;
    for args in [
        &["link", "set", "lo", "up"][..],
        &["address", "add", address, "dev", "eth0"],
        &["link", "set", "eth0", "up"],
        &["route", "add", "default", "via", gateway],
    ] {
        if !Command::new("ip").args(args).status()?.success() {
            return Err(io::Error::other("ip"));
        }
    }
    if role == "user" {
        let listener = TcpListener::bind("0.0.0.0:7000")?;
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(|| answer(stream));
            }
        });
    }
    // Measured with the image. The real keeper reads the rest of it too.
    let settings = std::fs::read_to_string("/etc/keeper.json")?;
    let port: String = settings
        .split_once("\"hostPort\":")
        .map_or("", |(_, rest)| rest.trim_start())
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let mut node = Command::new("node")
        .args(["/app/main.mjs", role])
        .env("HOST_CONTROL_URL", format!("http://{gateway}:{port}"))
        .uid(1000)
        .gid(1000)
        .spawn()?;
    writeln!(host, "ok")?;
    node.wait()?;
    Ok(())
}

/// Frames are `u32 length | u8 type | payload`. 11 is the front door's offer,
/// 12 the answer: 32 bytes of nonce, then the document.
fn answer(mut stream: TcpStream) -> io::Result<()> {
    loop {
        let mut head = [0; 5];
        stream.read_exact(&mut head)?;
        let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
        if head[4] != 11 || length != 33 {
            return Ok(());
        }
        let mut challenge = [0; 32];
        stream.read_exact(&mut challenge)?;
        let document = attest(&challenge)?;
        stream.write_all(&(33 + document.len() as u32).to_be_bytes())?;
        stream.write_all(&[12])?;
        stream.write_all(&[0; 32])?;
        stream.write_all(&document)?;
    }
}

// --- the security module, /dev/nsm: one CBOR map in, one out

fn lock_role(role: &str) -> io::Result<()> {
    let mut extend = b"\xa1\x69ExtendPCR\xa2\x65index\x11\x64data".to_vec();
    extend.push(0x40 | role.len() as u8);
    extend.extend(role.as_bytes());
    nsm(&extend)?;
    nsm(b"\xa1\x67LockPCR\xa1\x65index\x11")?;
    Ok(())
}

fn attest(nonce: &[u8; 32]) -> io::Result<Vec<u8>> {
    let mut request = b"\xa1\x6bAttestation\xa3\x69user_data\xf6\x65nonce\x58\x20".to_vec();
    request.extend_from_slice(nonce);
    request.extend_from_slice(b"\x6apublic_key\xf6");
    let answer = nsm(&request)?;
    // {"Attestation": {"document": bytes}}, with a two-byte length.
    let head = b"\x68document\x59";
    let at = answer.windows(head.len()).position(|w| w == head);
    let at = at.ok_or(io::ErrorKind::InvalidData)? + head.len();
    Ok(answer[at + 2..].to_vec())
}

#[repr(C)]
struct Slice {
    data: *mut u8,
    length: usize,
}
#[repr(C)]
struct Message {
    request: Slice,
    response: Slice,
}

fn nsm(request: &[u8]) -> io::Result<Vec<u8>> {
    const NSM_IOCTL: u64 = 0xc020_0a00;
    let device = File::options().read(true).write(true).open("/dev/nsm")?;
    let mut request = request.to_vec();
    let mut response = vec![0; 0x3000];
    let mut message = Message {
        request: Slice { data: request.as_mut_ptr(), length: request.len() },
        response: Slice { data: response.as_mut_ptr(), length: response.len() },
    };
    // SAFETY: both buffers outlive the call and have the stated lengths.
    if unsafe { ioctl(device.as_raw_fd(), NSM_IOCTL, &mut message) } != 0 {
        return Err(io::Error::last_os_error());
    }
    response.truncate(message.response.length);
    if response.windows(5).take(4).any(|w| w == b"Error") {
        return Err(io::Error::other("nsm"));
    }
    Ok(response)
}

// --- vsock, which the standard library does not have

#[repr(C)]
struct VsockAddress {
    family: u16,
    reserved: u16,
    port: u32,
    cid: u32,
    flags: u8,
    zero: [u8; 3],
}

fn vsock(cid: u32, port: u32) -> io::Result<File> {
    const AF_VSOCK: i32 = 40;
    const SOCK_STREAM_CLOEXEC: i32 = 1 | 0o2000000;
    let address = VsockAddress {
        family: AF_VSOCK as u16,
        reserved: 0,
        port,
        cid,
        flags: 0,
        zero: [0; 3],
    };
    // SAFETY: plain system calls; the new descriptor has one owner.
    unsafe {
        let fd = socket(AF_VSOCK, SOCK_STREAM_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = File::from_raw_fd(fd);
        let length = std::mem::size_of::<VsockAddress>() as u32;
        if connect(fd, &address, length) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn connect(fd: i32, address: *const VsockAddress, length: u32) -> i32;
}
