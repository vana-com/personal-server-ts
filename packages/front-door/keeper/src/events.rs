//! Confidential guests have no serial console. Only deliberately formatted
//! events go to the host, over a separate nonblocking vsock.
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::OnceLock;

pub(crate) static EVENTS: OnceLock<File> = OnceLock::new();

pub(crate) fn pass_to(node: &mut Command, events: File) {
    node.env("GUEST_EVENT_FD", events.as_raw_fd().to_string());
    // SAFETY: fcntl is async-signal-safe. The closure owns the descriptor
    // until exec, and changes inheritance only in this child.
    unsafe {
        node.pre_exec(move || {
            if libc::fcntl(events.as_raw_fd(), libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

pub(crate) fn send(events: &File, event: &str, detail: &str) {
    let line = format!("keeper {event} {detail}\n");
    // SAFETY: both the socket and the bytes live through send. Never
    // block a keeper thread, even if Node changes the shared file flags.
    unsafe {
        libc::send(
            events.as_raw_fd(),
            line.as_ptr().cast(),
            line.len(),
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[test]
    fn keeper_events_survive_a_closed_reader() {
        let (writer, mut reader) = UnixStream::pair().unwrap();
        let events = File::from(std::os::fd::OwnedFd::from(writer));
        send(&events, "session-released", "ok");
        let mut line = [0; 27];
        reader.read_exact(&mut line).unwrap();
        assert_eq!(&line, b"keeper session-released ok\n");
        drop(reader);
        send(&events, "stopped", "failed");
    }

    #[test]
    fn only_guest_events_use_the_inherited_descriptor() {
        let (events, mut reader) = UnixStream::pair().unwrap();
        events.set_nonblocking(true).unwrap();
        let events = File::from(std::os::fd::OwnedFd::from(events));
        let mut child = Command::new("python3");
        child.arg("-c").arg(
            r#"import os
print('unrelated')
fd = int(os.environ['GUEST_EVENT_FD'])
assert not os.get_blocking(fd)
os.write(fd, b'serving\n')"#,
        );
        pass_to(&mut child, events.try_clone().unwrap());
        let output = child.output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"unrelated\n");
        // SAFETY: events still owns this descriptor.
        let flags = unsafe { libc::fcntl(events.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        drop(child);
        drop(events);
        let mut line = String::new();
        reader.read_to_string(&mut line).unwrap();
        assert_eq!(line, "serving\n");
    }
}
