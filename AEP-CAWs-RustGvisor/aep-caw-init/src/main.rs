//! Process 1 of every CAW sandbox.
//!
//! ```text
//! aep-caw-init [--relay <port> <socket>] -- <command> [args]
//! ```
//!
//! It does three things:
//!
//! - With `--relay` it listens on the loopback device of the sandbox and hands every
//!   connection to the Unix socket of the egress proxy. The sandbox has no other way
//!   out, so a program that ignores the proxy reaches nothing.
//! - It starts the command.
//! - It reaps every child of the sandbox and ends with the exit code of the command.
//!
//! It judges nothing. Every decision is made outside the sandbox.

use std::io::Write;
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustix::io::Errno;
use rustix::process::Signal;
use rustix::process::{kill_process, wait, Pid, WaitOptions};

/// Exit code when the command cannot be started.
const EXIT_NOT_STARTED: u8 = 127;
/// Exit code of a call with wrong arguments or a relay that cannot listen.
const EXIT_USAGE: u8 = 64;
/// Maximum concurrent relay worker connections to prevent unbounded thread spawning.
const MAX_RELAY_CONNECTIONS: usize = 64;
/// Bounded read/write idle timeout applied to both sides of every relay stream.
const RELAY_IO_TIMEOUT: Duration = Duration::from_secs(300);

static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_termination_signal(sig: libc::c_int) {
    PENDING_SIGNAL.store(sig, Ordering::Release);
}

#[allow(unsafe_code)]
fn install_signal_handlers() {
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: zero-initialized sigaction populated with an async-signal-safe handler
        // and cleared SA_RESTART so wait() wakes immediately with EINTR.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handle_termination_signal as *const () as usize;
            action.sa_flags = 0;
            libc::sigemptyset(&mut action.sa_mask);
            let _ = libc::sigaction(sig, &action, std::ptr::null_mut());
        }
    }
}

fn forward_pending_signal(command_pid: i32) {
    let raw = PENDING_SIGNAL.swap(0, Ordering::AcqRel);
    if raw == 0 || command_pid <= 0 {
        return;
    }
    let signal = if raw == libc::SIGINT {
        Signal::INT
    } else if raw == libc::SIGTERM {
        Signal::TERM
    } else {
        return;
    };
    if let Some(pid) = Pid::from_raw(command_pid) {
        let _ = kill_process(pid, signal);
    }
}

struct RelayPermit {
    active: Arc<AtomicUsize>,
}

impl RelayPermit {
    fn try_acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let cap = limit.max(1);
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < cap).then_some(cur + 1)
            })
            .ok()
            .map(|_| Self {
                active: Arc::clone(active),
            })
    }
}

impl Drop for RelayPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// One parsed call.
#[derive(Debug, PartialEq, Eq)]
struct Call {
    relay: Option<(u16, String)>,
    command: Vec<String>,
}

fn parse(args: &[String]) -> Result<Call, String> {
    let (relay, rest) = match args.first().map(String::as_str) {
        Some("--relay") => {
            let port = args
                .get(1)
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|p| *p != 0)
                .ok_or("--relay needs a port from 1 to 65535")?;
            let socket = args
                .get(2)
                .filter(|s| s.starts_with('/'))
                .ok_or("--relay needs the absolute path of a socket")?;
            (Some((port, socket.clone())), &args[3..])
        }
        _ => (None, args),
    };
    match rest.split_first() {
        Some((dashes, command)) if dashes == "--" && !command.is_empty() => Ok(Call {
            relay,
            command: command.to_vec(),
        }),
        _ => Err("the command must follow two dashes".to_string()),
    }
}

/// Copies both directions between one connection and the egress socket.
fn relay(client: TcpStream, socket: &str) {
    let _ = client.set_read_timeout(Some(RELAY_IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(RELAY_IO_TIMEOUT));
    let Ok(upstream) = UnixStream::connect(socket) else {
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    let _ = upstream.set_read_timeout(Some(RELAY_IO_TIMEOUT));
    let _ = upstream.set_write_timeout(Some(RELAY_IO_TIMEOUT));
    let (Ok(mut client_read), Ok(mut upstream_write)) = (client.try_clone(), upstream.try_clone())
    else {
        return;
    };
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(Shutdown::Write);
    });
    let (mut upstream_read, mut client_write) = (upstream, client);
    let _ = std::io::copy(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let _ = up.join();
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let call = match parse(&args) {
        Ok(call) => call,
        Err(message) => {
            let _ = writeln!(std::io::stderr(), "aep-caw-init: {message}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    if let Some((port, socket)) = call.relay {
        let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(listener) => listener,
            Err(err) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "aep-caw-init: the relay cannot listen on port {port}: {err}"
                );
                return ExitCode::from(EXIT_USAGE);
            }
        };
        std::thread::spawn(move || {
            let active = Arc::new(AtomicUsize::new(0));
            for stream in listener.incoming().flatten() {
                let Some(permit) = RelayPermit::try_acquire(&active, MAX_RELAY_CONNECTIONS) else {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                };
                let socket = socket.clone();
                std::thread::spawn(move || {
                    let _permit = permit;
                    relay(stream, &socket);
                });
            }
        });
    }
    install_signal_handlers();
    let child = match Command::new(&call.command[0])
        .args(&call.command[1..])
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            let _ = writeln!(
                std::io::stderr(),
                "aep-caw-init: {}: {err}",
                call.command[0]
            );
            return ExitCode::from(EXIT_NOT_STARTED);
        }
    };
    let command_pid = i32::try_from(child.id()).unwrap_or(0);
    // Process 1 inherits every orphan of the sandbox. Waiting for any child reaps
    // them all. Forward SIGTERM/SIGINT and retry wait on EINTR.
    loop {
        forward_pending_signal(command_pid);
        match wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) if pid.as_raw_nonzero().get() == command_pid => {
                let code = status
                    .exit_status()
                    .or_else(|| status.terminating_signal().map(|signal| 128 + signal))
                    .unwrap_or(1);
                return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
            }
            Ok(_) => {}
            Err(Errno::INTR) => {
                forward_pending_signal(command_pid);
            }
            Err(_) => return ExitCode::from(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn a_call_with_and_without_the_relay_parses() {
        assert_eq!(
            parse(&args("-- sh -c true")),
            Ok(Call {
                relay: None,
                command: args("sh -c true"),
            })
        );
        assert_eq!(
            parse(&args("--relay 3128 /run/caw/egress.sock -- curl --relay x")),
            Ok(Call {
                relay: Some((3128, "/run/caw/egress.sock".to_string())),
                command: args("curl --relay x"),
            })
        );
    }

    #[test]
    fn wrong_calls_are_refused() {
        for text in [
            "",
            "--",
            "sh -c true",
            "--relay",
            "--relay 0 /s -- sh",
            "--relay 70000 /s -- sh",
            "--relay 3128 relative.sock -- sh",
            "--relay 3128 /s sh",
            "--relay 3128 /s --",
        ] {
            assert!(parse(&args(text)).is_err(), "{text:?}");
        }
    }

    #[test]
    fn the_relay_carries_both_directions() {
        use std::io::Read;
        let dir = std::env::temp_dir().join(format!("caw-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let socket = dir.join("egress.sock");
        let upstream = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = upstream.accept().expect("accept");
            let mut seen = Vec::new();
            stream.read_to_end(&mut seen).expect("read");
            stream.write_all(b"reply:").expect("write");
            stream.write_all(&seen).expect("write");
        });
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
        let address = listener.local_addr().expect("address");
        let path = socket.to_string_lossy().into_owned();
        let relayed = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            relay(stream, &path);
        });
        let mut client = TcpStream::connect(address).expect("connect");
        client.write_all(b"hello").expect("write");
        client.shutdown(Shutdown::Write).expect("shutdown");
        let mut reply = String::new();
        client.read_to_string(&mut reply).expect("read");
        assert_eq!(reply, "reply:hello");
        server.join().expect("server");
        relayed.join().expect("relay");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn aep_sec_010_relay_permit_caps_concurrent_connections_and_releases_on_drop() {
        let active = Arc::new(AtomicUsize::new(0));
        let p1 = RelayPermit::try_acquire(&active, 2).expect("slot 1");
        let p2 = RelayPermit::try_acquire(&active, 2).expect("slot 2");
        assert!(RelayPermit::try_acquire(&active, 2).is_none());
        drop(p1);
        let p3 = RelayPermit::try_acquire(&active, 2).expect("slot freed");
        drop(p2);
        drop(p3);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn aep_sec_050_signal_handler_records_and_drains_sigterm_safely() {
        assert!(RELAY_IO_TIMEOUT.as_secs() > 0 && RELAY_IO_TIMEOUT.as_secs() <= 600);
        PENDING_SIGNAL.store(0, Ordering::Release);
        handle_termination_signal(libc::SIGTERM);
        assert_eq!(PENDING_SIGNAL.load(Ordering::Acquire), libc::SIGTERM);
        // Zero pid drains the pending signal without sending to any process.
        forward_pending_signal(0);
        assert_eq!(PENDING_SIGNAL.load(Ordering::Acquire), 0);
    }
}
