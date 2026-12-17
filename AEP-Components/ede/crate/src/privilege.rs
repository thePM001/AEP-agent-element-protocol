//! The privilege boundary of aep-ede.
//!
//! A deployed binary belongs to the EDE user of the operator and carries the set user id
//! bit. At start it lowers itself to the user of its caller and keeps the EDE user
//! only as its saved user id. It raises itself to the EDE user for the reads and
//! writes of the operator folder and of the protected record root (records, ledger,
//! locks, the EDE key) and lowers itself again at once. It never starts a child process while raised,
//! so no program of the agent ever runs as the EDE user.
//!
//! A binary without the set user id bit (every test build, a host without the EDE
//! user) runs as its caller and raise and lower do nothing.
//!
//! The boundary holds while agents run as a user other than the EDE user and
//! other than root: the sandbox that runs the agent carries that side.

// The real, effective and saved user ids need two calls of the C library that std
// does not wrap. Both are plain integer calls without pointers to Rust memory
// except the three out values of getresuid.
#![allow(unsafe_code)]

use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::{self, ThreadId};

extern "C" {
    fn getresuid(ruid: *mut u32, euid: *mut u32, suid: *mut u32) -> i32;
    fn setresuid(ruid: u32, euid: u32, suid: u32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Send SIGKILL to an entire process group (-pgid) when a timed child expires.
/// Refuses `pgid <= 1` (0 targets the caller's process group; 1 targets all processes via -1)
/// and values outside `i32::MAX`.
pub fn kill_process_group_checked(pgid: u32) -> Result<(), &'static str> {
    if pgid <= 1 {
        return Err("refusing to signal process group id <= 1");
    }
    let p = i32::try_from(pgid).map_err(|_| "process group id exceeds i32::MAX")?;
    // SAFETY: kill(-p, SIGKILL) takes integer arguments only and p >= 2.
    let rc = unsafe { kill(-p, 9) };
    if rc == 0 {
        Ok(())
    } else {
        Err("kill(-pgid, SIGKILL) returned an error")
    }
}

/// Send SIGKILL to an entire process group (-pgid) when a timed child expires.
pub fn kill_process_group(pgid: u32) {
    let _ = kill_process_group_checked(pgid);
}

/// Current effective user id of this process.
pub fn effective_uid() -> u32 {
    resuid_or_exit().1
}

const KEEP: u32 = u32::MAX;

#[derive(Clone, Copy, Debug)]
struct Ids {
    caller: u32,
    ede: Option<u32>,
}

static IDS: OnceLock<Ids> = OnceLock::new();

/// The C library changes the user ids of every thread of the process at once, so the
/// raised state is one state of the process: one thread holds it at a time (nested
/// raises of that thread count up) and no thread starts a child while it is held.
struct Hold {
    owner: Option<ThreadId>,
    depth: u32,
}

static HOLD: Mutex<Hold> = Mutex::new(Hold {
    owner: None,
    depth: 0,
});
static FREED: Condvar = Condvar::new();

fn hold() -> MutexGuard<'static, Hold> {
    HOLD.lock().unwrap_or_else(|e| e.into_inner())
}

fn try_resuid() -> Result<(u32, u32, u32), i32> {
    let (mut r, mut e, mut s) = (u32::MAX, u32::MAX, u32::MAX);
    // SAFETY: the three pointers are valid for the duration of the call.
    let rc = unsafe { getresuid(&mut r, &mut e, &mut s) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1));
    }
    Ok((r, e, s))
}

fn resuid_or_exit() -> (u32, u32, u32) {
    match try_resuid() {
        Ok(ids) => ids,
        Err(errno) => {
            eprintln!("aep-ede: getresuid failed (errno {errno}), refusing to run");
            std::process::exit(3);
        }
    }
}

/// Read the user ids once and lower to the caller. Every verb calls this first.
pub fn init() {
    IDS.get_or_init(|| {
        let (r, e, _) = resuid_or_exit();
        if r == e {
            return Ids {
                caller: r,
                ede: None,
            };
        }
        // Real and effective remain with the caller, the saved id keeps the EDE user.
        // SAFETY: integer arguments only.
        let rc = unsafe { setresuid(r, r, e) };
        if rc != 0 {
            // Without a lowered start the binary must not run at all.
            eprintln!("aep-ede: cannot lower to the caller, refusing to run");
            std::process::exit(3);
        }
        Ids {
            caller: r,
            ede: Some(e),
        }
    });
}

/// The user id of the caller.
pub fn caller_uid() -> u32 {
    init();
    IDS.get()
        .map(|i| i.caller)
        .unwrap_or_else(|| resuid_or_exit().0)
}

/// True while this binary runs with the set user id bit of the EDE user.
pub fn is_split() -> bool {
    init();
    IDS.get().and_then(|i| i.ede).is_some()
}

/// True while any thread of the process holds the EDE user.
pub fn raised() -> bool {
    hold().depth > 0
}

/// A scope that holds the EDE user. Dropping it lowers again.
pub struct Raised {
    _private: (),
}

impl Drop for Raised {
    fn drop(&mut self) {
        let mut h = hold();
        h.depth = h.depth.saturating_sub(1);
        if h.depth == 0 {
            if let Some(Ids {
                caller,
                ede: Some(_),
            }) = IDS.get().copied()
            {
                // SAFETY: integer arguments only.
                let rc = unsafe { setresuid(KEEP, caller, KEEP) };
                if rc != 0 {
                    eprintln!("aep-ede: cannot lower to the caller, stopping");
                    std::process::exit(3);
                }
            }
            h.owner = None;
            FREED.notify_all();
        }
    }
}

/// Hold the EDE user for the reads and writes of the protected record root. Another
/// thread that holds it is waited for.
pub fn raise() -> Raised {
    init();
    let me = thread::current().id();
    let mut h = hold();
    while matches!(h.owner, Some(o) if o != me) {
        h = FREED.wait(h).unwrap_or_else(|e| e.into_inner());
    }
    h.owner = Some(me);
    h.depth += 1;
    if h.depth == 1 {
        if let Some(Ids { ede: Some(ede), .. }) = IDS.get().copied() {
            // SAFETY: integer arguments only.
            let rc = unsafe { setresuid(KEEP, ede, KEEP) };
            if rc != 0 {
                eprintln!("aep-ede: cannot raise to the EDE user, stopping");
                std::process::exit(3);
            }
        }
    }
    Raised { _private: () }
}

/// Guard holding the process privilege mutex in the lowered state across child `spawn()`.
/// Prevents another thread from raising to the EDE user between the check and `fork`/`exec`.
pub struct LoweredGuard {
    _guard: MutexGuard<'static, Hold>,
}

/// Acquire `HOLD` and prove no thread currently holds the EDE user.
/// Hold the returned guard across `Command::spawn()`, then drop it before waiting.
pub fn acquire_lowered(what: &str) -> Result<LoweredGuard, String> {
    let split = is_split();
    let guard = hold();
    if split && guard.depth > 0 {
        return Err(format!("{} would start as the EDE user", what));
    }
    Ok(LoweredGuard { _guard: guard })
}

/// Every child process of the crate starts through this check: no child runs as the
/// EDE user. A split binary refuses a child while any thread holds the EDE user.
pub fn assert_lowered(what: &str) -> Result<(), String> {
    acquire_lowered(what).map(|_| ())
}

/// The user id of a user name from /etc/passwd.
pub fn uid_of(name: &str) -> Option<u32> {
    let body = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in body.lines() {
        let mut parts = line.split(':');
        if parts.next() == Some(name) {
            let _pw = parts.next();
            return parts.next().and_then(|u| u.parse().ok());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_resuid_and_pgid_boundaries() {
        let (ruid, euid, suid) = try_resuid().expect("getresuid succeeds for current process");
        assert_eq!(ruid, euid);
        assert_eq!(euid, suid);
        for forbidden_pgid in [0u32, 1u32, (i32::MAX as u32) + 1, u32::MAX] {
            let err = kill_process_group_checked(forbidden_pgid).expect_err("must reject pgid");
            assert!(!err.is_empty());
        }
        let guard = acquire_lowered("privilege-unit-test").expect("lowered guard acquired");
        drop(guard);
    }
}
