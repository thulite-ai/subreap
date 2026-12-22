//! The only module of this crate that holds `unsafe` code: a handful of raw
//! calls into the C library that `std` already links, each wrapped in a safe
//! function with its own `// SAFETY:` comment. `tests/lints.rs` checks that
//! no other file says `unsafe`.
//!
//! The constants and layouts below are the Linux values shared by x86-64 and
//! 64-bit Arm, including the two pidfd system call numbers. Only the number of
//! `statx` differs.
#![allow(
    unsafe_code,
    reason = "raw prctl, waitpid, kill, fcntl, sigaction, statx and pidfd calls; there is no safe std interface for them"
)]

use std::ffi::{CStr, CString, c_int, c_long, c_ulong, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub(crate) const SIGINT: i32 = 2;
pub(crate) const SIGKILL: i32 = 9;
pub(crate) const SIGTERM: i32 = 15;
pub(crate) const SIGCONT: i32 = 18;
const SIGCHLD: c_int = 17;

const PR_SET_NAME: c_int = 15;
const PR_SET_CHILD_SUBREAPER: c_int = 36;
const PR_GET_CHILD_SUBREAPER: c_int = 37;
const F_SETPIPE_SZ: c_int = 1031;
const F_GETPIPE_SZ: c_int = 1032;
const LOCK_EX: c_int = 2;
const WNOHANG: c_int = 1;
const ECHILD: i32 = 10;
const EINTR: i32 = 4;
const ESRCH: i32 = 3;
const EPERM: i32 = 1;
const ENOSYS: i32 = 38;
/// `__NR_pidfd_send_signal` (Linux 5.1): the same number on x86-64 and 64-bit Arm.
const SYS_PIDFD_SEND_SIGNAL: c_long = 424;
/// `__NR_pidfd_open` (Linux 5.3): the same number on x86-64 and 64-bit Arm.
const SYS_PIDFD_OPEN: c_long = 434;
/// `__NR_statx` (Linux 4.11).
const SYS_STATX: c_long = if cfg!(target_arch = "x86_64") {
    332
} else {
    291
};
const AT_FDCWD: c_int = -100;
/// `statx` flag: answer with what this system knows already.
const AT_STATX_DONT_SYNC: c_int = 0x4000;
/// `STATX_TYPE | STATX_INO`: the fields wanted.
const STATX_TYPE_INO: c_int = 0x101;
/// `sigaction` flag: do not report a child that only stopped or continued.
const SA_NOCLDSTOP: c_int = 1;
/// `sigaction` flag: restart a system call the handler interrupted.
const SA_RESTART: c_int = 0x1000_0000;
/// `sigaction` handler value: the signal is ignored.
const SIG_IGN: usize = 1;

/// The C library's `struct sigaction` on Linux. On x86-64 (glibc and musl) it
/// is 152 bytes: the handler, a 1024-bit signal mask, the flags, a padding
/// word and the restorer. 64-bit Arm glibc has no restorer and a 144-byte
/// struct; the trailing word here is then never read or written, so one
/// definition serves both.
#[repr(C)]
struct SigAction {
    handler: usize,
    mask: [u64; 16],
    flags: c_int,
    restorer: usize,
}

/// The kernel's `struct statx`, 256 bytes on every processor.
#[repr(C)]
struct Statx {
    _head: [u32; 7],
    mode: u16,
    _spare: u16,
    inode: u64,
    _sizes_and_times: [u64; 12],
    device: [u32; 2],
    _tail: [u64; 14],
}

// SAFETY: these are the C library's own declarations (`prctl(2)`,
// `waitpid(2)`, `kill(2)`, `fcntl(2)`, `sigaction(2)`, `write(2)`,
// `setsid(2)`, `close(2)`, `flock(2)` and `syscall(2)`); every call site
// below passes the argument types and counts those functions document.
// `syscall` is variadic and reads each argument as a `long`, so its call
// sites pass nothing else than that and pointers, which are as wide.
unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn sigaction(signum: c_int, act: *const SigAction, old: *mut SigAction) -> c_int;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn setsid() -> c_int;
    fn close(fd: c_int) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn syscall(number: c_long, ...) -> c_long;
}

/// Makes this process the adopter of every descendant whose parent exits
/// (`PR_SET_CHILD_SUBREAPER`, Linux 3.4 and later).
pub(crate) fn set_child_subreaper() -> io::Result<()> {
    // SAFETY: PR_SET_CHILD_SUBREAPER takes one `unsigned long` flag and
    // ignores the remaining arguments; all four are passed as `c_ulong`.
    let rc = unsafe {
        prctl(
            PR_SET_CHILD_SUBREAPER,
            c_ulong::from(1u8),
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Reads the subreaper flag back, so a caller can confirm it took.
pub(crate) fn child_subreaper_enabled() -> io::Result<bool> {
    let mut flag: c_int = 0;
    // SAFETY: PR_GET_CHILD_SUBREAPER stores one `int` through the pointer in
    // its second argument; `flag` is a live, writable `c_int` for the call.
    let rc = unsafe {
        prctl(
            PR_GET_CHILD_SUBREAPER,
            &raw mut flag,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if rc == 0 {
        Ok(flag != 0)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// How a process that `reap_any` collected ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitStatus {
    Exited(i32),
    Signaled(i32),
    /// Neither a normal exit nor a fatal signal (not expected without
    /// `WUNTRACED`); the raw status word.
    Other(i32),
}

impl WaitStatus {
    /// Decodes a `waitpid` status word (the `WIFEXITED`/`WIFSIGNALED` macros).
    pub(crate) fn decode(raw: i32) -> Self {
        let low = raw & 0x7f;
        if low == 0 {
            WaitStatus::Exited((raw >> 8) & 0xff)
        } else if low != 0x7f && (raw & 0xff) != 0x7f {
            WaitStatus::Signaled(low)
        } else {
            WaitStatus::Other(raw)
        }
    }
}

/// What one non-blocking `waitpid(..., WNOHANG)` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reaped {
    /// A child had already exited; it is now gone from the process table.
    Child(u32, WaitStatus),
    /// There are children, but none has exited.
    NoneReady,
    /// There are no children left to wait for.
    NoChildren,
}

/// Collects one exited child of this process, whichever it is.
pub(crate) fn reap_any() -> io::Result<Reaped> {
    reap(-1)
}

/// Collects the child `pid` if it has exited. `NoChildren` means `pid` is not
/// a child of this process. Pids that `waitpid(2)` would read as a process
/// group or as "any child" are refused.
pub(crate) fn reap_pid(pid: u32) -> io::Result<Reaped> {
    reap(checked_pid(pid)?)
}

fn reap(which: c_int) -> io::Result<Reaped> {
    loop {
        let mut raw: c_int = 0;
        // SAFETY: `raw` is a live, writable `c_int` for the whole call; `which`
        // is -1 ("any child") or one pid greater than 1, and WNOHANG makes
        // the call return at once.
        let pid = unsafe { waitpid(which, &raw mut raw, WNOHANG) };
        if pid > 0 {
            return Ok(Reaped::Child(
                u32::try_from(pid).unwrap_or(0),
                WaitStatus::decode(raw),
            ));
        }
        if pid == 0 {
            return Ok(Reaped::NoneReady);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(ECHILD) => return Ok(Reaped::NoChildren),
            Some(EINTR) => {}
            _ => return Err(err),
        }
    }
}

/// Sends `sig` to the process `pid`. `Ok(false)` means it was already gone.
/// Pids that `kill(2)` would read as a process group (0, negative) or as
/// "everything" are refused, never passed on.
///
/// A pid names whatever process holds that number when the call is made. Use
/// this only for a process this one has not yet reaped (it cannot be
/// recycled), or as the fallback where `pidfd_open` does not exist; otherwise
/// use [`pidfd_open`] and [`pidfd_send_signal`].
pub(crate) fn send_signal(pid: u32, sig: i32) -> io::Result<bool> {
    let pid = checked_pid(pid)?;
    // SAFETY: `kill` takes two plain integers and touches no memory of ours;
    // `pid` is a single process id greater than 1, never a group.
    let rc = unsafe { kill(pid, sig) };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(ESRCH) {
        Ok(false)
    } else {
        Err(err)
    }
}

/// A pid as the C library takes it, if it names one single process: above 1
/// (0 and negative values mean groups, 1 is init) and within `pid_t`.
fn checked_pid(pid: u32) -> io::Result<c_int> {
    match c_int::try_from(pid) {
        Ok(p) if p > 1 => Ok(p),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to use that pid",
        )),
    }
}

/// A handle on one particular process (`pidfd_open(2)`, Linux 5.3 and
/// later). Signals sent through it reach that process or nobody: once the
/// process is gone and reaped they fail with `ESRCH`, whoever holds the pid
/// number afterwards. The descriptor is close-on-exec and closed on drop.
#[derive(Debug)]
pub(crate) struct PidFd(OwnedFd);

/// What `pidfd_open` found.
#[derive(Debug)]
pub(crate) enum PidFdOpen {
    Opened(PidFd),
    /// No process has that pid any more.
    Gone,
    /// The kernel has no `pidfd_open` (before Linux 5.3), or a container
    /// does not allow it.
    Unsupported,
}

/// Opens a handle on the process that holds `pid` right now. The caller must
/// still check that it is the process it meant (see `Tracker` in
/// `supervise.rs`): the number may already have changed hands.
pub(crate) fn pidfd_open(pid: u32) -> io::Result<PidFdOpen> {
    let pid = checked_pid(pid)?;
    // SAFETY: `syscall(__NR_pidfd_open, pid, flags)` reads two `long`
    // arguments and touches no memory of ours; flags 0 is the only value the
    // kernel accepts here.
    let rc = unsafe { syscall(SYS_PIDFD_OPEN, c_long::from(pid), 0 as c_long) };
    if rc >= 0 {
        let fd = c_int::try_from(rc).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        // SAFETY: the kernel has just returned `fd` as a new descriptor that
        // nothing else owns, so `OwnedFd` may close it exactly once.
        return Ok(PidFdOpen::Opened(PidFd(unsafe {
            OwnedFd::from_raw_fd(fd)
        })));
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(ESRCH) => Ok(PidFdOpen::Gone),
        // The call itself never fails with EPERM: a seccomp filter that does
        // not know it does.
        Some(ENOSYS | EPERM) => Ok(PidFdOpen::Unsupported),
        _ => Err(err),
    }
}

/// What this system knows about a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileStat {
    pub(crate) is_file: bool,
    pub(crate) inode: u64,
    /// The device and the inode: the same for two names of one file.
    pub(crate) id: (u64, u64),
}

/// `stat(2)` without a question to the server behind a network or user-space
/// file system. A server among the watched processes may have stopped
/// answering, and an ordinary `stat` would then wait for it, out of reach of
/// every signal.
pub(crate) fn stat_cached(path: &Path) -> io::Result<FileStat> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    let mut found = Statx {
        _head: [0; 7],
        mode: 0,
        _spare: 0,
        inode: 0,
        _sizes_and_times: [0; 12],
        device: [0; 2],
        _tail: [0; 14],
    };
    // SAFETY: `syscall(__NR_statx, dir, path, flags, mask, buffer)` reads the
    // NUL-terminated `name` and writes one `struct statx` through the last
    // pointer; `name` and `found` are live, and `found` writable, for the call.
    let rc = unsafe {
        syscall(
            SYS_STATX,
            c_long::from(AT_FDCWD),
            name.as_ptr(),
            c_long::from(AT_STATX_DONT_SYNC),
            c_long::from(STATX_TYPE_INO),
            &raw mut found,
        )
    };
    if rc == 0 {
        let [major, minor] = found.device.map(u64::from);
        return Ok(FileStat {
            is_file: found.mode & 0o170_000 == 0o100_000,
            inode: found.inode,
            id: ((major << 32) | minor, found.inode),
        });
    }
    let err = io::Error::last_os_error();
    if !matches!(err.raw_os_error(), Some(ENOSYS | EPERM)) {
        return Err(err);
    }
    // Linux before 4.11, or a container profile that does not know the call.
    let meta = std::fs::metadata(path)?;
    Ok(FileStat {
        is_file: meta.is_file(),
        inode: meta.ino(),
        id: (meta.dev(), meta.ino()),
    })
}

/// Sends `sig` to the process behind `fd`. `Ok(false)` means it is gone.
pub(crate) fn pidfd_send_signal(fd: &PidFd, sig: i32) -> io::Result<bool> {
    // SAFETY: `syscall(__NR_pidfd_send_signal, pidfd, sig, info, flags)`
    // reads four `long` arguments. The descriptor is borrowed from a live
    // `PidFd` for the call, `sig` is a plain number, `info` is NULL (the
    // kernel then fills it in as `kill(2)` would) and flags must be 0.
    let rc = unsafe {
        syscall(
            SYS_PIDFD_SEND_SIGNAL,
            c_long::from(fd.0.as_raw_fd()),
            c_long::from(sig),
            0 as c_long,
            0 as c_long,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(ESRCH) {
        Ok(false)
    } else {
        Err(err)
    }
}

/// Asks the kernel for a pipe of `bytes` bytes and returns the capacity it
/// really gave (never below one page). Fails with `EBUSY` if the pipe holds
/// more than that already.
pub(crate) fn set_pipe_size(fd: &impl AsRawFd, bytes: usize) -> io::Result<usize> {
    let bytes = c_int::try_from(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: F_SETPIPE_SZ takes one `int` argument and the descriptor is
    // borrowed from a live pipe end for the call.
    let rc = unsafe { fcntl(fd.as_raw_fd(), F_SETPIPE_SZ, bytes) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    pipe_size(fd)
}

/// The capacity of a pipe in bytes (`F_GETPIPE_SZ`).
pub(crate) fn pipe_size(fd: &impl AsRawFd) -> io::Result<usize> {
    // SAFETY: F_GETPIPE_SZ takes no argument and the descriptor is borrowed
    // from a live pipe end for the call.
    let rc = unsafe { fcntl(fd.as_raw_fd(), F_GETPIPE_SZ) };
    usize::try_from(rc).map_err(|_| io::Error::last_os_error())
}

/// Signals seen by the handler, one bit per signal number.
static PENDING: AtomicU64 = AtomicU64::new(0);
/// Set by the SIGCHLD handler: some child of this process changed state.
static CHILD_EVENT: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(sig: c_int) {
    if (1..64).contains(&sig) {
        PENDING.fetch_or(1u64 << sig, Ordering::SeqCst);
    }
}

extern "C" fn on_child(_sig: c_int) {
    CHILD_EVENT.store(true, Ordering::SeqCst);
}

/// Installs `handler` for `sig` with `sigaction(2)`: an empty mask and the
/// given flags, nothing left to the C library's `signal(2)` defaults.
fn install(sig: c_int, handler: extern "C" fn(c_int), flags: c_int) -> io::Result<()> {
    let act = SigAction {
        handler: handler as usize,
        mask: [0; 16],
        flags,
        restorer: 0,
    };
    // SAFETY: `act` is a live, fully initialised `SigAction` whose layout
    // matches the C library's `struct sigaction` (see its definition); the
    // handler only does atomic stores, which are async-signal-safe; the old
    // action is not wanted, so that pointer is null.
    let rc = unsafe { sigaction(sig, &raw const act, std::ptr::null_mut()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Routes SIGINT and SIGTERM to `take_pending_signals` instead of killing
/// this process, so the caller can pass them on to the command. A call
/// interrupted by one of them is restarted (`SA_RESTART`).
///
/// One that is ignored already stays ignored, here and in the command. A shell
/// asks for that when it starts a job in the background, and `nohup` and
/// `trap '' INT` do too; a handler set here would be undone by `exec`, and the
/// command would then end where it was told not to.
pub(crate) fn forward_signals() -> io::Result<()> {
    for sig in [SIGINT, SIGTERM] {
        if !is_ignored(sig)? {
            install(sig, on_signal, SA_RESTART)?;
        }
    }
    Ok(())
}

/// Whether `sig` is ignored by this process.
fn is_ignored(sig: c_int) -> io::Result<bool> {
    let mut now = SigAction {
        handler: 0,
        mask: [0; 16],
        flags: 0,
        restorer: 0,
    };
    // SAFETY: a null new action only reads the current one into `now`, a live,
    // writable `SigAction` of the C library's layout.
    let rc = unsafe { sigaction(sig, std::ptr::null(), &raw mut now) };
    if rc == 0 {
        Ok(now.handler == SIG_IGN)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Makes a child's exit visible to `child_event_pending`, so the caller can
/// collect adopted zombies when there are some instead of polling for them.
pub(crate) fn watch_children() -> io::Result<()> {
    install(SIGCHLD, on_child, SA_RESTART | SA_NOCLDSTOP)
}

/// True if a child exited since the last `take_child_event`.
pub(crate) fn child_event_pending() -> bool {
    CHILD_EVENT.load(Ordering::SeqCst)
}

/// Clears the child-exit mark; call it before looking, so an exit that
/// happens meanwhile is not lost.
pub(crate) fn take_child_event() -> bool {
    CHILD_EVENT.swap(false, Ordering::SeqCst)
}

/// True while no forwarded signal is waiting to be taken.
pub(crate) fn pending_signals_empty() -> bool {
    PENDING.load(Ordering::SeqCst) == 0
}

/// Writes `b"0"` to an open `cgroup.procs` descriptor using only the
/// async-signal-safe `write(2)` syscall.
fn write_cgroup_zero(fd: c_int) -> io::Result<()> {
    static ZERO: [u8; 1] = *b"0";
    loop {
        // SAFETY: `fd` is an open writable `cgroup.procs` descriptor owned by
        // the caller, `ZERO` is a valid 1-byte static buffer, and `write(2)`
        // is async-signal-safe.
        let rc = unsafe { write(fd, ZERO.as_ptr().cast(), ZERO.len()) };
        if rc == 1 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(EINTR) {
            return Err(err);
        }
    }
}

/// Moves the spawned child into the cgroup v2 backed by `procs_fd` (an open
/// writable descriptor for `<cgroup>/cgroup.procs`) inside the fork child right
/// before `exec`, so no descendant can spawn outside the cgroup.
///
/// `procs_fd` is owned by the command until the command is dropped after spawn
/// and is close-on-exec, so it never leaks into the executed program.
pub(crate) fn bind_child_to_cgroup(cmd: &mut Command, procs_fd: OwnedFd) {
    // SAFETY: the `pre_exec` closure runs after `fork` and before `exec`. It
    // performs only the async-signal-safe `write(2)` syscall (via
    // `write_cgroup_zero`) on an already-open descriptor owned by the closure,
    // allocating nothing and acquiring no locks.
    unsafe {
        cmd.pre_exec(move || write_cgroup_zero(procs_fd.as_raw_fd()));
    }
}

/// Calls `setsid(2)` inside the fork child before `exec` so the child starts a
/// new session detached from any controlling terminal. Used by `subreap demo`.
pub(crate) fn pre_exec_setsid(cmd: &mut Command) {
    // SAFETY: `pre_exec` runs after `fork` and before `exec`. It invokes only
    // the POSIX async-signal-safe `setsid(2)` syscall with no allocations or
    // locks.
    unsafe {
        cmd.pre_exec(|| {
            // SAFETY: `setsid(2)` takes no arguments and touches no memory.
            if setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Closes standard input, output, and error (fds 0, 1, and 2). Used only by
/// the self-contained `subreap demo` orphan worker immediately before sleeping.
pub(crate) fn close_stdio() {
    for fd in 0..=2 {
        // SAFETY: `close(2)` takes a plain descriptor integer and touches no
        // Rust memory; the demo worker does no stdio I/O afterwards.
        unsafe {
            let _ = close(fd);
        }
    }
}

/// Acquires an exclusive advisory `flock(2)` on `fd`, retrying on `EINTR`.
pub(crate) fn flock_exclusive(fd: &impl AsRawFd) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    loop {
        // SAFETY: `flock(2)` takes a live open file descriptor borrowed from
        // `fd` and the `LOCK_EX` flag integer; it touches no caller memory.
        let rc = unsafe { flock(raw, LOCK_EX) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(EINTR) {
            return Err(err);
        }
    }
}

/// Sets the calling thread's kernel `comm` name (`PR_SET_NAME`, truncated to
/// 15 bytes by the kernel).
pub(crate) fn set_process_name(name: &CStr) -> io::Result<()> {
    // SAFETY: `PR_SET_NAME` reads a NUL-terminated C string pointer from its
    // second argument; `name` is a valid live `CStr` for the duration of the
    // call and the remaining arguments are zeroed.
    let rc = unsafe {
        prctl(
            PR_SET_NAME,
            name.as_ptr(),
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The forwarded signals that arrived since the last call, lowest first.
pub(crate) fn take_pending_signals() -> Vec<i32> {
    let bits = PENDING.swap(0, Ordering::SeqCst);
    (1..64).filter(|sig| bits & (1u64 << sig) != 0).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_status_decodes_exit_and_signal() {
        assert_eq!(WaitStatus::decode(0), WaitStatus::Exited(0));
        assert_eq!(WaitStatus::decode(7 << 8), WaitStatus::Exited(7));
        assert_eq!(WaitStatus::decode(9), WaitStatus::Signaled(9));
        assert_eq!(WaitStatus::decode(9 | 0x80), WaitStatus::Signaled(9));
        assert_eq!(
            WaitStatus::decode(0x7f | (19 << 8)),
            WaitStatus::Other(0x7f | (19 << 8))
        );
    }

    #[test]
    fn refuses_group_and_init_pids() {
        assert!(send_signal(0, 0).is_err());
        assert!(send_signal(1, 0).is_err());
        assert!(send_signal(u32::MAX, 0).is_err());
    }

    #[test]
    fn sigaction_layout_matches_the_c_library_on_x86_64() {
        assert_eq!(std::mem::offset_of!(SigAction, mask), 8);
        assert_eq!(std::mem::offset_of!(SigAction, flags), 136);
        if cfg!(target_arch = "x86_64") {
            assert_eq!(std::mem::offset_of!(SigAction, restorer), 144);
            assert_eq!(size_of::<SigAction>(), 152);
        }
    }

    #[test]
    fn statx_knows_the_same_as_stat() {
        assert_eq!(size_of::<Statx>(), 256);
        assert_eq!(std::mem::offset_of!(Statx, mode), 28);
        assert_eq!(std::mem::offset_of!(Statx, inode), 32);
        assert_eq!(std::mem::offset_of!(Statx, device), 136);
        let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let src = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        let known = |path: &str| stat_cached(Path::new(path)).expect(path);
        for path in [manifest, src, "/dev/null", "/proc/self/status"] {
            let meta = std::fs::metadata(path).expect(path);
            assert_eq!(known(path).is_file, meta.is_file(), "{path}");
        }
        let inode = std::fs::metadata(manifest).expect("own manifest").ino();
        assert_eq!(known(manifest).inode, inode);
        assert_eq!(known(manifest), known(&format!("{src}/../Cargo.toml")));
        assert_ne!(known(manifest).id, known(src).id);
        assert_ne!(known(manifest).id.0, known("/proc").id.0);
        assert!(stat_cached(Path::new("/nonexistent")).is_err());
        assert!(stat_cached(Path::new("a\0b")).is_err());
    }

    #[test]
    fn a_handler_installed_with_sigaction_stays_installed() {
        // SIGURG is ignored by default and nothing else here uses it, so
        // catching it disturbs no other test. Read the action back from the
        // kernel: the handler and the flags must be exactly what was asked.
        const SIGURG: c_int = 23;
        install(SIGURG, on_signal, SA_RESTART).unwrap();
        let mut old = SigAction {
            handler: 0,
            mask: [0; 16],
            flags: 0,
            restorer: 0,
        };
        // SAFETY: a null new action only reads the current one into `old`, a
        // live, writable `SigAction` of the C library's layout.
        let rc = unsafe { sigaction(SIGURG, std::ptr::null(), &raw mut old) };
        assert_eq!(rc, 0);
        assert_eq!(old.handler, on_signal as extern "C" fn(c_int) as usize);
        assert_eq!(old.flags & SA_RESTART, SA_RESTART);
        // Linux `rt_sigaction` only writes the first 64 signal bits (one u64
        // word on 64-bit targets); glibc copies the full 128-byte sigset_t
        // from its stack buffer, so later words can carry uninitialised bytes
        // (observed on aarch64 glibc).
        assert_eq!(old.mask.first().copied(), Some(0));
    }

    const F_GETFD: c_int = 1;
    const FD_CLOEXEC: c_int = 1;

    fn sleeper() -> std::process::Child {
        Command::new("sleep").arg("30").spawn().unwrap()
    }

    fn opened(pid: u32) -> PidFd {
        match pidfd_open(pid).unwrap() {
            PidFdOpen::Opened(fd) => fd,
            other => panic!("expected a pidfd for {pid}, got {other:?}"),
        }
    }

    /// The kernel has had `pidfd_open` since 5.3; skip, loudly, on older ones.
    fn pidfd_available() -> bool {
        match pidfd_open(std::process::id()).unwrap() {
            PidFdOpen::Opened(_) => true,
            PidFdOpen::Unsupported => {
                eprintln!("skipped: this kernel has no pidfd_open");
                false
            }
            PidFdOpen::Gone => panic!("this process is gone?"),
        }
    }

    #[test]
    fn a_pidfd_is_close_on_exec_and_closes_on_drop() {
        if !pidfd_available() {
            return;
        }
        let fd = opened(std::process::id());
        let raw = fd.0.as_raw_fd();
        // SAFETY: F_GETFD takes no argument and `raw` is open (owned by `fd`).
        assert_eq!(unsafe { fcntl(raw, F_GETFD) } & FD_CLOEXEC, FD_CLOEXEC);
        drop(fd);
        // SAFETY: as above; the descriptor is closed now, so the call must
        // fail with EBADF instead of reading some other descriptor.
        assert_eq!(unsafe { fcntl(raw, F_GETFD) }, -1);
    }

    #[test]
    fn a_pidfd_signals_its_process_and_reports_it_gone_after_the_reap() {
        if !pidfd_available() {
            return;
        }
        let mut child = sleeper();
        let fd = opened(child.id());
        assert!(pidfd_send_signal(&fd, 0).unwrap(), "signal 0 only probes");
        assert!(pidfd_send_signal(&fd, SIGTERM).unwrap());
        let status = child.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(SIGTERM)
        );
        // The process is reaped; the handle must say so, not signal whoever
        // holds that pid number now.
        assert!(!pidfd_send_signal(&fd, SIGTERM).unwrap());
        assert!(matches!(pidfd_open(child.id()).unwrap(), PidFdOpen::Gone));
    }

    #[test]
    fn pidfd_refuses_group_and_init_pids() {
        assert!(pidfd_open(0).is_err());
        assert!(pidfd_open(1).is_err());
        assert!(pidfd_open(u32::MAX).is_err());
    }

    #[test]
    fn reap_pid_collects_only_the_named_child() {
        let mut child = sleeper();
        assert!(matches!(reap_pid(child.id()).unwrap(), Reaped::NoneReady));
        assert!(reap_pid(0).is_err() && reap_pid(1).is_err());
        child.kill().unwrap();
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match reap_pid(child.id()).unwrap() {
                Reaped::Child(pid, status) => {
                    assert_eq!((pid, status), (child.id(), WaitStatus::Signaled(SIGKILL)));
                    break;
                }
                Reaped::NoneReady => {
                    assert!(std::time::Instant::now() < end, "never exited");
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Reaped::NoChildren => panic!("it is our child"),
            }
        }
        // Already collected above, so the std handle has nothing left to wait for.
        child.wait().ok();
    }

    #[test]
    fn subreaper_flag_reads_back() {
        set_child_subreaper().unwrap();
        assert!(child_subreaper_enabled().unwrap());
    }
}
