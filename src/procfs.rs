//! Reads the process table and forensic metadata from `/proc`: who is alive,
//! who is a zombie, whose descendant each process is, allowlisted test-runner
//! attribution, held resources, and timeout deadlock state.

use crate::report::{
    BlockedProc, DeadlockAutopsy, ResourceDetails, ResourceForensics, WaitEdge, proc_text,
};
use crate::sys;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::path::Path;

/// How much of `/proc/<pid>/cmdline` is read and kept.
const CMDLINE_MAX: usize = 512;
/// Maximum bytes read from `/proc/<pid>/environ` when scanning for allowlisted
/// test-runner keys. Non-allowlisted keys are discarded immediately.
const ENVIRON_MAX: u64 = 256 * 1024;
/// Maximum length kept for a single attributed test name.
const ATTRIBUTION_VALUE_MAX: usize = 256;
/// Maximum bytes read from `/proc/<pid>/status`, `/proc/<pid>/syscall`, or
/// `/proc/<pid>/wchan`.
const SMALL_PROC_MAX: u64 = 64 * 1024;
/// Maximum bytes read from `/proc/locks`, `/proc/<pid>/net/*`,
/// `/proc/<pid>/mountinfo`, or the `fdinfo` of one file with its locks.
const TABLE_PROC_MAX: u64 = 2 * 1024 * 1024;
/// Maximum open file descriptors inspected per process before marking
/// `inspection_complete = false`.
const MAX_FDS_PER_PROC: usize = 4096;
/// How many parents `is_below` follows before it gives up (a real chain is
/// far shorter; the bound only stops a pathological table from looping).
const ANCESTRY_MAX: usize = 4096;
/// Whitespace-separated fields of `/proc/<pid>/stat` between `ppid` (field 4)
/// and `num_threads` (field 20), exclusive.
const FIELDS_BETWEEN_PPID_AND_THREADS: usize = 15;
/// The one field between `num_threads` and `starttime` (field 22).
const FIELDS_BETWEEN_THREADS_AND_START: usize = 1;

/// Explicit allowlist of environment keys consulted for advisory test
/// attribution, in priority order. No other environment variable is ever
/// extracted or stored.
pub(crate) const ATTRIBUTION_ENV_KEYS: [&str; 5] = [
    "NEXTEST_TEST_NAME",
    "PYTEST_CURRENT_TEST",
    "GO_TEST_NAME",
    "CARGO_TEST_NAME",
    "JEST_CURRENT_TEST",
];

/// One line of the process table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proc {
    pub(crate) pid: u32,
    pub(crate) ppid: u32,
    /// The kernel's one-letter state of the main thread.
    pub(crate) state: char,
    /// Threads the process still has, its main thread included.
    pub(crate) threads: u32,
    /// The executable name, as the kernel truncates it (15 bytes).
    pub(crate) comm: String,
    /// When the process started, in clock ticks since boot (`starttime`,
    /// field 22). A pid that is reused starts later, so `(pid, starttime)`
    /// names one process for the life of the machine.
    pub(crate) starttime: u64,
}

impl Proc {
    /// The pair that names this process even if its pid is reused later.
    pub(crate) fn ident(&self) -> (u32, u64) {
        (self.pid, self.starttime)
    }

    /// True once the whole process has ended. The kernel also shows `Z` when
    /// only the main thread has, while other threads run on.
    pub(crate) fn is_zombie(&self) -> bool {
        self.state == 'X' || (self.state == 'Z' && self.threads <= 1)
    }

    /// The id to read this process's files under: its pid, or a running
    /// thread's id once the main thread has ended. The main thread's files
    /// are gone then, and `/proc/<tid>` holds the same ones.
    pub(crate) fn task_to_read(&self) -> u32 {
        if self.state != 'Z' || self.is_zombie() {
            return self.pid;
        }
        fs::read_dir(format!("/proc/{}/task", self.pid))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .find(|&tid| read_proc(tid).is_some_and(|t| !matches!(t.state, 'Z' | 'X')))
            .unwrap_or(self.pid)
    }
}

/// Parses `/proc/<pid>/stat`: `pid (comm) S ppid ... starttime ...`. The name
/// may hold spaces and parentheses, so the split is at the last `)`; no field
/// after it can hold one.
pub(crate) fn parse_stat(raw: impl AsRef<[u8]>) -> Option<Proc> {
    let bytes = raw.as_ref();
    let open = bytes.iter().position(|&c| c == b'(')?;
    let close = bytes.iter().rposition(|&c| c == b')')?;
    let id = str::from_utf8(bytes.get(..open)?)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let comm = proc_text(bytes.get(open.saturating_add(1)..close)?);
    let mut rest = str::from_utf8(bytes.get(close.saturating_add(1)..)?)
        .ok()?
        .split_whitespace();
    let state = rest.next()?.chars().next()?;
    let parent = rest.next()?.parse().ok()?;
    let threads = rest.nth(FIELDS_BETWEEN_PPID_AND_THREADS)?.parse().ok()?;
    let start = rest.nth(FIELDS_BETWEEN_THREADS_AND_START)?.parse().ok()?;
    Some(Proc {
        pid: id,
        ppid: parent,
        state,
        threads,
        comm,
        starttime: start,
    })
}

/// Reads one process again, now. `None` if it has gone or cannot be read.
pub(crate) fn read_proc(pid: u32) -> Option<Proc> {
    let text = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let found = parse_stat(text)?;
    (found.pid == pid).then_some(found)
}

/// True if `root` is a (grand)parent of `start`, read from `/proc` right now:
/// each parent is looked up again, so a table that changed since the
/// snapshot is judged as it is, not as it was.
pub(crate) fn is_below(start: &Proc, root: u32) -> bool {
    let mut parent = start.ppid;
    for _ in 0..ANCESTRY_MAX {
        if parent == root {
            return true;
        }
        if parent <= 1 {
            return false;
        }
        match read_proc(parent) {
            Some(up) => parent = up.ppid,
            None => return false,
        }
    }
    false
}

/// Whether `/proc` shows the PID namespace this process is in. In the table of
/// another one the same numbers are other processes, and the children of this
/// one are not where their numbers say.
pub(crate) fn is_own_table() -> io::Result<bool> {
    let shown = fs::read_link("/proc/self")?;
    Ok(shown.to_str().and_then(|s| s.parse().ok()) == Some(std::process::id()))
}

/// Every process the caller can see. A process that exits while the table is
/// being read is simply missing from it.
pub(crate) fn snapshot() -> io::Result<Vec<Proc>> {
    let mut all = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(text) = fs::read(entry.path().join("stat")) else {
            continue;
        };
        if let Some(proc_entry) = parse_stat(text) {
            all.push(proc_entry);
        }
    }
    Ok(all)
}

/// Every process below `root`, at any depth, in no particular order.
pub(crate) fn descendants(all: &[Proc], root: u32) -> Vec<Proc> {
    let mut children: BTreeMap<u32, Vec<&Proc>> = BTreeMap::new();
    for p in all {
        children.entry(p.ppid).or_default().push(p);
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::from([root]);
    let mut queue = vec![root];
    while let Some(parent) = queue.pop() {
        for child in children.get(&parent).map(Vec::as_slice).unwrap_or_default() {
            if seen.insert(child.pid) {
                queue.push(child.pid);
                out.push((*child).clone());
            }
        }
    }
    out
}

/// Bounded read of a `/proc` file into bytes.
fn read_bounded(path: impl AsRef<Path>, limit: u64) -> Option<Vec<u8>> {
    let file = fs::File::open(path).ok()?;
    let mut raw = Vec::new();
    file.take(limit).read_to_end(&mut raw).ok()?;
    Some(raw)
}

/// Read one extra byte to distinguish an exact fit from a partial snapshot.
fn inspected(path: impl AsRef<Path>, limit: u64, complete: &mut bool) -> Option<Vec<u8>> {
    let Some(mut raw) = read_bounded(path, limit.saturating_add(1)) else {
        *complete = false;
        return None;
    };
    if raw.len() as u64 > limit {
        *complete = false;
        raw.pop();
    }
    Some(raw)
}

/// The command line of `pid`, words joined by spaces.
pub(crate) fn cmdline(pid: u32, complete: &mut bool) -> String {
    let Some(raw) = inspected(format!("/proc/{pid}/cmdline"), CMDLINE_MAX as u64, complete) else {
        return String::new();
    };
    proc_text(raw.strip_suffix(&[0]).unwrap_or(&raw)).replace('\0', " ")
}

/// Retain only the highest-priority allowlisted value. An absent key is
/// normal. An unreadable or truncated sample means incomplete evidence.
pub(crate) fn read_attributed_test(pid: u32, complete: &mut bool) -> Option<String> {
    let raw = inspected(format!("/proc/{pid}/environ"), ENVIRON_MAX, complete)?;
    parse_attributed_test(&raw, complete)
}

fn parse_attributed_test(raw: &[u8], complete: &mut bool) -> Option<String> {
    let mut best: Option<(usize, &[u8])> = None;
    for entry in raw.split(|&b| b == 0) {
        let Some(eq) = entry.iter().position(|&b| b == b'=') else {
            continue;
        };
        let key = entry.get(..eq)?;
        let Some(priority) = ATTRIBUTION_ENV_KEYS
            .iter()
            .position(|k| k.as_bytes() == key)
        else {
            continue;
        };
        if best.is_some_and(|(p, _)| p <= priority) {
            continue;
        }
        let value = entry.get(eq.saturating_add(1)..)?;
        if value.trim_ascii().is_empty() {
            continue;
        }
        best = Some((priority, value));
        if priority == 0 {
            break;
        }
    }
    let (_, value) = best?;
    *complete &= value.len() <= ATTRIBUTION_VALUE_MAX;
    Some(proc_text(
        value.get(..ATTRIBUTION_VALUE_MAX).unwrap_or(value),
    ))
}

// ---- held resource forensics ----

/// Parses `VmRSS:` (in KiB) from `/proc/<pid>/status`.
pub(crate) fn parse_vm_rss_kib(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Parses `socket:[12345]` -> `Some(12345)`.
pub(crate) fn parse_socket_inode(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Parses `pipe:[12345]` -> `Some(12345)`.
pub(crate) fn parse_pipe_inode(target: &str) -> Option<u64> {
    target
        .strip_prefix("pipe:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Returns the pipe inode for an open file descriptor in this process.
pub(crate) fn pipe_inode_of_fd(raw_fd: i32) -> Option<u64> {
    let target = fs::read_link(format!("/proc/self/fd/{raw_fd}")).ok()?;
    parse_pipe_inode(&target.to_string_lossy())
}

fn is_gpu_device(target: &str) -> bool {
    target.starts_with("/dev/nvidia") || target.starts_with("/dev/dri/render")
}

fn is_stdio_stream(target: &str) -> bool {
    target != "/dev/null" && !target.starts_with("socket:[")
}

/// Snapshot of descriptors already open in the `subreap` supervisor at startup
/// so inherited caller FDs (sockets, GPU devices, deleted files, parent pipes)
/// are not falsely blamed on leaked descendants or timeout pipe graphs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InheritedFds {
    /// Canonical `readlink` targets of supervisor descriptors `>= 3`
    /// (excluding `anon_inode:*`).
    pub(crate) extra_targets: BTreeSet<String>,
    /// `(fd, target)` pairs for supervisor `anon_inode:*` descriptors `>= 3`.
    pub(crate) extra_anon_fds: BTreeSet<(u32, String)>,
    /// `(device, inode)` for supervisor filesystem descriptors `>= 3`.
    pub(crate) extra_dev_inos: BTreeSet<(u64, u64)>,
    /// Pipe inodes already open in the supervisor (across all fds).
    pub(crate) pipe_inodes: BTreeSet<u64>,
}

impl InheritedFds {
    /// Snapshots `/proc/self/fd` before creating tiny pipes or spawning the
    /// supervised command.
    pub(crate) fn snapshot_self() -> Self {
        let mut out = Self::default();
        let me = std::process::id();
        let self_fd_dir = format!("/proc/{me}/fd");
        let Ok(entries) = fs::read_dir("/proc/self/fd") else {
            return out;
        };
        for entry in entries.flatten() {
            let Some(fd_num) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(link) = fs::read_link(entry.path()) else {
                continue;
            };
            let target = link.to_string_lossy().into_owned();
            // Skip our own `read_dir("/proc/self/fd")` handle.
            if target == self_fd_dir || target == "/proc/self/fd" {
                continue;
            }
            if let Some(ino) = parse_pipe_inode(&target) {
                out.pipe_inodes.insert(ino);
            }
            if fd_num >= 3 {
                if target.starts_with("anon_inode:") {
                    out.extra_anon_fds.insert((fd_num, target));
                } else {
                    if target.starts_with('/')
                        && let Ok(file) = sys::stat_cached(&entry.path())
                    {
                        out.extra_dev_inos.insert(file.id);
                    }
                    out.extra_targets.insert(target);
                }
            }
        }
        out
    }

    /// True if `fd_num >= 3` matches a descriptor that was already open in the
    /// supervisor at startup.
    pub(crate) fn is_inherited_extra(
        &self,
        fd_num: Option<u32>,
        fd_path: &Path,
        target: &str,
    ) -> bool {
        let Some(fd) = fd_num else {
            return false;
        };
        if fd < 3 {
            return false;
        }
        if target.starts_with("anon_inode:") {
            return self.extra_anon_fds.contains(&(fd, target.to_owned()));
        }
        if self.extra_targets.contains(target) {
            return true;
        }
        if target.starts_with('/')
            && !self.extra_dev_inos.is_empty()
            && let Ok(file) = sys::stat_cached(fd_path)
        {
            return self.extra_dev_inos.contains(&file.id);
        }
        false
    }
}

/// Inspects held resources for a live survivor before signalling/killing.
///
/// Re-checks `(pid, starttime)` at the end so stale data from a reused pid is
/// never reported. Raw filesystem paths are only collected when
/// `include_details` is true (`--show-resources`). When `inherited` is `Some`,
/// descriptors `>= 3` already open in the supervisor at startup are subtracted
/// from leak counts and tallied in `inherited_fds`.
pub(crate) fn inspect_resources(
    p: &Proc,
    include_details: bool,
    inherited: Option<&InheritedFds>,
) -> ResourceForensics {
    let task = p.task_to_read();
    let mut out = ResourceForensics {
        inspection_complete: true,
        ..ResourceForensics::default()
    };
    let mut details = include_details.then(ResourceDetails::default);

    if let Some(raw_status) = inspected(
        format!("/proc/{task}/status"),
        SMALL_PROC_MAX,
        &mut out.inspection_complete,
    ) {
        out.rss_kib = parse_vm_rss_kib(&String::from_utf8_lossy(&raw_status));
    }

    let mut socket_inodes = BTreeSet::new();
    let mut locks: BTreeMap<FileLock, String> = BTreeMap::new();
    let mut has_open_stdio = false;
    let mut has_dev_null_stdio = false;
    let mut fd_dir_ok = false;
    let mut scanned = 0usize;

    if let Ok(entries) = fs::read_dir(format!("/proc/{task}/fd")) {
        fd_dir_ok = true;
        for entry in entries {
            if scanned >= MAX_FDS_PER_PROC {
                out.inspection_complete = false;
                break;
            }
            scanned = scanned.saturating_add(1);
            let Ok(entry) = entry else {
                out.inspection_complete = false;
                continue;
            };
            let fd_name = entry.file_name();
            let fd_num = fd_name.to_str().and_then(|s| s.parse::<u32>().ok());
            let Ok(link) = fs::read_link(entry.path()) else {
                out.inspection_complete = false;
                continue;
            };
            let target = link.to_string_lossy().into_owned();
            if matches!(fd_num, Some(0..=2)) {
                if target == "/dev/null" {
                    has_dev_null_stdio = true;
                    continue;
                }
                if is_stdio_stream(&target) {
                    has_open_stdio = true;
                }
            }
            let was_open =
                inherited.is_some_and(|inh| inh.is_inherited_extra(fd_num, &entry.path(), &target));
            if target.starts_with('/') {
                let fd = fd_name.to_string_lossy();
                for lock in locks_through(p, &fd, was_open, &mut out.inspection_complete) {
                    locks.insert(lock, target.clone());
                }
            }
            if was_open {
                out.inherited_fds = out.inherited_fds.saturating_add(1);
                continue;
            }
            out.open_fds = out.open_fds.saturating_add(1);
            classify_fd(
                &entry.path(),
                &target,
                &mut out,
                details.as_mut(),
                &mut socket_inodes,
            );
        }
    } else {
        out.inspection_complete = false;
    }
    out.stdio_closed = fd_dir_ok && !has_open_stdio && !has_dev_null_stdio;
    out.stdio_dev_null = fd_dir_ok && !has_open_stdio && has_dev_null_stdio;

    if !socket_inodes.is_empty() {
        out.listening_ports = listening_ports(task, &socket_inodes, &mut out.inspection_complete);
    }

    record_locks(&locks, &mut out, details.as_mut());

    if let Some(d) = details.as_mut() {
        for items in [
            &mut d.regular_files,
            &mut d.deleted_files,
            &mut d.gpu_devices,
            &mut d.locks,
        ] {
            items.sort();
            items.dedup();
        }
    }
    out.details = details;

    // Verify the pid still belongs to the exact same process.
    if read_proc(p.pid).is_none_or(|now| now.starttime != p.starttime) {
        return ResourceForensics {
            inspection_complete: false,
            ..ResourceForensics::default()
        };
    }
    out
}

fn record_locks(
    locks: &BTreeMap<FileLock, String>,
    out: &mut ResourceForensics,
    details: Option<&mut ResourceDetails>,
) {
    out.open_locks = locks.len();
    out.flock_locks = locks.keys().filter(|lock| lock.kind == "FLOCK").count();
    out.inspection_complete &= fdinfo_names_locks();
    if let Some(d) = details {
        d.locks = locks
            .iter()
            .map(|(lock, path)| format!("{} {} {path}", lock.kind, lock.access))
            .collect();
    }
}

fn listening_ports(pid: u32, socket_inodes: &BTreeSet<u64>, complete: &mut bool) -> Vec<String> {
    let mut ports = BTreeSet::new();
    for (table, ipv6, tcp) in [
        ("tcp", false, true),
        ("tcp6", true, true),
        ("udp", false, false),
        ("udp6", true, false),
    ] {
        let path = format!("/proc/{pid}/net/{table}");
        if let Some(raw) = inspected(path, TABLE_PROC_MAX, complete) {
            ports.extend(parse_proc_net_listening(
                &String::from_utf8_lossy(&raw),
                ipv6,
                tcp,
                socket_inodes,
            ));
        }
    }
    ports.into_iter().collect()
}

fn classify_fd(
    fd_path: &Path,
    target: &str,
    out: &mut ResourceForensics,
    details: Option<&mut ResourceDetails>,
    socket_inodes: &mut BTreeSet<u64>,
) {
    if let Some(ino) = parse_socket_inode(target) {
        out.open_sockets = out.open_sockets.saturating_add(1);
        socket_inodes.insert(ino);
        return;
    }
    if target.starts_with("pipe:[") || target.starts_with("anon_inode:") {
        return;
    }
    if is_gpu_device(target) {
        out.gpu_devices = out.gpu_devices.saturating_add(1);
        if let Some(d) = details {
            d.gpu_devices.push(target.to_owned());
        }
        return;
    }
    if target.ends_with(" (deleted)") && target.starts_with('/') {
        out.deleted_files = out.deleted_files.saturating_add(1);
        if let Some(d) = details {
            d.deleted_files.push(target.to_owned());
        }
        return;
    }
    if target.starts_with('/') && sys::stat_cached(fd_path).is_ok_and(|file| file.is_file) {
        out.regular_files = out.regular_files.saturating_add(1);
        if let Some(d) = details {
            d.regular_files.push(target.to_owned());
        }
    }
}

/// Parses listening TCP (`st == 0A`) or bound unconnected UDP (`st == 07`,
/// local port != 0, remote port == 0) sockets whose inodes are in `inodes`.
pub(crate) fn parse_proc_net_listening(
    text: &str,
    ipv6: bool,
    tcp: bool,
    inodes: &BTreeSet<u64>,
) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let (Some(&local), Some(&rem), Some(&state), Some(&ino_str)) =
            (cols.get(1), cols.get(2), cols.get(3), cols.get(9))
        else {
            continue;
        };
        let Ok(inode) = ino_str.parse::<u64>() else {
            continue;
        };
        if !inodes.contains(&inode) {
            continue;
        }
        let Some((ip_hex, port_hex)) = local.split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let listening = if tcp {
            state.eq_ignore_ascii_case("0A")
        } else {
            let rem_port = rem
                .split_once(':')
                .and_then(|(_, p)| u16::from_str_radix(p, 16).ok());
            state.eq_ignore_ascii_case("07") && port != 0 && rem_port == Some(0)
        };
        if !listening {
            continue;
        }
        let addr = if ipv6 {
            decode_proc_ipv6(ip_hex).map(|ip| format!("[{ip}]:{port}"))
        } else {
            decode_proc_ipv4(ip_hex).map(|ip| format!("{ip}:{port}"))
        };
        if let Some(endpoint) = addr {
            if tcp {
                out.push(endpoint);
            } else {
                out.push(format!("udp:{endpoint}"));
            }
        }
    }
    out
}

fn decode_proc_ipv4(hex: &str) -> Option<Ipv4Addr> {
    if hex.len() != 8 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(val.to_ne_bytes()))
}

fn decode_proc_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..4usize {
        let start = i.saturating_mul(8);
        let end = start.saturating_add(8);
        let word = u32::from_str_radix(hex.get(start..end)?, 16).ok()?;
        let bytes = word.to_ne_bytes();
        let dst_start = i.saturating_mul(4);
        if let Some(slot) = octets.get_mut(dst_start..dst_start.saturating_add(4)) {
            slot.copy_from_slice(&bytes);
        }
    }
    Some(Ipv6Addr::from(octets))
}

/// A file as the lock tables name it: the two device numbers of its file system
/// and its inode. `stat` gives other device numbers on btrfs, and on the
/// layered file system of a container.
pub(crate) type FileId = (u64, u64, u64);

/// A file lock, held or asked for, as `/proc/locks` and the `lock:` lines of
/// `/proc/<pid>/fdinfo/<fd>` describe it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FileLock {
    /// `FLOCK`, `POSIX`, `OFDLCK`, `LEASE` and so on.
    pub(crate) kind: String,
    /// `READ` or `WRITE`.
    pub(crate) access: String,
    /// The process that asked for it. A lock lives as long as the open file it
    /// was taken through, so that process may have ended or let go of the file.
    pub(crate) taker: Option<u32>,
    pub(crate) file: FileId,
    /// First and last byte.
    pub(crate) range: (u64, u64),
}

impl FileLock {
    /// Reads the words behind the number of a line.
    fn parse<'a>(mut words: impl Iterator<Item = &'a str>) -> Option<Self> {
        let kind = words.next()?.to_owned();
        let _mode = words.next()?;
        let access = words.next()?.to_owned();
        // 0 stands for a process this PID namespace cannot see, -1 for none.
        let taker = words.next()?.parse().ok().filter(|pid| *pid != 0);
        let mut file = words.next()?.split(':');
        let major = u64::from_str_radix(file.next()?, 16).ok()?;
        let minor = u64::from_str_radix(file.next()?, 16).ok()?;
        let inode = file.next()?.parse().ok()?;
        let first = words.next()?.parse().ok()?;
        let last = match words.next()? {
            "EOF" => u64::MAX,
            byte => byte.parse().ok()?,
        };
        Some(Self {
            kind,
            access,
            taker,
            file: (major, minor, inode),
            range: (first, last),
        })
    }

    /// True when this lock, once held, keeps the request `asked` waiting.
    /// `flock(2)` and `fcntl(2)` locks do not see each other.
    fn blocks(&self, asked: &Self) -> bool {
        let same_family = match self.kind.as_str() {
            "FLOCK" => asked.kind == "FLOCK",
            "POSIX" | "OFDLCK" => matches!(asked.kind.as_str(), "POSIX" | "OFDLCK"),
            _ => false,
        };
        same_family
            && self.file == asked.file
            && (self.access == "WRITE" || asked.access == "WRITE")
            && self.range.0 <= asked.range.1
            && asked.range.0 <= self.range.1
    }
}

/// The locks held through one open file, from its `fdinfo`.
fn parse_fd_locks(fdinfo: &str) -> Vec<FileLock> {
    fdinfo
        .lines()
        .filter_map(|line| FileLock::parse(line.strip_prefix("lock:")?.split_whitespace().skip(1)))
        .collect()
}

/// Whether this kernel names locks in `fdinfo`, as Linux does since 4.1. A lock
/// of our own on a file under `/proc`, which nobody else can wait for, tells.
fn fdinfo_names_locks() -> bool {
    let Ok(own) = fs::File::open("/proc/self/status") else {
        return false;
    };
    own.try_lock_shared().is_ok()
        && read_bounded(
            format!("/proc/self/fdinfo/{}", own.as_raw_fd()),
            TABLE_PROC_MAX,
        )
        .is_some_and(|raw| !parse_fd_locks(&String::from_utf8_lossy(&raw)).is_empty())
}

/// One line of `/proc/locks`: a lock that is held, or a request (`->`) that
/// waits for one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TableLock {
    pub(crate) waiting: bool,
    pub(crate) lock: FileLock,
}

/// Parses every held and waiting entry in `/proc/locks`.
pub(crate) fn parse_lock_table(text: &str) -> Vec<TableLock> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace().skip(1).peekable();
            let waiting = words.next_if_eq(&"->").is_some();
            let lock = FileLock::parse(words)?;
            Some(TableLock { waiting, lock })
        })
        .collect()
}

/// The device numbers of the mount `id`, from `/proc/<pid>/mountinfo`.
fn mount_device(mountinfo: &str, id: u64) -> Option<(u64, u64)> {
    mountinfo.lines().find_map(|line| {
        let mut words = line.split(' ');
        if words.next()?.parse() != Ok(id) {
            return None;
        }
        let (major, minor) = words.nth(1)?.split_once(':')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    })
}

/// The file behind one descriptor, as the lock tables name it.
fn file_of_fd(task: u32, fd: u32) -> Option<FileId> {
    let raw = read_bounded(format!("/proc/{task}/fdinfo/{fd}"), TABLE_PROC_MAX)?;
    let info = String::from_utf8_lossy(&raw);
    let field = |name: &str| {
        info.lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse::<u64>().ok())
    };
    let mounts = read_bounded(format!("/proc/{task}/mountinfo"), TABLE_PROC_MAX)?;
    let (major, minor) = mount_device(&String::from_utf8_lossy(&mounts), field("mnt_id:")?)?;
    // Linux before 5.14 leaves the inode out.
    let inode = field("ino:").or_else(|| {
        let path = format!("/proc/{task}/fd/{fd}");
        Some(sys::stat_cached(Path::new(&path)).ok()?.inode)
    })?;
    Some((major, minor, inode))
}

/// The locks on the files this process has open, which its caller passed down.
fn passed_down_locks() -> BTreeSet<FileLock> {
    fs::read_dir("/proc/self/fdinfo")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| read_bounded(entry.path(), TABLE_PROC_MAX))
        .flat_map(|raw| parse_fd_locks(&String::from_utf8_lossy(&raw)))
        .collect()
}

/// The locks a process holds through its descriptor `fd`. A file that the
/// caller passed down can carry a lock of the caller, which stays when this
/// process ends, so such a lock counts only if the process took it itself.
/// Subreap has the same open file then, and sees the lock too. It does not see
/// one that was taken through another open of the same path.
fn locks_through(p: &Proc, fd: &str, passed_down: bool, complete: &mut bool) -> Vec<FileLock> {
    let path = format!("/proc/{}/fdinfo/{fd}", p.task_to_read());
    let Some(raw) = inspected(path, TABLE_PROC_MAX, complete) else {
        return Vec::new();
    };
    let mut locks = parse_fd_locks(&String::from_utf8_lossy(&raw));
    if passed_down && !locks.is_empty() {
        let theirs = passed_down_locks();
        locks.retain(|lock| lock.taker == Some(p.pid) || !theirs.contains(lock));
    }
    locks
}

/// The locks a process holds through the files it has open.
fn held_locks(p: &Proc, inherited: &InheritedFds) -> BTreeSet<FileLock> {
    let mut held = BTreeSet::new();
    let Ok(entries) = fs::read_dir(format!("/proc/{}/fd", p.task_to_read())) else {
        return held;
    };
    for entry in entries.flatten().take(MAX_FDS_PER_PROC) {
        let Ok(link) = fs::read_link(entry.path()) else {
            continue;
        };
        let target = link.to_string_lossy();
        if target.starts_with('/') {
            let name = entry.file_name();
            let fd = name.to_string_lossy();
            let passed_down = inherited.is_inherited_extra(fd.parse().ok(), &entry.path(), &target);
            held.extend(locks_through(p, &fd, passed_down, &mut true));
        }
    }
    held
}

// ---- deadlock autopsy ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PipeEnd {
    Read,
    Write,
    ReadWrite,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyscallInfo {
    pub(crate) name: String,
    pub(crate) fd: Option<u32>,
    pub(crate) out_fd: Option<u32>,
    pub(crate) wait_target_pid: Option<i32>,
}

/// Parses `/proc/<pid>/syscall` for x86-64 and aarch64 Linux.
pub(crate) fn parse_syscall(text: &str) -> Option<SyscallInfo> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "running" {
        return None;
    }
    let cols: Vec<&str> = trimmed.split_whitespace().collect();
    let nr: i64 = cols.first()?.parse().ok()?;
    if nr < 0 {
        return None;
    }
    let arg0 = cols.get(1).and_then(|s| parse_hex_u64(s));
    let arg1 = cols.get(2).and_then(|s| parse_hex_u64(s));
    let arg2 = cols.get(3).and_then(|s| parse_hex_u64(s));
    Some(decode_syscall(nr, arg0, arg1, arg2))
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let hex = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(hex, 16).ok()
}

fn arg_as_fd(arg: Option<u64>) -> Option<u32> {
    u32::try_from(arg?).ok()
}

fn arg_as_signed_pid(arg: Option<u64>) -> Option<i32> {
    let raw = arg?;
    let signed = i64::from_ne_bytes(raw.to_ne_bytes());
    i32::try_from(signed).ok()
}

fn fd_syscall(name: &str, fd: Option<u32>) -> SyscallInfo {
    SyscallInfo {
        name: name.to_owned(),
        fd,
        out_fd: None,
        wait_target_pid: None,
    }
}

fn decode_syscall(nr: i64, arg0: Option<u64>, arg1: Option<u64>, arg2: Option<u64>) -> SyscallInfo {
    if cfg!(target_arch = "aarch64") {
        decode_syscall_aarch64(nr, arg0, arg1, arg2)
    } else {
        decode_syscall_x86_64(nr, arg0, arg1, arg2)
    }
}

fn decode_syscall_x86_64(
    nr: i64,
    arg0: Option<u64>,
    arg1: Option<u64>,
    arg2: Option<u64>,
) -> SyscallInfo {
    match nr {
        0 => fd_syscall("read", arg_as_fd(arg0)),
        1 => fd_syscall("write", arg_as_fd(arg0)),
        2 => simple_syscall("open"),
        7 => simple_syscall("poll"),
        19 => fd_syscall("readv", arg_as_fd(arg0)),
        20 => fd_syscall("writev", arg_as_fd(arg0)),
        23 => simple_syscall("select"),
        35 => simple_syscall("nanosleep"),
        40 => SyscallInfo {
            name: String::from("sendfile"),
            fd: arg_as_fd(arg1),
            out_fd: arg_as_fd(arg0),
            wait_target_pid: None,
        },
        42 => fd_syscall("connect", arg_as_fd(arg0)),
        43 => fd_syscall("accept", arg_as_fd(arg0)),
        45 => fd_syscall("recvfrom", arg_as_fd(arg0)),
        61 => SyscallInfo {
            name: String::from("wait4"),
            fd: None,
            out_fd: None,
            wait_target_pid: arg_as_signed_pid(arg0),
        },
        72 => fd_syscall("fcntl", arg_as_fd(arg0)),
        73 => fd_syscall("flock", arg_as_fd(arg0)),
        202 => simple_syscall("futex"),
        230 => simple_syscall("clock_nanosleep"),
        232 => simple_syscall("epoll_wait"),
        247 => SyscallInfo {
            name: String::from("waitid"),
            fd: None,
            out_fd: None,
            // P_PID == 1 -> arg1 is the target pid; otherwise any child (-1).
            wait_target_pid: if arg0 == Some(1) {
                arg_as_signed_pid(arg1)
            } else {
                Some(-1)
            },
        },
        257 => simple_syscall("openat"),
        270 => simple_syscall("pselect6"),
        271 => simple_syscall("ppoll"),
        275 => SyscallInfo {
            name: String::from("splice"),
            fd: arg_as_fd(arg0),
            out_fd: arg_as_fd(arg2),
            wait_target_pid: None,
        },
        276 => SyscallInfo {
            name: String::from("tee"),
            fd: arg_as_fd(arg0),
            out_fd: arg_as_fd(arg1),
            wait_target_pid: None,
        },
        278 => SyscallInfo {
            name: String::from("vmsplice"),
            fd: arg_as_fd(arg0),
            out_fd: arg_as_fd(arg0),
            wait_target_pid: None,
        },
        281 => simple_syscall("epoll_pwait"),
        288 => fd_syscall("accept4", arg_as_fd(arg0)),
        326 => SyscallInfo {
            name: String::from("copy_file_range"),
            fd: arg_as_fd(arg0),
            out_fd: arg_as_fd(arg2),
            wait_target_pid: None,
        },
        426 => fd_syscall("io_uring_enter", arg_as_fd(arg0)),
        441 => simple_syscall("epoll_pwait2"),
        other => simple_syscall(&format!("syscall_{other}")),
    }
}

fn decode_syscall_aarch64(
    nr: i64,
    arg0: Option<u64>,
    arg1: Option<u64>,
    arg2: Option<u64>,
) -> SyscallInfo {
    match nr {
        22 => simple_syscall("epoll_pwait"),
        25 => fd_syscall("fcntl", arg_as_fd(arg0)),
        32 => fd_syscall("flock", arg_as_fd(arg0)),
        56 => simple_syscall("openat"),
        63 => fd_syscall("read", arg_as_fd(arg0)),
        64 => fd_syscall("write", arg_as_fd(arg0)),
        65 => fd_syscall("readv", arg_as_fd(arg0)),
        66 => fd_syscall("writev", arg_as_fd(arg0)),
        71 => SyscallInfo {
            name: String::from("sendfile"),
            fd: arg_as_fd(arg1),
            out_fd: arg_as_fd(arg0),
            wait_target_pid: None,
        },
        72 => simple_syscall("pselect6"),
        73 => simple_syscall("ppoll"),
        75 => SyscallInfo {
            name: String::from("vmsplice"),
            fd: arg_as_fd(arg0),
            out_fd: arg_as_fd(arg0),
            wait_target_pid: None,
        },
        76 => SyscallInfo {
            name: String::from("splice"),
            fd: arg_as_fd(arg0),
            out_fd: arg_as_fd(arg2),
            wait_target_pid: None,
        },
        77 => SyscallInfo {
            name: String::from("tee"),
            fd: arg_as_fd(arg0),
            out_fd: arg_as_fd(arg1),
            wait_target_pid: None,
        },
        95 => SyscallInfo {
            name: String::from("waitid"),
            fd: None,
            out_fd: None,
            wait_target_pid: if arg0 == Some(1) {
                arg_as_signed_pid(arg1)
            } else {
                Some(-1)
            },
        },
        98 => simple_syscall("futex"),
        101 => simple_syscall("nanosleep"),
        115 => simple_syscall("clock_nanosleep"),
        202 => fd_syscall("accept", arg_as_fd(arg0)),
        203 => fd_syscall("connect", arg_as_fd(arg0)),
        207 => fd_syscall("recvfrom", arg_as_fd(arg0)),
        242 => fd_syscall("accept4", arg_as_fd(arg0)),
        260 => SyscallInfo {
            name: String::from("wait4"),
            fd: None,
            out_fd: None,
            wait_target_pid: arg_as_signed_pid(arg0),
        },
        285 => SyscallInfo {
            name: String::from("copy_file_range"),
            fd: arg_as_fd(arg0),
            out_fd: arg_as_fd(arg2),
            wait_target_pid: None,
        },
        426 => fd_syscall("io_uring_enter", arg_as_fd(arg0)),
        441 => simple_syscall("epoll_pwait2"),
        other => simple_syscall(&format!("syscall_{other}")),
    }
}

fn simple_syscall(name: &str) -> SyscallInfo {
    SyscallInfo {
        name: name.to_owned(),
        fd: None,
        out_fd: None,
        wait_target_pid: None,
    }
}

/// Parses `flags:` (octal) from `/proc/<pid>/fdinfo/<fd>` into read/write end.
fn parse_fdinfo_pipe_end(text: &str) -> PipeEnd {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("flags:")
            && let Ok(flags) = u32::from_str_radix(rest.trim(), 8)
        {
            return match flags & 0o3 {
                0 => PipeEnd::Read,
                1 => PipeEnd::Write,
                _ => PipeEnd::ReadWrite,
            };
        }
    }
    PipeEnd::ReadWrite
}

fn read_pipe_fds(pid: u32) -> BTreeMap<u32, (u64, PipeEnd)> {
    let mut pipes = BTreeMap::new();
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return pipes;
    };
    let mut scanned = 0usize;
    for entry in entries.flatten() {
        if scanned >= MAX_FDS_PER_PROC {
            break;
        }
        scanned = scanned.saturating_add(1);
        let Some(fd_num) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(link) = fs::read_link(entry.path()) else {
            continue;
        };
        let Some(inode) = parse_pipe_inode(&link.to_string_lossy()) else {
            continue;
        };
        let end = read_bounded(format!("/proc/{pid}/fdinfo/{fd_num}"), SMALL_PROC_MAX)
            .map_or(PipeEnd::ReadWrite, |raw| {
                parse_fdinfo_pipe_end(&String::from_utf8_lossy(&raw))
            });
        pipes.insert(fd_num, (inode, end));
    }
    pipes
}

/// Snapshots `/proc/<pid>/syscall`, `/proc/<pid>/wchan`, `/proc/<pid>/stat`,
/// and pipe fds for one live descendant right before timeout cleanup.
///
/// Pipe inodes already open in the supervisor at startup (`inherited`) are
/// excluded from `pipe_read_inodes` and `pipe_write_inodes` so inherited
/// parent pipes never pollute deadlock peer edges.
pub(crate) fn snapshot_blocked_proc(p: &Proc, inherited: &InheritedFds) -> BlockedProc {
    let task = p.task_to_read();
    let syscall = read_bounded(format!("/proc/{task}/syscall"), SMALL_PROC_MAX)
        .and_then(|raw| parse_syscall(&String::from_utf8_lossy(&raw)));
    let wchan = read_bounded(format!("/proc/{task}/wchan"), SMALL_PROC_MAX)
        .map_or_else(String::new, |raw| {
            String::from_utf8_lossy(&raw).trim().to_owned()
        });
    let all_pipe_fds = read_pipe_fds(task);
    let own_pipe_fds: BTreeMap<u32, (u64, PipeEnd)> = all_pipe_fds
        .iter()
        .filter(|(_, (ino, _))| !inherited.pipe_inodes.contains(ino))
        .map(|(&fd, &val)| (fd, val))
        .collect();

    let mut read_set = BTreeSet::new();
    let mut write_set = BTreeSet::new();
    for &(inode, end) in own_pipe_fds.values() {
        match end {
            PipeEnd::Read => {
                read_set.insert(inode);
            }
            PipeEnd::Write => {
                write_set.insert(inode);
            }
            PipeEnd::ReadWrite => {
                read_set.insert(inode);
                write_set.insert(inode);
            }
        }
    }

    let blocked_pipe_inode = resolve_blocked_pipe(syscall.as_ref(), &wchan, &own_pipe_fds)
        .or_else(|| resolve_blocked_pipe_explicit(syscall.as_ref(), &wchan, &all_pipe_fds));
    let syscall_fd = syscall.as_ref().and_then(|s| {
        if is_transfer_pipe_syscall(&s.name) {
            if wchan_is_pipe_write(&wchan) {
                s.out_fd.or(s.fd)
            } else if wchan_is_pipe_read(&wchan) {
                s.fd.or(s.out_fd)
            } else {
                s.out_fd
                    .filter(|fd| {
                        all_pipe_fds.get(fd).is_some_and(|&(_, end)| {
                            matches!(end, PipeEnd::Write | PipeEnd::ReadWrite)
                        })
                    })
                    .or(s.fd)
            }
        } else {
            s.fd
        }
    });
    BlockedProc {
        starttime: p.starttime,
        pid: p.pid,
        ppid: p.ppid,
        comm: p.comm.clone(),
        state: if task == p.pid {
            p.state
        } else {
            read_proc(task).map_or(p.state, |thread| thread.state)
        },
        syscall: syscall.as_ref().map(|s| s.name.clone()),
        syscall_fd,
        wait_target_pid: syscall.as_ref().and_then(|s| s.wait_target_pid),
        blocked_pipe_inode,
        wchan,
        pipe_read_inodes: read_set.into_iter().collect(),
        pipe_write_inodes: write_set.into_iter().collect(),
    }
}

fn is_transfer_pipe_syscall(name: &str) -> bool {
    matches!(
        name,
        "splice" | "sendfile" | "copy_file_range" | "vmsplice" | "tee"
    )
}

fn wchan_is_pipe_write(wchan: &str) -> bool {
    wchan.contains("pipe_write") || wchan.contains("pipe_wait_writable")
}

fn wchan_is_pipe_read(wchan: &str) -> bool {
    wchan.contains("pipe_read") || wchan.contains("pipe_wait_readable")
}

fn resolve_blocked_pipe_explicit(
    syscall: Option<&SyscallInfo>,
    wchan: &str,
    pipe_fds: &BTreeMap<u32, (u64, PipeEnd)>,
) -> Option<u64> {
    let sc = syscall?;
    if matches!(sc.name.as_str(), "write" | "writev" | "read" | "readv")
        && let Some(fd) = sc.fd
        && let Some(&(inode, _)) = pipe_fds.get(&fd)
    {
        return Some(inode);
    }
    if is_transfer_pipe_syscall(&sc.name) {
        if wchan_is_pipe_write(wchan)
            && let Some(fd) = sc.out_fd
            && let Some(&(inode, _)) = pipe_fds.get(&fd)
        {
            return Some(inode);
        }
        if wchan_is_pipe_read(wchan)
            && let Some(fd) = sc.fd
            && let Some(&(inode, _)) = pipe_fds.get(&fd)
        {
            return Some(inode);
        }
        if let Some(fd) = sc.out_fd
            && let Some(&(inode, end)) = pipe_fds.get(&fd)
            && matches!(end, PipeEnd::Write | PipeEnd::ReadWrite)
        {
            return Some(inode);
        }
        if let Some(fd) = sc.fd
            && let Some(&(inode, end)) = pipe_fds.get(&fd)
            && matches!(end, PipeEnd::Read | PipeEnd::ReadWrite)
        {
            return Some(inode);
        }
    }
    None
}

fn resolve_blocked_pipe(
    syscall: Option<&SyscallInfo>,
    wchan: &str,
    pipe_fds: &BTreeMap<u32, (u64, PipeEnd)>,
) -> Option<u64> {
    if let Some(ino) = resolve_blocked_pipe_explicit(syscall, wchan, pipe_fds) {
        return Some(ino);
    }
    if wchan_is_pipe_write(wchan) {
        let mut writes = pipe_fds
            .values()
            .filter(|&&(_, end)| matches!(end, PipeEnd::Write | PipeEnd::ReadWrite))
            .map(|&(ino, _)| ino);
        return writes.next();
    }
    if wchan_is_pipe_read(wchan) {
        let mut reads = pipe_fds
            .values()
            .filter(|&&(_, end)| matches!(end, PipeEnd::Read | PipeEnd::ReadWrite))
            .map(|&(ino, _)| ino);
        return reads.next();
    }
    None
}

fn is_write_blocked(p: &BlockedProc) -> bool {
    p.blocked_pipe_inode.is_some()
        && (matches!(p.syscall.as_deref(), Some("write" | "writev"))
            || wchan_is_pipe_write(&p.wchan)
            || (p.syscall.as_deref().is_some_and(is_transfer_pipe_syscall)
                && !wchan_is_pipe_read(&p.wchan)
                && p.blocked_pipe_inode
                    .is_some_and(|ino| p.pipe_write_inodes.contains(&ino))))
}

fn is_read_blocked(p: &BlockedProc) -> bool {
    p.blocked_pipe_inode.is_some()
        && (matches!(p.syscall.as_deref(), Some("read" | "readv"))
            || wchan_is_pipe_read(&p.wchan)
            || (p.syscall.as_deref().is_some_and(is_transfer_pipe_syscall)
                && !wchan_is_pipe_write(&p.wchan)
                && p.blocked_pipe_inode.is_some_and(|ino| {
                    !p.pipe_write_inodes.contains(&ino) && p.pipe_read_inodes.contains(&ino)
                })))
}

fn is_wait_blocked(p: &BlockedProc) -> bool {
    matches!(p.syscall.as_deref(), Some("wait4" | "waitid")) || p.wchan.contains("do_wait")
}

/// True if `p` is blocked waiting on an `flock(2)` or `fcntl(2)` file lock.
///
/// The kernel function it sleeps in has several names (`locks_lock_inode_wait`,
/// `fcntl_setlk`, others for network file systems). A process that sleeps in
/// `fcntl` waits for a lock, unless it resizes a pipe.
pub(crate) fn is_lock_blocked(p: &BlockedProc) -> bool {
    let sleeps = !p.wchan.is_empty() && p.wchan != "0";
    match p.syscall.as_deref() {
        Some("flock") => sleeps,
        Some("fcntl") => sleeps && !p.wchan.contains("pipe"),
        _ => [
            "locks_lock_inode_wait",
            "posix_lock_inode_wait",
            "flock_lock_inode_wait",
            "locks_lock_file_wait",
            "fcntl_setlk",
        ]
        .iter()
        .any(|name| p.wchan.contains(name)),
    }
}

fn is_fifo_open_blocked(p: &BlockedProc) -> bool {
    matches!(p.syscall.as_deref(), Some("openat" | "open")) && p.wchan.contains("wait_for_partner")
}

/// What the kernel knows about file locks, for [`analyze_deadlock_with_locks`].
#[derive(Clone, Debug, Default)]
pub(crate) struct LockContext {
    /// `/proc/locks`. In a container it leaves out every lock whose taker is
    /// gone, with the requests that wait for it.
    pub(crate) table: Vec<TableLock>,
    /// The file that a blocked process asks to lock.
    pub(crate) wanted: BTreeMap<u32, FileId>,
    /// The locks each process holds.
    pub(crate) held: BTreeMap<u32, BTreeSet<FileLock>>,
}

impl LockContext {
    /// Reads the locks of `live` when one of them waits for a lock. `blocked`
    /// holds the snapshots of `live` in the same order.
    pub(crate) fn read(live: &[Proc], blocked: &[BlockedProc], inherited: &InheritedFds) -> Self {
        let mut out = Self::default();
        if !blocked.iter().any(is_lock_blocked) {
            return out;
        }
        if let Some(raw) = read_bounded("/proc/locks", TABLE_PROC_MAX) {
            out.table = parse_lock_table(&String::from_utf8_lossy(&raw));
        }
        for (p, snapshot) in live.iter().zip(blocked) {
            if is_lock_blocked(snapshot)
                && let Some(fd) = snapshot.syscall_fd
                && let Some(file) = file_of_fd(p.task_to_read(), fd)
            {
                out.wanted.insert(p.pid, file);
            }
            out.held.insert(p.pid, held_locks(p, inherited));
        }
        out
    }
}

/// Analyzes snapshotted live descendants and any subreap-held `--pipe-delay-ms`
/// pipes to detect cycles of pipe, file lock and `wait4`/`waitid` waits, pipe
/// stalls, `flock`/`fcntl` lock contention, and FIFO open stalls.
#[cfg(test)]
pub(crate) fn analyze_deadlock(
    procs: &[BlockedProc],
    held_subreap_pipes: &[(u64, &'static str)],
) -> DeadlockAutopsy {
    analyze_deadlock_with_locks(procs, held_subreap_pipes, &LockContext::default())
}

/// Full deadlock analyzer, with who holds which file lock.
pub(crate) fn analyze_deadlock_with_locks(
    procs: &[BlockedProc],
    held_subreap_pipes: &[(u64, &'static str)],
    lock_ctx: &LockContext,
) -> DeadlockAutopsy {
    let by_pid: BTreeMap<u32, &BlockedProc> = procs.iter().map(|p| (p.pid, p)).collect();
    let held_map: BTreeMap<u64, &'static str> = held_subreap_pipes.iter().copied().collect();
    let mut readers: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    let mut writers: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    for p in procs {
        for &ino in &p.pipe_read_inodes {
            readers.entry(ino).or_default().push(p.pid);
        }
        for &ino in &p.pipe_write_inodes {
            writers.entry(ino).or_default().push(p.pid);
        }
    }

    // A shell can retain the same FD as a sleeping child. Keep every holder
    // in the graph, listing non-waiting leaves first and waiters last.
    let parents: BTreeSet<_> = procs.iter().map(|p| p.ppid).collect();
    for holders in readers.values_mut().chain(writers.values_mut()) {
        holders.sort_unstable_by_key(|pid| {
            (
                by_pid.get(pid).is_some_and(|p| is_wait_blocked(p)),
                parents.contains(pid),
                *pid,
            )
        });
    }
    let edges = build_wait_edges(procs, &by_pid, &held_map, &readers, &writers, lock_ctx);
    let mut pipes: BTreeSet<u64> = edges.iter().filter_map(|e| e.pipe_inode).collect();
    for p in procs {
        if let Some(ino) = p.blocked_pipe_inode {
            pipes.insert(ino);
        }
    }

    if let Some(cycle) = find_wait_cycle(&edges) {
        let has = |relation: &str| cycle.iter().any(|e| e.relation == relation);
        let kind = if has("lock_wait") {
            "lock_wait_cycle"
        } else if has("wait_child") {
            "pipe_wait_cycle"
        } else {
            "pipe_mutual_deadlock"
        };
        let summary = format_cycle_summary(&cycle, &by_pid);
        return DeadlockAutopsy {
            detected: true,
            kind: String::from(kind),
            summary,
            pipes: pipes.into_iter().collect(),
            processes: procs.to_vec(),
            edges,
        };
    }

    if let Some(edge) = edges.iter().find(|e| e.relation == "pipe_delay_held")
        && let Some(ino) = edge.pipe_inode
        && let Some(p) = by_pid.get(&edge.from_pid)
    {
        let stream = held_map.get(&ino).copied().unwrap_or("pipe");
        let summary = format!(
            "pid {} ({}) blocked in {} on pipe:[{ino}] (subreap {stream} held by --pipe-delay-ms)",
            p.pid,
            p.comm,
            p.syscall.as_deref().unwrap_or("write")
        );
        return DeadlockAutopsy {
            detected: true,
            kind: String::from("pipe_delay_stall"),
            summary,
            pipes: pipes.into_iter().collect(),
            processes: procs.to_vec(),
            edges,
        };
    }

    let (kind, summary) = stall_summary(&edges, &by_pid);
    DeadlockAutopsy {
        detected: kind != "none",
        kind: kind.to_owned(),
        summary,
        pipes: pipes.into_iter().collect(),
        processes: procs.to_vec(),
        edges,
    }
}

fn stall_summary(
    edges: &[WaitEdge],
    by_pid: &BTreeMap<u32, &BlockedProc>,
) -> (&'static str, String) {
    let mut stalls = BTreeMap::new();
    for edge in edges {
        if let (Some(ino), Some(from), Some(peer)) = (
            edge.pipe_inode,
            by_pid.get(&edge.from_pid),
            edge.to_pid.and_then(|pid| by_pid.get(&pid)),
        ) {
            let summary = stalls.entry((from.pid, ino)).or_insert_with(|| {
                format!(
                    "pid {} ({}) blocked in {} on pipe:[{ino}], peer holders",
                    from.pid,
                    from.comm,
                    from.syscall.as_deref().unwrap_or("pipe I/O")
                )
            });
            write!(
                summary,
                " [pid {} ({}) in {}]",
                peer.pid,
                peer.comm,
                peer.syscall.as_deref().unwrap_or(&peer.wchan)
            )
            .ok();
        }
    }
    if !stalls.is_empty() {
        return (
            "pipe_stall",
            stalls.into_values().collect::<Vec<_>>().join("; "),
        );
    }

    let lock_parts: Vec<String> = edges
        .iter()
        .filter(|e| e.relation == "lock_wait")
        .filter_map(|edge| {
            let from = by_pid.get(&edge.from_pid)?;
            let lock_kind = match from.syscall.as_deref() {
                Some("fcntl") => "fcntl lock",
                _ => "flock",
            };
            let holder = match edge.to_pid {
                Some(to) => by_pid.get(&to).map_or_else(
                    || format!("held by external pid {to}"),
                    |peer| format!("held by pid {} ({})", peer.pid, peer.comm),
                ),
                None => String::from("(no holder found in the supervised tree)"),
            };
            Some(format!(
                "pid {} ({}) blocked on {lock_kind} {holder}",
                from.pid, from.comm
            ))
        })
        .collect();
    if !lock_parts.is_empty() {
        return ("lock_contention", lock_parts.join("; "));
    }

    let fifo_parts: Vec<String> = edges
        .iter()
        .filter(|e| e.relation == "fifo_open_wait")
        .filter_map(|edge| {
            let from = by_pid.get(&edge.from_pid)?;
            Some(format!(
                "pid {} ({}) blocked in {} (FIFO open with no peer)",
                from.pid,
                from.comm,
                from.syscall.as_deref().unwrap_or("openat")
            ))
        })
        .collect();
    if !fifo_parts.is_empty() {
        return ("fifo_open_stall", fifo_parts.join("; "));
    }

    if let Some(edge) = edges.iter().find(|e| e.relation == "wait_child")
        && let Some(from) = by_pid.get(&edge.from_pid)
    {
        return (
            "wait_stall",
            format!(
                "pid {} ({}) waiting for a child at timeout in {}",
                from.pid,
                from.comm,
                from.syscall.as_deref().unwrap_or(&from.wchan)
            ),
        );
    }
    ("none", String::new())
}

/// The processes that keep `waiter` waiting for a file lock.
///
/// Several processes can share the open file a lock belongs to. The one that
/// took the lock speaks for them if it still has the file. Without a holder
/// among the descendants, the waiter may block itself through a second open
/// file, or the lock table names a process outside.
fn resolve_lock_holders(waiter: &BlockedProc, lock_ctx: &LockContext) -> Vec<u32> {
    let file = lock_ctx.wanted.get(&waiter.pid).copied();
    let by_fcntl = waiter.syscall.as_deref() == Some("fcntl");
    let requests = |ours: &dyn Fn(&FileLock) -> bool| -> Vec<FileLock> {
        let waiting = lock_ctx.table.iter().filter(|entry| entry.waiting);
        let locks = waiting.map(|entry| &entry.lock);
        locks.filter(|lock| ours(lock)).cloned().collect()
    };
    let mut asked = requests(&|lock| lock.taker == Some(waiter.pid));
    if asked.is_empty() && by_fcntl {
        // The table does not say who asks for an open file lock.
        asked = requests(&|lock| lock.kind == "OFDLCK" && Some(lock.file) == file);
    }
    if asked.is_empty()
        && let Some(file) = file
    {
        asked.push(FileLock {
            kind: String::from(if by_fcntl { "POSIX" } else { "FLOCK" }),
            access: String::from("WRITE"),
            taker: Some(waiter.pid),
            file,
            range: (0, u64::MAX),
        });
    }
    let in_the_way = |lock: &FileLock| asked.iter().any(|request| lock.blocks(request));
    let mut sharers: BTreeMap<&FileLock, BTreeSet<u32>> = BTreeMap::new();
    for (&pid, locks) in &lock_ctx.held {
        for lock in locks.iter().filter(|lock| in_the_way(lock)) {
            sharers.entry(lock).or_default().insert(pid);
        }
    }
    let mut holders = BTreeSet::new();
    for (lock, pids) in &sharers {
        match lock.taker {
            Some(taker) if taker != waiter.pid && pids.contains(&taker) => {
                holders.insert(taker);
            }
            _ => holders.extend(pids.iter().filter(|pid| **pid != waiter.pid)),
        }
    }
    if holders.is_empty() {
        if sharers.is_empty() {
            holders.extend(
                lock_ctx
                    .table
                    .iter()
                    .filter(|entry| !entry.waiting && in_the_way(&entry.lock))
                    .filter_map(|entry| entry.lock.taker)
                    .filter(|taker| *taker != waiter.pid),
            );
        } else {
            holders.insert(waiter.pid);
        }
    }
    holders.into_iter().collect()
}

fn build_wait_edges(
    procs: &[BlockedProc],
    by_pid: &BTreeMap<u32, &BlockedProc>,
    held_map: &BTreeMap<u64, &'static str>,
    readers: &BTreeMap<u64, Vec<u32>>,
    writers: &BTreeMap<u64, Vec<u32>>,
    lock_ctx: &LockContext,
) -> Vec<WaitEdge> {
    let mut edges = Vec::new();
    for p in procs {
        if is_write_blocked(p)
            && let Some(ino) = p.blocked_pipe_inode
        {
            if held_map.contains_key(&ino) {
                edges.push(WaitEdge {
                    from_pid: p.pid,
                    to_pid: None,
                    relation: String::from("pipe_delay_held"),
                    pipe_inode: Some(ino),
                });
            }
            for &reader_pid in readers.get(&ino).map(Vec::as_slice).unwrap_or_default() {
                if reader_pid != p.pid {
                    edges.push(WaitEdge {
                        from_pid: p.pid,
                        to_pid: Some(reader_pid),
                        relation: String::from("pipe_write_blocked"),
                        pipe_inode: Some(ino),
                    });
                }
            }
        } else if is_read_blocked(p)
            && let Some(ino) = p.blocked_pipe_inode
        {
            for &writer_pid in writers.get(&ino).map(Vec::as_slice).unwrap_or_default() {
                if writer_pid != p.pid {
                    edges.push(WaitEdge {
                        from_pid: p.pid,
                        to_pid: Some(writer_pid),
                        relation: String::from("pipe_read_blocked"),
                        pipe_inode: Some(ino),
                    });
                }
            }
        }
        if is_lock_blocked(p) {
            let holders = resolve_lock_holders(p, lock_ctx);
            if holders.is_empty() {
                edges.push(WaitEdge {
                    from_pid: p.pid,
                    to_pid: None,
                    relation: String::from("lock_wait"),
                    pipe_inode: None,
                });
            } else {
                for holder in holders {
                    edges.push(WaitEdge {
                        from_pid: p.pid,
                        to_pid: Some(holder),
                        relation: String::from("lock_wait"),
                        pipe_inode: None,
                    });
                }
            }
        }
        if is_fifo_open_blocked(p) {
            edges.push(WaitEdge {
                from_pid: p.pid,
                to_pid: None,
                relation: String::from("fifo_open_wait"),
                pipe_inode: None,
            });
        }
        if is_wait_blocked(p) {
            if let Some(target) = p.wait_target_pid
                && let Ok(target_u32) = u32::try_from(target)
                && target_u32 > 0
                && by_pid.contains_key(&target_u32)
            {
                edges.push(WaitEdge {
                    from_pid: p.pid,
                    to_pid: Some(target_u32),
                    relation: String::from("wait_child"),
                    pipe_inode: None,
                });
            } else {
                for c in procs.iter().filter(|c| c.ppid == p.pid) {
                    edges.push(WaitEdge {
                        from_pid: p.pid,
                        to_pid: Some(c.pid),
                        relation: String::from("wait_child"),
                        pipe_inode: None,
                    });
                }
            }
        }
    }
    edges
}

/// Finds a directed wait-for cycle through at least one pipe or file lock.
fn find_wait_cycle(edges: &[WaitEdge]) -> Option<Vec<WaitEdge>> {
    let mut adj: BTreeMap<u32, Vec<&WaitEdge>> = BTreeMap::new();
    for e in edges {
        if e.to_pid.is_some() {
            adj.entry(e.from_pid).or_default().push(e);
        }
    }
    for start in edges
        .iter()
        .filter(|e| (e.pipe_inode.is_some() || e.relation == "lock_wait") && e.to_pid.is_some())
    {
        let mut stack: Vec<(u32, Vec<WaitEdge>)> = vec![(start.to_pid?, vec![start.clone()])];
        let mut visited = BTreeSet::new();
        while let Some((curr, path)) = stack.pop() {
            if curr == start.from_pid {
                return Some(path);
            }
            if !visited.insert(curr) {
                continue;
            }
            for &next_edge in adj.get(&curr).map(Vec::as_slice).unwrap_or_default() {
                if let Some(next_pid) = next_edge.to_pid {
                    let mut next_path = path.clone();
                    next_path.push(next_edge.clone());
                    stack.push((next_pid, next_path));
                }
            }
        }
    }
    None
}

fn format_cycle_summary(cycle: &[WaitEdge], by_pid: &BTreeMap<u32, &BlockedProc>) -> String {
    let mut parts = Vec::new();
    for e in cycle {
        let from_proc = by_pid.get(&e.from_pid).copied();
        let from_name = from_proc.map_or("?", |p| p.comm.as_str());
        let to_desc = e.to_pid.map_or_else(
            || String::from("subreap"),
            |to| {
                let to_name = by_pid.get(&to).map_or("?", |p| p.comm.as_str());
                format!("pid {to} ({to_name})")
            },
        );
        match (e.relation.as_str(), e.pipe_inode) {
            ("pipe_write_blocked", Some(ino)) => {
                let sc = from_proc
                    .and_then(|p| p.syscall.as_deref())
                    .unwrap_or("write");
                parts.push(format!(
                    "pid {} ({from_name}) blocked in {sc} on pipe:[{ino}] (read end held by {to_desc})",
                    e.from_pid
                ));
            }
            ("pipe_read_blocked", Some(ino)) => {
                let sc = from_proc
                    .and_then(|p| p.syscall.as_deref())
                    .unwrap_or("read");
                parts.push(format!(
                    "pid {} ({from_name}) blocked in {sc} on pipe:[{ino}] (write end held by {to_desc})",
                    e.from_pid
                ));
            }
            ("lock_wait", _) => {
                let sc = from_proc
                    .and_then(|p| p.syscall.as_deref())
                    .unwrap_or("flock");
                let holder = if e.to_pid == Some(e.from_pid) {
                    String::from("it holds itself")
                } else {
                    format!("held by {to_desc}")
                };
                parts.push(format!(
                    "pid {} ({from_name}) blocked in {sc} on a file lock {holder}",
                    e.from_pid
                ));
            }
            ("wait_child", _) => {
                let sc = from_proc
                    .and_then(|p| p.syscall.as_deref())
                    .unwrap_or("wait");
                parts.push(format!(
                    "pid {} ({from_name}) blocked in {sc} waiting on {to_desc}",
                    e.from_pid
                ));
            }
            (rel, _) => parts.push(format!(
                "pid {} ({from_name}) {rel} -> {to_desc}",
                e.from_pid
            )),
        }
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `/proc/<pid>/stat` line as the kernel writes it: 52 fields, of which
    /// the ones read here are the pid, `comm`, state, ppid and `starttime`.
    fn stat_line(id: u32, comm: &str, state: char, parent: u32, born: &str) -> String {
        format!(
            "{id} ({comm}) {state} {parent} 1 1 0 -1 4194560 10 0 0 0 1 2 0 0 20 0 1 0 {born} \
             1000 50 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0"
        )
    }

    #[test]
    fn invalid_bytes_in_names_and_environment_are_preserved() {
        let mut bytes = stat_line(7, "a!", 'S', 1, "99").into_bytes();
        bytes[4] = 0xff;
        assert_eq!(parse_stat(bytes).unwrap().comm, r"a\xff");
        assert_eq!(
            parse_attributed_test(b"GO_TEST_NAME=\x80\\x80\0", &mut true).as_deref(),
            Some(r"\x80\\x80")
        );
    }

    #[test]
    fn a_shortened_test_name_marks_the_inspection_incomplete() {
        let raw = format!("GO_TEST_NAME={}", "x".repeat(300));
        let mut complete = true;
        let value = parse_attributed_test(raw.as_bytes(), &mut complete).unwrap();
        assert_eq!(value.len(), ATTRIBUTION_VALUE_MAX);
        assert!(!complete);
    }

    #[test]
    fn parses_names_with_spaces_and_parentheses() {
        let p = parse_stat(stat_line(4242, "a (b) c", 'S', 17, "9001")).unwrap();
        assert_eq!(
            (p.pid, p.ppid, p.state, p.comm.as_str(), p.starttime),
            (4242, 17, 'S', "a (b) c", 9001)
        );
        assert!(parse_stat("garbage").is_none());
        assert!(parse_stat("1 (x)").is_none());
    }

    #[test]
    fn starttime_is_field_22_whatever_the_name_holds() {
        for comm in [
            "plain",
            "two words",
            "a)b",
            "(((",
            ")))",
            "x) S 99 (y",
            "evil) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 7 (",
            "tab\tname",
            "new\nline",
            "",
        ] {
            let p = parse_stat(stat_line(77, comm, 'R', 5, "123456789")).unwrap();
            assert_eq!(
                (p.pid, p.ppid, p.state, p.comm.as_str(), p.starttime),
                (77, 5, 'R', comm, 123_456_789),
                "comm {comm:?}"
            );
        }
        let big = parse_stat(stat_line(1, "x", 'S', 0, "18446744073709551615")).unwrap();
        assert_eq!(big.starttime, u64::MAX);
    }

    #[test]
    fn a_stat_line_without_a_usable_starttime_is_refused() {
        assert!(parse_stat("4242 (x) S 17 1 1 0 -1 4194560 10 0 0 0 1 2 0 0 20 0 1 0").is_none());
        assert!(parse_stat(stat_line(4242, "x", 'S', 17, "soon")).is_none());
        assert!(parse_stat(stat_line(4242, "x", 'S', 17, "-5")).is_none());
        assert!(parse_stat(stat_line(4242, "x", 'S', 17, "1.5")).is_none());
    }

    #[test]
    fn zombie_states_are_zombies() {
        let z = parse_stat(stat_line(9, "sh", 'Z', 1, "4")).unwrap();
        assert!(z.is_zombie());
        assert!(
            !parse_stat(stat_line(9, "sh", 'S', 1, "4"))
                .unwrap()
                .is_zombie()
        );
    }

    #[test]
    fn a_process_with_running_threads_is_no_zombie_after_its_main_thread_ends() {
        let line = stat_line(9, "sh", 'Z', 1, "4");
        let several = line.replacen(" 20 0 1 0 4 ", " 20 0 3 0 4 ", 1);
        assert_ne!(line, several);
        let running = parse_stat(several).unwrap();
        assert_eq!((running.state, running.threads), ('Z', 3));
        assert!(!running.is_zombie());
        let dead = parse_stat(line.replacen(" 20 0 1 0 4 ", " 20 0 0 0 4 ", 1)).unwrap();
        assert!(dead.is_zombie());
        assert_eq!(dead.task_to_read(), 9);
    }

    fn p(id: u32, parent: u32) -> Proc {
        Proc {
            pid: id,
            ppid: parent,
            state: 'S',
            threads: 1,
            comm: String::new(),
            starttime: u64::from(id),
        }
    }

    #[test]
    fn descendants_walk_the_tree_and_skip_the_rest() {
        let all = [
            p(10, 1),
            p(11, 10),
            p(12, 11),
            p(13, 10),
            p(20, 1),
            p(21, 20),
        ];
        let mut got: Vec<u32> = descendants(&all, 10).iter().map(|d| d.pid).collect();
        got.sort_unstable();
        assert_eq!(got, [11, 12, 13]);
    }

    #[test]
    fn allowlisted_test_attribution_ignores_secrets_and_respects_priority() {
        let raw = b"SECRET_TOKEN=topsecret\0PYTEST_CURRENT_TEST=tests/a.py::t1\0NEXTEST_TEST_NAME=net::leaks_helper\0AWS_SECRET=nope\0";
        assert_eq!(
            parse_attributed_test(raw, &mut true).as_deref(),
            Some("net::leaks_helper")
        );
        assert_eq!(
            parse_attributed_test(b"SECRET=1\0HOME=/root\0", &mut true),
            None
        );
        assert_eq!(
            parse_attributed_test(b"GO_TEST_NAME=TestLeak\0", &mut true).as_deref(),
            Some("TestLeak")
        );
        assert_eq!(
            parse_attributed_test(b"CARGO_TEST_NAME=foo::bar\0", &mut true).as_deref(),
            Some("foo::bar")
        );
        assert_eq!(
            parse_attributed_test(b"JEST_CURRENT_TEST=suite > case\0", &mut true).as_deref(),
            Some("suite > case")
        );
        assert_eq!(
            parse_attributed_test(b"NEXTEST_TEST_NAME=   \0", &mut true),
            None
        );
    }

    #[test]
    fn parses_vm_rss_and_proc_net_ipv4_ipv6_tcp_and_udp() {
        let status = "Name:\tworker\nPid:\t42\nVmRSS:\t   14540 kB\nThreads:\t1\n";
        assert_eq!(parse_vm_rss_kib(status), Some(14_540));

        let inodes = BTreeSet::from([111u64, 222u64, 333u64]);
        let tcp4 = "  sl  local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n\
                       0: 0100007F:C77F 00000000:0000 0A 00:00 00:00 0 1000 0 111 1 0\n\
                       1: 0100007F:0050 0100007F:9999 01 00:00 00:00 0 1000 0 222 1 0\n";
        assert_eq!(
            parse_proc_net_listening(tcp4, false, true, &inodes),
            vec!["127.0.0.1:51071"]
        );

        let tcp6 = "  sl local remote st tx rx tr tm ret uid to inode\n\
                       0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00:00 00:00 0 1000 0 222 1 0\n";
        assert_eq!(
            parse_proc_net_listening(tcp6, true, true, &inodes),
            vec!["[::1]:8080"]
        );

        let udp4 = "  sl local remote st tx rx tr tm ret uid to inode\n\
                       0: 0100007F:14E9 00000000:0000 07 00:00 00:00 0 1000 0 333 2 0\n";
        assert_eq!(
            parse_proc_net_listening(udp4, false, false, &inodes),
            vec!["udp:127.0.0.1:5353"]
        );
    }

    #[test]
    fn locks_are_read_from_an_open_file_and_from_the_table() {
        let fdinfo = "pos:\t0\nflags:\t0100001\nmnt_id:\t64\nino:\t137001558\n\
                      lock:\t1: FLOCK  ADVISORY  WRITE 261200 103:01:137001558 0 EOF\n\
                      lock:\t2: POSIX  ADVISORY  READ 0 103:01:137001558 100 109\n\
                      lock:\t3: OFDLCK ADVISORY  WRITE -1 103:01:137001558 5 5\n\
                      lock:\t4: LEASE  ACTIVE    READ 77 103:01:137001558 0 EOF\n\
                      lock:\t5: POSIX  *NOINODE* READ 77 <none>:0 0 EOF\n\
                      clock: 6: FLOCK  ADVISORY  WRITE 1 103:01:1 0 EOF\n";
        let locks = parse_fd_locks(fdinfo);
        let short: Vec<_> = locks
            .iter()
            .map(|l| (l.kind.as_str(), l.access.as_str(), l.taker, l.range))
            .collect();
        assert_eq!(
            short,
            [
                ("FLOCK", "WRITE", Some(261_200), (0, u64::MAX)),
                ("POSIX", "READ", None, (100, 109)),
                ("OFDLCK", "WRITE", None, (5, 5)),
                ("LEASE", "READ", Some(77), (0, u64::MAX)),
            ]
        );
        assert!(locks.iter().all(|l| l.file == (0x103, 1, 137_001_558)));

        let table = parse_lock_table(
            "1: FLOCK  ADVISORY  WRITE 1234 00:2e:55 0 EOF\n\
             1: -> FLOCK  ADVISORY  READ 1235 00:2e:55 0 EOF\n\
             1:  -> FLOCK  ADVISORY  WRITE 1236 00:2e:55 0 EOF\n\
             2: POSIX  ADVISORY  WRITE 9 00:2e\n\nnoise\n",
        );
        let short: Vec<_> = table.iter().map(|l| (l.waiting, l.lock.taker)).collect();
        assert_eq!(
            short,
            [(false, Some(1234)), (true, Some(1235)), (true, Some(1236))]
        );
    }

    #[test]
    fn a_mount_gives_the_device_that_the_lock_table_shows() {
        let mountinfo = "\
64 29 259:1 / /home rw,relatime shared:31 - ext4 /dev/nvme0n1p1 rw
387 64 0:77 / / rw - overlay overlay rw,lowerdir=/64 0:1 x
640 29 8:1 / /mnt rw - btrfs /dev/sda1 rw
641 29 damaged / /mnt rw
";
        assert_eq!(mount_device(mountinfo, 64), Some((259, 1)));
        assert_eq!(mount_device(mountinfo, 387), Some((0, 77)));
        assert_eq!(mount_device(mountinfo, 640), Some((8, 1)));
        assert_eq!(mount_device(mountinfo, 641), None);
        assert_eq!(mount_device(mountinfo, 6), None);
    }

    #[test]
    fn a_file_the_caller_had_open_is_known_under_a_new_name() {
        let file = fs::File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        let own = format!("/proc/self/fd/{}", file.as_raw_fd());
        let inherited = InheritedFds::snapshot_self();
        let known = |path: &str| inherited.is_inherited_extra(Some(9), Path::new(path), "/renamed");
        assert!(known(&own));
        assert!(!known(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md")));
        assert!(!known("/nonexistent"));
    }

    #[test]
    fn our_own_lock_is_found_through_our_own_descriptor() {
        assert!(fdinfo_names_locks(), "this kernel names locks in fdinfo");
        let path = std::env::temp_dir().join(format!("subreap-own-lock-{}", std::process::id()));
        let file = fs::File::create(&path).expect("create a file");
        file.lock().expect("lock it");
        let me = read_proc(std::process::id()).expect("own entry");
        let held = held_locks(&me, &InheritedFds::default());
        let id = file_of_fd(me.pid, u32::try_from(file.as_raw_fd()).unwrap()).expect("own file");
        assert!(
            held.iter()
                .any(|l| l.kind == "FLOCK" && l.taker == Some(me.pid) && l.file == id),
            "{id:?} {held:?}"
        );

        // Through a file the caller had open, a lock of our own still counts.
        let mut inherited = InheritedFds::default();
        inherited
            .extra_targets
            .insert(path.to_string_lossy().into_owned());
        assert!(held_locks(&me, &inherited).iter().any(|l| l.file == id));
        fs::remove_file(&path).ok();
    }

    #[test]
    fn deadlock_autopsy_detects_pipe_wait_cycle_and_pipe_delay_stall() {
        let parent = BlockedProc {
            starttime: 1,
            pid: 100,
            ppid: 1,
            comm: "parent".into(),
            state: 'S',
            syscall: Some("wait4".into()),
            syscall_fd: None,
            wait_target_pid: Some(101),
            blocked_pipe_inode: None,
            wchan: "do_wait".into(),
            pipe_read_inodes: vec![55555],
            pipe_write_inodes: vec![],
        };
        let child = BlockedProc {
            starttime: 1,
            pid: 101,
            ppid: 100,
            comm: "child".into(),
            state: 'S',
            syscall: Some("write".into()),
            syscall_fd: Some(1),
            wait_target_pid: None,
            blocked_pipe_inode: Some(55555),
            wchan: "anon_pipe_write".into(),
            pipe_read_inodes: vec![],
            pipe_write_inodes: vec![55555],
        };
        let autopsy = analyze_deadlock(&[parent, child], &[]);
        assert!(autopsy.detected);
        assert_eq!(autopsy.kind, "pipe_wait_cycle");
        assert!(autopsy.pipes.contains(&55555));
        assert!(
            autopsy.summary.contains("pipe:[55555]"),
            "{}",
            autopsy.summary
        );
        assert!(
            autopsy.summary.contains("pid 101 (child)"),
            "{}",
            autopsy.summary
        );
        assert!(
            autopsy.summary.contains("pid 100 (parent)"),
            "{}",
            autopsy.summary
        );

        let writer = BlockedProc {
            starttime: 1,
            pid: 200,
            ppid: 1,
            comm: "head".into(),
            state: 'S',
            syscall: Some("write".into()),
            syscall_fd: Some(2),
            wait_target_pid: None,
            blocked_pipe_inode: Some(77777),
            wchan: "anon_pipe_write".into(),
            pipe_read_inodes: vec![],
            pipe_write_inodes: vec![77777],
        };
        let stall = analyze_deadlock(&[writer], &[(77777, "stderr")]);
        assert!(stall.detected);
        assert_eq!(stall.kind, "pipe_delay_stall");
        assert!(stall.summary.contains("pipe:[77777]"));
        assert!(stall.summary.contains("--pipe-delay-ms"));

        // Linux 6.8+ and GNU coreutils 9.4+ `head` use `splice(2)` with wchan
        // `pipe_wait_writable` when copying from `/dev/zero` to a pipe.
        let splice_nr = if cfg!(target_arch = "aarch64") {
            76
        } else {
            275
        };
        let parsed = parse_syscall(&format!("{splice_nr} 0x3 0x0 0x2 0x0 0x10000 0x0")).unwrap();
        assert_eq!(parsed.name, "splice");
        assert_eq!(parsed.fd, Some(3));
        assert_eq!(parsed.out_fd, Some(2));
        let mut fds = BTreeMap::new();
        fds.insert(2, (88888, PipeEnd::Write));
        assert_eq!(
            resolve_blocked_pipe(Some(&parsed), "pipe_wait_writable", &fds),
            Some(88888)
        );
        let spliced = BlockedProc {
            starttime: 1,
            pid: 201,
            ppid: 1,
            comm: "head".into(),
            state: 'S',
            syscall: Some("splice".into()),
            syscall_fd: Some(2),
            wait_target_pid: None,
            blocked_pipe_inode: Some(88888),
            wchan: "pipe_wait_writable".into(),
            pipe_read_inodes: vec![],
            pipe_write_inodes: vec![88888],
        };
        let splice_stall = analyze_deadlock(&[spliced], &[(88888, "stderr")]);
        assert!(splice_stall.detected);
        assert_eq!(splice_stall.kind, "pipe_delay_stall");
        assert!(splice_stall.summary.contains("splice"));
    }

    #[test]
    fn autopsy_distinguishes_wait_only_and_mutual_pipe_dependencies() {
        let empty = InheritedFds::default();
        let mut parent = snapshot_blocked_proc(&p(u32::MAX, 1), &empty);
        parent.pid = 10;
        parent.syscall = Some("wait4".into());
        let mut child = snapshot_blocked_proc(&p(u32::MAX, 10), &empty);
        child.pid = 11;
        assert_eq!(
            analyze_deadlock(&[parent.clone(), child.clone()], &[]).kind,
            "wait_stall"
        );

        for (proc, read, write) in [(&mut parent, 1, 2), (&mut child, 2, 1)] {
            proc.syscall = Some("write".into());
            proc.blocked_pipe_inode = Some(write);
            proc.pipe_read_inodes.push(read);
            proc.pipe_write_inodes.push(write);
        }
        assert_eq!(
            analyze_deadlock(&[parent, child], &[]).kind,
            "pipe_mutual_deadlock"
        );
    }

    #[test]
    fn own_table_lists_this_process() {
        let me = std::process::id();
        assert!(snapshot().unwrap().iter().any(|q| q.pid == me));
        assert_ne!(cmdline(me, &mut true), "");
    }

    #[test]
    fn a_process_is_read_again_with_the_same_start_time() {
        let me = std::process::id();
        let first = read_proc(me).unwrap();
        assert!(first.starttime > 0);
        assert_eq!(read_proc(me).unwrap().starttime, first.starttime);
        let from_table = snapshot().unwrap().into_iter().find(|q| q.pid == me);
        assert_eq!(from_table.map(|q| q.starttime), Some(first.starttime));
        assert!(read_proc(u32::MAX).is_none());
    }

    #[test]
    fn ancestry_is_read_from_proc_and_follows_grandparents() {
        use std::process::{Command, Stdio};
        let me = std::process::id();
        let mut shell = Command::new("sh")
            .args(["-c", "sleep 30 & echo $! ; wait"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        io::BufRead::read_line(
            &mut io::BufReader::new(shell.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        let grandchild: u32 = line.trim().parse().unwrap();
        let shell_proc = read_proc(shell.id()).unwrap();
        let sleep_proc = read_proc(grandchild).unwrap();
        assert!(is_below(&shell_proc, me));
        assert!(is_below(&sleep_proc, me), "a grandchild is below us");
        assert!(is_below(&sleep_proc, shell.id()));
        assert!(
            !is_below(&shell_proc, grandchild),
            "a parent is not below its child"
        );
        assert!(!is_below(&sleep_proc, u32::MAX));
        assert!(!is_below(&read_proc(me).unwrap(), me), "not below itself");
        shell.kill().unwrap();
        Command::new("kill")
            .args(["-KILL", &grandchild.to_string()])
            .status()
            .unwrap();
        shell.wait().unwrap();
    }

    #[test]
    fn decodes_v02_syscalls_and_wires_vmsplice_and_tee() {
        let cases: &[(i64, i64, &str)] = &[
            (278, 75, "vmsplice"),
            (276, 77, "tee"),
            (73, 32, "flock"),
            (72, 25, "fcntl"),
            (257, 56, "openat"),
            (288, 242, "accept4"),
            (42, 203, "connect"),
            (45, 207, "recvfrom"),
            (441, 441, "epoll_pwait2"),
            (426, 426, "io_uring_enter"),
        ];
        for &(x86, arm, expected) in cases {
            assert_eq!(
                decode_syscall_x86_64(x86, Some(3), Some(4), Some(5)).name,
                expected,
                "x86_64 nr {x86}"
            );
            assert_eq!(
                decode_syscall_aarch64(arm, Some(3), Some(4), Some(5)).name,
                expected,
                "aarch64 nr {arm}"
            );
            let nr = if cfg!(target_arch = "aarch64") {
                arm
            } else {
                x86
            };
            let sc = parse_syscall(&format!("{nr} 0x3 0x4 0x5 0x0")).unwrap();
            assert_eq!(sc.name, expected, "nr {nr}");
        }

        // `vmsplice(fd=3)` and `tee(fd_in=3, fd_out=4)` resolve pipe write blocks.
        let vmsplice_nr = if cfg!(target_arch = "aarch64") {
            75
        } else {
            278
        };
        let vm = parse_syscall(&format!("{vmsplice_nr} 0x3 0x1000 0x1 0x0")).unwrap();
        let fds = BTreeMap::from([(3, (90001, PipeEnd::Write))]);
        assert_eq!(
            resolve_blocked_pipe(Some(&vm), "pipe_wait_writable", &fds),
            Some(90001)
        );
        let tee_nr = if cfg!(target_arch = "aarch64") {
            77
        } else {
            276
        };
        let tee = parse_syscall(&format!("{tee_nr} 0x3 0x4 0x1000 0x0")).unwrap();
        let tee_fds = BTreeMap::from([(3, (90002, PipeEnd::Read)), (4, (90003, PipeEnd::Write))]);
        assert_eq!(
            resolve_blocked_pipe(Some(&tee), "pipe_wait_writable", &tee_fds),
            Some(90003)
        );
        assert_eq!(
            resolve_blocked_pipe(Some(&tee), "pipe_wait_readable", &tee_fds),
            Some(90002)
        );
    }

    fn blocked_fixture(pid: u32, parent: u32, comm: &str, sc: &str, wchan: &str) -> BlockedProc {
        BlockedProc {
            starttime: 1,
            pid,
            ppid: parent,
            comm: comm.into(),
            state: 'S',
            syscall: Some(sc.into()),
            syscall_fd: None,
            wait_target_pid: None,
            blocked_pipe_inode: None,
            wchan: wchan.into(),
            pipe_read_inodes: vec![],
            pipe_write_inodes: vec![],
        }
    }

    fn lock(kind: &str, access: &str, taker: Option<u32>, inode: u64) -> FileLock {
        FileLock {
            kind: kind.into(),
            access: access.into(),
            taker,
            file: (0, 0x2e, inode),
            range: (0, u64::MAX),
        }
    }

    fn holds(entries: &[(u32, &FileLock)]) -> BTreeMap<u32, BTreeSet<FileLock>> {
        let mut held = BTreeMap::<u32, BTreeSet<FileLock>>::new();
        for (pid, lock) in entries {
            held.entry(*pid).or_default().insert((*lock).clone());
        }
        held
    }

    #[test]
    fn flock_contention_takes_priority_over_wait_stall() {
        let table = parse_lock_table(
            "1: FLOCK  ADVISORY  WRITE 100 00:2e:55555 0 EOF\n\
             1: -> FLOCK  ADVISORY  WRITE 101 00:2e:55555 0 EOF\n\
             2: OFDLCK ADVISORY  WRITE -1 00:2e:66666 0 EOF\n",
        );
        let mut parent = blocked_fixture(99, 1, "sh", "wait4", "do_wait");
        parent.wait_target_pid = Some(101);
        let holder = blocked_fixture(100, 99, "flock", "wait4", "do_wait");
        let sharer = blocked_fixture(102, 100, "sleep", "clock_nanosleep", "hrtimer_nanosleep");
        let mut waiter = blocked_fixture(101, 99, "flock", "flock", "locks_lock_inode_wait");
        waiter.syscall_fd = Some(3);
        let taken = lock("FLOCK", "WRITE", Some(100), 55555);
        let ctx = LockContext {
            table,
            wanted: BTreeMap::from([(101, (0, 0x2e, 55555))]),
            held: holds(&[(100, &taken), (102, &taken)]),
        };
        let autopsy = analyze_deadlock_with_locks(&[parent, holder, waiter, sharer], &[], &ctx);
        assert!(autopsy.detected);
        assert_eq!(autopsy.kind, "lock_contention");
        assert_eq!(
            autopsy.summary,
            "pid 101 (flock) blocked on flock held by pid 100 (flock)"
        );
        assert!(
            autopsy
                .edges
                .iter()
                .any(|e| e.from_pid == 101 && e.to_pid == Some(100) && e.relation == "lock_wait")
        );
    }

    /// Two commands wait for a lock that a process kept after the `flock`
    /// command that took it had ended.
    #[test]
    fn the_holder_is_who_has_the_lock_not_who_has_the_file() {
        let daemon = blocked_fixture(200, 99, "daemon", "clock_nanosleep", "hrtimer_nanosleep");
        let one = blocked_fixture(201, 99, "one", "flock", "locks_lock_inode_wait");
        let two = blocked_fixture(202, 99, "two", "flock", "locks_lock_inode_wait");
        let left = lock("FLOCK", "WRITE", Some(150), 7);
        let in_table = "3: FLOCK  ADVISORY  WRITE 150 00:2e:7 0 EOF\n\
                        3: -> FLOCK  ADVISORY  WRITE 201 00:2e:7 0 EOF\n\
                        3: -> FLOCK  ADVISORY  READ 202 00:2e:7 0 EOF\n";
        // A container leaves the lock out of its table, so the file decides.
        let wanted = BTreeMap::from([(201, (0, 0x2e, 7)), (202, (0, 0x2e, 7))]);
        for (table, wanted) in [(in_table, BTreeMap::new()), ("", wanted)] {
            let ctx = LockContext {
                table: parse_lock_table(table),
                wanted,
                held: holds(&[(200, &left)]),
            };
            let procs = [daemon.clone(), one.clone(), two.clone()];
            assert_eq!(
                analyze_deadlock_with_locks(&procs, &[], &ctx).summary,
                "pid 201 (one) blocked on flock held by pid 200 (daemon); \
                 pid 202 (two) blocked on flock held by pid 200 (daemon)"
            );
        }
    }

    #[test]
    fn only_a_lock_that_is_in_the_way_has_a_holder() {
        let mut waiter = blocked_fixture(300, 99, "w", "fcntl", "fcntl_setlk");
        let part = |taker, range| FileLock {
            range,
            ..lock("POSIX", "WRITE", Some(taker), 8)
        };
        let shared = lock("POSIX", "READ", Some(303), 8);
        let other_file = lock("POSIX", "WRITE", Some(304), 9);
        let flock = lock("FLOCK", "WRITE", Some(305), 8);
        let lease = lock("LEASE", "WRITE", Some(306), 8);
        let held = holds(&[
            (301, &part(301, (0, 99))),
            (302, &part(302, (110, 120))),
            (303, &shared),
            (304, &other_file),
            (305, &flock),
            (306, &lease),
        ]);
        let holders = |waiter: &BlockedProc, table: &str| {
            let ctx = LockContext {
                table: parse_lock_table(table),
                wanted: BTreeMap::from([(300, (0, 0x2e, 8))]),
                held: held.clone(),
            };
            resolve_lock_holders(waiter, &ctx)
        };
        let ask = |access: &str, range: &str| {
            format!("9: -> POSIX  ADVISORY  {access} 300 00:2e:8 {range}\n")
        };
        assert_eq!(holders(&waiter, &ask("WRITE", "99 109")), [301, 303]);
        assert_eq!(holders(&waiter, &ask("WRITE", "100 110")), [302, 303]);
        assert_eq!(holders(&waiter, &ask("READ", "100 109")), [0; 0]);
        assert_eq!(holders(&waiter, &ask("READ", "120 EOF")), [302]);
        // Another thread may wait for a second file.
        let second = "9: -> POSIX  ADVISORY  WRITE 300 00:2e:9 0 EOF\n";
        let both = format!("{second}{}", ask("READ", "0 5"));
        assert_eq!(holders(&waiter, &both), [301, 304]);
        // The table names no process for a lock of an open file.
        let open_file = "9: -> OFDLCK ADVISORY  WRITE -1 00:2e:8 115 115\n\
                         9: -> OFDLCK ADVISORY  WRITE -1 00:2e:9 0 EOF\n";
        assert_eq!(holders(&waiter, open_file), [302, 303]);
        // Without a line in the table every lock of the same kind counts.
        assert_eq!(holders(&waiter, ""), [301, 302, 303]);
        waiter.syscall = Some("flock".into());
        assert_eq!(holders(&waiter, ""), [305]);
        // Someone outside took it: the table has the name.
        let outside = "4: OFDLCK ADVISORY  WRITE -1 00:2e:10 0 EOF\n\
                       4: FLOCK  ADVISORY  READ 77 00:2e:10 0 EOF\n\
                       4: -> FLOCK  ADVISORY  WRITE 78 00:2e:10 0 EOF\n\
                       4: -> FLOCK  ADVISORY  WRITE 300 00:2e:10 0 EOF\n";
        assert_eq!(holders(&waiter, outside), [77]);
    }

    /// `flock L sh -c 'flock L true'` and a program that opens its lock file
    /// twice never go on.
    #[test]
    fn a_holder_that_waits_for_the_waiter_is_a_cycle() {
        let mut outer = blocked_fixture(400, 99, "flock", "wait4", "do_wait");
        outer.wait_target_pid = Some(401);
        let shell = blocked_fixture(401, 400, "sh", "wait4", "do_wait");
        let inner = blocked_fixture(402, 401, "flock", "flock", "locks_lock_inode_wait");
        let taken = lock("FLOCK", "WRITE", Some(400), 5);
        let ctx = LockContext {
            table: vec![],
            wanted: BTreeMap::from([(402, (0, 0x2e, 5))]),
            held: holds(&[(400, &taken), (401, &taken), (402, &taken)]),
        };
        let autopsy = analyze_deadlock_with_locks(&[outer, shell, inner], &[], &ctx);
        assert!(autopsy.detected);
        assert_eq!(autopsy.kind, "lock_wait_cycle");
        assert_eq!(
            autopsy.summary,
            "pid 402 (flock) blocked in flock on a file lock held by pid 400 (flock); \
             pid 400 (flock) blocked in wait4 waiting on pid 401 (sh); \
             pid 401 (sh) blocked in wait4 waiting on pid 402 (flock)"
        );

        let alone = blocked_fixture(410, 99, "app", "flock", "locks_lock_inode_wait");
        let own = lock("FLOCK", "WRITE", Some(410), 6);
        let ctx = LockContext {
            table: parse_lock_table(
                "1: FLOCK  ADVISORY  WRITE 410 00:2e:6 0 EOF\n\
                 1: -> FLOCK  ADVISORY  WRITE 410 00:2e:6 0 EOF\n",
            ),
            wanted: BTreeMap::new(),
            held: holds(&[(410, &own)]),
        };
        let autopsy = analyze_deadlock_with_locks(&[alone], &[], &ctx);
        assert_eq!(autopsy.kind, "lock_wait_cycle");
        assert_eq!(
            autopsy.summary,
            "pid 410 (app) blocked in flock on a file lock it holds itself"
        );
    }

    #[test]
    fn sleeping_in_a_lock_call_is_a_wait_for_a_lock() {
        for (call, wchan, waits) in [
            ("flock", "locks_lock_inode_wait", true),
            ("flock", "nfs4_proc_lock", true),
            ("flock", "0", false),
            ("flock", "", false),
            ("fcntl", "fcntl_setlk", true),
            ("fcntl", "request_wait_answer", true),
            ("fcntl", "pipe_fcntl", false),
            ("fcntl", "0", false),
            ("read", "anon_pipe_read", false),
            ("read", "locks_lock_inode_wait", true),
            ("ioctl", "fcntl_setlk", true),
        ] {
            let p = blocked_fixture(1, 0, "x", call, wchan);
            assert_eq!(is_lock_blocked(&p), waits, "{call} {wchan}");
        }
    }

    #[test]
    fn inherited_ofd_lock_and_fifo_open_are_diagnosed() {
        let parent = blocked_fixture(99, 1, "sh", "wait4", "do_wait");
        let ofd_holder = blocked_fixture(200, 99, "sleep", "clock_nanosleep", "hrtimer_nanosleep");
        let mut ofd_waiter = blocked_fixture(201, 99, "worker", "fcntl", "fcntl_setlk");
        ofd_waiter.syscall_fd = Some(4);
        let ofd_ctx = LockContext {
            table: parse_lock_table("2: OFDLCK ADVISORY WRITE -1 00:2e:66666 0 EOF\n"),
            wanted: BTreeMap::from([(201, (0, 0x2e, 66666))]),
            held: holds(&[(200, &lock("OFDLCK", "WRITE", None, 66666))]),
        };
        let ofd_autopsy =
            analyze_deadlock_with_locks(&[parent.clone(), ofd_holder, ofd_waiter], &[], &ofd_ctx);
        assert_eq!(ofd_autopsy.kind, "lock_contention");
        assert!(
            ofd_autopsy
                .summary
                .contains("pid 201 (worker) blocked on fcntl lock held by pid 200 (sleep)"),
            "{}",
            ofd_autopsy.summary
        );

        let fifo_waiter = blocked_fixture(301, 99, "cat", "openat", "wait_for_partner");
        let fifo_autopsy = analyze_deadlock(&[parent, fifo_waiter], &[]);
        assert!(fifo_autopsy.detected);
        assert_eq!(fifo_autopsy.kind, "fifo_open_stall");
        assert!(fifo_autopsy.summary.contains("FIFO open with no peer"));
    }

    #[test]
    fn inherited_fds_filters_extra_targets_and_distinguishes_anon_inode_numbers() {
        let mut inh = InheritedFds::default();
        inh.extra_targets.insert("socket:[1001]".into());
        inh.extra_targets.insert("/dev/dri/renderD128".into());
        inh.extra_anon_fds
            .insert((17, "anon_inode:[eventpoll]".into()));
        let dummy = Path::new("/nonexistent");
        assert!(!inh.is_inherited_extra(Some(1), dummy, "socket:[1001]"));
        assert!(inh.is_inherited_extra(Some(4), dummy, "socket:[1001]"));
        assert!(inh.is_inherited_extra(Some(46), dummy, "/dev/dri/renderD128"));
        assert!(!inh.is_inherited_extra(Some(5), dummy, "socket:[9999]"));
        assert!(inh.is_inherited_extra(Some(17), dummy, "anon_inode:[eventpoll]"));
        assert!(!inh.is_inherited_extra(Some(4), dummy, "anon_inode:[eventpoll]"));
    }
}
