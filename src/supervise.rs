//! Runs the command as a subreaper, waits for it, audits what it left,
//! inspects held resources and allowlisted test attribution, diagnoses
//! pipe/wait deadlocks on timeout, and optionally confines the tree in a
//! delegated cgroup v2 subtree.
//!
//! The order of a run:
//!
//! 1. become a child subreaper, so every descendant whose parent dies is
//!    handed to this process instead of to init (and optionally prepare an
//!    ephemeral delegated cgroup v2 subtree);
//! 2. start the command (stdio inherited, or tiny pipes for `--tiny-pipe`)
//!    and wait for exactly its pid, forwarding SIGINT and SIGTERM. While it
//!    runs, zombies handed to this process (a helper that double-forked and
//!    then exited) are collected as they appear, so a long run never piles
//!    them up, and each is remembered as a zombie leak;
//! 3. when it exits, read `/proc` (and `cgroup.procs` if active) for every
//!    descendant: live ones are leaks, and so are zombies nobody collected.
//!    Before killing live leaks, inspect allowlisted test-runner env keys and
//!    held resources. Zombies adopted by this process are reaped with
//!    `waitpid(-1, WNOHANG)`;
//! 4. with `--kill-orphans`, SIGTERM then SIGKILL (or `cgroup.kill`) whatever
//!    is still alive.
//!
//! Every signal to a descendant goes through a pidfd, after a check that the
//! process behind it is the one that was read from `/proc` and is still below
//! this process (or inside its ephemeral cgroup).
//!
//! On timeout, a deadlock autopsy snapshots blocked syscalls, `wchan`, and
//! pipe descriptors right before bounded cleanup, and the report states the
//! observed survivor count honestly.

use crate::cgroup::{CgroupHandle, CgroupSetup};
use crate::cli::Options;
use crate::procfs::{self, Proc};
use crate::report::{DeadlockAutopsy, Leak, Report, State, TimelineEvent};
use crate::sys::{self, PidFdOpen, Reaped, WaitStatus};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// How often the wait loop looks at the command and the clock.
const WAIT_POLL: Duration = Duration::from_millis(2);
/// How often the audit and the kill loops rescan `/proc`.
const SCAN_POLL: Duration = Duration::from_millis(5);
/// How long after SIGKILL subreap keeps waiting for the kernel to finish.
const KILL_SETTLE: Duration = Duration::from_millis(2000);
/// How long the final flush of the command's pipes may take.
const DRAIN_WAIT: Duration = Duration::from_millis(200);
/// The pipe size asked for with `--tiny-pipe`; the kernel raises it to one page.
const TINY_PIPE_BYTES: usize = 4096;
/// The least time between two looks at `/proc` for adopted zombies while the
/// command runs. A look costs a read of the whole process table.
const ORPHAN_SWEEP_MIN: Duration = Duration::from_millis(100);

/// A process for the life of the machine: its pid and its start time.
type Ident = (u32, u64);

/// `now + span`, or `None` (never) if that is past what an `Instant` can hold.
fn after(span: Duration) -> Option<Instant> {
    Instant::now().checked_add(span)
}

/// True once `deadline` has come; a `None` deadline never does.
fn reached(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy)]
enum Outcome {
    Exited(ExitStatus),
    TimedOut,
}

/// Reaps adopted children, signals descendants, records monotonic timeline
/// transitions, and remembers what happened to each process.
#[allow(
    clippy::struct_excessive_bools,
    reason = "tracker carries independent supervision switches"
)]
struct Tracker {
    me: u32,
    /// The command's own pid: not an orphan, never swept.
    command: u32,
    started: Instant,
    reaped: usize,
    signalled: BTreeSet<Ident>,
    statuses: BTreeMap<u32, String>,
    /// Adopted zombies collected while the command was still running.
    mid_run: Vec<Leak>,
    /// Set once the kernel answered `ENOSYS` to `pidfd_open` (before 5.3).
    pidfd_missing: bool,
    /// Read `/proc/<pid>/cmdline` into the report. Off unless `--show-args`.
    show_args: bool,
    /// Inspect safe resource summary on live leaks before cleanup.
    inspect_resources: bool,
    /// Include raw file/lock/GPU paths in resource forensics (`--show-resources`).
    show_resources: bool,
    /// Optional ephemeral cgroup v2 confining this run.
    cgroup: Option<CgroupHandle>,
    /// Whether `cgroup.kill` was invoked during hard cleanup.
    killed_via_cgroup: bool,
    /// Monotonic supervisor-observed lifecycle events.
    timeline: Vec<TimelineEvent>,
}

impl Tracker {
    fn new(me: u32, command: u32, started: Instant) -> Self {
        Tracker {
            me,
            command,
            started,
            reaped: 0,
            signalled: BTreeSet::new(),
            statuses: BTreeMap::new(),
            mid_run: Vec::new(),
            pidfd_missing: false,
            show_args: false,
            inspect_resources: true,
            show_resources: false,
            cgroup: None,
            killed_via_cgroup: false,
            timeline: Vec::new(),
        }
    }

    fn record(&mut self, event: &str, detail: String) {
        self.timeline.push(TimelineEvent {
            offset_ms: elapsed_ms(self.started),
            event: event.to_owned(),
            detail,
        });
    }

    /// Collects every child that has exited, without blocking.
    fn reap(&mut self) -> Result<(), String> {
        loop {
            match sys::reap_any().map_err(|e| format!("waitpid failed: {e}"))? {
                Reaped::Child(pid, status) => {
                    let how = describe(status);
                    self.reaped = self.reaped.saturating_add(1);
                    self.statuses.insert(pid, how.clone());
                    self.record("reaped", format!("reaped pid {pid} ({how})"));
                }
                Reaped::NoneReady | Reaped::NoChildren => return Ok(()),
            }
        }
    }

    /// While the command runs: collects each zombie that was handed to this
    /// process, naming only that pid (never `waitpid(-1)`, which would also
    /// take the command's own status before `try_wait` could).
    fn sweep_orphans(&mut self) -> Result<(), String> {
        let (me, command) = (self.me, self.command);
        let all = procfs::snapshot().map_err(|e| format!("cannot read /proc: {e}"))?;
        for p in all
            .iter()
            .filter(|p| p.ppid == me && p.pid != command && p.is_zombie())
        {
            let mut leak = leak_of(p, self.show_args, false, false);
            match sys::reap_pid(p.pid).map_err(|e| format!("waitpid failed: {e}"))? {
                Reaped::Child(pid, status) => {
                    let how = describe(status);
                    self.reaped = self.reaped.saturating_add(1);
                    self.statuses.insert(pid, how.clone());
                    self.record(
                        "orphan_zombie_reaped",
                        format!("reaped adopted zombie pid {pid} ({}, {how})", p.comm),
                    );
                    leak.wait_status = Some(how);
                    self.mid_run.push(leak);
                }
                Reaped::NoneReady | Reaped::NoChildren => {}
            }
        }
        Ok(())
    }

    /// Every descendant of this process (plus any process inside the ephemeral
    /// cgroup v2 subtree, if active), live and zombie.
    fn descendants(&self) -> Result<Vec<Proc>, String> {
        let all = procfs::snapshot().map_err(|e| format!("cannot read /proc: {e}"))?;
        let mut found = procfs::descendants(&all, self.me);
        if let Some(cg) = &self.cgroup
            && let Ok(cg_pids) = cg.read_procs()
        {
            let mut seen: BTreeSet<u32> = found.iter().map(|p| p.pid).collect();
            for pid in cg_pids {
                if pid != self.me
                    && seen.insert(pid)
                    && let Some(p) = procfs::read_proc(pid)
                {
                    found.push(p);
                }
            }
        }
        Ok(found)
    }

    fn live(&self) -> Result<Vec<Proc>, String> {
        Ok(self
            .descendants()?
            .into_iter()
            .filter(|p| !p.is_zombie())
            .collect())
    }

    fn in_cgroup(&self, pid: u32) -> bool {
        self.cgroup
            .as_ref()
            .and_then(|cg| cg.read_procs().ok())
            .is_some_and(|pids| pids.contains(&pid))
    }

    /// True if `p.pid` is, right now, still the process that was read as `p`
    /// (same start time) and still belongs to this supervised tree.
    fn is_same_descendant(&self, p: &Proc) -> bool {
        procfs::read_proc(p.pid).is_some_and(|now| {
            now.starttime == p.starttime
                && (procfs::is_below(&now, self.me) || self.in_cgroup(p.pid))
        })
    }

    /// Sends each signal to `p` and says whether any was delivered.
    fn signal_one(&mut self, p: &Proc, sigs: &[i32]) -> bool {
        if !self.pidfd_missing {
            match sys::pidfd_open(p.pid) {
                Ok(PidFdOpen::Opened(fd)) => {
                    if !self.is_same_descendant(p) {
                        return false;
                    }
                    let mut delivered = false;
                    for &sig in sigs {
                        delivered |= matches!(sys::pidfd_send_signal(&fd, sig), Ok(true));
                    }
                    return delivered;
                }
                Ok(PidFdOpen::Gone) | Err(_) => return false,
                Ok(PidFdOpen::Unsupported) => self.pidfd_missing = true,
            }
        }
        let mut delivered = false;
        for &sig in sigs {
            if self.is_same_descendant(p) {
                delivered |= matches!(sys::send_signal(p.pid, sig), Ok(true));
            }
        }
        delivered
    }

    /// Sends each signal in turn to every process in `targets`.
    fn signal(&mut self, targets: &[Proc], sigs: &[i32], label: &str) {
        for p in targets {
            if self.signal_one(p, sigs) {
                self.signalled.insert(p.ident());
                self.record(
                    "signal_sent",
                    format!("sent {label} to pid {} ({})", p.pid, p.comm),
                );
            }
        }
    }

    /// Snapshots live descendants right before timeout cleanup and analyzes
    /// pipe/wait deadlock cycles and `--pipe-delay-ms` stalls.
    fn deadlock_autopsy(
        &mut self,
        held_subreap_pipes: &[(u64, &'static str)],
    ) -> Result<DeadlockAutopsy, String> {
        let mut live = self.live()?;
        live.sort_unstable_by_key(|p| p.pid);
        let blocked: Vec<_> = live.iter().map(procfs::snapshot_blocked_proc).collect();
        let autopsy = procfs::analyze_deadlock(&blocked, held_subreap_pipes);
        if autopsy.detected {
            self.record(
                "deadlock_autopsy",
                format!("deadlock autopsy ({}): {}", autopsy.kind, autopsy.summary),
            );
        } else {
            self.record(
                "deadlock_autopsy",
                format!(
                    "deadlock autopsy inspected {} live descendant(s); no pipe/wait cycle detected",
                    autopsy.processes.len()
                ),
            );
        }
        Ok(autopsy)
    }

    /// SIGTERM (and SIGCONT, so a stopped process can act on it), a bounded
    /// wait, then `cgroup.kill` (if active) and SIGKILL until nothing below
    /// this process is alive or the settle budget runs out.
    fn kill_tree(&mut self, term_wait: Duration) -> Result<(), String> {
        let term_end = after(term_wait);
        let mut termed = BTreeSet::new();
        loop {
            self.reap()?;
            let live = self.live()?;
            if live.is_empty() {
                return self.reap();
            }
            let fresh: Vec<Proc> = live
                .into_iter()
                .filter(|p| termed.insert(p.ident()))
                .collect();
            self.signal(&fresh, &[sys::SIGTERM, sys::SIGCONT], "SIGTERM+SIGCONT");
            if reached(term_end) {
                break;
            }
            thread::sleep(SCAN_POLL);
        }
        let kill_end = after(KILL_SETTLE);
        loop {
            self.reap()?;
            let live = self.live()?;
            let cg_populated = self
                .cgroup
                .as_ref()
                .is_some_and(|cg| cg.is_populated() == Some(true));
            if (live.is_empty() && !cg_populated) || reached(kill_end) {
                break;
            }
            if let Some(cg) = &self.cgroup
                && matches!(cg.kill_all(), Ok(true))
            {
                if !self.killed_via_cgroup {
                    self.killed_via_cgroup = true;
                    self.record(
                        "cgroup_kill",
                        String::from("invoked cgroup.kill on subtree"),
                    );
                }
                for p in &live {
                    self.signalled.insert(p.ident());
                }
            }
            self.signal(&live, &[sys::SIGKILL], "SIGKILL");
            thread::sleep(SCAN_POLL);
        }
        self.reap()
    }

    /// Looks at what the command left behind. Returns the leaks (with
    /// allowlisted test attribution and held-resource forensics inspected on
    /// live survivors before cleanup) and how many processes settled within
    /// the grace window.
    fn audit(&mut self, grace: Duration) -> Result<(Vec<Leak>, usize), String> {
        let first = self.descendants()?;
        let mut leaks: BTreeMap<Ident, Leak> = BTreeMap::new();
        let mut live_at_exit: BTreeSet<Ident> = BTreeSet::new();
        for p in &first {
            if p.is_zombie() {
                leaks.insert(p.ident(), leak_of(p, self.show_args, false, false));
            } else {
                live_at_exit.insert(p.ident());
            }
        }
        let deadline = after(grace);
        let last = loop {
            self.reap()?;
            let now = self.descendants()?;
            let any_live = now.iter().any(|p| !p.is_zombie());
            if !any_live || reached(deadline) || !sys::pending_signals_empty() {
                break now;
            }
            thread::sleep(SCAN_POLL);
        };
        for p in &last {
            // A process that was running when the command exited and has
            // since ended on its own, its status waiting here for us, is a
            // clean shutdown, not a leak; the reap below collects it.
            if p.is_zombie() && p.ppid == self.me && live_at_exit.contains(&p.ident()) {
                continue;
            }
            let fresh = leak_of(
                p,
                self.show_args,
                self.inspect_resources,
                self.show_resources,
            );
            let slot = leaks.entry(p.ident()).or_insert_with(|| fresh.clone());
            if !p.is_zombie() {
                *slot = fresh;
            }
        }
        self.reap()?;
        let settled = live_at_exit
            .iter()
            .filter(|id| !leaks.contains_key(id))
            .count();
        let found_leaks: Vec<Leak> = leaks.into_values().collect();
        let live_count = found_leaks
            .iter()
            .filter(|l| l.state == State::Live)
            .count();
        let zombie_count = found_leaks
            .iter()
            .filter(|l| l.state == State::Zombie)
            .count();
        if settled > 0 {
            self.record(
                "grace_settled",
                format!("{settled} descendant(s) exited within grace window"),
            );
        }
        self.record(
            "audit_snapshot",
            format!("audit found {live_count} live, {zombie_count} zombie descendant(s)"),
        );
        Ok((found_leaks, settled))
    }
}

fn leak_of(p: &Proc, show_args: bool, inspect_resources: bool, show_resources: bool) -> Leak {
    let is_live = !p.is_zombie();
    let mut metadata_complete = true;
    Leak {
        pid: p.pid,
        starttime: p.starttime,
        ppid: p.ppid,
        state: if is_live { State::Live } else { State::Zombie },
        comm: p.comm.clone(),
        // Arguments stay out of the process unless the report will show them.
        // A zombie has no command line to read; its pid may be reused soon.
        cmdline: if show_args && is_live {
            procfs::cmdline(p.pid, &mut metadata_complete)
        } else {
            String::new()
        },
        // Allowlisted env keys only; zombies have no readable /proc/<pid>/environ.
        attributed_test: if is_live {
            procfs::read_attributed_test(p.pid, &mut metadata_complete)
        } else {
            None
        },
        metadata_complete,
        resources: if is_live && inspect_resources {
            Some(procfs::inspect_resources(
                p.pid,
                p.starttime,
                show_resources,
            ))
        } else {
            None
        },
        terminated: false,
        wait_status: None,
    }
}

fn describe(status: WaitStatus) -> String {
    match status {
        WaitStatus::Exited(code) => format!("exited {code}"),
        WaitStatus::Signaled(sig) => format!("signaled {sig}"),
        WaitStatus::Other(raw) => format!("status {raw}"),
    }
}

/// The two reader threads of `--tiny-pipe`, with the handles that cancel
/// their start delay and report that they have reached end of file.
struct Drains {
    cancel: Vec<mpsc::Sender<()>>,
    done: Vec<mpsc::Receiver<()>>,
}

impl Drains {
    fn start(out: io::PipeReader, err: io::PipeReader, delay: Duration) -> Self {
        let (c1, d1) = spawn_drain(out, false, delay);
        let (c2, d2) = spawn_drain(err, true, delay);
        Drains {
            cancel: vec![c1, c2],
            done: vec![d1, d2],
        }
    }

    /// The command is over: stop holding back the readers.
    fn release(&mut self) {
        self.cancel.clear();
    }

    /// Waits a short, bounded time for the readers to flush what is buffered.
    fn finish(&mut self) {
        self.release();
        let end = after(DRAIN_WAIT);
        for rx in &self.done {
            let left = end.map_or(DRAIN_WAIT, |e| e.saturating_duration_since(Instant::now()));
            if rx.recv_timeout(left).is_err() {
                break;
            }
        }
    }
}

/// Copies a pipe to this process's stdout or stderr until end of file, after
/// the delay. The delay ends early when the sender is dropped or used.
fn spawn_drain(
    mut src: io::PipeReader,
    to_stderr: bool,
    delay: Duration,
) -> (mpsc::Sender<()>, mpsc::Receiver<()>) {
    let (cancel_tx, cancel_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    thread::spawn(move || {
        cancel_rx.recv_timeout(delay).ok();
        let mut buf = [0u8; 4096];
        let mut sink_open = true;
        loop {
            match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if sink_open && let Some(chunk) = buf.get(..n) {
                        sink_open = forward(to_stderr, chunk).is_ok();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        done_tx.send(()).ok();
    });
    (cancel_tx, done_rx)
}

fn forward(to_stderr: bool, chunk: &[u8]) -> io::Result<()> {
    if to_stderr {
        let mut h = io::stderr().lock();
        h.write_all(chunk)?;
        h.flush()
    } else {
        let mut h = io::stdout().lock();
        h.write_all(chunk)?;
        h.flush()
    }
}

/// Waits for the command, forwarding SIGINT and SIGTERM to it and, while it
/// runs, collecting zombies that were handed to this process.
fn wait_for_command(
    child: &mut Child,
    deadline: Option<Instant>,
    tracker: &mut Tracker,
) -> Result<Outcome, String> {
    let child_pid = child.id();
    let mut last_sweep: Option<Instant> = None;
    loop {
        for sig in sys::take_pending_signals() {
            tracker.record(
                "signal_forwarded",
                format!("forwarded signal {sig} to command pid {child_pid}"),
            );
            sys::send_signal(child_pid, sig).ok();
        }
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Outcome::Exited(status)),
            Ok(None) => {}
            Err(e) => return Err(format!("waiting for the command failed: {e}")),
        }
        if reached(deadline) {
            return Ok(Outcome::TimedOut);
        }
        if sys::child_event_pending() && last_sweep.is_none_or(|t| t.elapsed() >= ORPHAN_SWEEP_MIN)
        {
            sys::take_child_event();
            tracker.sweep_orphans().ok();
            last_sweep = Some(Instant::now());
        }
        thread::sleep(WAIT_POLL);
    }
}

struct TinyPipes {
    drains: Drains,
    capacity: usize,
    held_pipes: Vec<(u64, &'static str)>,
}

fn setup_tiny_pipes(cmd: &mut Command, pipe_delay_ms: u64) -> Result<TinyPipes, String> {
    let (out_r, out_w) = io::pipe().map_err(|e| format!("cannot create a pipe: {e}"))?;
    let (err_r, err_w) = io::pipe().map_err(|e| format!("cannot create a pipe: {e}"))?;
    let capacity = sys::set_pipe_size(&out_r, TINY_PIPE_BYTES)
        .map_err(|e| format!("cannot shrink a pipe (F_SETPIPE_SZ): {e}"))?;
    sys::set_pipe_size(&err_r, TINY_PIPE_BYTES)
        .map_err(|e| format!("cannot shrink a pipe (F_SETPIPE_SZ): {e}"))?;
    let mut held_pipes = Vec::new();
    if pipe_delay_ms > 0 {
        if let Some(ino) = procfs::pipe_inode_of_fd(out_r.as_raw_fd()) {
            held_pipes.push((ino, "stdout"));
        }
        if let Some(ino) = procfs::pipe_inode_of_fd(err_r.as_raw_fd()) {
            held_pipes.push((ino, "stderr"));
        }
    }
    cmd.stdout(Stdio::from(out_w)).stderr(Stdio::from(err_w));
    let drains = Drains::start(out_r, err_r, Duration::from_millis(pipe_delay_ms));
    Ok(TinyPipes {
        drains,
        capacity,
        held_pipes,
    })
}

fn init_supervisor() -> Result<(), String> {
    procfs::snapshot().map_err(|e| format!("cannot read /proc: {e}"))?;
    sys::set_child_subreaper().map_err(|e| {
        format!("cannot become a subreaper (PR_SET_CHILD_SUBREAPER, Linux 3.4 or later): {e}")
    })?;
    if !sys::child_subreaper_enabled().unwrap_or(false) {
        return Err(String::from(
            "the kernel did not accept PR_SET_CHILD_SUBREAPER",
        ));
    }
    sys::forward_signals().map_err(|e| format!("cannot install the signal handlers: {e}"))?;
    sys::watch_children().map_err(|e| format!("cannot install the SIGCHLD handler: {e}"))
}

fn finish_outcome(
    opts: &Options,
    outcome: Outcome,
    tracker: &mut Tracker,
    drains: Option<&mut Drains>,
    held_pipes: &[(u64, &'static str)],
    report: &mut Report,
) -> Result<(), String> {
    match outcome {
        Outcome::TimedOut => {
            report.timed_out = true;
            report.cleanup_requested = true;
            tracker.record(
                "timeout_expired",
                format!(
                    "timeout expired after {} ms",
                    opts.timeout_ms.unwrap_or_default()
                ),
            );
            // Run deadlock autopsy before killing the tree and before releasing
            // held `--pipe-delay-ms` readers so stalls are captured intact.
            if opts.deadlock_autopsy {
                report.deadlock_autopsy = Some(tracker.deadlock_autopsy(held_pipes)?);
            }
            tracker.kill_tree(Duration::from_millis(opts.kill_wait_ms))?;
        }
        Outcome::Exited(status) => {
            if let Some(d) = drains {
                d.release();
            }
            report.command_exit = status.code();
            report.command_signal = status.signal();
            let exit_desc = match (status.code(), status.signal()) {
                (_, Some(sig)) => format!("command killed by signal {sig}"),
                (Some(code), None) => format!("command exited {code}"),
                (None, None) => String::from("command ended"),
            };
            tracker.record("command_exited", exit_desc);
            let (mut leaks, settled) = tracker.audit(Duration::from_millis(opts.grace_ms))?;
            report.settled = settled;
            if opts.kill_orphans && leaks.iter().any(|l| l.state == State::Live) {
                report.cleanup_requested = true;
                tracker.kill_tree(Duration::from_millis(opts.kill_wait_ms))?;
            }
            for l in &mut leaks {
                l.terminated = tracker.signalled.contains(&(l.pid, l.starttime));
                l.wait_status = tracker.statuses.get(&l.pid).cloned();
            }
            // Zombies collected mid-run are already complete (and a pid may
            // have been reused since, so they are not looked up again).
            leaks.append(&mut tracker.mid_run);
            if opts.ignore_zombies {
                let before = leaks.len();
                leaks.retain(|l| l.state != State::Zombie);
                report.ignored_zombies = before.saturating_sub(leaks.len());
            }
            report.leaks = leaks;
        }
    }
    Ok(())
}

/// Runs the command described by `opts` and returns what happened.
///
/// An `Err` is a setup failure (exit code 2), not a verdict on the command.
pub(crate) fn run(opts: &Options) -> Result<Report, String> {
    let me = std::process::id();
    init_supervisor()?;

    let (program, args) = opts.command.split_first().ok_or("no command given")?;
    let mut cmd = Command::new(program);
    cmd.args(args);

    let mut active_cgroup = None;
    let mut unavailable_cgroup = None;
    match CgroupHandle::setup(opts.cgroup, me, opts.cgroup_root.as_deref())? {
        CgroupSetup::Off => {}
        CgroupSetup::Active { handle, procs_fd } => {
            sys::bind_child_to_cgroup(&mut cmd, procs_fd);
            active_cgroup = Some(handle);
        }
        CgroupSetup::Unavailable(cg_rep) => unavailable_cgroup = Some(cg_rep),
    }

    let mut tiny = if opts.tiny_pipe {
        Some(setup_tiny_pipes(&mut cmd, opts.pipe_delay_ms)?)
    } else {
        None
    };

    let started = Instant::now();
    let spawned = cmd.spawn();
    // Our copies of the pipes' write ends (and cgroup.procs fd) go with `cmd`.
    drop(cmd);
    let mut child =
        spawned.map_err(|e| format!("cannot run `{}`: {e}", program.to_string_lossy()))?;
    let child_pid = child.id();

    let deadline = opts
        .timeout_ms
        .and_then(|ms| started.checked_add(Duration::from_millis(ms)));
    let mut tracker = Tracker::new(me, child_pid, started);
    tracker.show_args = opts.show_args;
    tracker.inspect_resources = opts.resources;
    tracker.show_resources = opts.show_resources;
    if let Some(cg) = active_cgroup {
        tracker.record(
            "cgroup_attached",
            format!(
                "attached child pid {child_pid} to cgroup {}",
                crate::report::proc_text(cg.path().as_os_str().as_encoded_bytes())
            ),
        );
        tracker.cgroup = Some(cg);
    }
    tracker.record("started", format!("command started (pid {child_pid})"));

    let outcome = wait_for_command(&mut child, deadline, &mut tracker)?;
    let mut report = Report {
        command_pid: child_pid,
        timeout_ms: opts.timeout_ms,
        pipe_capacity: tiny.as_ref().map(|t| t.capacity),
        ..Report::default()
    };
    let held_pipes: Vec<(u64, &'static str)> = tiny
        .as_ref()
        .map(|t| t.held_pipes.clone())
        .unwrap_or_default();
    finish_outcome(
        opts,
        outcome,
        &mut tracker,
        tiny.as_mut().map(|t| &mut t.drains),
        &held_pipes,
        &mut report,
    )?;

    report.live_after = tracker.live()?.iter().map(Proc::ident).collect();
    report.survivors = report.live_after.len();
    report.reaped = tracker.reaped;
    report.killed = tracker.signalled.len();
    if let Some(cg) = tracker.cgroup.as_mut() {
        report.cgroup = Some(cg.finish(tracker.killed_via_cgroup));
    } else if let Some(cg_rep) = unavailable_cgroup {
        report.cgroup = Some(cg_rep);
    }
    if let Some(t) = tiny.as_mut() {
        t.drains.finish();
    }
    report.elapsed_ms = elapsed_ms(started);
    tracker.record(
        "finished",
        format!(
            "finished (exit {}, {} survivor(s))",
            report.exit_code(),
            report.survivors
        ),
    );
    report.timeline = tracker.timeline;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn sleeper() -> Child {
        Command::new("sleep").arg("30").spawn().unwrap()
    }

    fn seen(child: &Child) -> Proc {
        procfs::read_proc(child.id()).unwrap()
    }

    fn assert_alive(child: &mut Child) {
        assert!(child.try_wait().unwrap().is_none(), "it was signalled");
    }

    fn assert_killed_by(child: &mut Child, sig: i32) {
        assert_eq!(child.wait().unwrap().signal(), Some(sig));
    }

    fn trackers(me: u32) -> [Tracker; 2] {
        let now = Instant::now();
        let mut by_pid = Tracker::new(me, 0, now);
        by_pid.pidfd_missing = true;
        [Tracker::new(me, 0, now), by_pid]
    }

    #[test]
    fn a_descendant_with_the_recorded_start_time_is_signalled() {
        for mut tracker in trackers(std::process::id()) {
            let mut child = sleeper();
            let p = seen(&child);
            assert!(tracker.signal_one(&p, &[sys::SIGTERM, sys::SIGCONT]));
            assert_killed_by(&mut child, sys::SIGTERM);
        }
    }

    #[test]
    fn a_reused_pid_is_not_signalled() {
        for mut tracker in trackers(std::process::id()) {
            let mut child = sleeper();
            let mut p = seen(&child);
            p.starttime = p.starttime.saturating_add(1);
            assert!(!tracker.signal_one(&p, &[sys::SIGKILL]));
            assert_alive(&mut child);
            p.starttime = p.starttime.saturating_sub(2);
            assert!(!tracker.signal_one(&p, &[sys::SIGKILL]));
            assert_alive(&mut child);
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    #[test]
    fn a_process_outside_the_tree_is_not_signalled() {
        let stranger = u32::MAX - 1;
        for mut tracker in trackers(stranger) {
            let mut child = sleeper();
            let p = seen(&child);
            assert!(!tracker.signal_one(&p, &[sys::SIGKILL]));
            assert_alive(&mut child);
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    #[test]
    fn an_exited_and_reaped_process_is_not_signalled() {
        for mut tracker in trackers(std::process::id()) {
            let mut child = Command::new("true").spawn().unwrap();
            let p = seen(&child);
            child.wait().unwrap();
            assert!(!tracker.signal_one(&p, &[sys::SIGTERM]));
        }
    }

    #[test]
    fn a_grandchild_is_reached_through_its_pidfd() {
        use std::process::Stdio;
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
        let p = procfs::read_proc(grandchild).unwrap();
        assert_ne!(p.ppid, me, "two levels down");
        let mut tracker = Tracker::new(me, 0, Instant::now());
        assert!(tracker.signal_one(&p, &[sys::SIGKILL]));
        assert_eq!(shell.wait().unwrap().code(), Some(0));
        assert!(procfs::read_proc(grandchild).is_none_or(|q| q.is_zombie()));
    }

    #[test]
    fn signalled_processes_are_counted_once_per_start_time() {
        let mut tracker = Tracker::new(std::process::id(), 0, Instant::now());
        let mut child = sleeper();
        let p = seen(&child);
        tracker.signal(std::slice::from_ref(&p), &[sys::SIGKILL], "SIGKILL");
        let mut later = p.clone();
        later.starttime = later.starttime.saturating_add(1);
        tracker.signal(&[later], &[sys::SIGKILL], "SIGKILL");
        assert_eq!(tracker.signalled, BTreeSet::from([p.ident()]));
        child.wait().unwrap();
    }
}
