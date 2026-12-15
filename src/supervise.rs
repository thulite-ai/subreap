//! Runs the command as a subreaper, waits for it and audits what it left.
//!
//! The order of a run:
//!
//! 1. become a child subreaper, so every descendant whose parent dies is
//!    handed to this process instead of to init;
//! 2. start the command (stdio inherited, or tiny pipes for `--tiny-pipe`)
//!    and wait for exactly its pid, forwarding SIGINT and SIGTERM. While it
//!    runs, zombies handed to this process (a helper that double-forked and
//!    then exited) are collected as they appear, so a long run never piles
//!    them up, and each is remembered as a zombie leak;
//! 3. when it exits, read `/proc` for every descendant: live ones are
//!    leaks, and so are zombies nobody collected. Zombies adopted by this
//!    process are reaped with `waitpid(-1, WNOHANG)`;
//! 4. with `--kill-orphans`, SIGTERM then SIGKILL whatever is still alive.
//!
//! Every signal to a descendant goes through a pidfd, after a check that the
//! process behind it is the one that was read from `/proc` and is still below
//! this process (see `Tracker::signal_one`).
//!
//! A timeout skips the audit: the whole tree is killed and the verdict is the
//! timeout itself.

use crate::cli::Options;
use crate::procfs::{self, Proc};
use crate::report::{Leak, Report, State};
use crate::sys::{self, PidFdOpen, Reaped, WaitStatus};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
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

enum Outcome {
    Exited(ExitStatus),
    TimedOut,
}

/// Reaps adopted children, signals descendants and remembers what happened to
/// each.
struct Tracker {
    me: u32,
    /// The command's own pid: not an orphan, never swept.
    command: u32,
    reaped: usize,
    signalled: BTreeSet<Ident>,
    statuses: BTreeMap<u32, String>,
    /// Adopted zombies collected while the command was still running.
    mid_run: Vec<Leak>,
    /// Set once the kernel answered `ENOSYS` to `pidfd_open` (before 5.3).
    pidfd_missing: bool,
    /// Read `/proc/<pid>/cmdline` into the report. Off unless `--show-args`.
    show_args: bool,
}

impl Tracker {
    fn new(me: u32, command: u32) -> Self {
        Tracker {
            me,
            command,
            reaped: 0,
            signalled: BTreeSet::new(),
            statuses: BTreeMap::new(),
            mid_run: Vec::new(),
            pidfd_missing: false,
            show_args: false,
        }
    }

    /// Collects every child that has exited, without blocking.
    fn reap(&mut self) -> Result<(), String> {
        loop {
            match sys::reap_any().map_err(|e| format!("waitpid failed: {e}"))? {
                Reaped::Child(pid, status) => {
                    self.reaped = self.reaped.saturating_add(1);
                    self.statuses.insert(pid, describe(status));
                }
                Reaped::NoneReady | Reaped::NoChildren => return Ok(()),
            }
        }
    }

    /// While the command runs: collects each zombie that was handed to this
    /// process, naming only that pid (never `waitpid(-1)`, which would also
    /// take the command's own status before `try_wait` could). A zombie keeps
    /// its pid until it is collected, so the number cannot belong to anyone
    /// else. Each one is kept as a zombie leak, as it would have been had it
    /// stayed until the audit.
    fn sweep_orphans(&mut self) -> Result<(), String> {
        let all = procfs::snapshot().map_err(|e| format!("cannot read /proc: {e}"))?;
        for p in all
            .iter()
            .filter(|p| p.ppid == self.me && p.pid != self.command && p.is_zombie())
        {
            let mut leak = leak_of(p, self.show_args);
            match sys::reap_pid(p.pid).map_err(|e| format!("waitpid failed: {e}"))? {
                Reaped::Child(pid, status) => {
                    let how = describe(status);
                    self.reaped = self.reaped.saturating_add(1);
                    self.statuses.insert(pid, how.clone());
                    leak.wait_status = Some(how);
                    self.mid_run.push(leak);
                }
                Reaped::NoneReady | Reaped::NoChildren => {}
            }
        }
        Ok(())
    }

    /// Every descendant of this process, live and zombie.
    fn descendants(&self) -> Result<Vec<Proc>, String> {
        let all = procfs::snapshot().map_err(|e| format!("cannot read /proc: {e}"))?;
        Ok(procfs::descendants(&all, self.me))
    }

    fn live(&self) -> Result<Vec<Proc>, String> {
        Ok(self
            .descendants()?
            .into_iter()
            .filter(|p| !p.is_zombie())
            .collect())
    }

    /// True if `p.pid` is, right now, still the process that was read as `p`
    /// (same start time) and still has this process among its ancestors.
    fn is_same_descendant(&self, p: &Proc) -> bool {
        procfs::read_proc(p.pid)
            .is_some_and(|now| now.starttime == p.starttime && procfs::is_below(&now, self.me))
    }

    /// Sends each signal to `p` and says whether any was delivered.
    ///
    /// A pid read from `/proc` may be reused before a signal is sent. So:
    ///
    /// 1. open a pidfd on whatever holds the pid now (`pidfd_open`);
    /// 2. only then read the process again and require the same start time
    ///    and an ancestry that still leads here; otherwise drop the pidfd and
    ///    send nothing;
    /// 3. send through the pidfd, which reaches that process or fails with
    ///    `ESRCH`, whoever holds the pid number by then.
    ///
    /// Only where `pidfd_open` does not exist (`ENOSYS`, Linux before 5.3)
    /// does it fall back to `kill(2)` by number, repeating the check right
    /// before each call. Any other `pidfd_open` error leaves the process
    /// unsignalled.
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
    fn signal(&mut self, targets: &[Proc], sigs: &[i32]) {
        for p in targets {
            if self.signal_one(p, sigs) {
                self.signalled.insert(p.ident());
            }
        }
    }

    /// SIGTERM (and SIGCONT, so a stopped process can act on it), a bounded
    /// wait, then SIGKILL until nothing below this process is alive.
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
            self.signal(&fresh, &[sys::SIGTERM, sys::SIGCONT]);
            if reached(term_end) {
                break;
            }
            thread::sleep(SCAN_POLL);
        }
        let kill_end = after(KILL_SETTLE);
        loop {
            self.reap()?;
            let live = self.live()?;
            if live.is_empty() || reached(kill_end) {
                break;
            }
            self.signal(&live, &[sys::SIGKILL]);
            thread::sleep(SCAN_POLL);
        }
        self.reap()
    }

    /// Looks at what the command left behind. Returns the leaks and how many
    /// processes were alive at the command's exit but ended inside the grace.
    fn audit(&mut self, grace: Duration) -> Result<(Vec<Leak>, usize), String> {
        let first = self.descendants()?;
        let mut leaks: BTreeMap<Ident, Leak> = BTreeMap::new();
        let mut live_at_exit: BTreeSet<Ident> = BTreeSet::new();
        for p in &first {
            if p.is_zombie() {
                leaks.insert(p.ident(), leak_of(p, self.show_args));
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
            let fresh = leak_of(p, self.show_args);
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
        Ok((leaks.into_values().collect(), settled))
    }
}

fn leak_of(p: &Proc, show_args: bool) -> Leak {
    Leak {
        pid: p.pid,
        starttime: p.starttime,
        ppid: p.ppid,
        state: if p.is_zombie() {
            State::Zombie
        } else {
            State::Live
        },
        comm: p.comm.clone(),
        // Arguments stay out of the process unless the report will show them.
        // A zombie has no command line to read; its pid may be reused soon.
        cmdline: if show_args && !p.is_zombie() {
            procfs::cmdline(p.pid)
        } else {
            String::new()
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
        // Only a timeout means the delay ran out; a message or a closed
        // channel means the command is over and the pipe may be read now.
        cancel_rx.recv_timeout(delay).ok();
        let mut buf = [0u8; 4096];
        let mut sink_open = true;
        loop {
            match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    // Keep reading even if our own output is gone, or the
                    // command would block on a pipe nobody empties.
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
        // Only when a child has exited since the last look, and not more
        // than every ORPHAN_SWEEP_MIN. A failed look is not fatal: whatever
        // it missed is still there for the audit.
        if sys::child_event_pending() && last_sweep.is_none_or(|t| t.elapsed() >= ORPHAN_SWEEP_MIN)
        {
            sys::take_child_event();
            tracker.sweep_orphans().ok();
            last_sweep = Some(Instant::now());
        }
        thread::sleep(WAIT_POLL);
    }
}

/// Runs the command described by `opts` and returns what happened.
///
/// An `Err` is a setup failure (exit code 2), not a verdict on the command.
pub(crate) fn run(opts: &Options) -> Result<Report, String> {
    let me = std::process::id();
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
    sys::watch_children().map_err(|e| format!("cannot install the SIGCHLD handler: {e}"))?;

    let (program, args) = opts.command.split_first().ok_or("no command given")?;
    let mut cmd = Command::new(program);
    cmd.args(args);
    let mut drains = None;
    let mut pipe_capacity = None;
    if opts.tiny_pipe {
        let (out_r, out_w) = io::pipe().map_err(|e| format!("cannot create a pipe: {e}"))?;
        let (err_r, err_w) = io::pipe().map_err(|e| format!("cannot create a pipe: {e}"))?;
        let cap_out = sys::set_pipe_size(&out_r, TINY_PIPE_BYTES)
            .map_err(|e| format!("cannot shrink a pipe (F_SETPIPE_SZ): {e}"))?;
        sys::set_pipe_size(&err_r, TINY_PIPE_BYTES)
            .map_err(|e| format!("cannot shrink a pipe (F_SETPIPE_SZ): {e}"))?;
        pipe_capacity = Some(cap_out);
        cmd.stdout(Stdio::from(out_w)).stderr(Stdio::from(err_w));
        drains = Some(Drains::start(
            out_r,
            err_r,
            Duration::from_millis(opts.pipe_delay_ms),
        ));
    }

    let started = Instant::now();
    let spawned = cmd.spawn();
    // Our copies of the pipes' write ends go with the command value; keeping
    // them open would stop the readers from ever seeing end of file.
    drop(cmd);
    let mut child =
        spawned.map_err(|e| format!("cannot run `{}`: {e}", program.to_string_lossy()))?;
    let child_pid = child.id();

    let deadline = opts
        .timeout_ms
        .and_then(|ms| started.checked_add(Duration::from_millis(ms)));
    let mut tracker = Tracker::new(me, child_pid);
    tracker.show_args = opts.show_args;
    let outcome = wait_for_command(&mut child, deadline, &mut tracker)?;
    let mut report = Report {
        timeout_ms: opts.timeout_ms,
        pipe_capacity,
        ..Report::default()
    };
    match outcome {
        Outcome::TimedOut => {
            report.timed_out = true;
            // The readers stay held back until the tree is dead, or a writer
            // stuck on a full pipe could finish in the time the kill takes.
            tracker.kill_tree(Duration::from_millis(opts.kill_wait_ms))?;
        }
        Outcome::Exited(status) => {
            if let Some(d) = drains.as_mut() {
                d.release();
            }
            report.command_exit = status.code();
            report.command_signal = status.signal();
            let (mut leaks, settled) = tracker.audit(Duration::from_millis(opts.grace_ms))?;
            report.settled = settled;
            if opts.kill_orphans && leaks.iter().any(|l| l.state == State::Live) {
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
    report.survivors = tracker.live()?.len();
    report.reaped = tracker.reaped;
    report.killed = tracker.signalled.len();
    if let Some(d) = drains.as_mut() {
        d.finish();
    }
    report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn sleeper() -> Child {
        Command::new("sleep").arg("30").spawn().unwrap()
    }

    /// The process as `/proc` shows it now, as the snapshot would have it.
    fn seen(child: &Child) -> Proc {
        procfs::read_proc(child.id()).unwrap()
    }

    fn assert_alive(child: &mut Child) {
        assert!(child.try_wait().unwrap().is_none(), "it was signalled");
    }

    fn assert_killed_by(child: &mut Child, sig: i32) {
        assert_eq!(child.wait().unwrap().signal(), Some(sig));
    }

    /// Both ways of delivering a signal: through a pidfd, and by pid where the
    /// kernel has no `pidfd_open`.
    fn trackers(me: u32) -> [Tracker; 2] {
        let mut by_pid = Tracker::new(me, 0);
        by_pid.pidfd_missing = true;
        [Tracker::new(me, 0), by_pid]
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
        // Same pid, but a start time that belongs to some earlier process:
        // what a recycled pid looks like after the second read of /proc.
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
        // The start time matches, but this tracker's pid is not an ancestor.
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
        let mut tracker = Tracker::new(me, 0);
        assert!(tracker.signal_one(&p, &[sys::SIGKILL]));
        // The shell's `wait` returns once the sleeper is gone, and it exits.
        assert_eq!(shell.wait().unwrap().code(), Some(0));
        assert!(procfs::read_proc(grandchild).is_none_or(|q| q.is_zombie()));
    }

    #[test]
    fn signalled_processes_are_counted_once_per_start_time() {
        let mut tracker = Tracker::new(std::process::id(), 0);
        let mut child = sleeper();
        let p = seen(&child);
        tracker.signal(std::slice::from_ref(&p), &[sys::SIGKILL]);
        let mut later = p.clone();
        later.starttime = later.starttime.saturating_add(1);
        tracker.signal(&[later], &[sys::SIGKILL]);
        assert_eq!(tracker.signalled, BTreeSet::from([p.ident()]));
        child.wait().unwrap();
    }
}
