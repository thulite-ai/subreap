//! What a run found, and how it is told to the person, to a script, to a
//! versioned JSON report file, or to a `thulite-evidence-v1` envelope.

use crate::cli::ExitMode;
use crate::json;
use std::fmt::Write as _;
use std::io::IsTerminal;

/// Exit code: the command succeeded but left a live or zombie descendant.
pub(crate) const EXIT_LEAK: u8 = 64;
/// Exit code: `--timeout-ms` ran out.
pub(crate) const EXIT_TIMEOUT: u8 = 65;
/// Exit code: bad command line or a setup step failed.
pub(crate) const EXIT_SETUP: u8 = 2;

/// Schema version written by `--report <FILE>`.
pub(crate) const REPORT_SCHEMA_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Live,
    Zombie,
}

impl State {
    fn word(self) -> &'static str {
        match self {
            State::Live => "live",
            State::Zombie => "zombie",
        }
    }
}

/// Reversible representation for /proc byte strings shared by every renderer.
/// Reserve a single backslash for invalid bytes. Doubling literal backslashes
/// here also keeps names embedded in summaries and timeline entries distinct.
pub(crate) fn proc_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
        for byte in chunk.invalid() {
            write!(out, "\\x{byte:02x}").ok();
        }
    }
    out
}

/// Terminal rendering for plain text, including literal backslashes.
pub(crate) fn escape_human(text: &str) -> String {
    escape_controls(&proc_text(text.as_bytes()))
}

/// Terminal rendering for strings that already contain `proc_text` escapes.
/// C1 scalars such as U+009B need a distinct spelling from raw byte 0x9b.
/// Every line starts with `subreap: `, so a CI runner finds only the commands
/// that it obeys anywhere in a line, such as `##[error]`.
pub(crate) fn escape_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (at, c) in text.char_indices() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() || json::starts_log_command(&text[at..]) => {
                write!(out, "\\x{:02x}", u32::from(c)).ok();
            }
            c if json::is_unsafe(c) => {
                write!(out, "\\u{{{:04x}}}", u32::from(c)).ok();
            }
            c => out.push(c),
        }
    }
    out
}

/// Opt-in raw resource paths shown only with `--show-resources`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResourceDetails {
    pub(crate) regular_files: Vec<String>,
    pub(crate) deleted_files: Vec<String>,
    pub(crate) gpu_devices: Vec<String>,
    pub(crate) locks: Vec<String>,
}

impl ResourceDetails {
    fn is_empty(&self) -> bool {
        self.regular_files.is_empty()
            && self.deleted_files.is_empty()
            && self.gpu_devices.is_empty()
            && self.locks.is_empty()
    }
}

/// Safe aggregate held-resource forensics for a live survivor, inspected
/// before signalling/killing.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent boolean resource flags"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResourceForensics {
    pub(crate) stdio_closed: bool,
    pub(crate) stdio_dev_null: bool,
    pub(crate) rss_kib: Option<u64>,
    pub(crate) listening_ports: Vec<String>,
    pub(crate) open_fds: usize,
    pub(crate) inherited_fds: usize,
    pub(crate) open_sockets: usize,
    pub(crate) open_locks: usize,
    pub(crate) flock_locks: usize,
    pub(crate) deleted_files: usize,
    pub(crate) gpu_devices: usize,
    pub(crate) regular_files: usize,
    pub(crate) inspection_complete: bool,
    /// Populated only when `--show-resources` was requested.
    pub(crate) details: Option<ResourceDetails>,
}

/// One live descendant snapshotted during timeout deadlock autopsy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockedProc {
    pub(crate) starttime: u64,
    pub(crate) pid: u32,
    pub(crate) ppid: u32,
    pub(crate) comm: String,
    pub(crate) state: char,
    pub(crate) syscall: Option<String>,
    pub(crate) syscall_fd: Option<u32>,
    pub(crate) wait_target_pid: Option<i32>,
    pub(crate) blocked_pipe_inode: Option<u64>,
    pub(crate) wchan: String,
    pub(crate) pipe_read_inodes: Vec<u64>,
    pub(crate) pipe_write_inodes: Vec<u64>,
}

impl BlockedProc {
    /// True if this process is merely sleeping on a timer (`nanosleep` /
    /// `clock_nanosleep`), rather than blocked on I/O, a child wait, or a lock.
    pub(crate) fn is_timer_sleep(&self) -> bool {
        self.blocked_pipe_inode.is_none()
            && (matches!(
                self.syscall.as_deref(),
                Some("clock_nanosleep" | "nanosleep")
            ) || self.wchan.contains("hrtimer_nanosleep"))
    }
}

/// Directed wait-for edge in the deadlock autopsy graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WaitEdge {
    pub(crate) from_pid: u32,
    pub(crate) to_pid: Option<u32>,
    pub(crate) relation: String,
    pub(crate) pipe_inode: Option<u64>,
}

/// Timeout deadlock autopsy snapshot and diagnosis.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeadlockAutopsy {
    pub(crate) detected: bool,
    pub(crate) kind: String,
    pub(crate) summary: String,
    pub(crate) pipes: Vec<u64>,
    pub(crate) processes: Vec<BlockedProc>,
    pub(crate) edges: Vec<WaitEdge>,
}

/// One supervisor-observed lifecycle transition at a monotonic offset from
/// command launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TimelineEvent {
    /// Structured attribution used for the local HTML view only.
    pub(crate) observed_pid: Option<u32>,
    pub(crate) offset_ms: u64,
    pub(crate) event: String,
    pub(crate) detail: String,
}

/// Optional delegated cgroup v2 containment summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CgroupReport {
    pub(crate) mode: String,
    pub(crate) active: bool,
    pub(crate) path: Option<String>,
    pub(crate) reason: Option<String>,
    pub(crate) leftover_cgroup_path: Option<String>,
    pub(crate) memory_peak_bytes: Option<u64>,
    pub(crate) pids_peak: Option<u64>,
    pub(crate) populated: Option<bool>,
    pub(crate) killed_via_cgroup: bool,
}

/// One descendant that outlived the command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Leak {
    pub(crate) pid: u32,
    /// The process's start time (`/proc/<pid>/stat` field 22): with the pid,
    /// the process itself even if the number is reused later.
    pub(crate) starttime: u64,
    /// The parent when it was seen: subreap's own pid for an adopted orphan.
    pub(crate) ppid: u32,
    pub(crate) state: State,
    pub(crate) comm: String,
    pub(crate) cmdline: String,
    pub(crate) metadata_complete: bool,
    /// Allowlisted test-runner attribution from `/proc/<pid>/environ` (live
    /// survivors only; untrusted because a process may scrub or forge its env).
    pub(crate) attributed_test: Option<String>,
    /// Held resource forensics inspected before signalling/killing (live
    /// survivors only).
    pub(crate) resources: Option<ResourceForensics>,
    /// subreap sent it a signal because of `--kill-orphans`.
    pub(crate) terminated: bool,
    /// How it ended, once subreap had collected it ("exited 0", "signaled 9").
    pub(crate) wait_status: Option<String>,
}

/// Formatting switches for human stderr output.
#[allow(
    clippy::struct_excessive_bools,
    reason = "five independent output presentation flags"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RenderOptions {
    pub(crate) show_args: bool,
    pub(crate) resources: bool,
    pub(crate) show_resources: bool,
    pub(crate) timeline: bool,
    pub(crate) color: bool,
}

/// True when stderr is an interactive terminal and `NO_COLOR` / `TERM=dumb`
/// are not set.
pub(crate) fn stderr_wants_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if std::env::var_os("TERM").is_some_and(|v| v == "dumb") {
        return false;
    }
    std::io::stderr().is_terminal()
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Report {
    pub(crate) command_pid: u32,
    pub(crate) live_after: std::collections::BTreeSet<(u32, u64)>,
    pub(crate) command_exit: Option<i32>,
    pub(crate) command_signal: Option<i32>,
    pub(crate) timed_out: bool,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) exit_mode: ExitMode,
    pub(crate) reaped: usize,
    pub(crate) killed: usize,
    /// Live descendants still running when subreap exits.
    pub(crate) survivors: usize,
    /// Zombies that `--ignore-zombies` left out of `leaks` (still reaped).
    pub(crate) ignored_zombies: usize,
    /// Descendants that were alive at command exit but ended within the grace.
    pub(crate) settled: usize,
    pub(crate) elapsed_ms: u64,
    pub(crate) pipe_capacity: Option<usize>,
    pub(crate) cleanup_requested: bool,
    pub(crate) cgroup: Option<CgroupReport>,
    pub(crate) deadlock_autopsy: Option<DeadlockAutopsy>,
    pub(crate) timeline: Vec<TimelineEvent>,
    pub(crate) leaks: Vec<Leak>,
}

impl Report {
    pub(crate) fn leaked_live(&self) -> usize {
        self.leaks.iter().filter(|l| l.state == State::Live).count()
    }

    pub(crate) fn leaked_zombies(&self) -> usize {
        self.leaks
            .iter()
            .filter(|l| l.state == State::Zombie)
            .count()
    }

    /// Raw `compat` exit code: timeout 65, signal `128 + sig`, clean 0, leak 64,
    /// or the command's own code.
    fn compat_exit_code(&self) -> u8 {
        if self.timed_out {
            return EXIT_TIMEOUT;
        }
        if let Some(sig) = self.command_signal {
            return u8::try_from(sig.saturating_add(128)).unwrap_or(255);
        }
        match self.command_exit {
            Some(0) if self.leaks.is_empty() => 0,
            Some(0) => EXIT_LEAK,
            Some(code) => u8::try_from(code).unwrap_or(1),
            None => 1,
        }
    }

    /// The process exit code according to `self.exit_mode`:
    /// - `compat` (default): 0 clean, 64 leak, 65 timeout, or command's own code.
    /// - `thulite`: 0 clean, 1 leak/timeout/command failure (2 is reserved for setup).
    pub(crate) fn exit_code(&self) -> u8 {
        let code = self.compat_exit_code();
        match self.exit_mode {
            ExitMode::Compat => code,
            ExitMode::Thulite => u8::from(code != 0),
        }
    }

    /// True when every inspected live descendant completed inspection and any
    /// requested bounded cleanup left zero observed survivors.
    pub(crate) fn is_complete(&self) -> bool {
        let all_inspected = self
            .leaks
            .iter()
            .filter(|l| l.state == State::Live)
            .all(|l| {
                l.metadata_complete && l.resources.as_ref().is_none_or(|r| r.inspection_complete)
            });
        let cleanup_ok = !self.cleanup_requested || self.survivors == 0;
        let cgroup_ok = self.cgroup.as_ref().is_none_or(|c| {
            c.active
                && c.leftover_cgroup_path.is_none()
                && (!self.cleanup_requested || c.populated == Some(false))
        });
        !self.timed_out && all_inspected && cleanup_ok && cgroup_ok
    }

    /// Backward-compatible one-line JSON report for `--json` on stderr.
    ///
    /// Preserves the v1 top-level field ordering (starting with
    /// `{"command_exit":` and ending with `"leaks":[...]}`) while adding
    /// `attributed_test`, `resources`, `cgroup`, and `deadlock_autopsy`.
    pub(crate) fn json(&self, show_args: bool, show_resources: bool) -> String {
        let mut o = String::from("{");
        self.push_core_fields(&mut o);
        if let Some(cg) = &self.cgroup {
            o.push_str("\"cgroup\":");
            push_cgroup_json(&mut o, cg);
            o.push(',');
        }
        if let Some(autopsy) = &self.deadlock_autopsy {
            o.push_str("\"deadlock_autopsy\":");
            push_autopsy_json(&mut o, autopsy);
            o.push(',');
        }
        o.push_str("\"leaks\":");
        push_leaks_json(&mut o, &self.leaks, show_args, show_resources);
        o.push('}');
        o
    }

    /// Clean versioned JSON (`schema_version: 2`) written by `--report <FILE>`.
    pub(crate) fn report_v2_json(&self, show_args: bool, show_resources: bool) -> String {
        let mut o = String::from("{");
        write!(o, "\"schema_version\":{REPORT_SCHEMA_VERSION},").ok();
        o.push_str("\"tool\":\"subreap\",\"version\":");
        json::push_string(&mut o, env!("CARGO_PKG_VERSION"));
        o.push(',');
        self.push_core_fields(&mut o);
        write!(o, "\"timeout_ms\":{},", opt(self.timeout_ms)).ok();
        o.push_str("\"cgroup\":");
        match &self.cgroup {
            Some(cg) => push_cgroup_json(&mut o, cg),
            None => o.push_str("null"),
        }
        o.push_str(",\"deadlock_autopsy\":");
        match &self.deadlock_autopsy {
            Some(autopsy) => push_autopsy_json(&mut o, autopsy),
            None => o.push_str("null"),
        }
        o.push_str(",\"timeline\":");
        push_timeline_json(&mut o, &self.timeline);
        o.push_str(",\"leaks\":");
        push_leaks_json(&mut o, &self.leaks, show_args, show_resources);
        o.push('}');
        o
    }

    /// Evidence binds observations. Elapsed time, timeline offsets and
    /// removed temporary directory names belong only in the full report.
    pub(crate) fn push_observations(&self, o: &mut String, show_args: bool, show_resources: bool) {
        o.push(',');
        self.push_counts(o);
        o.push_str(r#""leftover_cgroup_path":"#);
        json::push_opt_string(
            o,
            self.cgroup
                .as_ref()
                .and_then(|c| c.leftover_cgroup_path.as_deref()),
        );
        if let Some(cg) = &self.cgroup {
            write!(o, r#","cgroup_active":{},"cgroup_reason":"#, cg.active).ok();
            json::push_opt_string(o, cg.reason.as_deref());
        }
        if let Some(autopsy) = &self.deadlock_autopsy {
            o.push_str(r#","deadlock_autopsy":"#);
            push_autopsy_json(o, autopsy);
        }
        o.push_str(r#","leaks":"#);
        push_leaks_json(o, &self.leaks, show_args, show_resources);
    }

    fn push_counts(&self, o: &mut String) {
        write!(o, "\"command_exit\":{},", opt(self.command_exit)).ok();
        write!(o, "\"command_signal\":{},", opt(self.command_signal)).ok();
        write!(o, "\"timed_out\":{},", self.timed_out).ok();
        write!(o, "\"leaked_live\":{},", self.leaked_live()).ok();
        write!(o, "\"leaked_zombies\":{},", self.leaked_zombies()).ok();
        write!(o, "\"ignored_zombies\":{},", self.ignored_zombies).ok();
        write!(o, "\"reaped\":{},", self.reaped).ok();
        write!(o, "\"killed\":{},", self.killed).ok();
        write!(o, "\"survivors\":{},", self.survivors).ok();
        write!(o, "\"settled\":{},", self.settled).ok();
    }

    fn push_core_fields(&self, o: &mut String) {
        self.push_counts(o);
        write!(o, "\"elapsed_ms\":{},", self.elapsed_ms).ok();
        write!(o, "\"pipe_capacity\":{},", opt(self.pipe_capacity)).ok();
        write!(o, "\"exit_code\":{},", self.exit_code()).ok();
    }

    /// The summary for a person, one line per fact, each starting `subreap:`.
    ///
    /// Each `/proc`-derived string (`comm`, `cmdline`, `attributed_test`,
    /// `wchan`, and opt-in resource paths) has controls escaped.
    pub(crate) fn human(&self, opts: RenderOptions) -> String {
        let mut o = String::new();
        let pfx = paint(opts.color, "2", "subreap:");
        if self.timed_out {
            let limit = self
                .timeout_ms
                .map_or_else(String::new, |ms| format!(" ({ms} ms)"));
            let tag = paint(opts.color, "1;31", "TIMEOUT:");
            writeln!(
                o,
                "{pfx} {tag} the command did not finish within the limit{limit}; killed {}, reaped {}, {} still running; {} ms",
                count(self.killed, "process"),
                self.reaped,
                count(self.survivors, "survivor"),
                self.elapsed_ms
            )
            .ok();
            if let Some(autopsy) = &self.deadlock_autopsy {
                write_human_autopsy(&mut o, autopsy, opts.color);
            }
            if let Some(cg) = &self.cgroup {
                write_human_cgroup(&mut o, cg, opts.color);
            }
            if opts.timeline {
                write_human_timeline(&mut o, &self.timeline, opts.color);
            }
            return o;
        }
        let ended = match (self.command_exit, self.command_signal) {
            (_, Some(sig)) => format!("was killed by signal {sig}"),
            (Some(code), None) => format!("exited {code}"),
            (None, None) => String::from("ended with an unknown status"),
        };
        let ignored = if self.ignored_zombies == 0 {
            String::new()
        } else {
            format!("; ignored {}", count(self.ignored_zombies, "zombie"))
        };
        if self.leaks.is_empty() {
            let clean = paint(opts.color, "32", "no leaked processes");
            writeln!(
                o,
                "{pfx} command {ended}; {clean}{ignored}; {} ms",
                self.elapsed_ms
            )
            .ok();
        } else {
            let verdict = if self.command_exit == Some(0) && self.command_signal.is_none() {
                format!("{} ", paint(opts.color, "1;31", "LEAK:"))
            } else {
                String::new()
            };
            writeln!(
                o,
                "{pfx} {verdict}command {ended} and left {} live and {}; reaped {}, killed {}, {} still running{ignored}; {} ms",
                self.leaked_live(),
                count(self.leaked_zombies(), "zombie descendant"),
                self.reaped,
                self.killed,
                self.survivors,
                self.elapsed_ms
            )
            .ok();
            for l in &self.leaks {
                write_human_leak(&mut o, l, opts);
            }
            if !self.cleanup_requested && self.survivors > 0 {
                let mut surviving_pids: Vec<String> = self
                    .leaks
                    .iter()
                    .filter(|l| {
                        l.state == State::Live
                            && (self.live_after.contains(&(l.pid, l.starttime))
                                || (self.live_after.is_empty()
                                    && !l.terminated
                                    && l.wait_status.is_none()))
                    })
                    .map(|l| l.pid.to_string())
                    .collect();
                surviving_pids.dedup();
                if !surviving_pids.is_empty() {
                    let hint = paint(opts.color, "33", "hint:");
                    writeln!(
                        o,
                        "{pfx} {hint} rerun with --kill-orphans, or: kill {}",
                        surviving_pids.join(" ")
                    )
                    .ok();
                }
            }
        }
        if let Some(cg) = &self.cgroup {
            write_human_cgroup(&mut o, cg, opts.color);
        }
        if opts.timeline {
            write_human_timeline(&mut o, &self.timeline, opts.color);
        }
        o
    }
}

fn paint(color: bool, code: &str, text: &str) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

fn write_human_leak(o: &mut String, l: &Leak, opts: RenderOptions) {
    let pfx = paint(opts.color, "2", "subreap:");
    let safe_comm = escape_controls(&l.comm);
    let mut fate = String::new();
    if let Some(s) = &l.wait_status {
        let inner = format!("[reaped: {}]", escape_human(s));
        write!(fate, " {}", paint(opts.color, "2", &inner)).ok();
    } else if l.terminated {
        write!(fate, " {}", paint(opts.color, "2", "[signalled]")).ok();
    }
    let test_tag = match &l.attributed_test {
        Some(test) => {
            let inner = format!("[advisory test {}]", escape_controls(test));
            format!(" {}", paint(opts.color, "36", &inner))
        }
        None => String::new(),
    };
    let args = if opts.show_args {
        let words = if l.cmdline.is_empty() {
            format!("[{safe_comm}]")
        } else {
            escape_controls(&l.cmdline)
        };
        format!(" cmdline {words}")
    } else {
        String::new()
    };
    let res_tag = if opts.resources {
        l.resources
            .as_ref()
            .map(format_resource_summary)
            .map_or_else(String::new, |s| format!(" ({s})"))
    } else {
        String::new()
    };
    let state_word = if l.state == State::Live {
        paint(opts.color, "33", l.state.word())
    } else {
        paint(opts.color, "2", l.state.word())
    };
    writeln!(
        o,
        "{pfx}   {state_word} pid {} ppid {} comm {safe_comm}{test_tag}{res_tag}{args}{fate}",
        l.pid, l.ppid,
    )
    .ok();
    if opts.show_resources
        && let Some(res) = &l.resources
        && let Some(details) = &res.details
        && !details.is_empty()
    {
        let mut parts = Vec::new();
        if !details.regular_files.is_empty() {
            parts.push(format!("files=[{}]", join_escaped(&details.regular_files)));
        }
        if !details.deleted_files.is_empty() {
            parts.push(format!(
                "deleted=[{}]",
                join_escaped(&details.deleted_files)
            ));
        }
        if !details.gpu_devices.is_empty() {
            parts.push(format!("gpu=[{}]", join_escaped(&details.gpu_devices)));
        }
        if !details.locks.is_empty() {
            parts.push(format!("locks=[{}]", join_escaped(&details.locks)));
        }
        writeln!(o, "{pfx}     resources: {}", parts.join(" ")).ok();
    }
}

fn join_escaped(items: &[String]) -> String {
    items
        .iter()
        .map(|s| escape_human(s))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn format_resource_summary(r: &ResourceForensics) -> String {
    let mut parts = Vec::new();
    if r.stdio_closed {
        parts.push(String::from("closed stdio"));
    } else if r.stdio_dev_null {
        parts.push(String::from("stdio -> /dev/null"));
    }
    if let Some(kib) = r.rss_kib {
        parts.push(format_rss_kib(kib));
    }
    if !r.listening_ports.is_empty() {
        parts.push(format!("listening {}", join_escaped(&r.listening_ports)));
    } else if r.open_sockets > 0 {
        parts.push(format!(
            "{} socket{}",
            r.open_sockets,
            plural(r.open_sockets)
        ));
    }
    if r.open_locks > 0 {
        if r.flock_locks == r.open_locks {
            parts.push(format!("{} flock{}", r.flock_locks, plural(r.flock_locks)));
        } else if r.flock_locks > 0 {
            let other = r.open_locks.saturating_sub(r.flock_locks);
            parts.push(format!(
                "{} flock{}, {} other lock{}",
                r.flock_locks,
                plural(r.flock_locks),
                other,
                plural(other)
            ));
        } else {
            parts.push(format!("{} lock{}", r.open_locks, plural(r.open_locks)));
        }
    }
    if r.gpu_devices > 0 {
        parts.push(format!(
            "{} GPU device{}",
            r.gpu_devices,
            plural(r.gpu_devices)
        ));
    }
    if r.deleted_files > 0 {
        parts.push(format!(
            "{} deleted file{}",
            r.deleted_files,
            plural(r.deleted_files)
        ));
    }
    if r.inherited_fds > 0 {
        parts.push(format!(
            "{} open FDs (+{} inherited)",
            r.open_fds, r.inherited_fds
        ));
    } else {
        parts.push(format!("{} open FDs", r.open_fds));
    }
    if !r.inspection_complete {
        parts.push(String::from("partial inspection"));
    }
    parts.join(", ")
}

/// `1 run`, `2 runs`, `2 matches`, `2 entries`.
pub(crate) fn count(n: impl std::fmt::Display, what: &str) -> String {
    let n = n.to_string();
    if n == "1" {
        return format!("1 {what}");
    }
    let (stem, end) = match what.strip_suffix('y') {
        Some(stem) => (stem, "ies"),
        None if what.ends_with(['s', 'h', 'x']) => (what, "es"),
        None => (what, "s"),
    };
    format!("{n} {stem}{end}")
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Formats KiB as `N KiB RSS` below 1 MiB, or `X.Y MiB RSS` at/above 1 MiB.
#[allow(
    clippy::integer_division,
    reason = "converting KiB to decimal tenths of MiB for human display"
)]
pub(crate) fn format_rss_kib(kib: u64) -> String {
    if kib < 1024 {
        return format!("{kib} KiB RSS");
    }
    let tenths = kib.saturating_mul(10).saturating_add(512) >> 10;
    let whole = tenths / 10;
    let frac = tenths.saturating_sub(whole.saturating_mul(10));
    format!("{whole}.{frac} MiB RSS")
}

/// Formats bytes as KiB or MiB for cgroup `memory.peak` summaries.
#[allow(
    clippy::integer_division,
    reason = "converting bytes to decimal tenths of MiB for human display"
)]
fn format_bytes(bytes: u64) -> String {
    let kib = bytes >> 10;
    if kib < 1024 {
        return format!("{kib} KiB");
    }
    let tenths = kib.saturating_mul(10).saturating_add(512) >> 10;
    let whole = tenths / 10;
    let frac = tenths.saturating_sub(whole.saturating_mul(10));
    format!("{whole}.{frac} MiB")
}

fn write_human_autopsy(o: &mut String, a: &DeadlockAutopsy, color: bool) {
    let pfx = paint(color, "2", "subreap:");
    if a.detected {
        let heading = format!("DEADLOCK AUTOPSY ({}):", escape_human(&a.kind));
        writeln!(
            o,
            "{pfx} {} {}",
            paint(color, "1;31", &heading),
            escape_controls(&a.summary)
        )
        .ok();
    } else if !a.processes.is_empty() {
        writeln!(
            o,
            "{pfx} DEADLOCK AUTOPSY (none): no pipe/wait cycle detected across {}",
            count(a.processes.len(), "live descendant")
        )
        .ok();
    }
    for p in &a.processes {
        let sc = match (&p.syscall, p.syscall_fd) {
            (Some(name), Some(fd)) => format!("{name}(fd={fd})"),
            (Some(name), None) => name.clone(),
            (None, _) => String::from("unknown"),
        };
        let pipe_str = p
            .blocked_pipe_inode
            .map_or_else(String::new, |ino| format!(" blocked=pipe:[{ino}]"));
        let held_reads: Vec<String> = p
            .pipe_read_inodes
            .iter()
            .filter(|ino| a.pipes.contains(ino) && p.blocked_pipe_inode != Some(**ino))
            .map(|ino| format!("pipe:[{ino}]"))
            .collect();
        let held_str = if held_reads.is_empty() {
            String::new()
        } else {
            format!(" holds_read={}", held_reads.join(","))
        };
        let wchan = if p.wchan.is_empty() {
            String::from("-")
        } else {
            escape_human(&p.wchan)
        };
        // Avoid falsely labeling timer-sleeping processes (`clock_nanosleep` /
        // `nanosleep`) as "blocked" when a real pipe/lock/wait diagnosis exists.
        let role = if a.detected && p.is_timer_sleep() {
            paint(color, "2", "sleeping")
        } else {
            paint(color, "33", "blocked")
        };
        writeln!(
            o,
            "{pfx}   {role} pid {} ppid {} comm {} state {} syscall {} wchan {wchan}{pipe_str}{held_str}",
            p.pid,
            p.ppid,
            escape_controls(&p.comm),
            p.state,
            escape_human(&sc),
        )
        .ok();
    }
}

fn write_human_cgroup(o: &mut String, cg: &CgroupReport, color: bool) {
    let pfx = paint(color, "2", "subreap:");
    if let Some(path) = &cg.leftover_cgroup_path {
        writeln!(o, "{pfx} leftover_cgroup_path={}", escape_human(path)).ok();
    }
    if !cg.active {
        if let Some(reason) = &cg.reason {
            writeln!(
                o,
                "{pfx} cgroup ({}): inactive ({})",
                escape_human(&cg.mode),
                escape_human(reason)
            )
            .ok();
        }
        return;
    }
    let mut parts = Vec::new();
    if let Some(mem) = cg.memory_peak_bytes {
        parts.push(format!("memory.peak={}", format_bytes(mem)));
    }
    if let Some(pids) = cg.pids_peak {
        parts.push(format!("pids.peak={pids}"));
    }
    if let Some(pop) = cg.populated {
        parts.push(format!("populated={}", u8::from(pop)));
    }
    if cg.killed_via_cgroup {
        parts.push(String::from("cgroup.kill=used"));
    }
    let summary = if parts.is_empty() {
        String::from("active")
    } else {
        parts.join(", ")
    };
    writeln!(o, "{pfx} cgroup ({}): {summary}", escape_human(&cg.mode)).ok();
}

fn write_human_timeline(o: &mut String, events: &[TimelineEvent], color: bool) {
    if events.is_empty() {
        return;
    }
    let pfx = paint(color, "2", "subreap:");
    writeln!(
        o,
        "{pfx} timeline (observed supervisor transitions, not exhaustive fork tracing):"
    )
    .ok();
    for ev in events {
        let stamp = format!("+{:>5} ms", ev.offset_ms);
        writeln!(
            o,
            "{pfx}   {}  {}",
            paint(color, "2", &stamp),
            escape_controls(&ev.detail)
        )
        .ok();
    }
}

fn push_leaks_json(o: &mut String, leaks: &[Leak], show_args: bool, show_resources: bool) {
    o.push('[');
    for (i, l) in leaks.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        write!(
            o,
            "{{\"pid\":{},\"ppid\":{},\"state\":\"{}\",\"comm\":",
            l.pid,
            l.ppid,
            l.state.word()
        )
        .ok();
        json::push_string(o, &l.comm);
        if show_args {
            o.push_str(",\"cmdline\":");
            json::push_string(o, &l.cmdline);
        }
        o.push_str(",\"attributed_test\":");
        json::push_opt_string(o, l.attributed_test.as_deref());
        write!(o, ",\"metadata_complete\":{}", l.metadata_complete).ok();
        if let Some(res) = &l.resources {
            o.push_str(",\"resources\":");
            push_resources_json(o, res, show_resources);
        }
        write!(o, ",\"terminated\":{},\"wait_status\":", l.terminated).ok();
        json::push_opt_string(o, l.wait_status.as_deref());
        o.push('}');
    }
    o.push(']');
}

fn push_resources_json(o: &mut String, r: &ResourceForensics, show_resources: bool) {
    write!(
        o,
        "{{\"stdio_closed\":{},\"stdio_dev_null\":{},\"rss_kib\":{},\"listening_ports\":",
        r.stdio_closed,
        r.stdio_dev_null,
        opt(r.rss_kib)
    )
    .ok();
    json::push_string_array(o, &r.listening_ports);
    write!(
        o,
        ",\"open_fds\":{},\"inherited_fds\":{},\"open_sockets\":{},\"open_locks\":{},\"flock_locks\":{},\"deleted_files\":{},\"gpu_devices\":{},\"regular_files\":{},\"inspection_complete\":{}",
        r.open_fds,
        r.inherited_fds,
        r.open_sockets,
        r.open_locks,
        r.flock_locks,
        r.deleted_files,
        r.gpu_devices,
        r.regular_files,
        r.inspection_complete
    )
    .ok();
    if show_resources && let Some(d) = &r.details {
        o.push_str(",\"details\":{\"regular_files\":");
        json::push_string_array(o, &d.regular_files);
        o.push_str(",\"deleted_files\":");
        json::push_string_array(o, &d.deleted_files);
        o.push_str(",\"gpu_devices\":");
        json::push_string_array(o, &d.gpu_devices);
        o.push_str(",\"locks\":");
        json::push_string_array(o, &d.locks);
        o.push('}');
    }
    o.push('}');
}

fn push_autopsy_json(o: &mut String, a: &DeadlockAutopsy) {
    write!(o, "{{\"detected\":{},\"kind\":", a.detected).ok();
    json::push_string(o, &a.kind);
    o.push_str(",\"summary\":");
    json::push_string(o, &a.summary);
    o.push_str(",\"pipes\":");
    json::push_u64_array(o, &a.pipes);
    o.push_str(",\"processes\":[");
    for (i, p) in a.processes.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        write!(o, "{{\"pid\":{},\"ppid\":{},\"comm\":", p.pid, p.ppid).ok();
        json::push_string(o, &p.comm);
        write!(o, ",\"state\":\"{}\",\"syscall\":", p.state).ok();
        json::push_opt_string(o, p.syscall.as_deref());
        write!(
            o,
            ",\"syscall_fd\":{},\"wait_target_pid\":{},\"blocked_pipe_inode\":{},\"wchan\":",
            opt(p.syscall_fd),
            opt(p.wait_target_pid),
            opt(p.blocked_pipe_inode)
        )
        .ok();
        json::push_string(o, &p.wchan);
        o.push_str(",\"pipe_read_inodes\":");
        json::push_u64_array(o, &p.pipe_read_inodes);
        o.push_str(",\"pipe_write_inodes\":");
        json::push_u64_array(o, &p.pipe_write_inodes);
        o.push('}');
    }
    o.push_str("],\"edges\":[");
    for (i, e) in a.edges.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        write!(
            o,
            "{{\"from_pid\":{},\"to_pid\":{},\"relation\":",
            e.from_pid,
            opt(e.to_pid)
        )
        .ok();
        json::push_string(o, &e.relation);
        write!(o, ",\"pipe_inode\":{}}}", opt(e.pipe_inode)).ok();
    }
    o.push_str("]}");
}

fn push_cgroup_json(o: &mut String, cg: &CgroupReport) {
    o.push_str("{\"mode\":");
    json::push_string(o, &cg.mode);
    write!(o, ",\"active\":{},\"path\":", cg.active).ok();
    json::push_opt_string(o, cg.path.as_deref());
    o.push_str(",\"reason\":");
    json::push_opt_string(o, cg.reason.as_deref());
    o.push_str(",\"leftover_cgroup_path\":");
    json::push_opt_string(o, cg.leftover_cgroup_path.as_deref());
    write!(
        o,
        ",\"memory_peak_bytes\":{},\"pids_peak\":{},\"populated\":{},\"killed_via_cgroup\":{}}}",
        opt(cg.memory_peak_bytes),
        opt(cg.pids_peak),
        opt(cg.populated),
        cg.killed_via_cgroup
    )
    .ok();
}

fn push_timeline_json(o: &mut String, events: &[TimelineEvent]) {
    o.push('[');
    for (i, ev) in events.iter().enumerate() {
        if i > 0 {
            o.push(',');
        }
        write!(o, "{{\"offset_ms\":{},\"event\":", ev.offset_ms).ok();
        json::push_string(o, &ev.event);
        o.push_str(",\"detail\":");
        json::push_string(o, &ev.detail);
        o.push('}');
    }
    o.push(']');
}

fn opt<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| String::from("null"), |v| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leak(state: State) -> Leak {
        Leak {
            pid: 7,
            starttime: 100,
            ppid: 3,
            state,
            comm: "sleep".into(),
            cmdline: "sleep \"30\"".into(),
            attributed_test: None,
            metadata_complete: true,
            resources: None,
            terminated: false,
            wait_status: None,
        }
    }

    fn render(show_args: bool) -> RenderOptions {
        RenderOptions {
            show_args,
            resources: true,
            show_resources: false,
            timeline: false,
            color: false,
        }
    }

    #[test]
    fn exit_codes_follow_the_documented_table() {
        let mut r = Report {
            command_exit: Some(0),
            ..Report::default()
        };
        assert_eq!(r.exit_code(), 0);
        r.leaks.push(leak(State::Live));
        assert_eq!(r.exit_code(), EXIT_LEAK);
        r.command_exit = Some(7);
        assert_eq!(r.exit_code(), 7);
        r.command_exit = None;
        r.command_signal = Some(15);
        assert_eq!(r.exit_code(), 143);
        r.timed_out = true;
        assert_eq!(r.exit_code(), EXIT_TIMEOUT);
    }

    #[test]
    fn json_is_one_line_and_escapes_the_command_line() {
        let r = Report {
            command_exit: Some(0),
            leaks: vec![leak(State::Live), leak(State::Zombie)],
            ..Report::default()
        };
        let j = r.json(true, false);
        assert!(!j.contains('\n'));
        assert!(j.contains("\"leaked_live\":1,\"leaked_zombies\":1"));
        assert!(j.contains("\"cmdline\":\"sleep \\\"30\\\"\""));
        assert!(j.contains("\"command_signal\":null"));
        assert!(j.starts_with("{\"command_exit\":") && j.ends_with("]}"));
        let hidden = r.json(false, false);
        assert!(!hidden.contains("cmdline"));
        assert!(!hidden.contains("30"));
        assert!(hidden.contains("\"comm\":\"sleep\""));
        assert!(hidden.contains("\"pid\":7"));
    }

    #[test]
    fn ignored_zombies_are_counted_not_listed() {
        let r = Report {
            command_exit: Some(0),
            ignored_zombies: 2,
            ..Report::default()
        };
        assert_eq!(r.exit_code(), 0);
        assert!(r.json(false, false).contains("\"ignored_zombies\":2,"));
        assert!(
            r.human(render(false))
                .contains("no leaked processes; ignored 2 zombies;")
        );
        let with_live = Report {
            command_exit: Some(0),
            ignored_zombies: 1,
            leaks: vec![leak(State::Live)],
            ..Report::default()
        };
        assert_eq!(with_live.exit_code(), EXIT_LEAK);
        assert!(
            with_live
                .human(render(false))
                .contains("still running; ignored 1 zombie;")
        );
    }

    #[test]
    fn human_summary_names_every_leak() {
        let r = Report {
            command_exit: Some(0),
            leaks: vec![leak(State::Live)],
            ..Report::default()
        };
        let h = r.human(render(false));
        assert!(h.contains("LEAK: command exited 0 and left 1 live and 0 zombie"));
        assert!(h.contains("live pid 7 ppid 3 comm sleep"));
        assert!(!h.contains("cmdline"));
        assert!(!h.contains("30"));
        let shown = r.human(render(true));
        assert!(shown.contains("cmdline sleep \"30\""));
    }

    #[test]
    fn proc_bytes_and_literal_escape_sequences_are_distinct() {
        let pairs: &[(&[u8], &str)] = &[
            (b"\\", r"\\"),
            (b"\n", r"\n"),
            (br"\n", r"\\n"),
            (b"\r\t\x1b\x7f", r"\r\t\x1b\x7f"),
            ("\u{009b}".as_bytes(), r"\u{009b}"),
            (b"\x9b", r"\x9b"),
            ("\u{202e}".as_bytes(), r"\u{202e}"),
            (
                "\u{ad}\u{180e}\u{200b}\u{2060}\u{feff}\u{fff9}\u{e0041}".as_bytes(),
                r"\u{00ad}\u{180e}\u{200b}\u{2060}\u{feff}\u{fff9}\u{e0041}",
            ),
            (b"##[a] #[b] ##vso[c]", r"\x23#[a] #[b] \x23#vso[c]"),
            (br"\x23#[a]", r"\\x23#[a]"),
            (br"\u{202e}", r"\\u{202e}"),
            (b"\xff", r"\xff"),
            (br"\xff", r"\\xff"),
            (b"a\xc3\x28\xfe", r"a\xc3(\xfe"),
            ("�".as_bytes(), "�"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for &(bytes, expected) in pairs {
            let safe = escape_controls(&proc_text(bytes));
            assert_eq!(safe, expected);
            assert!(seen.insert(safe));
            if let Ok(text) = str::from_utf8(bytes) {
                assert_eq!(escape_human(text), expected);
            }
        }
    }

    #[test]
    fn human_output_escapes_control_chars_and_prevents_log_injection() {
        let mut l = leak(State::Live);
        l.comm = "bad\n::error::pwn\r\x1b[31m\u{009b}32m\u{202e}\u{2066}\u{2028}".into();
        l.cmdline = "cmd\n::warning::injected\x07\x7f".into();
        l.attributed_test = Some("suite::t\n::error::fake".into());
        l.resources = Some(ResourceForensics {
            stdio_closed: true,
            stdio_dev_null: false,
            rss_kib: Some(14_541),
            listening_ports: vec!["127.0.0.1:51071".into()],
            open_fds: 3,
            inherited_fds: 0,
            open_sockets: 1,
            open_locks: 1,
            flock_locks: 1,
            deleted_files: 0,
            gpu_devices: 0,
            regular_files: 1,
            inspection_complete: true,
            details: Some(ResourceDetails {
                regular_files: vec!["/tmp/a\n::error::file".into()],
                ..ResourceDetails::default()
            }),
        });
        let r = Report {
            command_exit: Some(0),
            leaks: vec![l],
            ..Report::default()
        };
        let opts = RenderOptions {
            show_args: true,
            resources: true,
            show_resources: true,
            timeline: false,
            color: false,
        };
        let h = r.human(opts);
        // Every output line must start with `subreap: `, never a forged `::error::` command.
        for line in h.lines() {
            assert!(
                line.starts_with("subreap: "),
                "forged or unprefixed line: {line:?}"
            );
            assert!(!line.contains('\x1b'), "raw ESC leaked: {line:?}");
            assert!(!line.contains('\r'), "raw CR leaked: {line:?}");
            assert!(!line.contains('\u{009b}'), "raw C1 CSI leaked: {line:?}");
            assert!(!line.contains('\u{202e}'), "raw RLO leaked: {line:?}");
            assert!(!line.contains('\u{2066}'), "raw LRI leaked: {line:?}");
            assert!(!line.contains('\u{2028}'), "raw line sep leaked: {line:?}");
            assert!(!line.contains('\x07'), "raw BEL leaked: {line:?}");
            assert!(!line.contains('\x7f'), "raw DEL leaked: {line:?}");
        }
        assert!(h.contains("\\n::error::pwn\\r\\x1b[31m\\u{009b}32m\\u{202e}\\u{2066}\\u{2028}"));
        assert!(h.contains("[advisory test suite::t\\n::error::fake]"));
        assert!(h.contains(
            "(closed stdio, 14.2 MiB RSS, listening 127.0.0.1:51071, 1 flock, 3 open FDs)"
        ));
        assert!(h.contains("files=[/tmp/a\\n::error::file]"));
    }

    #[test]
    fn timeout_reports_survivors_honestly() {
        let r = Report {
            timed_out: true,
            timeout_ms: Some(500),
            killed: 2,
            reaped: 1,
            survivors: 1,
            cleanup_requested: true,
            elapsed_ms: 600,
            ..Report::default()
        };
        let h = r.human(render(false));
        assert!(h.contains("1 survivor still running"), "{h}");
        assert!(!r.is_complete());
    }

    #[test]
    fn report_v2_includes_schema_and_timeline() {
        let r = Report {
            command_exit: Some(0),
            elapsed_ms: 12,
            timeline: vec![TimelineEvent {
                observed_pid: None,
                offset_ms: 0,
                event: "started".into(),
                detail: "command started (pid 42)".into(),
            }],
            ..Report::default()
        };
        let v2 = r.report_v2_json(false, false);
        assert!(v2.starts_with("{\"schema_version\":2,"));
        assert!(v2.contains("\"timeline\":[{\"offset_ms\":0,"));
    }

    #[test]
    fn thulite_exit_mode_maps_to_0_1_and_hint_appears_for_survivors() {
        let mut r = Report {
            command_exit: Some(0),
            exit_mode: ExitMode::Thulite,
            ..Report::default()
        };
        assert_eq!(r.exit_code(), 0);
        r.leaks.push(leak(State::Live));
        r.survivors = 1;
        assert_eq!(r.exit_code(), 1);
        let h = r.human(render(false));
        assert!(
            h.contains("subreap: hint: rerun with --kill-orphans, or: kill 7"),
            "{h}"
        );
        // No hint once cleanup was requested.
        r.cleanup_requested = true;
        assert!(!r.human(render(false)).contains("hint:"));
        r.command_exit = Some(7);
        assert_eq!(r.exit_code(), 1);
        r.timed_out = true;
        assert_eq!(r.exit_code(), 1);
    }

    #[test]
    fn dev_null_stdio_inherited_fds_sleeping_label_and_color_safety() {
        let res = ResourceForensics {
            stdio_closed: false,
            stdio_dev_null: true,
            rss_kib: Some(2048),
            open_fds: 0,
            inherited_fds: 58,
            inspection_complete: true,
            ..ResourceForensics::default()
        };
        let summary = format_resource_summary(&res);
        assert_eq!(
            summary,
            "stdio -> /dev/null, 2.0 MiB RSS, 0 open FDs (+58 inherited)"
        );

        let r = Report {
            timed_out: true,
            timeout_ms: Some(500),
            deadlock_autopsy: Some(DeadlockAutopsy {
                detected: true,
                kind: "lock_contention".into(),
                summary: "pid 20 (flock) blocked on flock held by pid 10 (flock)".into(),
                pipes: vec![],
                processes: vec![
                    BlockedProc {
                        starttime: 1,
                        pid: 11,
                        ppid: 10,
                        comm: "sleep".into(),
                        state: 'S',
                        syscall: Some("clock_nanosleep".into()),
                        syscall_fd: None,
                        wait_target_pid: None,
                        blocked_pipe_inode: None,
                        wchan: "hrtimer_nanosleep".into(),
                        pipe_read_inodes: vec![],
                        pipe_write_inodes: vec![],
                    },
                    BlockedProc {
                        starttime: 1,
                        pid: 20,
                        ppid: 1,
                        comm: "flock".into(),
                        state: 'S',
                        syscall: Some("flock".into()),
                        syscall_fd: Some(3),
                        wait_target_pid: None,
                        blocked_pipe_inode: None,
                        wchan: "locks_lock_inode_wait".into(),
                        pipe_read_inodes: vec![],
                        pipe_write_inodes: vec![],
                    },
                ],
                edges: vec![WaitEdge {
                    from_pid: 20,
                    to_pid: Some(10),
                    relation: "lock_wait".into(),
                    pipe_inode: None,
                }],
            }),
            ..Report::default()
        };
        let plain = r.human(render(false));
        assert!(plain.contains("subreap:   sleeping pid 11"), "{plain}");
        assert!(plain.contains("subreap:   blocked pid 20"), "{plain}");
        assert!(!plain.contains('\x1b'));

        // Colored output adds ANSI styling to our own labels while still escaping `/proc` ESC.
        let mut evil = leak(State::Live);
        evil.comm = "x\x1b[31m".into();
        let colored = Report {
            command_exit: Some(0),
            leaks: vec![evil],
            ..Report::default()
        }
        .human(RenderOptions {
            color: true,
            ..render(false)
        });
        assert!(colored.contains("\x1b[1;31mLEAK:\x1b[0m"));
        assert!(colored.contains("comm x\\x1b[31m"));
    }
}
