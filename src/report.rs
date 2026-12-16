//! What a run found, and how it is told to the person, to a script, to a
//! versioned JSON report file, or to a `thulite-evidence-v1` envelope.

use crate::json;
use std::fmt::Write as _;

/// Exit code: the command succeeded but left a live or zombie descendant.
pub(crate) const EXIT_LEAK: u8 = 64;
/// Exit code: `--timeout-ms` ran out.
pub(crate) const EXIT_TIMEOUT: u8 = 65;
/// Exit code: bad command line or a setup step failed.
pub(crate) const EXIT_SETUP: u8 = 2;

/// Schema version written by `--report <FILE>`.
pub(crate) const REPORT_SCHEMA_VERSION: u32 = 2;
/// Schema identifier written by `--evidence <FILE>`.
pub(crate) const EVIDENCE_SCHEMA: &str = "thulite-evidence-v1";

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

/// Escapes untrusted `/proc`-derived strings for safe human/CI terminal output.
///
/// Escapes all C0/DEL/C1 control characters (including `\n`, `\r`, `\t`, ANSI
/// `\x1b`, and 8-bit CSI `\x9b`), Unicode line/paragraph separators, and
/// bidirectional override/isolate controls so a descendant cannot inject
/// newlines, terminal escapes, or CI workflow commands (such as `::error::`).
pub(crate) fn escape_human(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = u32::from(c);
                if code <= 0xff {
                    write!(out, "\\x{code:02x}").ok();
                } else {
                    write!(out, "\\u{{{code:04x}}}").ok();
                }
            }
            c if json::is_bidi_or_line_sep(c) => {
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResourceForensics {
    pub(crate) stdio_closed: bool,
    pub(crate) rss_kib: Option<u64>,
    pub(crate) listening_ports: Vec<String>,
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
    reason = "four independent output presentation flags"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RenderOptions {
    pub(crate) show_args: bool,
    pub(crate) resources: bool,
    pub(crate) show_resources: bool,
    pub(crate) timeline: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Report {
    pub(crate) command_exit: Option<i32>,
    pub(crate) command_signal: Option<i32>,
    pub(crate) timed_out: bool,
    pub(crate) timeout_ms: Option<u64>,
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

    /// The process exit code: a timeout is 65; a failed command keeps its own
    /// code (128 plus the signal if a signal ended it); a command that
    /// succeeded but left something behind is 64; otherwise 0.
    pub(crate) fn exit_code(&self) -> u8 {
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

    /// Machine-readable verdict label for evidence envelopes.
    pub(crate) fn outcome_word(&self) -> &'static str {
        if self.timed_out {
            return "timeout";
        }
        match self.exit_code() {
            0 => "clean",
            EXIT_LEAK => "leak",
            _ => "command_failed",
        }
    }

    /// True when every inspected live descendant completed inspection and any
    /// requested bounded cleanup left zero observed survivors.
    pub(crate) fn is_complete(&self) -> bool {
        let all_inspected = self
            .leaks
            .iter()
            .filter(|l| l.state == State::Live)
            .all(|l| l.resources.as_ref().is_none_or(|r| r.inspection_complete));
        let cleanup_ok = !self.cleanup_requested || self.survivors == 0;
        let cgroup_ok = self
            .cgroup
            .as_ref()
            .is_none_or(|c| !c.active || !self.cleanup_requested || c.populated != Some(true));
        all_inspected && cleanup_ok && cgroup_ok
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

    /// `thulite-evidence-v1` envelope written by `--evidence <FILE>`.
    pub(crate) fn evidence_v1_json(&self, show_args: bool, show_resources: bool) -> String {
        let mut o = String::from("{");
        o.push_str("\"schema\":");
        json::push_string(&mut o, EVIDENCE_SCHEMA);
        o.push_str(",\"tool\":\"subreap\",\"tool_version\":");
        json::push_string(&mut o, env!("CARGO_PKG_VERSION"));
        o.push_str(",\"outcome\":");
        json::push_string(&mut o, self.outcome_word());
        write!(
            o,
            ",\"exit_code\":{},\"complete\":{},\"claims\":",
            self.exit_code(),
            self.is_complete()
        )
        .ok();
        self.push_evidence_claims(&mut o);
        o.push_str(",\"non_claims\":");
        self.push_evidence_non_claims(&mut o);
        o.push_str(",\"report\":");
        o.push_str(&self.report_v2_json(show_args, show_resources));
        o.push('}');
        o
    }

    fn push_evidence_claims(&self, o: &mut String) {
        o.push('[');
        let mut first = true;
        let mut push_claim = |out: &mut String, id: &str, statement: &str, observed: bool| {
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str("{\"id\":");
            json::push_string(out, id);
            out.push_str(",\"statement\":");
            json::push_string(out, statement);
            write!(out, ",\"observed\":{observed}}}").ok();
        };
        push_claim(
            o,
            "subreaper_active",
            "PR_SET_CHILD_SUBREAPER was enabled and verified via PR_GET_CHILD_SUBREAPER before spawning the command",
            true,
        );
        push_claim(
            o,
            "descendant_audit",
            "Scanned /proc descendant tree and reaped adopted zombies",
            !self.timed_out,
        );
        if self.cleanup_requested {
            push_claim(
                o,
                "bounded_cleanup_zero_survivors",
                "Zero live descendants were observed after bounded cleanup",
                self.survivors == 0,
            );
        }
        if let Some(autopsy) = &self.deadlock_autopsy {
            push_claim(
                o,
                "deadlock_autopsy_performed",
                "Snapshotted /proc syscall, wchan, stat, and pipe descriptors before timeout cleanup",
                true,
            );
            if autopsy.detected {
                push_claim(o, "deadlock_or_pipe_stall_detected", &autopsy.summary, true);
            }
        }
        if let Some(cg) = &self.cgroup
            && cg.active
        {
            push_claim(
                o,
                "cgroup_v2_containment",
                "Child was placed into an ephemeral delegated cgroup v2 subtree before exec",
                true,
            );
        }
        o.push(']');
    }

    fn push_evidence_non_claims(&self, o: &mut String) {
        let mut non_claims: Vec<(&str, &str)> = vec![
            (
                "env_attribution_untrusted",
                "Test attribution reads only allowlisted keys from /proc/<pid>/environ; a descendant can scrub or forge its environment, and zombies have no readable environ",
            ),
            (
                "no_sandbox",
                "subreap does not sandbox the command or restrict filesystem, network, or privilege access",
            ),
            (
                "proc_tree_scope",
                "Process-table scanning covers descendants in the same PID namespace below subreap; processes in another PID namespace or adopted by a nested subreaper are outside /proc tree scope",
            ),
            (
                "timeline_observed_only",
                "Timeline records monotonic supervisor-observed transitions, not exhaustive kernel fork/exec tracing",
            ),
            (
                "bounded_cleanup_limits",
                "Cleanup is bounded in time; unkillable (D-state) or permission-restricted descendants may persist as reported survivors",
            ),
        ];
        if !self.cgroup.as_ref().is_some_and(|c| c.active) {
            non_claims.push((
                "no_cgroup_confinement",
                "No delegated cgroup v2 subtree confined the command in this run",
            ));
        }
        o.push('[');
        for (i, (id, stmt)) in non_claims.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            o.push_str("{\"id\":");
            json::push_string(o, id);
            o.push_str(",\"statement\":");
            json::push_string(o, stmt);
            o.push('}');
        }
        o.push(']');
    }

    fn push_core_fields(&self, o: &mut String) {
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
        write!(o, "\"elapsed_ms\":{},", self.elapsed_ms).ok();
        write!(o, "\"pipe_capacity\":{},", opt(self.pipe_capacity)).ok();
        write!(o, "\"exit_code\":{},", self.exit_code()).ok();
    }

    /// The summary for a person, one line per fact, each starting `subreap:`.
    ///
    /// Every `/proc`-derived string (`comm`, `cmdline`, `attributed_test`,
    /// `wchan`, and opt-in resource paths) is escaped with [`escape_human`].
    pub(crate) fn human(&self, opts: RenderOptions) -> String {
        let mut o = String::new();
        if self.timed_out {
            let limit = self
                .timeout_ms
                .map_or_else(String::new, |ms| format!(" ({ms} ms)"));
            writeln!(
                o,
                "subreap: TIMEOUT: the command did not finish within the limit{limit}; killed {} process(es), reaped {}, {} survivor(s) still running; {} ms",
                self.killed, self.reaped, self.survivors, self.elapsed_ms
            )
            .ok();
            if let Some(autopsy) = &self.deadlock_autopsy {
                write_human_autopsy(&mut o, autopsy);
            }
            if let Some(cg) = &self.cgroup {
                write_human_cgroup(&mut o, cg);
            }
            if opts.timeline {
                write_human_timeline(&mut o, &self.timeline);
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
            format!("; ignored {} zombie(s)", self.ignored_zombies)
        };
        if self.leaks.is_empty() {
            writeln!(
                o,
                "subreap: command {ended}; no leaked processes{ignored}; {} ms",
                self.elapsed_ms
            )
            .ok();
        } else {
            let verdict = if self.command_exit == Some(0) && self.command_signal.is_none() {
                "LEAK: "
            } else {
                ""
            };
            writeln!(
                o,
                "subreap: {verdict}command {ended} and left {} live and {} zombie descendant(s); reaped {}, killed {}, {} still running{ignored}; {} ms",
                self.leaked_live(),
                self.leaked_zombies(),
                self.reaped,
                self.killed,
                self.survivors,
                self.elapsed_ms
            )
            .ok();
            for l in &self.leaks {
                write_human_leak(&mut o, l, opts);
            }
        }
        if let Some(cg) = &self.cgroup {
            write_human_cgroup(&mut o, cg);
        }
        if opts.timeline {
            write_human_timeline(&mut o, &self.timeline);
        }
        o
    }
}

fn write_human_leak(o: &mut String, l: &Leak, opts: RenderOptions) {
    let safe_comm = escape_human(&l.comm);
    let mut fate = String::new();
    if let Some(s) = &l.wait_status {
        write!(fate, " [reaped: {}]", escape_human(s)).ok();
    } else if l.terminated {
        fate.push_str(" [signalled]");
    }
    let test_tag = match &l.attributed_test {
        Some(test) => format!(" [leaked by {}]", escape_human(test)),
        None => String::new(),
    };
    let args = if opts.show_args {
        let words = if l.cmdline.is_empty() {
            format!("[{safe_comm}]")
        } else {
            escape_human(&l.cmdline)
        };
        format!(" cmdline {words}")
    } else {
        String::new()
    };
    let res_tag = if opts.resources {
        l.resources
            .as_ref()
            .and_then(format_resource_summary)
            .map_or_else(String::new, |s| format!(" ({s})"))
    } else {
        String::new()
    };
    writeln!(
        o,
        "subreap:   {} pid {} ppid {} comm {safe_comm}{test_tag}{res_tag}{args}{fate}",
        l.state.word(),
        l.pid,
        l.ppid,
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
        writeln!(o, "subreap:     resources: {}", parts.join(" ")).ok();
    }
}

fn join_escaped(items: &[String]) -> String {
    items
        .iter()
        .map(|s| escape_human(s))
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_resource_summary(r: &ResourceForensics) -> Option<String> {
    let mut parts = Vec::new();
    if r.stdio_closed {
        parts.push(String::from("closed stdio"));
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
    if !r.inspection_complete {
        parts.push(String::from("partial inspection"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Formats KiB as `N KiB RSS` below 1 MiB, or `X.Y MiB RSS` at/above 1 MiB.
#[allow(
    clippy::integer_division,
    reason = "converting KiB to decimal tenths of MiB for human display"
)]
fn format_rss_kib(kib: u64) -> String {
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

fn write_human_autopsy(o: &mut String, a: &DeadlockAutopsy) {
    if a.detected {
        writeln!(
            o,
            "subreap: DEADLOCK AUTOPSY ({}): {}",
            escape_human(&a.kind),
            escape_human(&a.summary)
        )
        .ok();
    } else if !a.processes.is_empty() {
        writeln!(
            o,
            "subreap: DEADLOCK AUTOPSY (none): no pipe/wait cycle detected across {} live descendant(s)",
            a.processes.len()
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
        writeln!(
            o,
            "subreap:   blocked pid {} ppid {} comm {} state {} syscall {} wchan {wchan}{pipe_str}{held_str}",
            p.pid,
            p.ppid,
            escape_human(&p.comm),
            p.state,
            escape_human(&sc),
        )
        .ok();
    }
}

fn write_human_cgroup(o: &mut String, cg: &CgroupReport) {
    if !cg.active {
        if let Some(reason) = &cg.reason {
            writeln!(
                o,
                "subreap: cgroup ({}): inactive ({})",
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
    writeln!(o, "subreap: cgroup ({}): {summary}", escape_human(&cg.mode)).ok();
}

fn write_human_timeline(o: &mut String, events: &[TimelineEvent]) {
    if events.is_empty() {
        return;
    }
    writeln!(
        o,
        "subreap: timeline (observed supervisor transitions, not exhaustive fork tracing):"
    )
    .ok();
    for ev in events {
        writeln!(
            o,
            "subreap:   +{:>5} ms  {}",
            ev.offset_ms,
            escape_human(&ev.detail)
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
        "{{\"stdio_closed\":{},\"rss_kib\":{},\"listening_ports\":",
        r.stdio_closed,
        opt(r.rss_kib)
    )
    .ok();
    json::push_string_array(o, &r.listening_ports);
    write!(
        o,
        ",\"open_sockets\":{},\"open_locks\":{},\"flock_locks\":{},\"deleted_files\":{},\"gpu_devices\":{},\"regular_files\":{},\"inspection_complete\":{}",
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
                .contains("no leaked processes; ignored 2 zombie(s);")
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
                .contains("still running; ignored 1 zombie(s);")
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
    fn human_output_escapes_control_chars_and_prevents_log_injection() {
        let mut l = leak(State::Live);
        l.comm = "bad\n::error::pwn\r\x1b[31m\u{009b}32m\u{202e}\u{2066}\u{2028}".into();
        l.cmdline = "cmd\n::warning::injected\x07\x7f".into();
        l.attributed_test = Some("suite::t\n::error::fake".into());
        l.resources = Some(ResourceForensics {
            stdio_closed: true,
            rss_kib: Some(14_541),
            listening_ports: vec!["127.0.0.1:51071".into()],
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
        assert!(h.contains("\\n::error::pwn\\r\\x1b[31m\\x9b32m\\u{202e}\\u{2066}\\u{2028}"));
        assert!(h.contains("[leaked by suite::t\\n::error::fake]"));
        assert!(h.contains("(closed stdio, 14.2 MiB RSS, listening 127.0.0.1:51071, 1 flock)"));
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
        assert!(h.contains("1 survivor(s) still running"), "{h}");
        assert!(!r.is_complete());
        let ev = r.evidence_v1_json(false, false);
        assert!(ev.contains("\"schema\":\"thulite-evidence-v1\""));
        assert!(ev.contains("\"outcome\":\"timeout\""));
        assert!(ev.contains("\"complete\":false"));
    }

    #[test]
    fn report_v2_and_evidence_v1_include_schema_and_non_claims() {
        let r = Report {
            command_exit: Some(0),
            elapsed_ms: 12,
            timeline: vec![TimelineEvent {
                offset_ms: 0,
                event: "started".into(),
                detail: "command started (pid 42)".into(),
            }],
            ..Report::default()
        };
        let v2 = r.report_v2_json(false, false);
        assert!(v2.starts_with("{\"schema_version\":2,"));
        assert!(v2.contains("\"timeline\":[{\"offset_ms\":0,"));
        let ev = r.evidence_v1_json(false, false);
        assert!(ev.contains("\"schema\":\"thulite-evidence-v1\""));
        assert!(ev.contains("\"outcome\":\"clean\""));
        assert!(ev.contains("\"complete\":true"));
        assert!(ev.contains("\"env_attribution_untrusted\""));
        assert!(ev.contains("\"timeline_observed_only\""));
    }
}
