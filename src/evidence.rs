//! Canonical thulite-evidence-v1 receipts. Only observed facts are claims.

use crate::cli::Options;
use crate::report::{EXIT_SETUP, Report};
use crate::{json, sha256};
use std::fmt::Write as _;

#[derive(Debug)]
pub(crate) struct Subject {
    role: &'static str,
    name: &'static str,
    digest: String,
}

impl Subject {
    pub(crate) fn new(role: &'static str, name: &'static str, bytes: &[u8]) -> Self {
        Self {
            role,
            name,
            digest: sha256::hex(bytes),
        }
    }
}

fn policy(opts: &Options) -> String {
    let mut out = format!(
        r#"{{"grace_ms":{},"kill_orphans":{},"kill_wait_ms":{},"ignore_zombies":{},"timeout_ms":{},"tiny_pipe":{},"pipe_delay_ms":{},"resources":{},"show_resources":{},"include_inherited_fds":{},"show_args":{},"exit_mode":"{}","cgroup":"{}","cgroup_root":"#,
        opts.grace_ms,
        opts.kill_orphans,
        opts.kill_wait_ms,
        opts.ignore_zombies,
        opts.timeout_ms
            .map_or_else(|| "null".into(), |ms| ms.to_string()),
        opts.tiny_pipe,
        opts.pipe_delay_ms,
        opts.resources,
        opts.show_resources,
        opts.include_inherited_fds,
        opts.show_args,
        opts.exit_mode.as_str(),
        opts.cgroup.as_str()
    );
    let root = opts
        .cgroup_root
        .as_ref()
        .map(|p| crate::report::proc_text(p.as_os_str().as_encoded_bytes()));
    json::push_opt_string(&mut out, root.as_deref());
    out.push('}');
    out
}

fn push_subjects(out: &mut String, opts: &Options, policy: &str, mut subjects: Vec<Subject>) {
    let mut argv = Vec::new();
    for arg in &opts.command {
        argv.extend_from_slice(arg.as_encoded_bytes());
        argv.push(0);
    }
    subjects.push(Subject::new("command", "argv", &argv));
    subjects.push(Subject::new("policy", "supervision", policy.as_bytes()));
    subjects.sort_by_key(|s| (s.role, s.name));
    out.push('[');
    for (i, s) in subjects.iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        write!(
            out,
            r#"{{"role":"{}","name":"{}","sha256":"{}"}}"#,
            s.role, s.name, s.digest
        )
        .ok();
    }
    out.push(']');
}

fn claims(report: Option<&Report>) -> Vec<String> {
    let Some(r) = report else { return Vec::new() };
    let mut facts = vec!["subreaper_active".into()];
    if !r.timed_out {
        facts.push("descendant_audit".into());
    }
    if r.cleanup_requested && r.survivors == 0 {
        facts.push("bounded_cleanup_zero_observed_survivors".into());
    }
    if r.deadlock_autopsy.is_some() {
        facts.push("deadlock_autopsy_performed".into());
    }
    if r.cgroup.as_ref().is_some_and(|cg| cg.active) {
        facts.push("cgroup_v2_containment".into());
    }
    facts
}

fn limits(report: Option<&Report>) -> Vec<String> {
    let mut limits = vec![
        "unsigned_unless_externally_signed".into(),
        "argv_digest_does_not_identify_executable_contents_or_environment".into(),
        "env_attribution_untrusted".into(),
        "attributed_test is advisory only. It comes from the surviving process's own /proc/<pid>/environ. The process can modify its own environment.".into(),
        "no_sandbox".into(),
        "proc_tree_scope_limited_to_visible_descendants".into(),
        "timeline_observed_only".into(),
        "bounded_cleanup_cannot_guarantee_termination".into(),
    ];
    if !report
        .and_then(|r| r.cgroup.as_ref())
        .is_some_and(|cg| cg.active)
    {
        limits.push("no_cgroup_confinement".into());
    }
    limits
}

/// How every receipt of this tool begins.
pub(crate) const HEAD: &str = r#"{"schema":"thulite-evidence-v1","tool":"subreap","#;

/// A receipt up to the value of `subjects`.
fn head(outcome: &str, complete: bool, code: u8) -> String {
    format!(
        r#"{HEAD}"tool_version":"{}","command":"run","outcome":"{outcome}","complete":{complete},"exit_code":{code},"subjects":"#,
        env!("CARGO_PKG_VERSION"),
    )
}

/// The receipt of a command line that was refused. Nothing was run.
pub(crate) fn refused() -> String {
    let mut out = head("unknown", false, EXIT_SETUP);
    out.push_str(r#"[],"claims":[],"non_claims":"#);
    json::push_string_array(&mut out, &limits(None));
    out.push_str(r#","details":{"setup_failed":true}}"#);
    out.push('\n');
    out
}

/// The exit status here includes failures writing requested companion files.
pub(crate) fn receipt(
    opts: &Options,
    report: Option<&Report>,
    code: u8,
    artifacts: Vec<Subject>,
) -> String {
    let complete = code != EXIT_SETUP && report.is_some_and(Report::is_complete);
    let outcome = if code == EXIT_SETUP || report.is_none_or(|r| r.timed_out) {
        "unknown"
    } else if code != 0 {
        "fail"
    } else if complete {
        "pass"
    } else {
        "unknown"
    };
    let policy = policy(opts);
    let mut out = head(outcome, complete, code);
    push_subjects(&mut out, opts, &policy, artifacts);
    out.push_str(r#","claims":"#);
    json::push_string_array(&mut out, &claims(report));
    out.push_str(r#","non_claims":"#);
    json::push_string_array(&mut out, &limits(report));
    out.push_str(r#","details":{"policy":"#);
    out.push_str(&policy);
    if let Some(r) = report {
        r.push_observations(&mut out, opts.show_args, opts.show_resources);
    } else {
        out.push_str(r#","setup_failed":true"#);
    }
    out.push_str("}}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Parsed, parse};

    #[test]
    fn receipt_excludes_timing_and_marks_incomplete_runs() {
        let Parsed::Run(opts) = parse(["--".into(), "true".into()]).unwrap() else {
            unreachable!()
        };
        let mut r = Report {
            command_exit: Some(0),
            ..Report::default()
        };
        let first = receipt(&opts, Some(&r), 0, vec![]);
        r.elapsed_ms = 300;
        assert_eq!(first, receipt(&opts, Some(&r), 0, vec![]));
        assert!(first.contains(r#""outcome":"pass","complete":true"#));
        r.timed_out = true;
        let timeout = receipt(&opts, Some(&r), r.exit_code(), vec![]);
        assert!(timeout.contains(r#""outcome":"unknown","complete":false,"exit_code":65"#));
        assert!(timeout.contains("attributed_test is advisory only"));
        assert!(timeout.contains("timeline_observed_only"));
    }
}
