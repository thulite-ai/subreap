//! subreap: run a command as a Linux subreaper and fail it when it leaves a
//! process behind, even one that closed stdin, stdout and stderr.
//!
//! See README.md for what is checked and the exit codes. Linux only
//! (x86-64 and 64-bit Arm); on any other target the binary builds and says so.
#![cfg_attr(
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )),
    allow(
        dead_code,
        reason = "the supervisor is Linux-only; the portable parts go unused elsewhere"
    )
)]

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod cgroup;
mod cli;
mod evidence;
mod html;
mod json;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod procfs;
mod report;
mod sha256;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod supervise;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod sys;

use cli::{Options, Parsed};
use std::process::ExitCode;

fn main() -> ExitCode {
    match cli::parse(std::env::args_os().skip(1)) {
        Ok(Parsed::Help) => {
            println!("{}", cli::HELP);
            ExitCode::SUCCESS
        }
        Ok(Parsed::Version) => {
            println!("subreap {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Parsed::Run(opts)) => run(&opts),
        Err(message) => {
            eprintln!("subreap: {message}\nTry `subreap --help`.");
            ExitCode::from(report::EXIT_SETUP)
        }
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run(opts: &Options) -> ExitCode {
    let result = supervise::run(opts);
    let mut artifacts = Vec::new();
    let mut code = match &result {
        Ok(report) => {
            let clean = report.exit_code() == 0
                && report.leaks.is_empty()
                && report
                    .cgroup
                    .as_ref()
                    .is_none_or(|cg| cg.leftover_cgroup_path.is_none());
            let render = report::RenderOptions {
                show_args: opts.show_args,
                resources: opts.resources,
                show_resources: opts.show_resources,
                timeline: opts.timeline,
            };
            if !(opts.quiet && clean) {
                eprint!("{}", report.human(render));
            }
            if opts.json {
                eprintln!("{}", report.json(opts.show_args, opts.show_resources));
            }
            let mut status = report.exit_code();
            let mut save = |path: &std::path::Path, role, name, body: String| {
                if let Err(e) = std::fs::write(path, &body) {
                    eprintln!(
                        "subreap: cannot write {role} {} ({e})",
                        report::escape_human(&path.to_string_lossy())
                    );
                    status = report::EXIT_SETUP;
                } else if opts.evidence_path.is_some() {
                    artifacts.push(evidence::Subject::new(role, name, body.as_bytes()));
                }
            };
            if let Some(path) = &opts.report_path {
                let mut body = report.report_v2_json(opts.show_args, opts.show_resources);
                body.push('\n');
                save(path, "report", "report.json", body);
            }
            if let Some(path) = &opts.html_path {
                save(path, "html", "processes.html", html::render(report, opts));
            }
            status
        }
        Err(message) => {
            eprintln!("subreap: {message}");
            report::EXIT_SETUP
        }
    };
    if let Some(path) = &opts.evidence_path {
        let body = evidence::receipt(opts, result.as_ref().ok(), code, artifacts);
        if let Err(e) = std::fs::write(path, body) {
            eprintln!(
                "subreap: cannot write evidence {} ({e})",
                report::escape_human(&path.to_string_lossy())
            );
            code = report::EXIT_SETUP;
        }
    }
    ExitCode::from(code)
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn run(_opts: &Options) -> ExitCode {
    eprintln!(
        "subreap: this build cannot supervise anything: subreap {} supports Linux on x86-64 and 64-bit Arm only \
         (it needs PR_SET_CHILD_SUBREAPER and /proc). Nothing was run.",
        env!("CARGO_PKG_VERSION")
    );
    ExitCode::from(report::EXIT_SETUP)
}
