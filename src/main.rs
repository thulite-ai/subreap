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
mod json;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod procfs;
mod report;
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
    match supervise::run(opts) {
        Ok(report) => {
            let code = report.exit_code();
            let clean = code == 0 && report.leaks.is_empty();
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
            if let Some(path) = &opts.report_path {
                let mut body = report.report_v2_json(opts.show_args, opts.show_resources);
                body.push('\n');
                if let Err(e) = std::fs::write(path, body) {
                    eprintln!("subreap: cannot write report `{}`: {e}", path.display());
                    return ExitCode::from(report::EXIT_SETUP);
                }
            }
            if let Some(path) = &opts.evidence_path {
                let mut body = report.evidence_v1_json(opts.show_args, opts.show_resources);
                body.push('\n');
                if let Err(e) = std::fs::write(path, body) {
                    eprintln!("subreap: cannot write evidence `{}`: {e}", path.display());
                    return ExitCode::from(report::EXIT_SETUP);
                }
            }
            ExitCode::from(code)
        }
        Err(message) => {
            eprintln!("subreap: {message}");
            ExitCode::from(report::EXIT_SETUP)
        }
    }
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
