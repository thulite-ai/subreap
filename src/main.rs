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

/// `eprintln!` that ignores a write error. A full or closed stderr must not
/// crash the run after the command finished: the verdict, the report and the
/// evidence files still matter.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

/// `eprint!` that ignores a write error, like [`say!`].
macro_rules! say_text {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stderr(), $($arg)*);
    }};
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod cgroup;
mod cli;
mod evidence;
mod html;
mod html_fonts;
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
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if let Some(code) = supervise::maybe_run_demo_worker() {
        return code;
    }

    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let parsed = cli::parse(args.iter().cloned()).and_then(|parsed| {
        if let Parsed::Run(opts) | Parsed::Demo(opts) = &parsed {
            opts.check_outputs()?;
        }
        Ok(parsed)
    });
    match parsed {
        Ok(Parsed::Help) => print_out(cli::HELP),
        Ok(Parsed::Version) => print_out(concat!("subreap ", env!("CARGO_PKG_VERSION"))),
        Ok(Parsed::Run(opts)) => run(&opts),
        Ok(Parsed::Demo(opts)) => run_demo(&opts),
        Err(message) => {
            let message = report::escape_controls(&message);
            say!("subreap: {message}\nTry `subreap --help`.");
            retire_receipts(&args);
            ExitCode::from(report::EXIT_SETUP)
        }
    }
}

/// A command line that is refused runs nothing, so a receipt from an earlier run must not stand
/// in for this one. Any other file is left alone: these words may name anything, such as the
/// receipt of the command itself when `--` is missing.
fn retire_receipts(args: &[OsString]) {
    let mut words = args.iter().take_while(|word| *word != "--");
    while let Some(word) = words.next() {
        let flag = word
            .to_str()
            .and_then(|word| word.strip_prefix("--evidence"));
        let path = match flag {
            Some("") => words.next().map(Path::new),
            Some(rest) => rest.strip_prefix('=').map(Path::new),
            None => None,
        };
        if let Some(path) = path
            && path.is_file()
            && std::fs::read_to_string(path).is_ok_and(|old| old.starts_with(evidence::HEAD))
        {
            write_evidence(path, &evidence::refused());
        }
    }
}

/// Writes a receipt. Returns whether that worked.
fn write_evidence(path: &Path, body: &str) -> bool {
    let written = std::fs::write(path, body);
    if let Err(e) = &written {
        say!(
            "subreap: cannot write evidence {} ({e})",
            report::escape_human(&path.to_string_lossy())
        );
    }
    written.is_ok()
}

/// Writes one text to stdout. A reader that left early, such as `head`, is not an error.
fn print_out(text: &str) -> ExitCode {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    match writeln!(out, "{text}").and_then(|()| out.flush()) {
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
            say!("subreap: cannot write to stdout: {e}");
            ExitCode::from(report::EXIT_SETUP)
        }
        _ => ExitCode::SUCCESS,
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn emit_outputs(
    opts: &Options,
    result: &Result<report::Report, String>,
) -> (u8, Vec<evidence::Subject>) {
    let mut artifacts = Vec::new();
    let code = match result {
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
                color: report::stderr_wants_color(),
            };
            if !(opts.quiet && clean) {
                say_text!("{}", report.human(render));
            }
            if opts.json {
                say!("{}", report.json(opts.show_args, opts.show_resources));
            }
            let mut status = report.exit_code();
            let mut save = |path: &Path, role, name, body: String| {
                if let Err(e) = std::fs::write(path, &body) {
                    say!(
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
            say!("subreap: {}", report::escape_controls(message));
            report::EXIT_SETUP
        }
    };
    (code, artifacts)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run(opts: &Options) -> ExitCode {
    let result = supervise::run(opts);
    let (mut code, artifacts) = emit_outputs(opts, &result);
    if let Some(path) = &opts.evidence_path {
        let body = evidence::receipt(opts, result.as_ref().ok(), code, artifacts);
        if !write_evidence(path, &body) {
            code = report::EXIT_SETUP;
        }
    }
    ExitCode::from(code)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn run_demo(opts: &Options) -> ExitCode {
    let (result, effective_opts) = match supervise::run_demo(opts) {
        Ok((rep, eff)) => (Ok(rep), eff),
        Err(msg) => (Err(msg), opts.clone()),
    };
    let (mut code, artifacts) = emit_outputs(&effective_opts, &result);
    if let Some(path) = &effective_opts.evidence_path {
        let body = evidence::receipt(&effective_opts, result.as_ref().ok(), code, artifacts);
        if !write_evidence(path, &body) {
            code = report::EXIT_SETUP;
        }
    }
    if code == report::EXIT_SETUP {
        return ExitCode::from(report::EXIT_SETUP);
    }
    if let Ok(rep) = &result
        && rep.survivors == 0
        && rep.leaked_live() > 0
    {
        if let Some(path) = &effective_opts.html_path {
            say!(
                "subreap: demo wrote interactive report to {}",
                report::escape_human(&path.to_string_lossy())
            );
        }
        return ExitCode::SUCCESS;
    }
    ExitCode::from(report::EXIT_SETUP)
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn run(_opts: &Options) -> ExitCode {
    say!(
        "subreap: this build cannot supervise anything: subreap {} supports Linux on x86-64 and 64-bit Arm only \
         (it needs PR_SET_CHILD_SUBREAPER and /proc). Nothing was run.",
        env!("CARGO_PKG_VERSION")
    );
    ExitCode::from(report::EXIT_SETUP)
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn run_demo(opts: &Options) -> ExitCode {
    run(opts)
}
