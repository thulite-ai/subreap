//! The command line: `subreap [options] -- <cmd> [args...]`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub(crate) const HELP: &str = "\
subreap: catch leaked processes, even double-forked closed-stdio orphans, and
diagnose pipe or flock deadlocks on Linux (PR_SET_CHILD_SUBREAPER + /proc).

USAGE
    subreap [options] -- <cmd> [args...]
    subreap demo [--html <FILE>]

EXAMPLES
    subreap demo                                               # run self-contained orphan demo -> leak.html
    subreap --kill-orphans --timeline -- cargo nextest run     # fail & clean up leaked test workers
    subreap --timeout-ms 1000 --html out.html -- ./my-test     # timeout deadlock autopsy + SVG report

OPTIONS
    --grace-ms <N>       wait up to N ms after the command exits for its
                         leftover processes to finish on their own (default 0)
    --kill-orphans       SIGTERM every leftover process, then SIGKILL the ones
                         still running after --kill-wait-ms, and reap them all
    --kill-wait-ms <N>   time between SIGTERM and SIGKILL (default 1000)
    --ignore-zombies     do not count exited descendants nobody collected
                         (zombies) as leaks; they are still reaped, and the
                         report says how many were ignored. Live leftovers
                         still fail the run
    --timeout-ms <N>     wall-clock limit for the command; on expiry a deadlock
                         autopsy runs, bounded tree cleanup is attempted, and
                         the exit code is 65 (or 1 with --exit-mode thulite)
    --tiny-pipe          give the command pipes (not your terminal) for stdout
                         and stderr, shrunk to the smallest size the kernel
                         allows (one page, 4096 bytes), drained concurrently
    --pipe-delay-ms <N>  as --tiny-pipe, but read nothing for the first N ms
                         (or until the command exits), so a command that
                         writes more than a page stalls and a deadlock shows
    --resources          safe resource summaries for live survivors (default on)
                         include RSS, FD counts, listening ports and locks
    --no-resources       disable resource inspection and raw path reporting
    --show-resources     enable inspection and opt into raw file, lock and
                         device paths (hidden by default)
    --include-inherited-fds
                         do not subtract FDs (>= 3) already open in subreap at
                         startup when counting survivor descriptors
    --deadlock-autopsy   inspect blocked syscalls, wchan, pipes and file locks
                         right before cleanup on --timeout-ms (automatic)
    --timeline           print monotonic (+  14 ms) supervisor-observed
                         lifecycle transitions (not exhaustive fork tracing)
    --cgroup <MODE>      delegated cgroup v2 containment: off (default), auto,
                         or require (exits 2 if delegation is unavailable)
    --cgroup-root <DIR>  use this delegated cgroup v2 directory instead of the
                         current leaf (implies require unless mode specified)
    --exit-mode <MODE>   exit code mapping: compat (default: 0/64/65/cmd code)
                         or thulite (0 clean, 1 leak/timeout/cmd fail, 2 setup)
    --html <FILE>        write an interactive offline SVG process tree and
                         timeout wait graph to FILE
    --json               print the report as one JSON line, last on stderr
    --report <FILE>      write clean versioned JSON (schema_version: 2) to
                         FILE, independent of the wrapped command's stderr
    --evidence <FILE>    write a thulite-evidence-v1 JSON envelope (outcome,
                         complete, claims, non_claims) to FILE
    --show-args          include each leftover process's command-line
                         arguments in reports (hidden by default)
    --quiet              print nothing of subreap's own unless there is a
                         leak, a timeout or a failure
    -h, --help           print this help
    -V, --version        print the version

EXIT CODES (--exit-mode compat, default)
    0    the command exited 0 and left no live or zombie descendant
         (no live one, with --ignore-zombies)
    1-63, 66-255
         the command's own exit code (128 + N if signal N ended it)
    64   the command exited 0 but left a live or zombie descendant
         (a live one, with --ignore-zombies)
    65   --timeout-ms expired (bounded tree cleanup attempted; report states
         observed survivors)
    2    bad command line, or subreap could not set itself up (including
         --cgroup require without delegation, or unwritable output file)

EXIT CODES (--exit-mode thulite)
    0    clean pass   1    leak, timeout, or command failure   2    setup error

Linux only (x86-64 and 64-bit Arm).";

/// Exit-code convention returned by `subreap`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ExitMode {
    #[default]
    Compat,
    Thulite,
}

impl ExitMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ExitMode::Compat => "compat",
            ExitMode::Thulite => "thulite",
        }
    }
}

/// Whether to place the command in an ephemeral delegated cgroup v2 subtree.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum CgroupMode {
    #[default]
    Off,
    Auto,
    Require,
}

impl CgroupMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            CgroupMode::Off => "off",
            CgroupMode::Auto => "auto",
            CgroupMode::Require => "require",
        }
    }
}

/// Everything a run needs to know.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent command-line switches, each read on its own"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) grace_ms: u64,
    pub(crate) kill_orphans: bool,
    pub(crate) ignore_zombies: bool,
    pub(crate) kill_wait_ms: u64,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) tiny_pipe: bool,
    pub(crate) pipe_delay_ms: u64,
    pub(crate) resources: bool,
    pub(crate) show_resources: bool,
    pub(crate) include_inherited_fds: bool,
    pub(crate) deadlock_autopsy: bool,
    pub(crate) timeline: bool,
    pub(crate) cgroup: CgroupMode,
    pub(crate) cgroup_root: Option<PathBuf>,
    pub(crate) exit_mode: ExitMode,
    pub(crate) html_path: Option<PathBuf>,
    pub(crate) json: bool,
    pub(crate) report_path: Option<PathBuf>,
    pub(crate) evidence_path: Option<PathBuf>,
    pub(crate) show_args: bool,
    pub(crate) quiet: bool,
    pub(crate) demo_label: Option<String>,
    pub(crate) command: Vec<OsString>,
}

impl Options {
    pub(crate) fn new() -> Self {
        Options {
            grace_ms: 0,
            kill_orphans: false,
            ignore_zombies: false,
            kill_wait_ms: 1000,
            timeout_ms: None,
            tiny_pipe: false,
            pipe_delay_ms: 0,
            resources: true,
            show_resources: false,
            include_inherited_fds: false,
            deadlock_autopsy: true,
            timeline: false,
            cgroup: CgroupMode::Off,
            cgroup_root: None,
            exit_mode: ExitMode::Compat,
            html_path: None,
            json: false,
            report_path: None,
            evidence_path: None,
            show_args: false,
            quiet: false,
            demo_label: None,
            command: Vec::new(),
        }
    }

    /// Refuses an output that would destroy a file that the command names or gets open, or
    /// another output.
    pub(crate) fn check_outputs(&self) -> Result<(), String> {
        let outputs = [
            ("--report", &self.report_path),
            ("--html", &self.html_path),
            ("--evidence", &self.evidence_path),
        ];
        // Without an output nothing can be lost. A look at a file can wait for a server that
        // does not answer.
        if outputs.iter().all(|(_, path)| path.is_none()) {
            return Ok(());
        }
        let named = self
            .command
            .iter()
            .filter_map(|word| file_id(Path::new(word)))
            .map(|id| (id, String::from("is a file the command names")));
        let open = open_inputs()
            .into_iter()
            .map(|id| (id, String::from("is a file the command gets open")));
        let mut taken: Vec<(PathBuf, String)> = named.chain(open).collect();
        for (name, path) in outputs {
            let Some(path) = path else { continue };
            let Some(id) = file_id(path) else { continue };
            if let Some((_, why)) = taken.iter().find(|(other, _)| *other == id) {
                return Err(format!(
                    "{name} {} {why}; write it somewhere else",
                    path.display()
                ));
            }
            taken.push((id, format!("names the same file as {name}")));
        }
        Ok(())
    }
}

/// The files that this process was started with, open for reading, such as its standard input.
#[cfg(unix)]
fn open_inputs() -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .flatten()
        // The mode of the link itself says how the file is open.
        .filter(|fd| fd.metadata().is_ok_and(|link| link.mode() & 0o400 != 0))
        .filter_map(|fd| file_id(&fd.path()))
        .collect()
}

#[cfg(not(unix))]
fn open_inputs() -> Vec<PathBuf> {
    Vec::new()
}

/// What tells one file from another: every path to a regular file gives the same answer,
/// and so does every path to a place where there is no file yet. Devices and pipes have none.
fn file_id(path: &Path) -> Option<PathBuf> {
    match std::fs::metadata(path) {
        #[cfg(unix)]
        Ok(meta) if meta.is_file() => {
            use std::os::unix::fs::MetadataExt as _;
            Some(PathBuf::from(format!("{}:{}", meta.dev(), meta.ino())))
        }
        #[cfg(not(unix))]
        Ok(meta) if meta.is_file() => std::fs::canonicalize(path).ok(),
        Ok(_) => None,
        Err(_) => {
            // A link to a file that is not there yet names that file. Linux follows 40 links.
            let mut path = path.to_path_buf();
            for _ in 0..40 {
                let Ok(target) = std::fs::read_link(&path) else {
                    break;
                };
                path.pop();
                path.push(target);
            }
            let folder = path.parent().filter(|p| !p.as_os_str().is_empty());
            let folder = std::fs::canonicalize(folder.unwrap_or(Path::new("."))).ok()?;
            Some(folder.join(path.file_name()?))
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Parsed {
    Run(Options),
    Demo(Options),
    Help,
    Version,
}

/// Parses the arguments after the program name. Errors are one-line messages.
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Parsed, String> {
    let mut opts = Options::new();
    let mut args = args.into_iter();
    let mut explicit_mode = false;
    let mut is_demo = false;
    while let Some(arg) = args.next() {
        let Some(text) = arg.to_str() else {
            return Err(String::from(
                "options must be valid UTF-8; put the command after `--`",
            ));
        };
        if text == "--" {
            if is_demo {
                return Err(String::from(
                    "demo takes no command; usage: subreap demo [--html <FILE>]",
                ));
            }
            opts.command = args.collect();
            break;
        }
        let (name, inline) = match text.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_owned())),
            _ => (text, None),
        };
        if let Some(early) = parse_option(
            name,
            text,
            inline,
            &mut args,
            &mut opts,
            &mut explicit_mode,
            &mut is_demo,
        )? {
            return Ok(early);
        }
    }
    if opts.cgroup_root.is_some() {
        if !explicit_mode {
            opts.cgroup = CgroupMode::Require;
        } else if opts.cgroup == CgroupMode::Off {
            return Err("--cgroup-root conflicts with --cgroup off".into());
        }
    }
    if is_demo {
        opts.kill_orphans = true;
        opts.timeline = true;
        opts.demo_label = Some(String::from("demo-suite"));
        if opts.html_path.is_none() {
            opts.html_path = Some(PathBuf::from("leak.html"));
        }
        return Ok(Parsed::Demo(opts));
    }
    if opts.command.is_empty() {
        return Err(String::from(
            "no command given; usage: subreap [options] -- <cmd> [args...]",
        ));
    }
    Ok(Parsed::Run(opts))
}

fn parse_option(
    name: &str,
    raw: &str,
    inline: Option<String>,
    args: &mut impl Iterator<Item = OsString>,
    opts: &mut Options,
    explicit_mode: &mut bool,
    is_demo: &mut bool,
) -> Result<Option<Parsed>, String> {
    match name {
        "-h" | "--help" => {
            no_value(name, inline.as_deref())?;
            return Ok(Some(Parsed::Help));
        }
        "-V" | "--version" => {
            no_value(name, inline.as_deref())?;
            return Ok(Some(Parsed::Version));
        }
        "--kill-orphans" => flag(name, inline.as_deref(), &mut opts.kill_orphans)?,
        "--ignore-zombies" => flag(name, inline.as_deref(), &mut opts.ignore_zombies)?,
        "--tiny-pipe" => flag(name, inline.as_deref(), &mut opts.tiny_pipe)?,
        "--resources" => flag(name, inline.as_deref(), &mut opts.resources)?,
        "--no-resources" => {
            no_value(name, inline.as_deref())?;
            opts.resources = false;
            opts.show_resources = false;
        }
        "--show-resources" => {
            flag(name, inline.as_deref(), &mut opts.show_resources)?;
            opts.resources = true;
        }
        "--include-inherited-fds" => {
            flag(name, inline.as_deref(), &mut opts.include_inherited_fds)?;
        }
        "--deadlock-autopsy" => flag(name, inline.as_deref(), &mut opts.deadlock_autopsy)?,
        "--timeline" => flag(name, inline.as_deref(), &mut opts.timeline)?,
        "--json" => flag(name, inline.as_deref(), &mut opts.json)?,
        "--show-args" => flag(name, inline.as_deref(), &mut opts.show_args)?,
        "--quiet" => flag(name, inline.as_deref(), &mut opts.quiet)?,
        "--grace-ms" => opts.grace_ms = number(name, &value(name, inline, args)?)?,
        "--kill-wait-ms" => opts.kill_wait_ms = number(name, &value(name, inline, args)?)?,
        "--pipe-delay-ms" => {
            opts.pipe_delay_ms = number(name, &value(name, inline, args)?)?;
            opts.tiny_pipe = true;
        }
        "--timeout-ms" => {
            let ms = number(name, &value(name, inline, args)?)?;
            if ms == 0 {
                return Err(String::from("--timeout-ms must be at least 1"));
            }
            opts.timeout_ms = Some(ms);
        }
        "--cgroup" => {
            *explicit_mode = true;
            opts.cgroup = parse_cgroup_mode(&string_value(name, inline, args)?)?;
        }
        "--exit-mode" => {
            opts.exit_mode = parse_exit_mode(&string_value(name, inline, args)?)?;
        }
        "--cgroup-root" => opts.cgroup_root = Some(path_value(name, inline, args)?),
        "--html" => opts.html_path = Some(path_value(name, inline, args)?),
        "--report" => opts.report_path = Some(path_value(name, inline, args)?),
        "--evidence" => opts.evidence_path = Some(path_value(name, inline, args)?),
        other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
        "demo" if !*is_demo => *is_demo = true,
        _ => {
            if *is_demo {
                return Err(format!(
                    "unexpected argument `{raw}`; usage: subreap demo [--html <FILE>]"
                ));
            }
            return Err(format!(
                "unexpected argument `{raw}`; put `--` before the command"
            ));
        }
    }
    Ok(None)
}

fn parse_cgroup_mode(mode: &str) -> Result<CgroupMode, String> {
    match mode {
        "off" => Ok(CgroupMode::Off),
        "auto" => Ok(CgroupMode::Auto),
        "require" => Ok(CgroupMode::Require),
        _ => Err(format!(
            "--cgroup must be one of `off`, `auto`, or `require`, got `{mode}`"
        )),
    }
}

fn parse_exit_mode(mode: &str) -> Result<ExitMode, String> {
    match mode {
        "compat" => Ok(ExitMode::Compat),
        "thulite" => Ok(ExitMode::Thulite),
        _ => Err(format!(
            "--exit-mode must be `compat` or `thulite`, got `{mode}`"
        )),
    }
}

fn no_value(name: &str, inline: Option<&str>) -> Result<(), String> {
    if inline.is_some() {
        return Err(format!("{name} takes no value"));
    }
    Ok(())
}

fn flag(name: &str, inline: Option<&str>, slot: &mut bool) -> Result<(), String> {
    no_value(name, inline)?;
    *slot = true;
    Ok(())
}

fn value(
    name: &str,
    inline: Option<String>,
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    match rest.next() {
        Some(v) => v
            .into_string()
            .map_err(|_| format!("{name} needs a number")),
        None => Err(format!("{name} needs a value")),
    }
}

fn string_value(
    name: &str,
    inline: Option<String>,
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    match rest.next() {
        Some(v) => v
            .into_string()
            .map_err(|_| format!("{name} needs a UTF-8 value")),
        None => Err(format!("{name} needs a value")),
    }
}

fn path_value(
    name: &str,
    inline: Option<String>,
    rest: &mut impl Iterator<Item = OsString>,
) -> Result<PathBuf, String> {
    let raw = match inline {
        Some(v) => Some(OsString::from(v)),
        // A word of its own that starts with `-` is the next option. `--report=-x` and
        // `--report ./-x` name a file called that.
        None => rest
            .next()
            .filter(|word| !word.as_encoded_bytes().starts_with(b"-")),
    };
    raw.filter(|word| !word.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| format!("{name} needs a file path"))
}

fn number(name: &str, text: &str) -> Result<u64, String> {
    text.parse()
        .map_err(|_| format!("{name} needs a whole number of milliseconds, got `{text}`"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_strs(args: &[&str]) -> Result<Parsed, String> {
        parse(args.iter().map(OsString::from))
    }

    fn run(args: &[&str]) -> Options {
        match parse_strs(args) {
            Ok(Parsed::Run(o)) => o,
            other => panic!("expected a run, got {other:?}"),
        }
    }

    #[test]
    fn defaults_and_command() {
        let o = run(&["--", "sh", "-c", "exit 3"]);
        assert_eq!(
            o,
            Options {
                command: vec!["sh".into(), "-c".into(), "exit 3".into()],
                ..Options::new()
            }
        );
    }

    #[test]
    fn options_come_before_the_separator_only() {
        let o = run(&[
            "--grace-ms",
            "50",
            "--kill-orphans",
            "--timeout-ms=900",
            "--json",
            "--",
            "x",
            "--grace-ms",
            "1",
        ]);
        assert_eq!(
            (o.grace_ms, o.kill_orphans, o.timeout_ms, o.json),
            (50, true, Some(900), true)
        );
        assert_eq!(o.command.len(), 3);
    }

    #[test]
    fn pipe_delay_implies_tiny_pipe() {
        let o = run(&["--pipe-delay-ms", "300", "--", "x"]);
        assert!(o.tiny_pipe);
        assert_eq!(o.pipe_delay_ms, 300);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse_strs(&[]).is_err());
        assert!(parse_strs(&["--"]).is_err());
        assert!(
            parse_strs(&["--bogus", "--", "x"])
                .unwrap_err()
                .contains("unknown option")
        );
        assert!(parse_strs(&["sleep", "1"]).unwrap_err().contains("--"));
        assert!(parse_strs(&["--timeout-ms", "0", "--", "x"]).is_err());
        assert!(parse_strs(&["--grace-ms", "soon", "--", "x"]).is_err());
        assert!(parse_strs(&["--grace-ms"]).is_err());
        assert!(parse_strs(&["--json=yes", "--", "x"]).is_err());
        assert!(parse_strs(&["--cgroup", "bogus", "--", "x"]).is_err());
        assert!(parse_strs(&["--cgroup"]).is_err());
        assert!(parse_strs(&["--report"]).is_err());
        assert!(parse_strs(&["--report=", "--", "x"]).is_err());
        for next in ["--", "--json", "-"] {
            let err = parse_strs(&["--report", next, "--", "x"]).unwrap_err();
            assert_eq!(err, "--report needs a file path", "{next}");
        }
        // Behind `=` it is clear what is meant.
        assert_eq!(
            run(&["--report=-x", "--", "x"]).report_path,
            Some("-x".into())
        );
        assert!(parse_strs(&["--evidence"]).is_err());
        assert!(parse_strs(&["--evidence=", "--", "x"]).is_err());
    }

    #[test]
    fn help_and_version_take_no_value() {
        for arg in [
            "--help=",
            "--help=foo",
            "--version=",
            "--version=1",
            "--ignore-zombies=no",
            "--timeline=1",
            "--resources=1",
            "--no-resources=1",
            "--show-resources=1",
            "--deadlock-autopsy=1",
        ] {
            let err = parse_strs(&[arg, "--", "x"]).unwrap_err();
            assert!(err.ends_with("takes no value"), "{arg}: {err}");
        }
        assert!(
            parse_strs(&["-h=foo"])
                .unwrap_err()
                .contains("unknown option")
        );
        assert!(
            parse_strs(&["-V=1"])
                .unwrap_err()
                .contains("unknown option")
        );
    }

    #[test]
    fn ignore_zombies_is_a_plain_switch() {
        assert!(!run(&["--", "x"]).ignore_zombies);
        assert!(run(&["--ignore-zombies", "--", "x"]).ignore_zombies);
    }

    #[test]
    fn show_args_is_off_unless_asked() {
        assert!(!run(&["--", "x"]).show_args);
        assert!(run(&["--show-args", "--", "x"]).show_args);
        assert!(
            parse_strs(&["--show-args=1", "--", "x"])
                .unwrap_err()
                .ends_with("takes no value")
        );
    }

    #[test]
    fn new_forensics_and_containment_flags_parse() {
        let o = run(&[
            "--resources",
            "--show-resources",
            "--deadlock-autopsy",
            "--timeline",
            "--cgroup=require",
            "--report",
            "/tmp/r.json",
            "--evidence=/tmp/e.json",
            "--",
            "true",
        ]);
        assert!(o.resources);
        assert!(o.show_resources);
        assert!(o.deadlock_autopsy);
        assert!(o.timeline);
        assert_eq!(o.cgroup, CgroupMode::Require);
        assert_eq!(o.report_path, Some(PathBuf::from("/tmp/r.json")));
        assert_eq!(o.evidence_path, Some(PathBuf::from("/tmp/e.json")));
        assert_eq!(
            run(&["--cgroup", "auto", "--", "x"]).cgroup,
            CgroupMode::Auto
        );
        assert_eq!(run(&["--cgroup", "off", "--", "x"]).cgroup, CgroupMode::Off);
    }

    #[test]
    fn resource_switches_and_output_paths() {
        let opts = run(&["--show-resources", "--no-resources", "--", "x"]);
        assert!(!opts.resources && !opts.show_resources);
        let opts = run(&["--no-resources", "--resources", "--", "x"]);
        assert!(opts.resources && !opts.show_resources);
        let opts = run(&[
            "--no-resources",
            "--show-resources",
            "--html=a.html",
            "--cgroup-root",
            "cg",
            "--",
            "x",
        ]);
        assert!(opts.resources && opts.show_resources);
        assert_eq!(opts.cgroup, CgroupMode::Require);
        assert_eq!(opts.html_path, Some("a.html".into()));
        assert_eq!(
            run(&["--cgroup-root=cg", "--cgroup=auto", "--", "x"]).cgroup,
            CgroupMode::Auto
        );
        assert!(parse_strs(&["--cgroup-root=cg", "--cgroup=off", "--", "x"]).is_err());
        assert!(parse_strs(&["--html=", "--", "x"]).is_err());
        assert!(parse_strs(&["--cgroup-root=", "--", "x"]).is_err());
    }

    #[test]
    fn help_and_version_win() {
        assert_eq!(parse_strs(&["--help"]), Ok(Parsed::Help));
        assert_eq!(parse_strs(&["-V"]), Ok(Parsed::Version));
    }

    #[test]
    fn demo_subcommand_and_new_v02_flags_parse() {
        let Parsed::Demo(demo) = parse_strs(&["demo"]).unwrap() else {
            panic!("expected Parsed::Demo");
        };
        assert!(demo.kill_orphans);
        assert!(demo.timeline);
        assert_eq!(demo.html_path, Some(PathBuf::from("leak.html")));
        assert_eq!(demo.demo_label.as_deref(), Some("demo-suite"));

        let Parsed::Demo(custom) = parse_strs(&["demo", "--html", "custom.html"]).unwrap() else {
            panic!("expected Parsed::Demo");
        };
        assert_eq!(custom.html_path, Some(PathBuf::from("custom.html")));

        assert!(parse_strs(&["demo", "extra"]).is_err());
        assert!(parse_strs(&["demo", "--", "true"]).is_err());
        // `demo` after `--` is a regular command name, not the demo subcommand.
        assert_eq!(run(&["--", "demo"]).command, vec![OsString::from("demo")]);

        let thulite = run(&[
            "--exit-mode",
            "thulite",
            "--include-inherited-fds",
            "--",
            "true",
        ]);
        assert_eq!(thulite.exit_mode, ExitMode::Thulite);
        assert!(thulite.include_inherited_fds);
        assert_eq!(
            run(&["--exit-mode=compat", "--", "true"]).exit_mode,
            ExitMode::Compat
        );
        assert!(parse_strs(&["--exit-mode", "bogus", "--", "true"]).is_err());
        assert!(
            parse_strs(&["--include-inherited-fds=1", "--", "true"])
                .unwrap_err()
                .ends_with("takes no value")
        );
    }
}
