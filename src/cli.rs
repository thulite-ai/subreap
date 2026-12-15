//! The command line: `subreap [options] -- <cmd> [args...]`.

use std::ffi::OsString;

pub(crate) const HELP: &str = "\
subreap: run a command as a Linux subreaper and fail it when it leaves a process behind

USAGE
    subreap [options] -- <cmd> [args...]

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
    --timeout-ms <N>     wall-clock limit for the command; on expiry the whole
                         process tree is killed and the exit code is 65
    --tiny-pipe          give the command pipes (not your terminal) for stdout
                         and stderr, shrunk to the smallest size the kernel
                         allows (one page, 4096 bytes), drained concurrently
    --pipe-delay-ms <N>  as --tiny-pipe, but read nothing for the first N ms
                         (or until the command exits), so a command that
                         writes more than a page stalls and a deadlock shows
    --json               print the report as one JSON line, last on stderr
    --show-args          include each leftover process's command-line
                         arguments in the report. Off by default: the report
                         names pid, state, parent and the short executable
                         name (`comm`) only
    --quiet              print nothing of subreap's own unless there is a
                         leak, a timeout or a failure
    -h, --help           print this help
    -V, --version        print the version

EXIT CODES
    0    the command exited 0 and left no live or zombie descendant
         (no live one, with --ignore-zombies)
    1-63, 66-255
         the command's own exit code (128 + N if signal N ended it)
    64   the command exited 0 but left a live or zombie descendant
         (a live one, with --ignore-zombies)
    65   --timeout-ms expired (everything was killed)
    2    bad command line, or subreap could not set itself up

Linux only (x86-64 and 64-bit Arm).";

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
    pub(crate) json: bool,
    pub(crate) show_args: bool,
    pub(crate) quiet: bool,
    pub(crate) command: Vec<OsString>,
}

impl Options {
    fn new() -> Self {
        Options {
            grace_ms: 0,
            kill_orphans: false,
            ignore_zombies: false,
            kill_wait_ms: 1000,
            timeout_ms: None,
            tiny_pipe: false,
            pipe_delay_ms: 0,
            json: false,
            show_args: false,
            quiet: false,
            command: Vec::new(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Parsed {
    Run(Options),
    Help,
    Version,
}

/// Parses the arguments after the program name. Errors are one-line messages.
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Parsed, String> {
    let mut opts = Options::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let Some(text) = arg.to_str() else {
            return Err(String::from(
                "options must be valid UTF-8; put the command after `--`",
            ));
        };
        if text == "--" {
            opts.command = args.collect();
            break;
        }
        let (name, inline) = match text.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_owned())),
            _ => (text, None),
        };
        match name {
            "-h" | "--help" => {
                no_value(name, inline.as_deref())?;
                return Ok(Parsed::Help);
            }
            "-V" | "--version" => {
                no_value(name, inline.as_deref())?;
                return Ok(Parsed::Version);
            }
            "--kill-orphans" => flag(name, inline.as_deref(), &mut opts.kill_orphans)?,
            "--ignore-zombies" => flag(name, inline.as_deref(), &mut opts.ignore_zombies)?,
            "--tiny-pipe" => flag(name, inline.as_deref(), &mut opts.tiny_pipe)?,
            "--json" => flag(name, inline.as_deref(), &mut opts.json)?,
            "--show-args" => flag(name, inline.as_deref(), &mut opts.show_args)?,
            "--quiet" => flag(name, inline.as_deref(), &mut opts.quiet)?,
            "--grace-ms" => opts.grace_ms = number(name, &value(name, inline, &mut args)?)?,
            "--kill-wait-ms" => opts.kill_wait_ms = number(name, &value(name, inline, &mut args)?)?,
            "--pipe-delay-ms" => {
                opts.pipe_delay_ms = number(name, &value(name, inline, &mut args)?)?;
                opts.tiny_pipe = true;
            }
            "--timeout-ms" => {
                let ms = number(name, &value(name, inline, &mut args)?)?;
                if ms == 0 {
                    return Err(String::from("--timeout-ms must be at least 1"));
                }
                opts.timeout_ms = Some(ms);
            }
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
            _ => {
                return Err(format!(
                    "unexpected argument `{text}`; put `--` before the command"
                ));
            }
        }
    }
    if opts.command.is_empty() {
        return Err(String::from(
            "no command given; usage: subreap [options] -- <cmd> [args...]",
        ));
    }
    Ok(Parsed::Run(opts))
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
    }

    #[test]
    fn help_and_version_take_no_value() {
        for arg in [
            "--help=",
            "--help=foo",
            "--version=",
            "--version=1",
            "--ignore-zombies=no",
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
    fn help_and_version_win() {
        assert_eq!(parse_strs(&["--help"]), Ok(Parsed::Help));
        assert_eq!(parse_strs(&["-V"]), Ok(Parsed::Version));
    }
}
