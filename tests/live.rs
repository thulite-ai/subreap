//! Live tests: each one runs the real `subreap` binary on a real command
//! under the real kernel and then looks at `/proc` itself.
#![forbid(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::naive_bytecount,
    reason = "test helpers: a failed expectation should abort the test with a message; \
              counting bytes of captured output needs no crate"
)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// A scratch folder inside the build folder, fresh for each test.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("live-{name}"));
    fs::remove_dir_all(&dir).ok();
    fs::create_dir_all(&dir).expect("scratch folder");
    dir
}

fn command(args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_subreap"));
    c.args(args);
    c
}

/// Runs subreap to completion; returns what it printed and its own pid.
fn run(args: &[&str], envs: &[(&str, &Path)]) -> (Output, u32) {
    let mut c = command(args);
    for (k, v) in envs {
        c.env(k, v);
    }
    let child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn subreap");
    let pid = child.id();
    (child.wait_with_output().expect("wait for subreap"), pid)
}

fn stderr_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The JSON report: the last line of stderr that starts with `{`.
fn report(out: &Output) -> String {
    stderr_text(out)
        .lines()
        .rev()
        .find(|l| l.starts_with("{\"command_exit\""))
        .expect("a JSON report on stderr")
        .to_owned()
}

/// The raw text of `"key":value`, up to the next comma or brace.
fn field<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("no {key} in {json}"))
        + needle.len();
    let rest = &json[start..];
    &rest[..rest.find([',', '}']).unwrap_or(rest.len())]
}

fn number(json: &str, key: &str) -> u64 {
    field(json, key)
        .parse()
        .unwrap_or_else(|_| panic!("{key} is not a number in {json}"))
}

/// The part of the report that describes the leaks.
fn leaks(json: &str) -> &str {
    json.split("\"leaks\":[").nth(1).expect("a leaks array")
}

fn pid_from(file: &Path) -> u32 {
    fs::read_to_string(file)
        .expect("pid file")
        .trim()
        .parse()
        .expect("a pid")
}

fn gone(pid: u32) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
}

/// Kills the pid in a file when dropped, so a failed test leaves nothing.
struct KillOnDrop(PathBuf);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Ok(text) = fs::read_to_string(&self.0)
            && let Ok(pid) = text.trim().parse::<u32>()
        {
            Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .stderr(Stdio::null())
                .status()
                .ok();
        }
    }
}

/// A child of `parent`, found by reading `/proc`, once one exists.
fn child_of(parent: u32) -> u32 {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        for entry in fs::read_dir("/proc").expect("/proc").flatten() {
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let Some(rest) = stat.rsplit_once(") ").map(|(_, r)| r) else {
                continue;
            };
            let mut it = rest.split_whitespace();
            if it.nth(1).and_then(|p| p.parse::<u32>().ok()) == Some(parent)
                && let Ok(pid) = entry.file_name().to_string_lossy().parse()
            {
                return pid;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("subreap {parent} never started a child");
}

/// How many zombies `parent` has right now, read from `/proc`.
fn zombie_children_of(parent: u32) -> usize {
    fs::read_dir("/proc")
        .expect("/proc")
        .flatten()
        .filter(|entry| {
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                return false;
            };
            let Some((_, rest)) = stat.rsplit_once(") ") else {
                return false;
            };
            let mut fields = rest.split_whitespace();
            let state = fields.next();
            let ppid = fields.next().and_then(|p| p.parse::<u32>().ok());
            state == Some("Z") && ppid == Some(parent)
        })
        .count()
}

/// Waits until `file` exists.
fn wait_for(file: &Path) {
    let end = Instant::now() + Duration::from_secs(10);
    while !file.exists() {
        assert!(Instant::now() < end, "{} never appeared", file.display());
        thread::sleep(Duration::from_millis(10));
    }
}

/// A command that leaves a live grandchild with stdin, stdout and stderr all
/// closed: the case `cargo nextest` cannot see. The grandchild's pid goes to
/// `$PIDFILE`, and the parent waits until the grandchild has closed stdio and
/// completed `exec sleep 30` so slow runners (and `dash`) cannot race ahead.
/// `{tail}` is run after it, in the command itself.
fn closed_stdio_orphan(tail: &str) -> String {
    format!(
        "( ( exec <&- >&- 2>&-; exec sleep 30 ) & echo $! > \"$PIDFILE\" ); \
         read -r _p < \"$PIDFILE\"; \
         while ! {{ read -r _c < \"/proc/$_p/comm\" 2>/dev/null && [ \"$_c\" = sleep ]; }}; do :; done; \
         {tail}"
    )
}

// ---- the verdicts ----

#[test]
fn clean_command_exits_zero_with_no_leaks() {
    let (out, _) = run(&["--json", "--", "sh", "-c", "exit 0"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_text(&out));
    let json = report(&out);
    assert_eq!(number(&json, "leaked_live"), 0);
    assert_eq!(number(&json, "leaked_zombies"), 0);
    assert_eq!(field(&json, "timed_out"), "false");
    assert_eq!(field(&json, "command_exit"), "0");
    assert!(stderr_text(&out).contains("no leaked processes"));
}

#[test]
fn failing_command_keeps_its_exit_code() {
    let (out, _) = run(&["--json", "--", "sh", "-c", "exit 7"], &[]);
    assert_eq!(out.status.code(), Some(7));
    let json = report(&out);
    assert_eq!(field(&json, "command_exit"), "7");
    assert_eq!(number(&json, "leaked_live"), 0);
}

#[test]
fn failing_command_still_reports_its_leaks() {
    let dir = scratch("fail-leak");
    let pidfile = dir.join("pid");
    let _guard = KillOnDrop(pidfile.clone());
    let script = closed_stdio_orphan("exit 7");
    let (out, _) = run(
        &["--json", "--kill-orphans", "--", "sh", "-c", &script],
        &[("PIDFILE", &pidfile)],
    );
    assert_eq!(out.status.code(), Some(7), "{}", stderr_text(&out));
    let json = report(&out);
    assert_eq!(number(&json, "leaked_live"), 1);
    assert_eq!(
        field(leaks(&json), "pid").parse::<u32>().ok(),
        Some(pid_from(&pidfile))
    );
    assert!(gone(pid_from(&pidfile)));
}

#[test]
fn a_command_killed_by_a_signal_exits_128_plus_it() {
    let (out, _) = run(&["--json", "--", "sh", "-c", "kill -9 $$"], &[]);
    assert_eq!(out.status.code(), Some(137));
    let json = report(&out);
    assert_eq!(field(&json, "command_exit"), "null");
    assert_eq!(field(&json, "command_signal"), "9");
}

// ---- the nextest blind spot ----

#[test]
fn closed_stdio_orphan_is_caught_reported_killed_and_reaped() {
    let dir = scratch("blind-spot");
    let pidfile = dir.join("pid");
    let _guard = KillOnDrop(pidfile.clone());
    let script = closed_stdio_orphan("exit 0");
    let (out, subreap_pid) = run(
        &["--json", "--kill-orphans", "--", "sh", "-c", &script],
        &[("PIDFILE", &pidfile)],
    );
    let text = stderr_text(&out);
    assert_eq!(out.status.code(), Some(64), "{text}");
    let json = report(&out);
    assert_eq!(
        field(&json, "command_exit"),
        "0",
        "the command itself succeeded"
    );
    assert_eq!(number(&json, "leaked_live"), 1);
    assert_eq!(number(&json, "leaked_zombies"), 0);
    let l = leaks(&json);
    let pid = pid_from(&pidfile);
    assert_eq!(field(l, "pid").parse::<u32>().ok(), Some(pid));
    assert_eq!(
        field(l, "ppid").parse::<u32>().ok(),
        Some(subreap_pid),
        "adopted by subreap"
    );
    assert_eq!(field(l, "state"), "\"live\"");
    assert_eq!(field(l, "comm"), "\"sleep\"");
    assert!(
        !l.contains("cmdline"),
        "the default report leaves arguments out: {l}"
    );
    assert_eq!(field(l, "terminated"), "true");
    assert_eq!(field(l, "wait_status"), "\"signaled 15\"");
    assert_eq!(number(&json, "survivors"), 0);
    assert_eq!(number(&json, "reaped"), 1);
    assert!(text.contains("LEAK: command exited 0"), "{text}");
    assert!(text.contains(&format!("pid {pid} ")), "{text}");
    assert!(
        gone(pid),
        "the orphan must be dead and reaped, not a zombie"
    );
}

#[test]
fn closed_stdio_orphan_really_holds_no_stream_and_is_left_alone_without_the_flag() {
    let dir = scratch("blind-spot-open");
    let pidfile = dir.join("pid");
    let _guard = KillOnDrop(pidfile.clone());
    let script = closed_stdio_orphan("exit 0");
    let (out, subreap_pid) = run(
        &["--json", "--", "sh", "-c", &script],
        &[("PIDFILE", &pidfile)],
    );
    let text = stderr_text(&out);
    assert_eq!(out.status.code(), Some(64), "{text}");
    let json = report(&out);
    assert_eq!(number(&json, "leaked_live"), 1);
    assert_eq!(number(&json, "survivors"), 1);
    assert_eq!(field(leaks(&json), "terminated"), "false");
    let pid = pid_from(&pidfile);
    assert!(
        text.contains(&format!(
            "subreap: hint: rerun with --kill-orphans, or: kill {pid}"
        )),
        "missing actionable survivor hint:\n{text}"
    );
    // Why a runner that waits for output to close never sees this process:
    // it holds no inherited stdio pipe or stream (fds 0/1/2 are closed, or
    // reopened to `/dev/null` by Rust-based `uutils` `sleep` on Ubuntu 26.04+).
    assert!(
        !gone(pid),
        "without --kill-orphans the survivor keeps running (parent was {subreap_pid})"
    );
    for std_fd in ["0", "1", "2"] {
        if let Ok(target) = fs::read_link(format!("/proc/{pid}/fd/{std_fd}")) {
            assert_eq!(
                target,
                Path::new("/dev/null"),
                "fd {std_fd} still holds an open stream: {}",
                target.display()
            );
        }
    }
}

#[test]
fn unreaped_zombie_is_caught_and_reaped() {
    // `true &` exits at once and nobody waits for it; the shell then becomes
    // `sleep`, which never waits either, and exits, handing the zombie over.
    let (out, subreap_pid) = run(&["--json", "--", "sh", "-c", "true & exec sleep 0.3"], &[]);
    let text = stderr_text(&out);
    assert_eq!(out.status.code(), Some(64), "{text}");
    let json = report(&out);
    assert_eq!(number(&json, "leaked_live"), 0);
    assert_eq!(number(&json, "leaked_zombies"), 1);
    let l = leaks(&json);
    assert_eq!(field(l, "state"), "\"zombie\"");
    assert_eq!(field(l, "ppid").parse::<u32>().ok(), Some(subreap_pid));
    assert_eq!(field(l, "wait_status"), "\"exited 0\"");
    assert_eq!(number(&json, "reaped"), 1);
    assert_eq!(number(&json, "survivors"), 0);
    assert!(
        gone(field(l, "pid").parse().expect("a pid")),
        "the zombie must be collected"
    );
    assert!(text.contains("zombie pid "), "{text}");
}

/// A shell that becomes subreap keeps its background jobs. They are not the command's.
#[test]
fn a_child_from_before_the_start_is_left_alone() {
    let dir = scratch("earlier-child");
    let (pidfile, receipt, ran) = (dir.join("pid"), dir.join("ev.json"), dir.join("ran"));
    let _guard = KillOnDrop(pidfile.clone());
    let shell = |script: &str| {
        Command::new("sh")
            .args(["-c", script])
            .env("SUBREAP", env!("CARGO_BIN_EXE_subreap"))
            .env("PIDFILE", &pidfile)
            .env("RECEIPT", &receipt)
            .env("RAN", &ran)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("run sh")
    };
    let out = shell(
        "sleep 30 >/dev/null 2>&1 & echo $! > \"$PIDFILE\"; \
         exec \"$SUBREAP\" --kill-orphans --evidence \"$RECEIPT\" -- touch \"$RAN\"",
    );
    let (text, pid) = (stderr_text(&out), pid_from(&pidfile));
    assert_eq!(out.status.code(), Some(2), "{text}");
    assert!(text.contains(&format!("(pid {pid})")), "{text}");
    assert!(!ran.exists(), "the command must not start");
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("still there");
    assert!(!stat.contains(") Z "), "it was killed: {stat}");
    let receipt_text = fs::read_to_string(&receipt).unwrap();
    assert!(
        receipt_text.contains(r#""outcome":"unknown""#),
        "{receipt_text}"
    );

    // One that has ended already left nobody behind, and is no leak of the command.
    let out = shell(
        "true & P=$! exec sh -c 'while read -r _ _ s _ < /proc/$P/stat && [ \"$s\" != Z ]; \
         do :; done 2>/dev/null; exec \"$SUBREAP\" -- touch \"$RAN\"'",
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr_text(&out));
    assert!(ran.exists());
}

#[test]
fn grace_lets_a_slow_shutdown_finish_and_without_it_the_process_is_a_leak() {
    let script = "( sleep 0.4 <&- >&- 2>&- & ); exit 0";
    let (out, _) = run(
        &["--json", "--grace-ms", "3000", "--", "sh", "-c", script],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr_text(&out));
    let json = report(&out);
    assert_eq!(number(&json, "leaked_live"), 0);
    assert_eq!(number(&json, "leaked_zombies"), 0);
    assert_eq!(number(&json, "settled"), 1);
    assert!(
        number(&json, "elapsed_ms") < 2500,
        "the grace ends as soon as nothing is left: {json}"
    );

    let (out, _) = run(&["--json", "--", "sh", "-c", script], &[]);
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    assert_eq!(number(&report(&out), "leaked_live"), 1);
}

#[test]
fn an_orphan_that_ignores_sigterm_gets_sigkill_after_the_wait() {
    let dir = scratch("ignores-term");
    let (pidfile, ready) = (dir.join("pid"), dir.join("ready"));
    let _guard = KillOnDrop(pidfile.clone());
    let script = "(trap '' TERM; : > \"$READY\"; exec sleep 30 <&- >&- 2>&-) & echo $! > \"$PIDFILE\"; \
                  until [ -e \"$READY\" ]; do sleep 0.01; done; exit 0";
    let (out, _) = run(
        &[
            "--json",
            "--kill-orphans",
            "--kill-wait-ms",
            "400",
            "--",
            "sh",
            "-c",
            script,
        ],
        &[("PIDFILE", &pidfile), ("READY", &ready)],
    );
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let json = report(&out);
    assert_eq!(field(leaks(&json), "wait_status"), "\"signaled 9\"");
    assert!(
        number(&json, "elapsed_ms") >= 400,
        "SIGKILL waits for --kill-wait-ms: {json}"
    );
    assert!(gone(pid_from(&pidfile)));
}

/// The main thread ends at once. Another thread then writes the pid file and
/// keeps the process running.
const MAIN_THREAD_ENDS: &str = r#"
import ctypes, os, threading, time

def stay():
    while " Z " not in open("/proc/self/stat").read():
        time.sleep(0.001)
    with open(os.environ["PIDFILE"] + ".new", "w") as f:
        f.write(str(os.getpid()))
    os.rename(os.environ["PIDFILE"] + ".new", os.environ["PIDFILE"])
    time.sleep(30)

threading.Thread(target=stay).start()
ctypes.CDLL(None).syscall({"x86_64": 60, "aarch64": 93}[os.uname().machine], 0)
"#;

#[test]
fn a_process_whose_main_thread_ended_is_live_and_is_cleaned_up() {
    let dir = scratch("main-thread-ended");
    let program = dir.join("ends.py");
    fs::write(&program, MAIN_THREAD_ENDS).expect("write the program");
    let pidfile = dir.join("pid");
    let _guard = KillOnDrop(pidfile.clone());
    let started = "python3 \"$PROGRAM\" & while [ ! -e \"$PIDFILE\" ]; do sleep 0.01; done";
    let envs = [
        ("PROGRAM", program.as_path()),
        ("PIDFILE", pidfile.as_path()),
        ("NEXTEST_TEST_NAME", Path::new("net::keeps_a_thread")),
    ];

    let (out, _) = run(
        &["--json", "--kill-orphans", "--", "sh", "-c", started],
        &envs,
    );
    let json = report(&out);
    assert_eq!(out.status.code(), Some(64), "{json}");
    assert_eq!(field(&json, "leaked_live"), "1", "{json}");
    assert_eq!(field(&json, "leaked_zombies"), "0", "{json}");
    assert_eq!(field(&json, "survivors"), "0", "{json}");
    assert_eq!(field(&json, "inspection_complete"), "true", "{json}");
    assert!(
        json.contains("\"attributed_test\":\"net::keeps_a_thread\""),
        "{json}"
    );
    assert!(gone(pid_from(&pidfile)), "still running: {json}");

    fs::remove_file(&pidfile).expect("remove the pid file");
    let waits = format!("{started}; sleep 30");
    let (out, _) = run(
        &["--json", "--timeout-ms", "1500", "--", "sh", "-c", &waits],
        &envs,
    );
    let json = report(&out);
    assert_eq!(out.status.code(), Some(65), "{json}");
    assert_eq!(field(&json, "survivors"), "0", "{json}");
    assert!(gone(pid_from(&pidfile)), "still running: {json}");
}

#[test]
fn adopted_zombies_are_collected_while_the_command_still_runs() {
    // Five helpers double-fork and exit at once; the command then stays alive
    // until told to stop. Without mid-run collection their zombies would sit
    // in the process table for as long as the command runs. Each lives a
    // moment longer than its shell, which would otherwise collect it.
    let dir = scratch("midrun-reap");
    let (ready, go) = (dir.join("ready"), dir.join("go"));
    let script = "for i in 1 2 3 4 5; do ( sleep 0.1 & ); done; sleep 0.4; : > \"$READY\"; \
                  until [ -e \"$GO\" ]; do sleep 0.02; done; exit 0";
    let child = command(&["--json", "--", "sh", "-c", script])
        .env("READY", &ready)
        .env("GO", &go)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn subreap");
    let subreap_pid = child.id();
    wait_for(&ready);
    thread::sleep(Duration::from_millis(300));
    let waiting = zombie_children_of(subreap_pid);
    fs::write(&go, "").expect("go file");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(waiting, 0, "zombies piled up while the command ran");
    // Strict by default: each one is still reported as a zombie leak.
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let json = report(&out);
    assert_eq!(number(&json, "leaked_zombies"), 5, "{json}");
    assert_eq!(number(&json, "leaked_live"), 0);
    assert_eq!(number(&json, "ignored_zombies"), 0);
    assert!(number(&json, "reaped") >= 5, "{json}");
    assert_eq!(number(&json, "survivors"), 0);
    assert_eq!(
        leaks(&json).matches("\"wait_status\":\"exited 0\"").count(),
        5
    );
    assert_eq!(
        leaks(&json)
            .matches(&format!("\"ppid\":{subreap_pid},"))
            .count(),
        5,
        "each was adopted by subreap: {json}"
    );
}

#[test]
fn ignore_zombies_drops_zombies_only() {
    let script = "( true & ); sleep 0.3; exit 0";
    let (out, _) = run(
        &["--json", "--ignore-zombies", "--", "sh", "-c", script],
        &[],
    );
    let text = stderr_text(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    let json = report(&out);
    assert_eq!(number(&json, "leaked_zombies"), 0);
    assert_eq!(number(&json, "ignored_zombies"), 1, "{json}");
    assert_eq!(number(&json, "reaped"), 1);
    assert!(
        text.contains("no leaked processes; ignored 1 zombie"),
        "{text}"
    );
    assert_eq!(leaks(&json), "]}", "the ignored zombie is not listed");

    // The same command without the flag fails.
    let (out, _) = run(&["--json", "--", "sh", "-c", script], &[]);
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    assert_eq!(number(&report(&out), "leaked_zombies"), 1);

    // A live leftover still fails the run, with the flag.
    let dir = scratch("ignore-zombies-live");
    let pidfile = dir.join("pid");
    let _guard = KillOnDrop(pidfile.clone());
    let both = closed_stdio_orphan("( true & ); sleep 0.3; exit 0");
    let (out, _) = run(
        &[
            "--json",
            "--ignore-zombies",
            "--kill-orphans",
            "--",
            "sh",
            "-c",
            &both,
        ],
        &[("PIDFILE", &pidfile)],
    );
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let json = report(&out);
    assert_eq!(number(&json, "leaked_live"), 1);
    assert_eq!(number(&json, "leaked_zombies"), 0);
    assert_eq!(number(&json, "ignored_zombies"), 1, "{json}");
    assert!(gone(pid_from(&pidfile)));
}

// ---- deadline ----

#[test]
fn timeout_reaches_a_process_three_levels_down_through_its_pidfd() {
    let dir = scratch("deep-tree");
    let pidfile = dir.join("pid");
    let _guard = KillOnDrop(pidfile.clone());
    fs::write(
        dir.join("inner.sh"),
        "echo $$ > \"$PIDFILE\"; exec sleep 30\n",
    )
    .expect("script");
    fs::write(dir.join("mid.sh"), "sh \"$DIR/inner.sh\" & wait\n").expect("script");
    fs::write(dir.join("outer.sh"), "sh \"$DIR/mid.sh\" & wait\n").expect("script");
    let started = Instant::now();
    let (out, _) = run(
        &[
            "--json",
            "--timeout-ms",
            "500",
            "--kill-wait-ms",
            "200",
            "--",
            "sh",
            dir.join("outer.sh").to_str().expect("utf-8 path"),
        ],
        &[("PIDFILE", &pidfile), ("DIR", &dir)],
    );
    assert_eq!(out.status.code(), Some(65), "{}", stderr_text(&out));
    assert!(started.elapsed() < Duration::from_secs(10));
    let json = report(&out);
    assert!(
        number(&json, "killed") >= 3,
        "outer shell, middle shell and the sleeper: {json}"
    );
    assert_eq!(number(&json, "survivors"), 0);
    assert!(gone(pid_from(&pidfile)), "the deepest process must be dead");
}

#[test]
fn timeout_kills_the_command_and_every_orphan_and_exits_65() {
    let dir = scratch("timeout");
    let pidfile = dir.join("pid");
    let _guard = KillOnDrop(pidfile.clone());
    let script = closed_stdio_orphan("sleep 30");
    let started = Instant::now();
    let (out, _) = run(
        &["--json", "--timeout-ms", "400", "--", "sh", "-c", &script],
        &[("PIDFILE", &pidfile)],
    );
    assert_eq!(out.status.code(), Some(65), "{}", stderr_text(&out));
    assert!(started.elapsed() < Duration::from_secs(10));
    let json = report(&out);
    assert_eq!(field(&json, "timed_out"), "true");
    assert!(
        number(&json, "killed") >= 2,
        "the shell, its sleep and the orphan: {json}"
    );
    assert_eq!(number(&json, "survivors"), 0);
    assert!(gone(pid_from(&pidfile)), "the orphan must be dead");
    assert!(stderr_text(&out).contains("TIMEOUT"));
}

#[test]
fn sigterm_to_subreap_reaches_the_command() {
    let child = command(&["--json", "--", "sleep", "30"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn subreap");
    let pid = child.id();
    let sleeper = child_of(pid);
    thread::sleep(Duration::from_millis(100));
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(143), "{}", stderr_text(&out));
    assert_eq!(field(&report(&out), "command_signal"), "15");
    assert!(gone(sleeper));
}

#[test]
fn a_signal_the_caller_ignores_stays_ignored_in_the_command() {
    // What a shell does for a job in the background, so that Ctrl-C spares it.
    let ask = "kill -INT $$; kill -TERM $$; echo survived";
    for (trap, expected) in [("trap '' INT TERM", Some(0)), (":", Some(130))] {
        let out = Command::new("sh")
            .args([
                "-c",
                &format!("{trap}; exec \"$0\" --quiet -- sh -c '{ask}'"),
            ])
            .arg(env!("CARGO_BIN_EXE_subreap"))
            .output()
            .expect("run sh");
        assert_eq!(out.status.code(), expected, "{trap}: {}", stderr_text(&out));
        assert_eq!(out.stdout.is_empty(), expected != Some(0), "{trap}");
    }
}

// ---- what the surroundings allow ----

/// Runs its arguments with `pidfd_open` and `statx` answered by EPERM, as a
/// container profile that does not know the calls answers.
const WITHOUT_NEW_CALLS: &str = r#"
import ctypes, os, struct, sys

LOAD, IF_EQUAL, RETURN = 0x20, 0x15, 0x06
ERRNO_EPERM, ALLOW = 0x00050001, 0x7FFF0000
PIDFD_OPEN, STATX = 434, 332 if os.uname().machine == "x86_64" else 291
steps = [(LOAD, 0, 0, 0), (IF_EQUAL, 1, 0, PIDFD_OPEN), (IF_EQUAL, 0, 1, STATX)]
steps += [(RETURN, 0, 0, ERRNO_EPERM), (RETURN, 0, 0, ALLOW)]
code = ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *step) for step in steps))
program = ctypes.create_string_buffer(struct.pack("HP", len(steps), ctypes.addressof(code)))
libc = ctypes.CDLL(None, use_errno=True)
for call in [(38, 1, 0, 0, 0), (22, 2, ctypes.addressof(program))]:
    if libc.prctl(*[ctypes.c_ulong(value) for value in call]) != 0:
        sys.exit(f"prctl: {os.strerror(ctypes.get_errno())}")
os.execv(sys.argv[1], sys.argv[1:])
"#;

#[test]
fn orphans_are_killed_where_a_container_refuses_process_handles() {
    let dir = scratch("no-pidfd");
    let pidfile = dir.join("pid");
    let script = "( setsid sleep 30 3>\"$PIDFILE.open\" & echo $! > \"$PIDFILE\" )";
    let out = Command::new("python3")
        .args(["-c", WITHOUT_NEW_CALLS, env!("CARGO_BIN_EXE_subreap")])
        .args(["--json", "--kill-orphans", "--", "sh", "-c", script])
        .env("PIDFILE", &pidfile)
        .output()
        .expect("run python3");
    let json = report(&out);
    assert_eq!(out.status.code(), Some(64), "{json}");
    assert_eq!(number(&json, "killed"), 1, "{json}");
    assert_eq!(number(&json, "survivors"), 0, "{json}");
    assert!(json.contains("\"regular_files\":1"), "{json}");
}

/// `unshare` for namespaces of our own, as a container has them. None where the
/// system does not allow it.
fn unshare(options: &[&str]) -> Option<Command> {
    let program = || {
        let mut program = Command::new("unshare");
        program.args(["--user", "--map-root-user"]).args(options);
        program
    };
    if program().arg("true").status().is_ok_and(|s| s.success()) {
        return Some(program());
    }
    eprintln!("skipped: no new namespace may be made here");
    None
}

/// A PID namespace with a `/proc` that shows it.
const CONTAINER: [&str; 3] = ["--pid", "--fork", "--mount-proc"];

#[test]
fn a_process_table_of_another_namespace_is_refused() {
    let subreap = [env!("CARGO_BIN_EXE_subreap"), "--", "echo", "ran"];
    let Some(mut inside) = unshare(&CONTAINER) else {
        return;
    };
    // The numbers in `/proc` are those of the namespace outside.
    let mut outside = unshare(&["--pid", "--fork"]).expect("less than before");
    let out = outside.args(subreap).output().expect("run unshare");
    assert_eq!(out.status.code(), Some(2), "{}", stderr_text(&out));
    assert!(stderr_text(&out).contains("another PID namespace"));
    assert!(out.stdout.is_empty(), "the command must not start");

    let out = inside.args(subreap).output().expect("run unshare");
    assert_eq!(out.status.code(), Some(0), "{}", stderr_text(&out));
    assert_eq!(out.stdout, b"ran\n");
}

// ---- streams and pipes ----

#[test]
fn stdio_passes_through_untouched_by_default() {
    let (out, _) = run(&["--", "sh", "-c", "printf out; printf err >&2"], &[]);
    assert_eq!(out.stdout, b"out");
    let text = stderr_text(&out);
    assert!(text.starts_with("err"), "{text}");
    assert!(text.contains("subreap: command exited 0"));

    let (out, _) = run(
        &["--quiet", "--", "sh", "-c", "printf out; printf err >&2"],
        &[],
    );
    assert_eq!(
        (out.stdout.as_slice(), out.stderr.as_slice()),
        (b"out".as_slice(), b"err".as_slice())
    );
}

#[test]
fn stdin_reaches_the_command() {
    let mut child = command(&["--quiet", "--", "cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"hello\n")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.stdout, b"hello\n");
    assert_eq!(out.status.code(), Some(0));
}

fn page_size() -> u64 {
    let out = Command::new("getconf")
        .arg("PAGESIZE")
        .output()
        .expect("getconf");
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("a page size")
}

const WRITE_16K_AND_TIME_IT: &str = "start=$(date +%s%N); head -c 16384 /dev/zero >&2; end=$(date +%s%N); \
                                     echo $(( (end - start) / 1000000 )) > \"$OUT\"";

#[test]
fn tiny_pipe_with_a_delay_holds_the_writer_back_for_the_delay() {
    let dir = scratch("pipe-hold");
    let (held, free) = (dir.join("held"), dir.join("free"));
    let (out, _) = run(
        &[
            "--json",
            "--tiny-pipe",
            "--pipe-delay-ms",
            "300",
            "--",
            "sh",
            "-c",
            WRITE_16K_AND_TIME_IT,
        ],
        &[("OUT", &held)],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        &stderr_text(&out)[..200.min(out.stderr.len())]
    );
    let json = report(&out);
    assert_eq!(
        number(&json, "pipe_capacity"),
        page_size(),
        "the pipe is one page"
    );
    let held_ms: u64 = fs::read_to_string(&held)
        .expect("timing")
        .trim()
        .parse()
        .expect("ms");
    assert!(
        held_ms >= 250,
        "the writer finished after {held_ms} ms; the pipe never filled"
    );
    assert!(number(&json, "elapsed_ms") >= 300);
    // Every byte still arrives, in order, once the reader starts.
    assert_eq!(out.stderr.iter().filter(|b| **b == 0).count(), 16384);

    // The same command with the pipe left alone is not held at all.
    let (out, _) = run(
        &["--quiet", "--", "sh", "-c", WRITE_16K_AND_TIME_IT],
        &[("OUT", &free)],
    );
    assert_eq!(out.status.code(), Some(0));
    let free_ms: u64 = fs::read_to_string(&free)
        .expect("timing")
        .trim()
        .parse()
        .expect("ms");
    assert!(
        free_ms < 200,
        "without the flag the same writer took {free_ms} ms"
    );
}

#[test]
fn tiny_pipe_streams_a_megabyte_on_each_stream_intact() {
    let script =
        "head -c 1048576 /dev/zero | tr '\\0' x; head -c 1048576 /dev/zero | tr '\\0' '@' >&2";
    let (out, _) = run(&["--json", "--tiny-pipe", "--", "sh", "-c", script], &[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout.len(), 1_048_576);
    assert!(out.stdout.iter().all(|b| *b == b'x'));
    assert_eq!(out.stderr.iter().filter(|b| **b == b'@').count(), 1_048_576);
    assert_eq!(number(&report(&out), "pipe_capacity"), page_size());
}

#[test]
fn a_command_deadlocked_on_a_full_pipe_is_a_clean_timeout() {
    let dir = scratch("pipe-deadlock");
    let (pidfile, finished) = (dir.join("pid"), dir.join("finished"));
    let _guard = KillOnDrop(pidfile.clone());
    let script = "echo $$ > \"$PIDFILE\"; head -c 65536 /dev/zero >&2; echo done > \"$OUT\"";
    let started = Instant::now();
    let (out, _) = run(
        &[
            "--json",
            "--tiny-pipe",
            "--pipe-delay-ms",
            "60000",
            "--timeout-ms",
            "500",
            "--",
            "sh",
            "-c",
            script,
        ],
        &[("PIDFILE", &pidfile), ("OUT", &finished)],
    );
    assert_eq!(
        out.status.code(),
        Some(65),
        "the writer must be stuck, then timed out"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the timeout did not wait out the delay"
    );
    let json = report(&out);
    assert_eq!(field(&json, "timed_out"), "true");
    assert!(
        !finished.exists(),
        "the writer got past a full pipe that nobody read"
    );
    assert!(gone(pid_from(&pidfile)));
    assert_eq!(number(&json, "survivors"), 0);
}

const SENTINEL: &str = "synthetic-private-arg-sentinel-9472";

/// Human text and the JSON report, split so each can be checked on its own.
fn split_report(out: &Output) -> (String, String) {
    let text = stderr_text(out);
    let json = report(out);
    let human = text
        .trim_end()
        .strip_suffix(json.as_str())
        .unwrap_or(&text)
        .to_owned();
    (human, json)
}

#[test]
fn default_reports_omit_child_arguments_until_show_args() {
    let dir = scratch("hide-args");
    let pidfile = dir.join("pid");
    let _guard = KillOnDrop(pidfile.clone());
    // A one-command `sh -c` is often exec'd, which would drop the sentinel.
    // The extra command keeps that shell alive, so its argv still holds it.
    // `comm` is the short name and cannot contain the whole string.
    let script = format!(
        "( sh -c 'sleep 30; true' {SENTINEL} <&- >&- 2>&- & echo $! > \"$PIDFILE\" ); exit 0"
    );
    let (out, _) = run(
        &["--json", "--kill-orphans", "--", "sh", "-c", &script],
        &[("PIDFILE", &pidfile)],
    );
    let text = stderr_text(&out);
    assert_eq!(out.status.code(), Some(64), "{text}");
    let (human, json) = split_report(&out);
    assert!(
        !human.contains(SENTINEL),
        "human report leaked argv:\n{human}"
    );
    assert!(!json.contains(SENTINEL), "JSON report leaked argv: {json}");
    assert!(!json.contains("cmdline"), "{json}");
    assert!(number(&json, "leaked_live") >= 1, "{json}");
    assert!(json.contains("\"comm\":"), "{json}");
    assert!(human.contains(" comm "), "{human}");
    assert!(gone(pid_from(&pidfile)));

    let (out, _) = run(
        &[
            "--json",
            "--show-args",
            "--kill-orphans",
            "--",
            "sh",
            "-c",
            &script,
        ],
        &[("PIDFILE", &pidfile)],
    );
    let text = stderr_text(&out);
    assert_eq!(out.status.code(), Some(64), "{text}");
    let (human, json) = split_report(&out);
    assert!(
        human.contains(SENTINEL),
        "human report dropped argv:\n{human}"
    );
    assert!(json.contains(SENTINEL), "JSON report dropped argv: {json}");
    assert!(json.contains("\"cmdline\":"), "{json}");
    assert!(gone(pid_from(&pidfile)));
}

// ---- the command line ----

#[test]
fn bad_command_lines_exit_2() {
    for args in [
        &[][..],
        &["--"],
        &["--bogus", "--", "true"],
        &["sleep", "1"],
        &["--timeout-ms", "0", "--", "true"],
    ] {
        let out = command(args).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("subreap: "),
            "{args:?}"
        );
    }
    let out = command(&["--", "/nonexistent/subreap-test-command"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot run"));
}

#[test]
fn help_and_version_refuse_an_inline_value() {
    for arg in ["--help=", "--help=x", "--version=", "--version=1"] {
        let out = command(&[arg]).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{arg}");
        assert!(out.stdout.is_empty(), "{arg} printed to stdout");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("takes no value"),
            "{arg}"
        );
    }
}

#[test]
fn a_failed_write_is_an_error_and_an_early_reader_is_not() {
    let full = || fs::File::create("/dev/full").expect("/dev/full");
    for arg in ["--help", "--version"] {
        let out = command(&[arg]).stdout(full()).output().expect("run");
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(
            err.starts_with("subreap: cannot write to stdout: "),
            "{err}"
        );
        let mut both = command(&[arg]);
        let status = both.stdout(full()).stderr(full()).status().expect("run");
        assert_eq!(status.code(), Some(2));

        let (reader, writer) = std::io::pipe().expect("pipe");
        drop(reader);
        let out = command(&[arg]).stdout(writer).output().expect("run");
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty(), "{out:?}");
    }
}

#[test]
fn help_and_version_print_and_exit_0() {
    let out = command(&["--help"]).output().expect("run");
    assert_eq!(out.status.code(), Some(0));
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("EXAMPLES"));
    assert!(help.contains("subreap demo"));
    assert!(help.contains("EXIT CODES"));
    assert!(help.contains("--ignore-zombies"));
    assert!(help.contains("--show-args"));
    assert!(help.contains("--resources"));
    assert!(help.contains("--no-resources"));
    assert!(help.contains("--include-inherited-fds"));
    assert!(help.contains("--exit-mode"));
    assert!(help.contains("--cgroup-root"));
    assert!(help.contains("--html"));
    assert!(help.contains("--show-resources"));
    assert!(help.contains("--deadlock-autopsy"));
    assert!(help.contains("--timeline"));
    assert!(help.contains("--cgroup"));
    assert!(help.contains("--report"));
    assert!(help.contains("--evidence"));
    let out = command(&["--version"]).output().expect("run");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("subreap {}", env!("CARGO_PKG_VERSION"))
    );
}

// ---- escaping, test attribution, resource forensics, deadlock autopsy, timeline, cgroup ----

/// Asserts `text` is syntactically valid JSON using `python3 -c 'import json, sys; json.loads(sys.stdin.read())'`.
fn assert_valid_json(text: &str) {
    let mut child = Command::new("python3")
        .args(["-c", "import json, sys; json.loads(sys.stdin.read())"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 json validator");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(text.as_bytes())
        .expect("write json");
    let out = child.wait_with_output().expect("wait python3");
    assert!(
        out.status.success(),
        "invalid JSON: {}\n--- payload ---\n{text}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn comm_and_cmdline_control_characters_are_escaped_in_human_output() {
    let dir = scratch("escape-comm");
    let pidfile = dir.join("pid");
    let ready = dir.join("ready");
    let report_file = dir.join("report.json");
    let _guard = KillOnDrop(pidfile.clone());

    let script_path = dir.join("evil.py");
    fs::write(
        &script_path,
        r#"import ctypes, os, time
pid = os.fork()
if pid == 0:
    os.setsid()
    pid2 = os.fork()
    if pid2 == 0:
        libc = ctypes.CDLL(None)
        libc.prctl.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        libc.prctl(15, b"x\n::error::\x1b[31", 0, 0, 0)
        os.closerange(0, 4096)
        with open(os.environ["PIDFILE"], "w") as f:
            f.write(str(os.getpid()))
        with open(os.environ["READY"], "w") as f:
            f.write("ok")
        time.sleep(30)
    os._exit(0)
os.waitpid(pid, 0)
end = time.monotonic() + 10
while not os.path.exists(os.environ["READY"]) and time.monotonic() < end:
    time.sleep(0.01)
"#,
    )
    .expect("write evil.py");

    let (out, _) = run(
        &[
            "--json",
            "--show-args",
            "--kill-orphans",
            "--report",
            report_file.to_str().expect("utf-8"),
            "--",
            "python3",
            script_path.to_str().expect("utf-8"),
            "arg\n::warning::injected\x1b[32m",
        ],
        &[("PIDFILE", &pidfile), ("READY", &ready)],
    );
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    assert_valid_json(&json);
    let file_json = fs::read_to_string(&report_file).expect("report file");
    assert_valid_json(&file_json);

    // Every line starts with `subreap: `, so no name can forge an `::error::` line.
    for line in human.lines() {
        assert!(
            line.starts_with("subreap: "),
            "unprefixed or injected human line: {line:?}\nfull:\n{human}"
        );
        assert!(!line.contains('\x1b'), "raw ESC in human line: {line:?}");
        assert!(!line.contains('\r'), "raw CR in human line: {line:?}");
    }
    assert!(
        human.contains("x\\n::error::\\x1b[31"),
        "expected escaped comm in human output:\n{human}"
    );
    assert!(
        human.contains("arg\\n::warning::injected\\x1b[32m"),
        "expected escaped cmdline in human output:\n{human}"
    );
    assert!(gone(pid_from(&pidfile)));
}

#[test]
fn guilty_test_attribution_survives_setsid_double_fork_and_closed_stdio() {
    let dir = scratch("test-attribution");
    let pidfile = dir.join("pid");
    let ready = dir.join("ready");
    let report_file = dir.join("report.json");
    let evidence_file = dir.join("evidence.json");
    let _guard = KillOnDrop(pidfile.clone());

    let py = r#"
import os, time
pid = os.fork()
if pid == 0:
    os.setsid()
    pid2 = os.fork()
    if pid2 == 0:
        for fd in (0, 1, 2):
            try:
                os.close(fd)
            except OSError:
                pass
        with open(os.environ["PIDFILE"], "w") as f:
            f.write(str(os.getpid()))
        with open(os.environ["READY"], "w") as f:
            f.write("ok")
        time.sleep(30)
    os._exit(0)
os.waitpid(pid, 0)
end = time.monotonic() + 10
while not os.path.exists(os.environ["READY"]) and time.monotonic() < end:
    time.sleep(0.01)
"#;

    let secret = "decoy-secret-token-must-never-leak-9911";
    let mut cmd = command(&[
        "--json",
        "--kill-orphans",
        "--report",
        report_file.to_str().expect("utf-8"),
        "--evidence",
        evidence_file.to_str().expect("utf-8"),
        "--",
        "python3",
        "-c",
        py,
    ]);
    cmd.env("PIDFILE", &pidfile)
        .env("READY", &ready)
        .env("NEXTEST_TEST_NAME", "net::leaks_helper")
        .env("SUPER_SECRET_TOKEN", secret)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = cmd.output().expect("run subreap");

    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    assert_valid_json(&json);
    let report_text = fs::read_to_string(&report_file).expect("report");
    let evidence_text = fs::read_to_string(&evidence_file).expect("evidence");
    assert_valid_json(&report_text);
    assert_valid_json(&evidence_text);

    assert!(
        human.contains("[advisory test net::leaks_helper]"),
        "missing attribution in human output:\n{human}"
    );
    assert!(
        human.contains("closed stdio"),
        "missing closed stdio in human output:\n{human}"
    );
    assert!(
        json.contains("\"attributed_test\":\"net::leaks_helper\""),
        "missing attributed_test in stderr json: {json}"
    );
    assert!(
        report_text.contains("\"attributed_test\":\"net::leaks_helper\""),
        "missing attributed_test in report file: {report_text}"
    );
    assert!(
        evidence_text.contains("\"env_attribution_untrusted\""),
        "missing explicit env non-claim in evidence: {evidence_text}"
    );
    // Secret env var must NEVER appear in any output!
    for (label, text) in [
        ("human", &human),
        ("json", &json),
        ("report", &report_text),
        ("evidence", &evidence_text),
    ] {
        assert!(!text.contains(secret), "secret leaked into {label}: {text}");
        assert!(
            !text.contains("SUPER_SECRET_TOKEN"),
            "secret key leaked into {label}: {text}"
        );
    }
    assert!(gone(pid_from(&pidfile)));
}

const RESOURCE_ORPHAN_PY: &str = r#"
import fcntl, os, socket, time
pid = os.fork()
if pid == 0:
    os.setsid()
    pid2 = os.fork()
    if pid2 == 0:
        os.closerange(3, 4096)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        lf = open(os.environ["LOCKFILE"], "w")
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        df = open(os.environ["DELFILE"], "w")
        os.unlink(os.environ["DELFILE"])
        with open(os.environ["PORTFILE"], "w") as f:
            f.write(str(port))
        with open(os.environ["PIDFILE"], "w") as f:
            f.write(str(os.getpid()))
        for fd in (0, 1, 2):
            try:
                os.close(fd)
            except OSError:
                pass
        with open(os.environ["READY"], "w") as f:
            f.write("ok")
        time.sleep(30)
    os._exit(0)
os.waitpid(pid, 0)
end = time.monotonic() + 10
while not os.path.exists(os.environ["READY"]) and time.monotonic() < end:
    time.sleep(0.01)
"#;

#[test]
fn held_resource_forensics_reports_listening_port_flock_and_hides_paths_by_default() {
    let dir = scratch("resources");
    let pidfile = dir.join("pid");
    let portfile = dir.join("port");
    let ready = dir.join("ready");
    let lockfile = dir.join("private-lock-sentinel-7731.lock");
    let deletedfile = dir.join("deleted-sentinel-7731.tmp");
    let report_default = dir.join("report-default.json");
    let report_details = dir.join("report-details.json");
    let _guard = KillOnDrop(pidfile.clone());
    let envs = [
        ("PIDFILE", pidfile.as_path()),
        ("PORTFILE", portfile.as_path()),
        ("READY", ready.as_path()),
        ("LOCKFILE", lockfile.as_path()),
        ("DELFILE", deletedfile.as_path()),
    ];

    // 1. Default run (without --show-resources): reports listening port & flock, hides raw file paths.
    let (out, _) = run(
        &[
            "--json",
            "--kill-orphans",
            "--report",
            report_default.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            RESOURCE_ORPHAN_PY,
        ],
        &envs,
    );
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let port: u16 = fs::read_to_string(&portfile)
        .expect("port file")
        .trim()
        .parse()
        .expect("port number");
    let expected_ep = format!("127.0.0.1:{port}");
    let (human, json) = split_report(&out);
    let rep = fs::read_to_string(&report_default).expect("report default");
    assert_valid_json(&json);
    assert_valid_json(&rep);

    assert!(
        human.contains(&format!("listening {expected_ep}")),
        "expected {expected_ep} in human:\n{human}"
    );
    assert!(
        human.contains("closed stdio"),
        "missing closed stdio:\n{human}"
    );
    assert!(human.contains("1 flock"), "missing 1 flock:\n{human}");
    assert!(
        human.contains("1 deleted file"),
        "missing deleted file count:\n{human}"
    );
    assert!(human.contains("RSS"), "missing RSS:\n{human}");
    assert!(json.contains(&format!("\"{expected_ep}\"")), "{json}");
    assert!(json.contains("\"stdio_closed\":true"), "{json}");
    assert!(json.contains("\"open_locks\":1"), "{json}");
    assert!(json.contains("\"flock_locks\":1"), "{json}");
    assert!(json.contains("\"deleted_files\":1"), "{json}");
    assert!(json.contains("\"inspection_complete\":true"), "{json}");
    assert!(
        !human.contains("private-lock-sentinel-7731")
            && !json.contains("private-lock-sentinel-7731")
            && !rep.contains("private-lock-sentinel-7731"),
        "raw file path leaked without --show-resources:\nhuman={human}\njson={json}"
    );
    assert!(gone(pid_from(&pidfile)));

    // 2. Opt-in --show-resources run: reveals raw paths safely.
    fs::remove_file(&ready).ok();
    let (out2, _) = run(
        &[
            "--json",
            "--show-resources",
            "--kill-orphans",
            "--report",
            report_details.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            RESOURCE_ORPHAN_PY,
        ],
        &envs,
    );
    assert_eq!(out2.status.code(), Some(64), "{}", stderr_text(&out2));
    let (human2, json2) = split_report(&out2);
    let rep2 = fs::read_to_string(&report_details).expect("report details");
    assert_valid_json(&json2);
    assert_valid_json(&rep2);
    assert!(
        human2.contains("private-lock-sentinel-7731.lock"),
        "{human2}"
    );
    assert!(
        json2.contains("private-lock-sentinel-7731.lock") && rep2.contains("\"details\":{"),
        "{json2}"
    );
    assert!(gone(pid_from(&pidfile)));
}

/// Mounts a file system of its own and leaves two processes: one with a file
/// open there, and the server, which hangs when it is asked about that file.
const HUNG_FILE_SYSTEM_PY: &str = r#"
import ctypes, os, struct, sys, time
fuse, mount = os.open("/dev/fuse", os.O_RDWR), os.environ["MOUNT"]
libc = ctypes.CDLL(None, use_errno=True)
how = f"fd={fuse},rootmode=40000,user_id=0,group_id=0"
if libc.mount(b"hung", mount.encode(), b"fuse", 0, how.encode()) != 0:
    sys.exit("mount: " + os.strerror(ctypes.get_errno()))
LOOKUP, GETATTR, OPEN, INIT = 1, 3, 14, 26
def attributes(node):
    mode, size = (0o40755, 0) if node == 1 else (0o100644, 5)
    return struct.pack("<6Q10I", node, size, 1, 0, 0, 0, 0, 0, 0, mode, 1, 0, 0, 0, 4096, 0)
def serve():
    while True:
        _, op, request, node = struct.unpack_from("<IIQQ", os.read(fuse, 1 << 20))
        if op == GETATTR and node != 1:
            break
        answer = {
            INIT: struct.pack("<4I2H2I2H8I", 7, 31, 65536, 0, 8, 8, 65536, 1, 1, *[0] * 9),
            LOOKUP: struct.pack("<4Q2I", 2, 1, 0, 0, 0, 0) + attributes(2),
            GETATTR: struct.pack("<Q2I", 0, 0, 0) + attributes(node),
            OPEN: struct.pack("<Q2I", 1, 0, 0),
        }.get(op, b"")
        head = struct.pack("<IiQ", 16 + len(answer), 0 if answer else -38, request)
        os.write(fuse, head + answer)
    time.sleep(20)
for work in [serve, lambda: time.sleep(20)]:
    if os.fork() == 0:
        work()
        os._exit(0)
    if work is serve:
        file = os.open(mount + "/file", os.O_RDONLY)
        os.close(fuse)
"#;

#[test]
fn a_file_system_that_hangs_does_not_hang_the_audit() {
    let dir = scratch("hung-files");
    let mount = |command: &mut Command| {
        let program = ["python3", "-c", HUNG_FILE_SYSTEM_PY];
        let started = Instant::now();
        let out = command
            .args(program)
            .env("MOUNT", &dir)
            .stdin(Stdio::null())
            .output()
            .expect("run python3");
        (out, started.elapsed())
    };
    let Some(mut inside) = unshare(&["--mount"]) else {
        return;
    };
    inside.args([env!("CARGO_BIN_EXE_subreap"), "--json", "--kill-orphans"]);
    let (out, took) = mount(inside.arg("--"));
    if out.status.code() == Some(1) && !Path::new("/dev/fuse").exists() {
        eprintln!("skipped: no user-space file systems here");
        return;
    }
    let (human, json) = split_report(&out);
    assert_eq!(out.status.code(), Some(64), "{human}");
    assert!(took < Duration::from_secs(10), "{took:?}\n{human}");
    assert_eq!(number(&json, "leaked_live"), 2, "{human}");
    assert_eq!(number(&json, "survivors"), 0, "{human}");
    assert!(json.contains("\"regular_files\":1"), "{json}");
}

/// The first process keeps a lock that a `flock` command took for it. The second
/// has the same file open and no lock. The command ends once both are asleep and
/// neither is still the shell that started it or has a library open.
const LOCK_LEFT_BEHIND: &str = "exec 9>\"$LOCKFILE\"; flock 9; sleep 30 & first=$!; exec 9>&-; \
                                exec 8<\"$LOCKFILE\"; tail -f /dev/null & \
                                for pid in $first $!; do \
                                while [ \"$(cat /proc/$pid/comm)\" = sh ] || \
                                ! grep -q '^State:.S' /proc/$pid/status; do :; done; done";

#[test]
fn a_lock_left_behind_is_found_with_the_process_that_holds_it() {
    let dir = scratch("lock-left");
    let lockfile = dir.join("left.lock");
    let args = ["--json", "--show-resources", "--kill-orphans", "--", "sh"];
    let check = |mut command: Command| {
        let out = command
            .args(args)
            .args(["-c", LOCK_LEFT_BEHIND])
            .env("LOCKFILE", &lockfile)
            .stdin(Stdio::null())
            .output()
            .expect("run subreap");
        let (human, json) = split_report(&out);
        assert_eq!(out.status.code(), Some(64), "{human}");
        let line = |comm: &str| {
            human
                .lines()
                .find(|l| l.contains(&format!("comm {comm} ")))
                .unwrap_or_else(|| panic!("no {comm} in\n{human}"))
        };
        assert!(line("sleep").contains(", 1 flock, "), "{human}");
        assert!(!line("tail").contains("lock"), "{human}");
        assert_eq!(human.matches("locks=[FLOCK WRITE ").count(), 1, "{human}");
        assert_eq!(json.matches("\"open_locks\":1").count(), 1, "{json}");
        assert_eq!(json.matches("\"open_locks\":0").count(), 1, "{json}");
        // `tail` also has a device open.
        assert_eq!(json.matches("\"regular_files\":1,").count(), 2, "{json}");
    };
    check(command(&[]));
    // Inside, `/proc/locks` says nothing about a lock whose taker is gone.
    if let Some(mut inside) = unshare(&CONTAINER) {
        inside.arg(env!("CARGO_BIN_EXE_subreap"));
        check(inside);
    }

    // The lock of a caller that runs subreap under `flock` is not the orphan's. The
    // caller of this test can pass files of its own on, as `make` does.
    let inherited = |mut command: Command| {
        let out = command
            .args(["--json", "--kill-orphans", "--", "sh", "-c", "sleep 30 &"])
            .stdin(Stdio::null())
            .output()
            .expect("run subreap");
        let json = report(&out);
        assert_eq!(out.status.code(), Some(64), "{json}");
        assert!(json.contains("\"open_locks\":0"), "{json}");
        number(&json, "inherited_fds")
    };
    let mut locked = Command::new("flock");
    locked.arg(&lockfile).arg(env!("CARGO_BIN_EXE_subreap"));
    assert_eq!(inherited(locked), inherited(command(&[])) + 1);

    // A lock on the same file, taken through an open of its own, is.
    let own = "exec 9>&-; flock \"$LOCKFILE\" sh -c 'echo $$ > \"$PIDFILE\"; exec sleep 30' & \
               until read -r pid < \"$PIDFILE\" && read -r comm < /proc/$pid/comm \
               && [ \"$comm\" = sleep ]; do :; done 2>/dev/null";
    let out = Command::new("sh")
        .args(["-c", "exec \"$0\" \"$@\" 9>>\"$LOCKFILE\""])
        .arg(env!("CARGO_BIN_EXE_subreap"))
        .args(["--json", "--kill-orphans", "--", "sh", "-c", own])
        .env("LOCKFILE", &lockfile)
        .env("PIDFILE", dir.join("pid"))
        .stdin(Stdio::null())
        .output()
        .expect("run sh");
    let json = report(&out);
    assert_eq!(json.matches("\"open_locks\":1").count(), 2, "{json}");
}

const PIPE_DEADLOCK_PY: &str = r#"
import os
r_fd, w_fd = os.pipe()
target = os.readlink(f"/proc/self/fd/{r_fd}")
ino = target.split("[")[1].split("]")[0]
with open(os.environ["PIPEINO"], "w") as f:
    f.write(ino)
with open(os.environ["PPIDFILE"], "w") as f:
    f.write(str(os.getpid()))
cpid = os.fork()
if cpid == 0:
    os.close(r_fd)
    with open(os.environ["CPIDFILE"], "w") as f:
        f.write(str(os.getpid()))
    chunk = b"A" * 65536
    while True:
        os.write(w_fd, chunk)
else:
    os.close(w_fd)
    # Classic bug: parent waits for child before draining pipe!
    os.waitpid(cpid, 0)
"#;

#[test]
fn deadlock_autopsy_diagnoses_pipe_wait_cycle() {
    let dir = scratch("deadlock-cycle");
    let child_pidfile = dir.join("child.pid");
    let parent_pidfile = dir.join("parent.pid");
    let pipe_inofile = dir.join("pipe.ino");
    let report_file = dir.join("autopsy.json");
    let _guard = KillOnDrop(child_pidfile.clone());

    let (out, _) = run(
        &[
            "--json",
            "--pipe-delay-ms",
            "200",
            "--timeout-ms",
            "500",
            "--kill-wait-ms",
            "200",
            "--report",
            report_file.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            PIPE_DEADLOCK_PY,
        ],
        &[
            ("CPIDFILE", &child_pidfile),
            ("PPIDFILE", &parent_pidfile),
            ("PIPEINO", &pipe_inofile),
        ],
    );
    assert_eq!(out.status.code(), Some(65), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    let rep = fs::read_to_string(&report_file).expect("autopsy report");
    assert_valid_json(&json);
    assert_valid_json(&rep);

    let cpid = pid_from(&child_pidfile);
    let ppid = pid_from(&parent_pidfile);
    let ino: u64 = fs::read_to_string(&pipe_inofile)
        .expect("pipe ino")
        .trim()
        .parse()
        .expect("u64 ino");

    assert!(
        human.contains("DEADLOCK AUTOPSY (pipe_wait_cycle)"),
        "expected pipe_wait_cycle in human:\n{human}"
    );
    assert!(
        human.contains(&format!("pipe:[{ino}]")),
        "expected exact pipe inode {ino} in human:\n{human}"
    );
    assert!(
        human.contains(&format!("pid {cpid}")) && human.contains(&format!("pid {ppid}")),
        "expected both parent ({ppid}) and child ({cpid}) in human:\n{human}"
    );
    assert!(
        human.contains("0 survivors still running"),
        "expected honest survivors count in timeout line:\n{human}"
    );
    assert!(json.contains("\"detected\":true"), "{json}");
    assert!(json.contains("\"kind\":\"pipe_wait_cycle\""), "{json}");
    assert!(json.contains(&ino.to_string()), "{json}");
    assert!(gone(cpid) && gone(ppid));
}

#[test]
fn deadlock_autopsy_diagnoses_pipe_delay_stall() {
    let (out, _) = run(
        &[
            "--json",
            "--pipe-delay-ms",
            "60000",
            "--timeout-ms",
            "400",
            "--kill-wait-ms",
            "200",
            "--",
            "sh",
            "-c",
            "head -c 65536 /dev/zero >&2",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(65), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    assert_valid_json(&json);
    assert!(
        human.contains("DEADLOCK AUTOPSY (pipe_delay_stall)"),
        "expected pipe_delay_stall in human:\n{human}"
    );
    assert!(human.contains("--pipe-delay-ms"), "{human}");
    assert!(json.contains("\"kind\":\"pipe_delay_stall\""), "{json}");
}

#[test]
fn timeline_report_v2_and_evidence_v1_are_clean_and_fail_closed_on_bad_path() {
    let dir = scratch("timeline-report-evidence");
    let pidfile = dir.join("pid");
    let report_file = dir.join("report.json");
    let evidence_file = dir.join("evidence.json");
    let _guard = KillOnDrop(pidfile.clone());

    let script = closed_stdio_orphan("printf 'noisy-stderr-line\\n' >&2; exit 0");
    let (out, _) = run(
        &[
            "--timeline",
            "--kill-orphans",
            "--report",
            report_file.to_str().expect("utf-8"),
            "--evidence",
            evidence_file.to_str().expect("utf-8"),
            "--",
            "sh",
            "-c",
            &script,
        ],
        &[("PIDFILE", &pidfile)],
    );
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let human = stderr_text(&out);
    assert!(
        human.contains("observed supervisor transitions, not exhaustive fork tracing"),
        "missing timeline disclaimer:\n{human}"
    );
    assert!(human.contains(" ms  command started"), "{human}");
    assert!(human.contains(" ms  command exited 0"), "{human}");
    assert!(
        human.contains(" ms  finished (exit 64, 0 survivors)"),
        "{human}"
    );

    let report_text = fs::read_to_string(&report_file).expect("report file");
    assert_valid_json(&report_text);
    assert!(report_text.starts_with("{\"schema_version\":2,"));
    assert!(
        !report_text.contains("noisy-stderr-line"),
        "report must be independent of wrapped command stderr"
    );
    assert!(report_text.contains("\"timeline\":["));

    let evidence_text = fs::read_to_string(&evidence_file).expect("evidence file");
    assert_valid_json(&evidence_text);
    assert!(evidence_text.contains("\"schema\":\"thulite-evidence-v1\""));
    assert!(evidence_text.contains("\"outcome\":\"fail\""));
    assert!(evidence_text.contains("\"complete\":true"));
    assert!(evidence_text.contains("\"claims\":["));
    assert!(evidence_text.contains("\"non_claims\":["));
    assert!(evidence_text.contains("\"timeline_observed_only\""));
    assert!(gone(pid_from(&pidfile)));

    // Unwritable report path fails closed with exit 2.
    let bad = dir.join("missing-dir").join("report.json");
    let (bad_out, _) = run(
        &["--report", bad.to_str().expect("utf-8"), "--", "true"],
        &[],
    );
    assert_eq!(bad_out.status.code(), Some(2));
    assert!(stderr_text(&bad_out).contains("cannot write report"));
}

#[test]
fn cgroup_v2_mode_enforces_require_and_collects_peaks_when_delegated() {
    let dir = scratch("cgroup");
    let pidfile = dir.join("pid");
    let ready = dir.join("ready");
    let report_file = dir.join("cg-report.json");
    let evidence_file = dir.join("cg-evidence.json");
    let _guard = KillOnDrop(pidfile.clone());

    // Probe whether this environment has a delegated cgroup v2 subtree.
    let (probe, _) = run(&["--cgroup", "require", "--quiet", "--", "true"], &[]);
    if probe.status.code() == Some(2) {
        // Non-delegated host (for example some container/CI runners):
        // `--cgroup require` MUST exit 2 and never silently degrade, while
        // `--cgroup auto` cleanly continues without cgroup containment.
        assert!(
            stderr_text(&probe).contains("--cgroup require:"),
            "{}",
            stderr_text(&probe)
        );
        let (auto_out, _) = run(&["--cgroup", "auto", "--json", "--", "true"], &[]);
        assert_eq!(
            auto_out.status.code(),
            Some(0),
            "{}",
            stderr_text(&auto_out)
        );
        let json = report(&auto_out);
        assert!(json.contains("\"active\":false"), "{json}");
        return;
    }

    assert_eq!(probe.status.code(), Some(0), "{}", stderr_text(&probe));
    // Delegated host: spawn a stubborn SIGTERM-ignoring closed-stdio orphan so
    // `subreap --cgroup require` exercises memory.peak, pids.peak, populated,
    // and cgroup.kill cleanup!
    let script = "(trap '' TERM; : > \"$READY\"; exec sleep 30 <&- >&- 2>&-) & echo $! > \"$PIDFILE\"; \
                  until [ -e \"$READY\" ]; do sleep 0.01; done; exit 0";
    let (out, _) = run(
        &[
            "--cgroup",
            "require",
            "--kill-orphans",
            "--kill-wait-ms",
            "200",
            "--timeline",
            "--json",
            "--report",
            report_file.to_str().expect("utf-8"),
            "--evidence",
            evidence_file.to_str().expect("utf-8"),
            "--",
            "sh",
            "-c",
            script,
        ],
        &[("PIDFILE", &pidfile), ("READY", &ready)],
    );
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    let rep = fs::read_to_string(&report_file).expect("cg report");
    let ev = fs::read_to_string(&evidence_file).expect("cg evidence");
    assert_valid_json(&json);
    assert_valid_json(&rep);
    assert_valid_json(&ev);

    assert!(human.contains("subreap: cgroup (require):"), "{human}");
    assert!(json.contains("\"mode\":\"require\""), "{json}");
    assert!(json.contains("\"active\":true"), "{json}");
    assert!(json.contains("\"populated\":false"), "{json}");
    assert!(json.contains("\"killed_via_cgroup\":true"), "{json}");
    assert!(ev.contains("\"cgroup_v2_containment\""), "{ev}");
    assert!(ev.contains("\"complete\":true"), "{ev}");
    assert!(gone(pid_from(&pidfile)));

    // Verify ephemeral cgroup directory was removed on cleanup.
    let cg_path_raw = field(&json, "path");
    let cg_path = cg_path_raw.trim_matches('"');
    assert!(
        !Path::new(cg_path).exists(),
        "ephemeral cgroup directory was not cleaned up: {cg_path}"
    );
}

/// Use independent standard-library parsers for both formats.
fn check_files(code: &str, paths: &[&Path]) {
    let out = Command::new("python3")
        .args(["-c", code])
        .args(paths)
        .output()
        .expect("run parser");
    assert!(out.status.success(), "{}", stderr_text(&out));
}

#[test]
fn canonical_receipt_is_stable_and_binds_policy_command_and_artifacts() {
    let dir = scratch("canonical");
    let ev = dir.join("receipt.json");
    let rep = dir.join("report.json");
    let html = dir.join("index.html");
    let args = ["--evidence", ev.to_str().unwrap(), "--", "true"];
    assert!(run(&args, &[]).0.status.success());
    let first = fs::read(&ev).unwrap();
    assert!(run(&args, &[]).0.status.success());
    assert_eq!(first, fs::read(&ev).unwrap());
    let (out, _) = run(
        &[
            "--report",
            rep.to_str().unwrap(),
            "--evidence",
            ev.to_str().unwrap(),
            "--html",
            html.to_str().unwrap(),
            "--",
            "true",
        ],
        &[],
    );
    assert!(out.status.success());
    assert!(fs::read_to_string(&ev).unwrap().contains(&format!(
        r#""tool_version":"{}""#,
        env!("CARGO_PKG_VERSION")
    )));
    check_files(
        r"
import json, sys, hashlib, pathlib
def unique(pairs):
    assert len(pairs) == len(dict(pairs))
    return dict(pairs)
def digest(data):
    return hashlib.sha256(data).hexdigest()
ev, report, html = map(pathlib.Path, sys.argv[1:])
obj = json.loads(ev.read_bytes(), object_pairs_hook=unique)
assert list(obj) == 'schema tool tool_version command outcome complete exit_code subjects claims non_claims details'.split()
assert obj['schema'] == 'thulite-evidence-v1' and obj['tool'] == 'subreap'
assert obj['command'] == 'run' and obj['outcome'] == 'pass'
assert obj['complete'] is True and obj['exit_code'] == 0
for key in ['claims', 'non_claims']:
    assert obj[key] and all(isinstance(v, str) for v in obj[key])
assert any('unsigned' in v for v in obj['non_claims'])
policy = json.dumps(obj['details']['policy'], separators=(',', ':')).encode()
expected = dict(command=digest(b'true\0'), policy=digest(policy),
                report=digest(report.read_bytes()), html=digest(html.read_bytes()))
assert [s['role'] for s in obj['subjects']] == sorted(expected)
for s in obj['subjects']:
    assert set(s) == {'role','name','sha256'} and s['name']
    assert s['sha256'] == expected[s['role']]
",
        &[&ev, &rep, &html],
    );
    let (out, _) = run(
        &[
            "--html",
            dir.to_str().unwrap(),
            "--evidence",
            ev.to_str().unwrap(),
            "--",
            "true",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr_text(&out).contains("cannot write html"));
    assert!(
        fs::read_to_string(&ev)
            .unwrap()
            .contains(r#""outcome":"unknown","complete":false,"exit_code":2"#)
    );
}

/// A receipt from an earlier run must not stand in for a run that never started.
#[test]
fn a_refused_command_line_retires_an_older_receipt() {
    let dir = scratch("retire");
    let (ev, other) = (dir.join("receipt.json"), dir.join("other.json"));
    let (path, other_path) = (ev.to_str().unwrap(), other.to_str().unwrap());
    let inline = format!("--evidence={path}");
    for refused in [
        &["--no-such-flag", "--evidence", path, "--", "true"][..],
        &["--grace-ms", "soon", &inline, "--", "true"],
        &[&inline],
        &[&inline, "true"],
        &["demo", &inline, "--", "true"],
    ] {
        assert!(run(&[&inline, "--", "true"], &[]).0.status.success());
        assert!(
            fs::read_to_string(&ev)
                .unwrap()
                .contains(r#""outcome":"pass""#)
        );
        assert_eq!(run(refused, &[]).0.status.code(), Some(2), "{refused:?}");
        let receipt = fs::read_to_string(&ev).unwrap();
        assert_valid_json(&receipt);
        assert!(receipt.contains(r#""outcome":"unknown","complete":false,"exit_code":2,"#));
        assert!(receipt.contains(r#""details":{"setup_failed":true}"#));
    }

    // These words can also belong to the command, or name a file of the user.
    let theirs = r#"{"schema":"thulite-evidence-v1","tool":"toolmark","outcome":"pass"}"#;
    for text in ["keep", theirs] {
        fs::write(&other, text).unwrap();
        for refused in [
            &["toolmark", "--evidence", other_path][..],
            &["--no-such-flag", "--evidence", other_path, "--", "true"],
        ] {
            assert_eq!(run(refused, &[]).0.status.code(), Some(2));
            assert_eq!(fs::read_to_string(&other).unwrap(), text);
        }
    }
    let after = ["--no-such-flag", "--", "true", "--evidence", path];
    assert!(run(&[&inline, "--", "true"], &[]).0.status.success());
    assert_eq!(run(&after, &[]).0.status.code(), Some(2));
    assert!(
        fs::read_to_string(&ev)
            .unwrap()
            .contains(r#""outcome":"pass""#)
    );
}

/// Writing a report must not cost the user the script that ran, or another report.
#[test]
fn an_output_never_replaces_a_file_of_the_command_or_another_output() {
    let dir = scratch("overwrite");
    let script = "echo ran > ran\n";
    fs::write(dir.join("job.sh"), script).unwrap();
    // A second name of the same file.
    fs::hard_link(dir.join("job.sh"), dir.join("also.sh")).unwrap();
    let run = |line: &str| {
        command(&line.split(' ').collect::<Vec<_>>())
            .current_dir(&dir)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let same = "names the same file as";
    for (line, why) in [
        (
            "--report job.sh -- sh job.sh",
            "is a file the command names",
        ),
        (
            "--html also.sh -- sh ./job.sh",
            "is a file the command names",
        ),
        (
            "--evidence ../live-overwrite/job.sh -- sh job.sh",
            "is a file the command names",
        ),
        (
            "--report new -- cp job.sh new",
            "is a file the command names",
        ),
        ("--report new --html new -- sh job.sh", same),
        ("--html new --evidence ./new -- sh job.sh", same),
        ("demo --report leak.html", same),
        ("--report --json -- sh job.sh", "--report needs a file path"),
    ] {
        let out = run(line);
        assert_eq!(out.status.code(), Some(2), "{line}: {out:?}");
        assert!(stderr_text(&out).contains(why), "{line}: {out:?}");
        assert_eq!(fs::read_to_string(dir.join("job.sh")).unwrap(), script);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2, "{line}");
    }
    // A file the command gets on a descriptor, which no word names.
    for (line, redirect) in [
        ("--report also.sh -- cat", "<"),
        ("--html job.sh -- true", "7<"),
    ] {
        let out = Command::new("sh")
            .args(["-c", &format!("exec \"$0\" {line} {redirect} job.sh")])
            .arg(env!("CARGO_BIN_EXE_subreap"))
            .current_dir(&dir)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{line}: {out:?}");
        assert!(
            stderr_text(&out).contains("is a file the command gets open"),
            "{out:?}"
        );
        assert_eq!(fs::read_to_string(dir.join("job.sh")).unwrap(), script);
    }
    // A link to a file that is not there yet names that file.
    std::os::unix::fs::symlink("new", dir.join("link")).unwrap();
    std::os::unix::fs::symlink("../live-overwrite/link", dir.join("far")).unwrap();
    for line in [
        "--report new --evidence link -- sh job.sh",
        "--html far --report new -- sh job.sh",
    ] {
        let out = run(line);
        assert_eq!(out.status.code(), Some(2), "{line}: {out:?}");
        assert!(stderr_text(&out).contains(same), "{line}: {out:?}");
        assert!(!dir.join("new").exists() && !dir.join("ran").exists());
    }
    // A device is no file that could be lost, and a link on its own is as good as its target.
    let out = run("--report /dev/null --html /dev/null --evidence far -- sh job.sh /dev/null");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(dir.join("ran").exists() && dir.join("new").exists());
}

#[test]
fn a_hostile_argument_does_not_reach_the_terminal() {
    let name = "a\nb\r\u{1b}[2K\u{202e}\u{2028}";
    for args in [
        &["--", name][..],
        &[&format!("--{name}")],
        &["--grace-ms", name, "--", "true"],
        &["--cgroup-root", name, "--", "true"],
    ] {
        let (out, _) = run(args, &[]);
        let text = stderr_text(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {text}");
        assert!(
            !text.contains(['\r', '\u{1b}', '\u{202e}', '\u{2028}']),
            "{text}"
        );
        assert!(text.contains(r"a\nb\r\x1b[2K\u{202e}\u{2028}"), "{text}");
    }
}

const HTML_ORPHAN: &str = r"
import os, socket, time
pid = os.fork()
if pid == 0:
    os.closerange(0, 3)
    with open('/proc/self/comm', 'wb') as f:
        f.write(b'<script>\n\xff\\xff')
    fd = open(os.environ['HELD'], 'w')
    sock = socket.socket()
    sock.bind(('127.0.0.1', 0))
    sock.listen()
    with open(os.environ['PIDFILE'], 'w') as f:
        f.write(str(os.getpid()))
    time.sleep(12)
    os._exit(0)
end = time.monotonic() + 5
while not os.path.exists(os.environ['PIDFILE']) and time.monotonic() < end:
    time.sleep(.01)
";

#[test]
fn html_leak_escapes_proc_bytes_and_respects_disclosure_flags() {
    use std::os::unix::ffi::OsStrExt;
    let dir = scratch("html-leak");
    let script = dir.join("fixture.py");
    let pid = dir.join("pid");
    let html = dir.join("leak.html");
    let ev = dir.join("receipt.json");
    let opened = dir.join("private-<script>&.txt");
    fs::write(&script, HTML_ORPHAN).unwrap();
    for visible in [false, true] {
        let _guard = KillOnDrop(pid.clone());
        fs::remove_file(&pid).ok();
        let mut cmd = command(&["--kill-orphans", "--json", "--timeline"]);
        if visible {
            cmd.args(["--show-args", "--show-resources"]);
        } else {
            cmd.args(["--show-resources", "--no-resources"]);
        }
        let out = cmd
            .arg("--html")
            .arg(&html)
            .arg("--evidence")
            .arg(&ev)
            .args(["--", "python3"])
            .arg(&script)
            .arg(std::ffi::OsStr::from_bytes(
                b"secret-<script>alert('x')</script>\x1b\xfe\\xfe",
            ))
            .env(
                "NEXTEST_TEST_NAME",
                std::ffi::OsStr::from_bytes(b"case<&>\xfd\\xfd"),
            )
            .env("PIDFILE", &pid)
            .env("HELD", &opened)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
        let (human, json) = split_report(&out);
        let page = fs::read_to_string(&html).unwrap();
        assert!(gone(pid_from(&pid)));
        assert!(page.contains(r#"class="node root""#) && page.contains(r#"class="node orphan""#));
        assert!(page.contains("exit 0") && page.contains("branch adopted"));
        assert!(page.contains(r"&lt;script&gt;\n\xff\\xff"));
        assert!(page.contains(r"case&lt;&amp;&gt;\xfd\\xfd"));
        assert!(human.contains(r"<script>\n\xff\\xff"));
        assert!(human.contains(r"case<&>\xfd\\xfd"));
        assert!(json.contains(r"<script>\n\\xff\\\\xff"));
        for s in [&page, &human, &json, &fs::read_to_string(&ev).unwrap()] {
            assert!(!s.contains(['\x1b', '�']));
            assert_eq!(s.contains("secret-"), visible);
            assert_eq!(s.contains("private-"), visible);
        }
        assert!(!page.contains("<script") && !page.contains("</script"));
        assert_eq!(page.contains("open FDs"), visible);
        assert_eq!(json.contains("\"resources\":"), visible);
        if visible {
            assert!(page.contains("RSS") && page.contains("listening 127.0.0.1:"));
            assert!(page.contains("private-&lt;script&gt;&amp;.txt"));
            assert!(
                page.contains(
                    r"secret-&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;\x1b\xfe\\xfe"
                )
            );
        }
        check_files(
            r"
from pathlib import Path
import json, sys, re, xml.etree.ElementTree as ET
page = Path(sys.argv[1]).read_text()
svgs = [ET.fromstring(s) for s in re.findall(r'<svg.*?</svg>', page, re.S)]
assert len(svgs) == 3, len(svgs)
for s in svgs:
    assert not s.findall('.//{*}script')
mark = [s for s in svgs if s.attrib.get('aria-label') == 'thulite']
assert len(mark) == 1 and mark[0].attrib.get('viewBox') == '0 0 544 142'
tree, = [s for s in svgs if s.attrib.get('aria-label') == 'Observed processes']
assert len(tree.findall('.//{*}g')) == 2
obj = json.loads(Path(sys.argv[2]).read_text())
assert obj['outcome'] == 'fail'
assert obj['details']['leaks'][0]['comm'] == r'<script>' + '\n' + r'\xff\\xff'
",
            &[&html, &ev],
        );
    }
}

#[test]
fn pipe_stall_lists_sleep_before_waiting_shell_in_summary_edges_and_html() {
    let dir = scratch("html-pipe");
    let html = dir.join("stall.html");
    let ev = dir.join("receipt.json");
    let (out, _) = run(
        &[
            "--json",
            "--timeout-ms=450",
            "--kill-wait-ms=100",
            "--html",
            html.to_str().unwrap(),
            "--evidence",
            ev.to_str().unwrap(),
            "--",
            "bash",
            "-c",
            "yes | (sleep 5; cat)",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(65), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    let summary = human
        .lines()
        .find(|l| l.contains("AUTOPSY (pipe_stall)"))
        .unwrap_or_else(|| panic!("expected AUTOPSY (pipe_stall) in:\n{human}"));
    assert!(
        summary.find("(sleep)").unwrap() < summary.find("(bash)").unwrap(),
        "{summary}"
    );
    assert_eq!(number(&json, "survivors"), 0);
    check_files(
        r##"
from pathlib import Path
import sys, json, re, xml.etree.ElementTree as ET
page = Path(sys.argv[1]).read_text()
obj = json.loads(Path(sys.argv[2]).read_text())
assert obj['outcome'] == 'unknown' and obj['complete'] is False and obj['exit_code'] == 65
autopsy = obj['details']['deadlock_autopsy']
assert autopsy['kind'] == 'pipe_stall' and 'pipe_stall' in page
procs = {p['pid']: p for p in autopsy['processes']}
edges = [e for e in autopsy['edges'] if e['relation'] == 'pipe_write_blocked']
assert [procs[e['to_pid']]['comm'] for e in edges] == ['sleep', 'bash']
assert procs[edges[1]['to_pid']]['syscall'] == 'wait4'
svgs = [ET.fromstring(s) for s in re.findall(r'<svg.*?</svg>', page, re.S)]
assert len(svgs) == 4, len(svgs)
for s in svgs:
    assert not s.findall('.//{*}script')
tree, = [s for s in svgs if s.attrib.get('aria-label') == 'Observed processes']
graph, = [s for s in svgs if s.attrib.get('aria-label') == 'Wait dependencies']
assert {int(n.attrib['data-pid']) for n in tree.findall('.//{*}g')} == set(procs)
rows = graph.findall('./{*}g[@class="pipe-dependency"]')
assert len(rows) == 2
for row, edge in zip(rows, edges):
    label = ' '.join(row.itertext())
    assert row.find('./{*}path').attrib['marker-end'] == 'url(#tip)'
    assert 'pipe:' + str(edge['pipe_inode']) in label and 'wchan ' + procs[edge['from_pid']]['wchan'] in label
    assert 'PID ' + str(edge['from_pid']) in label and 'PID ' + str(edge['to_pid']) in label
for link in re.findall(r'href="#([^"]+)"', page):
    assert 'id="' + link + '"' in page
"##,
        &[&html, &ev],
    );
}

#[test]
fn unavailable_explicit_cgroup_falls_back_only_in_auto_mode() {
    let dir = scratch("cg-unavailable");
    let ev = dir.join("evidence.json");
    for mode in ["auto", "require"] {
        let (out, _) = run(
            &[
                "--cgroup-root",
                dir.to_str().unwrap(),
                "--cgroup",
                mode,
                "--json",
                "--evidence",
                ev.to_str().unwrap(),
                "--",
                "echo",
                "ran",
            ],
            &[],
        );
        let human = stderr_text(&out);
        let evidence = fs::read_to_string(&ev).unwrap();
        assert!(evidence.contains(r#""outcome":"unknown","complete":false"#));
        if mode == "require" {
            assert_eq!(out.status.code(), Some(2));
            assert_eq!(out.stdout, b"");
            assert!(
                human.contains("--cgroup-root")
                    && human.contains("systemd-run --user --scope -p Delegate=yes")
            );
        } else {
            assert!(out.status.success());
            assert_eq!(out.stdout, b"ran\n");
            assert!(human.contains("subreaper-only"));
            assert!(report(&out).contains(r#""active":false"#));
        }
    }
}

struct RemoveCgroup(PathBuf);

impl Drop for RemoveCgroup {
    fn drop(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.0.exists() && Instant::now() < deadline {
            if fs::remove_dir(&self.0).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn occupied_cgroup_reports_its_path_until_the_survivor_exits() {
    let dir = scratch("cg-leftover");
    let pidfile = dir.join("pid");
    let ev = dir.join("evidence.json");
    let rep = dir.join("report.json");
    let (probe, _) = run(&["--cgroup=require", "--json", "--", "true"], &[]);
    if probe.status.code() == Some(2) {
        // The synthetic test covers removal failures on non-delegated hosts.
        assert!(stderr_text(&probe).contains("--cgroup require:"));
        return;
    }
    let json = report(&probe);
    let root = Path::new(field(&json, "path").trim_matches('"'))
        .parent()
        .unwrap();
    assert!(!root.as_os_str().as_encoded_bytes().ends_with(b".slice"));
    let (out, supervisor) = run(
        &[
            "--cgroup-root",
            root.to_str().unwrap(),
            "--json",
            "--report",
            rep.to_str().unwrap(),
            "--evidence",
            ev.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            r#"sleep 10 <&- >&- 2>&- & echo $! > "$PIDFILE""#,
        ],
        &[("PIDFILE", &pidfile)],
    );
    let path = root.join(format!("subreap-{supervisor}-1"));
    // Drop in reverse order on every assertion failure as well.
    let remove = RemoveCgroup(path.clone());
    let kill = KillOnDrop(pidfile);
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    assert!(path.is_dir());
    let (human, json) = split_report(&out);
    assert!(human.contains(&format!("leftover_cgroup_path={}", path.display())));
    assert_eq!(
        field(&json, "leftover_cgroup_path").trim_matches('"'),
        path.to_str().unwrap()
    );
    check_files(
        r"
import json, sys, pathlib
rep, ev, path = map(pathlib.Path, sys.argv[1:])
assert json.loads(rep.read_text())['cgroup']['leftover_cgroup_path'] == str(path)
obj = json.loads(ev.read_text())
assert obj['details']['leftover_cgroup_path'] == str(path)
assert obj['complete'] is False and obj['outcome'] == 'fail'
",
        &[&rep, &ev, &path],
    );
    drop(kill);
    drop(remove);
    assert!(!path.exists(), "leftover test cgroup {}", path.display());
}

// ---- v0.2.0 upgrades: inherited FD subtraction, demo, exit-mode, examples, flock & FIFO ----

#[test]
fn inherited_supervisor_fds_are_subtracted_and_dev_null_stdio_is_distinguished() {
    let dir = scratch("inherited-fds");
    let decoy = dir.join("decoy-inherited.tmp");
    fs::write(&decoy, "x").unwrap();

    // Launch subreap from a python parent holding extra inherited FDs (a TCP
    // socket + a regular file) with `pass_fds` so subreap inherits them >= 3.
    let runner = r#"
import os, socket, subprocess, sys
bin_path, decoy_path, extra_flag = sys.argv[1], sys.argv[2], sys.argv[3]
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(("127.0.0.1", 0))
sock.listen(1)
f = open(decoy_path, "r")
os.set_inheritable(sock.fileno(), True)
os.set_inheritable(f.fileno(), True)
cmd = [bin_path, "--json", "--kill-orphans"]
if extra_flag:
    cmd.append(extra_flag)
# The command ends once the program it leaves behind is asleep. Before that, the shell
# and the loader have files of their own open.
cmd += ["--", "sh", "-c", 'setsid sleep 10 </dev/null >/dev/null 2>&1 & '
        'until [ "$(cat /proc/$!/comm)" = sleep ] && grep -q "^State:.S" /proc/$!/status; do :; done']
res = subprocess.run(cmd, pass_fds=(sock.fileno(), f.fileno()), capture_output=True, text=True)
sys.stderr.write(res.stderr)
sys.exit(res.returncode)
"#;

    // Default: inherited socket + file are subtracted; `/dev/null` stdio is
    // distinguished from closed stdio and does not inflate open_fds.
    let out = Command::new("python3")
        .args([
            "-c",
            runner,
            env!("CARGO_BIN_EXE_subreap"),
            decoy.to_str().unwrap(),
            "",
        ])
        .output()
        .expect("run wrapper");
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    assert!(
        human.contains("stdio -> /dev/null") && !human.contains("closed stdio"),
        "expected stdio -> /dev/null:\n{human}"
    );
    assert!(
        human.contains("0 open FDs (+"),
        "expected subtracted inherited FDs:\n{human}"
    );
    assert!(json.contains("\"stdio_closed\":false"), "{json}");
    assert!(json.contains("\"stdio_dev_null\":true"), "{json}");
    assert!(json.contains("\"open_fds\":0"), "{json}");
    assert!(json.contains("\"open_sockets\":0"), "{json}");
    assert!(json.contains("\"regular_files\":0"), "{json}");

    // With `--include-inherited-fds`, inherited socket and regular file appear.
    let out_inc = Command::new("python3")
        .args([
            "-c",
            runner,
            env!("CARGO_BIN_EXE_subreap"),
            decoy.to_str().unwrap(),
            "--include-inherited-fds",
        ])
        .output()
        .expect("run wrapper with --include-inherited-fds");
    assert_eq!(out_inc.status.code(), Some(64), "{}", stderr_text(&out_inc));
    let (_human_inc, json_inc) = split_report(&out_inc);
    assert!(json_inc.contains("\"inherited_fds\":0"), "{json_inc}");
    assert!(
        !json_inc.contains("\"open_sockets\":0"),
        "expected inherited socket counted when --include-inherited-fds is set: {json_inc}"
    );
}

#[test]
fn subreap_demo_catches_and_cleans_up_closed_stdio_orphan_and_writes_html() {
    let dir = scratch("demo");
    let html = dir.join("demo-leak.html");
    let (out, _) = run(&["demo", "--html", html.to_str().unwrap()], &[]);
    let text = stderr_text(&out);
    assert_eq!(out.status.code(), Some(0), "{text}");
    assert!(text.contains("LEAK: command exited 0"), "{text}");
    assert!(text.contains("comm demo-worker"), "{text}");
    assert!(text.contains("closed stdio"), "{text}");
    assert!(text.contains("listening 127.0.0.1:"), "{text}");
    assert!(text.contains("1 flock"), "{text}");
    assert!(text.contains("0 still running"), "{text}");
    assert!(
        text.contains(&format!(
            "demo wrote interactive report to {}",
            html.display()
        )),
        "{text}"
    );
    let page = fs::read_to_string(&html).expect("demo html");
    assert!(page.contains("data:font/woff2;base64,"));
    assert!(page.contains(r#"viewBox="0 0 544 142""#));
    assert!(page.contains(r##"fill="#ff2e88""##));
    assert!(page.contains(r#"<div class="verdict">"#));
    assert!(page.contains("demo-worker"));
    check_files(
        r#"
from pathlib import Path
import sys, re, xml.etree.ElementTree as ET
page = Path(sys.argv[1]).read_text()
svgs = [ET.fromstring(s) for s in re.findall(r'<svg.*?</svg>', page, re.S)]
assert len(svgs) == 3, len(svgs)
for s in svgs:
    assert not s.findall('.//{*}script')
tree, = [s for s in svgs if s.attrib.get('aria-label') == 'Observed processes']
sub_texts = [t.text or '' for t in tree.findall('.//{*}text[@class="sub"]')]
assert any('127.0.0.1:' in t and '1 flock' in t and '2 FDs' in t and '…' not in t for t in sub_texts), sub_texts
"#,
        &[&html],
    );
}

#[test]
fn exit_mode_thulite_maps_leak_timeout_and_failure_to_1() {
    let (clean, _) = run(&["--exit-mode", "thulite", "--", "true"], &[]);
    assert_eq!(clean.status.code(), Some(0));

    let (fail, _) = run(&["--exit-mode", "thulite", "--", "sh", "-c", "exit 7"], &[]);
    assert_eq!(fail.status.code(), Some(1));

    let (leak, _) = run(
        &[
            "--exit-mode",
            "thulite",
            "--kill-orphans",
            "--json",
            "--",
            "sh",
            "-c",
            "sleep 10 </dev/null >/dev/null 2>&1 &",
        ],
        &[],
    );
    assert_eq!(leak.status.code(), Some(1), "{}", stderr_text(&leak));
    assert_eq!(field(&report(&leak), "exit_code"), "1");

    let (timeout, _) = run(
        &[
            "--exit-mode=thulite",
            "--timeout-ms=200",
            "--kill-wait-ms=100",
            "--",
            "sleep",
            "10",
        ],
        &[],
    );
    assert_eq!(timeout.status.code(), Some(1), "{}", stderr_text(&timeout));

    let bad = command(&["--exit-mode", "bogus", "--", "true"])
        .output()
        .expect("run");
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn examples_pipe_deadlock_diagnoses_pipe_mutual_deadlock_with_curved_html_cycle() {
    let dir = scratch("example-pipe");
    let html = dir.join("deadlock.html");
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/pipe_deadlock.py");
    let (out, _) = run(
        &[
            "--json",
            "--timeout-ms",
            "1000",
            "--kill-orphans",
            "--kill-wait-ms",
            "150",
            "--html",
            html.to_str().unwrap(),
            "--",
            "python3",
            example.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(65), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    assert_valid_json(&json);
    assert!(
        human.contains("DEADLOCK AUTOPSY (pipe_mutual_deadlock)"),
        "{human}"
    );
    assert_eq!(number(&json, "survivors"), 0);
    let page = fs::read_to_string(&html).expect("deadlock html");
    assert!(page.contains("pipe_mutual_deadlock"));
    assert!(page.contains("MUTUAL DEADLOCK"));
    assert!(page.contains("Use communicate() or a separate reader thread"));
    assert!(page.contains(r#"class="node root timeout""#));
    check_files(
        r"
from pathlib import Path
import sys, re, xml.etree.ElementTree as ET
page = Path(sys.argv[1]).read_text()
svgs = [ET.fromstring(s) for s in re.findall(r'<svg.*?</svg>', page, re.S)]
assert len(svgs) == 4, len(svgs)
graph, = [s for s in svgs if s.attrib.get('aria-label') == 'Wait dependencies']
paths = [p.attrib.get('d', '') for p in graph.findall('.//{*}path')]
assert any('C' in d for d in paths), paths
",
        &[&html],
    );
}

#[test]
fn examples_flock_contention_diagnoses_lock_contention_and_marks_sleep_as_sleeping() {
    let dir = scratch("example-flock");
    let html = dir.join("lock.html");
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/flock_contention.sh");
    let (out, _) = run(
        &[
            "--json",
            "--timeout-ms",
            "800",
            "--kill-orphans",
            "--kill-wait-ms",
            "150",
            "--html",
            html.to_str().unwrap(),
            "--",
            "sh",
            example.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(65), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    assert_valid_json(&json);
    assert!(
        human.contains("DEADLOCK AUTOPSY (lock_contention)"),
        "expected lock_contention:\n{human}"
    );
    assert!(human.contains("blocked on flock held by pid"), "{human}");
    assert!(
        human.contains("sleeping pid "),
        "expected sleep timer labeled sleeping, not blocked:\n{human}"
    );
    assert!(json.contains("\"kind\":\"lock_contention\""), "{json}");
    assert!(json.contains("\"relation\":\"lock_wait\""), "{json}");
    assert_eq!(number(&json, "survivors"), 0);
    let page = fs::read_to_string(&html).expect("lock html");
    assert!(page.contains("lock_contention"));
    assert!(page.contains("lock-dependency"));
    assert!(page.contains(r##"href="#resources""##));
    assert!(page.contains("Resource timeline") && page.contains("Waiting process"));
    assert!(page.contains("Lock holder") && page.contains("Resource snapshot"));
    assert!(page.contains(r#"class="node sleeping""#));
}

/// One process holds the end of a file with `fcntl`, one the start. The parent
/// wants the end.
const RECORD_LOCKS_PY: &str = r#"
import fcntl, os, sys, time
ready, told = os.pipe()
def hold(name, start):
    if os.fork() == 0:
        open("/proc/self/comm", "w").write(name)
        f = open(os.environ["LOCKFILE"], "r+")
        fcntl.lockf(f, fcntl.LOCK_EX, 10, start)
        os.write(told, b".")
        time.sleep(30)
open(os.environ["LOCKFILE"], "w").close()
hold("start", 0)
hold("end", 100)
while len(os.read(ready, 1)) + len(os.read(ready, 1)) != 2:
    pass
fcntl.lockf(open(os.environ["LOCKFILE"], "r+"), fcntl.LOCK_EX, 1, 105)
"#;

#[test]
fn a_wait_for_a_file_lock_names_its_holder() {
    let dir = scratch("lock-waits");
    let lockfile = dir.join("wait.lock");
    let nested = "flock \"$LOCKFILE\" sh -c 'flock \"$LOCKFILE\" true; true'";
    let left = "exec 9>\"$LOCKFILE\"; flock 9; sleep 30 & exec 9>&-; \
                flock \"$LOCKFILE\" true & flock \"$LOCKFILE\" true & wait";
    let check = |program: &[&str], kind: &str, expected: &[&str]| {
        let args = ["--timeout-ms", "900", "--kill-orphans", "--"];
        let mut runs = vec![command(&[])];
        runs.extend(unshare(&CONTAINER).map(|mut inside| {
            inside.arg(env!("CARGO_BIN_EXE_subreap"));
            inside
        }));
        for mut run in runs {
            let out = run
                .args(args)
                .args(program)
                .env("LOCKFILE", &lockfile)
                .stdin(Stdio::null())
                .output()
                .expect("run subreap");
            let text = stderr_text(&out);
            assert_eq!(out.status.code(), Some(65), "{text}");
            let autopsy = text
                .lines()
                .find_map(|l| l.split_once("DEADLOCK AUTOPSY "))
                .unwrap_or_else(|| panic!("no autopsy in\n{text}"))
                .1;
            // Without the numbers, which differ from run to run.
            let words: Vec<_> = autopsy
                .split(' ')
                .filter(|w| !w.bytes().all(|b| b.is_ascii_digit()))
                .collect();
            let expected = format!("({kind}): {}", expected.join("; "));
            assert_eq!(words.join(" "), expected, "{text}");
        }
    };
    check(
        &["python3", "-c", RECORD_LOCKS_PY],
        "lock_contention",
        &["pid (python3) blocked on fcntl lock held by pid (end)"],
    );
    check(
        &["sh", "-c", nested],
        "lock_wait_cycle",
        &[
            "pid (flock) blocked in flock on a file lock held by pid (flock)",
            "pid (flock) blocked in wait4 waiting on pid (sh)",
            "pid (sh) blocked in wait4 waiting on pid (flock)",
        ],
    );
    let waits = "pid (flock) blocked on flock held by pid (sleep)";
    check(&["sh", "-c", left], "lock_contention", &[waits, waits]);
}

#[test]
fn fifo_open_with_no_peer_diagnoses_fifo_open_stall() {
    let dir = scratch("fifo-stall");
    let fifo = dir.join("pipe.fifo");
    let status = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(status.success());
    let script = format!("exec cat < '{}'", fifo.display());
    let (out, _) = run(
        &[
            "--json",
            "--timeout-ms",
            "400",
            "--kill-wait-ms",
            "150",
            "--",
            "sh",
            "-c",
            &script,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(65), "{}", stderr_text(&out));
    let (human, json) = split_report(&out);
    assert_valid_json(&json);
    assert!(
        human.contains("DEADLOCK AUTOPSY (fifo_open_stall)"),
        "expected fifo_open_stall:\n{human}"
    );
    assert!(human.contains("FIFO open with no peer"), "{human}");
    assert!(json.contains("\"kind\":\"fifo_open_stall\""), "{json}");
    assert_eq!(number(&json, "survivors"), 0);
}

/// A full or closed stderr must not turn the verdict into a crash, nor stop
/// the report and evidence files from being written.
#[test]
fn unwritable_stderr_keeps_the_verdict_and_the_files() {
    let dir = scratch("unwritable-stderr");
    let (evidence, report_file) = (dir.join("ev.json"), dir.join("report.json"));
    for (body, want) in [
        ("exit 0", 0),
        ("sleep 5 </dev/null >/dev/null 2>&1 & exit 0", 64),
    ] {
        for file in [&evidence, &report_file] {
            fs::write(file, "stale").expect("seed a stale file");
        }
        let full = fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("open /dev/full");
        let out = command(&[
            "--kill-orphans",
            "--evidence",
            evidence.to_str().unwrap(),
            "--report",
            report_file.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            body,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(full)
        .status()
        .expect("run subreap");
        assert_eq!(out.code(), Some(want), "{body}");
        for file in [&evidence, &report_file] {
            let text = fs::read_to_string(file).expect("read output file");
            assert!(
                text.starts_with('{'),
                "{} not rewritten: {text}",
                file.display()
            );
        }
    }
}
