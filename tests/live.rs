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
/// `$PIDFILE`. `{tail}` is run after it, in the command itself.
fn closed_stdio_orphan(tail: &str) -> String {
    format!("( sleep 30 <&- >&- 2>&- & echo $! > \"$PIDFILE\" ); {tail}")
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
    assert_eq!(out.status.code(), Some(64), "{}", stderr_text(&out));
    let json = report(&out);
    assert_eq!(number(&json, "leaked_live"), 1);
    assert_eq!(number(&json, "survivors"), 1);
    assert_eq!(field(leaks(&json), "terminated"), "false");
    // Why a runner that waits for output to close never sees this process:
    // it holds no descriptor 0, 1 or 2 at all.
    let pid = pid_from(&pidfile);
    let fds: Vec<String> = fs::read_dir(format!("/proc/{pid}/fd"))
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        !fds.is_empty() || !gone(pid),
        "the survivor is still running"
    );
    for std_fd in ["0", "1", "2"] {
        assert!(
            !fds.iter().any(|f| f == std_fd),
            "fd {std_fd} is still open in {fds:?}"
        );
    }
    // subreap is gone, so init (or the nearest subreaper above) has it now.
    assert!(
        !gone(pid),
        "without --kill-orphans the survivor keeps running (parent was {subreap_pid})"
    );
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

#[test]
fn adopted_zombies_are_collected_while_the_command_still_runs() {
    // Five helpers double-fork and exit at once; the command then stays alive
    // until told to stop. Without mid-run collection their zombies would sit
    // in the process table for as long as the command runs.
    let dir = scratch("midrun-reap");
    let (ready, go) = (dir.join("ready"), dir.join("go"));
    let script = "for i in 1 2 3 4 5; do ( true & ); done; sleep 0.3; : > \"$READY\"; \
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
        text.contains("no leaked processes; ignored 1 zombie(s)"),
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
fn help_and_version_print_and_exit_0() {
    let out = command(&["--help"]).output().expect("run");
    assert_eq!(out.status.code(), Some(0));
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("EXIT CODES"));
    assert!(help.contains("--ignore-zombies"));
    assert!(help.contains("--show-args"));
    let out = command(&["--version"]).output().expect("run");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("subreap {}", env!("CARGO_PKG_VERSION"))
    );
}
