# subreap

Run any command as a Linux subreaper and fail it when it leaves a process
behind, including one that closed stdin, stdout and stderr. A test runner
that only watches those pipes reports the same command as clean.

```console
$ subreap --kill-orphans -- sh -c '( sleep 30 <&- >&- 2>&- & ); exit 0'
subreap: LEAK: command exited 0 and left 1 live and 0 zombie descendant(s); reaped 1, killed 1, 0 still running; 19 ms
subreap:   live pid 3137495 ppid 3137492 comm sleep [reaped: signaled 15]
$ echo $?
64
```

The shell starts `sleep 30` with stdin, stdout and stderr closed, then exits
0. Process ids and the `19 ms` are from this run. The leak counts, signal 15
and exit 64 are what the command reports.

One small binary, no dependencies, Rust, Linux only for now. It works on a
Rust, Python, shell or any other test command, because it only looks at the
process table.

## The blind spot it exists for

A test runner that finds out a test left something running by watching its
**output pipes** misses a leftover process that closed them. The runner starts
the test with stdout and stderr connected to pipes. When the test exits, the
runner expects the pipes to close. If a child the test started still holds the
write end, they don't, and the runner can say "this test leaked".
[cargo-nextest does exactly this](https://nexte.st/docs/features/leaky-tests/),
and its documentation names the limit: a leftover that has closed its stdout
and stderr leaves nothing open to notice, so the test passes cleanly while the
process keeps running (holding a port, a lock file, a GPU, a few hundred
megabytes).

subreap doesn't watch the pipes. It makes itself the subreaper
(`PR_SET_CHILD_SUBREAPER`), so the kernel hands it every descendant whose
parent exits, however many times it forked and whatever it closed, and when
the command exits it reads `/proc` to see who is still there.

| What the leftover did | Output pipe still open? | Noticed by watching the pipes | Noticed by subreap |
|---|---|---|---|
| Kept stdout or stderr (a `sleep &` the test forgot) | yes | yes | yes |
| Double-forked and closed stdin, stdout and stderr (a daemonised helper) | no | **no** | yes |
| Exited, but nobody collected it (a zombie, handed to subreap when its parent died) | no | no | yes |

This repository's test suite runs the second row on a real kernel
(`closed_stdio_orphan_is_caught_reported_killed_and_reaped`) and reads the
survivor's `/proc/<pid>/fd` to show it holds no descriptor 0, 1 or 2.

The same cases were also run through cargo-nextest 0.9.151, with its leak
check set to fail (`leak-timeout = { period = "200ms", result = "fail" }`):

| Test | nextest alone | the same `cargo nextest run` under `subreap --kill-orphans` |
|---|---|---|
| clean | pass, exit 0 | exit 0, nothing left |
| leaves `sleep` holding the test's stdout and stderr | `LEAK-FAIL`, exit 100 | exit 100 (nextest's own), and the leftover `sleep` reported and killed |
| leaves `sleep` with stdin, stdout and stderr closed | **pass, exit 0** | **exit 64**, the leftover `sleep` reported and killed |

One machine, one nextest version, three tests: it shows the blind spot is
real, not how often it matters in your suite.

## Install

```sh
cargo install --path .       # or: cargo build --release, then copy target/release/subreap
```

Needs Rust 1.96 or newer (the repository pins 1.99.1 in `rust-toolchain.toml`).
No crates are downloaded: there are none.

## Use

```sh
subreap [options] -- <cmd> [args...]
```

The command runs with your stdin, stdout and stderr as they are: output is
streamed straight through and nothing is buffered or reordered. subreap
forwards SIGINT and SIGTERM to the command and waits for exactly its pid.

When the command exits, subreap:

1. lists every process still below it: **live** ones, and **zombies** (exited
   processes whose exit status nobody collected);
2. collects the zombies it adopted (`waitpid(-1, WNOHANG)`), so they don't
   pile up (it also collects them *while* the command runs, so a long test
   run that starts many double-forking helpers never accumulates them; each
   is still reported as a zombie leak unless you pass `--ignore-zombies`);
3. with `--kill-orphans`, SIGTERMs the live ones, waits, SIGKILLs the stubborn
   ones, and collects them all, so a CI runner doesn't carry them to the next
   job;
4. prints what it found, for each one: pid, parent pid, state, `comm` (the
   kernel's short executable name) and how it ended once collected. The
   argument vector stays out of the report unless you pass `--show-args`.

```sh
subreap -- cargo test                          # fail the run if anything outlives it
subreap --grace-ms 200 -- ./run-tests.sh       # let slow shutdowns finish first
subreap --kill-orphans --json -- pytest -q     # clean up, and a report for a script
subreap --timeout-ms 600000 -- make check      # a hard wall limit that kills the tree
```

Wrapping a whole run (`subreap -- cargo nextest run`) finds what the run left
behind; it can't say which test did it. To attribute a leak to a test, wrap
the test's own command.

### One test, via a cargo-nextest wrapper

[Wrapper scripts](https://nexte.st/docs/configuration/wrapper-scripts/) are
experimental (nextest's own docs: enable them, they are not stable). Nextest
invokes the wrapper with the test binary first and the test's arguments
after it, so the wrapper has to exec that command. A filterset keeps it to
one test:

```toml
# .config/nextest.toml
experimental = ["wrapper-scripts"]

[scripts.wrapper.subreap]
command = ["subreap", "--kill-orphans", "--quiet", "--"]

[[profile.ci.scripts]]
filter = 'binary_id(my_crate) and test(=leaks_a_helper)'
run-wrapper = "subreap"
```

That runs `subreap --kill-orphans --quiet -- <test-binary> <args...>`. A
leftover fails the test with exit 64 and is killed. The report names it by
pid, state, parent and `comm`, not by the test's arguments.

### Options

| Option | Meaning |
|---|---|
| `--grace-ms <N>` | After the command exits, wait up to N ms for leftover processes to end by themselves. Ones that end in time aren't leaks (the report counts them as `settled`). Default 0. |
| `--kill-orphans` | SIGTERM (with SIGCONT, for stopped ones), wait `--kill-wait-ms`, SIGKILL, collect. The exit code still reports the leak. |
| `--ignore-zombies` | Don't count zombies (exited descendants whose status nobody collected) as leaks. They are still collected and counted in `reaped`; the report says how many it ignored (`ignored_zombies`), and the exit code ignores them. Live leftovers still fail the run. Default: off, so a zombie is a leak. |
| `--kill-wait-ms <N>` | Time between SIGTERM and SIGKILL, for `--kill-orphans` and `--timeout-ms`. Default 1000. |
| `--timeout-ms <N>` | Wall-clock limit. On expiry the command and everything below it are killed and the exit code is 65. |
| `--tiny-pipe` | Give the command pipes for stdout and stderr instead of your terminal, shrunk to the smallest size the kernel allows (`F_SETPIPE_SZ`: one page, 4096 bytes on most machines). subreap drains both concurrently and forwards the bytes. |
| `--pipe-delay-ms <N>` | Implies `--tiny-pipe`. subreap reads nothing for the first N ms (or until the command exits), so a command that writes more than a page stalls for that long. |
| `--json` | Also print the report as one JSON line, the last line of stderr. |
| `--show-args` | Include each leftover's command-line arguments in the human report and in `--json`. Off by default, so a stored report does not copy arguments. |
| `--quiet` | Print nothing of its own for a clean pass. |

### Pipe-stall mode

A test that hangs in CI only is often blocked writing to a full stderr pipe
that its parent isn't reading. On your machine the pipe is large (64 KiB) and
the reader is quick, so it never happens. With

```sh
subreap --pipe-delay-ms 300 --timeout-ms 5000 -- ./suspect-test
```

the pipe is one page and nobody reads for 300 ms. A test that writes more than
that and then waits on something that needs the reader to be running now
deadlocks, every time, and `--timeout-ms` turns the hang into a clean exit 65
with the process tree killed. A test that merely goes slower under
backpressure passes, and you see how much slower. A deadline alone tells you
neither a full pipe nor a timing bug is the cause; the same test passing
without the flag and timing out with it is what points at the pipe.

In this mode stdout and stderr go through subreap, so their relative order is
not kept (each stream's own order is).

### Exit codes

| Code | Meaning |
|---|---|
| `0` | The command exited 0 and left no live or zombie descendant (no live one, with `--ignore-zombies`). |
| the command's own code | The command failed. Leaks are still reported (on stderr and in `--json`). If a signal ended it, 128 + the signal. |
| `64` | The command exited 0, but left a live or zombie descendant (a live one, with `--ignore-zombies`). |
| `65` | `--timeout-ms` expired. Everything was killed. |
| `2` | Bad command line, a command that can't be started, or a setup step that failed (no `/proc`, no subreaper support). Nothing was judged. |

The command's own exit code wins, so a command that itself exits 2, 64 or 65
looks like subreap's. `--json` tells them apart (`command_exit`, `timed_out`).

### The report

`--json` adds one JSON line after the human report (wrapped here; it is one
line). This line is from a separate run of the same command:

```json
{"command_exit":0,"command_signal":null,"timed_out":false,
 "leaked_live":1,"leaked_zombies":0,"ignored_zombies":0,"reaped":1,"killed":1,"survivors":0,
 "settled":0,"elapsed_ms":19,"pipe_capacity":null,"exit_code":64,
 "leaks":[{"pid":3137509,"ppid":3137505,"state":"live","comm":"sleep",
           "terminated":true,"wait_status":"signaled 15"}]}
```

`--show-args` adds `"cmdline"` to each leak (here it would be `"sleep 30"`).
Without the flag that field is absent, in the human lines and in the JSON.

- `leaked_live`, `leaked_zombies`: what was found when the command exited
  (after `--grace-ms`), counted even if `--kill-orphans` then removed it.
  Zombies that subreap collected while the command was still running count
  here too.
- `ignored_zombies`: zombies left out of `leaks` because of
  `--ignore-zombies` (0 without it).
- `reaped`: processes subreap collected with `waitpid`. `killed`: processes it
  signalled. `survivors`: live descendants still running when subreap exits
  (nonzero without `--kill-orphans`, or if something would not die).
- `settled`: descendants that were alive at the command's exit and ended inside
  `--grace-ms`.
- `pipe_capacity`: the pipe size in effect, in bytes, with `--tiny-pipe`.
- `ppid` is the parent when the process was seen: subreap's own pid for an
  adopted orphan.
- After a timeout the audit is skipped (everything is killed), so `leaks` is
  empty and `killed` says how many processes went.

## What it does not do

- **Linux only.** It needs `PR_SET_CHILD_SUBREAPER` (Linux 3.4) and `/proc`.
  It is built and tested on x86-64; 64-bit Arm builds from the same code and
  is checked in CI. On any other system the binary builds, prints that it
  can't supervise anything, runs nothing and exits 2. macOS has no
  equivalent of the subreaper call, so a port needs its own evidence before
  it promises the same coverage.
- **Zombies count even if harmless, unless you say otherwise.** A descendant
  that exits during the run after its parent is gone becomes a zombie of
  subreap's. Nobody else can collect it, but subreap calls it a leak because
  the process that started it did not wait for it. subreap collects such
  zombies as they appear (so they never pile up in the process table), and
  still reports each one and exits 64. If your test deliberately starts and
  stops helpers that double-fork, pass `--ignore-zombies`: they are then
  collected and counted (`ignored_zombies`) but neither listed nor failed on.
  Live leftovers always count.
- **It sees descendants, not strangers.** A process that left the tree before
  subreap started, joined another pid namespace, or was adopted by a
  different subreaper (a nested `subreap`, a container's init) isn't below
  subreap and isn't found.
- **A moment of grace is yours to choose.** With the default `--grace-ms 0`, a
  helper the test stopped a millisecond ago may still show as alive. If that
  produces false failures, give it 100 or 200 ms.
- **Pid reuse.** Signals go to processes read from `/proc` a moment before,
  through a pidfd opened and re-checked (start time, ancestry) first; only on
  a kernel older than Linux 5.3 does it signal by pid number. See
  `SECURITY.md`.
- **It is not a sandbox**, and not a replacement for a test runner's own
  leak handling. It is a second opinion that doesn't depend on pipes.

## Layout

```
src/main.rs        entry point, output
src/cli.rs         the command line
src/supervise.rs   run, wait, audit, kill, drain
src/procfs.rs      reads /proc
src/report.rs      human and JSON report, exit codes
src/json.rs        string escaping
src/sys.rs         the only file with unsafe code (prctl, waitpid, kill, fcntl, sigaction, pidfd)
tests/live.rs      real commands on a real kernel
tests/lints.rs     proves there is no unsafe outside src/sys.rs, and no dependency, target or build script in the manifest
```

## Checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
sh scripts/check-zero-deps.sh
sh scripts/leak-scan.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Licence

MIT OR Apache-2.0, at your option. Copyright 2026 Thulite Technologies.
