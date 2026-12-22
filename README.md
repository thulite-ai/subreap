<h1 align="center"><img src="docs/assets/first-run.svg" alt="subreap · What outlived the command? One run in milliseconds. The command exited at 6. The supervisor detected a worker at 29 and reaped it at 39." width="900"></h1>

A test exits successfully. A worker still holds a port and a file lock. Subreap catches the leftover process even after it closes all three standard streams.

[Download v0.3.0](https://github.com/thulite-ai/subreap/releases/tag/v0.3.0) · [crates.io](https://crates.io/crates/subreap) · Linux x86-64 and arm64

**New in 0.3.0** · [A helper that turns into a daemon is no longer missed](CHANGELOG.md)

## First run

Run this in the [v0.3.0 source tree](https://github.com/thulite-ai/subreap/tree/v0.3.0) with Rust installed.

```sh
cargo run --release --locked --offline -- demo --html leak.html
```

**Expected exit 0.** Open `leak.html` and find `demo-worker`. The demo creates one leak and cleans it up. The recorded command exits 0, the audit records 64 and the demo itself succeeds.

For a real command, the default mode returns 64 for a leak and 65 for a timeout. Use `--exit-mode thulite` for the 0/1/2 convention. Read the report to distinguish a leak from the child’s own exit code.

## Investigate a leak

Run any command as a Linux subreaper (`PR_SET_CHILD_SUBREAPER`) and fail it
when it leaves a process behind, even one that double-forked, called `setsid`,
and closed stdin, stdout, and stderr. See advisory test names for live
leftovers, inspect held ports, locks and RSS before cleanup (subtracting
inherited supervisor FDs by default), and run a pipe, `flock`, or FIFO
deadlock autopsy on timeout.

![subreap catching and explaining a mutual pipe deadlock on timeout](docs/assets/terminal-subreap.png)

### Catching a closed-stdio orphan and inspecting its resources

```console
$ subreap --kill-orphans --timeline -- cargo nextest run
subreap: LEAK: command exited 0 and left 1 live and 0 zombie descendants; reaped 1, killed 1, 0 still running; 74 ms
subreap:   live pid 3362025 ppid 3361917 comm worker [advisory test net::leaks_helper] (closed stdio, 9.2 MiB RSS, listening 127.0.0.1:57937, 1 flock, 2 open FDs) [reaped: signaled 15]
subreap: timeline (observed supervisor transitions, not exhaustive fork tracing):
subreap:   +    0 ms  command started (pid 3361960)
subreap:   +   27 ms  command exited 0
subreap:   +   49 ms  audit found 1 live, 0 zombie descendants
subreap:   +   55 ms  sent SIGTERM+SIGCONT to pid 3362025 (worker)
subreap:   +   60 ms  reaped pid 3362025 (signaled 15)
subreap:   +   74 ms  finished (exit 64, 0 survivors)
$ echo $?
64
```

This example shows a double fork followed by `setsid` and closing fds 0–2.
The survivor still holds a TCP listener and a lock. `attributed_test` is
advisory only. It comes from the surviving process's own
`/proc/<pid>/environ`. A process can modify its own environment.

### Deadlock autopsy on `--timeout-ms` and `--pipe-delay-ms`

![subreap offline SVG process tree and mutual pipe deadlock wait graph](docs/assets/subreap-deadlock.png)

```console
$ subreap --timeout-ms 1000 --kill-orphans --html deadlock.html -- python3 examples/pipe_deadlock.py
subreap: TIMEOUT: the command did not finish within the limit (1000 ms); killed 2 processes, reaped 2, 0 survivors still running; 1035 ms
subreap: DEADLOCK AUTOPSY (pipe_mutual_deadlock): pid 2620431 (python3) blocked in write on pipe:[449754378] (read end held by pid 2620570 (cat)); pid 2620570 (cat) blocked in splice on pipe:[449754379] (read end held by pid 2620431 (python3))
subreap:   blocked pid 2620431 ppid 2620353 comm python3 state S syscall write(fd=4) wchan anon_pipe_write blocked=pipe:[449754378] holds_read=pipe:[449754379]
subreap:   blocked pid 2620570 ppid 2620431 comm cat state S syscall splice(fd=1) wchan pipe_wait_writable blocked=pipe:[449754379] holds_read=pipe:[449754378]
$ echo $?
65
```

```console
$ subreap --timeout-ms 800 --kill-orphans --html lock.html -- sh examples/flock_contention.sh
subreap: TIMEOUT: the command did not finish within the limit (800 ms); killed 4 processes, reaped 2, 0 survivors still running; 845 ms
subreap: DEADLOCK AUTOPSY (lock_contention): pid 2967385 (flock) blocked on flock held by pid 2966745 (flock)
subreap:   blocked pid 2966718 ppid 2966618 comm sh state S syscall wait4 wchan do_wait
subreap:   blocked pid 2966745 ppid 2966718 comm flock state S syscall wait4 wchan do_wait
subreap:   sleeping pid 2966755 ppid 2966745 comm sleep state S syscall clock_nanosleep wchan hrtimer_nanosleep
subreap:   blocked pid 2967385 ppid 2966718 comm flock state S syscall flock(fd=3) wchan locks_lock_inode_wait
$ echo $?
65
```

Right before bounded cleanup on timeout, `subreap` snapshots
`/proc/<pid>/syscall`, `/proc/<pid>/wchan`, `/proc/<pid>/stat`, pipe
descriptors (`/proc/<pid>/fd` + `fdinfo`, excluding inherited supervisor pipes),
and file locks (`fdinfo` and `/proc/locks`) for every live descendant. On both
`x86_64` and `aarch64`, it
decodes `read`, `write`, `readv`, `writev`, `splice`, `vmsplice`, `tee`,
`sendfile`, `copy_file_range`, `flock`, `fcntl`, `openat`, `wait4`, `waitid`,
`accept4`, `connect`, `recvfrom`, `poll`, `ppoll`, `select`, `pselect6`,
`epoll_wait`, `epoll_pwait`, `epoll_pwait2`, `io_uring_enter`, `futex`,
`nanosleep`, and `clock_nanosleep` to diagnose:

- `pipe_mutual_deadlock` and `pipe_wait_cycle` (closed dependency cycles)
- `lock_wait_cycle` (the holder of a file lock waits for the process that wants it, as in `flock L sh -c 'flock L true'`)
- `pipe_stall` and `pipe_delay_stall` (opposite end held open or `--pipe-delay-ms`)
- `lock_contention` (`flock`/`fcntl` waiters with the processes that hold the lock in their way)
- `fifo_open_stall` (`openat` blocked in `wait_for_partner` with no FIFO peer)
- `wait_stall` (parent waiting on a child at the deadline)

Timer sleeps (`nanosleep` / `clock_nanosleep`) are labeled `sleeping` rather
than `blocked` when another real pipe, lock, or wait diagnosis is present. For
`pipe_stall` the summary and graph list all observed peer holders, with
non-waiting leaves first. An inherited descriptor alone does not establish which
process intended to use it.

### Interactive process tree (offline HTML / SVG)

```sh
subreap demo --html leak.html
subreap --html deadlock.html --timeout-ms 1000 --kill-orphans -- python3 examples/pipe_deadlock.py
subreap --html lock.html --timeout-ms 800 --kill-orphans -- sh examples/flock_contention.sh
```

Open any generated file locally. Select a process or arrow endpoint to inspect
its details, enlarge the tree, dim child waits, or expand the supervisor
timeline. The page uses inline SVG, native CSS controls, and a dark OLED theme
with zero JavaScript, zero external assets, and a strict
`Content-Security-Policy`. `pipe_mutual_deadlock` renders as a curved two-node
cycle loop alongside a concise fix hint box for known deadlock patterns. The
tree shows the command and observed leaks, or the live snapshot at timeout. A
dashed branch means that the original parent is absent. Short-lived processes
may escape these snapshots.

In the wait graph, each arrow runs from a blocked process to a peer, lock
holder, or child, showing the actual observed syscall (`write`, `splice`,
`vmsplice`, `flock`, `openat`, `wait4`, etc.) and kernel wait channel. A
snapshot cannot prove a wait would last forever.

One small binary, **zero external crates**, Rust, Linux only (`x86_64` and
`aarch64`). Works on Rust, Python, Go, Node, shell, or any other test command.

## Follow a held resource

In the 0.3.0 source tree, run `cargo run --locked --offline -- --timeout-ms 800 --kill-orphans --html lock.html -- sh examples/flock_contention.sh` on Linux. The example intentionally times out with exit 65.

Expand a file lock in **Resource timeline**. Follow the links to the holder and waiting process, then compare their signal and reap observations. Pipes, FIFOs and leaked listeners have the same view. A peer can be unresolved. Events are grouped by observed PID after the snapshot. The final count covers the whole run. The supervisor cannot determine the exact instant a resource was released.

## The blind spot it exists for

A test runner that finds out a test left something running by watching its
**output pipes** misses a leftover process that closed them. The runner starts
the test with stdout and stderr connected to pipes. When the test exits, the
runner expects the pipes to close. If a child the test started still holds the
write end, they don't, and the runner can say "this test leaked".
[cargo-nextest does exactly this](https://nexte.st/docs/features/leaky-tests/),
and its documentation names the limit: a leftover that has closed its stdout
and stderr leaves nothing open to notice, so the test passes cleanly while the
process keeps running (holding a port, a lock file, a GPU, or memory).

`subreap` doesn't watch the pipes. It makes itself the subreaper
(`PR_SET_CHILD_SUBREAPER`), so the kernel hands it every descendant whose
parent exits, however many times it forked and whatever it closed, and when
the command exits it reads `/proc` (and `cgroup.procs` when `--cgroup` is
active) to see who is still there.

| What the leftover did | Output pipe still open? | Noticed by watching the pipes | Noticed by subreap |
|---|---|---|---|
| Kept stdout or stderr (a `sleep &` the test forgot) | yes | yes | yes |
| Double-forked, called `setsid`, and closed stdin, stdout, and stderr | no | **no** | yes (+ test attribution + held resources) |
| Exited, but nobody collected it (a zombie, handed to subreap when its parent died) | no | no | yes |

This repository's live kernel test suite runs these cases directly on the host
kernel (`tests/live.rs`), including double-fork + `setsid` + closed-stdio
attribution, ephemeral TCP listener + `flock` + deleted-file resource
forensics, control-character log-injection escaping, pipe-buffer deadlock
autopsy, and delegated cgroup v2 `cgroup.kill`.

The same cases were also run through cargo-nextest 0.9.151, with its leak
check set to fail (`leak-timeout = { period = "200ms", result = "fail" }`):

| Test | nextest alone | the same `cargo nextest run` under `subreap --kill-orphans` |
|---|---|---|
| clean | pass, exit 0 | exit 0, nothing left |
| leaves `sleep` holding the test's stdout and stderr | `LEAK-FAIL`, exit 100 | exit 100 (nextest's own), and the leftover `sleep` reported and killed |
| leaves `sleep` with stdin, stdout and stderr closed | **pass, exit 0** | **exit 64**, the leftover `sleep` reported and killed |

## Install

```sh
cargo install --path .       # or: cargo build --release, then copy target/release/subreap
```

Needs Rust 1.96 or newer (the repository pins 1.99.1 in `rust-toolchain.toml`).
No crates are downloaded: there are none.

**Prebuilt binaries** for Linux (x86-64, arm64) ship with each tagged release.
Run `cargo binstall subreap`, or download the archive and `SHA256SUMS` from the
release page and check it with `sha256sum -c SHA256SUMS --ignore-missing`.

## GitHub Action

A composite action lives at [`action.yml`](action.yml). On tagged releases (`v*`),
it downloads and `SHA256SUMS`-verifies the prebuilt release tarball for the
runner's architecture, falling back cleanly to an offline zero-dependency build
from `$GITHUB_ACTION_PATH`. It also emits `::error` workflow annotations on
leaks, timeouts, or failures:

```yaml
- uses: thulite-ai/subreap@v0.3.0
  with:
    command: cargo nextest run
    kill-orphans: 'true'
    timeout-ms: '600000'
    timeline: 'true'
    exit-mode: thulite
    html-path: subreap.html
    report-path: subreap-report.json
    evidence-path: subreap-evidence.json
```

## Use

```sh
subreap [options] -- <cmd> [args...]
subreap demo [--html <FILE>]
```

The command runs with your stdin, stdout and stderr as they are: output is
streamed straight through and nothing is buffered or reordered. `subreap`
forwards SIGINT and SIGTERM to the command, unless they were ignored when it
started, and waits for exactly its pid.
On an interactive TTY (unless `NO_COLOR` is set), status labels receive subtle
ANSI color; piped stderr stays plain text. When leaks survive without
`--kill-orphans`, `subreap` prints an actionable hint
(`hint: rerun with --kill-orphans, or: kill <pid> ...`).

When the command exits, `subreap`:

1. lists every process still below it: **live** ones, and **zombies** (exited
   processes whose exit status nobody collected). A process whose main thread
   has ended is live while any of its other threads runs. A process that ends
   while the list is being read may have started another one, so subreap reads
   the list again;
2. inspects each live survivor *before* signalling/killing:
   - extracts allowlisted test-runner attribution (`NEXTEST_TEST_NAME`,
     `PYTEST_CURRENT_TEST`, `GO_TEST_NAME`, `CARGO_TEST_NAME`,
     `JEST_CURRENT_TEST`) from a bounded read of `/proc/<pid>/environ` and discards
     other keys;
   - inspects safe aggregate resource forensics (distinguishing `closed stdio`
     from `stdio -> /dev/null` without inflating FD counts, `VmRSS`, listening
     TCP/UDP sockets, `flock`/POSIX/OFD locks, GPU devices `/dev/nvidia*` and
     `/dev/dri/render*`, deleted open files, and regular file count) while
     subtracting descriptors (`>= 3`) already open in the supervisor at startup
     (unless `--include-inherited-fds` is set) and keeping raw filesystem paths
     redacted unless `--show-resources` is passed;
   - re-samples `comm` right before cleanup/reporting so pre-exec races (such
     as `setsid sleep`) resolve to the final executable name;
3. collects the zombies it adopted (`waitpid(-1, WNOHANG)`), both during the
   run and at exit, so they never pile up;
4. with `--kill-orphans`, sends SIGTERM+SIGCONT, waits `--kill-wait-ms`, then
   sends SIGKILL (and uses `cgroup.kill` when `--cgroup` is active) and reaps
   them;
5. prints a safe, control-character-escaped human summary (plus optional
   `--timeline`, `--json`, `--report <FILE>`, `--html <FILE>` and `--evidence <FILE>`).

```sh
subreap -- cargo test                                       # fail if anything outlives it
subreap --grace-ms 200 -- ./run-tests.sh                    # let slow shutdowns finish first
subreap --kill-orphans --report report.json -- pytest -q    # clean up + clean v2 JSON file
subreap --kill-orphans --evidence ev.json -- cargo test     # emit thulite-evidence-v1 envelope
subreap --pipe-delay-ms 300 --timeout-ms 5000 -- ./test     # expose pipe deadlocks with autopsy
subreap --cgroup require --kill-orphans -- ./suite.sh       # fail-closed cgroup v2 containment
```

### One test, via a cargo-nextest wrapper

Even when wrapping a whole suite (`subreap --kill-orphans -- cargo nextest run`),
`subreap` reads `NEXTEST_TEST_NAME` directly from live survivors' `/proc/<pid>/environ`.
For per-test isolation (including zombie attribution), you can also use
[nextest wrapper scripts](https://nexte.st/docs/configuration/wrapper-scripts/):

```toml
# .config/nextest.toml
experimental = ["wrapper-scripts"]

[scripts.wrapper.subreap]
command = ["subreap", "--kill-orphans", "--quiet", "--"]

[[profile.ci.scripts]]
filter = 'binary_id(my_crate) and test(=leaks_a_helper)'
run-wrapper = "subreap"
```

### Options

| Option | Meaning |
|---|---|
| `--grace-ms <N>` | After the command exits, wait up to N ms for leftover processes to end by themselves. Ones that end in time aren't leaks (`settled`). Default 0. |
| `--kill-orphans` | SIGTERM (with SIGCONT, for stopped ones), wait `--kill-wait-ms`, SIGKILL (plus `cgroup.kill` if active), collect. The exit code still reports the leak. |
| `--ignore-zombies` | Don't count zombies as leaks. They are still collected and counted in `reaped` and `ignored_zombies`. Live leftovers still fail the run. |
| `--kill-wait-ms <N>` | Time between SIGTERM and SIGKILL, for `--kill-orphans` and `--timeout-ms`. Default 1000. |
| `--timeout-ms <N>` | Wall-clock limit. On expiry runs deadlock autopsy, attempts bounded tree cleanup, reports observed `survivors`, and exits 65. |
| `--tiny-pipe` | Give the command pipes for stdout and stderr shrunk to one page (`F_SETPIPE_SZ`, 4096 bytes on most machines), drained concurrently. |
| `--pipe-delay-ms <N>` | Implies `--tiny-pipe`. Delay reading stdout/stderr for the first N ms (or until exit) so commands writing more than a page stall and deadlocks surface. |
| `--resources` | Inspect safe held-resource summaries on live survivors (`closed stdio` / `stdio -> /dev/null`, `RSS`, listening ports, locks, GPU devices, deleted files; subtracts supervisor-inherited FDs `>= 3`). On by default. |
| `--no-resources` | Disable held-resource inspection, including raw paths. |
| `--show-resources` | Enable resource inspection and include raw file, lock and GPU device paths in all reports. Off by default. |
| `--include-inherited-fds` | Do not subtract descriptors (`>= 3`) already open in `subreap` at startup when auditing live survivors. Off by default. |
| `--deadlock-autopsy` | Snapshot `/proc/<pid>/syscall`, `wchan`, `stat`, pipe descriptors, and file locks right before timeout cleanup. Automatic on `--timeout-ms`. |
| `--timeline` | Print monotonic `+  14 ms  ...` supervisor-observed lifecycle transitions (explicitly observed transitions, not exhaustive fork tracing). |
| `--cgroup <MODE>` | Delegated cgroup v2 containment: `off` (default), `auto`, or `require`. Moves the child into an ephemeral sub-cgroup before `exec`, reads `memory.peak`, `pids.peak`, and `cgroup.events` (`populated`), and uses `cgroup.kill` on hard cleanup. `require` exits 2 if delegation is unavailable (never silently degrades). |
| `--cgroup-root <DIR>` | Use this writable delegated directory under `/sys/fs/cgroup`. Implies `require` unless `auto` is specified. Conflicts with `off`. |
| `--exit-mode <MODE>` | Exit-code convention: `compat` (default: `0`/`64`/`65`/command code) or `thulite` (`0` clean, `1` leak/timeout/command failure, `2` setup error). |
| `--html <FILE>` | Write a single offline interactive HTML process tree, wait graph on timeout, and timeline. |
| `--json` | Also print the backward-compatible report as one JSON line, last on stderr. |
| `--report <FILE>` | Write clean versioned JSON (`schema_version: 2`) to `FILE`, independent of the wrapped command's stderr. Fails closed (exit 2) if unwritable. |
| `--evidence <FILE>` | Write a `thulite-evidence-v1` JSON envelope (`outcome`, `complete`, `claims`, explicit machine-readable `non_claims`, and structured `details`) to `FILE`. |
| `--show-args` | Include each leftover's command-line arguments (`cmdline`) in reports. Off by default. |
| `--quiet` | Print nothing on stderr for a clean pass (requested files are still written). |

### Cgroup delegation

Automatic discovery uses only the current delegated cgroup. It never
climbs to a parent or creates a directory directly in a systemd `*.slice`.
When no leaf is writable, `--cgroup auto` reports the fallback to
subreaper-only supervision. `--cgroup require` exits 2 before launch.
You can supply `--cgroup-root <DIR>` or request delegation for this run.

```sh
systemd-run --user --scope -p Delegate=yes subreap --cgroup require --kill-orphans -- ./suite.sh
```

Peak metrics may be unavailable when the leaf has no enabled controllers.
If a directory remains after cleanup, for example because an orphan is
still running without `--kill-orphans`, the human and HTML reports show
`leftover_cgroup_path`. JSON stores it in `cgroup.leftover_cgroup_path`
and evidence in `details.leftover_cgroup_path`. After the group is empty,
remove the reported directory with `rmdir`.

### Exit codes

With `--exit-mode compat` (default):

| Code | Meaning |
|---|---|
| `0` | The command exited 0 and left no live or zombie descendant (no live one, with `--ignore-zombies`). |
| command's own code | The command failed. Leaks are still reported. If a signal ended it, `128 + signal`. |
| `64` | The command exited 0, but left a live or zombie descendant (a live one, with `--ignore-zombies`). |
| `65` | `--timeout-ms` expired. Deadlock autopsy and bounded tree cleanup ran; check `survivors` in the report to see whether any unkillable or restricted processes remained. |
| `2` | Bad command line, command could not start, `--cgroup require` without delegation, unwritable output path, or setup failure (`/proc` or subreaper unavailable, or a child from before the start). |

With `--exit-mode thulite`: `0` = clean pass, `1` = leak, timeout, or command
failure, `2` = subreap usage or setup error.

In `compat` mode, the command's own exit code wins, so a command that itself
exits 2, 64, or 65 looks like subreap's. Use `--exit-mode thulite`,
`--report <FILE>`, or `--json` (`command_exit`, `timed_out`) to distinguish
them unambiguously.

### JSON reports & `thulite-evidence-v1`

- `--json` writes one backward-compatible JSON line at the end of stderr
  (starting with `{"command_exit":` and ending with `"leaks":[...]}`), now
  enriched with `attributed_test`, `metadata_complete`, `resources`, optional `cgroup`, and optional
  `deadlock_autopsy`:

```json
{"command_exit":0,"command_signal":null,"timed_out":false,
 "leaked_live":1,"leaked_zombies":0,"ignored_zombies":0,"reaped":1,"killed":1,"survivors":0,
 "settled":0,"elapsed_ms":74,"pipe_capacity":null,"exit_code":64,
 "leaks":[{"pid":3362025,"ppid":3361917,"state":"live","comm":"worker",
           "attributed_test":"net::leaks_helper","metadata_complete":true,
           "resources":{"stdio_closed":true,"stdio_dev_null":false,"rss_kib":9400,
                        "listening_ports":["127.0.0.1:57937"],
                        "open_fds":2,"inherited_fds":0,"open_sockets":1,"open_locks":1,"flock_locks":1,
                        "deleted_files":0,"gpu_devices":0,"regular_files":1,
                        "inspection_complete":true},
           "terminated":true,"wait_status":"signaled 15"}]}
```

- `--report <FILE>` writes clean versioned JSON (`"schema_version": 2`) with
  `timeline`, `timeout_ms`, `cgroup`, `deadlock_autopsy`, and `leaks`, cleanly
  separated from wrapped command stderr.
- `--evidence <FILE>` writes a single unsigned `thulite-evidence-v1`
  object. Its 11 keys are `schema`, `tool`, `tool_version`, `command`,
  `outcome`, `complete`, `exit_code`, `subjects`, `claims`, `non_claims`
  and `details`. The command is `run`. Claims and limits are string arrays.

`outcome` is `pass` for a completed clean check, `fail` for a leak or
failed command, and `unknown` for timeout, exit 2 or an inconclusive clean
check. A known failure can still carry `complete: false`. Check both
fields. Truncated or unreadable survivor metadata, partial resource
inspection, fallback from requested containment, unsuccessful directory
removal and survivors after requested cleanup all mark evidence incomplete.

`subjects` binds the original command as NUL-terminated argument bytes,
the compact JSON bytes of `details.policy`, and any written HTML and v2
report bytes using SHA-256. The command digest does not cover executable
contents or the environment. `details` contains observed counts, leaks,
cgroup status and timeout diagnostics. Serialization is deterministic for
the same observations and artifacts. Process IDs, resource values and file
digests can differ across runs. Timing and the full timeline stay in the
companion reports.

## What it does not do (explicit non-claims)

- **Test attribution is advisory only.** `attributed_test` comes from the
  surviving process's own `/proc/<pid>/environ`. A process can modify,
  remove or forge its environment. Zombies have no readable environment.
  A missing test name gives no information about who started the process.
- **Process text is escaped.** Names, arguments and attributed tests use
  `\xNN` for invalid UTF-8 bytes and `\\` for literal backslashes. JSON
  adds its own string escaping. A terminal newline renders as `\n` and
  literal backslash followed by `n` renders as `\\n`.
- **Bounded cleanup cannot guarantee zero survivors.** Cleanup waits up to
  `--kill-wait-ms` after SIGTERM and a bounded settle window after SIGKILL /
  `cgroup.kill`. Unkillable (`D`-state) or permission-restricted descendants
  may still be alive when `subreap` exits; `subreap` reports the observed
  `survivors` count honestly (and sets `complete: false` in evidence) instead
  of claiming everything was killed.
- **Timeline is observed transitions, not exhaustive fork tracing.**
  `--timeline` prints monotonic timestamps of supervisor-observed events
  (start, exit, audit, signals, reaps, cgroup actions), not an eBPF/ptrace
  stream of every short-lived fork/exec.
- **Linux only.** Requires `PR_SET_CHILD_SUBREAPER` (Linux 3.4+) and `/proc`
  on x86-64 or 64-bit Arm. On any other system the binary builds, says it
  cannot supervise anything, runs nothing, and exits 2.
- **File locks need Linux 4.1 or later.** Older kernels, and some sandboxes, do
  not say which open file a lock belongs to. The report then marks the
  inspection as partial.
- **It starts without children.** A shell that becomes subreap, through `exec`
  or for the last command of `sh -c`, hands over its background jobs. Subreap
  could not tell what they leave from what the command leaves, so it names one,
  runs nothing, and exits 2. Keep the shell: `subreap -- <cmd>; exit $?`.
- **`/proc` has to show the same PID namespace.** In a container made without a
  `/proc` of its own, subreap says so, runs nothing, and exits 2. If a mount
  option such as `hidepid` hides a process the command left, it exits 2 at the
  end, since it cannot say what is there.
- **Zombies count unless `--ignore-zombies` is set.** Adopted zombies are
  reaped mid-run and at exit, and counted as leaks by default because their
  starter did not wait for them.
- **Process-table scope without cgroup containment.** Without a delegated
  cgroup v2 subtree (`--cgroup require`), a process in another PID namespace or
  adopted by a nested subreaper is outside `/proc` ancestry scope.
- **It is not a sandbox.** It does not drop privileges or restrict filesystem
  or network access. See [`SECURITY.md`](SECURITY.md).

## Layout

```
src/main.rs        entry point, human/JSON/report/evidence output
src/cli.rs         command-line parser and help text
src/supervise.rs   run, wait, audit, deadlock autopsy, kill, drain, timeline
src/procfs.rs      /proc process table, allowlisted env attribution, resources, deadlock graph
src/cgroup.rs      optional delegated cgroup v2 subtree, peaks, cgroup.kill
src/report.rs      escaped human summary, v1 stderr JSON and v2 report JSON
src/html.rs        interactive offline process tree and wait graph (Thulite Vein theme)
src/html_fonts.rs  embedded Latin variable WOFF2 Space Grotesk and JetBrains Mono (SIL OFL 1.1)
src/evidence.rs    thulite-evidence-v1 receipt and subjects
src/sha256.rs      SHA-256 digests for evidence subjects
src/json.rs        JSON string/array serialization with control & bidi escaping
src/sys.rs         the only file with unsafe code (prctl, waitpid, kill, fcntl, sigaction, pidfd, statx, setsid, flock, close, pre_exec write)
examples/          runnable pipe_deadlock.py and flock_contention.sh deadlock demos
action.yml         SHA256SUMS-verified prebuilt / offline-fallback composite GitHub Action
tests/live.rs      real commands on a real Linux kernel
tests/lints.rs     proves unsafe lives only in src/sys.rs, and zero dependencies/targets/build scripts
```

## Checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline
RUSTDOCFLAGS="-D warnings" cargo doc --locked --offline --no-deps
sh scripts/check-zero-deps.sh
sh scripts/leak-scan.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Licence

MIT OR Apache-2.0, at your option. Copyright 2026 Thulite Technologies.
