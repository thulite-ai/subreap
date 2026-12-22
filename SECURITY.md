# Security

## Reporting a problem

Email contact@thulite.ca with "SECURITY" in the subject. Please don't open a
public issue for something that could hurt people running subreap. Tell us
what you found, how to reproduce it, and what version or commit you used.
We'll answer within a week and keep you posted until it's fixed.

Only the latest release gets fixes.

## What subreap defends, and what it doesn't

- **subreap runs the command you give it, with your privileges.** It adds no
  sandbox. It does not drop privileges, change the environment, or restrict
  what the command can reach.
- **It signals only processes below itself.** `--kill-orphans` and
  `--timeout-ms` send SIGTERM, SIGCONT and SIGKILL to processes found as
  descendants of subreap's own pid in `/proc` or members of its temporary
  cgroup when containment is active. Hard cleanup can also signal that
  entire subtree with `cgroup.kill`. For individual signals it
  refuses to signal pid 0, pid 1 or a negative pid, so it can never
  signal a process group or every process.
- **A pid can be reused, and subreap checks for it.** Between reading `/proc`
  and sending a signal, a descendant could exit and the kernel could hand its
  pid to an unrelated process of yours. For each process it is about to
  signal, subreap:
  1. opens a pidfd on whatever holds that pid now (`pidfd_open(2)`, Linux 5.3
     and later);
  2. only then reads `/proc/<pid>/stat` again and requires the same start time
     (field 22) as when the process was listed, and a parent chain that still
     leads to subreap's own pid or membership in the temporary cgroup.
     If the identity or scope check fails, it closes the pidfd and
     sends nothing;
  3. sends SIGTERM, SIGCONT or SIGKILL through the pidfd
     (`pidfd_send_signal(2)`). The pidfd names one process: if that process
     has exited and been collected, the call fails with `ESRCH`, even if the
     pid number now belongs to someone else.

  The check comes after the pidfd is open on purpose: a process that still
  matches at that point is the one the pidfd holds. Start times are in clock
  ticks (10 ms), so the pair is not a proof against a pid reused in the same
  tick; the pidfd is what rules that out.

  Only when `pidfd_open` fails with `ENOSYS` (Linux before 5.3) does subreap
  fall back to `kill(2)` by number. It repeats the start-time and ancestry
  check immediately before each call, which makes a mistake very unlikely but
  leaves a short window between that check and the call that it cannot close.
  Any other `pidfd_open` failure (for example a sandbox filter that refuses
  the call) means the process is not signalled at all, and it shows up as a
  survivor in the report. The command's own pid is signalled by number: it is
  subreap's direct child and is not collected until subreap has stopped
  forwarding signals, so the kernel cannot recycle the number.
- **`/proc` strings are treated as untrusted text and escaped.** Leftover
  process names (`comm`), opt-in arguments (`cmdline`), allowlisted test names
  from `/proc/<pid>/environ`, `wchan` symbols, and opt-in resource paths all
  come from whatever the command ran. Both the JSON outputs and the human
  terminal summary escape all C0/DEL/C1 control characters (`\n`, `\r`, `\t`,
  ANSI `\x1b`, 8-bit CSI `\x9b`), Unicode line/paragraph separators, and
  bidirectional override/isolate controls so a descendant cannot inject
  newlines or terminal escapes into logs. A name cannot act as a CI workflow
  command either. GitHub Actions obeys `::error::...` only at the start of a
  line, and every line starts with `subreap: `. It obeys `##[error]...`
  anywhere in a line, as Azure Pipelines does `##vso[...]`, so these are
  printed with an escape.
  Invalid UTF-8 bytes in names, arguments and attributed tests are shown
  as `\xNN`. Literal backslashes are doubled. HTML uses escaped text
  nodes, local links, native controls and a policy that blocks scripts.
- **Reports can contain sensitive data.**
  - A leftover process's arguments can hold secrets, so the default report
    does not read or print `cmdline` unless `--show-args` is passed.
  - Held resource forensics reports safe aggregate counts and listening
    socket endpoints by default; raw filesystem paths of open files, deleted
    files, locks, and GPU devices stay out of reports unless `--show-resources`
    is passed.
  - `attributed_test` is advisory only. It comes from the surviving
    process's own `/proc/<pid>/environ`. A process can modify its own
    environment, including test names. A bounded read retains values only
    for `NEXTEST_TEST_NAME`, `PYTEST_CURRENT_TEST`, `GO_TEST_NAME`,
    `CARGO_TEST_NAME` and `JEST_CURRENT_TEST`. Any such value could itself
    contain sensitive text. Zombies have no readable environment.
  - Evidence is unsigned. The command digest covers all arguments, even
    when `--show-args` is off. A digest can reveal guesses about predictable
    arguments. Review reports before sharing them.
- **Optional cgroup v2 containment fails closed on `--cgroup require`.** When
  requested, `subreap` creates an ephemeral sub-cgroup under a writable
  delegated cgroup v2 subtree and binds the forked child into it inside
  `pre_exec` using only async-signal-safe `write(2)` of `"0"` to a
  close-on-exec `cgroup.procs` descriptor before `exec`. With `--cgroup
  require`, missing delegation exits 2 without running the command and never
  silently degrades. Automatic selection stays in the current leaf and
  never uses a parent slice. Supply only a directory delegated to you
  with `--cgroup-root`. If a temporary directory cannot be removed, its
  `leftover_cgroup_path` is reported even when cleanup was not requested.
- **`--tiny-pipe` copies the command's output through subreap.** The output is
  forwarded as it is read, never interpreted. A command can still block on a
  full pipe by design: that is what the mode is for.
- **Unsafe code lives in one place**, `src/sys.rs`: a few calls into the C
  library (`prctl`, `waitpid`, `kill`, `fcntl`, `sigaction`, `write`, `pre_exec`
  for cgroup attachment, and `syscall` for the two pidfd calls), each with a
  `// SAFETY:` comment. Every other file denies `unsafe`, and a test checks
  that. subreap has no dependencies.

Out of scope: someone who can already run code as your user or as root, a
command that escapes by changing its own parentage in a way the kernel
allows only to a more privileged process (for example, a process in another
pid namespace that you cannot see in `/proc`), and the kernel itself.
