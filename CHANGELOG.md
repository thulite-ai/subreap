# Changelog

## 0.3.0 · 2026-12-22

A helper that turns itself into a daemon while subreap reads the process table is no longer missed. `/proc` is read one process at a time, so the new process could be absent from the list while its starter had already ended. With `--grace-ms` that could pass a run and leave the daemon running, and `--kill-orphans` could leave it running too. Subreap now reads the table again whenever one of its own children ended during the read and nobody else is seen.

A process whose main thread has ended while its other threads run is now live. The kernel shows such a process as a zombie. Subreap reported it as one, could pass it under `--grace-ms` or `--ignore-zombies`, and left it running after a timeout or with `--kill-orphans`. It is now reported with its test and resources, and cleaned up like any other.

Background jobs of a shell that becomes subreap are left alone. A shell hands them over with `exec subreap`, or when subreap is the last command of `sh -c`. Subreap counted them as leaks of the command, and `--kill-orphans` ended them. It now names such a process, runs nothing and exits 2.

A signal that is ignored when subreap starts stays ignored, for the command too. A shell ignores Ctrl-C for a job in the background, and subreap turned it on again, so the command ended where it would have gone on.

`--kill-orphans` and the timeout work in a container whose profile refuses process handles (`pidfd_open`). Every signal used to be dropped there, and the leftovers kept running.

A `/proc` that shows another PID namespace is refused with exit 2 before the command starts. Subreap used to look its own number up in the wrong table and list strangers as leaks. A leftover process that `/proc` hides, as `hidepid` does, now ends the run with exit 2 too, not with a clean report.

A hung file system no longer hangs subreap. When a leftover process had a file open on a network or user-space file system whose server had stopped answering, subreap waited for that server before it cleaned anything up. It now takes what the kernel knows already and goes on.

File locks are read from the files a process has open, so each lock is reported with the processes that hold it. A process that merely had the locked file open used to count as a holder, and commands waiting for one lock blamed each other. A lock that a leftover process took by opening the file itself is reported too when subreap has the same file open from its caller. On btrfs, on layered file systems and in containers, a lock whose taker had ended was missed. Waits in `fcntl` are recognised on current kernels, and only a lock of the same kind on the same bytes counts as being in the way.

`lock_wait_cycle` names a lock whose holder waits for the process that wants it, for example a command under `flock` that runs `flock` on the same file again.

A full or closed stderr no longer crashes subreap with exit 101 after the command finished. The exit code follows the verdict again, and `--report` and `--evidence` are still written. Before, an older receipt stayed in place.

Help or version text that cannot be written to standard output is an error with exit code 2. It used to end with exit code 0.

`--report`, `--html` and `--evidence` never replace a file that the command names or gets open, or each other. `subreap --report job.sh -- sh job.sh` used to write its report over the script, and `subreap --report data -- wc < data` over the input. Two links that lead to one file count as one, even before that file is there. Such a line is refused with exit 2 before the command starts, as is an output option without its path. A path that starts with a dash is written `--report=-x` or `--report ./-x`.

A command line that is refused, for example for a misspelled option, turns an older receipt at its `--evidence` path into `unknown`. It used to stay there and say `pass`.

A process name such as `##[add-mask]a` cannot act as a command in the log of a CI runner. GitHub Actions and Azure Pipelines obey this form anywhere in a line, and only `::error::` was covered.

Errors before the start of the command, such as a misspelled option or a program that does not exist, print the name with escapes for control characters and characters that hide or reorder text, as reports do.

The HTML report keeps its process and wait diagrams at a readable size on phones, where they scroll sideways. Each process shows its outcome beside its name, and the wait diagram fits a window 1,000 pixels wide. Signs such as `->` and `!=` appear as typed. The header and panels are solid, so nothing behind them is blurred.

The summary line and the timeline count in plain words, such as `killed 2 processes` and `0 survivors`. A script that matches the older `survivor(s)` text needs the new words, or the JSON report, whose fields are unchanged.

The GitHub Action no longer calls exit 64 a leak or exit 65 a timeout when the command may have ended with that code itself. Its message names both and points to the log.

The GitHub Action downloads the release of its tag also where GitHub does not tell it the tag, which can happen in an action made of steps. It used to build subreap from source there, which takes longer.

## 0.2.1 · 2026-12-19

Open the resource timeline to follow a holder and waiter into cleanup. Signal and reap times describe processes. The report cannot tell exactly when a resource was released.
