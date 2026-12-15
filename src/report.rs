//! What a run found, and how it is told to the person and to a script.

use crate::json;
use std::fmt::Write as _;

/// Exit code: the command succeeded but left a live or zombie descendant.
pub(crate) const EXIT_LEAK: u8 = 64;
/// Exit code: `--timeout-ms` ran out.
pub(crate) const EXIT_TIMEOUT: u8 = 65;
/// Exit code: bad command line or a setup step failed.
pub(crate) const EXIT_SETUP: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Live,
    Zombie,
}

impl State {
    fn word(self) -> &'static str {
        match self {
            State::Live => "live",
            State::Zombie => "zombie",
        }
    }
}

/// One descendant that outlived the command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Leak {
    pub(crate) pid: u32,
    /// The process's start time (`/proc/<pid>/stat` field 22): with the pid,
    /// the process itself even if the number is reused later.
    pub(crate) starttime: u64,
    /// The parent when it was seen: subreap's own pid for an adopted orphan.
    pub(crate) ppid: u32,
    pub(crate) state: State,
    pub(crate) comm: String,
    pub(crate) cmdline: String,
    /// subreap sent it a signal because of `--kill-orphans`.
    pub(crate) terminated: bool,
    /// How it ended, once subreap had collected it ("exited 0", "signaled 9").
    pub(crate) wait_status: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Report {
    pub(crate) command_exit: Option<i32>,
    pub(crate) command_signal: Option<i32>,
    pub(crate) timed_out: bool,
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) reaped: usize,
    pub(crate) killed: usize,
    /// Live descendants still running when subreap exits.
    pub(crate) survivors: usize,
    /// Zombies that `--ignore-zombies` left out of `leaks` (still reaped).
    pub(crate) ignored_zombies: usize,
    /// Descendants that were alive at command exit but ended within the grace.
    pub(crate) settled: usize,
    pub(crate) elapsed_ms: u64,
    pub(crate) pipe_capacity: Option<usize>,
    pub(crate) leaks: Vec<Leak>,
}

impl Report {
    pub(crate) fn leaked_live(&self) -> usize {
        self.leaks.iter().filter(|l| l.state == State::Live).count()
    }

    pub(crate) fn leaked_zombies(&self) -> usize {
        self.leaks
            .iter()
            .filter(|l| l.state == State::Zombie)
            .count()
    }

    /// The process exit code: a timeout is 65; a failed command keeps its own
    /// code (128 plus the signal if a signal ended it); a command that
    /// succeeded but left something behind is 64; otherwise 0.
    pub(crate) fn exit_code(&self) -> u8 {
        if self.timed_out {
            return EXIT_TIMEOUT;
        }
        if let Some(sig) = self.command_signal {
            return u8::try_from(sig.saturating_add(128)).unwrap_or(255);
        }
        match self.command_exit {
            Some(0) if self.leaks.is_empty() => 0,
            Some(0) => EXIT_LEAK,
            Some(code) => u8::try_from(code).unwrap_or(1),
            None => 1,
        }
    }

    /// The one-object JSON report, on a single line.
    ///
    /// `show_args` adds each leftover's command line. Without it the object
    /// has pid, parent, state, `comm` and how the process ended, and nothing
    /// from its argument vector.
    pub(crate) fn json(&self, show_args: bool) -> String {
        let mut o = String::from("{");
        write!(o, "\"command_exit\":{},", opt(self.command_exit)).ok();
        write!(o, "\"command_signal\":{},", opt(self.command_signal)).ok();
        write!(o, "\"timed_out\":{},", self.timed_out).ok();
        write!(o, "\"leaked_live\":{},", self.leaked_live()).ok();
        write!(o, "\"leaked_zombies\":{},", self.leaked_zombies()).ok();
        write!(o, "\"ignored_zombies\":{},", self.ignored_zombies).ok();
        write!(o, "\"reaped\":{},", self.reaped).ok();
        write!(o, "\"killed\":{},", self.killed).ok();
        write!(o, "\"survivors\":{},", self.survivors).ok();
        write!(o, "\"settled\":{},", self.settled).ok();
        write!(o, "\"elapsed_ms\":{},", self.elapsed_ms).ok();
        write!(o, "\"pipe_capacity\":{},", opt(self.pipe_capacity)).ok();
        write!(o, "\"exit_code\":{},", self.exit_code()).ok();
        o.push_str("\"leaks\":[");
        for (i, l) in self.leaks.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            write!(
                o,
                "{{\"pid\":{},\"ppid\":{},\"state\":\"{}\",\"comm\":",
                l.pid,
                l.ppid,
                l.state.word()
            )
            .ok();
            json::push_string(&mut o, &l.comm);
            if show_args {
                o.push_str(",\"cmdline\":");
                json::push_string(&mut o, &l.cmdline);
            }
            write!(o, ",\"terminated\":{},\"wait_status\":", l.terminated).ok();
            match &l.wait_status {
                Some(s) => json::push_string(&mut o, s),
                None => o.push_str("null"),
            }
            o.push('}');
        }
        o.push_str("]}");
        o
    }

    /// The summary for a person, one line per fact, each starting `subreap:`.
    ///
    /// `show_args` prints the command line after `comm`. The default line is
    /// state, pid, parent, `comm` and outcome.
    pub(crate) fn human(&self, show_args: bool) -> String {
        let mut o = String::new();
        if self.timed_out {
            let limit = self
                .timeout_ms
                .map_or_else(String::new, |ms| format!(" ({ms} ms)"));
            writeln!(
                o,
                "subreap: TIMEOUT: the command did not finish within the limit{limit}; killed {} process(es), reaped {}; {} ms",
                self.killed, self.reaped, self.elapsed_ms
            )
            .ok();
            return o;
        }
        let ended = match (self.command_exit, self.command_signal) {
            (_, Some(sig)) => format!("was killed by signal {sig}"),
            (Some(code), None) => format!("exited {code}"),
            (None, None) => String::from("ended with an unknown status"),
        };
        let ignored = if self.ignored_zombies == 0 {
            String::new()
        } else {
            format!("; ignored {} zombie(s)", self.ignored_zombies)
        };
        if self.leaks.is_empty() {
            writeln!(
                o,
                "subreap: command {ended}; no leaked processes{ignored}; {} ms",
                self.elapsed_ms
            )
            .ok();
            return o;
        }
        let verdict = if self.command_exit == Some(0) && self.command_signal.is_none() {
            "LEAK: "
        } else {
            ""
        };
        writeln!(
            o,
            "subreap: {verdict}command {ended} and left {} live and {} zombie descendant(s); reaped {}, killed {}, {} still running{ignored}; {} ms",
            self.leaked_live(),
            self.leaked_zombies(),
            self.reaped,
            self.killed,
            self.survivors,
            self.elapsed_ms
        )
        .ok();
        for l in &self.leaks {
            let mut fate = String::new();
            if let Some(s) = &l.wait_status {
                write!(fate, " [reaped: {s}]").ok();
            } else if l.terminated {
                fate.push_str(" [signalled]");
            }
            let args = if show_args {
                let words = if l.cmdline.is_empty() {
                    format!("[{}]", l.comm)
                } else {
                    l.cmdline.clone()
                };
                format!(" cmdline {words}")
            } else {
                String::new()
            };
            writeln!(
                o,
                "subreap:   {} pid {} ppid {} comm {}{args}{fate}",
                l.state.word(),
                l.pid,
                l.ppid,
                l.comm
            )
            .ok();
        }
        o
    }
}

fn opt<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| String::from("null"), |v| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leak(state: State) -> Leak {
        Leak {
            pid: 7,
            starttime: 100,
            ppid: 3,
            state,
            comm: "sleep".into(),
            cmdline: "sleep \"30\"".into(),
            terminated: false,
            wait_status: None,
        }
    }

    #[test]
    fn exit_codes_follow_the_documented_table() {
        let mut r = Report {
            command_exit: Some(0),
            ..Report::default()
        };
        assert_eq!(r.exit_code(), 0);
        r.leaks.push(leak(State::Live));
        assert_eq!(r.exit_code(), EXIT_LEAK);
        r.command_exit = Some(7);
        assert_eq!(r.exit_code(), 7);
        r.command_exit = None;
        r.command_signal = Some(15);
        assert_eq!(r.exit_code(), 143);
        r.timed_out = true;
        assert_eq!(r.exit_code(), EXIT_TIMEOUT);
    }

    #[test]
    fn json_is_one_line_and_escapes_the_command_line() {
        let r = Report {
            command_exit: Some(0),
            leaks: vec![leak(State::Live), leak(State::Zombie)],
            ..Report::default()
        };
        let j = r.json(true);
        assert!(!j.contains('\n'));
        assert!(j.contains("\"leaked_live\":1,\"leaked_zombies\":1"));
        assert!(j.contains("\"cmdline\":\"sleep \\\"30\\\"\""));
        assert!(j.contains("\"command_signal\":null"));
        assert!(j.starts_with('{') && j.ends_with("]}"));
        let hidden = r.json(false);
        assert!(!hidden.contains("cmdline"));
        assert!(!hidden.contains("30"));
        assert!(hidden.contains("\"comm\":\"sleep\""));
        assert!(hidden.contains("\"pid\":7"));
    }

    #[test]
    fn ignored_zombies_are_counted_not_listed() {
        let r = Report {
            command_exit: Some(0),
            ignored_zombies: 2,
            ..Report::default()
        };
        assert_eq!(r.exit_code(), 0);
        assert!(r.json(false).contains("\"ignored_zombies\":2,"));
        assert!(
            r.human(false)
                .contains("no leaked processes; ignored 2 zombie(s);")
        );
        let with_live = Report {
            command_exit: Some(0),
            ignored_zombies: 1,
            leaks: vec![leak(State::Live)],
            ..Report::default()
        };
        assert_eq!(with_live.exit_code(), EXIT_LEAK);
        assert!(
            with_live
                .human(false)
                .contains("still running; ignored 1 zombie(s);")
        );
    }

    #[test]
    fn human_summary_names_every_leak() {
        let r = Report {
            command_exit: Some(0),
            leaks: vec![leak(State::Live)],
            ..Report::default()
        };
        let h = r.human(false);
        assert!(h.contains("LEAK: command exited 0 and left 1 live and 0 zombie"));
        assert!(h.contains("live pid 7 ppid 3 comm sleep"));
        assert!(!h.contains("cmdline"));
        assert!(!h.contains("30"));
        let shown = r.human(true);
        assert!(shown.contains("cmdline sleep \"30\""));
    }
}
