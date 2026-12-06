//! Reads the process table from `/proc`: who is alive, who is a zombie, whose
//! descendant each process is, and when each one started.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};

/// How much of `/proc/<pid>/cmdline` is read and kept.
const CMDLINE_MAX: usize = 512;
/// How many parents `is_below` follows before it gives up (a real chain is
/// far shorter; the bound only stops a pathological table from looping).
const ANCESTRY_MAX: usize = 4096;
/// Whitespace-separated fields of `/proc/<pid>/stat` between `ppid` (field 4)
/// and `starttime` (field 22), exclusive.
const FIELDS_BETWEEN_PPID_AND_START: usize = 17;

/// One line of the process table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proc {
    pub(crate) pid: u32,
    pub(crate) ppid: u32,
    /// The kernel's one-letter state; `Z` is a zombie.
    pub(crate) state: char,
    /// The executable name, as the kernel truncates it (15 bytes).
    pub(crate) comm: String,
    /// When the process started, in clock ticks since boot (`starttime`,
    /// field 22). A pid that is reused starts later, so `(pid, starttime)`
    /// names one process for the life of the machine.
    pub(crate) starttime: u64,
}

impl Proc {
    /// The pair that names this process even if its pid is reused later.
    pub(crate) fn ident(&self) -> (u32, u64) {
        (self.pid, self.starttime)
    }

    pub(crate) fn is_zombie(&self) -> bool {
        self.state == 'Z' || self.state == 'X'
    }
}

/// Parses `/proc/<pid>/stat`: `pid (comm) S ppid ... starttime ...`. The name
/// may hold spaces and parentheses, so the split is at the last `)`; no field
/// after it can hold one.
pub(crate) fn parse_stat(text: &str) -> Option<Proc> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close <= open {
        return None;
    }
    let id = text.get(..open)?.trim().parse().ok()?;
    let comm = text.get(open.saturating_add(1)..close)?.to_owned();
    let mut rest = text.get(close.saturating_add(1)..)?.split_whitespace();
    let state = rest.next()?.chars().next()?;
    let parent = rest.next()?.parse().ok()?;
    let start = rest.nth(FIELDS_BETWEEN_PPID_AND_START)?.parse().ok()?;
    Some(Proc {
        pid: id,
        ppid: parent,
        state,
        comm,
        starttime: start,
    })
}

/// Reads one process again, now. `None` if it has gone or cannot be read.
pub(crate) fn read_proc(pid: u32) -> Option<Proc> {
    let text = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let found = parse_stat(&String::from_utf8_lossy(&text))?;
    (found.pid == pid).then_some(found)
}

/// True if `root` is a (grand)parent of `start`, read from `/proc` right now:
/// each parent is looked up again, so a table that changed since the
/// snapshot is judged as it is, not as it was.
pub(crate) fn is_below(start: &Proc, root: u32) -> bool {
    let mut parent = start.ppid;
    for _ in 0..ANCESTRY_MAX {
        if parent == root {
            return true;
        }
        if parent <= 1 {
            return false;
        }
        match read_proc(parent) {
            Some(up) => parent = up.ppid,
            None => return false,
        }
    }
    false
}

/// Every process the caller can see. A process that exits while the table is
/// being read is simply missing from it.
pub(crate) fn snapshot() -> io::Result<Vec<Proc>> {
    let mut all = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(text) = fs::read(entry.path().join("stat")) else {
            continue;
        };
        if let Some(proc_entry) = parse_stat(&String::from_utf8_lossy(&text)) {
            all.push(proc_entry);
        }
    }
    Ok(all)
}

/// Every process below `root`, at any depth, in no particular order.
pub(crate) fn descendants(all: &[Proc], root: u32) -> Vec<Proc> {
    let mut children: BTreeMap<u32, Vec<&Proc>> = BTreeMap::new();
    for p in all {
        children.entry(p.ppid).or_default().push(p);
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::from([root]);
    let mut queue = vec![root];
    while let Some(parent) = queue.pop() {
        for child in children.get(&parent).map(Vec::as_slice).unwrap_or_default() {
            if seen.insert(child.pid) {
                queue.push(child.pid);
                out.push((*child).clone());
            }
        }
    }
    out
}

/// The command line of `pid`, words joined by spaces; empty for a zombie or a
/// process that is already gone.
pub(crate) fn cmdline(pid: u32) -> String {
    let Ok(file) = fs::File::open(format!("/proc/{pid}/cmdline")) else {
        return String::new();
    };
    let mut raw = Vec::new();
    if file.take(CMDLINE_MAX as u64).read_to_end(&mut raw).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&raw).replace('\0', " ");
    text.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `/proc/<pid>/stat` line as the kernel writes it: 52 fields, of which
    /// the ones read here are the pid, `comm`, state, ppid and `starttime`.
    fn stat_line(id: u32, comm: &str, state: char, parent: u32, born: &str) -> String {
        format!(
            "{id} ({comm}) {state} {parent} 1 1 0 -1 4194560 10 0 0 0 1 2 0 0 20 0 1 0 {born} \
             1000 50 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0 0 0 0 0 0 0 0 0"
        )
    }

    #[test]
    fn parses_names_with_spaces_and_parentheses() {
        let p = parse_stat(&stat_line(4242, "a (b) c", 'S', 17, "9001")).unwrap();
        assert_eq!(
            (p.pid, p.ppid, p.state, p.comm.as_str(), p.starttime),
            (4242, 17, 'S', "a (b) c", 9001)
        );
        assert!(parse_stat("garbage").is_none());
        assert!(parse_stat("1 (x)").is_none());
    }

    #[test]
    fn starttime_is_field_22_whatever_the_name_holds() {
        // A name that imitates the fields after it, with spaces, nested
        // parentheses and a fake ") S 99 (" in the middle: the last `)` is
        // the kernel's, so the real fields are still found.
        for comm in [
            "plain",
            "two words",
            "a)b",
            "(((",
            ")))",
            "x) S 99 (y",
            "evil) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 7 (",
            "tab\tname",
            "new\nline",
            "",
        ] {
            let p = parse_stat(&stat_line(77, comm, 'R', 5, "123456789")).unwrap();
            assert_eq!(
                (p.pid, p.ppid, p.state, p.comm.as_str(), p.starttime),
                (77, 5, 'R', comm, 123_456_789),
                "comm {comm:?}"
            );
        }
        let big = parse_stat(&stat_line(1, "x", 'S', 0, "18446744073709551615")).unwrap();
        assert_eq!(big.starttime, u64::MAX);
    }

    #[test]
    fn a_stat_line_without_a_usable_starttime_is_refused() {
        // Cut off before field 22, or a field 22 that is not a number.
        assert!(parse_stat("4242 (x) S 17 1 1 0 -1 4194560 10 0 0 0 1 2 0 0 20 0 1 0").is_none());
        assert!(parse_stat(&stat_line(4242, "x", 'S', 17, "soon")).is_none());
        assert!(parse_stat(&stat_line(4242, "x", 'S', 17, "-5")).is_none());
        assert!(parse_stat(&stat_line(4242, "x", 'S', 17, "1.5")).is_none());
    }

    #[test]
    fn zombie_states_are_zombies() {
        let z = parse_stat(&stat_line(9, "sh", 'Z', 1, "4")).unwrap();
        assert!(z.is_zombie());
        assert!(
            !parse_stat(&stat_line(9, "sh", 'S', 1, "4"))
                .unwrap()
                .is_zombie()
        );
    }

    fn p(id: u32, parent: u32) -> Proc {
        Proc {
            pid: id,
            ppid: parent,
            state: 'S',
            comm: String::new(),
            starttime: u64::from(id),
        }
    }

    #[test]
    fn descendants_walk_the_tree_and_skip_the_rest() {
        let all = [
            p(10, 1),
            p(11, 10),
            p(12, 11),
            p(13, 10),
            p(20, 1),
            p(21, 20),
        ];
        let mut got: Vec<u32> = descendants(&all, 10).iter().map(|d| d.pid).collect();
        got.sort_unstable();
        assert_eq!(got, [11, 12, 13]);
    }

    #[test]
    fn own_table_lists_this_process() {
        let me = std::process::id();
        assert!(snapshot().unwrap().iter().any(|q| q.pid == me));
        assert_ne!(cmdline(me), "");
    }

    #[test]
    fn a_process_is_read_again_with_the_same_start_time() {
        let me = std::process::id();
        let first = read_proc(me).unwrap();
        assert!(first.starttime > 0);
        assert_eq!(read_proc(me).unwrap().starttime, first.starttime);
        let from_table = snapshot().unwrap().into_iter().find(|q| q.pid == me);
        assert_eq!(from_table.map(|q| q.starttime), Some(first.starttime));
        assert!(read_proc(u32::MAX).is_none());
    }

    #[test]
    fn ancestry_is_read_from_proc_and_follows_grandparents() {
        use std::process::{Command, Stdio};
        let me = std::process::id();
        // sh (our child) starts sleep (our grandchild) and waits for it.
        let mut shell = Command::new("sh")
            .args(["-c", "sleep 30 & echo $! ; wait"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        io::BufRead::read_line(
            &mut io::BufReader::new(shell.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        let grandchild: u32 = line.trim().parse().unwrap();
        let shell_proc = read_proc(shell.id()).unwrap();
        let sleep_proc = read_proc(grandchild).unwrap();
        assert!(is_below(&shell_proc, me));
        assert!(is_below(&sleep_proc, me), "a grandchild is below us");
        assert!(is_below(&sleep_proc, shell.id()));
        assert!(
            !is_below(&shell_proc, grandchild),
            "a parent is not below its child"
        );
        assert!(!is_below(&sleep_proc, u32::MAX));
        assert!(!is_below(&read_proc(me).unwrap(), me), "not below itself");
        shell.kill().unwrap();
        Command::new("kill")
            .args(["-KILL", &grandchild.to_string()])
            .status()
            .unwrap();
        shell.wait().unwrap();
    }
}
