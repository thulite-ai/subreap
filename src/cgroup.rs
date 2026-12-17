//! Optional delegated Linux cgroup v2 containment (`--cgroup auto|require|off`).
//!
//! When enabled and a writable delegated cgroup v2 subtree is available,
//! `subreap` creates an ephemeral sub-cgroup, places the spawned child into it
//! before `exec` (via `sys::bind_child_to_cgroup`), reads `memory.peak`,
//! `pids.peak`, and `cgroup.events` (`populated`), and uses `cgroup.kill`
//! during hard cleanup. With `--cgroup require`, any missing delegation or
//! write permission fails closed (exit code 2).

use crate::cli::CgroupMode;
use crate::report::{CgroupReport, escape_human};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
static EPHEMERAL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Result of attempting to prepare a cgroup v2 subtree before spawning.
#[derive(Debug)]
pub(crate) enum CgroupSetup {
    /// `--cgroup off`.
    Off,
    /// Ephemeral sub-cgroup created and ready; holds the open writable
    /// `cgroup.procs` descriptor for `sys::bind_child_to_cgroup`.
    Active {
        handle: CgroupHandle,
        procs_fd: OwnedFd,
    },
    /// `--cgroup auto` could not find a writable delegated subtree.
    Unavailable(CgroupReport),
}

/// Live handle to an ephemeral cgroup v2 directory created by `subreap`.
#[derive(Debug)]
pub(crate) struct CgroupHandle {
    mode: CgroupMode,
    path: PathBuf,
    cleanup_attempted: bool,
}

impl Drop for CgroupHandle {
    fn drop(&mut self) {
        if !self.cleanup_attempted
            && let Some(path) = self.cleanup()
        {
            eprintln!("subreap: leftover_cgroup_path={}", escape_human(&path));
        }
    }
}

impl CgroupHandle {
    /// Verifies delegated cgroup v2 availability and creates an ephemeral
    /// sub-cgroup according to `mode`.
    pub(crate) fn setup(
        mode: CgroupMode,
        supervisor_pid: u32,
        explicit: Option<&Path>,
    ) -> Result<CgroupSetup, String> {
        if mode == CgroupMode::Off {
            return Ok(CgroupSetup::Off);
        }
        let root = Path::new(CGROUP_ROOT);
        if let Some(dir) = explicit {
            let canonical = match fs::canonicalize(dir) {
                Ok(path) => path,
                Err(e) => {
                    return unavailable_or_err(
                        mode,
                        format!("cannot resolve --cgroup-root {} ({e})", dir.display()),
                    );
                }
            };
            return setup_at(mode, supervisor_pid, root, &canonical);
        }
        let proc_cg = match fs::read_to_string("/proc/self/cgroup") {
            Ok(text) => text,
            Err(e) => {
                return unavailable_or_err(mode, format!("cannot read /proc/self/cgroup: {e}"));
            }
        };
        setup_with_root(mode, supervisor_pid, root, &proc_cg)
    }

    /// The filesystem path of the ephemeral cgroup.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the live PIDs currently inside this ephemeral cgroup.
    pub(crate) fn read_procs(&self) -> io::Result<Vec<u32>> {
        let text = fs::read_to_string(self.path.join("cgroup.procs"))?;
        Ok(parse_pids(&text))
    }

    /// Reads `populated` from `cgroup.events`.
    pub(crate) fn is_populated(&self) -> Option<bool> {
        let text = fs::read_to_string(self.path.join("cgroup.events")).ok()?;
        parse_cgroup_populated(&text)
    }

    /// Reads `memory.peak` (in bytes), if the memory controller is active.
    pub(crate) fn memory_peak_bytes(&self) -> Option<u64> {
        let text = fs::read_to_string(self.path.join("memory.peak")).ok()?;
        parse_u64_line(&text)
    }

    /// Reads `pids.peak`, if the pids controller is active.
    pub(crate) fn pids_peak(&self) -> Option<u64> {
        let text = fs::read_to_string(self.path.join("pids.peak")).ok()?;
        parse_u64_line(&text)
    }

    /// Atomically kills every process in the cgroup via `cgroup.kill`
    /// (Linux 5.14+). Returns `Ok(false)` when `cgroup.kill` is absent on
    /// older kernels.
    pub(crate) fn kill_all(&self) -> io::Result<bool> {
        match fs::write(self.path.join("cgroup.kill"), b"1") {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Read metrics before removal, then report the actual cleanup result.
    pub(crate) fn finish(&mut self, killed_via_cgroup: bool) -> CgroupReport {
        CgroupReport {
            mode: self.mode.as_str().to_owned(),
            active: true,
            path: Some(self.path.to_string_lossy().into_owned()),
            reason: None,
            memory_peak_bytes: self.memory_peak_bytes(),
            pids_peak: self.pids_peak(),
            populated: self.is_populated(),
            killed_via_cgroup,
            leftover_cgroup_path: self.cleanup(),
        }
    }

    /// Removes the ephemeral cgroup directory once empty (`populated 0`),
    /// retrying briefly for asynchronous kernel css teardown.
    fn cleanup(&mut self) -> Option<String> {
        self.cleanup_attempted = true;
        let deadline = Instant::now().checked_add(Duration::from_millis(100));
        loop {
            match fs::remove_dir(&self.path) {
                Ok(()) => return None,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
                Err(_) => {
                    if self.is_populated() == Some(true)
                        || deadline.is_none_or(|d| Instant::now() >= d)
                    {
                        return Some(self.path.to_string_lossy().into_owned());
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
}

fn unavailable_or_err(mode: CgroupMode, reason: String) -> Result<CgroupSetup, String> {
    unavailable_with_path(mode, reason, None)
}

fn unavailable_with_path(
    mode: CgroupMode,
    mut reason: String,
    leftover_cgroup_path: Option<String>,
) -> Result<CgroupSetup, String> {
    match mode {
        CgroupMode::Require => Err(format!(
            "--cgroup require: no writable delegated cgroup v2 leaf ({}). Use --cgroup-root <DIR> or systemd-run --user --scope -p Delegate=yes ...{}",
            escape_human(&reason),
            leftover_cgroup_path.map_or_else(String::new, |path| format!(
                " leftover_cgroup_path={}",
                escape_human(&path)
            ))
        )),
        CgroupMode::Auto => Ok(CgroupSetup::Unavailable(CgroupReport {
            mode: String::from("auto"),
            active: false,
            path: None,
            reason: Some({
                reason.push_str(". Continuing in subreaper-only mode");
                reason
            }),
            leftover_cgroup_path,
            memory_peak_bytes: None,
            pids_peak: None,
            populated: None,
            killed_via_cgroup: false,
        })),
        CgroupMode::Off => Ok(CgroupSetup::Off),
    }
}

fn setup_with_root(
    mode: CgroupMode,
    supervisor_pid: u32,
    root: &Path,
    proc_cgroup: &str,
) -> Result<CgroupSetup, String> {
    if !root.join("cgroup.controllers").exists() {
        return unavailable_or_err(
            mode,
            format!(
                "cgroup v2 unified hierarchy not found at {}",
                root.display()
            ),
        );
    }
    let Some(rel) = parse_proc_cgroup_v2(proc_cgroup) else {
        return unavailable_or_err(
            mode,
            String::from("no unified v2 (`0::`) entry in /proc/self/cgroup"),
        );
    };
    let current = join_cgroup_rel(root, rel);
    setup_at(mode, supervisor_pid, root, &current)
}

fn setup_at(
    mode: CgroupMode,
    supervisor_pid: u32,
    root: &Path,
    current: &Path,
) -> Result<CgroupSetup, String> {
    let Some(parent) = candidate_parents(root, current).next() else {
        return unavailable_or_err(
            mode,
            format!(
                "{} is not a writable delegated cgroup v2 leaf",
                current.display()
            ),
        );
    };
    let seq = EPHEMERAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = parent.join(format!("subreap-{supervisor_pid}-{seq}"));
    if let Err(e) = fs::create_dir(&path) {
        return unavailable_or_err(
            mode,
            format!("cannot create a child in {} ({e})", parent.display()),
        );
    }
    let mut handle = CgroupHandle {
        mode,
        path,
        cleanup_attempted: false,
    };
    match OpenOptions::new()
        .write(true)
        .open(handle.path.join("cgroup.procs"))
    {
        Ok(file) => Ok(CgroupSetup::Active {
            handle,
            procs_fd: file.into(),
        }),
        Err(e) => unavailable_with_path(
            mode,
            format!("cannot open child cgroup.procs ({e})"),
            handle.cleanup(),
        ),
    }
}

/// Never climb to a manager-owned ancestor, even if its controllers are
/// enabled and writable. The current leaf may have no delegated controllers.
fn candidate_parents<'a>(root: &Path, current: &'a Path) -> impl Iterator<Item = &'a Path> {
    let eligible = current != root
        && current.starts_with(root)
        && !current
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        && current
            .file_name()
            .is_some_and(|name| !name.as_encoded_bytes().ends_with(b".slice"))
        && current.join("cgroup.controllers").is_file()
        && can_write_procs(current);
    eligible.then_some(current).into_iter()
}

fn can_write_procs(dir: &Path) -> bool {
    OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.procs"))
        .is_ok()
}

fn join_cgroup_rel(root: &Path, rel: &str) -> PathBuf {
    let trimmed = rel.trim_start_matches('/');
    if trimmed.is_empty() {
        root.to_path_buf()
    } else {
        root.join(trimmed)
    }
}

/// Parses the unified cgroup v2 path from `/proc/self/cgroup` (`0::<path>`).
pub(crate) fn parse_proc_cgroup_v2(text: &str) -> Option<&str> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest);
        }
    }
    None
}

/// Parses `populated 0` / `populated 1` from `cgroup.events`.
pub(crate) fn parse_cgroup_populated(text: &str) -> Option<bool> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("populated") {
            return match rest.trim() {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            };
        }
    }
    None
}

fn parse_u64_line(text: &str) -> Option<u64> {
    text.trim().parse().ok()
}

fn parse_pids(text: &str) -> Vec<u32> {
    text.lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_cgroup_and_events() {
        assert_eq!(
            parse_proc_cgroup_v2("1:name=systemd:/foo\n0::/user.slice/my.scope\n"),
            Some("/user.slice/my.scope")
        );
        assert_eq!(parse_proc_cgroup_v2("1:cpu:/foo\n"), None);
        assert_eq!(
            parse_cgroup_populated("populated 1\nfrozen 0\n"),
            Some(true)
        );
        assert_eq!(
            parse_cgroup_populated("populated 0\nfrozen 0\n"),
            Some(false)
        );
        assert_eq!(parse_cgroup_populated("frozen 0\n"), None);
    }

    #[test]
    fn require_fails_closed_when_delegation_is_unavailable() {
        let missing = Path::new("/nonexistent/subreap-cgroup-v2-missing");
        let err = setup_with_root(CgroupMode::Require, 42, missing, "0::/my.scope").unwrap_err();
        assert!(err.contains("--cgroup require:"), "{err}");
        let auto = setup_with_root(CgroupMode::Auto, 42, missing, "0::/my.scope").unwrap();
        assert!(matches!(
            auto,
            CgroupSetup::Unavailable(CgroupReport { active: false, .. })
        ));
    }

    #[test]
    fn only_delegated_leaf_is_eligible_and_failed_removal_is_reported() {
        let base = Path::new("target").join(format!("subreap-cg-unit-{}", std::process::id()));
        fs::remove_dir_all(&base).ok();
        let slice = base.join("user.slice");
        let scope = slice.join("leaf.scope");
        fs::create_dir_all(&scope).unwrap();
        fs::write(base.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        fs::write(slice.join("cgroup.procs"), "").unwrap();
        fs::write(slice.join("cgroup.subtree_control"), "memory pids\n").unwrap();
        fs::write(scope.join("cgroup.procs"), "").unwrap();
        fs::write(scope.join("cgroup.subtree_control"), "").unwrap();

        fs::write(slice.join("cgroup.controllers"), "memory pids").unwrap();
        fs::write(scope.join("cgroup.controllers"), "").unwrap();
        assert!(candidate_parents(&base, &scope).eq([&scope]));
        assert_eq!(candidate_parents(&base, &slice).count(), 0);
        assert_eq!(candidate_parents(&base, &base).count(), 0);
        assert_eq!(
            candidate_parents(&base, &scope.join("../leaf.scope")).count(),
            0
        );

        let mut handle = CgroupHandle {
            mode: CgroupMode::Auto,
            path: scope.clone(),
            cleanup_attempted: false,
        };
        fs::write(scope.join("cgroup.events"), "populated 1").unwrap();
        let cg = handle.finish(false);
        fs::remove_dir_all(&base).unwrap();
        assert_eq!(cg.leftover_cgroup_path.as_deref(), scope.to_str());
        let report = crate::report::Report {
            command_exit: Some(0),
            cgroup: Some(cg),
            ..Default::default()
        };
        assert!(!report.is_complete());
        assert!(
            report
                .human(crate::report::RenderOptions::default())
                .contains(&format!("leftover_cgroup_path={}", scope.display()))
        );
        let key = format!("\"leftover_cgroup_path\":\"{}\"", scope.display());
        assert!(report.json(false, false).contains(&key));
        assert!(report.report_v2_json(false, false).contains(&key));
    }
}
