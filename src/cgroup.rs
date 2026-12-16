//! Optional delegated Linux cgroup v2 containment (`--cgroup auto|require|off`).
//!
//! When enabled and a writable delegated cgroup v2 subtree is available,
//! `subreap` creates an ephemeral sub-cgroup, places the spawned child into it
//! before `exec` (via `sys::bind_child_to_cgroup`), reads `memory.peak`,
//! `pids.peak`, and `cgroup.events` (`populated`), and uses `cgroup.kill`
//! during hard cleanup. With `--cgroup require`, any missing delegation or
//! write permission fails closed (exit code 2).

use crate::cli::CgroupMode;
use crate::report::CgroupReport;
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
    removed: bool,
}

impl Drop for CgroupHandle {
    fn drop(&mut self) {
        if !self.removed {
            fs::remove_dir(&self.path).ok();
        }
    }
}

impl CgroupHandle {
    /// Verifies delegated cgroup v2 availability and creates an ephemeral
    /// sub-cgroup according to `mode`.
    pub(crate) fn setup(mode: CgroupMode, supervisor_pid: u32) -> Result<CgroupSetup, String> {
        if mode == CgroupMode::Off {
            return Ok(CgroupSetup::Off);
        }
        let proc_cg = match fs::read_to_string("/proc/self/cgroup") {
            Ok(text) => text,
            Err(e) => {
                return unavailable_or_err(mode, format!("cannot read /proc/self/cgroup: {e}"));
            }
        };
        setup_with_root(mode, supervisor_pid, Path::new(CGROUP_ROOT), &proc_cg)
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

    /// Snapshots cgroup metrics into a portable [`CgroupReport`].
    pub(crate) fn snapshot_report(&self, killed_via_cgroup: bool) -> CgroupReport {
        CgroupReport {
            mode: self.mode.as_str().to_owned(),
            active: true,
            path: Some(self.path.to_string_lossy().into_owned()),
            reason: None,
            memory_peak_bytes: self.memory_peak_bytes(),
            pids_peak: self.pids_peak(),
            populated: self.is_populated(),
            killed_via_cgroup,
        }
    }

    /// Removes the ephemeral cgroup directory once empty (`populated 0`),
    /// retrying briefly for asynchronous kernel css teardown.
    pub(crate) fn cleanup(&mut self) {
        if self.removed {
            return;
        }
        let deadline = Instant::now().checked_add(Duration::from_millis(100));
        loop {
            match fs::remove_dir(&self.path) {
                Ok(()) => {
                    self.removed = true;
                    return;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.removed = true;
                    return;
                }
                Err(_) => {
                    if self.is_populated() == Some(true)
                        || deadline.is_none_or(|d| Instant::now() >= d)
                    {
                        return;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }
}

fn unavailable_or_err(mode: CgroupMode, reason: String) -> Result<CgroupSetup, String> {
    match mode {
        CgroupMode::Require => Err(format!(
            "--cgroup require: delegated writable cgroup v2 subtree unavailable ({reason})"
        )),
        CgroupMode::Auto => Ok(CgroupSetup::Unavailable(CgroupReport {
            mode: String::from("auto"),
            active: false,
            path: None,
            reason: Some(reason),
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
    if !can_write_procs(&current) {
        return unavailable_or_err(
            mode,
            format!("cannot write to {}/cgroup.procs", current.display()),
        );
    }

    let candidates = candidate_parents(root, &current);
    let mut last_err = String::from("no writable candidate parent cgroup");
    for parent in candidates {
        match create_ephemeral_child(mode, &parent, supervisor_pid) {
            Ok((handle, procs_fd)) => return Ok(CgroupSetup::Active { handle, procs_fd }),
            Err(e) => last_err = format!("{} ({e})", parent.display()),
        }
    }
    unavailable_or_err(mode, last_err)
}

/// Chooses candidate parent directories for the ephemeral sub-cgroup.
///
/// Under Linux cgroup v2's "no internal processes" rule, a delegated leaf scope
/// that already contains processes cannot enable `memory`/`pids` in its own
/// `cgroup.subtree_control`, whereas its delegated parent slice often already
/// has `memory`/`pids` enabled AND writable `cgroup.procs`. Preferring that
/// delegated parent gives full `memory.peak` and `pids.peak` telemetry while
/// falling back to `current` when only the leaf itself is delegated.
fn candidate_parents(root: &Path, current: &Path) -> Vec<PathBuf> {
    let current_has_subtree = has_subtree_controllers(current);
    let mut out = Vec::new();
    if current_has_subtree {
        out.push(current.to_path_buf());
    }
    if let Some(parent) = current.parent()
        && parent.starts_with(root)
        && parent != root
        && can_write_procs(parent)
        && has_subtree_controllers(parent)
    {
        out.push(parent.to_path_buf());
    }
    if !current_has_subtree {
        out.push(current.to_path_buf());
    }
    out
}

fn has_subtree_controllers(dir: &Path) -> bool {
    fs::read_to_string(dir.join("cgroup.subtree_control")).is_ok_and(|s| !s.trim().is_empty())
}

fn can_write_procs(dir: &Path) -> bool {
    OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.procs"))
        .is_ok()
}

fn create_ephemeral_child(
    mode: CgroupMode,
    parent: &Path,
    supervisor_pid: u32,
) -> io::Result<(CgroupHandle, OwnedFd)> {
    let seq = EPHEMERAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!("subreap-{supervisor_pid}-{seq}");
    let path = parent.join(name);
    fs::create_dir(&path)?;
    let procs_file = match OpenOptions::new()
        .write(true)
        .open(path.join("cgroup.procs"))
    {
        Ok(f) => f,
        Err(e) => {
            fs::remove_dir(&path).ok();
            return Err(e);
        }
    };
    let procs_fd = OwnedFd::from(procs_file);
    Ok((
        CgroupHandle {
            mode,
            path,
            removed: false,
        },
        procs_fd,
    ))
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
            return Some(rest.trim());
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
    fn synthetic_delegated_tree_prefers_parent_with_subtree_controllers() {
        let base = std::env::temp_dir().join(format!("subreap-cg-unit-{}", std::process::id()));
        fs::remove_dir_all(&base).ok();
        let slice = base.join("user.slice");
        let scope = slice.join("leaf.scope");
        fs::create_dir_all(&scope).unwrap();
        fs::write(base.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        fs::write(slice.join("cgroup.procs"), "").unwrap();
        fs::write(slice.join("cgroup.subtree_control"), "memory pids\n").unwrap();
        fs::write(scope.join("cgroup.procs"), "").unwrap();
        fs::write(scope.join("cgroup.subtree_control"), "").unwrap();

        let candidates = candidate_parents(&base, &scope);
        assert_eq!(candidates, vec![slice.clone(), scope.clone()]);
        fs::remove_dir_all(&base).ok();
    }
}
