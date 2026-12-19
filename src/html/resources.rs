//! Trace the two sides of a dependency into the recorded cleanup events.
use super::{BTreeMap, Node, Report, text};
use crate::report::TimelineEvent;
use std::fmt::Write as _;

type Index<'a> = BTreeMap<u32, (usize, &'a str)>;

fn link(index: &Index<'_>, pid: u32) -> String {
    index.get(&pid).map_or_else(
        || format!("PID {pid}"),
        |(i, name)| format!(r##"<a href="#process-{i}">{} · PID {pid}</a>"##, text(name)),
    )
}

struct Trail<'a> {
    names: Index<'a>,
    events: BTreeMap<u32, Vec<(usize, &'a TimelineEvent)>>,
    snapshot: Option<u64>,
    finish: Option<&'a TimelineEvent>,
}

impl Trail<'_> {
    fn panel(
        &self,
        out: &mut String,
        label: &str,
        owner: Option<u32>,
        waiter: Option<u32>,
        role: &str,
    ) {
        let open = if out.is_empty() { " open" } else { "" };
        let endpoint = owner.map_or_else(|| "Unresolved".to_owned(), |pid| link(&self.names, pid));
        let waiting = waiter.map_or_else(
            || "No observed wait edge".to_owned(),
            |pid| link(&self.names, pid),
        );
        let _ = write!(
            out,
            r#"<details name="resource"{open}><summary>{}</summary><div class="pair"><div><b>{role}</b>{endpoint}</div><div><b>Waiting process</b>{waiting}</div></div><ol>"#,
            text(label)
        );
        if let Some(ms) = self.snapshot {
            let _ = write!(out, "<li><code>+{ms} ms</code>Resource snapshot</li>");
        }
        let mut selected: Vec<_> = [owner, waiter]
            .into_iter()
            .flatten()
            .filter_map(|pid| self.events.get(&pid))
            .flatten()
            .copied()
            .collect();
        selected.sort_by_key(|(i, _)| *i);
        selected.dedup_by_key(|(i, _)| *i);
        if selected.is_empty() {
            out.push_str("<li>No per-process cleanup event recorded.</li>");
        }
        for event in selected.into_iter().map(|(_, e)| e).chain(self.finish) {
            let _ = write!(
                out,
                "<li><code>+{} ms</code>{}</li>",
                event.offset_ms,
                text(&event.detail)
            );
        }
        out.push_str("</ol></details>");
    }
}

pub(super) fn render(out: &mut String, r: &Report, nodes: &[Node<'_>]) {
    let mut trail = Trail {
        names: nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.pid, (i, n.name)))
            .collect(),
        events: BTreeMap::new(),
        snapshot: None,
        finish: None,
    };
    for (i, e) in r.timeline.iter().enumerate() {
        match e.event.as_str() {
            "deadlock_autopsy" | "audit_snapshot" => {
                trail.snapshot = Some(e.offset_ms);
                trail.events.clear();
            }
            "finished" => trail.finish = Some(e),
            _ => {
                if let Some(pid) = e.observed_pid
                    && trail.snapshot.is_some()
                {
                    trail.events.entry(pid).or_default().push((i, e));
                }
            }
        }
    }
    let mut panels = String::new();
    if let Some(a) = &r.deadlock_autopsy {
        for edge in &a.edges {
            let (kind, role) = match edge.relation.as_str() {
                "lock_wait" => ("File lock", "Lock holder"),
                "fifo_open_wait" => ("FIFO open", "Peer"),
                "pipe_write_blocked" => ("Pipe write", "Reader"),
                "pipe_read_blocked" => ("Pipe read", "Writer"),
                _ => continue,
            };
            let id = edge
                .pipe_inode
                .map(|n| format!(" · inode {n}"))
                .unwrap_or_default();
            trail.panel(
                &mut panels,
                &format!("{kind}{id} · waiter {}", edge.from_pid),
                edge.to_pid,
                Some(edge.from_pid),
                role,
            );
        }
    }
    for leak in &r.leaks {
        if let Some(res) = &leak.resources {
            let mut held = Vec::new();
            if res.open_locks > 0 {
                held.push(format!("Locks held · {}", res.open_locks));
            }
            for port in &res.listening_ports {
                held.push(format!("Listener · {port}"));
            }
            if held.is_empty() && res.open_fds > 0 {
                held.push(format!("Open descriptors · {}", res.open_fds));
            }
            for resource in held {
                trail.panel(
                    &mut panels,
                    &format!("{resource} · PID {}", leak.pid),
                    Some(leak.pid),
                    None,
                    "Observed holder",
                );
            }
        }
    }
    if !panels.is_empty() {
        out.push_str(r#"<section id="resources"><h2>Resource timeline</h2><p class="panel-sub">Choose a dependency to follow its PIDs after the snapshot. The final count covers the entire run. Process exit alone cannot establish when a resource was released.</p>"#);
        out.push_str(&panels);
        out.push_str("</section>");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{DeadlockAutopsy, WaitEdge};
    #[test]
    fn dependency_roles_and_events_are_scoped_to_the_snapshot() {
        let event = |kind: &str, pid: Option<u32>, detail: &str| TimelineEvent {
            event: kind.into(),
            observed_pid: pid,
            detail: detail.into(),
            offset_ms: 7,
        };
        let r = Report {
            timeline: vec![
                event("reaped", Some(19), "old pid"),
                event("deadlock_autopsy", None, "snapshot"),
                event("signal_sent", Some(19), "holder <test>"),
                event("reaped", Some(190), "other pid"),
                event("reaped", Some(23), "waiter ended"),
                event("finished", None, "all finished"),
            ],
            deadlock_autopsy: Some(DeadlockAutopsy {
                edges: vec![
                    WaitEdge {
                        from_pid: 23,
                        to_pid: Some(19),
                        relation: "lock_wait".into(),
                        pipe_inode: None,
                    },
                    WaitEdge {
                        from_pid: 24,
                        to_pid: None,
                        relation: "fifo_open_wait".into(),
                        pipe_inode: None,
                    },
                ],
                ..DeadlockAutopsy::default()
            }),
            ..Report::default()
        };
        let mut out = String::new();
        render(&mut out, &r, &[]);
        assert!(out.contains("Lock holder</b>PID 19") && out.contains("Waiting process</b>PID 23"));
        assert!(!out.contains("other pid") && !out.contains("old pid"));
        assert!(out.contains("holder &lt;test&gt;") && out.contains("waiter ended"));
        assert!(out.contains("Unresolved") && out.contains("No per-process cleanup event"));
        assert_eq!(out.matches("all finished").count(), 2);
    }
}
