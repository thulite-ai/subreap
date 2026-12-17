//! Static inline SVG with native links, CSS selection and disclosure controls.
//! Dynamic text is confined to escaped text nodes. Fragment IDs are numeric.

use crate::cli::Options;
use crate::report::{
    BlockedProc, DeadlockAutopsy, Leak, Report, State, escape_controls, escape_human,
    format_resource_summary, format_rss_kib, proc_text,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

const HEAD: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>subreap · Process inspection</title>
<style>
:root{color-scheme:dark;--bg:#0b111a;--panel:#101b29;--line:#293a50;--ink:#eff5ff;--dim:#abbed3;--mint:#66e5bc;--blue:#8cbfff;--hot:#ffad7d}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,sans-serif}
main{max-width:1060px;margin:auto;padding:30px 4vw 64px}header,nav,.bar{display:flex;align-items:center;flex-wrap:wrap;gap:10px 22px;justify-content:space-between}
header{padding-bottom:18px;border-bottom:1px solid var(--line)}header strong{font:700 19px monospace;color:var(--mint)}
h1{font-size:clamp(26px,4vw,40px);letter-spacing:-.035em;margin:22px 0 16px}h2{font-size:19px;margin:0}p{margin:8px 0;color:var(--dim)}
a{color:var(--blue);text-underline-offset:4px}section,article,details,.metrics{margin-top:18px;padding:20px;border:1px solid var(--line);background:var(--panel);border-radius:12px}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(105px,1fr));gap:14px;background:transparent;margin:0}
small,dt{font:600 12px/1.65 monospace;letter-spacing:.055em;text-transform:uppercase;color:var(--dim)}
b{display:block;font:600 21px/1.5 monospace}.warn{color:var(--hot)}.ok{color:var(--mint)}
code,dd,article,p,li{overflow-wrap:anywhere}code,dd{font:14px/1.6 monospace;white-space:pre-wrap}
dl{display:grid;grid-template-columns:minmax(105px,20%) 1fr;gap:8px;margin-bottom:0}dd{margin:0}
summary,label{cursor:pointer;color:var(--blue)}input{accent-color:var(--mint)}.viewport{overflow:auto;margin-top:16px}
svg{display:block;width:100%;height:auto;min-width:750px}svg text{font:14px monospace;fill:var(--ink);white-space:pre}
svg .sub{font-size:12px;fill:var(--dim)}svg .strong{font-weight:bold}rect{fill:#142337;stroke:#37516b}
.root rect{stroke:var(--mint)}.orphan rect,.survivor rect{stroke:var(--hot)}.survivor rect{fill:#39241f}
.root .tag,.pipe{fill:var(--mint)}.orphan .tag,.survivor .tag,.blocked .tag{fill:var(--hot)}
.branch,.edge{stroke:#6486a6;stroke-width:2;fill:none}.adopted{stroke-dasharray:4 4}
.edge{stroke:var(--mint)}.wait{stroke:var(--blue)}.edge-label{text-anchor:middle}
svg a:hover rect,svg a:focus rect,svg g:target rect{fill:#213e56;stroke:white;stroke-width:2}
article{display:none;scroll-margin:20px}article:target,#all:checked~article{display:block}article:target{border-color:var(--blue)}
#zoom:checked~.viewport svg{width:150%}#waits:checked~.viewport .child-wait{opacity:.16}
ol{padding-left:18px}li{padding:5px}li code{color:var(--mint);margin-right:16px}
@media(max-width:600px){section,article,details,.metrics{padding:14px}dl{grid-template-columns:1fr;gap:2px}dd{margin-bottom:6px}}
@media print{article{display:block}.viewport{overflow:visible}svg{min-width:0}}
</style></head><body><main id="top">"#;

/// Escape only at the final text boundary, after shortening any SVG labels.
fn text(s: &str) -> String {
    let mut out = String::new();
    for c in escape_controls(s).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\u{fffe}' | '\u{ffff}' => write!(out, "\\u{{{:x}}}", u32::from(c)).unwrap_or(()),
            _ => out.push(c),
        }
    }
    out
}

fn short(s: &str, limit: usize) -> String {
    let safe = escape_controls(s);
    let mut chars = safe.chars();
    let mut label: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        label.pop();
        label.push('…');
    }
    text(&label)
}

fn header(out: &mut String, r: &Report) {
    let (title, color) = if r.timed_out {
        ("Command timed out", "warn")
    } else if !r.leaks.is_empty() {
        ("Process leak detected", "warn")
    } else if r.exit_code() != 0 {
        ("Command failed", "warn")
    } else {
        ("No leaks observed", "ok")
    };
    out.push_str(r##"<header><strong>subreap</strong><nav><a href="#tree">Process tree</a>"##);
    if r.deadlock_autopsy.is_some() {
        out.push_str(r##"<a href="#autopsy">Wait graph</a>"##);
    }
    write!(out, r##"<a href="#timeline">Timeline</a></nav></header><h1 class="{color}">{title}</h1><div class="metrics">"##).ok();
    for (label, value) in [
        ("Exit code", r.exit_code().to_string()),
        ("Elapsed", format!("{} ms", r.elapsed_ms)),
        ("Live leaks", r.leaked_live().to_string()),
        ("Zombies", r.leaked_zombies().to_string()),
        ("Reaped", r.reaped.to_string()),
        ("Survivors", r.survivors.to_string()),
    ] {
        write!(out, "<div><small>{label}</small><b>{value}</b></div>").ok();
    }
    out.push_str("</div><p><small>Cgroup v2</small> &nbsp; ");
    if let Some(cg) = &r.cgroup {
        let status = if cg.active {
            "active during supervision"
        } else {
            "inactive"
        };
        write!(out, "{} · {status}", text(&cg.mode)).ok();
        if let Some(reason) = &cg.reason {
            write!(out, " · {}", text(reason)).ok();
        }
        if let Some(path) = &cg.leftover_cgroup_path {
            write!(
                out,
                r#" · <code class="warn">leftover_cgroup_path={}</code>"#,
                text(path)
            )
            .ok();
        }
    } else {
        out.push_str("off");
    }
    out.push_str("</p>");
}

struct Node<'a> {
    pid: u32,
    parent: Option<u32>,
    name: &'a str,
    class: &'static str,
    status: String,
    summary: String,
    facts: Vec<(&'static str, String)>,
}

fn root<'a>(r: &Report, name: &'a str) -> Node<'a> {
    let status = match (r.command_exit, r.command_signal) {
        (_, Some(signal)) => format!("signal {signal}"),
        (Some(code), _) => format!("exit {code}"),
        _ => "timed out".into(),
    };
    Node {
        pid: r.command_pid,
        parent: None,
        name,
        class: "root",
        status,
        summary: "Supervised command".into(),
        facts: vec![],
    }
}

fn orphan<'a>(r: &Report, leak: &'a Leak, opts: &Options) -> Node<'a> {
    let survivor = r.live_after.contains(&(leak.pid, leak.starttime));
    let status = if survivor {
        "still running".into()
    } else if leak.state == State::Zombie {
        "zombie".into()
    } else {
        leak.wait_status
            .clone()
            .unwrap_or_else(|| "no longer seen".into())
    };
    let mut parts = vec!["Orphan".into()];
    let mut facts = Vec::new();
    if opts.resources
        && let Some(res) = &leak.resources
    {
        if let Some(kib) = res.rss_kib {
            parts.push(format_rss_kib(kib));
        }
        parts.push(format!("{} open FDs", res.open_fds));
        parts.push(format!("{} sockets", res.open_sockets));
        if !res.listening_ports.is_empty() {
            parts.push(format!("listening {}", res.listening_ports.join(", ")));
        }
        facts.push(("Resources", format_resource_summary(res)));
        if opts.show_resources
            && let Some(d) = &res.details
        {
            for (label, paths) in [
                ("Files", &d.regular_files),
                ("Deleted", &d.deleted_files),
                ("Devices", &d.gpu_devices),
                ("Locks", &d.locks),
            ] {
                for path in paths {
                    facts.push((label, escape_human(path)));
                }
            }
        }
    }
    if !leak.metadata_complete {
        parts.push("Partial metadata".into());
    }
    if let Some(test) = &leak.attributed_test {
        parts.push(format!("Advisory test {test}"));
        facts.push(("Advisory test", test.clone()));
    }
    if opts.show_args && !leak.cmdline.is_empty() {
        facts.push(("Command line", leak.cmdline.clone()));
    }
    Node {
        pid: leak.pid,
        parent: Some(leak.ppid),
        name: &leak.comm,
        class: if survivor { "survivor" } else { "orphan" },
        status,
        summary: parts.join(" · "),
        facts,
    }
}

fn blocked<'a>(r: &Report, p: &'a BlockedProc) -> Node<'a> {
    let mut node = root(r, &p.comm);
    node.pid = p.pid;
    if p.pid != r.command_pid {
        node.parent = Some(p.ppid);
        node.class = "blocked";
        node.status = "at timeout".into();
    }
    if r.live_after.contains(&(p.pid, p.starttime)) {
        node.class = "survivor";
        node.status = "still running".into();
    }
    node.summary = format!(
        "{} · wchan {}",
        p.syscall.as_deref().unwrap_or("unknown syscall"),
        p.wchan
    );
    if let Some(ino) = p.blocked_pipe_inode {
        write!(node.summary, " · pipe:{ino}").ok();
    }
    for (label, inodes) in [
        ("Read ends", &p.pipe_read_inodes),
        ("Write ends", &p.pipe_write_inodes),
    ] {
        if !inodes.is_empty() {
            node.facts.push((
                label,
                inodes
                    .iter()
                    .map(|ino| format!("pipe:{ino}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }
    }
    node
}

const STEP: usize = 36;
const ROW: usize = 84;
const WIDTH: usize = 812;

struct Row {
    index: usize,
    depth: usize,
    parent_y: usize,
    adopted: bool,
}

/// Iterative preorder keeps branches clear of other cards. A dashed edge
/// attaches a reparented orphan to the run without inventing its old parent.
fn layout(nodes: &[Node<'_>]) -> Vec<Row> {
    let mut children: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    let pids: BTreeSet<_> = nodes.iter().map(|n| n.pid).collect();
    let mut detached = Vec::new();
    for (index, n) in nodes.iter().enumerate().skip(1) {
        if let Some(parent) = n.parent.filter(|pid| pids.contains(pid)) {
            children.entry(parent).or_default().push(index);
        } else {
            detached.push(index);
        }
    }
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for first in 0..nodes.len() {
        let mut stack = vec![Row {
            index: first,
            depth: usize::from(first != 0),
            parent_y: 42,
            adopted: first != 0,
        }];
        while let Some(row) = stack.pop() {
            if !seen.insert(row.index) {
                continue;
            }
            let Some(n) = nodes.get(row.index) else {
                continue;
            };
            let y = rows.len().saturating_mul(ROW).saturating_add(42);
            let depth = row.depth.saturating_add(1);
            if row.index == 0 {
                stack.extend(detached.iter().rev().map(|&index| Row {
                    index,
                    depth,
                    parent_y: y,
                    adopted: true,
                }));
            }
            if let Some(ids) = children.remove(&n.pid) {
                stack.extend(ids.into_iter().rev().map(|index| Row {
                    index,
                    depth,
                    parent_y: y,
                    adopted: false,
                }));
            }
            rows.push(row);
        }
    }
    rows
}

fn tree(out: &mut String, nodes: &[Node<'_>]) {
    let rows = layout(nodes);
    let width = WIDTH.saturating_add(
        rows.iter()
            .map(|r| r.depth)
            .max()
            .unwrap_or(0)
            .saturating_mul(STEP),
    );
    let height = rows.len().saturating_mul(ROW);
    write!(out, r#"<section id="tree"><div class="bar"><h2>Process tree</h2><small>{} observed</small></div>
<p>Select a process for details. Dashed branches mark adoption or a missing parent. Test names are advisory.</p>
<input type="checkbox" id="zoom"> <label for="zoom">Enlarge tree</label> &nbsp;
<input type="checkbox" id="all"> <label for="all">Show all details</label>
<div class="viewport"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="group" aria-label="Observed processes">"#, rows.len()).ok();
    for (i, row) in rows.iter().enumerate() {
        let Some(n) = nodes.get(row.index) else {
            continue;
        };
        let x = row.depth.saturating_mul(STEP).saturating_add(4);
        let y = i.saturating_mul(ROW).saturating_add(42);
        if row.depth > 0 {
            let branch = if row.adopted {
                "branch adopted"
            } else {
                "branch"
            };
            write!(
                out,
                r#"<path class="{branch}" d="M{} {} V{y} H{x}"/>"#,
                x.saturating_sub(18),
                row.parent_y.saturating_add(34)
            )
            .ok();
        }
        write!(out, r##"<a href="#process-{}"><g id="node-{}" class="node {}" data-pid="{}" transform="translate({x} {y})">
<title>PID {} · {} · {}</title><rect y="-34" width="802" height="68" rx="9"/>
<text x="18" y="-6" class="strong">{}</text><text x="310" y="-6">PID {}</text>
<text x="782" y="-6" text-anchor="end" class="tag">{}</text><text x="18" y="17" class="sub">{}</text></g></a>"##,
            row.index, row.index, n.class, n.pid, n.pid, text(n.name), text(&n.summary),
            short(n.name, 30), n.pid, text(&n.status), short(&n.summary, 99)).ok();
    }
    out.push_str("</svg></div>");
    for (index, n) in nodes.iter().enumerate() {
        write!(out, r##"<article id="process-{index}"><div class="bar"><h2>{} · PID {}</h2><a href="#node-{index}">Locate in tree ↑</a></div>
<p>{}</p><dl><dt>Status</dt><dd>{}</dd>"##, text(n.name), n.pid, text(&n.summary), text(&n.status)).ok();
        if let Some(ppid) = n.parent {
            write!(out, "<dt>Observed PPID</dt><dd>{ppid}</dd>").ok();
        }
        for (label, value) in &n.facts {
            write!(out, "<dt>{label}</dt><dd>{}</dd>", text(value)).ok();
        }
        out.push_str("</dl></article>");
    }
    out.push_str("</section>");
}

fn endpoint(out: &mut String, nodes: &BTreeMap<u32, (usize, &str)>, pid: Option<u32>, x: usize) {
    if let Some(pid) = pid
        && let Some(&(index, name)) = nodes.get(&pid)
    {
        write!(out, r##"<a href="#process-{index}"><g transform="translate({x} 0)"><rect y="-27" width="198" height="54" rx="8"/><text x="14" y="-4" class="strong">{}</text><text x="14" y="15" class="sub">PID {pid}</text></g></a>"##, short(name, 19)).ok();
    } else {
        write!(out, r#"<text x="{x}" y="5">subreap reader</text>"#).ok();
    }
}

fn graph(out: &mut String, a: &DeadlockAutopsy, nodes: &[Node<'_>]) {
    let explanation = match a.kind.as_str() {
        "pipe_wait_cycle" => "A pipe dependency closes a cycle through a child wait.",
        "pipe_mutual_deadlock" => "Pipe endpoints form a closed dependency cycle.",
        "pipe_stall" => "The opposite end is held open. Non-waiting leaves appear first.",
        "pipe_delay_stall" => "The supervisor delayed reading an output pipe.",
        "wait_stall" => "A process was waiting on a child at the deadline.",
        _ => "No pipe or child wait dependency was identified.",
    };
    write!(out, r#"<section id="autopsy"><div class="bar"><h2>Timeout autopsy</h2><code class="warn">{}</code></div><p>{explanation}</p><code>{}</code>"#, text(&a.kind), text(&a.summary)).ok();
    if a.edges.is_empty() {
        out.push_str("</section>");
        return;
    }
    let endpoints = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.pid, (i, n.name)))
        .collect();
    let chans: BTreeMap<_, _> = a
        .processes
        .iter()
        .map(|p| (p.pid, p.wchan.as_str()))
        .collect();
    let height = a.edges.len().saturating_mul(76);
    write!(
        out,
        r##"<p>Each arrow points from a blocked process to a peer holder or child. Select either endpoint to inspect it.</p>
<input type="checkbox" id="waits"> <label for="waits">Dim child waits</label>
<div class="viewport"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 {height}" role="group" aria-label="Wait dependencies">
<defs><marker id="tip" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0 0L6 3L0 6Z" fill="#b1d5e5"/></marker></defs>"##).ok();
    for (i, edge) in a.edges.iter().enumerate() {
        let y = i.saturating_mul(76).saturating_add(38);
        let (kind, class, label) = match edge.pipe_inode {
            Some(ino) => (
                "pipe-dependency",
                "pipe",
                format!(
                    "pipe:{ino} · {}",
                    if edge.relation == "pipe_read_blocked" {
                        "read"
                    } else {
                        "write"
                    }
                ),
            ),
            None => ("child-wait", "wait", String::from("wait for child")),
        };
        let wchan = chans.get(&edge.from_pid).copied().unwrap_or("unknown");
        write!(out, r#"<g class="{kind}" transform="translate(0 {y})"><path class="edge {class}" d="M207 0H650" marker-end="url(#tip)"/>
<text x="430" y="-9" class="edge-label">{}</text><text x="430" y="19" class="sub edge-label">wchan {}</text>"#, text(&label), short(wchan, 45)).ok();
        endpoint(out, &endpoints, Some(edge.from_pid), 4);
        endpoint(out, &endpoints, edge.to_pid, 658);
        out.push_str("</g>");
    }
    out.push_str("</svg></div></section>");
}

pub(crate) fn render(r: &Report, opts: &Options) -> String {
    let mut out = HEAD.to_owned();
    header(&mut out, r);
    let name = opts
        .command
        .first()
        .and_then(|s| Path::new(s).file_name())
        .map_or_else(|| "command".into(), |s| proc_text(s.as_encoded_bytes()));
    let mut nodes = vec![root(r, &name)];
    if let Some(a) = &r.deadlock_autopsy {
        for p in &a.processes {
            if p.pid == r.command_pid {
                if let Some(first) = nodes.first_mut() {
                    *first = blocked(r, p);
                }
            } else {
                nodes.push(blocked(r, p));
            }
        }
    }
    nodes.extend(r.leaks.iter().map(|l| orphan(r, l, opts)));
    tree(&mut out, &nodes);
    if let Some(a) = &r.deadlock_autopsy {
        graph(&mut out, a, &nodes);
    }
    out.push_str(r#"<details id="timeline"><summary>Supervisor timeline</summary><ol>"#);
    for e in &r.timeline {
        write!(
            out,
            "<li><code>+{} ms</code>{}</li>",
            e.offset_ms,
            text(&e.detail)
        )
        .ok();
    }
    out.push_str(r##"</ol></details><p>Snapshots cover observed processes only. Short-lived descendants may be absent.</p><a href="#top">Back to top ↑</a></main></body></html>
"##
    );
    out
}
