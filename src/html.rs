//! Static inline SVG report in the Thulite "Vein" aesthetic (pure OLED black,
//! sparse static starfield, obsidian glass surfaces, restrained `#ff2e88` pink).
//! Dynamic text is confined to escaped text nodes. Fragment IDs are numeric.
//! Zero JavaScript, zero external requests, strict Content-Security-Policy.

use crate::cli::Options;
use crate::report::{
    BlockedProc, DeadlockAutopsy, Leak, Report, State, WaitEdge, escape_controls, escape_human,
    format_resource_summary, format_rss_kib, proc_text,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

const HEAD: &str = r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>subreap · Thulite process inspection</title>
<style>
:root{
  color-scheme:dark;
  --ground:#000000;
  --surface:rgb(12 12 15 / 0.84);
  --surface-solid:#0c0c0f;
  --surface-hover:#15151b;
  --line:rgb(255 255 255 / 0.08);
  --line-strong:rgb(255 255 255 / 0.16);
  --calcite:#f3f3f3;
  --calcite-2:#b4b4b4;
  --hornblende:#a6a6a6;
  --thulite:#ff2e88;
  --selection:#282828;
  --ok:#6fd19c;
  --warn:#e2bd6d;
  --err:#ef7467;
  --font-sans:'Space Grotesk',ui-sans-serif,system-ui,-apple-system,sans-serif;
  --font-mono:'JetBrains Mono',ui-monospace,'SFMono-Regular',Menlo,monospace;
}
*{box-sizing:border-box}
::selection{background:var(--selection);color:var(--calcite)}
:focus-visible{outline:2px solid var(--thulite);outline-offset:3px;border-radius:3px}
html,body{margin:0;min-height:100%;background:var(--ground);color:var(--calcite);font:400 15px/1.6 var(--font-sans);-webkit-font-smoothing:antialiased}
.sky{position:fixed;inset:0;width:100%;height:100%;z-index:0;pointer-events:none;opacity:.92}
main{position:relative;z-index:1;max-width:1080px;margin:auto;padding:28px 4vw 72px}
header,nav,.bar{display:flex;align-items:center;flex-wrap:wrap;gap:12px 22px;justify-content:space-between}
header{padding-bottom:20px;border-bottom:1px solid var(--line)}
.brand{display:inline-flex;align-items:center;gap:14px}
.mark{display:block;height:22px;width:auto}
.divider{width:1px;height:18px;background:var(--line-strong)}
.product{font:600 12px/1 var(--font-mono);letter-spacing:.16em;text-transform:uppercase;color:var(--hornblende)}
nav a{color:var(--calcite-2);text-decoration:none;font:500 13px/1.4 var(--font-sans);padding:2px 0;border-bottom:1px solid transparent;transition:color 160ms ease,border-color 240ms ease}
nav a:hover,nav a:focus-visible{color:var(--calcite);border-bottom-color:var(--thulite)}
.hero{margin:28px 0 22px}
.eyebrow{display:inline-block;font:600 11px/1 var(--font-mono);letter-spacing:.14em;text-transform:uppercase;margin-bottom:10px}
.eyebrow.ok{color:var(--ok)}.eyebrow.warn{color:var(--warn)}.eyebrow.err{color:var(--err)}
h1{font:500 clamp(28px,4.2vw,44px)/1.08 var(--font-sans);letter-spacing:-.035em;margin:0;color:var(--calcite)}
.dot{color:var(--thulite)}
h2{font:500 18px/1.3 var(--font-sans);letter-spacing:-.02em;margin:0;color:var(--calcite)}
p{margin:10px 0;color:var(--calcite-2)}
a{color:var(--calcite);text-decoration:none;border-bottom:1px solid var(--line-strong);transition:border-color 200ms ease}
a:hover,a:focus-visible{border-bottom-color:var(--thulite)}
section,article,details,.metrics{
  margin-top:20px;padding:22px;border:1px solid var(--line);
  background:var(--surface);backdrop-filter:blur(8px);-webkit-backdrop-filter:blur(8px);
  border-radius:12px;
}
.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:16px;margin-top:20px}
.metric{padding:4px 0}
small,dt{font:600 11px/1.6 var(--font-mono);letter-spacing:.08em;text-transform:uppercase;color:var(--hornblende)}
.metrics b{display:block;font:600 22px/1.45 var(--font-mono);color:var(--calcite);margin-top:2px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.err{color:var(--err)}
.meta-strip{margin:14px 0 0;font-size:13px;color:var(--hornblende)}
code,dd,article,p,li{overflow-wrap:anywhere}
code,dd{font:400 13px/1.65 var(--font-mono);white-space:pre-wrap;color:var(--calcite)}
.summary-code{display:block;margin-top:10px;padding:12px 14px;border:1px solid var(--line);border-radius:8px;background:var(--surface-solid);color:var(--calcite)}
.hint{margin-top:14px;padding:12px 16px;border:1px solid var(--line);border-left:3px solid var(--warn);border-radius:8px;background:var(--surface-solid)}
.hint small{display:block;color:var(--warn);margin-bottom:3px}
.hint p{margin:0;color:var(--calcite);font-size:14px}
dl{display:grid;grid-template-columns:minmax(120px,22%) 1fr;gap:8px 16px;margin-bottom:0}dd{margin:0}
.toggle{accent-color:var(--calcite-2);vertical-align:middle;margin:10px 6px 0 0}
.toggle-label,summary{cursor:pointer;color:var(--calcite-2);font:500 13px/1.4 var(--font-sans);margin-right:18px}
.toggle-label:hover,summary:hover{color:var(--calcite)}
.viewport{overflow:auto;margin-top:16px;padding:8px 2px}
.diagram{display:block;width:100%;height:auto;min-width:680px}
.diagram text{font:400 13px var(--font-mono);fill:var(--calcite);white-space:pre}
.diagram .sub{font-size:11.5px;fill:var(--hornblende)}
.diagram .strong{font-weight:600;fill:var(--calcite)}
.diagram .cycle-badge{font:600 11px var(--font-mono);letter-spacing:.12em;fill:var(--err);text-anchor:middle}
.diagram rect{fill:var(--surface-solid);stroke:var(--line-strong);stroke-width:1.25}
.diagram .root rect{stroke:var(--ok)}
.diagram .root .tag{fill:var(--ok)}
.diagram .root.timeout rect{stroke:var(--warn)}
.diagram .root.timeout .tag{fill:var(--warn)}
.diagram .root.failed rect{stroke:var(--err)}
.diagram .root.failed .tag{fill:var(--err)}
.diagram .orphan rect{stroke:var(--err)}
.diagram .orphan .tag{fill:var(--err)}
.diagram .survivor rect{fill:#1b0f10;stroke:var(--err)}
.diagram .survivor .tag{fill:var(--err)}
.diagram .blocked rect{stroke:var(--err)}
.diagram .blocked .tag{fill:var(--err)}
.diagram .waiting rect{stroke:var(--warn)}
.diagram .waiting .tag{fill:var(--warn)}
.diagram .sleeping rect{stroke:var(--line-strong)}
.diagram .sleeping .tag{fill:var(--hornblende)}
.diagram .external rect{stroke:var(--line-strong);stroke-dasharray:4 4}
.diagram .branch,.diagram .edge{stroke:rgb(255 255 255 / 0.22);stroke-width:1.75;fill:none}
.diagram .adopted{stroke-dasharray:4 4;stroke:rgb(239 116 103 / 0.55)}
.diagram .edge.pipe{stroke:var(--ok)}
.diagram .edge.pipe.cycle{stroke:var(--err);stroke-width:2}
.diagram .edge.lock,.diagram .edge.fifo{stroke:var(--warn);stroke-width:2}
.diagram .edge.wait{stroke:var(--hornblende);stroke-dasharray:5 4}
.diagram .edge-label{text-anchor:middle;fill:var(--calcite);font-size:12px}
.diagram a{border-bottom:none}
.diagram a:hover rect,.diagram a:focus rect,.diagram g:target rect{fill:var(--surface-hover);stroke:var(--calcite);stroke-width:1.75}
article{display:none;scroll-margin:24px}
article:target,#all:checked~article{display:block}
article:target{border-color:var(--line-strong)}
#zoom:checked~.viewport .diagram{width:145%}
#waits:checked~.viewport .child-wait{opacity:.18}
ol{padding-left:20px;margin:12px 0 0}
li{padding:5px 0;color:var(--calcite-2);font-size:14px}
li code{color:var(--ok);margin-right:14px}
footer{margin-top:28px;padding-top:16px;border-top:1px solid var(--line);display:flex;flex-wrap:wrap;gap:10px 20px;justify-content:space-between;align-items:center;font-size:13px;color:var(--hornblende)}
@media (prefers-reduced-transparency:reduce){
  .sky{display:none}
  section,article,details,.metrics{background:var(--surface-solid);backdrop-filter:none;-webkit-backdrop-filter:none}
}
@media (prefers-contrast:more){
  :root{--line:rgb(255 255 255 / 0.24);--line-strong:rgb(255 255 255 / 0.44);--calcite-2:#d6d6d6;--hornblende:#c4c4c4}
}
@media(max-width:640px){
  section,article,details,.metrics{padding:16px}
  dl{grid-template-columns:1fr;gap:2px}
  dd{margin-bottom:8px}
}
@media print{
  .sky{display:none}
  article{display:block}
  .viewport{overflow:visible}
  .diagram{min-width:0}
  section,article,details,.metrics{background:var(--surface-solid);backdrop-filter:none}
}
</style></head><body>
<svg class="sky" aria-hidden="true" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice">
<g fill="#f3f3f3">
<circle cx="84" cy="72" r="0.9" opacity="0.28"/><circle cx="196" cy="144" r="1.2" opacity="0.34"/>
<circle cx="312" cy="54" r="0.8" opacity="0.20"/><circle cx="428" cy="198" r="0.9" opacity="0.24"/>
<circle cx="566" cy="88" r="1.1" opacity="0.30"/><circle cx="690" cy="42" r="0.8" opacity="0.18"/>
<circle cx="814" cy="162" r="1.3" opacity="0.38"/><circle cx="942" cy="74" r="0.8" opacity="0.22"/>
<circle cx="1088" cy="128" r="1.0" opacity="0.32"/><circle cx="1216" cy="60" r="0.9" opacity="0.24"/>
<circle cx="1348" cy="146" r="1.2" opacity="0.36"/><circle cx="148" cy="312" r="0.8" opacity="0.18"/>
<circle cx="268" cy="388" r="1.1" opacity="0.26"/><circle cx="394" cy="284" r="0.8" opacity="0.16"/>
<circle cx="518" cy="360" r="0.9" opacity="0.20"/><circle cx="644" cy="272" r="0.8" opacity="0.15"/>
<circle cx="772" cy="336" r="1.0" opacity="0.24"/><circle cx="910" cy="248" r="0.8" opacity="0.18"/>
<circle cx="1044" cy="342" r="1.2" opacity="0.30"/><circle cx="1178" cy="264" r="0.8" opacity="0.20"/>
<circle cx="1304" cy="318" r="0.9" opacity="0.26"/><circle cx="1402" cy="240" r="1.0" opacity="0.28"/>
<circle cx="66" cy="516" r="1.0" opacity="0.24"/><circle cx="188" cy="592" r="0.8" opacity="0.16"/>
<circle cx="336" cy="508" r="0.9" opacity="0.20"/><circle cx="468" cy="614" r="1.2" opacity="0.32"/>
<circle cx="612" cy="534" r="0.8" opacity="0.18"/><circle cx="748" cy="586" r="0.9" opacity="0.22"/>
<circle cx="884" cy="496" r="1.1" opacity="0.28"/><circle cx="1012" cy="602" r="0.8" opacity="0.16"/>
<circle cx="1156" cy="524" r="1.0" opacity="0.26"/><circle cx="1282" cy="576" r="1.3" opacity="0.34"/>
<circle cx="1394" cy="488" r="0.8" opacity="0.20"/><circle cx="112" cy="764" r="0.9" opacity="0.22"/>
<circle cx="246" cy="828" r="1.1" opacity="0.28"/><circle cx="388" cy="742" r="0.8" opacity="0.18"/>
<circle cx="534" cy="816" r="1.0" opacity="0.24"/><circle cx="678" cy="756" r="0.8" opacity="0.16"/>
<circle cx="826" cy="838" r="1.2" opacity="0.32"/><circle cx="968" cy="748" r="0.9" opacity="0.20"/>
<circle cx="1114" cy="822" r="0.8" opacity="0.18"/><circle cx="1248" cy="768" r="1.1" opacity="0.30"/>
<circle cx="1372" cy="842" r="0.9" opacity="0.24"/>
</g>
</svg>
<main id="top">"##;

/// Official Thulite warm-grotesk lowercase wordmark (`viewBox="0 0 544 142"`)
/// with a single `#ff2e88` pink dot over the `i`.
const WORDMARK: &str = r##"<svg class="mark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 544 142" role="img" aria-label="thulite">
<g fill="#f3f3f3">
<path d="M14 20Q14 17 17 17H39Q42 17 42 20V41H64Q67 41 67 44V63Q67 66 64 66H42V98Q42 113 57 113Q62 113 67 111V137Q60 140 52 140Q14 140 14 102V66H3Q0 66 0 63V44Q0 41 3 41H14Z"/>
<path d="M82 2H107Q109 2 109 4V53Q122 39 140 39Q175 39 175 81V138H147V85Q147 64 129 64Q109 64 109 85V138H80V4Q80 2 82 2Z"/>
<path d="M190 41H214Q217 41 217 44V96Q217 117 237 117Q257 117 257 96V44Q257 41 260 41H284V138H258V126Q246 141 228 141Q189 141 189 100V44Q189 41 190 41Z"/>
<path d="M299 2H324Q326 2 326 4V136Q326 138 324 138H299Q297 138 297 136V4Q297 2 299 2Z"/>
<path d="M341 41H366Q368 41 368 43V136Q368 138 366 138H341Q339 138 339 136V43Q339 41 341 41Z"/>
<path d="M393 20Q393 17 396 17H418Q421 17 421 20V41H443Q446 41 446 44V63Q446 66 443 66H421V98Q421 113 436 113Q441 113 446 111V137Q439 140 431 140Q393 140 393 102V66H382Q379 66 379 63V44Q379 41 382 41H393Z"/>
<path fill-rule="evenodd" d="M544 98H476Q479 117 499 117Q513 117 522 107L540 123Q525 142 499 142Q450 142 450 91Q450 39 497 39Q544 39 544 90ZM476 79H516Q512 63 497 63Q481 63 476 79Z"/>
</g>
<circle cx="353.5" cy="15.5" r="15.5" fill="#ff2e88"/>
</svg>"##;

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
    let (eyebrow, title, color) = if r.timed_out {
        ("Timed out", "Command timed out", "warn")
    } else if !r.leaks.is_empty() {
        ("Leak detected", "Process leak detected", "err")
    } else if r.exit_code() != 0 {
        ("Command failed", "Command failed", "err")
    } else {
        ("Clean run", "No leaks observed", "ok")
    };
    write!(
        out,
        r##"<header><div class="brand">{WORDMARK}<span class="divider" aria-hidden="true"></span><span class="product">SUBREAP</span></div><nav><a href="#tree">Process tree</a>"##
    )
    .ok();
    if r.deadlock_autopsy.is_some() {
        out.push_str(r##"<a href="#autopsy">Wait graph</a>"##);
    }
    write!(
        out,
        r##"<a href="#timeline">Timeline</a></nav></header><div class="hero"><span class="eyebrow {color}">{eyebrow}</span><h1>{title}<span class="dot" aria-hidden="true">.</span></h1></div><div class="metrics">"##
    )
    .ok();
    for (label, value, cls) in [
        (
            "Exit code",
            r.exit_code().to_string(),
            if r.exit_code() == 0 {
                "ok"
            } else if r.timed_out {
                "warn"
            } else {
                "err"
            },
        ),
        ("Elapsed", format!("{} ms", r.elapsed_ms), ""),
        (
            "Live leaks",
            r.leaked_live().to_string(),
            if r.leaked_live() > 0 { "err" } else { "" },
        ),
        (
            "Zombies",
            r.leaked_zombies().to_string(),
            if r.leaked_zombies() > 0 { "warn" } else { "" },
        ),
        ("Reaped", r.reaped.to_string(), ""),
        (
            "Survivors",
            r.survivors.to_string(),
            if r.survivors > 0 { "err" } else { "ok" },
        ),
    ] {
        if cls.is_empty() {
            write!(
                out,
                r#"<div class="metric"><small>{label}</small><b>{value}</b></div>"#
            )
            .ok();
        } else {
            write!(
                out,
                r#"<div class="metric"><small>{label}</small><b class="{cls}">{value}</b></div>"#
            )
            .ok();
        }
    }
    out.push_str(r#"</div><p class="meta-strip"><small>Cgroup v2</small> &nbsp; "#);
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
    let (status, class) = if r.timed_out {
        ("timed out".into(), "root timeout")
    } else if let Some(signal) = r.command_signal {
        (format!("signal {signal}"), "root failed")
    } else if let Some(code) = r.command_exit {
        if code == 0 {
            (format!("exit {code}"), "root")
        } else {
            (format!("exit {code}"), "root failed")
        }
    } else {
        ("timed out".into(), "root timeout")
    };
    Node {
        pid: r.command_pid,
        parent: None,
        name,
        class,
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
        if res.stdio_closed {
            parts.push("closed stdio".into());
        } else if res.stdio_dev_null {
            parts.push("stdio -> /dev/null".into());
        }
        if let Some(kib) = res.rss_kib {
            parts.push(format_rss_kib(kib));
        }
        if res.inherited_fds > 0 {
            parts.push(format!(
                "{} open FDs (+{} inherited)",
                res.open_fds, res.inherited_fds
            ));
        } else {
            parts.push(format!("{} open FDs", res.open_fds));
        }
        if !res.listening_ports.is_empty() {
            parts.push(format!("listening {}", res.listening_ports.join(", ")));
        } else if res.open_sockets > 0 {
            parts.push(format!("{} sockets", res.open_sockets));
        }
        if res.open_locks > 0 {
            parts.push(format!("{} locks", res.open_locks));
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

fn blocked<'a>(r: &Report, p: &'a BlockedProc, detected: bool) -> Node<'a> {
    let mut node = root(r, &p.comm);
    node.pid = p.pid;
    if p.pid != r.command_pid {
        node.parent = Some(p.ppid);
        if detected && p.is_timer_sleep() {
            node.class = "sleeping";
            node.status = "sleeping".into();
        } else if matches!(p.syscall.as_deref(), Some("wait4" | "waitid"))
            && p.blocked_pipe_inode.is_none()
        {
            node.class = "waiting";
            node.status = "waiting".into();
        } else {
            node.class = "blocked";
            node.status = "at timeout".into();
        }
    }
    if r.live_after.contains(&(p.pid, p.starttime)) {
        node.class = "survivor";
        node.status = "still running".into();
    }
    let sc = match (p.syscall.as_deref(), p.syscall_fd) {
        (Some(name), Some(fd)) => format!("{name}(fd={fd})"),
        (Some(name), None) => name.to_owned(),
        (None, _) => String::from("unknown syscall"),
    };
    node.summary = format!("{sc} · wchan {}", p.wchan);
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

/// Narrower tree cards with 56 px horizontal indentation per depth so
/// multi-level trees visually read as a hierarchy rather than a flat stack.
const STEP: usize = 56;
const ROW: usize = 86;
const CARD_WIDTH: usize = 680;
const WIDTH: usize = 700;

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
            parent_y: 43,
            adopted: first != 0,
        }];
        while let Some(row) = stack.pop() {
            if !seen.insert(row.index) {
                continue;
            }
            let Some(n) = nodes.get(row.index) else {
                continue;
            };
            let y = rows.len().saturating_mul(ROW).saturating_add(43);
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
    write!(
        out,
        r#"<section id="tree"><div class="bar"><h2>Process tree</h2><small>{} observed</small></div>
<p>Select a process for details. Dashed branches mark adoption or a missing parent. Test names are advisory.</p>
<input type="checkbox" id="zoom" class="toggle"><label class="toggle-label" for="zoom">Enlarge tree</label>
<input type="checkbox" id="all" class="toggle"><label class="toggle-label" for="all">Show all details</label>
<div class="viewport"><svg class="diagram" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="group" aria-label="Observed processes">"#,
        rows.len()
    )
    .ok();
    for (i, row) in rows.iter().enumerate() {
        let Some(n) = nodes.get(row.index) else {
            continue;
        };
        let x = row.depth.saturating_mul(STEP).saturating_add(8);
        let y = i.saturating_mul(ROW).saturating_add(43);
        if row.depth > 0 {
            let branch = if row.adopted {
                "branch adopted"
            } else {
                "branch"
            };
            let stem_x = x.saturating_sub(28);
            write!(
                out,
                r#"<path class="{branch}" d="M{stem_x} {} V{y} H{x}"/>"#,
                row.parent_y.saturating_add(34)
            )
            .ok();
        }
        write!(
            out,
            r##"<a href="#process-{}"><g id="node-{}" class="node {}" data-pid="{}" transform="translate({x} {y})">
<title>PID {} · {} · {}</title><rect y="-34" width="{CARD_WIDTH}" height="68" rx="9"/>
<text x="16" y="-6" class="strong">{}</text><text x="256" y="-6">PID {}</text>
<text x="664" y="-6" text-anchor="end" class="tag">{}</text><text x="16" y="17" class="sub">{}</text></g></a>"##,
            row.index,
            row.index,
            n.class,
            n.pid,
            n.pid,
            text(n.name),
            text(&n.summary),
            short(n.name, 24),
            n.pid,
            text(&n.status),
            short(&n.summary, 78)
        )
        .ok();
    }
    out.push_str("</svg></div>");
    for (index, n) in nodes.iter().enumerate() {
        write!(
            out,
            r##"<article id="process-{index}"><div class="bar"><h2>{} · PID {}</h2><a href="#node-{index}">Locate in tree ↑</a></div>
<p>{}</p><dl><dt>Status</dt><dd>{}</dd>"##,
            text(n.name),
            n.pid,
            text(&n.summary),
            text(&n.status)
        )
        .ok();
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

fn endpoint(
    out: &mut String,
    nodes: &BTreeMap<u32, (usize, &str)>,
    pid: Option<u32>,
    relation: &str,
    x: usize,
    y: usize,
) {
    if let Some(pid) = pid {
        if let Some(&(index, name)) = nodes.get(&pid) {
            write!(
                out,
                r##"<a href="#process-{index}"><g transform="translate({x} {y})"><rect y="-28" width="204" height="56" rx="8"/><text x="14" y="-4" class="strong">{}</text><text x="14" y="15" class="sub">PID {pid}</text></g></a>"##,
                short(name, 20)
            )
            .ok();
        } else {
            write!(
                out,
                r#"<g class="external" transform="translate({x} {y})"><rect y="-28" width="204" height="56" rx="8"/><text x="14" y="-4" class="strong">external process</text><text x="14" y="15" class="sub">PID {pid}</text></g>"#
            )
            .ok();
        }
    } else {
        let label = match relation {
            "fifo_open_wait" => "no FIFO peer",
            "lock_wait" => "external lock holder",
            _ => "subreap reader",
        };
        write!(
            out,
            r#"<g class="external" transform="translate({x} {y})"><rect y="-28" width="204" height="56" rx="8"/><text x="14" y="4" class="sub">{label}</text></g>"#
        )
        .ok();
    }
}

fn fix_hint(kind: &str) -> Option<&'static str> {
    match kind {
        "pipe_mutual_deadlock" => Some(
            "Parent wrote stdin without draining stdout — use communicate() or a separate reader thread.",
        ),
        "pipe_wait_cycle" => Some(
            "Parent waited for the child before draining its pipe — read stdout/stderr to EOF before wait()/waitpid().",
        ),
        "pipe_stall" => Some(
            "Downstream peer stopped draining the pipe — read concurrently or close unused pipe read ends.",
        ),
        "pipe_delay_stall" => Some(
            "Output filled the 4 KiB pipe buffer while reads were delayed — stream output concurrently instead of buffering until exit.",
        ),
        "lock_contention" => Some(
            "Processes contended on the same file lock — release flock before waiting, use LOCK_NB with a timeout, or mark lock fds O_CLOEXEC.",
        ),
        "fifo_open_stall" => Some(
            "Process blocked opening a named pipe (FIFO) with no peer — open with O_NONBLOCK or start the peer concurrently.",
        ),
        "wait_stall" => Some(
            "Parent blocked waiting for a child that never exited — add a bounded wait timeout or inspect why the child stalled.",
        ),
        _ => None,
    }
}

/// Finds a two-node mutual pipe cycle `(idx_ab, idx_ba)` in `edges` so
/// `pipe_mutual_deadlock` renders as a curved loop instead of parallel rows.
fn find_mutual_pair(edges: &[WaitEdge]) -> Option<(usize, usize)> {
    for (i, a) in edges.iter().enumerate() {
        let (Some(_), Some(to_a)) = (a.pipe_inode, a.to_pid) else {
            continue;
        };
        for (j, b) in edges.iter().enumerate().skip(i.saturating_add(1)) {
            if b.pipe_inode.is_some() && b.from_pid == to_a && b.to_pid == Some(a.from_pid) {
                return Some((i, j));
            }
        }
    }
    None
}

fn edge_label(
    edge: &WaitEdge,
    syscalls: &BTreeMap<u32, Option<&str>>,
) -> (&'static str, &'static str, String) {
    let observed = syscalls.get(&edge.from_pid).copied().flatten();
    if let Some(ino) = edge.pipe_inode {
        let fallback = if edge.relation == "pipe_read_blocked" {
            "read"
        } else {
            "write"
        };
        let op = observed.unwrap_or(fallback);
        ("pipe-dependency", "pipe", format!("pipe:{ino} · {op}"))
    } else if edge.relation == "lock_wait" {
        let op = observed.unwrap_or("flock");
        ("lock-dependency", "lock", format!("{op} · lock contention"))
    } else if edge.relation == "fifo_open_wait" {
        let op = observed.unwrap_or("openat");
        ("fifo-dependency", "fifo", format!("{op} · FIFO open"))
    } else {
        let op = observed.unwrap_or("wait");
        ("child-wait", "wait", format!("{op} · wait for child"))
    }
}

struct GraphContext<'a> {
    endpoints: BTreeMap<u32, (usize, &'a str)>,
    chans: BTreeMap<u32, &'a str>,
    syscalls: BTreeMap<u32, Option<&'a str>>,
}

fn render_mutual_cycle(
    out: &mut String,
    edge_ab: &WaitEdge,
    edge_ba: &WaitEdge,
    ctx: &GraphContext<'_>,
) {
    let (_, _, label_ab) = edge_label(edge_ab, &ctx.syscalls);
    let (_, _, label_ba) = edge_label(edge_ba, &ctx.syscalls);
    let wchan_a = ctx
        .chans
        .get(&edge_ab.from_pid)
        .copied()
        .unwrap_or("unknown");
    let wchan_b = ctx
        .chans
        .get(&edge_ba.from_pid)
        .copied()
        .unwrap_or("unknown");
    // Curved two-node deadlock cycle loop (top arc A -> B, bottom arc B -> A).
    write!(
        out,
        r#"<g class="pipe-dependency"><path class="edge pipe cycle" d="M214 96 C332 28 528 28 644 96" marker-end="url(#tip-err)"/>
<text x="430" y="24" class="edge-label">{}</text><text x="430" y="42" class="sub edge-label">wchan {}</text></g>
<g class="pipe-dependency"><path class="edge pipe cycle" d="M646 130 C528 198 332 198 216 130" marker-end="url(#tip-err)"/>
<text x="430" y="196" class="edge-label">{}</text><text x="430" y="214" class="sub edge-label">wchan {}</text></g>
<text x="430" y="117" class="cycle-badge">MUTUAL DEADLOCK</text>"#,
        text(&label_ab),
        short(wchan_a, 45),
        text(&label_ba),
        short(wchan_b, 45),
    )
    .ok();
    endpoint(
        out,
        &ctx.endpoints,
        Some(edge_ab.from_pid),
        &edge_ab.relation,
        8,
        113,
    );
    endpoint(
        out,
        &ctx.endpoints,
        edge_ab.to_pid,
        &edge_ab.relation,
        648,
        113,
    );
}

fn render_linear_edge(out: &mut String, edge: &WaitEdge, y: usize, ctx: &GraphContext<'_>) {
    let (kind, class, label) = edge_label(edge, &ctx.syscalls);
    let marker = match class {
        "pipe" => "tip",
        "lock" | "fifo" => "tip-warn",
        _ => "tip-wait",
    };
    let wchan = ctx.chans.get(&edge.from_pid).copied().unwrap_or("unknown");
    write!(
        out,
        r#"<g class="{kind}" transform="translate(0 {y})"><path class="edge {class}" d="M216 0H642" marker-end="url(#{marker})"/>
<text x="430" y="-10" class="edge-label">{}</text><text x="430" y="19" class="sub edge-label">wchan {}</text>"#,
        text(&label),
        short(wchan, 45)
    )
    .ok();
    endpoint(
        out,
        &ctx.endpoints,
        Some(edge.from_pid),
        &edge.relation,
        8,
        0,
    );
    endpoint(out, &ctx.endpoints, edge.to_pid, &edge.relation, 648, 0);
    out.push_str("</g>");
}

fn graph(out: &mut String, a: &DeadlockAutopsy, nodes: &[Node<'_>]) {
    let explanation = match a.kind.as_str() {
        "pipe_wait_cycle" => "A pipe dependency closes a cycle through a child wait.",
        "pipe_mutual_deadlock" => "Pipe endpoints form a closed dependency cycle.",
        "pipe_stall" => "The opposite end is held open. Non-waiting leaves appear first.",
        "pipe_delay_stall" => "The supervisor delayed reading an output pipe.",
        "lock_contention" => "A descendant blocked acquiring a file lock held by another process.",
        "fifo_open_stall" => {
            "A descendant blocked opening a FIFO with no peer on the opposite end."
        }
        "wait_stall" => "A process was waiting on a child at the deadline.",
        _ => "No pipe, lock, or child wait dependency was identified.",
    };
    let badge_cls = if a.kind.contains("deadlock") || a.kind.contains("cycle") {
        "err"
    } else {
        "warn"
    };
    write!(
        out,
        r#"<section id="autopsy"><div class="bar"><h2>Timeout autopsy</h2><code class="{badge_cls}">{}</code></div><p>{explanation}</p><code class="summary-code">{}</code>"#,
        text(&a.kind),
        text(&a.summary)
    )
    .ok();
    if let Some(hint) = fix_hint(&a.kind) {
        write!(
            out,
            r#"<div class="hint"><small>Fix hint</small><p>{}</p></div>"#,
            text(hint)
        )
        .ok();
    }
    if a.edges.is_empty() {
        out.push_str("</section>");
        return;
    }
    let ctx = GraphContext {
        endpoints: nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.pid, (i, n.name)))
            .collect(),
        chans: a
            .processes
            .iter()
            .map(|p| (p.pid, p.wchan.as_str()))
            .collect(),
        syscalls: a
            .processes
            .iter()
            .map(|p| (p.pid, p.syscall.as_deref()))
            .collect(),
    };
    let mutual = (a.kind == "pipe_mutual_deadlock")
        .then(|| find_mutual_pair(&a.edges))
        .flatten();
    let extra_edges: Vec<&WaitEdge> = a
        .edges
        .iter()
        .enumerate()
        .filter(|&(i, _)| mutual.is_none_or(|(ia, ib)| i != ia && i != ib))
        .map(|(_, e)| e)
        .collect();
    let cycle_height: usize = if mutual.is_some() { 226 } else { 0 };
    let height = cycle_height.saturating_add(extra_edges.len().saturating_mul(82));
    write!(
        out,
        r##"<p>Each arrow points from a blocked process to a peer holder or child. Select either endpoint to inspect it.</p>
<input type="checkbox" id="waits" class="toggle"><label class="toggle-label" for="waits">Dim child waits</label>
<div class="viewport"><svg class="diagram" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 {height}" role="group" aria-label="Wait dependencies">
<defs>
<marker id="tip" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0 0L7 3.5L0 7Z" fill="#6fd19c"/></marker>
<marker id="tip-err" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0 0L7 3.5L0 7Z" fill="#ef7467"/></marker>
<marker id="tip-warn" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0 0L7 3.5L0 7Z" fill="#e2bd6d"/></marker>
<marker id="tip-wait" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto"><path d="M0 0L7 3.5L0 7Z" fill="#a6a6a6"/></marker>
</defs>"##
    )
    .ok();
    if let Some((ia, ib)) = mutual
        && let (Some(edge_ab), Some(edge_ba)) = (a.edges.get(ia), a.edges.get(ib))
    {
        render_mutual_cycle(out, edge_ab, edge_ba, &ctx);
    }
    for (row_idx, edge) in extra_edges.iter().enumerate() {
        let y = cycle_height
            .saturating_add(row_idx.saturating_mul(82))
            .saturating_add(41);
        render_linear_edge(out, edge, y, &ctx);
    }
    out.push_str("</svg></div></section>");
}

pub(crate) fn render(r: &Report, opts: &Options) -> String {
    let mut out = HEAD.to_owned();
    header(&mut out, r);
    let name = opts.demo_label.clone().unwrap_or_else(|| {
        opts.command
            .first()
            .and_then(|s| Path::new(s).file_name())
            .map_or_else(|| "command".into(), |s| proc_text(s.as_encoded_bytes()))
    });
    let mut nodes = vec![root(r, &name)];
    if let Some(a) = &r.deadlock_autopsy {
        for p in &a.processes {
            if p.pid == r.command_pid {
                if let Some(first) = nodes.first_mut() {
                    *first = blocked(r, p, a.detected);
                }
            } else {
                nodes.push(blocked(r, p, a.detected));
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
    out.push_str(
        r##"</ol></details><footer><span>Snapshots cover observed processes only. Short-lived descendants may be absent.</span><a href="#top">Back to top ↑</a></footer></main></body></html>
"##,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vein_html_renders_curved_mutual_cycle_root_timeout_hint_and_observed_syscall() {
        let mut opts = Options::new();
        opts.command = vec!["python3".into(), "examples/pipe_deadlock.py".into()];
        let r = Report {
            command_pid: 100,
            timed_out: true,
            timeout_ms: Some(1000),
            deadlock_autopsy: Some(DeadlockAutopsy {
                detected: true,
                kind: "pipe_mutual_deadlock".into(),
                summary: "cycle".into(),
                pipes: vec![111, 222],
                processes: vec![
                    BlockedProc {
                        starttime: 1,
                        pid: 100,
                        ppid: 1,
                        comm: "python3".into(),
                        state: 'S',
                        syscall: Some("write".into()),
                        syscall_fd: Some(4),
                        wait_target_pid: None,
                        blocked_pipe_inode: Some(111),
                        wchan: "anon_pipe_write".into(),
                        pipe_read_inodes: vec![222],
                        pipe_write_inodes: vec![111],
                    },
                    BlockedProc {
                        starttime: 1,
                        pid: 101,
                        ppid: 100,
                        comm: "cat".into(),
                        state: 'S',
                        syscall: Some("vmsplice".into()),
                        syscall_fd: Some(1),
                        wait_target_pid: None,
                        blocked_pipe_inode: Some(222),
                        wchan: "pipe_wait_writable".into(),
                        pipe_read_inodes: vec![111],
                        pipe_write_inodes: vec![222],
                    },
                ],
                edges: vec![
                    WaitEdge {
                        from_pid: 100,
                        to_pid: Some(101),
                        relation: "pipe_write_blocked".into(),
                        pipe_inode: Some(111),
                    },
                    WaitEdge {
                        from_pid: 101,
                        to_pid: Some(100),
                        relation: "pipe_write_blocked".into(),
                        pipe_inode: Some(222),
                    },
                ],
            }),
            ..Report::default()
        };
        let page = render(&r, &opts);
        // Thulite Vein tokens + wordmark + starfield
        assert!(page.contains("--ground:#000000"));
        assert!(page.contains(r#"viewBox="0 0 544 142""#));
        assert!(page.contains(r##"fill="#ff2e88""##));
        assert!(page.contains(r#"class="sky""#));
        assert!(page.contains(r#"class="product">SUBREAP<"#));
        // Root timeout badge uses warning `.root.timeout` (amber), not green `.root`.
        assert!(page.contains(r#"class="node root timeout""#));
        // Curved cycle loop + fix hint + observed syscall (`vmsplice`, not hardcoded `write`).
        assert!(page.contains("MUTUAL DEADLOCK"));
        assert!(page.contains("C332 28 528 28 644 96"));
        assert!(page.contains("use communicate() or a separate reader thread"));
        assert!(page.contains("pipe:222 · vmsplice"));
        assert!(page.contains("pipe:111 · write"));
    }
}
