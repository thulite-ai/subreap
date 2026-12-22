//! Static offline HTML report in the Thulite "Vein" aesthetic, matching
//! `scopedrift`'s calm, architectural monochrome layout: pure `#000000` OLED
//! ground, sparse static starfield, subtle SVG grain, embedded Space Grotesk
//! and `JetBrains` Mono (SIL OFL 1.1), sticky obsidian glass bar, single-row
//! verdict bar, and calm `1px` hairline SVG diagrams.
//!
//! Dynamic text is confined to escaped text nodes. Fragment IDs are numeric.
//! Zero JavaScript, zero external requests, strict Content-Security-Policy.

mod resources;

use crate::cli::Options;
use crate::html_fonts::{JETBRAINS_MONO_WOFF2_B64, SPACE_GROTESK_WOFF2_B64};
use crate::report::{
    BlockedProc, DeadlockAutopsy, Leak, Report, State, WaitEdge, escape_controls, escape_human,
    format_resource_summary, proc_text,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

const HEAD_PRE_FONTS: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; font-src data:; img-src data:; base-uri 'none'; form-action 'none'">
<title>subreap · Thulite</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Ccircle cx='16' cy='16' r='10' fill='%23ff2e88'/%3E%3C/svg%3E">
<style>
"#;

const HEAD_POST_FONTS: &str = r##"
:root{
  color-scheme:dark;
  --ink-0:#000000;
  --ink-1:#070709;
  --surface:rgb(12 12 15 / 0.84);
  --surface-solid:#09090c;
  --surface-hover:rgb(22 22 27 / 0.92);
  --line:rgb(255 255 255 / 0.09);
  --line-strong:rgb(255 255 255 / 0.18);
  --calcite:#f3f3f3;
  --calcite-2:#b4b4b4;
  --hornblende:#a6a6a6;
  --thulite:#ff2e88;
  --selection:#282828;
  --fail:#ef7467;
  --pass:#6fd19c;
  --open:#e2bd6d;
  --font-sans:"Space Grotesk",ui-sans-serif,system-ui,-apple-system,sans-serif;
  --font-mono:"JetBrains Mono",ui-monospace,"SF Mono",Menlo,Consolas,monospace;
  --ease-out:cubic-bezier(0.2,0.8,0.2,1);
}
*{box-sizing:border-box;font-variant-ligatures:no-contextual!important}
::selection{background:var(--selection);color:var(--calcite)}
:focus-visible{outline:2px solid var(--thulite);outline-offset:3px;border-radius:3px}
html,body{
  margin:0;
  min-height:100%;
  background:var(--ink-0);
  color:var(--calcite);
  font:400 16px/1.55 var(--font-sans);
  -webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;
}
.sky{position:fixed;inset:0;width:100%;height:100%;z-index:0;pointer-events:none}
.grain{position:fixed;inset:0;width:100%;height:100%;z-index:1;pointer-events:none;opacity:.032;mix-blend-mode:overlay}
.bar,.top,main,footer{position:relative;z-index:2}
.bar{
  position:sticky;
  top:0;
  z-index:10;
  border-bottom:1px solid var(--line);
  background:rgb(0 0 0 / 0.72);
  backdrop-filter:blur(10px);
  -webkit-backdrop-filter:blur(10px);
}
.bar-inner,.top,main,footer{max-width:1180px;margin-inline:auto;padding-inline:28px}
.bar-inner{display:flex;align-items:center;justify-content:space-between;min-height:60px;gap:16px}
.brand{display:flex;align-items:center;gap:14px}
.mark{display:block;height:22px;width:auto}
.sep{width:1px;height:18px;background:var(--line-strong)}
.product{font:500 0.8125rem/1 var(--font-mono);letter-spacing:.14em;text-transform:uppercase;color:var(--calcite-2)}
.bar-links{display:flex;flex-wrap:wrap;align-items:center;gap:0 20px}
section[id],#timeline{scroll-margin-top:76px}
.bar-links a{
  color:var(--hornblende);
  font:400 0.8125rem/1 var(--font-mono);
  letter-spacing:.04em;
  text-decoration:none;
  padding-bottom:3px;
  border-bottom:1px solid transparent;
  transition:color 160ms var(--ease-out),border-color 280ms var(--ease-out);
}
.bar-links a:hover,.bar-links a:focus-visible{color:var(--calcite);border-bottom-color:var(--thulite)}
.top{padding-top:36px}
.eyebrow{margin:0 0 10px;font:400 0.75rem/1.4 var(--font-mono);letter-spacing:.12em;text-transform:uppercase;color:var(--hornblende)}
h1{margin:0;font-size:clamp(2rem,3.2vw,2.65rem);font-weight:500;line-height:1.06;letter-spacing:-.03em;color:var(--calcite)}
.period{color:var(--thulite);margin-left:1px}
.lead{margin:10px 0 24px;max-width:74ch;font-size:0.975rem;color:var(--hornblende)}
.verdict{
  display:flex;
  flex-wrap:wrap;
  align-items:center;
  gap:6px 18px;
  padding:14px 18px;
  border:1px solid var(--line);
  border-radius:8px;
  background:var(--surface);
}
.verdict p{margin:0}
.status{font:600 0.95rem/1.2 var(--font-mono);letter-spacing:.05em;text-transform:uppercase}
.status.ok{color:var(--pass)}
.status.warn{color:var(--open)}
.status.err{color:var(--fail)}
.counts{font:400 0.83rem/1.45 var(--font-mono);font-variant-numeric:tabular-nums;color:var(--calcite-2);overflow-wrap:anywhere}
.warn{color:var(--open)}.err{color:var(--fail)}.ok{color:var(--pass)}
section,article,details{
  margin-top:20px;
  padding:20px 22px;
  border:1px solid var(--line);
  border-radius:8px;
  background:var(--surface);
}
.panel-head{display:flex;flex-wrap:wrap;align-items:flex-start;justify-content:space-between;gap:12px 20px}
h2{margin:0;font:500 1.05rem/1.35 var(--font-sans);letter-spacing:-.015em;color:var(--calcite)}
.panel-sub{margin:4px 0 0;font-size:0.875rem;color:var(--hornblende)}
.pill-bar{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.sr-toggle{position:absolute;opacity:0;width:1px;height:1px;margin:0;pointer-events:none}
.pill{
  display:inline-flex;
  align-items:center;
  min-height:32px;
  padding:4px 12px;
  border:1px solid var(--line);
  border-radius:6px;
  background:var(--surface-solid);
  color:var(--calcite-2);
  font:400 0.8rem/1 var(--font-mono);
  letter-spacing:.02em;
  cursor:pointer;
  user-select:none;
  transition:border-color 160ms var(--ease-out),background-color 160ms var(--ease-out),color 160ms var(--ease-out);
}
.pill:hover{border-color:var(--line-strong);background:var(--surface-hover);color:var(--calcite)}
#zoom:checked~.panel-head .pill-zoom,
#all:checked~.panel-head .pill-all,
#waits:checked~.panel-head .pill-waits{
  border-color:rgb(255 255 255 / 0.42);
  background:rgb(255 255 255 / 0.08);
  color:var(--calcite);
}
#zoom:focus-visible~.panel-head .pill-zoom,
#all:focus-visible~.panel-head .pill-all,
#waits:focus-visible~.panel-head .pill-waits{
  outline:2px solid var(--thulite);
  outline-offset:3px;
}
.kind-tag{font:500 0.8rem/1.2 var(--font-mono);letter-spacing:.03em;padding:5px 10px;border:1px solid var(--line);border-radius:6px;background:var(--surface-solid)}
.summary-code{
  display:block;
  margin-top:14px;
  padding:12px 14px;
  border:1px solid var(--line);
  border-radius:6px;
  background:rgb(0 0 0 / 0.55);
  font:400 12.5px/1.6 var(--font-mono);
  color:var(--calcite);
  white-space:pre-wrap;
  overflow-wrap:anywhere;
}
.hint{
  margin-top:12px;
  padding:12px 16px;
  border:1px solid var(--line);
  border-radius:6px;
  background:rgb(0 0 0 / 0.45);
}
.hint small{display:block;font:500 0.72rem/1.4 var(--font-mono);letter-spacing:.1em;text-transform:uppercase;color:var(--open);margin-bottom:4px}
.hint p{margin:0;font-size:0.9rem;color:var(--calcite-2)}
.viewport{overflow:auto;margin-top:16px;padding:4px 0}
.diagram{display:block;width:100%;height:auto;min-width:var(--w)}
.diagram text{font:400 12.5px var(--font-mono);fill:var(--calcite);white-space:pre}
.diagram .sub{font-size:11.5px;fill:var(--hornblende)}
.diagram .strong{font-weight:500;fill:var(--calcite)}
.diagram .pid-label{font-size:12px;fill:var(--hornblende)}
.diagram .cycle-badge{font:500 10.5px var(--font-mono);letter-spacing:.14em;fill:var(--fail);text-anchor:middle}
.diagram rect{fill:var(--surface-solid);stroke:rgb(255 255 255 / 0.14);stroke-width:1}
.diagram .dot-ok{fill:var(--pass)}.diagram .dot-warn{fill:var(--open)}.diagram .dot-err{fill:var(--fail)}.diagram .dot-dim{fill:#666670}
.diagram .root .tag{fill:var(--pass)}
.diagram .root.timeout .tag,.diagram .waiting .tag{fill:var(--open)}
.diagram .root.failed .tag,.diagram .orphan .tag,.diagram .survivor .tag,.diagram .blocked .tag{fill:var(--fail)}
.diagram .sleeping .tag{fill:var(--hornblende)}
.diagram .external rect{stroke-dasharray:4 4;stroke:rgb(255 255 255 / 0.16)}
.diagram .branch,.diagram .edge{stroke:rgb(255 255 255 / 0.2);stroke-width:1.25;fill:none}
.diagram .adopted{stroke-dasharray:4 4;stroke:rgb(239 116 103 / 0.48)}
.diagram .edge.pipe{stroke:var(--pass);stroke-width:1.5}
.diagram .edge.pipe.cycle{stroke:var(--fail);stroke-width:1.5}
.diagram .edge.lock,.diagram .edge.fifo{stroke:var(--open);stroke-width:1.5}
.diagram .edge.wait{stroke:rgb(255 255 255 / 0.34);stroke-width:1.25;stroke-dasharray:4 4}
.diagram .edge-label{text-anchor:middle;fill:var(--calcite);font-size:11.5px}
.diagram a{text-decoration:none}
.diagram a:hover rect,.diagram a:focus rect,.diagram g:target rect{fill:#131318;stroke:rgb(255 255 255 / 0.4)}
article{display:none;margin-top:12px;padding:16px 18px;background:rgb(0 0 0 / 0.55);scroll-margin:76px}
article:target,#all:checked~article{display:block}
article:target{border-color:var(--line-strong)}
.art-head{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:8px 16px}
.art-head a{color:var(--hornblende);font:400 0.78rem/1 var(--font-mono);text-decoration:none;border-bottom:1px solid transparent;padding-bottom:2px}
.art-head a:hover,.art-head a:focus-visible{color:var(--calcite);border-bottom-color:var(--thulite)}
.art-sub{margin:6px 0 12px;font:400 0.84rem/1.5 var(--font-mono);color:var(--calcite-2);overflow-wrap:anywhere}
dl{display:grid;grid-template-columns:minmax(120px,20%) 1fr;gap:6px 16px;margin:0}
dt{font:400 0.75rem/1.6 var(--font-mono);letter-spacing:.08em;text-transform:uppercase;color:var(--hornblende)}
dd{margin:0;font:400 0.82rem/1.6 var(--font-mono);color:var(--calcite);white-space:pre-wrap;overflow-wrap:anywhere}
#zoom:checked~.viewport .diagram{width:145%;min-width:calc(1.45*var(--w))}
#waits:checked~.viewport .child-wait{opacity:.18}
summary{cursor:pointer;list-style:none;font:500 0.95rem/1.3 var(--font-sans);color:var(--calcite);display:flex;align-items:center;justify-content:space-between}
#resources details{margin-top:10px;padding:12px 16px;background:var(--ink-0)}
#resources summary{gap:12px;overflow-wrap:anywhere;line-height:1.5}
#resources summary::after{content:"+";color:var(--calcite-2)}
#resources details[open] summary::after{content:"−";color:var(--thulite)}
#resources .pair{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin:14px 0}
#resources .pair div{font:400 13px/1.6 var(--font-mono);overflow-wrap:anywhere}
#resources .pair b{display:block;font:500 13px/1.6 var(--font-sans);color:var(--hornblende)}
#resources a{color:var(--calcite);text-underline-offset:4px;text-decoration-color:var(--thulite)}
#resources li{list-style:none;position:relative}
#resources li:before{content:"";position:absolute;left:-16px;top:12px;width:6px;height:6px;border-radius:50%;background:var(--thulite)}
@media(max-width:520px){#resources .pair{grid-template-columns:1fr;gap:8px}}
summary::-webkit-details-marker{display:none}
summary span{font:400 0.78rem/1 var(--font-mono);color:var(--hornblende)}
ol{padding-left:20px;margin:14px 0 0;border-top:1px solid var(--line);padding-top:12px}
li{padding:4px 0;color:var(--calcite-2);font-size:0.875rem;overflow-wrap:anywhere}
li code{font:400 0.8rem/1.5 var(--font-mono);font-variant-numeric:tabular-nums;color:var(--hornblende);margin-right:14px}
footer{padding-bottom:52px}
.foot-inner{
  margin-top:32px;
  padding-top:18px;
  border-top:1px solid var(--line);
  display:flex;
  flex-wrap:wrap;
  gap:10px 20px;
  justify-content:space-between;
  align-items:center;
  font-size:0.84rem;
  color:var(--hornblende);
}
.foot-inner a{color:var(--hornblende);font:400 0.8rem/1 var(--font-mono);text-decoration:none;border-bottom:1px solid transparent;padding-bottom:2px}
.foot-inner a:hover,.foot-inner a:focus-visible{color:var(--calcite);border-bottom-color:var(--thulite)}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
@media (prefers-reduced-transparency:reduce){
  .grain{display:none}
  .bar{backdrop-filter:none;-webkit-backdrop-filter:none;background:var(--ink-0)}
  section,article,details,.verdict{background:var(--surface-solid)}
}
@media (prefers-contrast:more){
  :root{--line:rgb(255 255 255 / 0.24);--line-strong:rgb(255 255 255 / 0.42);--calcite-2:#d6d6d6;--hornblende:#c4c4c4}
}
@media (max-width:760px){
  .bar-inner,.top,main,footer{padding-inline:16px}
  .bar{position:relative}
  .bar-inner{flex-direction:column;align-items:flex-start;gap:2px;padding-top:14px}
  .bar-links{gap:0 16px}
  .bar-links a{display:flex;align-items:center;min-height:44px;letter-spacing:0}
  section[id],#timeline,article{scroll-margin-top:12px}
  .top{padding-top:24px}
  section,details{padding:16px}
  dl{grid-template-columns:1fr;gap:2px}
  dd{margin-bottom:8px}
}
@media print{
  .sky,.grain{display:none}
  .bar{position:static;background:var(--ink-0);backdrop-filter:none}
  article{display:block}
  .viewport{overflow:visible}
  .diagram{min-width:0}
  section,article,details,.verdict{background:var(--surface-solid)}
}
</style></head><body>
<svg class="sky" viewBox="0 0 1600 1000" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
<circle cx="58" cy="48" r="1.0" fill="#e6e6e6" opacity="0.28"/>
<circle cx="142" cy="96" r="1.4" fill="#e6e6e6" opacity="0.48"/>
<circle cx="218" cy="162" r="1.5" fill="#e6e6e6" opacity="0.54"/>
<circle cx="294" cy="42" r="0.9" fill="#e6e6e6" opacity="0.24"/>
<circle cx="368" cy="118" r="1.2" fill="#e6e6e6" opacity="0.38"/>
<circle cx="446" cy="64" r="1.6" fill="#e6e6e6" opacity="0.58"/>
<circle cx="522" cy="154" r="1.0" fill="#e6e6e6" opacity="0.26"/>
<circle cx="604" cy="82" r="1.3" fill="#e6e6e6" opacity="0.44"/>
<circle cx="688" cy="36" r="1.7" fill="#e6e6e6" opacity="0.62"/>
<circle cx="764" cy="134" r="1.1" fill="#e6e6e6" opacity="0.30"/>
<circle cx="848" cy="68" r="0.9" fill="#e6e6e6" opacity="0.22"/>
<circle cx="932" cy="112" r="1.4" fill="#e6e6e6" opacity="0.46"/>
<circle cx="1018" cy="48" r="1.2" fill="#e6e6e6" opacity="0.36"/>
<circle cx="1096" cy="146" r="1.6" fill="#e6e6e6" opacity="0.56"/>
<circle cx="1184" cy="74" r="1.0" fill="#e6e6e6" opacity="0.28"/>
<circle cx="1262" cy="132" r="1.5" fill="#e6e6e6" opacity="0.52"/>
<circle cx="1348" cy="54" r="1.1" fill="#e6e6e6" opacity="0.34"/>
<circle cx="1432" cy="108" r="1.7" fill="#e6e6e6" opacity="0.64"/>
<circle cx="1526" cy="62" r="1.2" fill="#e6e6e6" opacity="0.40"/>
<circle cx="1568" cy="176" r="0.9" fill="#e6e6e6" opacity="0.24"/>
<circle cx="46" cy="248" r="1.3" fill="#e6e6e6" opacity="0.44"/>
<circle cx="128" cy="312" r="1.0" fill="#e6e6e6" opacity="0.26"/>
<circle cx="242" cy="264" r="1.6" fill="#e6e6e6" opacity="0.54"/>
<circle cx="334" cy="218" r="0.9" fill="#e6e6e6" opacity="0.20"/>
<circle cx="478" cy="242" r="1.2" fill="#e6e6e6" opacity="0.32"/>
<circle cx="642" cy="214" r="1.0" fill="#e6e6e6" opacity="0.24"/>
<circle cx="816" cy="238" r="1.4" fill="#e6e6e6" opacity="0.38"/>
<circle cx="994" cy="206" r="1.1" fill="#e6e6e6" opacity="0.28"/>
<circle cx="1162" cy="246" r="1.5" fill="#e6e6e6" opacity="0.46"/>
<circle cx="1318" cy="216" r="1.0" fill="#e6e6e6" opacity="0.26"/>
<circle cx="1446" cy="278" r="1.3" fill="#e6e6e6" opacity="0.42"/>
<circle cx="1548" cy="336" r="1.7" fill="#e6e6e6" opacity="0.60"/>
<circle cx="82" cy="414" r="1.5" fill="#e6e6e6" opacity="0.50"/>
<circle cx="174" cy="468" r="0.9" fill="#e6e6e6" opacity="0.22"/>
<circle cx="286" cy="396" r="1.1" fill="#e6e6e6" opacity="0.30"/>
<circle cx="512" cy="428" r="1.0" fill="#e6e6e6" opacity="0.22"/>
<circle cx="748" cy="382" r="1.2" fill="#e6e6e6" opacity="0.26"/>
<circle cx="1064" cy="412" r="0.9" fill="#e6e6e6" opacity="0.20"/>
<circle cx="1296" cy="386" r="1.3" fill="#e6e6e6" opacity="0.36"/>
<circle cx="1418" cy="458" r="1.6" fill="#e6e6e6" opacity="0.52"/>
<circle cx="1562" cy="494" r="1.1" fill="#e6e6e6" opacity="0.34"/>
<circle cx="38" cy="564" r="1.2" fill="#e6e6e6" opacity="0.38"/>
<circle cx="116" cy="618" r="1.7" fill="#e6e6e6" opacity="0.62"/>
<circle cx="224" cy="548" r="1.0" fill="#e6e6e6" opacity="0.26"/>
<circle cx="394" cy="592" r="1.3" fill="#e6e6e6" opacity="0.34"/>
<circle cx="672" cy="564" r="0.9" fill="#e6e6e6" opacity="0.20"/>
<circle cx="918" cy="608" r="1.1" fill="#e6e6e6" opacity="0.26"/>
<circle cx="1214" cy="556" r="1.4" fill="#e6e6e6" opacity="0.40"/>
<circle cx="1386" cy="612" r="1.0" fill="#e6e6e6" opacity="0.28"/>
<circle cx="1512" cy="586" r="1.5" fill="#e6e6e6" opacity="0.48"/>
<circle cx="54" cy="724" r="1.6" fill="#e6e6e6" opacity="0.54"/>
<circle cx="168" cy="778" r="1.1" fill="#e6e6e6" opacity="0.32"/>
<circle cx="292" cy="712" r="1.4" fill="#e6e6e6" opacity="0.44"/>
<circle cx="468" cy="756" r="0.9" fill="#e6e6e6" opacity="0.24"/>
<circle cx="614" cy="728" r="1.2" fill="#e6e6e6" opacity="0.34"/>
<circle cx="792" cy="768" r="1.5" fill="#e6e6e6" opacity="0.46"/>
<circle cx="964" cy="734" r="1.0" fill="#e6e6e6" opacity="0.26"/>
<circle cx="1142" cy="774" r="1.3" fill="#e6e6e6" opacity="0.40"/>
<circle cx="1328" cy="718" r="1.6" fill="#e6e6e6" opacity="0.56"/>
<circle cx="1476" cy="762" r="1.1" fill="#e6e6e6" opacity="0.34"/>
<circle cx="1564" cy="704" r="1.4" fill="#e6e6e6" opacity="0.46"/>
<circle cx="76" cy="912" r="1.3" fill="#e6e6e6" opacity="0.40"/>
<circle cx="212" cy="868" r="1.0" fill="#e6e6e6" opacity="0.28"/>
<circle cx="386" cy="934" r="1.5" fill="#e6e6e6" opacity="0.50"/>
<circle cx="554" cy="884" r="1.1" fill="#e6e6e6" opacity="0.30"/>
<circle cx="718" cy="948" r="1.7" fill="#e6e6e6" opacity="0.65"/>
<circle cx="884" cy="896" r="0.9" fill="#e6e6e6" opacity="0.22"/>
<circle cx="1046" cy="942" r="1.4" fill="#e6e6e6" opacity="0.46"/>
<circle cx="1224" cy="886" r="1.2" fill="#e6e6e6" opacity="0.36"/>
<circle cx="1378" cy="952" r="1.6" fill="#e6e6e6" opacity="0.58"/>
<circle cx="1518" cy="916" r="1.1" fill="#e6e6e6" opacity="0.34"/>
</svg>
<svg class="grain" aria-hidden="true">
<filter id="thulite-grain"><feTurbulence type="fractalNoise" baseFrequency="0.80" numOctaves="3" stitchTiles="stitch"/></filter>
<rect width="100%" height="100%" filter="url(#thulite-grain)"/>
</svg>"##;

/// Official Thulite warm-grotesk lowercase wordmark (`viewBox="0 0 544 142"`)
/// with a single `#ff2e88` pink dot over the `i`.
const WORDMARK: &str = r##"<svg class="mark" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 544 142" role="img" aria-label="thulite">
<g fill="#f3f3f3" fill-rule="evenodd">
<path d="M14 20Q14 17 17 17H39Q42 17 42 20V41H64Q67 41 67 44V63Q67 66 64 66H42V98Q42 113 57 113Q62 113 67 111V137Q60 140 52 140Q14 140 14 102V66H3Q0 66 0 63V44Q0 41 3 41H14Z"/>
<path d="M82 2H107Q109 2 109 4V53Q122 39 140 39Q175 39 175 81V138H147V85Q147 64 129 64Q109 64 109 85V138H80V4Q80 2 82 2Z"/>
<path d="M190 41H214Q217 41 217 44V96Q217 117 237 117Q257 117 257 96V44Q257 41 260 41H284V138H258V126Q246 141 228 141Q189 141 189 100V44Q189 41 190 41Z"/>
<path d="M299 2H324Q326 2 326 4V136Q326 138 324 138H299Q297 138 297 136V4Q297 2 299 2Z"/>
<path d="M341 41H366Q368 41 368 43V136Q368 138 366 138H341Q339 138 339 136V43Q339 41 341 41Z"/>
<path d="M393 20Q393 17 396 17H418Q421 17 421 20V41H443Q446 41 446 44V63Q446 66 443 66H421V98Q421 113 436 113Q441 113 446 111V137Q439 140 431 140Q393 140 393 102V66H382Q379 66 379 63V44Q379 41 382 41H393Z"/>
<path d="M544 98H476Q479 117 499 117Q513 117 522 107L540 123Q525 142 499 142Q450 142 450 91Q450 39 497 39Q544 39 544 90ZM476 79H516Q512 63 497 63Q481 63 476 79Z"/>
</g>
<circle cx="353.5" cy="15.5" r="15.5" fill="#ff2e88"/>
</svg>"##;

fn push_head(out: &mut String) {
    out.push_str(HEAD_PRE_FONTS);
    write!(
        out,
        "@font-face{{font-family:\"Space Grotesk\";font-style:normal;font-weight:300 700;font-display:swap;src:url(\"data:font/woff2;base64,{SPACE_GROTESK_WOFF2_B64}\") format(\"woff2\")}}\n\
         @font-face{{font-family:\"JetBrains Mono\";font-style:normal;font-weight:100 800;font-display:swap;src:url(\"data:font/woff2;base64,{JETBRAINS_MONO_WOFF2_B64}\") format(\"woff2\")}}"
    )
    .ok();
    out.push_str(HEAD_POST_FONTS);
}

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

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Compact RSS for SVG node subtitles (`3.2 MiB` / `512 KiB`).
#[allow(
    clippy::integer_division,
    reason = "converting KiB to decimal tenths of MiB for compact SVG labels"
)]
fn format_rss_compact(kib: u64) -> String {
    if kib < 1024 {
        return format!("{kib} KiB");
    }
    let tenths = kib.saturating_mul(10).saturating_add(512) >> 10;
    let whole = tenths / 10;
    let frac = tenths.saturating_sub(whole.saturating_mul(10));
    format!("{whole}.{frac} MiB")
}

fn cgroup_inline_label(r: &Report) -> String {
    match &r.cgroup {
        Some(cg) if cg.active => format!("cgroup v2 {} (active)", text(&cg.mode)),
        Some(cg) => format!("cgroup v2 {} (inactive)", text(&cg.mode)),
        None => String::from("cgroup v2 off"),
    }
}

fn header(out: &mut String, r: &Report, has_resources: bool) {
    let (title, lead, color) = if r.timed_out {
        (
            "Command timed out",
            "Wall-clock limit expired; blocked syscalls, kernel wait channels, pipes, and locks were snapshotted before cleanup.",
            "warn",
        )
    } else if !r.leaks.is_empty() {
        (
            "Process leak",
            "The command exited and left descendant processes behind. Select a process to inspect held descriptors and status.",
            "err",
        )
    } else if r.exit_code() != 0 {
        (
            "Command failed",
            "The supervised command exited non-zero. Observed descendants and cleanup status are recorded below.",
            "err",
        )
    } else {
        (
            "Clean exit",
            "The supervised command exited cleanly with no surviving descendants or unreaped zombies.",
            "ok",
        )
    };
    let cg_eyebrow = cgroup_inline_label(r);
    write!(
        out,
        r#"<nav class="bar" aria-label="Thulite"><div class="bar-inner"><div class="brand">{WORDMARK}<span class="sep" aria-hidden="true"></span><span class="product">SUBREAP</span></div><div class="bar-links">"#
    )
    .ok();
    if has_resources {
        out.push_str(r##"<a href="#resources">Resources</a>"##);
    }
    out.push_str(r##"<a href="#tree">Process tree</a>"##);
    if r.deadlock_autopsy.is_some() {
        out.push_str(r##"<a href="#autopsy">Wait graph</a>"##);
    }
    write!(
        out,
        r##"<a href="#timeline">Timeline</a></div></div></nav>
<header class="top" id="top"><p class="eyebrow">{cg_eyebrow} · offline report</p><h1>{title}<span class="period" aria-hidden="true">.</span></h1><p class="lead">{lead}</p></header>
<main><div class="verdict"><p class="status {color}">EXIT {}</p><p class="counts">"##,
        r.exit_code(),
    )
    .ok();
    let cg_short = match &r.cgroup {
        Some(cg) if cg.active => format!("cgroup {}", text(&cg.mode)),
        Some(cg) => format!("cgroup {} inactive", text(&cg.mode)),
        None => String::from("cgroup off"),
    };
    if r.timed_out {
        write!(
            out,
            "{} killed · {} reaped · {} survivor{} · {} ms · {cg_short}",
            r.killed,
            r.reaped,
            r.survivors,
            plural(r.survivors),
            r.elapsed_ms,
        )
        .ok();
    } else {
        write!(
            out,
            "{} live leak{} · {} zombie{} · {} reaped · {} survivor{} · {} ms · {cg_short}",
            r.leaked_live(),
            plural(r.leaked_live()),
            r.leaked_zombies(),
            plural(r.leaked_zombies()),
            r.reaped,
            r.survivors,
            plural(r.survivors),
            r.elapsed_ms,
        )
        .ok();
    }
    if let Some(cg) = &r.cgroup
        && let Some(path) = &cg.leftover_cgroup_path
    {
        write!(
            out,
            r#" · <span class="warn">leftover_cgroup_path={}</span>"#,
            text(path)
        )
        .ok();
    }
    out.push_str("</p></div>");
}

struct Node<'a> {
    pid: u32,
    parent: Option<u32>,
    name: &'a str,
    class: &'static str,
    dot_class: &'static str,
    status: String,
    card_summary: String,
    detail_summary: String,
    facts: Vec<(&'static str, String)>,
}

fn root<'a>(r: &Report, name: &'a str) -> Node<'a> {
    let (status, class, dot_class) = if r.timed_out {
        ("timed out".into(), "root timeout", "dot-warn")
    } else if let Some(signal) = r.command_signal {
        (format!("signal {signal}"), "root failed", "dot-err")
    } else if let Some(code) = r.command_exit {
        if code == 0 {
            (format!("exit {code}"), "root", "dot-ok")
        } else {
            (format!("exit {code}"), "root failed", "dot-err")
        }
    } else {
        ("timed out".into(), "root timeout", "dot-warn")
    };
    Node {
        pid: r.command_pid,
        parent: None,
        name,
        class,
        dot_class,
        status,
        card_summary: "Supervised command".into(),
        detail_summary: "Supervised command".into(),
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
    let mut card_parts = Vec::new();
    let mut detail_parts = vec!["Orphan".into()];
    let mut facts = Vec::new();
    if opts.resources
        && let Some(res) = &leak.resources
    {
        if res.stdio_closed {
            card_parts.push("closed stdio".into());
        } else if res.stdio_dev_null {
            card_parts.push("stdio -> /dev/null".into());
        }
        if let Some(kib) = res.rss_kib {
            card_parts.push(format_rss_compact(kib));
        }
        if !res.listening_ports.is_empty() {
            card_parts.push(res.listening_ports.join(", "));
        } else if res.open_sockets > 0 {
            card_parts.push(format!(
                "{} socket{}",
                res.open_sockets,
                plural(res.open_sockets)
            ));
        }
        if res.open_locks > 0 {
            if res.flock_locks == res.open_locks {
                card_parts.push(format!(
                    "{} flock{}",
                    res.flock_locks,
                    plural(res.flock_locks)
                ));
            } else {
                card_parts.push(format!("{} lock{}", res.open_locks, plural(res.open_locks)));
            }
        }
        if res.gpu_devices > 0 {
            card_parts.push(format!("{} GPU", res.gpu_devices));
        }
        if res.deleted_files > 0 {
            card_parts.push(format!("{} deleted", res.deleted_files));
        }
        if res.inherited_fds > 0 {
            card_parts.push(format!(
                "{} FDs (+{} inherited)",
                res.open_fds, res.inherited_fds
            ));
        } else {
            card_parts.push(format!("{} FDs", res.open_fds));
        }
        let full_res = format_resource_summary(res);
        detail_parts.push(full_res.clone());
        facts.push(("Resources", full_res));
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
    } else {
        card_parts.push("Orphan".into());
    }
    if !leak.metadata_complete {
        detail_parts.push("Partial metadata".into());
    }
    if let Some(test) = &leak.attributed_test {
        detail_parts.push(format!("Advisory test {test}"));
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
        dot_class: "dot-err",
        status,
        card_summary: card_parts.join(" · "),
        detail_summary: detail_parts.join(" · "),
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
            node.dot_class = "dot-dim";
            node.status = "sleeping".into();
        } else if matches!(p.syscall.as_deref(), Some("wait4" | "waitid"))
            && p.blocked_pipe_inode.is_none()
        {
            node.class = "waiting";
            node.dot_class = "dot-warn";
            node.status = "waiting".into();
        } else {
            node.class = "blocked";
            node.dot_class = "dot-err";
            node.status = "at timeout".into();
        }
    }
    if r.live_after.contains(&(p.pid, p.starttime)) {
        node.class = "survivor";
        node.dot_class = "dot-err";
        node.status = "still running".into();
    }
    let sc = match (p.syscall.as_deref(), p.syscall_fd) {
        (Some(name), Some(fd)) => format!("{name}(fd={fd})"),
        (Some(name), None) => name.to_owned(),
        (None, _) => String::from("unknown syscall"),
    };
    let mut summary = format!("{sc} · wchan {}", p.wchan);
    if let Some(ino) = p.blocked_pipe_inode {
        write!(summary, " · pipe:{ino}").ok();
    }
    node.card_summary.clone_from(&summary);
    node.detail_summary = summary;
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

/// Calm, readable cards with `56 px` per-depth indentation and a `980 px`
/// minimum `viewBox` width so `12.5 px` SVG monospace renders at native 1:1
/// scale matching the page body on desktop screens.
const STEP: usize = 56;
const ROW: usize = 80;
const CARD_WIDTH: usize = 760;
const MIN_VIEWBOX_WIDTH: usize = 980;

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
            parent_y: 40,
            adopted: first != 0,
        }];
        while let Some(row) = stack.pop() {
            if !seen.insert(row.index) {
                continue;
            }
            let Some(n) = nodes.get(row.index) else {
                continue;
            };
            let y = rows.len().saturating_mul(ROW).saturating_add(40);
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
    let max_depth = rows.iter().map(|r| r.depth).max().unwrap_or(0);
    let width = MIN_VIEWBOX_WIDTH.max(
        CARD_WIDTH
            .saturating_add(20)
            .saturating_add(max_depth.saturating_mul(STEP)),
    );
    let height = rows.len().saturating_mul(ROW);
    write!(
        out,
        r#"<section id="tree">
<input type="checkbox" id="zoom" class="sr-toggle"><input type="checkbox" id="all" class="sr-toggle">
<div class="panel-head"><div><h2>Process tree</h2><p class="panel-sub">{} observed · Select a process for details. Dashed branches mark adoption or a missing parent.</p></div>
<div class="pill-bar"><label class="pill pill-zoom" for="zoom">Enlarge tree</label><label class="pill pill-all" for="all">Show all details</label></div></div>
<div class="viewport"><svg class="diagram" style="--w:{width}px" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="group" aria-label="Observed processes">"#,
        rows.len()
    )
    .ok();
    for (i, row) in rows.iter().enumerate() {
        let Some(n) = nodes.get(row.index) else {
            continue;
        };
        let x = row.depth.saturating_mul(STEP).saturating_add(8);
        let y = i.saturating_mul(ROW).saturating_add(40);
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
                row.parent_y.saturating_add(32)
            )
            .ok();
        }
        write!(
            out,
            r##"<a href="#process-{}"><g id="node-{}" class="node {}" data-pid="{}" transform="translate({x} {y})">
<title>PID {} · {} · {}</title><rect y="-32" width="{CARD_WIDTH}" height="64" rx="8"/>
<circle cx="20" cy="-9" r="4" class="{}"/><text x="33" y="-5"><tspan class="strong">{}</tspan><tspan dx="16" class="tag">{}</tspan></text>
<text x="742" y="-5" text-anchor="end" class="pid-label">PID {}</text><text x="33" y="16" class="sub">{}</text></g></a>"##,
            row.index,
            row.index,
            n.class,
            n.pid,
            n.pid,
            text(n.name),
            text(&n.detail_summary),
            n.dot_class,
            short(n.name, 26),
            text(&n.status),
            n.pid,
            short(&n.card_summary, 96)
        )
        .ok();
    }
    out.push_str("</svg></div>");
    for (index, n) in nodes.iter().enumerate() {
        write!(
            out,
            r##"<article id="process-{index}"><div class="art-head"><h2>{} · PID {}</h2><a href="#node-{index}">Locate in tree ↑</a></div>
<p class="art-sub">{}</p><dl><dt>Status</dt><dd>{}</dd>"##,
            text(n.name),
            n.pid,
            text(&n.detail_summary),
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
    nodes: &BTreeMap<u32, (usize, &str, &'static str)>,
    pid: Option<u32>,
    relation: &str,
    x: usize,
    y: usize,
) {
    if let Some(pid) = pid {
        if let Some(&(index, name, dot)) = nodes.get(&pid) {
            write!(
                out,
                r##"<a href="#process-{index}"><g transform="translate({x} {y})"><rect y="-27" width="220" height="54" rx="8"/><circle cx="18" cy="-6" r="3.5" class="{dot}"/><text x="29" y="-2" class="strong">{}</text><text x="29" y="16" class="sub">PID {pid}</text></g></a>"##,
                short(name, 20)
            )
            .ok();
        } else {
            write!(
                out,
                r#"<g class="external" transform="translate({x} {y})"><rect y="-27" width="220" height="54" rx="8"/><text x="16" y="-2" class="strong">external process</text><text x="16" y="16" class="sub">PID {pid}</text></g>"#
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
            r#"<g class="external" transform="translate({x} {y})"><rect y="-27" width="220" height="54" rx="8"/><text x="16" y="4" class="sub">{label}</text></g>"#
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
    endpoints: BTreeMap<u32, (usize, &'a str, &'static str)>,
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
    write!(
        out,
        r#"<g class="pipe-dependency"><path class="edge pipe cycle" d="M230 105 C360 40 620 40 748 105" marker-end="url(#tip-err)"/>
<text x="490" y="18" class="edge-label">{}</text><text x="490" y="36" class="sub edge-label">wchan {}</text></g>
<g class="pipe-dependency"><path class="edge pipe cycle" d="M750 137 C620 202 360 202 232 137" marker-end="url(#tip-err)"/>
<text x="490" y="212" class="edge-label">{}</text><text x="490" y="230" class="sub edge-label">wchan {}</text></g>
<text x="490" y="125" class="cycle-badge">MUTUAL DEADLOCK</text>"#,
        text(&label_ab),
        short(wchan_a, 48),
        text(&label_ba),
        short(wchan_b, 48),
    )
    .ok();
    endpoint(
        out,
        &ctx.endpoints,
        Some(edge_ab.from_pid),
        &edge_ab.relation,
        8,
        121,
    );
    endpoint(
        out,
        &ctx.endpoints,
        edge_ab.to_pid,
        &edge_ab.relation,
        752,
        121,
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
        r#"<g class="{kind}" transform="translate(0 {y})"><path class="edge {class}" d="M232 0H746" marker-end="url(#{marker})"/>
<text x="490" y="-10" class="edge-label">{}</text><text x="490" y="18" class="sub edge-label">wchan {}</text>"#,
        text(&label),
        short(wchan, 48)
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
    endpoint(out, &ctx.endpoints, edge.to_pid, &edge.relation, 752, 0);
    out.push_str("</g>");
}

fn autopsy_explanation(kind: &str) -> &'static str {
    match kind {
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
    }
}

fn graph(out: &mut String, a: &DeadlockAutopsy, nodes: &[Node<'_>]) {
    let explanation = autopsy_explanation(&a.kind);
    let badge_cls = if a.kind.contains("deadlock") || a.kind.contains("cycle") {
        "err"
    } else {
        "warn"
    };
    let has_child_waits = a.edges.iter().any(|e| e.relation == "wait_child");
    out.push_str(r#"<section id="autopsy">"#);
    if has_child_waits {
        out.push_str(r#"<input type="checkbox" id="waits" class="sr-toggle">"#);
    }
    write!(
        out,
        r#"<div class="panel-head"><div><h2>Timeout autopsy</h2><p class="panel-sub">{explanation}</p></div><div class="pill-bar"><code class="kind-tag {badge_cls}">{}</code>"#,
        text(&a.kind),
    )
    .ok();
    if has_child_waits {
        out.push_str(r#"<label class="pill pill-waits" for="waits">Dim child waits</label>"#);
    }
    write!(
        out,
        r#"</div></div><code class="summary-code">{}</code>"#,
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
            .map(|(i, n)| (n.pid, (i, n.name, n.dot_class)))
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
    let mut extra_edges: Vec<&WaitEdge> = a
        .edges
        .iter()
        .enumerate()
        .filter(|&(i, _)| mutual.is_none_or(|(ia, ib)| i != ia && i != ib))
        .map(|(_, e)| e)
        .collect();
    // Present primary pipe/lock/FIFO dependencies before secondary child waits.
    extra_edges.sort_by_key(|e| u8::from(e.relation == "wait_child"));
    let cycle_height: usize = if mutual.is_some() { 244 } else { 0 };
    let height = cycle_height.saturating_add(extra_edges.len().saturating_mul(78));
    write!(
        out,
        r##"<div class="viewport"><svg class="diagram" style="--w:{MIN_VIEWBOX_WIDTH}px" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {MIN_VIEWBOX_WIDTH} {height}" role="group" aria-label="Wait dependencies">
<defs>
<marker id="tip" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0 0L6 3L0 6Z" fill="#6fd19c"/></marker>
<marker id="tip-err" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0 0L6 3L0 6Z" fill="#ef7467"/></marker>
<marker id="tip-warn" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0 0L6 3L0 6Z" fill="#e2bd6d"/></marker>
<marker id="tip-wait" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path d="M0 0L6 3L0 6Z" fill="#a6a6a6"/></marker>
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
            .saturating_add(row_idx.saturating_mul(78))
            .saturating_add(39);
        render_linear_edge(out, edge, y, &ctx);
    }
    out.push_str("</svg></div></section>");
}

pub(crate) fn render(r: &Report, opts: &Options) -> String {
    let mut out = String::with_capacity(96 * 1024);
    push_head(&mut out);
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
    let mut panels = String::new();
    resources::render(&mut panels, r, &nodes);
    header(&mut out, r, !panels.is_empty());
    out.push_str(&panels);
    tree(&mut out, &nodes);
    if let Some(a) = &r.deadlock_autopsy {
        graph(&mut out, a, &nodes);
    }
    write!(
        out,
        r#"<details id="timeline"><summary>Supervisor timeline <span>{} event{}</span></summary><ol>"#,
        r.timeline.len(),
        plural(r.timeline.len())
    )
    .ok();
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
        r##"</ol></details></main><footer><div class="foot-inner"><span>Snapshots cover observed processes only. Short-lived descendants may be absent.</span><a href="#top">Back to top ↑</a></div></footer></body></html>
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
        // Embedded Space Grotesk & JetBrains Mono + scopedrift Vein tokens + sky + grain
        assert!(page.contains("data:font/woff2;base64,"));
        assert!(page.contains("font-src data:"));
        assert!(page.contains("--ink-0:#000000"));
        assert!(page.contains(r#"viewBox="0 0 544 142""#));
        assert!(page.contains(r##"fill="#ff2e88""##));
        assert!(page.contains(r#"class="sky""#));
        assert!(page.contains(r#"class="grain""#));
        assert!(page.contains(r#"class="product">SUBREAP<"#));
        // Compact single-row verdict bar
        assert!(page.contains(r#"<div class="verdict">"#));
        // Root timeout badge uses warning `.root.timeout` (amber), not green `.root`.
        assert!(page.contains(r#"class="node root timeout""#));
        // Curved cycle loop + fix hint + observed syscall (`vmsplice`, not hardcoded `write`).
        assert!(page.contains("MUTUAL DEADLOCK"));
        assert!(page.contains("C360 40 620 40 748 105"));
        assert!(page.contains("use communicate() or a separate reader thread"));
        assert!(page.contains("pipe:222 · vmsplice"));
        assert!(page.contains("pipe:111 · write"));
    }
}
