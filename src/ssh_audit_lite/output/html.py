"""Self-contained HTML report in the frosted-glass style.

No external requests: system font stacks only, no CDN, data embedded as JSON.
"""

from __future__ import annotations

import json

from ..audit import AuditResult
from ..rules import RULES
from .jsonout import to_data


def _flagged(result: AuditResult) -> dict[str, list[str]]:
    """Per context name, the keywords that some finding points at."""
    out: dict[str, set[str]] = {}
    for f in result.findings:
        if not f.evidence or not f.context:
            continue
        kw = f.evidence.split()[0]
        for ctx in f.context.split("; "):
            out.setdefault(ctx, set()).add(kw)
    return {k: sorted(v) for k, v in out.items()}


def render_html(result: AuditResult) -> str:
    data = to_data(result)
    data["catalog"] = [RULES[r].to_dict() for r in sorted(RULES)]
    data["flagged"] = _flagged(result)
    data["files"] = result.all_files()
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/").replace("<!--", "<\\!--")
    return TEMPLATE.replace("/*__DATA__*/null", blob)


TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>SSH Audit Report</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --rack: #2b2622; --rack-2: #3a332d; --led: #59d39f; --led-2: #ffb35c;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .42);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f7a5a; --good-bg: rgba(31, 154, 114, .14); --bad: #b53a22; --bad-bg: rgba(226, 88, 58, .14); --warn: #8f560a; --warn-bg: rgba(200, 130, 20, .15);
  --crit: #8f1d0e; --crit-bg: rgba(160, 30, 10, .16); --info: #3c5a78; --info-bg: rgba(60, 90, 120, .14);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Onest", "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif;
  --f-num: "Geist Mono", ui-monospace, "Cascadia Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --rack: #120e0b; --rack-2: #1f1915;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --crit: #ff6b57; --crit-bg: rgba(255, 90, 70, .22); --info: #9cc3e8; --info-bg: rgba(140, 180, 220, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --rack: #120e0b; --rack-2: #1f1915;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .9);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --crit: #ff6b57; --crit-bg: rgba(255, 90, 70, .22); --info: #9cc3e8; --info-bg: rgba(140, 180, 220, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased; overflow-x: hidden }
.num, code { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.01em }
code { font-size: 12.5px }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
/* subject object: a small server rack on the shelf, LEDs blinking */
.room .rack { right: 12%; top: 13%; width: 17%; height: 36%; border-radius: 6px;
  background: repeating-linear-gradient(180deg, var(--rack-2) 0 26px, var(--rack) 26px 30px); box-shadow: inset 0 0 0 3px var(--rack) }
.room .leds { right: 13.5%; top: 14.6%; width: 3%; height: 33%;
  background: repeating-linear-gradient(180deg, var(--led) 0 5px, transparent 5px 30px); opacity: .85; animation: blink 2.4s steps(2) infinite }
.room .leds.b { right: 16%; background: repeating-linear-gradient(180deg, transparent 0 12px, var(--led-2) 12px 16px, transparent 16px 30px); animation-duration: 3.1s }
@keyframes blink { 50% { opacity: .35 } }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge);
  transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px;
  padding-block: 18px 110px; padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)) }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 11px; letter-spacing: .04em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 460px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font: inherit; font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2); border: 1px solid transparent; cursor: pointer }
.chip[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg) }
.chip:hover { color: var(--ink) }
.chip[aria-pressed="true"]:hover { color: var(--solid-fg) }

.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em; text-wrap: balance }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2); display: flex; align-items: center; gap: 6px }
.tile .big { font-size: 30px; font-weight: 500 }
.tile .big small { font-size: 16px; opacity: .5 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .78 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.critical { background: var(--crit-bg); color: var(--crit) }
.pill.high { background: var(--bad-bg); color: var(--bad) }
.pill.medium { background: var(--warn-bg); color: var(--warn) }
.pill.low { background: var(--info-bg); color: var(--info) }
.pill.info, .pill.flat { background: var(--card); color: var(--ink-2) }
.pill.good { background: var(--good-bg); color: var(--good) }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 6px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 72ch }
.panel-card p:last-child { margin-bottom: 0 }
.filters { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px }

.fc { display: grid; grid-template-columns: minmax(90px, 160px) minmax(0, 1fr) auto; column-gap: 14px; row-gap: 4px; align-items: center }
.fc .row { display: contents }
.fc .name { font-size: 13px; padding: 4px 0 }
.ftrack { position: relative; height: 22px; border-radius: 6px }
.ftrack::before { content: ""; position: absolute; inset: 9px 0 auto; height: 4px; background: var(--ink-3); opacity: .25; border-radius: 4px }
.ftrack .fill { position: absolute; left: 0; top: 5px; height: 12px; border-radius: 0 4px 4px 0; background: var(--c); min-width: 2px }
.fc .val { font-size: 12px; white-space: nowrap; text-align: right }

table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top; overflow-wrap: break-word }
td code { overflow-wrap: anywhere }
td:first-child, td:first-child code { white-space: nowrap; overflow-wrap: normal }
tbody tr:hover td { background: var(--card) }
tr.flag td { background: var(--bad-bg) }
tr.def td:nth-child(2) { color: var(--ink-2) }
.scroll { overflow-x: auto }
.scroll table { min-width: 560px }
.muted { color: var(--ink-3) }
.empty { padding: 18px; text-align: center; color: var(--ink-2) }
ul.plain { margin: 0; padding-left: 18px }

[data-tip], [data-f] { cursor: help }
.i { flex: none; display: inline-grid; place-items: center; width: 15px; height: 15px; border-radius: 50%; font-size: 10px; font-weight: 700; line-height: 1; border: 1px solid currentColor; opacity: .7 }
.tip { position: fixed; z-index: 30; left: 0; top: 0; max-width: min(340px, calc(100vw - 24px)); padding: 11px 13px; border-radius: 14px;
  background: var(--solid); color: var(--solid-fg); font-size: 12.5px; line-height: 1.5; box-shadow: 0 14px 34px -10px var(--shadow);
  pointer-events: none; opacity: 0; transform: translateY(4px); transition: opacity .15s, transform .15s }
.tip.on { opacity: 1; transform: none }
.tip .t { display: block; font-weight: 600; margin-bottom: 3px }
.tip hr { border: 0; border-top: 1px solid currentColor; opacity: .2; margin: 7px 0 }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: calc(16px + env(safe-area-inset-bottom, 0px));
  display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view, .room .leds { animation: none } .card, .tip { transition: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .hide-sm { display: none } }
@media (max-width: 520px) { .who span { display: none } .tile .big { font-size: 24px } .dock button { padding: 9px 10px; font-size: 12.5px } }
@media print { .room, .dock { display: none } .glass { backdrop-filter: none; -webkit-backdrop-filter: none } }
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="rack"></i><i class="leds"></i><i class="leds b"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>

<div class="app">
  <header class="bar glass">
    <div class="who" data-tip="who" tabindex="0"><b>SSH</b><span>ssh-audit-lite</span></div>
    <div class="mid" id="mid"><span class="orb" aria-hidden="true"></span><span id="midtext"></span></div>
    <span class="chip hide-sm" data-tip="offline" tabindex="0">offline, files only</span>
    <button type="button" class="chip" id="theme" aria-label="Switch light or dark theme">Theme</button>
  </header>
  <main class="stage glass" id="stage"></main>
</div>

<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="effective">Effective config</button>
  <button type="button" data-view="keys">Keys</button>
  <button type="button" data-view="rules">Rules</button>
</nav>
<div class="tip" id="tip" role="tooltip"></div>

<script>
const D = /*__DATA__*/null;
const SEV = ["critical", "high", "medium", "low", "info"];
const SEVC = {critical: "var(--crit)", high: "var(--bad)", medium: "var(--warn)", low: "var(--info)", info: "var(--ink-3)"};
const RULE = Object.fromEntries(D.catalog.map(r => [r.id, r]));
const TIPS = {
  who: `<span class="t">ssh-audit-lite ${D.version}</span>Offline OpenSSH configuration audit. It read only the files listed on this page.`,
  offline: `<span class="t">No network</span>The tool never connects to a host. This page loads nothing from the internet.`,
  eff: `<span class="t">Effective config</span>What sshd (like <code>sshd -T -C</code>) or ssh would use for this connection. "Set by" is the file and line that won; "ignored" lists later lines that lost because the first value wins.`,
  ctx: `<span class="t">Context</span>The connection the settings were worked out for: user, groups, client address, local port, host. Match blocks only apply when the context satisfies them.`,
  sev: `<span class="t">Severity</span>critical and high: fix first. medium: weak but needs other conditions. low and info: hardening and hygiene.`,
  def: `<span class="t">Upstream default</span>Not set in any file, so the OpenSSH upstream default applies. Distributions can ship different defaults.`
};
const stage = document.getElementById("stage"), tip = document.getElementById("tip");
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const info = k => `<span class="i" data-tip="${k}" tabindex="0" aria-label="What does this mean?">?</span>`;
const pill = s => `<span class="pill ${s}">${s}</span>`;
const loc = f => f.file ? (f.line ? `${f.file}:${f.line}` : f.file) : "";
document.getElementById("midtext").textContent = D.files.length ? D.files.join("  ·  ") : "no input files";

let sevFilter = "all", ctxPick = 0, kindPick = D.effective.sshd.length ? "sshd" : "ssh";

function overview() {
  const c = D.summary.by_severity, total = D.summary.findings, max = Math.max(1, ...SEV.map(s => c[s]));
  const byRule = {};
  D.findings.forEach(f => byRule[f.rule_id] = (byRule[f.rule_id] || 0) + 1);
  const top = Object.entries(byRule).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 8);
  return `<div class="head"><div><h1>SSH configuration audit</h1>
    <p class="sub">${total} finding${total === 1 ? "" : "s"} across ${D.files.length} file${D.files.length === 1 ? "" : "s"}. Every value on this page comes from those files or from documented OpenSSH defaults.</p></div>
    <span class="tag">v${esc(D.version)}</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Findings ${info("sev")}</span><span class="big num">${total}</span><span class="note">all severities</span></div>
    <div class="card lift tile"><span class="lbl">Critical + high</span><span class="big num">${c.critical + c.high}</span>${c.critical + c.high ? pill("high") : `<span class="pill good">none</span>`}</div>
    <div class="card lift tile"><span class="lbl">Medium</span><span class="big num">${c.medium}</span>${pill("medium")}</div>
    <div class="card lift tile"><span class="lbl">Keys + host entries</span><span class="big num">${D.authorized_keys.length}<small> / ${D.known_hosts.length}</small></span><span class="note">authorized / known</span></div>
  </div>
  <div class="grid2">
    <section class="card panel-card"><h2>By severity ${info("sev")}</h2>
      <div class="fc">${SEV.map(s => `<div class="row"><div class="name">${pill(s)}</div><div class="ftrack"><i class="fill" style="width:${c[s] / max * 100}%;--c:${SEVC[s]}"></i></div><div class="val num">${c[s]}</div></div>`).join("")}</div></section>
    <section class="card panel-card"><h2>Most frequent rules</h2>
      ${top.length ? `<table><tbody>${top.map(([id, n]) => `<tr data-r="${esc(id)}" tabindex="0"><td><code>${esc(id)}</code></td><td>${esc(RULE[id].title)}</td><td class="num" style="text-align:right">${n}</td></tr>`).join("")}</tbody></table>` : `<div class="empty">No findings.</div>`}
    </section>
  </div>
  ${D.issues.length ? `<section class="card panel-card solid-read"><h2>Parse issues</h2><ul class="plain">${D.issues.map(i => `<li><span class="pill ${i.level === "error" ? "high" : "flat"}">${esc(i.level)}</span> <code>${esc(loc(i))}</code> ${esc(i.message)}</li>`).join("")}</ul></section>` : ""}`;
}

function findings() {
  const rows = D.findings.filter(f => sevFilter === "all" || f.severity === sevFilter);
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Hover or focus a row for the explanation and fix.</p></div><span class="tag">${rows.length} shown</span></div>
  <section class="card panel-card solid-read">
    <div class="filters">${["all", ...SEV].map(s => `<button type="button" class="chip" data-sev="${s}" aria-pressed="${s === sevFilter}">${s}${s === "all" ? "" : " " + D.summary.by_severity[s]}</button>`).join("")}</div>
    ${rows.length ? `<div class="scroll"><table><thead><tr><th>Severity</th><th>Rule</th><th>Where</th><th>What</th></tr></thead><tbody>
    ${rows.map(f => `<tr data-f="${D.findings.indexOf(f)}" tabindex="0"><td>${pill(f.severity)}</td><td><code>${esc(f.rule_id)}</code><br><span class="muted">${esc(RULE[f.rule_id].name)}</span></td><td style="white-space:nowrap"><code>${esc(loc(f))}</code></td><td>${esc(f.message)}${f.context && f.context !== "global" ? `<br><span class="muted">context: ${esc(f.context)}</span>` : ""}</td></tr>`).join("")}
    </tbody></table></div>` : `<div class="empty">Nothing at this severity.</div>`}
  </section>`;
}

function effective() {
  const list = D.effective[kindPick] || [];
  if (!D.effective.sshd.length && !D.effective.ssh.length) return `<div class="head"><div><h1>Effective config</h1><p class="sub">No sshd_config or ssh_config was given.</p></div></div>`;
  const e = list[Math.min(ctxPick, list.length - 1)];
  const flagged = new Set(e ? (D.flagged[e.context] || []) : []);
  const kinds = ["sshd", "ssh"].filter(k => D.effective[k].length);
  return `<div class="head"><div><h1>Effective config ${info("eff")}</h1><p class="sub">Per-setting provenance for one connection context. Highlighted rows are settings a finding points at.</p></div><span class="tag">${esc(kindPick)}</span></div>
  <section class="card panel-card">
    <div class="filters">${kinds.map(k => `<button type="button" class="chip" data-kind="${k}" aria-pressed="${k === kindPick}">${k === "sshd" ? "sshd_config" : "ssh_config"}</button>`).join("")}
      <span style="width:12px"></span>${list.map((x, i) => `<button type="button" class="chip" data-ctx="${i}" aria-pressed="${i === ctxPick}">${esc(x.context)}</button>`).join("")} ${info("ctx")}</div>
    ${e.matched_blocks.length ? `<p class="note">Matched: ${e.matched_blocks.map(b => `<code>${esc(b)}</code>`).join(", ")}</p>` : `<p class="note">No Match or Host block applies to this context.</p>`}
    ${e.notes.length ? `<p class="note">${e.notes.map(esc).join("<br>")}</p>` : ""}
  </section>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Keyword</th><th>Value</th><th>Set by ${info("def")}</th><th>Ignored lines</th></tr></thead><tbody>
  ${Object.entries(e.settings).map(([k, s]) => `<tr class="${flagged.has(k) ? "flag" : ""} ${s.origin === "default" ? "def" : ""}"><td><code>${esc(k)}</code></td><td><code>${esc(s.value)}</code></td><td>${s.origin === "default" ? `<span class="muted">default</span>` : s.set_by.map(x => `<code>${esc(x)}</code>`).join(", ")}${s.block ? `<br><span class="muted">${esc(s.block)}</span>` : ""}</td><td>${s.ignored.map(x => `<code class="muted">${esc(x)}</code>`).join(", ")}</td></tr>`).join("")}
  </tbody></table></div></section>`;
}

function keys() {
  const ak = D.authorized_keys, kh = D.known_hosts;
  return `<div class="head"><div><h1>Keys</h1><p class="sub">Types and sizes are decoded from the key data, not read from comments. Fingerprints are SHA256 of the public key blob.</p></div></div>
  <section class="card panel-card solid-read"><h2>authorized_keys</h2>${ak.length ? `<div class="scroll"><table><thead><tr><th>User</th><th>Where</th><th>Key</th><th>Options</th><th>Comment</th></tr></thead><tbody>
  ${ak.map(k => `<tr><td>${esc(k.user)}</td><td style="white-space:nowrap"><code>${esc(k.file)}:${k.line}</code></td><td>${k.error ? `<span class="pill high">error</span> ${esc(k.error)}` : `${esc(k.family)} <span class="num">${k.bits}</span><br><code class="muted">${esc(k.fingerprint)}</code>`}</td><td>${k.options.map(o => `<code>${esc(o)}</code>`).join("<br>") || `<span class="muted">none</span>`}</td><td>${esc(k.comment) || `<span class="muted">none</span>`}</td></tr>`).join("")}
  </tbody></table></div>` : `<div class="empty">No authorized_keys files given.</div>`}</section>
  <section class="card panel-card solid-read"><h2>known_hosts</h2>${kh.length ? `<div class="scroll"><table><thead><tr><th>Where</th><th>Marker</th><th>Hosts</th><th>Key</th></tr></thead><tbody>
  ${kh.map(k => `<tr><td><code>${esc(k.file)}:${k.line}</code></td><td>${k.marker ? `<code>${esc(k.marker)}</code>` : ""}</td><td>${k.hosts.map(esc).join(", ")}</td><td>${k.error ? `<span class="pill high">error</span> ${esc(k.error)}` : `${esc(k.type)} <span class="num">${k.bits}</span><br><code class="muted">${esc(k.fingerprint)}</code>`}</td></tr>`).join("")}
  </tbody></table></div>` : `<div class="empty">No known_hosts files given.</div>`}</section>`;
}

function rules() {
  return `<div class="head"><div><h1>Rules</h1><p class="sub">Every check this version runs. References are listed only where the source was checked.</p></div><span class="tag">${D.catalog.length} rules</span></div>
  <section class="card panel-card solid-read"><div class="scroll"><table><thead><tr><th>Id</th><th>Severity</th><th>Applies to</th><th>Check</th><th>Fix</th></tr></thead><tbody>
  ${D.catalog.map(r => `<tr data-r="${esc(r.id)}" tabindex="0"><td><code>${esc(r.id)}</code><br><span class="muted">${esc(r.name)}</span></td><td>${pill(r.severity)}</td><td><code>${esc(r.target)}</code></td><td>${esc(r.title)}</td><td>${esc(r.fix)}</td></tr>`).join("")}
  </tbody></table></div></section>`;
}

function ruleTip(id, f) {
  const r = RULE[id];
  return `<span class="t">${esc(id)} ${esc(r.title)}</span>${f ? esc(f.message) + "<hr>" : ""}${esc(r.explanation)}<hr><b>Fix:</b> ${esc(r.fix)}${r.references.length ? "<hr>" + r.references.map(esc).join("<br>") : ""}`;
}
const SEL = "[data-tip],[data-f],[data-r]";
let tipFor = null;
function tipHTML(el) {
  if (el.dataset.tip) return TIPS[el.dataset.tip] || "";
  if (el.dataset.f) { const f = D.findings[+el.dataset.f]; return ruleTip(f.rule_id, f) }
  if (el.dataset.r) return ruleTip(el.dataset.r, null);
  return "";
}
function showTip(el) {
  const html = tipHTML(el);
  if (!html) return hideTip();
  tipFor = el; tip.innerHTML = html; tip.classList.add("on");
  const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect(), pad = 12;
  const left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
  let top = r.top - t.height - 10;
  if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
  tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
}
function hideTip() { tipFor = null; tip.classList.remove("on") }
document.addEventListener("pointerover", e => {
  if (e.pointerType !== "mouse") return;
  const el = e.target.closest(SEL);
  if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip();
});
document.addEventListener("click", e => {
  const b = e.target.closest("button[data-sev],button[data-ctx],button[data-kind]");
  if (b) {
    if (b.dataset.sev) sevFilter = b.dataset.sev;
    if (b.dataset.ctx) ctxPick = +b.dataset.ctx;
    if (b.dataset.kind) { kindPick = b.dataset.kind; ctxPick = 0 }
    return show(current, true);
  }
  const el = e.target.closest(SEL);
  if (el) { el === tipFor && e.pointerType !== "mouse" ? hideTip() : showTip(el) } else hideTip();
});
document.addEventListener("focusin", e => { const el = e.target.closest(SEL); if (el && e.target === el) showTip(el) });
document.addEventListener("focusout", hideTip);
document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip() });
addEventListener("scroll", hideTip, {passive: true});

document.getElementById("theme").addEventListener("click", () => {
  const root = document.documentElement;
  const dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  root.dataset.theme = dark ? "light" : "dark";
});

const VIEWS = {overview, findings, effective, keys, rules};
let current = "overview";
function show(name, keepHash) {
  hideTip();
  /* hash form: #view[:theme[:context index]], e.g. #effective:dark:1 */
  const [view, theme, ctx] = String(name || "").split(":");
  if (theme === "dark" || theme === "light") document.documentElement.dataset.theme = theme;
  if (ctx && /^\d+$/.test(ctx)) ctxPick = +ctx;
  current = VIEWS[view] ? view : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", "#" + current) } catch (_) {} scrollTo({top: 0}) }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""
