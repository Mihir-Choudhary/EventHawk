"""The page for evtx_tool.output.tool_report: the look, the icons and the table
of the System Activity report, for any set of tables.  Placeholders: __TITLE__,
__LOGO__, __NAV__, __HEAD__, __TABLES__, __FOOT__ and __DATA__."""

from evtx_tool.output.system_activity_template import _CSS, _DARK, _LIGHT, ICONS, TABLE_JS

_MORE_CSS = r"""
main{padding:30px 0 40px}
section{margin:0 0 40px;scroll-margin-top:76px}
section.none{margin:0 0 22px}
section.none h2{font-size:15px;color:var(--text-2)}
section.none .lede{margin:0;font-size:13px}
.main-head{margin:0 0 34px}
.main-head h1{overflow-wrap:anywhere}
.about{padding:16px 18px;margin:0 0 6px}
.notes{margin-top:14px;grid-template-columns:repeat(auto-fit,minmax(min(100%,480px),1fr));gap:8px 28px}
.vt .tr.marked{box-shadow:inset 3px 0 var(--warn)}
.vt{min-height:0}
.hidden-cols{font-size:12.5px;color:var(--text-3);margin:8px 2px 0}
.flag{color:var(--warn);font-weight:600}
.flag::before{content:"";display:inline-block;width:7px;height:7px;border-radius:4px;background:var(--warn);margin-right:7px;vertical-align:1px}
.nojs{border:1px solid var(--warn);color:var(--warn);border-radius:8px;padding:10px 14px}
@media print{
  @page{size:landscape;margin:10mm}
  .vt .th,.vt .tr{grid-template-columns:var(--pcols)!important;min-width:0!important;height:auto!important;column-gap:7px;padding:3px 6px;font-size:8px;align-items:start}
  .vt .td{white-space:normal;overflow:visible;overflow-wrap:anywhere;font-size:8px}
  .vt .th{position:static}
  .vt .th button{display:inline}
  .vt .th svg{display:none}
  .vt .body{height:auto!important}
  section{break-inside:auto}
}
"""

_BODY = r"""
<a class="skip" href="#main">Skip to the report</a>
<header class="bar"><div class="wrap">
 <div class="brand"><img src="__LOGO__" alt="" width="33" height="26">EventHawk</div>
 <nav class="nav" aria-label="Tables">__NAV__</nav>
 <div class="tools">
  <button class="btn icon ghost" id="theme" type="button" aria-label="Switch theme" title="Switch theme"><svg class="i"><use href="#i-moon"/></svg></button>
  <button class="btn icon ghost" id="print" type="button" aria-label="Print" title="Print or save as PDF"><svg class="i"><use href="#i-print"/></svg></button>
 </div>
</div></header>
<main class="wrap" id="main">
<div class="main-head">__HEAD__</div>
<noscript><p class="nojs">The tables need JavaScript. It is off, or this viewer does not run it: open the file in a web browser.</p></noscript>
__TABLES__
<footer>__FOOT__</footer>
</main>
<aside id="insp" role="dialog" aria-label="Row details" aria-hidden="true">
 <header><div id="insp-head"></div><button class="btn icon ghost x" id="insp-copy" type="button" aria-label="Copy this row" title="Copy this row as text"><svg class="i"><use href="#i-copy"/></svg></button><button class="btn icon ghost" id="insp-x" type="button" aria-label="Close details" title="Close (Esc)"><svg class="i"><use href="#i-x"/></svg></button></header>
 <div class="scroll" id="insp-body"></div>
</aside>
<div class="toast" id="toast" role="status"></div>
"""

_JS = r"""
(() => {
"use strict";
const D = JSON.parse(document.getElementById("data").textContent);
const $ = id => document.getElementById(id);
const ESC = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"};
const h = s => s == null ? "" : String(s).replace(/[&<>"']/g, c => ESC[c]);
const fmtN = n => Number(n).toLocaleString("en-US");
const icon = n => `<svg class="i"><use href="#i-${n}"/></svg>`;

// ── theme, toast, copy ───────────────────────────────────────────
const root = document.documentElement;
function store(k, v){ try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch(e){ return null; } }
const isDark = () => { const t = root.getAttribute("data-theme"); return t ? t === "dark" : matchMedia("(prefers-color-scheme: dark)").matches; };
function syncTheme(){ const d = isDark(), b = $("theme"); b.innerHTML = icon(d ? "sun" : "moon"); b.setAttribute("aria-label", d ? "Switch to light theme" : "Switch to dark theme"); }
const saved = store("eh-theme"); if (saved === "dark" || saved === "light") root.setAttribute("data-theme", saved);
$("theme").addEventListener("click", () => { const t = isDark() ? "light" : "dark"; root.setAttribute("data-theme", t); store("eh-theme", t); syncTheme(); });
syncTheme();
let toastT;
function toast(msg){ const t = $("toast"); t.textContent = msg; t.classList.add("on"); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove("on"), 1600); }
function copy(text){
  const old = () => { const ta = document.createElement("textarea"); ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0"; document.body.appendChild(ta); ta.select(); let ok = false; try { ok = document.execCommand("copy"); } catch(e){} ta.remove(); toast(ok ? "Copied" : "Copy is blocked here: select the text instead"); };
  if (navigator.clipboard && window.isSecureContext !== false) navigator.clipboard.writeText(text).then(() => toast("Copied"), old); else old();
}
""" + TABLE_JS + r"""
// ── one search, filter and table block per table ─────────────────
const secs = s => { let t = 0, m; const rx = /(\d+(?:\.\d+)?)\s*([dhms])/g; if (!/^\s*\d/.test(s)) return null; while ((m = rx.exec(s))) t += m[1] * {d: 86400, h: 3600, m: 60, s: 1}[m[2]]; return t; };
const KEY = {num: s => s === "" ? null : +s, dur: secs, time: s => /^\d{4}-/.test(s) ? s : null, text: s => s === "" ? null : s.toLowerCase()};
const on = v => v !== "" && v !== "No";
const tables = [];
document.querySelectorAll(".tool[data-t]").forEach(box => {
  const n = +box.getAttribute("data-t"), T = D.tables[n], R = T.rows, id = "vt" + n;
  const shown = T.columns.map((_, i) => i).filter(i => !T.hidden.includes(i));
  const marked = T.flag >= 0 ? R.filter(r => on(r[T.flag])).length : 0;
  box.innerHTML = `<div class="ctrl"${R.length < 6 ? ' style="display:none"' : ""}><label class="search">${icon("search")}<input type="search" placeholder="Search every column" aria-label="Search ${h(T.title)}" autocomplete="off" spellcheck="false"><kbd>/</kbd></label>`
    + T.filters.map(c => { const k = new Map(); R.forEach(r => k.set(r[c], (k.get(r[c]) || 0) + 1));
        return `<select data-c="${c}" aria-label="${h(T.columns[c])}"><option value="">${h(T.columns[c])}: all</option>` + [...k].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([v, m]) => `<option value="=${h(v)}">${h(v || "(empty)")} (${fmtN(m)})</option>`).join("") + "</select>"; }).join("")
    + (marked && marked < R.length ? `<label class="chk"><input type="checkbox"> Only with ${h(T.columns[T.flag].toLowerCase())} (${fmtN(marked)})</label>` : "")
    + `<span class="count" aria-live="polite"></span></div><div class="panel vt" id="${id}" tabindex="0" role="grid" aria-label="${h(T.title)}"></div>`
    + (T.hidden.length ? `<p class="hidden-cols">Empty in every row, so not shown: ${h(T.hidden.map(i => T.columns[i]).join(", "))}.</p>` : "");
  const q = box.querySelector("input[type=search]"), sel = [...box.querySelectorAll("select")], only = box.querySelector("input[type=checkbox]");
  let ts = null;
  const hay = hayOf(R, r => r.join("\u0001"));
  const w = shown.map(c => T.widths[c]);
  const vt = new VTable({
    id, minw: w.reduce((a, b) => a + b + 14, 18), sortCol: -1,
    cols: shown.map((c, k) => ({label: h(T.columns[c]), w: `minmax(${w[k]}px,${w[k]}fr)`, cls: T.kinds[c] === "num" ? "r" : T.kinds[c] === "time" ? "m" : "", r: T.kinds[c] === "num",
      html: true, get: i => { const v = R[i][c], t = hl(v, ts); return c === T.flag && on(v) ? `<span class="flag">${t}</span>` : t; }, tip: i => R[i][c].slice(0, 600), sort: i => KEY[T.kinds[c]](R[i][c])})),
    filter(){ const out = []; for (let i = 0; i < R.length; i++) if ((!ts || matchAll(hay(i), ts)) && (!only || !only.checked || on(R[i][T.flag])) && sel.every(s => !s.value || R[i][+s.getAttribute("data-c")] === s.value.slice(1))) out.push(i); return out; },
    terms: () => ts, rowCls: i => T.flag >= 0 && on(R[i][T.flag]) ? " marked" : "",
    count(k){ box.querySelector(".count").innerHTML = k === R.length ? `<b>${fmtN(k)}</b> row${k === 1 ? "" : "s"}` : `<b>${fmtN(k)}</b> of ${fmtN(R.length)} rows`; },
    emptyText: () => "No rows match.",
    clear(){ q.value = ""; ts = null; sel.forEach(s => s.value = ""); if (only) only.checked = false; vt.refilter(); },
    open: i => inspect(T, i, vt)
  });
  vt.el.style.setProperty("--pcols", w.map(x => `minmax(0,${Math.min(x, 220)}fr)`).join(" "));
  q.addEventListener("input", debounce(() => { ts = terms(q.value); vt.el.scrollTop = 0; vt.refilter(); }, 60));
  q.addEventListener("keydown", ev => { if (ev.key === "Escape" && q.value){ ev.stopPropagation(); q.value = ""; q.dispatchEvent(new Event("input")); } });
  [...sel, ...(only ? [only] : [])].forEach(c => c.addEventListener("change", () => { vt.el.scrollTop = 0; vt.refilter(); }));
  vt.refilter(); vt.q = q; tables.push(vt);
});

// ── a row in full ────────────────────────────────────────────────
const insp = $("insp"); let lastFocus = null, rowText = "";
function inspect(T, i, vt){
  const r = T.rows[i], full = T.columns.map((c, k) => [c, r[k]]).filter(x => x[1] !== ""), none = T.columns.filter((c, k) => r[k] === "");
  $("insp-head").innerHTML = `<h2>${h((full.find((x, k) => T.kinds[T.columns.indexOf(x[0])] === "text") || full[0] || [""])[1] || T.title)}</h2><p>${h(T.title)} · row ${fmtN(i + 1)}</p>`;
  $("insp-body").innerHTML = `<dl class="kv" style="margin-top:14px">${full.map(x => `<dt>${h(x[0])}</dt><dd>${h(x[1])}</dd>`).join("")}</dl>` + (none.length ? `<h3>Empty</h3><p class="hint">${h(none.join(", "))}</p>` : "");
  $("insp-body").scrollTop = 0; rowText = full.map(x => x[0] + ": " + x[1]).join("\n");
  if (!insp.classList.contains("on")) lastFocus = vt.el;
  insp.classList.add("on"); insp.setAttribute("aria-hidden", "false");
}
function closeInsp(){ insp.classList.remove("on"); insp.setAttribute("aria-hidden", "true"); if (lastFocus) lastFocus.focus({preventScroll: true}); }
$("insp-x").addEventListener("click", closeInsp);
$("insp-copy").addEventListener("click", () => copy(rowText));

// ── keyboard, nav, print ─────────────────────────────────────────
document.addEventListener("keydown", ev => {
  if (ev.key === "Escape" && insp.classList.contains("on")) return closeInsp();
  if (ev.key === "/" && tables.length && !["INPUT", "SELECT"].includes(ev.target.tagName)){
    ev.preventDefault();
    const t = [...tables].reverse().find(t => t.q.getBoundingClientRect().top < innerHeight / 2) || tables[0]; t.q.focus(); t.q.select();
  }
});
const links = document.querySelectorAll(".nav a");
if ("IntersectionObserver" in window){
  const io = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) links.forEach(a => a.classList.toggle("on", a.getAttribute("href") === "#" + e.target.id)); }), {rootMargin: "-40% 0px -55% 0px"});
  document.querySelectorAll("main section").forEach(s => io.observe(s));
}
$("print").addEventListener("click", () => window.print());
addEventListener("beforeprint", () => tables.forEach(t => { t.full = true; t.paint(true); }));
addEventListener("afterprint", () => tables.forEach(t => { t.full = false; t.paint(true); }));
addEventListener("resize", () => tables.forEach(t => t.paint()));
})();
"""

TEMPLATE = (
    "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n"
    "<meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"generator\" content=\"EventHawk\">\n"
    "<title>__TITLE__</title>\n<link rel=\"icon\" href=\"__LOGO__\">\n<style>\n"
    ":root{" + _LIGHT + "}\n"
    ":root[data-theme=dark]{" + _DARK + "}\n"
    "@media (prefers-color-scheme:dark){:root:not([data-theme=light]){" + _DARK + "}}\n"
    + _CSS + _MORE_CSS + "</style>\n</head>\n<body>" + ICONS + _BODY
    + "<script type=\"application/json\" id=\"data\">__DATA__</script>\n<script>" + _JS + "</script>\n</body>\n</html>\n"
)
