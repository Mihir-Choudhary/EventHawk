"""Process Dossier export (HTML offline, JSON) and the shared identity / row text.

The identity block and the one-line summary of an activity event are used by
the window and the exports alike.  Everything is plain text; the HTML escapes
it (command lines and paths are attacker-controlled).
"""
from __future__ import annotations

import json
import os

# Every export through export_open (temp file, moved into place), a lone
# surrogate written as \uXXXX, CSV with the BOM Excel needs (Gemini audit 4,
# GEM4-40: they crashed, had no BOM and wrote the destination directly).
from evtx_tool.output.exporters import export_open  # noqa: E402

SECTION_TITLES = {"files": "Files created or changed", "registry": "Registry", "network": "Network connections",
                  "dns": "DNS queries", "images": "DLL and image loads",
                  "injection": "Injection, remote threads, process access", "pipes": "Named pipes",
                  "wmi": "WMI activity", "powershell": "PowerShell activity", "session": "Same logon session"}
CMDLINE_MISSING = ("Unavailable: not recorded. Security 4688 records the command line only when the separate "
                   "audit setting 'Include command line in process creation events' is on.")


def _get(ed, name):
    from evtx_tool.analysis.process_index import _get as g
    return g(ed, name)


def identity_pairs(node, index, fmt_ts=lambda t: t or "") -> list:
    """(label, value) lines describing a process; missing values read Unavailable."""
    from evtx_tool.analysis.process_index import duration_text
    ed = (node.start_ev or {}).get("event_data") or {}

    def f(name):
        v = _get(ed, name)
        return str(v) if v not in (None, "") else "Unavailable (not in this event)"
    rows = []
    if node.placeholder:
        rows.append(("Note", "This process's start is not in the loaded logs; shown from what its child records."))
    elif node.orphan:
        rows.append(("Note", "Activity of this process is loaded, but its start event is not."))
    rows += [("Image", node.image or "Unavailable"), ("Host", node.host), ("PID", str(node.pid) if node.pid is not
                                                                           None else "Unavailable")]
    if node.source == "sysmon":
        rows.append(("Identity", f"exact (Sysmon ProcessGuid {node.guid})"))
    else:
        rows.append(("Identity", "inferred (Security 4688: host, PID and start time; parent links are inferred)"))
    cmd = node.cmdline
    rows.append(("Command line", cmd if cmd else (CMDLINE_MISSING if node.source == "security" else
                                                  "Unavailable (not in this event)")))
    if cmd and getattr(node, "cmdline_source", ""):
        # Taken from the paired event, not this one (GEM4-61)
        rows.append(("Command line from", node.cmdline_source))
    if cmd:
        from evtx_tool.analysis.ps_extractor.event_parsers import decode_encoded_command
        dec = decode_encoded_command(cmd)
        if dec:
            rows.append(("Decoded -EncodedCommand", dec))
    if node.source == "sysmon" and node.start_ev is not None:
        for label, name in (("Original file name", "OriginalFileName"), ("Current directory", "CurrentDirectory"),
                            ("Integrity level", "IntegrityLevel"), ("Hashes", "Hashes"), ("Company", "Company"),
                            ("Product", "Product"), ("Description", "Description"),
                            ("Parent command line", "ParentCommandLine")):
            rows.append((label, f(name)))
    rows += [("User", node.user or "Unavailable"), ("Logon ID", node.logon_id or "Unavailable"),
             ("Parent image", node.parent_image or (index.nodes[node.parent_ref].image
                                                    if node.parent_ref in index.nodes else "Unavailable")),
             ("Start", fmt_ts(node.start) if node.start else "Unavailable (not in the loaded logs)"),
             ("End", fmt_ts(node.end) if node.end else f"Unavailable (no end event; lifetime bound: {node.end_bound})"),
             ("Lifetime", duration_text(node))]
    if node.corroboration:
        rows.append(("Also logged as", f"Security 4688 ({len(node.corroboration)}; inferred match, same PID and image "
                                       f"within 2 s)"))
    if node.end_corroboration:
        rows.append(("End also logged", f"{len(node.end_corroboration)} more end record(s) (Sysmon 5 / Security "
                                        f"4689) within 2 s"))
    if node.corroboration_ambiguous:
        rows.append(("Ambiguous match", f"{len(node.corroboration_ambiguous)} Security 4688 candidates; none chosen"))
    if node.ambiguous_parent:
        rows.append(("Parent", f"ambiguous: {len(node.ambiguous_parent)} processes had that PID at the time"))
    return rows


def entry_text(section: str, e) -> str:
    """One line describing an activity event."""
    ed = e.ev.get("event_data") or {}
    g = lambda n: str(_get(ed, n) or "")  # noqa: E731
    eid = e.ev.get("event_id")
    if section == "network":
        return f"{g('Protocol')} {g('SourceIp')}:{g('SourcePort')} -> {g('DestinationIp')}:{g('DestinationPort')} " \
               f"{g('DestinationHostname')} (initiated: {g('Initiated') or '?'})"
    if section == "dns":
        return f"{g('QueryName')} -> {g('QueryResults')} (status {g('QueryStatus')})"
    if section == "files":
        return f"{eid}: {g('TargetFilename') or g('Device')}"
    if section == "registry":
        return f"{g('EventType')} {g('TargetObject')} {g('Details')}".strip()
    if section == "images":
        return f"{g('ImageLoaded')} signed={g('Signed')} {g('Signature')}"
    if section == "injection":
        other = g("TargetImage") if e.direction == "as_actor" else g("SourceImage")
        what = {8: "remote thread", 10: "process access", 25: "process tampering"}.get(eid, str(eid))
        arrow = "->" if e.direction == "as_actor" else "<-"
        return f"{what} {arrow} {other} {g('GrantedAccess') or g('Type')}".strip()
    if section == "pipes":
        return f"{g('EventType')} {g('PipeName')}"
    return str(eid)


def export_dossier(node, index, coverage_lines, path: str, fmt: str = "html", fmt_ts=lambda t: t or "",
                   page: int = 200, extra=(), section_notes=None, zone: str = "UTC", page_error=None) -> str:
    """*extra*: [(section, summary, entries)] the dossier tab built (PowerShell,
    logon session); *section_notes*: {section: missing-input sentence}.  Both
    are exported, so a shared dossier says what it holds and what it could not
    see (FH-16)."""
    from evtx_tool.analysis.process_index import SECTIONS
    from evtx_tool.output.exporters import _esc, _refuse_evtx_destination
    _refuse_evtx_destination(path)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    ident = identity_pairs(node, index, fmt_ts)
    # Each time twice: in UTC (unambiguous offline, DST included) and as shown,
    # in the display zone the export names (Codex B-08).
    ident = [("Times shown in", zone)] + list(ident)
    secs = []
    errors = dict(page_error or {})
    for s in SECTIONS:
        n = index.section_count(node.ref, s)
        try:
            page_rows = index.section_page(node.ref, s, 0, page)
        except Exception as exc:                                   # noqa: BLE001
            page_rows = []
            errors.setdefault(s, f"{type(exc).__name__}: {exc}")
        rows = [(e.ts, fmt_ts(e.ts), e.direction, "inferred" if e.inferred else "", entry_text(s, e))
                for e in page_rows]
        secs.append((s, n, rows))
    summaries = {}
    for s, summary, entries in extra or ():
        rows = [(e.ts, fmt_ts(e.ts), e.direction, "inferred" if e.inferred else "",
                 getattr(e, "what", None) or entry_text(s, e)) for e in entries]
        secs.append((s, len(entries), rows))
        summaries[s] = summary
    notes = {k: v for k, v in (section_notes or {}).items() if v}
    for s, err in errors.items():                  # a section that could not be read says so (Codex B-05)
        msg = f"Could not be read: {err}. This is a read failure, not an absence of events."
        if msg not in notes.get(s, ""):
            notes[s] = (notes[s] + "\n" + msg) if notes.get(s) else msg
    lines = list(coverage_lines or [])
    # The parent chain and the descendants, as the window shows them: only
    # "Parent image" was exported (Claude audit 4, L3-09).  A placeholder
    # parent (start not loaded) is listed and says so.
    def _proc_row(p):
        return {"time (UTC)": p.start or "", "time": fmt_ts(p.start) if p.start else "Unavailable (start not loaded)",
                "image": p.image or "Unavailable", "pid": p.pid if p.pid is not None else "",
                "host": p.host or "", "command line": p.cmdline or ""}
    chain = [_proc_row(p) for p in index.ancestors(node.ref)]
    desc, todo, seen_d = [], list(index.children(node.ref)), {node.ref}
    while todo and len(desc) < 500:
        c = todo.pop(0)
        if c.ref in seen_d:
            continue
        seen_d.add(c.ref)
        desc.append(_proc_row(c))
        todo.extend(index.children(c.ref))
    desc_more = bool(todo)
    if fmt == "json":
        with export_open(path, "w", encoding="utf-8", errors="backslashreplace") as fh:
            json.dump({"coverage": lines, "time_zone": zone,
                       "row_columns": ["time (UTC)", f"time ({zone})", "side", "link", "what"],
                       "identity": dict(ident),
                       "parent_chain": chain,
                       "descendants": desc,
                       "descendants_truncated": desc_more,
                       "sections": {s: dict({"count": n, "first_rows": rows},
                                            **({"summary": summaries[s]} if s in summaries else {}),
                                            **({"coverage": notes[s]} if s in notes else {}))
                                    for s, n, rows in secs}},
                      fh, ensure_ascii=False, indent=1)
        return path
    out = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>EventHawk — Process Dossier</title>"
           "<style>body{font-family:Segoe UI,Arial,sans-serif;background:#fff;color:#1e1a14;margin:16px}"
           "table{border-collapse:collapse}td,th{border:1px solid #c4bba8;padding:3px 6px;font-size:12px;"
           "vertical-align:top}th{background:#ede8df;text-align:left}</style></head><body>",
           f"<h1>Process Dossier: {_esc(node.image or '?')}</h1>", "<p><em>Review priorities, not proof.</em></p>"]
    out += [f"<p>{_esc(ln if str(ln).startswith('Data coverage:') else 'Data coverage: ' + str(ln))}</p>"
            for ln in lines] or ["<p>Data coverage: not worked out.</p>"]          # the prefix once (L3-09)
    out.append("<table>" + "".join(f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>" for k, v in ident) + "</table>")
    _pcols = ["time (UTC)", "time", "image", "pid", "host", "command line"]

    def _ptable(rows):
        return ("<table><tr>" + "".join(f"<th>{_esc(c)}</th>" for c in _pcols) + "</tr>" + "".join(
            "<tr>" + "".join(f"<td>{_esc(r[c])}</td>" for c in _pcols) + "</tr>" for r in rows) + "</table>")
    out.append(f"<h2>Parent chain ({len(chain):,})</h2>")
    out.append(_ptable(chain) if chain else "<p>No parent in the loaded logs.</p>")
    out.append(f"<h2>Descendants ({len(desc):,}{'+' if desc_more else ''})</h2>")
    if desc_more:
        out.append(f"<p>The first {len(desc):,}; more exist.</p>")
    out.append(_ptable(desc) if desc else "<p>No child process in the loaded logs.</p>")
    for s, n, rows in secs:
        out.append(f"<h2>{_esc(SECTION_TITLES.get(s, s))} ({n:,})</h2>")
        if summaries.get(s):
            out.append(f"<p>{_esc(summaries[s])}</p>")
        if notes.get(s):
            out.append(f"<p>Data coverage: {_esc(notes[s])}</p>")
        if rows:
            more = f"<p>First {len(rows):,} of {n:,}, newest first.</p>" if n > len(rows) else ""
            out.append(more + f"<table><tr><th>Time (UTC)</th><th>Time ({_esc(zone)})</th><th>Side</th>"
                       "<th>Link</th><th>What</th></tr>" + "".join(
                "<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in r) + "</tr>" for r in rows) + "</table>")
    out.append("</body></html>")
    with export_open(path, "w", encoding="utf-8", errors="backslashreplace") as fh:
        fh.write("\n".join(out))
    return path
