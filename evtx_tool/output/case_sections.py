"""The case pack: what the HTML and PDF reports show for a case.

``build`` turns a case into report sections, shared by exporters.export_html
and pdf_exporter.export_pdf: the case header, the analyst's summary and
conclusions (labelled as the analyst's words, never as EventHawk findings), a
time-ordered timeline of annotated and bookmarked events, every note grouped by
kind (loaded, not loaded, ambiguous or unresolved, each with its snapshot),
compact copies of referenced items from the views that registered a renderer,
and the limits: every data-coverage line, and the reminder that EventHawk keeps
parsed values, not the original XML.  Times are UTC as recorded.
``export_case_pack`` writes the HTML, PDF and JSON copy.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

FOOTER = "An analyst's working record, not a chain-of-custody document."
PRESERVE = ("EventHawk keeps parsed values, not the original XML of each event: preserve the original EVTX files; "
            "they are the evidence.")
NOTES_LABEL = "Analyst's notes: the analyst's words, not EventHawk findings."
_STATE = {"loaded": "loaded", "not-loaded": "not loaded", "ambiguous": "ambiguous", "unresolved": "unresolved"}
_KIND = {"event": "Events", "event-file": "Events", "process": "Processes", "process-inferred": "Processes (inferred)",
         "ioc": "IOCs", "chain": "Chains", "session": "Logon sessions", "persistence": "Persistence items",
         "netrow": "Network rows"}

_RENDERERS: dict = {}


def register(kind: str, fn) -> None:
    """*fn(note, resolved, ctx) -> list[(label, value)]*: a compact copy of a referenced item."""
    _RENDERERS[kind] = fn


@dataclass
class Section:
    title: str
    label: str = ""
    paragraphs: list = field(default_factory=list)
    header: list | None = None
    rows: list = field(default_factory=list)


@dataclass
class CaseReport:
    case: object
    sections: list
    footer: str = FOOTER


def _snap_text(kind, snap) -> str:
    if not snap:
        return "(no snapshot)"
    if kind in ("event", "event-file"):
        return (f"{snap.get('time', '')} {snap.get('host', '')} Event {snap.get('event_id', '')} "
                f"{snap.get('description') or snap.get('provider') or ''} [{snap.get('file', '')}]").strip()
    return "; ".join(f"{k}: {v}" for k, v in snap.items())


def build(case, ctx=None, coverage_lines=None, sysmon: str | None = None) -> CaseReport:
    from evtx_tool.case.attach import attach
    from evtx_tool.core.evidence_ref import ResolveContext
    ctx = ctx or ResolveContext()
    # A reference absent from readable evidence is an ordinary unresolved
    # note. A failed evidence read must reach the export error handler.
    res = attach(case, ctx, strict=True)
    state = {k: _STATE.get(v.state, v.state) for k, v in res.items()}
    secs = []
    inputs = "; ".join(f"{i.get('name', '')} ({i.get('size', '?')} bytes, modified {i.get('modified', '?')}"
                       + (f", SHA-256 {i['sha256']}" if i.get("sha256") else "")
                       + (f"; {i['note']}" if i.get("note") else "") + ")"
                       for i in case.inputs) or "not recorded"
    secs.append(Section("Case", header=["Field", "Value"], rows=[
        ["Case", case.name], ["Analyst", case.analyst or "not set"], ["Created (UTC)", case.created],
        ["Updated (UTC)", case.updated], ["EventHawk version", case.eventhawk_version or "unknown"],
        ["Time zone setting", f"{case.timezone} (the app's display zone; the times in this pack are UTC)"], ["Input files", inputs],
        ["Analyses run", ", ".join(case.analyses) or "not recorded"],
        ["Sysmon events in the loaded logs", sysmon or "Unavailable (coverage was not worked out)"],
        ["Data coverage", case.coverage or "see Limits"]]))
    secs.append(Section("Summary and conclusions", label=NOTES_LABEL,
                        paragraphs=[f"Summary: {case.summary or '(none written)'}",
                                    f"Conclusions: {case.conclusions or '(none written)'}"]))
    evn = sorted((n for n in case.notes if n.ref.kind in ("event", "event-file")),
                 key=lambda n: str(n.snapshot.get("time") or ""))
    secs.append(Section("Timeline of annotated and bookmarked events", label=NOTES_LABEL,
                        header=["Time (UTC)", "Host", "Event ID", "What", "File", "State", "Tags", "Note"],
                        rows=[[str(n.snapshot.get("time", "")), str(n.snapshot.get("host", "")),
                               str(n.snapshot.get("event_id", "")), str(n.snapshot.get("description") or ""),
                               str(n.snapshot.get("file", "")), state.get(n.id, "unresolved"), ", ".join(n.tags),
                               n.text] for n in evn]))
    rows = []
    for n in sorted(case.notes, key=lambda n: (_KIND.get(n.ref.kind, n.ref.kind), n.created)):
        rows.append([_KIND.get(n.ref.kind, n.ref.kind), _snap_text(n.ref.kind, n.snapshot),
                     state.get(n.id, "unresolved"), ", ".join(n.tags), n.text])
    secs.append(Section("Notes by kind", label=NOTES_LABEL, header=["Kind", "Evidence", "State", "Tags", "Note"],
                        rows=rows))
    for kind, fn in _RENDERERS.items():
        items = []
        for n in case.notes:
            if n.ref.kind != kind:
                continue
            r = res.get(n.id)
            try:
                pairs = fn(n, r, ctx) or []
            except Exception:                           # noqa: BLE001
                pairs = [("Unavailable", "the item could not be rendered")]
            for label, value in pairs:
                items.append([_snap_text(kind, n.snapshot), str(label), str(value)])
        if items:
            secs.append(Section(f"Referenced {_KIND.get(kind, kind).lower()}", header=["Item", "Field", "Value"],
                                rows=items))
    limits = list(coverage_lines or []) or ["Data coverage was not worked out for this pack."]
    limits += [PRESERVE,
               "A note marked 'not loaded', 'ambiguous' or 'unresolved' points at evidence that is not in the "
               "loaded logs or could not be matched to one record; its snapshot is shown as recorded."]
    secs.append(Section("Limits", paragraphs=limits))
    return CaseReport(case, secs)


def _safe(name: str) -> str:
    return (re.sub(r"[^\w.-]+", "_", name or "case").strip("._") or "case")[:60]


def export_case_pack(case, ctx, out_dir, formats=("html", "pdf", "json"), coverage_lines=None,
                     sysmon: str | None = None) -> list:
    """Write the case pack; returns the paths written."""
    from evtx_tool.case import store
    os.makedirs(out_dir, exist_ok=True)
    rep = build(case, ctx, coverage_lines, sysmon)
    from evtx_tool.case.attach import attach
    res = attach(case, ctx, strict=True)
    events = []
    for n in case.notes:
        r = res.get(n.id)
        if r is not None and r.state == "loaded" and isinstance(r.obj, dict) and n.ref.kind.startswith("event"):
            events.append(r.obj)
    events.sort(key=lambda e: str(e.get("timestamp") or ""))
    base = os.path.join(out_dir, f"{_safe(case.name)}-case-pack")
    # All or nothing (Codex audit A3-03): writing the final files one after
    # another left a new HTML/PDF beside an old JSON when the JSON could not be
    # replaced.  Every file is written under a temporary name first; the old
    # files are moved aside, the new ones moved in, and on any failure the old
    # pack is put back exactly as it was.
    import uuid
    tag = uuid.uuid4().hex[:8]
    staged = []                                     # (temporary, final)
    try:
        if "html" in formats:
            from evtx_tool.output.exporters import export_html
            staged.append((f"{base}.{tag}.tmp.html", base + ".html"))
            export_html(events, staged[-1][0], case=rep)
        if "pdf" in formats:
            from evtx_tool.output.pdf_exporter import export_pdf
            staged.append((f"{base}.{tag}.tmp.pdf", base + ".pdf"))
            export_pdf(events, staged[-1][0], case=rep, title=f"Case pack: {case.name}")
        if "json" in formats:
            staged.append((f"{base}.{tag}.tmp.json", base + ".json"))
            store.save(case, staged[-1][0])
        _swap_in(staged, tag)
    finally:
        for t, _f in staged:
            try:
                if os.path.exists(t):
                    os.remove(t)
            except OSError:
                pass
    return [f for _t, f in staged]


def _swap_in(staged: list, tag: str) -> None:
    """Move every (temporary, final) pair into place together, or none."""
    moved_aside = []                                # (final, backup)
    placed = []
    from evtx_tool.output.exporters import _refuse_evtx_destination
    for _t, final in staged:
        _refuse_evtx_destination(final)             # never over an event log (GEM4-07)
    try:
        for _t, final in staged:
            if os.path.exists(final):
                bak = f"{final}.{tag}.bak"
                os.replace(final, bak)              # fails while another program holds it open
                moved_aside.append((final, bak))
        for t, final in staged:
            os.replace(t, final)
            placed.append(final)
    except OSError:
        for final in placed:
            try:
                os.remove(final)
            except OSError:
                pass
        for final, bak in moved_aside:
            try:
                os.replace(bak, final)
            except OSError:
                pass
        raise
    for _final, bak in moved_aside:
        try:
            os.remove(bak)
        except OSError:
            pass
