"""Persistence view exports: CSV (formula-safe), JSON and an offline HTML page.

Every export states the coverage lines and that the logs show changes only
inside the period they cover, so a shared copy says what it could not see.
"""
from __future__ import annotations

import csv
import json
import os

# Every export through export_open (temp file, moved into place), a lone
# surrogate written as \uXXXX, CSV with the BOM Excel needs (Gemini audit 4,
# GEM4-40: they crashed, had no BOM and wrote the destination directly).
from evtx_tool.output.exporters import export_open  # noqa: E402

def columns(zone: str = "UTC") -> list:
    """The column headings; the times are in *zone*, the zone the export's
    fmt_ts writes (FH-08: they said UTC whatever the zone was)."""
    return ["Type", "Name", "What runs", "Earlier commands", "Account", f"First created ({zone})",
            f"Last changed ({zone})", f"Deleted ({zone})", "Host", "Status", "Hints", "Evidence"]


COLUMNS = columns()


def _row(it, fmt_ts) -> list:
    from evtx_tool.analysis.persistence import LABELS
    ev = "; ".join(f"{fmt_ts(e.ts)} {e.ev.get('provider', '')} {e.ev.get('event_id', '')} {e.action} "
                   f"[{os.path.basename(str(e.ev.get('source_file') or ''))} #{e.ev.get('record_id', '')}]"
                   for e in it.evidence)
    earlier = " | ".join(f"{fmt_ts(t)} {r}" for t, r in getattr(it, "runs_history", [])[:-1])
    return [LABELS.get(it.mechanism, it.mechanism), it.name, it.runs or "Unavailable", earlier, it.account,
            fmt_ts(it.first_created) if it.first_created else "Unavailable (creation not in the logs)",
            fmt_ts(it.last_changed) if it.last_changed else "", fmt_ts(it.deleted) if it.deleted else "",
            it.host_shown or it.host, it.status, " | ".join(it.hints), ev]   # the recorded Computer (L4-06)


def export(result, coverage_lines, path: str, fmt: str, fmt_ts=lambda t: t or "", zone: str = "UTC",
           items=None, filters: str = "") -> str:
    """*items*: the items the view shows (its filters); all items when None."""
    from evtx_tool.analysis.coverage_text import ALWAYS_PERSISTENCE
    from evtx_tool.output.exporters import _refuse_evtx_destination, csv_cell, _esc
    _refuse_evtx_destination(path)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    lines = list(coverage_lines or []) + [ALWAYS_PERSISTENCE]
    chosen = list(result.items) if items is None else list(items)
    if len(chosen) != len(result.items):
        # The export held every item whatever the filters showed (Codex B-10).
        lines.append(f"Items exported: {len(chosen):,} of {len(result.items):,}, as the view's filters show them"
                     + (f" ({filters})" if filters else "") + ".")
    rows = [_row(it, fmt_ts) for it in chosen]
    COLUMNS = columns(zone)
    if fmt == "csv":
        with export_open(path, "w", encoding="utf-8-sig", newline="", errors="backslashreplace") as fh:
            w = csv.writer(fh)
            for ln in lines:
                w.writerow([csv_cell(ln)])
            w.writerow([])
            w.writerow(COLUMNS)
            for r in rows:
                w.writerow([csv_cell(c) for c in r])
    elif fmt == "json":
        with export_open(path, "w", encoding="utf-8", errors="backslashreplace") as fh:
            json.dump({"coverage": lines, "columns": COLUMNS, "items": [dict(zip(COLUMNS, r)) for r in rows]},
                      fh, ensure_ascii=False, indent=1)
    elif fmt == "html":
        out = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>EventHawk — Persistence</title>"
               "<style>body{font-family:Segoe UI,Arial,sans-serif;background:#fff;color:#1e1a14;margin:16px}"
               "table{border-collapse:collapse;width:100%}td,th{border:1px solid #c4bba8;padding:4px;"
               "vertical-align:top;font-size:12px}th{background:#ede8df}p.cov{margin:2px 0}</style></head><body>",
               "<h1>Persistence</h1><p><em>Review priorities, not verdicts.</em></p>"]
        out += [f"<p class='cov'>{_esc(ln)}</p>" for ln in lines]
        out.append("<table><thead><tr>" + "".join(f"<th>{_esc(c)}</th>" for c in COLUMNS) + "</tr></thead><tbody>")
        out += ["<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in r) + "</tr>" for r in rows]
        out.append("</tbody></table></body></html>")
        with export_open(path, "w", encoding="utf-8", errors="backslashreplace") as fh:
            fh.write("\n".join(out))
    else:
        raise ValueError(f"unknown export format {fmt!r}")
    return path
