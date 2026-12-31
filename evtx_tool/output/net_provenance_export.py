"""Network Provenance exports: CSV (formula-safe), JSON, Excel and an HTML report (tool_report).

Each export states the time window used for the join and the coverage lines,
and says that a link is a time association, not proof.
"""
from __future__ import annotations

import csv
import json
import os

# Every export through export_open (temp file, moved into place), a lone
# surrogate written as \uXXXX, CSV with the BOM Excel needs (Gemini audit 4,
# GEM4-40: they crashed, had no BOM and wrote the destination directly).
from evtx_tool.output.exporters import export_open  # noqa: E402

COLUMNS = ["Time", "Host", "Process", "User", "Domain", "Status", "Resolved to", "Connections", "First", "Last", "Count",
           "Delay (s)", "Match", "No-observed filters", "Priority", "Reasons"]
COLUMNS_SHOWN = COLUMNS
NOTE = "A link is a time association (an address the lookup returned, inside the window), not proof."


_RR_NAMES = {"2": "NS", "6": "SOA", "12": "PTR", "15": "MX", "16": "TXT", "33": "SRV"}


def _resolved_text(r) -> str:
    """Addresses, then CNAMEs and other answers, each named by record type:
    NS, SOA and SRV answers sat among the addresses unlabelled (Claude audit
    4, L3-11).  An answer of a type not known here keeps its raw text."""
    def _lbl(tok):
        parts = str(tok).split()
        if len(parts) >= 3 and parts[0].lower() == "type:":
            return f"{_RR_NAMES.get(parts[1], 'type ' + parts[1])} {parts[-1]}"
        if len(parts) >= 2 and parts[0].lower().startswith("type:") and parts[0][5:].isdigit():
            n = parts[0][5:]                                   # "type:2 host", no space (GEM5-13)
            return f"{_RR_NAMES.get(n, 'type ' + n)} {parts[-1]}"
        return str(tok)
    return "; ".join(list(r.answers) + [f"CNAME {c}" for c in r.cnames] + [_lbl(u) for u in r.unknown])


def row_values(r, fmt_ts=lambda t: t or "") -> list:
    return [fmt_ts(r.ts), r.host, r.proc_image or "Unavailable", r.user, r.domain,
            ("failed (" + r.status + ")") if r.failed else r.status, _resolved_text(r),
            r.connections_text, fmt_ts(r.first) if r.first else "", fmt_ts(r.last) if r.last else "",
            str(r.count) if r.count else "", "" if r.delay_s is None else f"{r.delay_s:g}", r.match_text,
            r.no_observed or ("applies" if r.match in ("dns-only", "connection-only") else ""),
            str(r.priority) if r.priority else "", " | ".join(r.reasons)]


def export(result, coverage_lines, path: str, fmt: str, fmt_ts=lambda t: t or "", rows=None,
           zone: str = "UTC") -> str:
    from evtx_tool.output.exporters import _refuse_evtx_destination, csv_cell
    _refuse_evtx_destination(path)
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    rows = result.rows if rows is None else rows
    # Once: a line that already says "Data coverage:" read "Data coverage:
    # Data coverage: ..." (Claude audit 4, L3-09).
    head = [ln if str(ln).startswith("Data coverage:") else f"Data coverage: {ln}"
            for ln in (coverage_lines or [])] or ["Data coverage: not worked out."]
    head += [f"Time window for the join: {result.window_s} s after each lookup.", NOTE,
             f"Times are shown in {zone}; Time (UTC) gives each row's time in UTC."]
    # The shown time names its zone, and UTC sits beside it (Codex B-08).
    from evtx_tool.output.tool_report import time_columns
    COLUMNS = time_columns(zone) + COLUMNS_SHOWN[1:]
    vals = [[r.ts] + row_values(r, fmt_ts) for r in rows]
    if fmt == "csv":
        with export_open(path, "w", encoding="utf-8-sig", newline="", errors="backslashreplace") as fh:
            w = csv.writer(fh)
            for ln in head:
                w.writerow([csv_cell(ln)])
            w.writerow([])
            w.writerow(COLUMNS)
            for v in vals:
                w.writerow([csv_cell(c) for c in v])
    elif fmt == "json":
        with export_open(path, "w", encoding="utf-8", errors="backslashreplace") as fh:
            json.dump({"coverage": head, "window_s": result.window_s, "time_zone": zone, "columns": COLUMNS,
                       "rows": [dict(zip(COLUMNS, v)) for v in vals]}, fh, ensure_ascii=False, indent=1)
    elif fmt in ("html", "xlsx"):
        from evtx_tool.output.tool_report import Report, Table, write
        write(Report("Network Provenance", "Leads, not proof.", notes=head, facts=[("Rows", f"{len(vals):,}")], zone=zone,
                     tables=[Table("Lookups and connections", COLUMNS, vals, flag="Reasons",
                                   filters=("Host", "User", "Match"))]), path, fmt)
    else:
        raise ValueError(f"unknown export format {fmt!r}")
    return path
