"""One report for every tool window, as an HTML page, Excel, CSV or JSON.

A window fills a Report (title, notes, tables of text) and write() makes the
file.  The HTML page looks and works like the System Activity report: one
offline file with search, sorting, drop-down filters, every row in full in a
side panel, light and dark, and a print layout.  It shows what it is given and
works nothing out itself.

Text from the logs is attacker-controllable: every value is escaped, the data
cannot close its <script>, and a Content Security Policy forbids requests.
"""
from __future__ import annotations

import html as _html
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from evtx_tool.output.exporters import _scrub_surrogates, _xml_text, export_open, safe_csv_writer

FORMATS = ("html", "xlsx", "csv", "json")
XLSX_ROWS = 1_048_576                   # Excel's own limits: rows in a sheet, characters in a cell
XLSX_CELL = 32_767


@dataclass
class Table:
    title: str
    columns: list
    rows: list                          # one list of values per row
    note: str = ""                      # a sentence under the heading
    empty: str = "None in the loaded logs."
    filters: tuple = ()                 # columns that get a drop-down of their values
    flag: str = ""                      # a column whose value (not empty, not "No") marks the row
    total: "int | None" = None          # how many there are, when *rows* does not list them all

    @property
    def count(self) -> int:
        return len(self.rows) if self.total is None else self.total

    @property
    def nothing(self) -> str:
        """What to say of a table without rows: *empty* only when there are none, never when they are just not here."""
        return "" if self.rows else (self.empty if not self.count else "Not listed here.")


@dataclass
class Report:
    title: str
    subtitle: str = ""
    notes: list = field(default_factory=list)       # what the data covers and does not
    facts: list = field(default_factory=list)       # [(label, value)] under the title
    pairs: list = field(default_factory=list)       # [(field, value)]: what the report is about
    tables: list = field(default_factory=list)
    zone: str = "UTC"                               # the zone the times are in


def time_columns(zone: str) -> list:
    """Headings for a time as recorded (UTC) and as shown in *zone*; never the same name twice."""
    return ["Time (UTC)", f"Time ({zone})" if zone != "UTC" else "Time shown (UTC)"]


def _text(v) -> str:
    return "" if v is None else _xml_text(v)


_NUM = re.compile(r"-?(0|[1-9]\d{0,14})(\.\d+)?")
_TIME = re.compile(r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d(\.\d+)?)?Z?")
_DUR = re.compile(r"(\d+(\.\d+)?\s*[dhms]\s*)+(\(.*\))?")


def _kind(values) -> str:
    """num, dur (1h 02m 03s), time or text: how a column sorts.  Words in between (Unavailable) sort last."""
    seen = [v for v in values if v][:2000]
    for kind, rx in (("num", _NUM), ("time", _TIME), ("dur", _DUR)):
        hits = sum(1 for v in seen if rx.fullmatch(v.strip()))
        if hits and hits >= len(seen) * (1.0 if kind == "num" else 0.5):
            return kind
    return "text"


def _width(name: str, values) -> int:
    """A column's width in px: its heading and nine in ten of its values fit, up to a limit."""
    n = sorted(len(v) for v in values[:2000])
    return max(64, round(len(name) * 7.4) + 24, min(330, round((n[int(len(n) * .9)] if n else 0) * 7.3) + 12))


def _table_data(t: Table) -> dict:
    rows = [[_text(v) for v in r] for r in t.rows]
    cols = [[r[c] for r in rows] for c in range(len(t.columns))]
    drop = [t.columns.index(f) for f in t.filters if f in t.columns]
    return {"title": t.title, "columns": list(t.columns), "rows": rows,
            "kinds": [_kind(v) for v in cols], "widths": [_width(n, v) for n, v in zip(t.columns, cols)],
            "hidden": [i for i, v in enumerate(cols) if rows and not any(v)],
            "flag": t.columns.index(t.flag) if t.flag in t.columns else -1,
            "filters": [i for i in drop if 1 < len(Counter(cols[i])) <= 300]}


def render_html(rep: Report, generated: "datetime | None" = None) -> str:
    from evtx_tool import __version__
    from evtx_tool.output.system_activity_report import _json_for_script, _logo_data_uri
    from evtx_tool.output.tool_report_template import TEMPLATE

    def e(v):
        return _html.escape(_text(v), quote=True)
    gen = (generated or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S UTC")
    head = [f"<h1>{e(rep.title)}</h1>"]
    if rep.subtitle:
        head.append(f"<p class='lede'>{e(rep.subtitle)}</p>")
    facts = [*rep.facts, ("Times shown in", rep.zone)]
    head.append("<dl class='facts'>" + "".join(f"<div><dt>{e(k)}</dt><dd>{e(v)}</dd></div>" for k, v in facts) + "</dl>")
    if rep.pairs:
        head.append("<div class='panel about'><dl class='kv'>"
                    + "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in rep.pairs) + "</dl></div>")
    if rep.notes:
        head.append("<div class='notes'>" + "".join(
            f"<div class='note'><svg class='i'><use href='#i-info'/></svg><span>{e(n)}</span></div>"
            for n in rep.notes) + "</div>")
    nav, body = [], []
    for i, t in enumerate(rep.tables):
        n = t.count
        if t.rows:
            nav.append(f"<a href='#t{i}'>{e(t.title)}<span class='n'>{n:,}</span></a>")
        body.append(f"<section id='t{i}'{'' if t.rows else ' class=none'}><h2>{e(t.title)} ({n:,})</h2>"
                    + (f"<p class='lede'>{e(t.note)}</p>" if t.note else "")
                    + (f"<div class='tool' data-t='{i}'></div>" if t.rows else f"<p class='lede'>{e(t.nothing)}</p>")
                    + "</section>")
    foot = (f"Generated by EventHawk {e(__version__)} on {gen}. A copy of what the window showed: keep the original "
            ".evtx files as the evidence. This file is self-contained and makes no network requests.")
    page = {"__TITLE__": f"{e(rep.title)} — EventHawk", "__LOGO__": _logo_data_uri(),
            "__NAV__": "".join(nav) if len(rep.tables) > 1 else "", "__HEAD__": "".join(head),
            "__TABLES__": "".join(body), "__FOOT__": foot,
            "__DATA__": _json_for_script({"tables": [_table_data(t) for t in rep.tables]})}
    # One pass, so no value from a log can fill a placeholder.
    return re.sub("|".join(page), lambda m: page[m.group()], TEMPLATE)


def _write_csv(rep: Report, fh) -> None:
    w = safe_csv_writer(fh)
    for n in rep.notes:
        w.writerow([n])
    if rep.notes:
        w.writerow([])
    for k, v in rep.pairs:
        w.writerow([k, v])
    for i, t in enumerate(rep.tables):
        if len(rep.tables) > 1:
            if i or rep.pairs:
                w.writerow([])
            w.writerow([t.title + ("" if t.rows else f": {t.nothing}")])
            if t.note:
                w.writerow([t.note])
        if t.rows or len(rep.tables) == 1:
            w.writerow(t.columns)
            w.writerows(t.rows)


def _json_data(rep: Report) -> dict:
    out = {"title": rep.title, "time_zone": rep.zone, "notes": list(rep.notes)}
    if rep.pairs:
        out["about"] = dict(rep.pairs)
    tables = [{"title": t.title, **({"note": t.note} if t.note else {}), **({"total": t.total} if t.total is not None else {}), "columns": list(t.columns),
               "rows": [dict(zip(t.columns, r)) for r in t.rows]} for t in rep.tables]
    if len(tables) == 1:
        return {**out, "columns": tables[0]["columns"], "rows": tables[0]["rows"]}
    return {**out, "tables": tables}


def _sheet_name(title: str, used: set) -> str:
    base = re.sub(r"[\[\]:*?/\\]", " ", title).strip(" '")[:31] or "Sheet"
    name, n = base, 2
    while name.lower() in used:
        name, n = f"{base[:31 - len(str(n)) - 1]} {n}", n + 1
    used.add(name.lower())
    return name


def _number(s: str) -> "int | float | None":
    """*s* as a number when Excel then shows exactly *s*, else None: "1.10" (a network's name) would read 1.1."""
    if len(s) > 11 or not _NUM.fullmatch(s):        # Excel shows 11 characters of a number, then rounds or uses E+
        return None
    n = float(s) if "." in s else int(s)
    return n if str(n) == s and not ("." in s and s.endswith("0")) else None


def _write_xlsx(rep: Report, fh) -> None:
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    for t in rep.tables:
        if len(t.rows) >= XLSX_ROWS:
            raise ValueError(f"{t.title}: {len(t.rows):,} rows, and an Excel sheet holds {XLSX_ROWS - 1:,}. "
                             "Export as CSV or JSON instead.")
    wb = Workbook(write_only=True)
    bold, fill = Font(bold=True, color="1E1A14"), PatternFill("solid", fgColor="EDE8DF")
    top, wrap = Alignment(vertical="top"), Alignment(vertical="top", wrap_text=True)

    def cell(ws, v, style=None, number=False):
        s = _scrub_surrogates(_text(v))
        if not style and not number and len(s) <= XLSX_CELL and s[:1] not in ("=", "#"):
            return s                            # plain text needs no cell object: three times faster
        if number and s:
            c = WriteOnlyCell(ws, value=_number(s))
        else:
            if len(s) > XLSX_CELL:
                tail = f"… [cut: {len(s):,} characters, Excel holds {XLSX_CELL:,}; the CSV and JSON exports have all]"
                s = s[:XLSX_CELL - len(tail)] + tail
            c = WriteOnlyCell(ws, value=s)
            c.data_type = "s"                       # text, also when it starts with "=": never a formula
        if style:
            c.font, c.fill, c.alignment = bold, fill, top
        return c

    used: set = set()
    about = wb.create_sheet(_sheet_name("About", used))
    about.column_dimensions["A"].width, about.column_dimensions["B"].width = 26, 110
    for k, v in [("Report", rep.title), *([("", rep.subtitle)] if rep.subtitle else []), ("Times shown in", rep.zone),
                 *rep.facts, *rep.pairs, *((f"Note {i}", n) for i, n in enumerate(rep.notes, 1)),
                 *((t.title, " ".join(x for x in (t.note, t.nothing) if x)) for t in rep.tables if t.note or not t.rows)]:
        line = [cell(about, k, style=True), WriteOnlyCell(about, value="")]
        line[1].value, line[1].data_type, line[1].alignment = _scrub_surrogates(_text(v))[:XLSX_CELL], "s", wrap
        about.append(line)
    for t in rep.tables:
        ws = wb.create_sheet(_sheet_name(t.title, used))
        d = _table_data(t)
        for i, w in enumerate(d["widths"], 1):
            ws.column_dimensions[get_column_letter(i)].width = min(60, w / 7)
        ws.freeze_panes = "A2"
        if t.rows:
            ws.auto_filter.ref = f"A1:{get_column_letter(len(t.columns))}{len(t.rows) + 1}"
        ws.append([cell(ws, c, style=True) for c in t.columns])
        # A column is numbers only when every value reads the same as one; _kind looked at the first 2,000.
        num = [k == "num" and all(_number(r[i]) is not None for r in d["rows"] if r[i]) for i, k in enumerate(d["kinds"])]
        for r in d["rows"]:
            ws.append([cell(ws, v, number=n) for v, n in zip(r, num)])
    wb.save(fh)


def write(rep: Report, path: str, fmt: str) -> str:
    """Write *rep* to *path*.  Never over an event log; a failed export leaves the old file (export_open)."""
    if fmt == "html":
        page = render_html(rep)
        with export_open(path, "w", encoding="utf-8", errors="backslashreplace", newline="\n") as fh:
            fh.write(page)
    elif fmt == "json":
        with export_open(path, "w", encoding="utf-8", errors="backslashreplace") as fh:
            json.dump(_json_data(rep), fh, ensure_ascii=False, indent=1, default=str)
    elif fmt == "csv":
        with export_open(path, "w", encoding="utf-8-sig", newline="", errors="backslashreplace") as fh:
            _write_csv(rep, fh)
    elif fmt == "xlsx":
        with export_open(path, "wb") as fh:
            _write_xlsx(rep, fh)
    else:
        raise ValueError(f"unknown export format {fmt!r}")
    return path
