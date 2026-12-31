"""
Export matched events to CSV, JSON, XML, HTML, or PDF formats.

All exporters:
  - Stream-write to file (memory-efficient for large result sets)
  - Include all event fields + event_data sub-fields
  - UTF-8 encoded output

HTML exporter now includes:
  - MITRE ATT&CK summary table (if attack_summary provided)
  - IOC section (if iocs provided)
  - Correlation chains section (if chains provided)
  - Per-event ATT&CK badges
  - Case notes section (if case provided)
"""

from __future__ import annotations

import base64
import contextlib
import csv
import json
import logging
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from evtx_tool.core._json_compat import fast_dumps
from evtx_tool.output.system_activity_template import _DARK, _LIGHT

logger = logging.getLogger(__name__)


# ── Formula-safe CSV / XLSX (user, 2026-11-06) ───────────────────────────────
# Event values are attacker-controlled.  A CSV cell starting with = + - @ TAB
# or CR, or with = + - @ after blank characters (ruling R37), is run as a formula by Excel / LibreOffice when the file is opened
# (=HYPERLINK, DDE calls).  Such a cell gets ONE leading apostrophe, the
# standard text marker: the spreadsheet shows the value as text, and the
# original is the cell without that first apostrophe.  Plain numbers ("-1",
# "+44", "1e5") and the lone "-" Windows writes for "no value" cannot be
# formulas and are written unchanged.  csv.writer quotes commas, quotes and
# line breaks, so no value spills into another cell.  JSON / XML / HTML keep
# the exact values.
_PLAIN_NUMBER = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")
_FORMULA_FIRST = frozenset("=+-@\t\r")


def csv_cell(value):
    """*value*, made safe to open in a spreadsheet (see above)."""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in _FORMULA_FIRST:
        risky = value
    else:
        # Ruling R37 (2026-11-17, Gemini 6-12): blank characters (str.isspace)
        # before = + - @ do not make a formula safe.
        risky = value.lstrip().rstrip()
        if not risky or risky[0] not in "=+-@":
            return value
    if risky == "-" or _PLAIN_NUMBER.fullmatch(risky):
        return value
    return "'" + value


class _SafeCsvWriter:
    """csv.writer whose every cell goes through csv_cell()."""

    def __init__(self, writer):
        self._w = writer

    def writerow(self, row):
        return self._w.writerow([csv_cell(c) for c in row])

    def writerows(self, rows):
        for r in rows:
            self.writerow(r)

    def __getattr__(self, name):
        return getattr(self._w, name)


def safe_csv_writer(f, *args, **kwargs):
    """Every CSV EventHawk writes goes through this (formula-safe cells)."""
    return _SafeCsvWriter(csv.writer(f, *args, **kwargs))


class SafeDictWriter(csv.DictWriter):
    """csv.DictWriter whose every value goes through csv_cell()."""

    def writerow(self, rowdict):
        return super().writerow({k: csv_cell(v) for k, v in rowdict.items()})

    def writerows(self, rowdicts):
        for r in rowdicts:
            self.writerow(r)


def xlsx_text_cells(cells) -> None:
    """Store text starting with '=' as text, not as a formula (openpyxl turns
    such a string into a formula).  The value stays exactly as it is."""
    for c in cells:
        if isinstance(c.value, str) and c.value.startswith("="):
            c.data_type = "s"

# ── WASM search module location ────────────────────────────────────────────────
# Built with: wasm-pack build --target no-modules --release --out-dir pkg
# (run from evtx_search_wasm/).  If the pkg/ dir is absent, export_html() falls
# back to the pure-JS pre-built search data (_SD) automatically.
_WASM_PKG_DIR = Path(__file__).resolve().parents[2] / "evtx_search_wasm" / "pkg"

# ── Shared helpers ─────────────────────────────────────────────────────────────

LEVEL_NAMES = {0: "Information", 1: "Critical", 2: "Error", 3: "Warning",   # 0: as Event Viewer
               4: "Information", 5: "Verbose"}

# The CSV layout, shared by Normal mode (export_csv) and Juggernaut mode
# (main_window._JMExportWorker): the same events must give the same file in
# either mode.  EventData follows as one ED_<name> column per field.
# RecordNumber is the record header number (unique in its file),
# EventRecordID the XML number Windows assigned -- EvtxECmd's two columns
# (user, 2026-11-05).  They differ in a file saved as part of a larger log.
CSV_BASE_KEYS = ["RecordNumber", "EventRecordID", "EventID", "Timestamp", "Channel", "Provider",
                 "Computer", "Level", "LevelName", "Task", "Keywords",
                 "UserID", "ProcessID", "SourceFile", "ATT&CK"]


# When rows x distinct EventData field names exceeds this, an export writes
# EventData as ONE JSON column ("EventData") instead of one ED_<name> column
# per field.  The cost of per-field columns is that grid of mostly empty
# cells: a mixed 1.7M-event export with ~2,850 field names (4.9 billion
# cells) was 5.2 GB and 138 s per-field against 0.94 GB and 26 s compact,
# while a whole machine's Security+System export (4,414 events, 232 names,
# ~1M cells) stays per-field.  The same rule in both modes, so the same events
# still give the same file.
MAX_ED_CELLS = 50_000_000


def custom_headers(titles, reserved=()) -> list[str]:
    """CSV headers of custom columns, in order: each title, made distinct from
    the built-in headers ("EventID" -> "EventID (custom)"), from the EventData
    columns ("ED_..." / "EventData", plus the actual expanded headers passed as
    *reserved*) and from each other ("... (custom 2)"), so a reader keyed by
    header never loses a value (Codex audit-5 E5-04; audit-5b A5B-CSV-ED: a
    title "ED_payload" became "ED_payload (custom)", the header of an
    EventData field named "payload (custom)")."""
    taken = set(CSV_BASE_KEYS) | {"EventData"} | set(reserved)
    out: list[str] = []
    for t in titles:
        h, n = t, 1
        while h in taken or (h == t and t.startswith("ED_")):
            h = f"{t} (custom)" if n == 1 else f"{t} (custom {n})"
            n += 1
        taken.add(h)
        out.append(h)
    return out


def csv_headers(ed_keys, rows: int, custom_titles=()) -> list[str]:
    """Full CSV header for *rows* events whose EventData field names are *ed_keys*;
    custom columns (titles in order) follow the base columns."""
    names = set(ed_keys)
    if len(names) * rows > MAX_ED_CELLS:
        return CSV_BASE_KEYS + custom_headers(custom_titles) + ["EventData"]
    ed_headers = sorted(f"ED_{k}" for k in names)
    return CSV_BASE_KEYS + custom_headers(custom_titles, reserved=ed_headers) + ed_headers


def csv_row(event: dict, ed_pos: dict, width: int) -> list:
    """One CSV row in the ``csv_headers`` layout.

    *ed_pos* maps each "ED_<name>" header to its column; *width* is the header
    length.  Only the fields an event has are filled, so the cost per row does
    not grow with the hundreds of ED_ columns a mixed export carries (mapping
    every row over every header made a 1.7M-row export take minutes).

    SourceFile is the full path: logs collected from several machines are
    usually all named Security.evtx, so a bare name cannot say which one a
    row came from.
    """
    row = [
        event.get("record_id", ""),
        "" if event.get("event_record_id") is None else event.get("event_record_id"),
        event.get("event_id", ""), event.get("timestamp", ""),
        event.get("channel", ""), event.get("provider", ""), event.get("computer", ""),
        event.get("level", ""), event.get("level_name", ""), event.get("task", ""),
        event.get("keywords", ""), event.get("user_id", ""), event.get("process_id", ""),
        event.get("source_file", "") or "",
        "; ".join(f"{t['tid']}:{t['name']}" for t in (event.get("attack_tags") or [])),
    ]
    row.extend([""] * (width - len(row)))
    # Custom columns sit right after the base columns, in title order (every
    # event carries the same titles, from core.custom_columns.with_custom_columns).
    for i, v in enumerate((event.get("custom_columns") or {}).values()):
        row[len(CSV_BASE_KEYS) + i] = v
    ed = event.get("event_data", {}) or {}
    if "EventData" in ed_pos:                    # compact layout (see MAX_ED_COLUMNS)
        # Always valid JSON, "{}" for an event without data, so the column can
        # be parsed row by row.
        row[ed_pos["EventData"]] = _safe_dumps(ed)
    elif isinstance(ed, dict):
        for k, v in ed.items():
            row[ed_pos[f"ED_{k}"]] = event_data_text(v)
    return row


# ── CSV ────────────────────────────────────────────────────────────────────────

def export_csv(events: list[dict], filepath: str, **_) -> int:
    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    # FINDING-18: replace _collect_csv_headers() (separate O(n) pre-pass with
    # list+set overhead) with a tight set comprehension — same O(n) complexity
    # but avoids the extra function call, list.append() loop, and intermediate
    # list construction.
    headers = csv_headers({k for ev in events for k in (ev.get("event_data") or {})}, len(events),
                          list((events[0].get("custom_columns") or {}) if events else ()))
    pos, width = {h: i for i, h in enumerate(headers)}, len(headers)
    with open(filepath, "w", newline="", errors="backslashreplace", encoding="utf-8-sig") as f:
        writer = safe_csv_writer(f)
        writer.writerow(headers)
        count = 0
        for ev in events:
            writer.writerow(csv_row(ev, pos, width))
            count += 1
    logger.info("CSV export: %d events -> %s", count, filepath)
    return count


# ── JSON ───────────────────────────────────────────────────────────────────────

def export_json(events: list[dict], filepath: str, **_) -> int:
    # Perf fix #7: stream-write per-event instead of json.dump(entire_list).
    # Reduces peak memory from 2x events list to ~1x (no serialization buffer).
    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    with open(filepath, "w", errors="backslashreplace", encoding="utf-8") as f:
        f.write("[\n")
        for i, ev in enumerate(events):
            if i > 0:
                f.write(",\n")
            f.write(_safe_dumps(ev, indent=2))
        f.write("\n]\n")
    logger.info("JSON export: %d events -> %s", len(events), filepath)
    return len(events)


# ── XML ────────────────────────────────────────────────────────────────────────

# XML 1.0 permits only #x9, #xA, #xD, #x20-#xD7FF, #xE000-#xFFFD and
# #x10000-#x10FFFF.  Windows event data is not so restricted: command lines,
# registry values and attacker-controlled fields routinely carry raw control
# bytes.  Feeding one to lxml raises ValueError (and export_xml only catches
# ImportError, so the export died), while the stdlib path wrote them straight
# through and produced a file that is NOT well-formed XML — a corrupt
# deliverable with no error shown, which is the worse of the two.
_XML_ILLEGAL = re.compile(
    "[^\u0009\u000A\u000D\u0020-\uD7FF\uE000-\uFFFD\U00010000-\U0010FFFF]"
)


def _xml_text(v) -> str:
    r"""Make a value safe for XML WITHOUT silently discarding evidence.

    An illegal codepoint is rendered as a visible, reversible ``\xNN`` escape
    rather than dropped or replaced by U+FFFD, so the examiner can still see
    exactly which byte was present in the log.
    """
    return _XML_ILLEGAL.sub(lambda m: "\\x%02X" % ord(m.group()), str(v))


# ── Nested event data ──────────────────────────────────────────────────────────
# The parser keeps two kinds of event data nested:
#   * unnamed <Data> items (Windows PowerShell 400/403/600/800, ...):
#       {"#text": ["  Add-Type ...\n", "\tDetailSequence=1\r\n..."]}
#   * structured UserData (Setup / CBS servicing, ...):
#       {"#attributes": {"xmlns": "..."}, "Client": "...", "ErrorCode": "0x0"}
# ``str()`` of those is a Python printout -- quotes, brackets and the two
# characters backslash-r backslash-n instead of a line break -- which is what
# XML, CSV and HTML used to contain.  JSON keeps the nesting and is unchanged.

_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def _scrub_surrogates(o):
    """*o* with every lone UTF-16 surrogate written as the text "\\uXXXX"."""
    if isinstance(o, str):
        return _LONE_SURROGATE.sub(lambda m: "\\u%04x" % ord(m.group()), o)
    if isinstance(o, dict):
        return {_scrub_surrogates(k): _scrub_surrogates(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_scrub_surrogates(v) for v in o]
    return o


def _safe_dumps(obj, **kw) -> str:
    """fast_dumps, but a lone surrogate (a broken WCHAR string in a log) is
    written as text instead of aborting the export (Gemini audit 6-15).  The
    scrub runs only when the plain dump fails, so it costs nothing normally."""
    try:
        return fast_dumps(obj, **kw)
    except (TypeError, ValueError, UnicodeError):
        return fast_dumps(_scrub_surrogates(obj), **kw)


def event_data_text(v) -> str:
    """One event-data value as readable text: CSV cells, HTML report, search.

    Unnamed items are written verbatim, one per line; fields as
    ``Name: value``; deeper levels as dotted names (``Outer.Inner: value``)
    so no value is re-indented or otherwise altered; attributes last as
    ``@name: value``.  Plain values are returned as ``str(v)``; None as "".
    """
    if v is None:
        return ""
    if not isinstance(v, (dict, list, tuple)):
        # A lone surrogate is shown as \uXXXX here too (Gemini 6-15; only
        # containers were cleaned).
        return _LONE_SURROGATE.sub(lambda m: "\\u%04x" % ord(m.group()), str(v))
    lines: list[str] = []

    def walk(x, name: str) -> None:
        if isinstance(x, dict):
            for k, y in x.items():
                if k == "#attributes" and isinstance(y, dict):
                    continue
                walk(y, name if k == "#text" else (f"{name}.{k}" if name else str(k)))
            attrs = x.get("#attributes")
            if isinstance(attrs, dict):
                for k, y in attrs.items():
                    lines.append(f"@{name + '.' if name else ''}{k}: {event_data_text(y)}")
        elif isinstance(x, (list, tuple)):
            for y in x:
                walk(y, name)
        else:
            t = "" if x is None else str(x)
            lines.append(f"{name}: {t}" if name else t)

    walk(v, "")
    # A lone surrogate (not encodable as UTF-8) is shown as \uXXXX, as the
    # old printout did, instead of failing the CSV / HTML export.
    return _LONE_SURROGATE.sub(lambda m: "\\u%04x" % ord(m.group()), "\n".join(lines))


def _xml_fill(el, v, sub) -> None:
    """Write event-data value *v* into XML element *el* as data, not a printout.

    Scalars become the element's text.  Unnamed items become ``<Item>``
    children, fields ``<Field Name="...">`` children and XML attributes of the
    original ``<Attribute Name="...">`` children, recursively -- every value
    can be read back exactly.  *sub(parent, tag, name)* makes a child (lxml or
    the stdlib writer's tree).
    """
    if isinstance(v, dict):
        attrs = v.get("#attributes")
        if isinstance(attrs, dict):
            for k, x in attrs.items():
                _xml_fill(sub(el, "Attribute", k), x, sub)
        for k, x in v.items():
            if k == "#attributes" and isinstance(x, dict):
                continue                    # an odd non-dict one is kept as a Field
            if k == "#text":
                if isinstance(x, (list, tuple)):
                    for it in x:
                        _xml_fill(sub(el, "Item", None), it, sub)
                else:
                    el.text = "" if x is None else _xml_text(x)
                continue
            _xml_fill(sub(el, "Field", k), x, sub)
    elif isinstance(v, (list, tuple)):
        for it in v:
            _xml_fill(sub(el, "Item", None), it, sub)
    else:
        el.text = "" if v is None else _xml_text(v)


def export_xml(events: list[dict], filepath: str, **_) -> int:
    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    try:
        from lxml import etree
        _export_xml_lxml(events, filepath)
    except ImportError:
        _export_xml_stdlib(events, filepath)
    logger.info("XML export: %d events -> %s", len(events), filepath)
    return len(events)


def _export_xml_lxml(events: list[dict], filepath: str) -> None:
    from lxml import etree
    root = etree.Element("EVTXParserResults")
    root.set("generated", datetime.now(timezone.utc).isoformat())
    root.set("totalEvents", str(len(events)))
    for ev in events:
        event_el = etree.SubElement(root, "Event")
        sys_el   = etree.SubElement(event_el, "System")
        for tag, key in [("RecordNumber","record_id"),("EventRecordID","event_record_id"),("EventID","event_id"),
                         ("Timestamp","timestamp"),("Channel","channel"),
                         ("Provider","provider"),("Computer","computer"),
                         ("Level","level"),("LevelName","level_name"),
                         ("Task","task"),("Keywords","keywords"),
                         ("UserID","user_id")]:
            el = etree.SubElement(sys_el, tag)
            # `or ""` turned a real 0 (level 0 / LogAlways, the level of most
            # classic events) into an empty element (Codex release audit C3).
            _v = ev.get(key)
            el.text = _xml_text("" if _v is None else _v)
        src_el = etree.SubElement(sys_el, "SourceFile")
        src_el.text = _xml_text(ev.get("source_file") or "")   # full path, as CSV/JSON (Gemini 6-08)
        # Right after System, as the stdlib writer does, and for every event:
        # nested under "if ed:" it was lost for events with empty EventData
        # (Codex audit-5 E5-03).
        _cc = ev.get("custom_columns")
        if _cc:
            cc_el = etree.SubElement(event_el, "CustomColumns")
            for _t, _cv in _cc.items():
                c_el = etree.SubElement(cc_el, "Column")
                c_el.set("Name", _xml_text(_t))
                c_el.text = _xml_text(_cv)
        tags = ev.get("attack_tags") or []
        if tags:
            atk_el = etree.SubElement(event_el, "ATTACKTags")
            for t in tags:
                te = etree.SubElement(atk_el, "Technique")
                te.set("id", t.get("tid",""))
                te.set("tactic", t.get("tactic",""))
                te.text = _xml_text(t.get("name",""))
        ed = ev.get("event_data", {}) or {}
        if ed:
            ed_el = etree.SubElement(event_el, "EventData")
            def _sub(parent, tag, name):
                child = etree.SubElement(parent, tag)
                if name is not None:
                    child.set("Name", _xml_text(name))
                return child
            for k, v in ed.items():
                _xml_fill(_sub(ed_el, "Data", k), v, _sub)
    etree.ElementTree(root).write(filepath, xml_declaration=True,
                                  encoding="utf-8", pretty_print=True)


def _export_xml_stdlib(events: list[dict], filepath: str) -> None:
    def _esc(s):
        # _xml_text first: control bytes are illegal in XML 1.0 and html.escape
        # would pass them through, yielding a file that will not parse.
        # quote=True also escapes the apostrophe (as &#x27;, a valid XML
        # numeric character reference) so the helper is safe in either
        # single- or double-quoted attributes.
        # CR as &#13;: a raw CR is turned into LF by every XML reader, so a
        # value "a\r\nb" read back as "a\n\nb" (with the old text-mode
        # file, whose LF -> CRLF translation doubled it).
        import html as _html
        return _html.escape(_xml_text(s), quote=True).replace("\r", "&#13;")

    import xml.etree.ElementTree as _ET

    def _sub(parent, tag, name):
        child = _ET.SubElement(parent, tag)
        if name is not None:
            child.set("Name", str(name))
        return child

    def _write_el(f, el, indent):
        """Serialise a value tree built by _xml_fill, indented like lxml."""
        attr = f' Name="{_esc(el.get("Name"))}"' if el.get("Name") is not None else ""
        kids = list(el)
        text = _esc(el.text) if el.text else ""
        if not kids:
            f.write(f"{indent}<{el.tag}{attr}>{text}</{el.tag}>\n")
            return
        if text:
            # Text next to child elements: no indentation inside it, or the
            # whitespace would become part of the value (lxml does the same).
            f.write(f"{indent}{_inline(el)}\n")
            return
        f.write(f"{indent}<{el.tag}{attr}>\n")
        for k in kids:
            _write_el(f, k, indent + "  ")
        f.write(f"{indent}</{el.tag}>\n")

    def _inline(el):
        attr = f' Name="{_esc(el.get("Name"))}"' if el.get("Name") is not None else ""
        return (f"<{el.tag}{attr}>{_esc(el.text) if el.text else ''}"
                + "".join(_inline(k) for k in el) + f"</{el.tag}>")

    with open(filepath, "w", errors="backslashreplace", encoding="utf-8", newline="") as f:
        f.write('<?xml version="1.0" encoding="utf-8"?>\n')
        f.write(f'<EVTXParserResults generated="{datetime.now(timezone.utc).isoformat()}" '
                f'totalEvents="{len(events)}">\n')
        for ev in events:
            f.write("  <Event>\n    <System>\n")
            for tag, key in [("RecordNumber","record_id"),("EventRecordID","event_record_id"),("EventID","event_id"),
                              ("Timestamp","timestamp"),("Channel","channel"),
                              ("Provider","provider"),("Computer","computer"),
                              ("Level","level"),("LevelName","level_name"),
                              ("Task","task"),("Keywords","keywords"),("UserID","user_id")]:
                _v = ev.get(key)   # 0 stays 0; a missing value is empty, never "None"
                f.write(f"      <{tag}>{_esc('' if _v is None else _v)}</{tag}>\n")
            f.write(f"      <SourceFile>{_esc(ev.get('source_file') or '')}</SourceFile>\n")   # Gemini 6-08
            f.write("    </System>\n")
            _cc = ev.get("custom_columns")
            if _cc:
                f.write("    <CustomColumns>\n")
                for _t, _cv in _cc.items():
                    f.write(f'      <Column Name="{_esc(_t)}">{_esc(_cv)}</Column>\n')
                f.write("    </CustomColumns>\n")
            # BUG 21 fix: write ATT&CK tags in stdlib path to match lxml output
            tags = ev.get("attack_tags") or []
            if tags:
                f.write("    <ATTACKTags>\n")
                for t in tags:
                    f.write(
                        f'      <Technique id="{_esc(t.get("tid",""))}"'
                        f' tactic="{_esc(t.get("tactic",""))}">'
                        f'{_esc(t.get("name",""))}</Technique>\n'
                    )
                f.write("    </ATTACKTags>\n")
            ed = ev.get("event_data", {}) or {}
            if ed:
                f.write("    <EventData>\n")
                for k, v in ed.items():
                    if not isinstance(v, (dict, list, tuple)):
                        f.write(f'      <Data Name="{_esc(k)}">{"" if v is None else _esc(v)}</Data>\n')
                        continue
                    data_el = _sub(_ET.Element("EventData"), "Data", k)
                    _xml_fill(data_el, v, _sub)
                    _write_el(f, data_el, "      ")
                f.write("    </EventData>\n")
            f.write("  </Event>\n")
        f.write("</EVTXParserResults>\n")


# ── HTML ───────────────────────────────────────────────────────────────────────

LEVEL_BADGE_CLASS = {
    "Critical":    "badge-critical",
    "Error":       "badge-error",
    "Warning":     "badge-warning",
    "Information": "badge-info",
    "Verbose":     "badge-verbose",
    "LogAlways":   "badge-logalways",
}

SUSPICIOUS_EVENT_IDS = {
    4625, 4648, 4697, 4698, 4702, 4720, 4740, 4776, 4768, 4769,
    7045, 1102, 4719, 4735, 4728, 4732, 4756, 4771, 4777, 1, 8, 10,
}

# FINDING-26: import canonical constants from attack_mapping instead of
# duplicating them here — prevents silent divergence between the two copies.
from evtx_tool.analysis.attack_mapping import TACTIC_ORDER, TACTIC_COLORS  # noqa: E402

SEV_COLORS = {
    "critical": "#c0392b",
    "high":     "#e67e22",
    "medium":   "#f39c12",
    "low":      "#2980b9",
}


# ── WASM / JS search helpers ───────────────────────────────────────────────────

def _build_search_string(ev: dict) -> str:
    """
    Build a compact, pre-lowercased search string for a single event.

    Perf fix #6: per-event version (no intermediate list). Called from
    stream-writing loop in export_html().

    Fields included (in order):
        event_id, timestamp (truncated), channel, provider, computer,
        level_name, source filename, ATT&CK tids + names + tactics,
        every event_data value, in full.  It was the first 30 values, cut
        to 200 characters: the report's search then hid an event whose
        detail holds the word (Codex FO-2).
    """
    ed   = ev.get("event_data", {}) or {}
    tags = ev.get("attack_tags") or []

    parts: list[str] = [
        str(ev.get("event_id", "")),
        (ev.get("timestamp", "") or "")[:19].replace("T", " "),
        ev.get("channel",   "") or "",
        ev.get("provider",  "") or "",
        ev.get("computer",  "") or "",
        ev.get("level_name","") or "",
        os.path.basename(ev.get("source_file", "") or ""),
        ev.get("user_id",   "") or "",
    ]
    for tag in tags:
        parts.append(tag.get("tid",    ""))
        parts.append(tag.get("name",   ""))
        parts.append(tag.get("tactic", ""))

    if isinstance(ed, dict):
        for v in ed.values():
            if v is not None:
                parts.append(event_data_text(v))
    # The custom columns the report shows are searchable too (Gemini 6-07).
    for v in (ev.get("custom_columns") or {}).values():
        if v not in (None, ""):
            parts.append(str(v))

    return " ".join(p for p in parts if p).lower()


def _build_search_data(events: list[dict]) -> list[str]:
    """
    Build compact, pre-lowercased search strings for the JS/WASM search index.
    Kept for backward compatibility (used by WASM init path if needed).
    """
    return [_build_search_string(ev) for ev in events]


def _load_wasm_assets() -> tuple[str | None, str | None]:
    """
    Try to load the pre-built WASM binary and its JS glue file.

    Returns ``(wasm_b64, glue_js)`` on success, ``(None, None)`` if the pkg/
    directory is missing or files cannot be read (e.g. not yet built).
    """
    try:
        wasm_file = _WASM_PKG_DIR / "evtx_search_wasm_bg.wasm"
        js_file   = _WASM_PKG_DIR / "evtx_search_wasm.js"
        if not wasm_file.exists() or not js_file.exists():
            return None, None
        wasm_b64 = base64.b64encode(wasm_file.read_bytes()).decode("ascii")
        glue_js  = js_file.read_text(encoding="utf-8")
        return wasm_b64, glue_js
    except Exception as exc:
        logger.debug("WASM assets not loaded (%s) — using JS fallback", exc)
        return None, None


def _wasm_init_block(wasm_b64: str, glue_js: str) -> str:
    """
    Return an HTML fragment that inlines the WASM binary and initialises the
    ``SearchIndex`` from ``window._SD`` (already written by export_html).

    Uses the ``--target no-modules`` wasm-bindgen output which sets up a
    ``window.wasm_bindgen`` global (classic <script>, no ES-module import()
    required — safe for self-contained single-file HTML reports).
    """
    return (
        # 1. Glue JS — sets up window.wasm_bindgen init function
        "<script>\n" + glue_js + "\n</script>\n"
        # 2. Async init — decode base64, compile, build SearchIndex from _SD
        "<script>\n"
        "(async function() {\n"
        "  try {\n"
        f"    var _wb64='{wasm_b64}';\n"
        "    var _wbytes=Uint8Array.from(atob(_wb64),function(c){return c.charCodeAt(0);});\n"
        "    await wasm_bindgen(_wbytes);\n"
        "    window._searchIdx=new wasm_bindgen.SearchIndex(JSON.stringify(window._SD||[]));\n"
        "    window._wasmReady=true;\n"
        "    var badge=document.getElementById('wasmBadge');\n"
        "    if(badge)badge.style.display='inline';\n"
        "    var sv=document.getElementById('searchInput');\n"
        "    if(sv&&sv.value)sv.dispatchEvent(new Event('input'));\n"
        "  } catch(e){console.warn('[evtx-wasm] init failed, using JS fallback:',e);}\n"
        "})();\n"
        "</script>\n"
    )


# The colours of the System Activity report, so every HTML export looks the same.
_HTML_STYLE = "<style>\n:root{" + _LIGHT + "}\n:root[data-theme=dark]{" + _DARK + "}\n" \
    "@media (prefers-color-scheme:dark){:root:not([data-theme=light]){" + _DARK + "}}\n" + """* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Segoe UI Variable Text', 'Segoe UI', system-ui, Arial, sans-serif; background: var(--bg); color: var(--text); padding: 20px; }
h1 { color: var(--text); padding-bottom: 6px; margin-bottom: 4px; font-size: 1.75em; letter-spacing: -.02em; display: flex; align-items: center; gap: 12px; }
h1 img { height: 30px; width: auto; }
#ehTheme { margin-left: auto; font: 13px 'Segoe UI', Arial, sans-serif; letter-spacing: 0; padding: 6px 12px; border: 1px solid var(--line-input); border-radius: 8px; background: var(--surface); color: var(--text); cursor: pointer; }
#ehTheme:hover { background: var(--hover); }
h2 { color: var(--text); font-size: 1.1em; margin: 18px 0 8px 0; }
h3 { color: var(--text-2); font-size: 0.95em; margin: 12px 0 6px 0; }
.meta { color: var(--text-2); font-size: 0.85em; margin-bottom: 18px; }
.section { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; padding: 16px; margin-bottom: 20px; }

/* Stat cards */
.stats { display: flex; gap: 14px; flex-wrap: wrap; margin-bottom: 0; }
.stat-card { background: var(--bg); border: 1px solid var(--line); border-radius: 10px; padding: 12px 18px; min-width: 130px; }
.stat-card .num { font-size: 1.6em; font-weight: 650; color: var(--text); }
.stat-card .label { color: var(--text-2); font-size: 0.8em; margin-top: 2px; }

/* Tabs */
.tab-bar { display: flex; gap: 4px; margin-bottom: 14px; flex-wrap: wrap; }
.tab-btn { padding: 5px 14px; border: 1px solid var(--line-2); border-radius: 4px 4px 0 0;
           background: var(--bg); color: var(--text-2); cursor: pointer; font-size: 0.85em;
           border-bottom: none; }
.tab-btn.active { background: var(--surface); color: var(--accent); border-color: var(--accent); }
.tab-content { display: none; }
.tab-content.active { display: block; }

/* ATT&CK heatmap */
.attack-grid { display: flex; flex-wrap: wrap; gap: 6px; }
.attack-cell { padding: 6px 10px; border-radius: 4px; font-size: 0.78em; color: white; font-weight: bold; cursor: default; }
.attack-tactic { background: var(--surface-2); border: 1px solid var(--line-2); padding: 8px 12px; border-radius: 6px; min-width: 180px; flex: 1; }
.attack-tactic h4 { font-size: 0.8em; color: var(--text-2); margin-bottom: 6px; }
.technique-tag { display: inline-block; margin: 2px; padding: 2px 7px; border-radius: 3px; font-size: 0.75em; font-weight: bold; color: white; }

/* IOC */
.ioc-grid { display: flex; flex-wrap: wrap; gap: 16px; }
.ioc-col { flex: 1; min-width: 200px; }
.ioc-col h4 { font-size: 0.82em; color: var(--text-2); margin-bottom: 6px; text-transform: uppercase; letter-spacing: 0.05em; }
.ioc-item { background: var(--bg); border: 1px solid var(--surface-2); border-radius: 3px;
            padding: 2px 8px; margin-bottom: 3px; font-family: monospace;
            font-size: 0.8em; color: var(--accent); word-break: break-all; }

/* Chains */
.chain { border-left: 4px solid var(--accent); background: var(--surface); border-radius: 4px; padding: 10px 14px; margin-bottom: 10px; }
.chain.sev-critical { border-color: #c0392b; } .chain.sev-high { border-color: #e67e22; }
.chain.sev-medium   { border-color: #f39c12; } .chain.sev-low  { border-color: #2980b9; }
.chain-title { font-weight: bold; color: var(--text); font-size: 0.92em; }
.chain-meta  { font-size: 0.78em; color: var(--text-2); margin: 3px 0; }
.chain-desc  { font-size: 0.83em; color: var(--text); margin-top: 4px; }
.sev-badge   { display: inline-block; padding: 1px 8px; border-radius: 3px; font-size: 0.75em; font-weight: bold; color: white; margin-left: 8px; }
.sev-badge.critical { background: #c0392b; } .sev-badge.high   { background: #e67e22; }
.sev-badge.medium   { background: #f39c12; color: #111; } .sev-badge.low { background: #2980b9; }

/* Search bar */
.search-bar { width: 100%; padding: 8px 12px; background: var(--surface); border: 1px solid var(--line-input);
              color: var(--text); border-radius: 9px; margin-bottom: 6px; font-size: 0.9em; }
.search-hint { font-size: 0.75em; color: var(--text-3); margin-bottom: 10px; line-height: 1.5; }
.search-hint code { background: var(--surface-2); padding: 1px 5px; border-radius: 3px; color: var(--accent); font-family: monospace; }

/* Event table */
table { width: 100%; border-collapse: collapse; font-size: 0.83em; }
th { background: var(--surface-2); color: var(--text-2); padding: 8px 7px; text-align: left;
     position: sticky; top: 0; z-index: 2; white-space: nowrap; cursor: pointer; user-select: none; }
th:hover { background: var(--hover); }
th.no-sort { cursor: default; } th.no-sort:hover { background: var(--surface-2); }
th .sort-arrow { font-size: 0.72em; margin-left: 3px; color: var(--text-3); }
th .sort-arrow.active { color: var(--accent); }
td { padding: 5px 7px; border-bottom: 1px solid var(--surface-2); }
tr.event-row:hover { background: var(--hover); }
tr.suspicious { background: color-mix(in srgb,var(--warn) 9%,transparent); } tr.suspicious:hover { background: color-mix(in srgb,var(--warn) 16%,transparent); }
.badge { display: inline-block; padding: 1px 7px; border-radius: 3px; font-size: 0.78em; font-weight: bold; }
.badge-critical { background: #b71c1c; color: white; } .badge-error    { background: #c62828; color: white; }
.badge-warning  { background: #bf360c; color: white; } .badge-info     { background: var(--surface-3); color: var(--text-2); }
.badge-verbose  { background: var(--surface-2); color: var(--text-3); } .badge-logalways { background: #455a64; color: white; }
.event-id { font-family: monospace; font-weight: bold; color: var(--accent); }
.ts { color: var(--text-2); font-family: monospace; font-size: 0.82em; white-space: nowrap; }

/* Detail / expand rows — increased font sizes */
.detail-row td { background: var(--bg); white-space: pre-wrap; font-family: 'Consolas', 'Courier New', monospace;
                 font-size: 1em; color: var(--text); padding: 10px 16px; line-height: 1.35; }
.detail-row .detail-section { margin-bottom: 8px; }
.detail-row .detail-section-title { color: var(--accent); font-weight: bold; font-size: 0.92em;
                                    margin-bottom: 4px; border-bottom: 1px solid var(--surface-2); padding-bottom: 3px; }
.detail-row .detail-key { color: var(--text-2); font-weight: bold; display: inline-block; min-width: 180px; }
.detail-row .detail-val { color: var(--text); font-size: 1em; }

/* Description box in detail rows */
.desc-box { background: var(--accent-soft); border-left: 3px solid var(--accent); border-radius: 0 4px 4px 0;
            padding: 10px 16px; margin-bottom: 14px; font-size: 1.05em;
            font-family: 'Segoe UI', Arial, sans-serif; color: var(--text);
            line-height: 1.75; white-space: normal; }
.desc-box-title { font-size: 0.82em; color: var(--accent); font-weight: bold;
                  letter-spacing: 0.04em; margin-bottom: 5px; font-family: 'Segoe UI', Arial, sans-serif; }

.expand-btn { cursor: pointer; color: var(--accent); border: none; background: none; font-size: 0.9em; padding: 0 4px; }
.atk-badge { display: inline-block; margin: 1px; padding: 1px 6px; border-radius: 3px;
             font-size: 0.7em; font-weight: bold; color: white; cursor: default; opacity: 0.9; }
.case-note { background: var(--surface); border-left: 3px solid var(--accent); padding: 6px 10px; margin-bottom: 6px; font-size: 0.85em; }
.bm-tag { display: inline-block; padding: 1px 8px; border-radius: 3px; font-size: 0.78em; font-weight: bold; margin-right: 6px; }
.bm-tag.confirmed  { background: #27ae60; color: white; } .bm-tag.suspicious { background: #e67e22; color: white; }
.bm-tag.benign     { background: #2980b9; color: white; } .bm-tag.follow-up  { background: #8e44ad; color: white; }

/* Search counter + WASM badge */
.search-counter { font-size: 0.82em; color: var(--text-2); margin-left: 10px; vertical-align: middle; }
.wasm-badge { display: none; background: #1abc9c; color: var(--bg); font-size: 0.72em;
              font-weight: bold; padding: 1px 7px; border-radius: 3px;
              vertical-align: middle; margin-left: 8px; letter-spacing: 0.03em; }

/* Filter toolbar */
.filter-toolbar { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px; align-items: center; }
.filter-toolbar label { color: var(--text-2); font-size: 0.8em; white-space: nowrap; }
.col-filter-select { background: var(--surface); color: var(--text); border: 1px solid var(--line-2);
                     border-radius: 4px; padding: 4px 8px; font-size: 0.82em; min-width: 100px;
                     max-width: 320px; }
.col-filter-select:focus { border-color: var(--accent); outline: none; }
.filter-toggle { padding: 4px 12px; border: 1px solid var(--line-2); border-radius: 4px;
                 background: var(--bg); color: var(--text-2); cursor: pointer; font-size: 0.8em;
                 transition: border-color 0.15s, color 0.15s, background 0.15s; white-space: nowrap; }
.filter-toggle:hover { border-color: var(--accent); color: var(--text); }
.filter-toggle.on-susp { background: color-mix(in srgb,var(--warn) 16%,transparent); border-color: var(--warn); color: var(--warn); }
.filter-toggle.on-atk  { background: color-mix(in srgb,var(--st-on) 18%,transparent); border-color: var(--st-on); color: var(--text); }
.filter-toggle.on-ps   { background: color-mix(in srgb,var(--st-crash) 16%,transparent); border-color: var(--st-crash); color: var(--text); }
.filter-reset { padding: 4px 12px; border: 1px solid var(--text-3); border-radius: 4px;
                background: transparent; color: var(--text-3); cursor: pointer; font-size: 0.8em; }
.filter-reset:hover { border-color: #c0392b; color: #c0392b; }
.time-input { background: var(--surface); color: var(--text); border: 1px solid var(--line-2);
              border-radius: 4px; padding: 3px 8px; font-size: 0.8em; }
.time-input:focus { border-color: var(--accent); outline: none; }
.active-filter-badge { background: var(--accent); color: var(--bg); font-size: 0.72em;
                       font-weight: bold; padding: 2px 9px; border-radius: 10px; margin-left: 4px; }
*:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
@media print { :root,:root[data-theme=dark],:root:not([data-theme=light]){""" + _LIGHT + """--bg:#fff;--surface:#fff} #ehTheme, .filter-toolbar, .search-bar, .search-hint, .expand-btn { display: none; } }
</style>
"""

# The theme button; the choice is shared with the other reports, where the browser allows storage.
_THEME_SCRIPT = """<script>
(function(){ var r = document.documentElement, k = 'eh-theme', t = null;
  try { t = localStorage.getItem(k); } catch (e) {}
  if (t === 'dark' || t === 'light') r.setAttribute('data-theme', t);
  window.ehTheme = function(){
    var c = r.getAttribute('data-theme') || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    c = c === 'dark' ? 'light' : 'dark'; r.setAttribute('data-theme', c);
    try { localStorage.setItem(k, c); } catch (e) {} };
})();
</script>
"""

_HTML_SCRIPT = r"""
<script>
// ─── Tab switching ────────────────────────────────────────────────────────────
function switchTab(sectionId, tabId, btn) {
  document.querySelectorAll('#'+sectionId+' .tab-content').forEach(function(t){t.classList.remove('active');});
  document.querySelectorAll('#'+sectionId+' .tab-btn').forEach(function(b){b.classList.remove('active');});
  document.getElementById(tabId).classList.add('active');
  if (btn) btn.classList.add('active');
}

// ─── Rows by event number ─────────────────────────────────────────────────────
// One pass over the rows, cached while their number is unchanged.  Looking a
// row up by a data-idx attribute selector scans the
// whole page, so doing it per row made a field search (eid:, level:) take
// 31 s on 10,655 events and minutes on 41,648.
var _ROWS = null, _ROWS_N = -1, _LOADED = false;
function _rowsByIdx() {
  if (_ROWS && _LOADED) return _ROWS;        // all rows are in: no recount
  var rows = document.querySelectorAll('tr.event-row');
  if (_ROWS && _ROWS_N === rows.length) return _ROWS;
  _ROWS = [];
  rows.forEach(function(r){ _ROWS[+r.dataset.idx] = r; });
  _ROWS_N = rows.length;
  return _ROWS;
}

// ─── Detail data, written in chunks right after their rows ───────────────────
// The detail row is built when ▶ is clicked -- writing every event's detail
// panel into the page up front made a 41,648-event report 3.2 million
// elements and 45 s to open.  Each chunk is _DDp([new strings, entries]);
// an entry is [description, [13 event-property values in _CORE order],
// [[name, value]...] or null, ATT&CK line], where a number stands for the
// string at that position in _ST (values repeated across events -- source
// file, provider, channel, descriptions -- are written once).
var _DD = [], _ST = [], _PENDING = {};
function _s(x) { return typeof x === 'number' ? _ST[x] : x; }
function _DDp(c) {
  var st = c[0], a = c[1], i;
  for (i = 0; i < st.length; i++) _ST.push(st[i]);
  for (i = 0; i < a.length; i++) _DD.push(a[i]);
  // ▶ clicked before this event's data had arrived: fill it in now
  for (var k in _PENDING) {
    if (!_DD[k]) continue;
    var old = document.getElementById('detail-' + k), nw = _detailRow(+k);
    if (old && nw) { nw.style.display = old.style.display; old.parentNode.replaceChild(nw, old); }
    delete _PENDING[k];
  }
}
function _detailRow(idx) {
  var d = _DD[idx];
  if (!d) return null;
  var T = function(t){ return document.createTextNode(t); };
  var E = function(tag, cls, text){
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;   // text, never markup
    return e;
  };
  var tr = E('tr', 'detail-row'); tr.id = 'detail-' + idx;
  var td = E('td'); td.colSpan = window._DCOLS || 9; tr.appendChild(td);
  var first = true;
  var sep = function(){ if (!first) td.appendChild(T('\n')); first = false; };
  if (_s(d[0])) {
    sep();
    td.appendChild(E('div', 'desc-box-title', '\uD83D\uDEC8 DESCRIPTION'));
    td.appendChild(E('div', 'desc-box', _s(d[0])));
  }
  var section = function(title, pairs){
    sep();
    var sec = E('div', 'detail-section');
    sec.appendChild(T('\n')); sec.appendChild(E('div', 'detail-section-title', title));
    pairs.forEach(function(kv){
      sec.appendChild(T('\n'));
      sec.appendChild(E('span', 'detail-key', kv[0] + ':')); sec.appendChild(T(' '));
      sec.appendChild(E('span', 'detail-val', kv[1])); sec.appendChild(E('br'));
    });
    sec.appendChild(T('\n'));
    td.appendChild(sec);
  };
  var core = [];
  (window._CORE || []).forEach(function(label, j){ var v = _s(d[1][j]); if (v) core.push([label, v]); });
  section('\u2139\ufe0f Event Properties', core);
  if (d[2]) section('\uD83D\uDCCB Event Data', d[2].map(function(kv){ return [_s(kv[0]), _s(kv[1])]; }));
  if (_s(d[3])) {
    var a = E('div'); a.style.marginTop = '6px'; a.style.color = 'var(--st-on)';
    a.appendChild(E('b', null, 'ATT&CK:')); a.appendChild(T(' ' + _s(d[3])));
    td.appendChild(a);
  }
  return tr;
}

// ─── Unified Filter State ─────────────────────────────────────────────────────
// ALL filters (dropdowns, toggles, text, time range) live here.
// applyFilters() reads _F and shows/hides rows in one pass.
var _F = {
  text:'', level:'', channel:'', computer:'', eid:'', tactic:'',
  suspOnly:false, hasAttck:false, hasPS:false,
  timeFrom:'', timeTo:''
};
var _debounceTimer = null;

// ─── Per-row non-text filter check ───────────────────────────────────────────
function _checkRow(row) {
  var d = row.dataset;
  if (_F.level    && d.level    !== _F.level)    return false;
  if (_F.channel  && d.channel  !== _F.channel)  return false;
  if (_F.computer && d.computer !== _F.computer) return false;
  if (_F.eid      && d.eid      !== _F.eid)      return false;
  if (_F.tactic) {
    var tacticList = (d.tactics || '').split(';');
    if (tacticList.indexOf(_F.tactic) === -1) return false;
  }
  if (_F.suspOnly && d.susp  !== '1') return false;
  if (_F.hasAttck && d.hasAtk !== '1') return false;
  if (_F.hasPS    && d.hasPs  !== '1') return false;
  if (_F.timeFrom || _F.timeTo) {
    var ts = d.ts || '';
    // datetime-local produces "YYYY-MM-DDTHH:MM"; compare as prefix of ISO ts
    if (_F.timeFrom && ts.slice(0, _F.timeFrom.length) < _F.timeFrom) return false;
    if (_F.timeTo   && ts.slice(0, _F.timeTo.length)   > _F.timeTo)   return false;
  }
  return true;
}

// ─── Core apply function ──────────────────────────────────────────────────────
// 3-tier text search:
//   Tier 1 (WASM)  : window._wasmReady + window._searchIdx  — fastest (Rust)
//   Tier 2 (JS)    : window._SD pre-built strings           — fast   (no DOM)
//   Tier 3 (DOM)   : textContent scan                        — always works
// Field-specific syntax: eid:4624  level:error  computer:srv  tactic:execution  tid:T1059
function applyFilters() {
  var rows = document.querySelectorAll('tr.event-row');
  var total = rows.length;
  var byIdx = _rowsByIdx();

  // Step 1: collect indices passing all non-text filters
  var candidateSet = new Set();
  rows.forEach(function(row) {
    if (_checkRow(row)) candidateSet.add(+row.dataset.idx);
  });

  // Step 2: parse text query — extract field:value tokens, then general terms
  var rawQ = _F.text.toLowerCase().trim();
  var fieldFilters = {};
  var generalTerms = [];
  if (rawQ) {
    var remaining = rawQ.replace(/(\w+):(\S+)/g, function(m, field, val) {
      fieldFilters[field] = val; return '';
    }).trim();
    if (remaining) generalTerms = remaining.split(/\s+/).filter(Boolean);

    // Apply field-specific filters against candidateSet
    var _del = function(condFn) {
      candidateSet.forEach(function(i) {
        var row = byIdx[i];
        if (row && !condFn(row)) candidateSet.delete(i);
      });
    };
    if (fieldFilters.eid) {
      var eids = fieldFilters.eid.split(',');
      _del(function(r){ return eids.indexOf(r.dataset.eid) !== -1; });
    }
    if (fieldFilters.level)    _del(function(r){ return (r.dataset.level    ||'').toLowerCase().indexOf(fieldFilters.level)    !== -1; });
    if (fieldFilters.computer) _del(function(r){ return (r.dataset.computer ||'').toLowerCase().indexOf(fieldFilters.computer) !== -1; });
    if (fieldFilters.channel)  _del(function(r){ return (r.dataset.channel  ||'').toLowerCase().indexOf(fieldFilters.channel)  !== -1; });
    if (fieldFilters.tactic)   _del(function(r){ return (r.dataset.tactics  ||'').toLowerCase().indexOf(fieldFilters.tactic)   !== -1; });
    if (fieldFilters.tid)      _del(function(r){ return (r.dataset.tids     ||'').toLowerCase().indexOf(fieldFilters.tid)      !== -1; });
  }

  // Step 3: apply general text search on remaining candidates
  var finalSet;
  if (!generalTerms.length) {
    finalSet = candidateSet;
  } else {
    finalSet = new Set();
    var candidateArr = Array.from(candidateSet);

    // Tier 1: WASM — compute text hits, intersect with candidateSet
    if (window._wasmReady && window._searchIdx) {
      try {
        var wasmHits = new Set(JSON.parse(window._searchIdx.filter(generalTerms.join(' '))));
        candidateArr.forEach(function(i){ if (wasmHits.has(i)) finalSet.add(i); });
        _showRows(finalSet, total, rows); return;
      } catch(e) { /* fall through */ }
    }

    // Tier 2: pre-built JS search strings
    if (window._SD && window._SD.length) {
      candidateArr.forEach(function(i) {
        var s = window._SD[i] || '';
        if (generalTerms.every(function(t){ return s.indexOf(t) !== -1; })) finalSet.add(i);
      });
      _showRows(finalSet, total, rows); return;
    }

    // Tier 3: DOM scan fallback
    candidateArr.forEach(function(i) {
      var row = byIdx[i];
      if (!row) return;
      var s = row.textContent.toLowerCase();
      if (generalTerms.every(function(t){ return s.indexOf(t) !== -1; })) finalSet.add(i);
    });
  }
  _showRows(finalSet, total, rows);
}

function _showRows(matchSet, total, rows) {
  rows.forEach(function(row) {
    var i = +row.dataset.idx, show = matchSet.has(i);
    row.style.display = show ? '' : 'none';
    if (!show) { var d = document.getElementById('detail-'+i); if(d) d.style.display='none'; }
  });
  var ctr = document.getElementById('searchCounter');
  if (ctr) {
    var n = matchSet.size;
    ctr.textContent = n === total ? '' : n.toLocaleString()+'\u00a0/\u00a0'+total.toLocaleString()+' shown';
  }
  _updateFilterBadge();
}

// ─── Active filter badge ──────────────────────────────────────────────────────
function _updateFilterBadge() {
  var n = [_F.text, _F.level, _F.channel, _F.computer, _F.eid, _F.tactic,
           _F.suspOnly, _F.hasAttck, _F.hasPS].filter(Boolean).length
        + ((_F.timeFrom || _F.timeTo) ? 1 : 0);
  var el = document.getElementById('activeFilterBadge');
  if (el) { el.textContent = n ? n+' filter'+(n>1?'s':'')+' active' : ''; el.style.display = n?'inline':'none'; }
}

// ─── Toggle buttons ───────────────────────────────────────────────────────────
function toggleFilter(key, btn, onClass) {
  _F[key] = !_F[key];
  btn.classList.toggle(onClass, _F[key]);
  applyFilters();
}

// ─── Reset all filters ────────────────────────────────────────────────────────
function resetFilters() {
  _F = { text:'', level:'', channel:'', computer:'', eid:'', tactic:'',
         suspOnly:false, hasAttck:false, hasPS:false, timeFrom:'', timeTo:'' };
  var el;
  ['filterLevel','filterChannel','filterComputer','filterEventID','filterTactic'].forEach(function(id){
    el=document.getElementById(id); if(el) el.value='';
  });
  el=document.getElementById('searchInput'); if(el) el.value='';
  ['timeFrom','timeTo'].forEach(function(id){ el=document.getElementById(id); if(el) el.value=''; });
  document.querySelectorAll('.filter-toggle').forEach(function(b){
    b.classList.remove('on-susp','on-atk','on-ps');
  });
  applyFilters();
}

// ─── Search input wiring ──────────────────────────────────────────────────────
// Delegated, so it works from the moment the box appears (this script now
// runs in <head>, before the page body exists).
document.addEventListener('input', function(e) {
  if (!e.target || e.target.id !== 'searchInput') return;
  _F.text = e.target.value.trim();
  clearTimeout(_debounceTimer);
  _debounceTimer = setTimeout(applyFilters, _F.text.length > 1 ? 80 : 220);
});

// ─── Page fully loaded ────────────────────────────────────────────────────────
// A filter used while a big report was still loading covered only the rows
// loaded so far: apply it again to all of them, and drop the notice.
document.addEventListener('DOMContentLoaded', function() {
  var l = document.getElementById('ehLoading');
  if (l) l.style.display = 'none';
  _ROWS = null; _LOADED = true;
  if ([_F.text, _F.level, _F.channel, _F.computer, _F.eid, _F.tactic,
       _F.suspOnly, _F.hasAttck, _F.hasPS, _F.timeFrom, _F.timeTo].some(Boolean)) applyFilters();
  if (_sortCol >= 0) _applySort();
});

// ─── Expand/collapse detail rows ──────────────────────────────────────────────
function toggleDetail(idx) {
  var parentRow = _rowsByIdx()[idx];
  if (parentRow && parentRow.style.display === 'none') return;
  var det = document.getElementById('detail-' + idx);
  if (!det) {                                  // first click: build it
    det = _detailRow(idx);
    if (!det) {                                // its data is still loading
      det = document.createElement('tr'); det.id = 'detail-' + idx; det.className = 'detail-row';
      var td = document.createElement('td'); td.colSpan = window._DCOLS || 9;
      td.textContent = 'Loading this event\u2019s details\u2026';
      det.appendChild(td); _PENDING[idx] = true;
    }
    if (parentRow) parentRow.parentNode.insertBefore(det, parentRow.nextSibling);
    return;
  }
  det.style.display = det.style.display === 'none' ? '' : 'none';
}

// ─── Column Sorting ───────────────────────────────────────────────────────────
// Uses data attributes for reliable sort (data-ts, data-eid, data-level, data-atk-count)
// instead of parsing cell textContent — avoids badge HTML interfering with values.
var _sortCol = -1, _sortDir = 0;
var _LEVEL_ORDER = {Critical:0, Error:1, Warning:2, Information:3, Verbose:4, LogAlways:5};

function sortTable(colIdx) {
  _sortDir = (_sortCol === colIdx) ? (_sortDir + 1) % 3 : 1;
  _sortCol = colIdx;
  _setSortArrow();
  _applySort();
}

function _setSortArrow() {
  var colIdx = _sortCol;
  document.querySelectorAll('th .sort-arrow').forEach(function(a){
    a.classList.remove('active'); a.textContent = '\u2195';
  });
  var th = document.querySelectorAll('thead th')[colIdx];
  if (th) {
    var arrow = th.querySelector('.sort-arrow');
    if (arrow && _sortDir > 0) {
      arrow.classList.add('active');
      arrow.textContent = _sortDir === 1 ? '\u25B2' : '\u25BC';
    }
  }
}

// Sort every row by the current column and direction.  Also run when a big
// report finishes loading: a sort clicked while it loaded only covered the
// rows that were there, and the rest arrived below them unsorted.
function _applySort() {
  var colIdx = _sortCol;
  if (colIdx < 0) return;
  var tbody = document.querySelector('tbody');
  if (!tbody) return;
  var rows = Array.from(tbody.querySelectorAll('tr.event-row'));
  if (_sortDir === 0) {
    rows.sort(function(a,b){ return (+a.dataset.idx)-(+b.dataset.idx); });
  } else {
    var dir = _sortDir === 1 ? 1 : -1;
    rows.sort(function(a, b) {
      var av, bv;
      // ATT&CK moves right by one per custom column: a fixed "case 7" sorted
      // the first custom column by tag count (Gemini audit 6-07).
      if (colIdx === (window._ATKCOL || 7))
        return dir * ((+(a.dataset.atkCount||0)) - (+(b.dataset.atkCount||0)));
      switch (colIdx) {
        case 1: // Timestamp — ISO string, lexicographic = chronological
          return dir * (a.dataset.ts||'').localeCompare(b.dataset.ts||'');
        case 2: // EventID — numeric
          return dir * ((+(a.dataset.eid||0)) - (+(b.dataset.eid||0)));
        case 3: // Level — by severity order (Critical first on asc)
          return dir * ((_LEVEL_ORDER[a.dataset.level]??99) - (_LEVEL_ORDER[b.dataset.level]??99));
        default:
          av = (a.cells[colIdx] ? a.cells[colIdx].textContent : '').trim();
          bv = (b.cells[colIdx] ? b.cells[colIdx].textContent : '').trim();
          var n = parseFloat(av) - parseFloat(bv);
          if (!isNaN(n)) return dir * n;
          return dir * av.localeCompare(bv);
      }
    });
  }
  rows.forEach(function(row) {
    var det = document.getElementById('detail-' + row.dataset.idx);
    tbody.appendChild(row);
    if (det) tbody.appendChild(det);
  });
}
</script>
"""


def _esc(s) -> str:
    """Escape a value for HTML text OR an attribute, single- or double-quoted.

    The apostrophe matters: this report writes every attribute with SINGLE
    quotes (``data-computer='...'``, ``value='...'``), and the old version
    escaped only ``& < > "``.  A field containing an apostrophe therefore closed
    the attribute early.  Event data is attacker-influenced — a hostname of

        PC' onmouseover='alert(1)

    escaped ``data-computer`` and injected a live event handler into the
    analyst's report.  Verified: 6 handlers landed in one exported page.  Even
    benign values break it — a host called ``O'Brien-PC`` silently corrupts the
    row's attributes.

    ``html.escape(quote=True)`` covers ``& < > " '``.

    Control characters get the XML export's visible backslash-x-hex escape
    first (NUL is shown as the four characters backslash, x, 0, 0):
    HTML cannot carry them, and a parser dropped or changed them (Codex
    audit-5b: four C0 controls read back as nothing plus one space), so the
    report no longer showed which byte the log held.
    """
    import html as _html
    return _html.escape(_xml_text(s), quote=True)


def _fmt_ts(ts: str) -> str:
    return ts.replace("T", " ").replace("Z", "").replace(" UTC", "")[:19] if ts else ""


# Event properties in the HTML detail panel, in order; the browser gets the
# labels once (window._CORE) and each event only its values.
_DETAIL_CORE_LABELS = ("Event ID", "Timestamp", "Level", "Channel", "Provider", "Computer",
                       "User / SID", "Record Number", "Event Record ID", "Activity ID",
                       "Opcode", "Keywords", "Source File")
# Positions whose values repeat across events: written once, in the string table.
_DETAIL_CORE_TABLED = frozenset({2, 3, 4, 5, 6, 10, 11, 12})


def export_html(
    events: list[dict],
    filepath: str,
    attack_summary: dict | None = None,
    iocs:           dict | None = None,
    chains:         list[dict] | None = None,
    case=None,
    **_,
) -> int:
    """The HTML report; with *case* (a case_sections.CaseReport, or a Case) also
    the case pack: header, the analyst's notes, timeline, notes by kind and
    limits, before the events, and the pack footer."""
    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)
    if case is not None and not hasattr(case, "sections"):
        from .case_sections import build as _build_case
        case = _build_case(case)

    # ── Quick stats ────────────────────────────────────────────────────────
    by_eid:   dict[int, int] = {}
    by_level: dict[str, int] = {}
    by_comp:  dict[str, int] = {}
    for ev in events:
        eid = ev.get("event_id", 0)
        by_eid[eid] = by_eid.get(eid, 0) + 1
        lvl = ev.get("level_name", "Information")
        by_level[lvl] = by_level.get(lvl, 0) + 1
        comp = ev.get("computer", "")
        if comp:
            by_comp[comp] = by_comp.get(comp, 0) + 1

    suspicious_count = sum(1 for ev in events if ev.get("event_id", 0) in SUSPICIOUS_EVENT_IDS)
    ps_events        = sum(1 for ev in events if ev.get("event_id") == 4104)
    # None = not analysed ("n/a"); an empty list/dict = analysed, none found.
    # Showing 0 for "not run" read as "no chains / no IOCs" (Gemini 6-03), as
    # the PDF already does.  IOCs are counted from the category lists, not a
    # "summary" a caller may not supply (Gemini 6-18: the section vanished).
    chain_count      = len(chains) if chains is not None else None
    ioc_count        = (sum(len(v) for k_, v in iocs.items() if k_ != "summary" and isinstance(v, list))
                        if iocs is not None else None)

    # ── Pre-pass: collect all tactics and tids for the tactic dropdown ────
    all_tactics: list[str] = []
    _seen_tactics: set[str] = set()
    for _ev in events:
        for _tag in (_ev.get("attack_tags") or []):
            t = _tag.get("tactic", "")
            if t and t not in _seen_tactics:
                _seen_tactics.add(t)
                all_tactics.append(t)

    # ── "PS: Has Analysis": the PowerShell events the PS extractor reads ──
    # Same rule as the extractor: a PowerShell channel and a relevant ID.
    try:
        from evtx_tool.analysis.ps_extractor.constants import (
            ALL_PS_CHANNELS as _PS_CHANNELS, RELEVANT_EVENT_IDS as _PS_IDS)
    except Exception:
        _PS_CHANNELS, _PS_IDS = frozenset(), frozenset()

    def _is_ps_analysed(e: dict) -> bool:
        try:
            eid = int(e.get("event_id"))
        except (TypeError, ValueError):
            return False
        return eid in _PS_IDS and (e.get("channel") or "") in _PS_CHANNELS

    # ── Load event description function once (graceful if unavailable) ────
    try:
        from evtx_tool.analysis.event_descriptions import get_event_description as _get_desc
    except Exception:
        _get_desc = None  # type: ignore[assignment]

    with open(filepath, "w", errors="backslashreplace", encoding="utf-8") as f:

        # ── Head ──────────────────────────────────────────────────────────
        f.write("<!DOCTYPE html><html lang='en'><head>")
        f.write("<meta charset='utf-8'>")
        f.write("<meta name='viewport' content='width=device-width,initial-scale=1'>")
        from evtx_tool.output.system_activity_report import _logo_data_uri      # it imports this module
        title_str = "EventHawk — Case Pack" if case is not None else "EventHawk — Report"
        f.write(f"<title>{_esc(title_str)}</title>")
        f.write(_HTML_STYLE)
        f.write(_THEME_SCRIPT)
        # The functions go in <head>: written last, they did not exist until a
        # big report had fully loaded, so ▶ and every filter did nothing for
        # the first 45 s of a 41,648-event report.
        f.write(_HTML_SCRIPT)
        f.write("</head><body>\n")

        # ── Header ────────────────────────────────────────────────────────
        f.write(f"<h1><img src='{_logo_data_uri()}' alt=''>{_esc(title_str)}"
                "<button type='button' id='ehTheme' onclick='ehTheme()'>Light / dark</button></h1>\n")
        generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        f.write(f"<div class='meta'>Generated: {generated} | "
                f"Total Events: {len(events):,}</div>\n")
        if case is not None:
            f.write(_case_html(case))

        # ── Stat Cards ────────────────────────────────────────────────────
        f.write("<div class='section'><div class='stats'>\n")
        stat_cards = [
            ("Total Events",       f"{len(events):,}"),
            ("Suspicious Events",  f"{suspicious_count:,}"),
            ("Unique Event IDs",   f"{len(by_eid):,}"),
            ("Unique Computers",   f"{len(by_comp):,}"),
            ("Attack Chains",      f"{chain_count:,}" if chain_count is not None else "n/a"),
            ("IOCs Extracted",     f"{ioc_count:,}" if ioc_count is not None else "n/a"),
            ("PS Script Events",   f"{ps_events:,}"),
        ]
        for label, num in stat_cards:
            f.write(f"<div class='stat-card'>"
                    f"<div class='num'>{num}</div>"
                    f"<div class='label'>{label}</div></div>\n")
        f.write("</div></div>\n")

        # ── MITRE ATT&CK Section ──────────────────────────────────────────
        if attack_summary and attack_summary.get("by_tactic"):
            f.write("<div class='section'>\n")
            f.write("<h2>&#127919; MITRE ATT&amp;CK Coverage</h2>\n")
            total_tagged = attack_summary.get("total_tagged", 0)
            f.write(f"<div class='meta'>{total_tagged:,} events mapped to "
                    f"{len(attack_summary['by_tactic'])} tactics | "
                    f"{len(attack_summary['by_technique'])} unique techniques</div>\n")

            # Tactic grid
            f.write("<div class='attack-grid'>\n")
            by_tactic    = attack_summary.get("by_tactic", {})
            by_technique = attack_summary.get("by_technique", {})

            for tactic in TACTIC_ORDER:
                cnt = by_tactic.get(tactic, 0)
                if not cnt:
                    continue
                color = TACTIC_COLORS.get(tactic, "#555")
                f.write(f"<div class='attack-tactic'>\n")
                f.write(f"<h4 style='color:{color}'>{_esc(tactic)} "
                        f"<span style='color:var(--accent)'>({cnt:,})</span></h4>\n")
                # List techniques under this tactic
                # Every technique seen under this tactic, with its events
                # under it (it listed a technique under its first tactic
                # only, Claude audit 4, L5-11).
                def _under(info, _t=tactic):
                    return (info.get("tactics") or {info.get("tactic"): info.get("count", 0)}).get(_t, 0)
                for tid, info in sorted(by_technique.items(), key=lambda x: -_under(x[1])):
                    if not _under(info):
                        continue
                    cnt_val  = _under(info)
                    intensity = min(255, 80 + int(cnt_val / max(total_tagged,1) * 1200))
                    name_val = info['name']
                    opacity  = min(1.0, 0.5 + cnt_val / max(total_tagged, 1) * 2)
                    f.write(
                        f"<span class='technique-tag' "
                        f"style='background:{color};opacity:{opacity:.2f}' "
                        f"title='{_esc(name_val)} ({cnt_val} events)'>"
                        f"{_esc(tid)}</span>\n"
                    )
                f.write("</div>\n")
            f.write("</div>\n")  # attack-grid
            f.write("</div>\n")  # section

        # ── Correlation Chains Section ─────────────────────────────────────
        if chains:
            f.write("<div class='section'>\n")
            crit = sum(1 for c in chains if c["severity"] == "critical")
            high = sum(1 for c in chains if c["severity"] == "high")
            f.write(f"<h2>&#128683; Attack Chain Correlation "
                    f"<span style='color:var(--text-2);font-size:0.85em;font-weight:normal'>"
                    f"({len(chains)} detected — {crit} critical, {high} high)</span></h2>\n")
            for chain in chains:       # every chain (it showed 50)
                # Escaped: a custom / Hayabusa rule or a damaged timestamp can
                # put any text here (Gemini audit 6-05).
                sev    = _esc(str(chain.get("severity", "") or ""))
                comps  = ", ".join(chain.get("computers") or []) or "?"
                users  = ", ".join(chain.get("users") or []) or "?"
                f.write(f"<div class='chain sev-{sev}'>\n")
                f.write(f"<div class='chain-title'>{_esc(chain['rule_name'])}"
                        f"<span class='sev-badge {sev}'>{sev.upper()}</span></div>\n")
                f.write(f"<div class='chain-meta'>"
                        f"Tactic: {_esc(chain['tactic'])} | "
                        f"Time (UTC): {_esc(_fmt_ts(chain.get('first_ts')))} &rarr; {_esc(_fmt_ts(chain.get('last_ts')))} | "
                        f"Events: {chain['event_count']} | "
                        f"Computers: {_esc(comps)} | Users: {_esc(users)}"
                        f"</div>\n")
                f.write(f"<div class='chain-desc'>{_esc(chain['description'])}</div>\n")
                f.write("</div>\n")
            f.write("</div>\n")

        # ── IOC Section ───────────────────────────────────────────────────
        if iocs and ioc_count:
            f.write("<div class='section' id='ioc-section'>\n")
            f.write(f"<h2>&#127756; IOC Summary "
                    f"<span style='color:var(--text-2);font-size:0.85em;font-weight:normal'>"
                    f"({ioc_count} total indicators)</span></h2>\n")

            # Tab bar for all IOC types (new model: list[IOCEntry])
            _ioc_tab_order = [
                ("ipv4",         "IPv4"),
                ("ipv6",         "IPv6"),
                ("domains",      "Domains"),
                ("urls",         "URLs"),
                ("sha256",       "SHA256"),
                ("sha1",         "SHA1"),
                ("md5",          "MD5"),
                ("processes",    "Processes"),
                ("commandlines", "Commands"),
                ("registry",     "Registry"),
                ("filepaths",    "Paths"),
                ("services",     "Services"),
                ("tasks",        "Tasks"),
                ("named_pipes",  "Pipes"),
                ("shares",       "Shares"),
                ("dlls",         "DLLs"),
                ("users",        "Users"),
                ("computers",    "Computers"),
            ]
            visible_tabs = [(k, lbl) for k, lbl in _ioc_tab_order if iocs.get(k)]
            if visible_tabs:
                f.write("<div class='tab-bar'>\n")
                for idx, (key, lbl) in enumerate(visible_tabs):
                    active = " active" if idx == 0 else ""
                    cnt    = len(iocs.get(key, []))
                    f.write(f"<button class='tab-btn{active}' "
                            f"onclick=\"switchTab('ioc-section','ioc-tab-{key}',this)\">"
                            f"{lbl} ({cnt})</button>\n")
                f.write("</div>\n")

                for idx, (key, lbl) in enumerate(visible_tabs):
                    active  = " active" if idx == 0 else ""
                    entries = iocs.get(key, [])
                    f.write(f"<div class='tab-content{active}' id='ioc-tab-{key}'>\n")

                    # Column header for context-rich entries
                    f.write(
                        "<div style='display:grid;grid-template-columns:1fr 60px 150px 150px 55px;"
                        "gap:4px;padding:4px 6px;color:var(--text-2);font-size:0.78em;"
                        "border-bottom:1px solid var(--line-2);margin-bottom:4px'>"
                        "<span>Value</span><span style='text-align:center'>Count</span>"
                        "<span>First Seen (UTC)</span><span>Last Seen (UTC)</span>"
                        "<span style='text-align:center'>Score</span></div>\n"
                    )

                    for entry in entries[:200]:
                        if isinstance(entry, dict):
                            val   = entry.get("value", "")
                            cnt   = entry.get("count", 1)
                            # To the second, as everywhere else in the report: [:16]
                            # cut the seconds off (Claude audit 4, L5-19).
                            first = _fmt_ts(entry.get("first_seen") or "")
                            last  = _fmt_ts(entry.get("last_seen") or "")
                            score = entry.get("score", 0)
                            ti    = entry.get("threat_intel")
                        else:
                            val, cnt, first, last, score, ti = str(entry), 1, "", "", 0, None

                        # Score color
                        if score >= 61:
                            sc = "var(--st-crash)"
                        elif score >= 31:
                            sc = "var(--warn)"
                        else:
                            sc = "var(--st-on)"

                        # Threat intel badge
                        ti_badge = ""
                        if ti:
                            verdict = ti.get("verdict", "")
                            link    = ti.get("permalink", "")
                            if verdict in ("malicious", "suspicious"):
                                ti_color = "var(--st-crash)"
                                ti_label = f"⚠ {verdict}"
                            elif verdict == "clean":
                                ti_color = "var(--st-on)"
                                ti_label = "✓ clean"
                            else:
                                ti_color = "var(--text-2)"
                                ti_label = verdict or "?"
                            # The verdict and link come from an outside service:
                            # escape the text, and link only http(s) (Gemini 6-05).
                            ti_label = _esc(ti_label)
                            if link and str(link).lower().startswith(("https://", "http://")):
                                ti_badge = (f"<a href='{_esc(link)}' style='color:{ti_color};"
                                            f"font-size:0.75em;margin-left:6px'>{ti_label}</a>")
                            else:
                                ti_badge = (f"<span style='color:{ti_color};"
                                            f"font-size:0.75em;margin-left:6px'>{ti_label}</span>")

                        f.write(
                            f"<div class='ioc-item' style='display:grid;"
                            f"grid-template-columns:1fr 60px 150px 150px 55px;gap:4px'>"
                            f"<span style='overflow:hidden;text-overflow:ellipsis;white-space:nowrap' "
                            f"title='{_esc(val[:500])}'>{_esc(val[:120])}{ti_badge}</span>"
                            f"<span style='text-align:center;color:var(--text-2)'>{cnt}</span>"
                            f"<span style='color:var(--text-2);font-size:0.82em'>{_esc(first)}</span>"
                            f"<span style='color:var(--text-2);font-size:0.82em'>{_esc(last)}</span>"
                            f"<span style='text-align:center;color:{sc};font-weight:bold'>"
                            f"{score}</span>"
                            f"</div>\n"
                        )

                    if len(entries) > 200:
                        f.write(f"<div class='meta' style='margin-top:6px'>"
                                f"... and {len(entries)-200} more. Export to CSV/STIX for full list.</div>\n")
                    f.write("</div>\n")
            f.write("</div>\n")

        # ── Event Table ───────────────────────────────────────────────────
        f.write("<div class='section'>\n")
        f.write(f"<h2>&#128203; Events ({len(events):,})</h2>\n")
        f.write(
            "<input type='text' id='searchInput' class='search-bar' "
            "placeholder='&#128269; Filter events... (searches all columns)'>"
            "<span id='searchCounter' class='search-counter'></span>"
            "<span id='wasmBadge' class='wasm-badge' title='WASM search active'>WASM&#9889;</span>"
            "\n"
        )

        # ── Filter toolbar ─────────────────────────────────────────────
        levels_set   = sorted(set(ev.get('level_name', 'Information') or '' for ev in events))
        # Whole names, every one: the values were cut to 40 / 30 characters
        # (two channels sharing the first 40 became one option that selected
        # both) and the lists stopped at 80 channels, 50 computers and 200
        # event IDs, so the rest could not be picked (Gemini audit 6-07).
        channels_set = sorted(set((ev.get('channel', '') or '') for ev in events if ev.get('channel')))
        comps_set    = sorted(set((ev.get('computer', '') or '') for ev in events if ev.get('computer')))
        eids_set     = sorted(set(str(ev.get('event_id', '')) for ev in events))

        # Row 1: dropdown filters
        f.write("<div class='filter-toolbar'>\n")
        f.write("<label>Filter:</label>\n")

        def _sel(el_id: str, label: str, opts: list[str], js: str) -> None:
            f.write(f"<select class='col-filter-select' id='{el_id}' onchange='{js}'>\n")
            f.write(f"<option value=''>{label}</option>\n")
            for o in opts:
                f.write(f"<option value='{_esc(o)}'>{_esc(o)}</option>\n")
            f.write("</select>\n")

        _sel("filterLevel",    "All Levels",    levels_set,        "_F.level=this.value;applyFilters()")
        _sel("filterChannel",  "All Channels",  channels_set, "_F.channel=this.value;applyFilters()")
        _sel("filterComputer", "All Computers", comps_set,    "_F.computer=this.value;applyFilters()")
        _sel("filterEventID",  "All Event IDs", eids_set,     "_F.eid=this.value;applyFilters()")
        if all_tactics:
            _sel("filterTactic", "All Tactics", all_tactics,       "_F.tactic=this.value;applyFilters()")
        f.write("</div>\n")

        # Row 2: toggle buttons + time range + reset
        f.write("<div class='filter-toolbar'>\n")
        f.write("<button id='toggleSusp' class='filter-toggle' "
                "onclick=\"toggleFilter('suspOnly',this,'on-susp')\">&#9888; Suspicious</button>\n")
        f.write("<button id='toggleAttck' class='filter-toggle' "
                "onclick=\"toggleFilter('hasAttck',this,'on-atk')\">&#127919; Has ATT&amp;CK</button>\n")
        f.write("<button id='togglePS' class='filter-toggle' "
                "onclick=\"toggleFilter('hasPS',this,'on-ps')\">PS: Has Analysis</button>\n")
        f.write("<span style='flex:1'></span>\n")
        f.write("<label>From:</label>\n"
                "<input type='datetime-local' id='timeFrom' class='time-input' "
                "onchange=\"_F.timeFrom=this.value;applyFilters()\">\n")
        f.write("<label>To:</label>\n"
                "<input type='datetime-local' id='timeTo' class='time-input' "
                "onchange=\"_F.timeTo=this.value;applyFilters()\">\n")
        f.write("<button class='filter-reset' onclick='resetFilters()'>&#10006; Reset</button>\n")
        f.write("<span id='activeFilterBadge' class='active-filter-badge' style='display:none'></span>\n")
        f.write("</div>\n")

        # Search hint for field-specific syntax
        f.write("<div class='search-hint'>Tip: use field-specific search: "
                "<code>eid:4624</code> &nbsp;"
                "<code>level:error</code> &nbsp;"
                "<code>computer:srv01</code> &nbsp;"
                "<code>tactic:execution</code> &nbsp;"
                "<code>tid:T1059</code> &nbsp;— combine freely with free text</div>\n")

        _cc_titles = list((events[0].get("custom_columns") or {}) if events else ())
        f.write(f"<script>window._DCOLS={9 + len(_cc_titles)};window._ATKCOL={7 + len(_cc_titles)};"
                f"window._CORE={_safe_dumps(list(_DETAIL_CORE_LABELS))};</script>\n")
        f.write("<div id='ehLoading' style='background:var(--accent-soft);border:1px solid var(--warn);color:var(--text);"
                "padding:6px 10px;border-radius:4px;margin:6px 0;font-size:0.85em'>"
                f"Loading {len(events):,} events&hellip; &#9654; already works on the rows shown; "
                "filters and search cover every event once loading finishes.</div>\n")
        f.write("<table>\n<thead><tr>")
        col_headers = [
            # UTC, said: a case pack's header names the display zone, and the
            # times read as that zone's (Claude audit 4, L6-11).
            ("#", False), ("Timestamp (UTC)", True), ("EventID", True), ("Level", True),
            ("Channel", True), ("Computer", True), ("Source", True),
            *[(_esc(t), True) for t in _cc_titles],
            ("ATT&amp;CK", True), ("&nbsp;", False),
        ]
        for ci, (col, sortable) in enumerate(col_headers):
            if sortable:
                f.write(f"<th onclick='sortTable({ci})'>{col}"
                        f"<span class='sort-arrow'>\u2195</span></th>")
            else:
                f.write(f"<th class='no-sort'>{col}</th>")
        f.write("</tr></thead>\n<tbody>\n")

        _dd_buf: list = []
        _st_index: dict = {}
        _st_new: list = []

        def _si(v: str) -> int:
            """Position of *v* in the page's string table (added if new)."""
            i = _st_index.get(v)
            if i is None:
                i = _st_index[v] = len(_st_index)
                _st_new.append(v)
            return i

        def _flush_dd() -> None:
            # Every 1,000 rows, right after them, so ▶ works while the rest still
            # loads.  Each <script> between rows makes the parser pause: every
            # 100 rows took 38.7 s to load 41,648 events, every 1,000 rows
            # 20.5 s -- the same as putting all of it after the table.  No raw "<", ">" or "&" inside <script> (see _SD below).
            if _dd_buf:
                f.write("<script>_DDp(" + _safe_dumps([_st_new, _dd_buf]).replace("<", r"\u003c")
                        .replace(">", r"\u003e").replace("&", r"\u0026") + ");</script>\n")
                _dd_buf.clear()
                _st_new.clear()

        for i, ev in enumerate(events):
            eid       = ev.get("event_id", 0)
            is_susp   = eid in SUSPICIOUS_EVENT_IDS
            lvl_name  = ev.get("level_name", "Information")
            badge_cls = LEVEL_BADGE_CLASS.get(lvl_name, "badge-info")
            attack_tags = ev.get("attack_tags") or []

            row_class = "event-row"
            if is_susp:
                row_class += " suspicious"

            ts     = _fmt_ts(ev.get("timestamp", ""))
            raw_ts = (ev.get("timestamp", "") or "").replace("Z", "").replace(" UTC", "")[:19]

            # Data attributes for filtering/sorting
            tactics_str = ";".join(dict.fromkeys(
                t.get("tactic", "") for t in attack_tags if t.get("tactic")))
            tids_str    = ";".join(t.get("tid", "") for t in attack_tags if t.get("tid"))

            # ATT&CK badges, one per tactic, from every tag: only the first
            # three tags were looked at, so a fourth tactic had no badge
            # (Gemini audit 4, GEM4-107).
            atk_html = ""
            seen_tactics: set[str] = set()
            for tag in attack_tags:
                tactic = tag.get("tactic", "")
                if tactic in seen_tactics:
                    continue
                seen_tactics.add(tactic)
                color    = TACTIC_COLORS.get(tactic, "#555")
                tag_tid  = tag.get("tid", "")
                tag_name = tag.get("name", "")
                atk_html += (
                    f"<span class='atk-badge' style='background:{color}' "
                    f"title='{_esc(tag_tid)}: {_esc(tag_name)}'>"
                    f"{_esc(tag_tid)}</span>"
                )

            f.write(
                f"<tr class='{row_class}' data-idx='{i}'"
                f" data-ts='{_esc(raw_ts)}'"
                f" data-level='{_esc(lvl_name)}'"
                f" data-channel='{_esc(ev.get('channel','') or '')}'"
                f" data-computer='{_esc(ev.get('computer','') or '')}'"
                f" data-eid='{_esc(str(eid))}'"
                f" data-susp='{'1' if is_susp else '0'}'"
                f" data-has-atk='{'1' if attack_tags else '0'}'"
                f" data-atk-count='{len(attack_tags)}'"
                f" data-tactics='{_esc(tactics_str)}'"
                f" data-tids='{_esc(tids_str)}'"
                f" data-has-ps='{'1' if _is_ps_analysed(ev) else '0'}'"
                f" onclick='toggleDetail({i})'>\n"
            )
            f.write(f"  <td style='color:var(--text-3);font-size:0.8em'>{i+1}</td>\n")
            f.write(f"  <td class='ts'>{_esc(ts)}</td>\n")
            f.write(f"  <td class='event-id'>{_esc(eid)}</td>\n")
            f.write(f"  <td><span class='badge {badge_cls}'>{_esc(lvl_name)}</span></td>\n")
            f.write(f"  <td style='color:var(--text-2);font-size:0.8em'>{_esc((ev.get('channel','') or '')[:25])}</td>\n")
            f.write(f"  <td style='font-size:0.82em'>{_esc((ev.get('computer','') or '')[:20])}</td>\n")
            f.write(f"  <td style='color:var(--text-2);font-size:0.78em'>"
                    f"{_esc(os.path.basename(ev.get('source_file','') or '')[:22])}</td>\n")
            _cc = ev.get("custom_columns") or {}
            for _t in _cc_titles:
                f.write(f"  <td>{_esc(_cc.get(_t, ''))}</td>\n")
            f.write(f"  <td>{atk_html}</td>\n")
            f.write(f"  <td><button class='expand-btn' title='Expand'>&#9654;</button></td>\n")
            f.write("</tr>\n")

            # Detail data (the row itself is built in the browser on ▶):
            # [description, event properties, event data or None, ATT&CK]
            _desc = None
            if _get_desc is not None:
                try:
                    _desc = _get_desc(ev)
                except Exception:
                    _desc = None
            core_vals = [                       # _DETAIL_CORE_LABELS order
                str(ev.get('event_id', '')),
                ev.get('timestamp', ''),
                ev.get('level_name', ''),
                ev.get('channel', ''),
                ev.get('provider', ''),
                ev.get('computer', ''),
                ev.get('user_id', ''),
                str(ev.get('record_id', '')),
                "" if ev.get('event_record_id') is None else str(ev.get('event_record_id')),
                ev.get('correlation_id', '') or '',   # the Activity ID's key (Gemini 6-14)
                ev.get('opcode', ''),
                ev.get('keywords', ''),
                ev.get('source_file', ''),
            ]
            ed = ev.get("event_data", {}) or {}
            # _xml_text: a control byte is shown as backslash-x-hex, exactly as
            # the old server-written detail rows (via _esc) and the XML export.
            # Empty values are left out of the panel, as before ("if val").
            core_out = []
            for j, val in enumerate(core_vals):
                sv = _xml_text(val) if val else ""
                core_out.append(_si(sv) if sv and j in _DETAIL_CORE_TABLED else sv)
            atk_line = _xml_text(" | ".join(f"{t['tid']} {t['name']} [{t['tactic']}]" for t in attack_tags))
            _dd_buf.append([
                _si(_xml_text(_desc)) if _desc else "",
                core_out,
                ([[_si(_xml_text(k)), _xml_text(event_data_text(v))] for k, v in ed.items() if v is not None]
                 if ed else None),
                _si(atk_line) if atk_line else "",
            ])
            if len(_dd_buf) >= 1000:
                _flush_dd()

        _flush_dd()
        f.write("</tbody></table>\n")
        f.write("</div>\n")  # section

        # ── Inline pre-computed search index (Tier 2 JS fallback) ────────────
        # Python generates compact lowercase search strings once at export time.
        # This makes the JS search O(n × string.indexOf) instead of O(n × DOM),
        # which is ~3-5x faster even without WASM, and costs ~20-80 KB extra.
        #
        # Perf fix #6: stream-write per-event instead of building a full list
        # in memory. Halves peak memory for large exports.
        f.write("<script>window._SD=[")
        for si, ev in enumerate(events):
            if si > 0:
                f.write(",")
            # Inside <script> the JSON must not contain a raw "<": an event
            # value "</script>" ended the script and the rest of the value
            # became real markup (Codex audit-5b A5B-HTML-SCRIPT).  The JSON
            # escapes \u003c / \u003e / \u0026 are the same characters to
            # JSON and JavaScript.
            f.write(_safe_dumps(_build_search_string(ev))
                    .replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026"))
        f.write("];</script>\n")

        # ── Optional WASM init (Tier 1 — present only when pkg/ was built) ───
        wasm_b64, glue_js = _load_wasm_assets()
        if wasm_b64 and glue_js:
            f.write(_wasm_init_block(wasm_b64, glue_js))

        if case is not None:
            f.write(f"<div class='section case-footer'><p>{_esc(case.footer)}</p></div>\n")
        f.write("</body></html>\n")

    logger.info("HTML export: %d events -> %s", len(events), filepath)
    return len(events)


def _case_html(rep) -> str:
    """The case pack's sections as HTML; every value escaped (hostile text from
    logs and notes is shown, never interpreted)."""
    out = []
    for sec in rep.sections:
        out.append(f"<div class='section case-section'><h2>{_esc(sec.title)}</h2>")
        if sec.label:
            out.append(f"<p class='case-note'><em>{_esc(sec.label)}</em></p>")
        for p in sec.paragraphs:
            out.append(f"<p class='case-note'>{_esc(p)}</p>")
        if sec.header:
            out.append("<table><thead><tr>" + "".join(f"<th>{_esc(h)}</th>" for h in sec.header)
                       + "</tr></thead><tbody>")
            for row in sec.rows:
                out.append("<tr>" + "".join(f"<td>{_esc(c)}</td>" for c in row) + "</tr>")
            out.append("</tbody></table>")
            if not sec.rows:
                out.append("<p class='case-note'>None.</p>")
        out.append("</div>\n")
    return "".join(out)


# ── PDF dispatch ───────────────────────────────────────────────────────────────

def export_pdf(
    events: list[dict],
    filepath: str,
    attack_summary: dict | None = None,
    iocs:           dict | None = None,
    chains:         list[dict] | None = None,
    **_,
) -> int:
    from .pdf_exporter import export_pdf as _pdf
    return _pdf(events, filepath,
                attack_summary=attack_summary, iocs=iocs,
                chains=chains, case=_.get("case"))


# ── Dispatch ───────────────────────────────────────────────────────────────────

EXPORT_FORMATS = {
    "csv":  export_csv,
    "json": export_json,
    "xml":  export_xml,
    "html": export_html,
    "pdf":  export_pdf,
}


def export(
    events:         list[dict],
    filepath:       str,
    fmt:            str | None        = None,
    attack_summary: dict | None       = None,
    iocs:           dict | None       = None,
    chains:         list[dict] | None = None,
) -> int:
    """
    Export events to file. Format inferred from extension if fmt not specified.
    Extra kwargs (attack_summary, iocs, chains) are passed to HTML/PDF exporters.
    """
    if fmt is None:
        ext = Path(filepath).suffix.lstrip(".").lower()
        fmt = ext if ext in EXPORT_FORMATS else "json"
    fmt = fmt.lower()
    if fmt not in EXPORT_FORMATS:
        raise ValueError(f"Unknown format '{fmt}'. Supported: {', '.join(EXPORT_FORMATS)}")

    _refuse_evtx_destination(filepath)
    fn = EXPORT_FORMATS[fmt]
    # Written to a temporary file next to the destination, then moved over it:
    # an export that fails half way leaves the destination as it was (absent,
    # or the previous report), never a truncated file (Gemini audit 6-11).
    dest_dir = os.path.dirname(os.path.abspath(filepath))
    os.makedirs(dest_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".eventhawk_export_", suffix="." + fmt, dir=dest_dir)
    os.close(fd)
    try:
        # Only pass extra kwargs to exporters that accept them (HTML + PDF)
        if fmt in ("html", "pdf"):
            n = fn(events, tmp,
                   attack_summary=attack_summary, iocs=iocs,
                   chains=chains)
        else:
            n = fn(events, tmp)
        os.replace(tmp, filepath)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return n


_EVTX_MAGIC = b"ElfFile\x00"


@contextlib.contextmanager
def export_open(filepath: str, mode: str = "w", **open_kw):
    """open() for an export destination the analyst chose.

    Refuses an event log (by name or content, as export() does), writes to a
    temporary file next to it and moves that over the destination only when
    the block ends without an error.  A failed export leaves the destination
    as it was: never a truncated report, never a deleted file (Gemini 6-11,
    Codex audit A2-01; session, IOC, bookmark and System Activity exports
    wrote the destination directly).
    """
    _refuse_evtx_destination(filepath)
    dest_dir = os.path.dirname(os.path.abspath(filepath))
    os.makedirs(dest_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".eventhawk_export_", suffix=Path(filepath).suffix, dir=dest_dir)
    try:
        with os.fdopen(fd, mode, **open_kw) as fh:
            yield fh
        _refuse_evtx_destination(filepath)
        os.replace(tmp, filepath)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _refuse_evtx_destination(filepath: str) -> None:
    """Never write an export over an event log.

    exports used to fall back to JSON for an unknown extension, so
    ``parse case.evtx -o case.evtx`` replaced the evidence with JSON text
    (Gemini audit 6-11).  A path ending in .evtx is refused, and so is any
    existing file that holds an EVTX log, whatever its name.
    """
    if Path(filepath).suffix.lower() == ".evtx":
        raise ValueError(f"Refusing to export to '{filepath}': a .evtx path is an event log, not an "
                         f"export (choose .csv, .json, .xml, .html or .pdf)")
    try:
        with open(filepath, "rb") as f:
            head = f.read(len(_EVTX_MAGIC))
    except (FileNotFoundError, IsADirectoryError, PermissionError):
        return
    except OSError:
        return
    if head == _EVTX_MAGIC:
        raise ValueError(f"Refusing to export to '{filepath}': that file is an EVTX event log")
