"""
PDF Report Exporter for EventHawk.

Requires: reportlab >= 4.0  (py -3 -m pip install reportlab)

Sections:
  1. Cover Page          — case name / analyst / date / tool version
  2. Executive Summary   — key stats (files, events, chains, iocs)
  3. ATT&CK Coverage     — tactic/technique table with hit counts
  4. Correlation Chains  — top 20 detected attack chains
  5. IOC Summary         — top IPs, users, hashes, commands
  6. Top Events          — first 500 events in a table
  7. Case Notes          — if case dict provided

Falls back to a helpful ImportError message if reportlab is not installed.
"""

from __future__ import annotations

import logging
import operator as _operator
import os
from collections import Counter
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

logger = logging.getLogger(__name__)

_BY_COUNT_DESC = _operator.itemgetter(1)  # key for sorted(..., reverse=True) on (item, count) pairs

# ── Colour palette ────────────────────────────────────────────────────────────

_C_DARK_BG    = (0.10, 0.10, 0.18)   # #1a1a2e
_C_HEADER     = (0.00, 0.42, 0.62)   # #006b9e: titles on white (the light cyan #4fc3f7 was ~2:1)
_C_TEXT       = (0.88, 0.88, 0.88)   # light: text on the dark chain cards only
# Text on the white pages.  _C_TEXT was used there too: near-white on white,
# unreadable on screen and in print (Codex FO-4).
_C_PAGE_TEXT  = (0.13, 0.13, 0.18)
_C_PAGE_META  = (0.36, 0.36, 0.42)
_C_CRITICAL   = (0.72, 0.11, 0.11)
_C_HIGH       = (0.78, 0.32, 0.00)
_C_MEDIUM     = (0.55, 0.28, 0.00)
_C_LOW        = (0.09, 0.38, 0.50)
_C_WHITE      = (1, 1, 1)
_C_LIGHT_BG   = (0.96, 0.96, 0.98)
_C_ACCENT     = (0.06, 0.19, 0.38)   # #0f3460
# Chain titles sit on the dark severity cards: the accent blue was unreadable
# there (contrast 1.0); white contrasts with every card (Codex retest 2026-11-06).
_C_CHAIN_TITLE = _C_WHITE


# ── Fonts for text Helvetica cannot draw ─────────────────────────────────────
# Helvetica (WinAnsi) has no Cyrillic, CJK, Korean, Indic or emoji glyphs: a
# computer named in Cyrillic printed as black boxes while every other export
# kept it (Codex FO-12).  Each such character is drawn from the first of these
# Windows fonts that has it; one no font has is written as U+XXXX, never a box.
_FALLBACK_FONTS = (
    ("EHSegoeUI", "segoeui.ttf"), ("EHYaHei", "msyh.ttc"), ("EHMalgun", "malgun.ttf"),
    ("EHYuGothic", "YuGothR.ttc"), ("EHNirmala", "Nirmala.ttc"), ("EHEbrima", "ebrima.ttf"),
    ("EHSegoeSymbol", "seguisym.ttf"), ("EHSegoeEmoji", "seguiemj.ttf"),
)
_fonts_loaded: list | None = None      # [(name, set_of_codepoints)]
_font_for_cp: dict = {}


def _fallback_fonts() -> list:
    global _fonts_loaded
    if _fonts_loaded is None:
        _fonts_loaded = []
        fdir = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts")
        try:
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
        except Exception:
            return _fonts_loaded
        for name, fn in _FALLBACK_FONTS:
            path = os.path.join(fdir, fn)
            if not os.path.exists(path):
                continue
            try:
                f = TTFont(name, path, subfontIndex=0) if fn.lower().endswith(".ttc") else TTFont(name, path)
                pdfmetrics.registerFont(f)
                _fonts_loaded.append((name, set(f.face.charToGlyph)))
            except Exception:
                continue
    return _fonts_loaded


def _font_of(ch: str) -> str | None:
    """'' for Helvetica, a fallback font name, or None when no font has *ch*."""
    cp = ord(ch)
    if cp in _font_for_cp:
        return _font_for_cp[cp]
    if cp > 0xFFFF:
        # Beyond the BMP (most emoji): ReportLab draws the glyph but records a
        # truncated code point in the PDF text layer (U+1F642 copies as U+1F64),
        # so a copy or search would read a different character.  Written as
        # U+XXXX instead, which reads the same both ways.
        _font_for_cp[cp] = None
        return None
    try:
        ch.encode("cp1252")
        r = ""
    except UnicodeEncodeError:
        r = next((name for name, cps in _fallback_fonts() if cp in cps), None)
    _font_for_cp[cp] = r
    return r


_PDF_ILLEGAL = __import__("re").compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]")


def _x(v) -> str:
    """Event text for a Paragraph: exact, never read as markup.  A "<" or "&"
    in a rule name, user, description or IOC value stopped the whole export
    (ReportLab parse error) or changed the text.  None reads as "".  Characters
    Helvetica cannot draw switch to a font that can (see _FALLBACK_FONTS)."""
    s = "" if v is None else str(v)
    # XML 1.0 (ReportLab's markup) forbids C0 control bytes, which event
    # strings may hold: shown as \xNN (Gemini audit 6-04).
    s = _PDF_ILLEGAL.sub(lambda m: "\\x%02x" % ord(m.group()), s)
    try:
        s.encode("cp1252")
        return _xml_escape(s)          # the common case: Helvetica draws all of it
    except UnicodeEncodeError:
        pass
    out, run, cur = [], [], ""

    def flush():
        if run:
            txt = _xml_escape("".join(run))
            out.append(f'<font face="{cur}">{txt}</font>' if cur else txt)
            run.clear()
    for ch in s:
        f = _font_of(ch)
        if f is None:                  # no font has it: say which character it was
            flush()
            cur = ""
            out.append(f"U+{ord(ch):04X}")
            continue
        if f != cur:
            flush()
            cur = f
        run.append(ch)
    flush()
    return "".join(out)

_SEV_COLORS = {
    "critical": _C_CRITICAL,
    "high":     _C_HIGH,
    "medium":   _C_MEDIUM,
    "low":      _C_LOW,
}

TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access",
    "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]


def export_pdf(
    events:      list[dict],
    filepath:    str,
    attack_summary: dict | None  = None,
    iocs:        dict | None     = None,
    chains:      list[dict] | None = None,
    title:       str             = "EventHawk — Analysis Report",
    case=None,
) -> int:
    """
    Generate a PDF report.

    Parameters
    ----------
    events         : matched event list (used for top-events table)
    filepath       : destination .pdf path
    attack_summary : output of build_attack_summary() or None
    iocs           : output of extract_iocs() or None
    chains         : output of correlate() or None
    title          : report title

    Returns number of events included.
    """
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.lib import colors
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            PageBreak, HRFlowable,
        )
        pass  # BUG 25 fix: removed unused KeepTogether import
    except ImportError:
        raise ImportError(
            "reportlab is required for PDF export.\n"
            "Install it with:  py -3 -m pip install reportlab"
        )

    os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)

    doc = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        leftMargin=2*cm, rightMargin=2*cm,
        topMargin=2*cm,  bottomMargin=2*cm,
        title=title,
        author="EventHawk",
    )

    styles = getSampleStyleSheet()
    normal = styles["Normal"]
    W, H   = A4

    def _style(name, **kw):
        s = ParagraphStyle(name, parent=normal, **kw)
        return s

    s_title   = _style("T", fontSize=26, textColor=colors.Color(*_C_HEADER),
                        leading=32, spaceAfter=6)
    s_sub     = _style("Sub", fontSize=13, textColor=colors.Color(*_C_PAGE_TEXT),
                        leading=18, spaceAfter=4)
    s_meta    = _style("Meta", fontSize=9,  textColor=colors.Color(*_C_PAGE_META),
                        leading=13, spaceAfter=2)
    # Light styles for the dark chain cards.
    s_card_meta = _style("CardMeta", fontSize=9, textColor=colors.Color(0.75,0.75,0.78),
                         leading=13, spaceAfter=2)
    s_card_body = _style("CardBody", fontSize=9, textColor=colors.Color(*_C_TEXT),
                         leading=13, spaceAfter=3)
    s_h1      = _style("H1", fontSize=16, textColor=colors.Color(*_C_HEADER),
                        leading=22, spaceBefore=14, spaceAfter=6,
                        borderPadding=(0,0,4,0))
    s_h2      = _style("H2", fontSize=12, textColor=colors.Color(*_C_ACCENT),
                        leading=16, spaceBefore=8, spaceAfter=4, fontName="Helvetica-Bold")
    s_chain   = _style("ChainTitle", fontSize=12, textColor=colors.Color(*_C_CHAIN_TITLE),
                        leading=16, spaceBefore=8, spaceAfter=4, fontName="Helvetica-Bold")
    s_cell    = _style("Cell", fontSize=7, leading=8.5, textColor=colors.black)
    s_body    = _style("Body", fontSize=9, textColor=colors.Color(*_C_PAGE_TEXT),
                        leading=13, spaceAfter=3)
    s_mono    = _style("Mono", fontSize=8, fontName="Courier",
                        textColor=colors.Color(0.7,0.9,0.7), leading=11)
    s_warn    = _style("Warn", fontSize=9, textColor=colors.Color(*_C_HIGH),
                        leading=13, spaceAfter=3)
    s_critical= _style("Crit", fontSize=9, textColor=colors.Color(*_C_CRITICAL),
                        leading=13, spaceAfter=3, fontName="Helvetica-Bold")

    rl_colors = colors  # alias for table styles

    story = []

    # ── Cover Page ─────────────────────────────────────────────────────────────
    story.append(Spacer(1, 3*cm))
    story.append(Paragraph(_x(title), s_title))
    story.append(Paragraph("EventHawk — DFIR Analysis Report", s_sub))
    story.append(Spacer(1, 0.5*cm))
    story.append(HRFlowable(width="100%", thickness=1,
                            color=rl_colors.Color(*_C_HEADER)))
    story.append(Spacer(1, 0.5*cm))

    generated = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    meta_rows = [
        ("Generated",    generated),
        ("Total Events", f"{len(events):,}"),
        # None = not run; an empty result is 0 (an empty list read as "not used").
        ("Chains Found", f"{len(chains):,}" if chains is not None else "n/a (--correlate not used)"),
        # Every value of every category, as the IOC section lists them (it
        # counted only IPv4 + SHA-256 + MD5).
        ("IOCs Found",   (
            f"{sum(len(v) for v in iocs.values() if isinstance(v, list)):,} indicators"
            if iocs is not None else "n/a (--ioc not used)"
        )),
    ]

    meta_table_data = [[Paragraph(k, s_meta), Paragraph(v, s_body)] for k, v in meta_rows]
    meta_table = Table(meta_table_data, colWidths=[4*cm, 12*cm], splitInRow=1)
    meta_table.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,-1), rl_colors.Color(0.97,0.97,1.0)),
        ("TEXTCOLOR",   (0,0), (0,-1),  rl_colors.Color(0.4,0.4,0.5)),
        ("FONTNAME",    (0,0), (0,-1),  "Helvetica-Bold"),
        ("FONTSIZE",    (0,0), (-1,-1), 9),
        ("ROWBACKGROUNDS",(0,0),(-1,-1),[rl_colors.white, rl_colors.Color(0.95,0.95,1.0)]),
        ("GRID",        (0,0), (-1,-1), 0.3, rl_colors.Color(0.8,0.8,0.85)),
        ("TOPPADDING",  (0,0), (-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1),5),
        ("LEFTPADDING", (0,0), (-1,-1), 8),
    ]))
    story.append(meta_table)
    story.append(PageBreak())

    # ── Case pack (with a case): every note, whatever the event limit below ───
    if case is not None:
        if not hasattr(case, "sections"):
            from .case_sections import build as _build_case
            case = _build_case(case)
        s_case = ParagraphStyle("CaseCell", parent=s_body, fontSize=7, leading=9)
        for sec in case.sections:
            story.append(Paragraph(_x(sec.title), s_h1))
            story.append(HRFlowable(width="100%", thickness=0.5, color=rl_colors.Color(*_C_HEADER)))
            story.append(Spacer(1, 0.2*cm))
            if sec.label:
                story.append(Paragraph(f"<i>{_x(sec.label)}</i>", s_body))
            for p in sec.paragraphs:
                story.append(Paragraph(_x(p), s_body))
                story.append(Spacer(1, 0.1*cm))
            if sec.header:
                if sec.rows:
                    data = [[Paragraph(f"<b>{_x(h)}</b>", s_case) for h in sec.header]]
                    data += [[Paragraph(_x(c), s_case) for c in row] for row in sec.rows]
                    t = Table(data, repeatRows=1, colWidths=[17 * cm / len(sec.header)] * len(sec.header),
                              splitInRow=1)   # a long note / command line spans pages (GEM4-08)
                    t.setStyle(TableStyle([
                        ("GRID", (0, 0), (-1, -1), 0.3, rl_colors.Color(0.8, 0.8, 0.85)),
                        ("BACKGROUND", (0, 0), (-1, 0), rl_colors.Color(0.93, 0.93, 0.97)),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]))
                    story.append(t)
                else:
                    story.append(Paragraph("None.", s_body))
            story.append(Spacer(1, 0.4*cm))
        story.append(Paragraph(_x(case.footer), s_body))
        story.append(PageBreak())

    # ── Executive Summary ──────────────────────────────────────────────────────
    story.append(Paragraph("Executive Summary", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.5,
                            color=rl_colors.Color(*_C_HEADER)))
    story.append(Spacer(1, 0.3*cm))

    # Level breakdown
    by_level: dict[str, int] = {}
    by_eid:   dict[int, int] = {}
    by_comp:  dict[str, int] = {}
    for ev in events:
        lvl = ev.get("level_name", "Information") or ""
        by_level[lvl] = by_level.get(lvl, 0) + 1
        eid = ev.get("event_id", 0)
        by_eid[eid] = by_eid.get(eid, 0) + 1
        comp = ev.get("computer", "")
        if comp:
            by_comp[comp] = by_comp.get(comp, 0) + 1

    top_eids  = sorted(by_eid.items(),  key=_BY_COUNT_DESC, reverse=True)[:10]
    top_comps = sorted(by_comp.items(), key=_BY_COUNT_DESC, reverse=True)[:5]

    summary_text = (
        f"This report covers <b>{len(events):,} matched events</b> extracted from EVTX logs. "
    )
    if chains:
        _sev = Counter(c["severity"] for c in chains)
        crit = _sev["critical"]
        high = _sev["high"]
        summary_text += (
            f"The correlation engine detected <b>{len(chains)} attack chains</b>, "
            f"including {crit} critical and {high} high severity findings. "
        )
    story.append(Paragraph(summary_text, s_body))
    story.append(Spacer(1, 0.3*cm))

    # Level summary table
    level_data = [["Level", "Count"]]
    # Every level that occurs, so the table sums to the event total.  LogAlways
    # (level 0: most Security and Setup events) was left out (Codex FO-3).
    _known = ["Critical", "Error", "Warning", "Information", "Verbose", "LogAlways"]
    for lvl in _known + sorted(k for k in by_level if k not in _known):
        cnt = by_level.get(lvl, 0)
        if cnt:
            level_data.append([lvl or "(no level)", f"{cnt:,}"])
    lvl_table = Table(level_data, colWidths=[5*cm, 3*cm])
    lvl_table.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,0),  rl_colors.Color(*_C_ACCENT)),
        ("TEXTCOLOR",   (0,0), (-1,0),  rl_colors.white),
        ("FONTNAME",    (0,0), (-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",    (0,0), (-1,-1), 9),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[rl_colors.white, rl_colors.Color(0.95,0.95,1.0)]),
        ("GRID",        (0,0), (-1,-1), 0.3, rl_colors.Color(0.8,0.8,0.85)),
        ("TOPPADDING",  (0,0), (-1,-1), 4),
        ("BOTTOMPADDING",(0,0),(-1,-1),4),
        ("LEFTPADDING", (0,0), (-1,-1), 8),
        ("ALIGN",       (1,0), (1,-1),  "RIGHT"),
    ]))
    story.append(lvl_table)
    story.append(Spacer(1, 0.4*cm))

    # Top event IDs
    story.append(Paragraph("Top Event IDs", s_h2))
    eid_data = [["Event ID", "Count"]] + [[str(e), f"{c:,}"] for e, c in top_eids]
    eid_table = Table(eid_data, colWidths=[5*cm, 3*cm])
    eid_table.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,0),  rl_colors.Color(*_C_ACCENT)),
        ("TEXTCOLOR",   (0,0), (-1,0),  rl_colors.white),
        ("FONTNAME",    (0,0), (-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",    (0,0), (-1,-1), 9),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[rl_colors.white, rl_colors.Color(0.95,0.95,1.0)]),
        ("GRID",        (0,0), (-1,-1), 0.3, rl_colors.Color(0.8,0.8,0.85)),
        ("TOPPADDING",  (0,0), (-1,-1), 4),
        ("BOTTOMPADDING",(0,0),(-1,-1),4),
        ("LEFTPADDING", (0,0), (-1,-1), 8),
        ("ALIGN",       (1,0), (1,-1),  "RIGHT"),
    ]))
    story.append(eid_table)

    if top_comps:
        story.append(Spacer(1, 0.4*cm))
        story.append(Paragraph("Most Active Computers", s_h2))
        comp_data = [["Computer", "Events"]] + [[Paragraph(_x(c), s_cell), f"{n:,}"] for c, n in top_comps]
        comp_table = Table(comp_data, colWidths=[9*cm, 3*cm])
        comp_table.setStyle(TableStyle([
            ("BACKGROUND",  (0,0), (-1,0),  rl_colors.Color(*_C_ACCENT)),
            ("TEXTCOLOR",   (0,0), (-1,0),  rl_colors.white),
            ("FONTNAME",    (0,0), (-1,0),  "Helvetica-Bold"),
            ("FONTSIZE",    (0,0), (-1,-1), 9),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[rl_colors.white, rl_colors.Color(0.95,0.95,1.0)]),
            ("GRID",        (0,0), (-1,-1), 0.3, rl_colors.Color(0.8,0.8,0.85)),
            ("TOPPADDING",  (0,0), (-1,-1), 4),
            ("BOTTOMPADDING",(0,0),(-1,-1),4),
            ("LEFTPADDING", (0,0), (-1,-1), 8),
            ("ALIGN",       (1,0), (1,-1),  "RIGHT"),
        ]))
        story.append(comp_table)

    story.append(PageBreak())

    # ── ATT&CK Coverage ────────────────────────────────────────────────────────
    if attack_summary and attack_summary.get("by_tactic"):
        # "&" is markup in a Paragraph: "ATT&CK" read "ATT&CK;" (GEM4-106).
        story.append(Paragraph("MITRE ATT&amp;CK Coverage", s_h1))
        story.append(HRFlowable(width="100%", thickness=0.5,
                                color=rl_colors.Color(*_C_HEADER)))
        story.append(Spacer(1, 0.2*cm))
        story.append(Paragraph(
            f"<b>{attack_summary['total_tagged']:,}</b> events mapped to ATT&amp;CK techniques "
            f"across <b>{len(attack_summary['by_tactic'])}</b> tactics.",
            s_body
        ))
        story.append(Spacer(1, 0.3*cm))

        # Tactics table
        tactic_data = [["Tactic", "Events"]]
        for tactic in TACTIC_ORDER:
            cnt = attack_summary["by_tactic"].get(tactic, 0)
            if cnt:
                tactic_data.append([tactic, f"{cnt:,}"])

        tactic_table = Table(tactic_data, colWidths=[10*cm, 3*cm])
        tactic_table.setStyle(TableStyle([
            ("BACKGROUND",  (0,0), (-1,0),  rl_colors.Color(*_C_ACCENT)),
            ("TEXTCOLOR",   (0,0), (-1,0),  rl_colors.white),
            ("FONTNAME",    (0,0), (-1,0),  "Helvetica-Bold"),
            ("FONTSIZE",    (0,0), (-1,-1), 9),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[rl_colors.white, rl_colors.Color(0.95,0.95,1.0)]),
            ("GRID",        (0,0), (-1,-1), 0.3, rl_colors.Color(0.8,0.8,0.85)),
            ("TOPPADDING",  (0,0), (-1,-1), 4),
            ("BOTTOMPADDING",(0,0),(-1,-1),4),
            ("LEFTPADDING", (0,0), (-1,-1), 8),
            ("ALIGN",       (1,0), (1,-1),  "RIGHT"),
        ]))
        story.append(tactic_table)
        story.append(Spacer(1, 0.4*cm))

        # Techniques table (top 30 by count)
        by_tech = sorted(
            attack_summary["by_technique"].items(),
            key=lambda x: -x[1]["count"]
        )[:30]
        if by_tech:
            story.append(Paragraph("Top Techniques", s_h2))
            tech_data = [["Technique ID", "Name", "Tactic", "Events"]]
            for tid, info in by_tech:
                _tacs = ", ".join(sorted(info.get("tactics") or [info["tactic"]]))     # all its tactics (L5-11)
                # Whole, in cells that wrap: cut at 50 / 40 characters, and a
                # long name ran across the Tactic column (Gemini audit 4, GEM4-106).
                tech_data.append([tid, Paragraph(_x(info["name"]), s_cell), Paragraph(_x(_tacs), s_cell),
                                  f"{info['count']:,}"])
            tech_table = Table(tech_data, colWidths=[2.5*cm, 7*cm, 4*cm, 2*cm], splitInRow=1)
            tech_table.setStyle(TableStyle([
                ("BACKGROUND",  (0,0), (-1,0),  rl_colors.Color(*_C_ACCENT)),
                ("TEXTCOLOR",   (0,0), (-1,0),  rl_colors.white),
                ("FONTNAME",    (0,0), (-1,0),  "Helvetica-Bold"),
                ("FONTSIZE",    (0,0), (-1,-1), 8),
                ("ROWBACKGROUNDS",(0,1),(-1,-1),[rl_colors.white, rl_colors.Color(0.95,0.95,1.0)]),
                ("GRID",        (0,0), (-1,-1), 0.3, rl_colors.Color(0.8,0.8,0.85)),
                ("TOPPADDING",  (0,0), (-1,-1), 3),
                ("BOTTOMPADDING",(0,0),(-1,-1),3),
                ("LEFTPADDING", (0,0), (-1,-1), 6),
                ("ALIGN",       (3,0), (3,-1),  "RIGHT"),
            ]))
            story.append(tech_table)
        story.append(PageBreak())

    # ── Correlation Chains ─────────────────────────────────────────────────────
    if chains:
        story.append(Paragraph(f"Attack Chain Findings ({len(chains)} Detected)", s_h1))
        story.append(HRFlowable(width="100%", thickness=0.5,
                                color=rl_colors.Color(*_C_HEADER)))
        story.append(Spacer(1, 0.3*cm))

        for i, chain in enumerate(chains, 1):   # every chain (it listed 20)
            sev = chain["severity"]
            sev_color = rl_colors.Color(*_SEV_COLORS.get(sev, _C_LOW))
            computers = ", ".join(chain["computers"]) or "?"
            users     = ", ".join(chain["users"]) or "?"

            # BUG 24 fix: Table requires 2D list of rows×cols.
            # 4 paragraphs in 1 column = 4 rows, each with 1 cell.
            header_parts = [
                [Paragraph(f"{i}. {_x(chain['rule_name'])}", s_chain)],
                [Paragraph(
                    f"Severity: <b>{_x(sev.upper())}</b>  |  "
                    f"Tactic: {_x(chain['tactic'])}  |  "
                    f"Events: {chain['event_count']}  |  "
                    f"Time: {_x(_fmt_ts(chain['first_ts']))} - {_x(_fmt_ts(chain['last_ts']))}",
                    s_card_meta
                )],
                [Paragraph(_x(chain["description"]), s_card_body)],
                [Paragraph(f"Affected: {_x(computers)}  |  Users: {_x(users)}", s_card_meta)],
            ]
            chain_table = Table(header_parts, colWidths=[17*cm], splitInRow=1)
            bg_color = rl_colors.Color(
                *{"critical": (0.3,0.05,0.05), "high": (0.3,0.15,0.02),
                  "medium": (0.15,0.1,0.0), "low": (0.05,0.1,0.2)}.get(sev, (0.05,0.1,0.2))
            )
            chain_table.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,-1), bg_color),
                ("BOX",        (0,0), (-1,-1), 1, sev_color),
                ("TOPPADDING",  (0,0), (-1,-1), 6),
                ("BOTTOMPADDING",(0,0),(-1,-1),6),
                ("LEFTPADDING", (0,0), (-1,-1), 10),
                ("RIGHTPADDING",(0,0), (-1,-1), 10),
            ]))
            story.append(chain_table)
            story.append(Spacer(1, 0.2*cm))

        story.append(PageBreak())

    # ── IOC Summary ────────────────────────────────────────────────────────────
    if iocs:
        story.append(Paragraph("Indicators of Compromise (IOC Summary)", s_h1))
        story.append(HRFlowable(width="100%", thickness=0.5,
                                color=rl_colors.Color(*_C_HEADER)))
        story.append(Spacer(1, 0.2*cm))

        # Every category the extractor returns, every value, whole (Codex
        # CK91-2/CK91-3).  It listed 7 of the 18 categories, and printed each
        # extract_iocs() entry - a dict - whole as the "value"; inside a table
        # row a long entry or value was taller than a page (LayoutError).
        # Each value is now its own Paragraph: long text wraps and splits
        # across pages.  Order and names as in the IOC tab; an unknown list
        # category still appears, under its key.
        ioc_labels = {
            "ipv4": "IPv4", "ipv6": "IPv6", "domains": "Domains", "urls": "URLs",
            "sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5",
            "processes": "Processes", "commandlines": "CmdLines",
            "registry": "Registry", "filepaths": "Paths", "services": "Services",
            "tasks": "Tasks", "named_pipes": "Named Pipes", "shares": "Shares",
            "dlls": "DLLs", "users": "Users", "computers": "Computers",
        }
        s_ioc = (ParagraphStyle("IocA", parent=s_mono, backColor=colors.Color(0.05, 0.08, 0.12),
                        borderPadding=(2, 4, 2, 4), spaceAfter=2),
                 ParagraphStyle("IocB", parent=s_mono, backColor=colors.Color(0.08, 0.11, 0.16),
                        borderPadding=(2, 4, 2, 4), spaceAfter=2))
        for key in list(ioc_labels) + [k for k in iocs if k not in ioc_labels]:
            vals = iocs.get(key)
            if not isinstance(vals, list) or not vals:
                continue
            story.append(Paragraph(f"{_x(ioc_labels.get(key, key))} ({len(vals):,} total)", s_h2))
            for i, v in enumerate(vals):
                val, cnt = (v.get("value"), v.get("count")) if isinstance(v, dict) else (v, None)
                txt = _x(val)
                if cnt is not None:
                    txt += f'  <font color="#8a9bb0">(count {_x(cnt)})</font>'
                story.append(Paragraph(txt, s_ioc[i % 2]))
            story.append(Spacer(1, 0.2*cm))

        story.append(PageBreak())

    # ── Top Events Table ───────────────────────────────────────────────────────
    display_events = events[:500]
    story.append(Paragraph(
        f"Event Log (first {len(display_events):,} of {len(events):,} events)",
        s_h1
    ))
    story.append(HRFlowable(width="100%", thickness=0.5,
                            color=rl_colors.Color(*_C_HEADER)))
    story.append(Spacer(1, 0.2*cm))

    event_data = [["Timestamp (UTC)", "EventID", "Level", "Computer", "Channel", "Source"]]   # L6-11
    for ev in display_events:
        # Whole values, wrapped (they were cut at 12-22 characters with no
        # marker); a missing field (None, e.g. a record with no Channel) is "".
        ts      = _fmt_ts(ev.get("timestamp") or "")
        eid     = str(ev.get("event_id", ""))
        src     = os.path.basename(ev.get("source_file") or "")
        event_data.append([Paragraph(_x(v), s_cell) for v in
                           (ts, eid, ev.get("level_name"), ev.get("computer"), ev.get("channel"), src)])

    ev_table = Table(event_data, colWidths=[3.5*cm, 1.5*cm, 2*cm, 3.5*cm, 3.5*cm, 2.5*cm], splitInRow=1)
    ev_table.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,0),  rl_colors.Color(*_C_ACCENT)),
        ("TEXTCOLOR",   (0,0), (-1,0),  rl_colors.white),
        ("FONTNAME",    (0,0), (-1,0),  "Helvetica-Bold"),
        ("FONTNAME",    (0,1), (-1,-1), "Helvetica"),
        ("FONTSIZE",    (0,0), (-1,-1), 7),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[rl_colors.white, rl_colors.Color(0.95,0.95,1.0)]),
        ("GRID",        (0,0), (-1,-1), 0.2, rl_colors.Color(0.85,0.85,0.88)),
        ("TOPPADDING",  (0,0), (-1,-1), 2),
        ("BOTTOMPADDING",(0,0),(-1,-1),2),
        ("LEFTPADDING", (0,0), (-1,-1), 4),
    ]))
    story.append(ev_table)

    # ── Build PDF ─────────────────────────────────────────────────────────────
    doc.build(story)
    logger.info("PDF export: %d events -> %s", len(events), filepath)
    return len(events)


def _fmt_ts(ts: str) -> str:
    return ts.replace("T", " ").replace("Z", "")[:19] if ts else ""
