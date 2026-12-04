"""Headers and buttons are not cut at 1280x800, with the Case dock open, or at 200% text.

Gemini audit 5, GEM5-14 (and audit 4, GEM4-101), reproduced by Claude on
offscreen renders: the ATT&CK table's stretched "Top Technique" was squeezed
to "'echn"; with the Case dock open the Event Detail buttons were cut
("Analysi | Bookma | rief"); after a live change to 200% text "Event ID" was
cut to "ent ID" (only new tables were sized for the text).

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_header_clipping.py
"""
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_a5clip_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def header_fits(table, col):
    h = table.horizontalHeader()
    text = table.model().headerData(col, h.orientation())
    need = h.fontMetrics().horizontalAdvance(str(text)) + 8
    return h.sectionSize(col) >= need, (str(text), h.sectionSize(col), need)


def buttons_whole(w):
    out = []
    for b in (w._btn_analysis_panel, w._btn_bookmark_event, w._btn_detail_full, w._btn_detail_mode):
        out.append((b.text(), b.width(), b.minimumSizeHint().width()))
    return all(width >= need for _, width, need in out), out


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from PySide6.QtWidgets import QDockWidget
    evs = [T.ev(r"C:\synthetic\Security.evtx", i, "SYNTH-HOST-01",
                datetime(2024, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=i), 4624) for i in range(1, 20)]
    w = mw.MainWindow()
    try:
        w.resize(1280, 800)
        w.show()
        T.Mode(mw, False).load(w, evs)
        T.pump(400)
        ok, d = header_fits(w._tbl_attack, 2)
        check("1280x800: the ATT&CK 'Top Technique' header is whole", ok, d)
        ok, d = buttons_whole(w)
        check("1280x800: the Event Detail buttons are whole", ok, d)
        docks = w.findChildren(QDockWidget)
        for dk in docks:
            dk.show()
        T.pump(300)
        ok, d = buttons_whole(w)
        check("1280x800 with the Case dock open: the Event Detail buttons are whole (not vacuous: a dock)",
              ok and bool(docks), d)
        for dk in docks:
            dk.hide()
        before = [w._table.columnWidth(c) for c in (0, 1, 3)]
        w._on_text_size(0, pct=200)
        T.pump(400)
        after = [w._table.columnWidth(c) for c in (0, 1, 3)]
        # (The header's font metrics do not see the style sheet's scaled
        # font, so the widths are compared with the 100% ones.)
        check("after a live change to 200%: #, Event ID and Timestamp are twice as wide",
              after == [2 * b for b in before], (before, after))
        w._on_text_size(0, pct=100)
        T.pump(200)
    finally:
        w.close()
        T.pump(200)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
