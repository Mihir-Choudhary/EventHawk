"""Missing Record IDs: the headline names every unread file, and files with no events are listed.

Gemini audit 4, GEM4-118 (reproduced by Claude): with one file holding gaps
and another, gap-free, that could not be read in full, the headline gave the
gaps only: the second file's warning was in its section but not in the
summary.  And a loaded file with no events was left out ("across 34 files"
with 35 loaded).  Both now appear (All Events in front).

Synthetic events and parse outcomes.  Run:
QT_QPA_PLATFORM=offscreen python tests/test_missing_ids_summary_complete.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_mid_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    from evtx_tool.analysis.coverage import FileOutcome, Inventory
    A, B, C = r"C:\c\Gapped.evtx", r"C:\c\Cut.evtx", r"C:\c\Empty.evtx"
    evs = [{"event_id": 1, "record_id": r, "event_record_id": r, "source_file": sf, "computer": "H",
            "timestamp": f"2026-01-01T00:00:{r:02d}Z", "channel": "System", "event_data": {}}
           for sf, rids in ((A, (1, 2, 5)), (B, (1, 2, 3))) for r in rids]
    got = {}

    real = mw._MissingRecordIdDialog
    from PySide6.QtWidgets import QLabel

    class Rec:
        def __init__(self, **kw):
            got.update(kw)
            d = real(**kw)
            got["text"] = " ".join(lb.text() for lb in d.findChildren(QLabel))
            d.deleteLater()

        def exec(self):
            return 0
    mw._MissingRecordIdDialog = Rec
    w = mw.MainWindow()
    try:
        T.Mode(mw, False).load(w, evs)
        w._parse_inventory = Inventory([FileOutcome(A, 1, 3), FileOutcome(B, 1, 3, truncated=True),
                                        FileOutcome(C, 1, 0)])
        w._on_identify_missing_record_ids("record_id")
    finally:
        w.close()
    check("the gaps are counted (not vacuous)", got.get("total_missing") == 2, got.get("total_missing"))
    head = (got.get("text") or "").split("Gapped.evtx")[0]
    check("the headline says a gap-free file could not be read in full", "could not be read in full" in head,
          head[:300])
    check("the file with no events is counted", got.get("file_count") == 3, got.get("file_count"))
    secs = " ".join(got.get("sections") or [])
    check("and listed", "Empty.evtx" in secs, secs[-200:])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
