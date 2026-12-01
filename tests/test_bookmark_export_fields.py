"""The bookmark export carries the analyst's note, Event Viewer's record ID and a zoned time.

Claude audit 4, L6-07 (Low): CSV and JSON held only record_id, event_id,
timestamp, computer and source_file.  The note typed in the case, its tags
and the XML Event Record ID (Event Viewer's number; the header number can
differ: 11 against 7883 in one sample log) were missing, and the raw UTC
time had no zone while the tab showed the display zone.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_bookmark_export_fields.py
"""
import csv
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_bmx_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    evs = [{"event_id": 4624, "channel": "Security", "computer": "H", "record_id": 11, "event_record_id": 7883,
            "source_file": r"C:\l\a.evtx", "timestamp": "2024-01-01T10:00:00.000000Z", "event_data": {}}]
    w = MainWindow()
    out = tempfile.mkdtemp(prefix="eh_bmx_o_")
    try:
        w._on_parse_finished(evs, None, False, False, None)
        pump(0.4)
        w._bookmark_event(w._events[0])
        note = next(n for n in w._case_dock.case.notes if "bookmark" in n.tags)
        note.text = "analyst note here"
        note.tags.append("lateral")
        for ext in ("csv", "json"):
            p = os.path.join(out, f"bm.{ext}")
            QFileDialog.getSaveFileName = staticmethod(lambda *a, _p=p, **k: (_p, ""))
            w._export_bookmarks()
            if ext == "csv":
                with open(p, encoding="utf-8-sig", newline="") as fh:
                    row = next(csv.DictReader(fh))
            else:
                with open(p, encoding="utf-8") as fh:
                    row = json.load(fh)[0]
            check(f"{ext}: Event Viewer's record ID", str(row.get("event_record_id")) == "7883", row.get("event_record_id"))
            check(f"{ext}: the analyst's note", row.get("note") == "analyst note here", row.get("note"))
            check(f"{ext}: the note's tags", "lateral" in str(row.get("tags", "")), row.get("tags"))
            check(f"{ext}: a time column naming the zone", any(k.startswith("time (") for k in row), list(row))
        # GEM4-117: no extension typed, CSV chosen, a dot in the folder name:
        # written as CSV, to "bookmarks.csv" (it was JSON).
        sub = os.path.join(out, "case.v2")
        os.makedirs(sub)
        p = os.path.join(sub, "bookmarks")
        QFileDialog.getSaveFileName = staticmethod(lambda *a, _p=p, **k: (_p, "CSV (*.csv)"))
        w._export_bookmarks()
        written = os.listdir(sub)
        check("GEM4-117: an extensionless name with CSV chosen is written as bookmarks.csv",
              written == ["bookmarks.csv"], written)
        if written == ["bookmarks.csv"]:
            with open(os.path.join(sub, "bookmarks.csv"), encoding="utf-8-sig", newline="") as fh:
                check("GEM4-117: ...and it is CSV", "event_record_id" in fh.readline())
    finally:
        w.close()
        pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
