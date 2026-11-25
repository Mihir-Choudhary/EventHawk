"""Clearing all bookmarks also clears their bookmark notes in the case, as removing one does.

Claude audit 4, L6-03 (Medium): "Clear All" in the Bookmarks tab emptied
the tab but left every case note tagged "bookmark": the saved case and the
pack's timeline still listed them as bookmarks.  It now does what removing
one bookmark does: a bare bookmark note is removed; a note with the analyst's
text or other tags keeps them and loses only the "bookmark" tag.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_clear_bookmarks_notes.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_bm_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])
    QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
    for n in ("warning", "critical", "information"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    evs = [{"event_id": 4624, "channel": "Security", "computer": "H", "record_id": i, "source_file": r"C:\l\a.evtx",
            "timestamp": f"2024-01-01T00:00:0{i}Z", "event_data": {}} for i in range(1, 4)]
    w = MainWindow()
    w._on_parse_finished(evs, None, False, False, None)
    pump(0.5)
    toggle = next(getattr(w, n) for n in ("_toggle_bookmark_for_event", "_toggle_bookmark", "_bookmark_event")
                  if hasattr(w, n))
    toggle(w._events[0])
    toggle(w._events[1])
    pump(0.3)
    dock = w._case_dock
    tagged = lambda: [n for n in dock.case.notes if "bookmark" in n.tags]   # noqa: E731
    check("two bookmarks make two bookmark notes", len(tagged()) == 2, len(tagged()))
    keep = tagged()[0]
    keep.text = "analyst note"
    w._clear_all_bookmarks()
    pump(0.3)
    check("after Clear All no note is tagged bookmark", not tagged(), [n.tags for n in tagged()])
    check("a note with the analyst's text is kept (only the tag goes)",
          any(n.text == "analyst note" for n in dock.case.notes), [n.text for n in dock.case.notes])
    check("a bare bookmark note is removed", len(dock.case.notes) == 1, len(dock.case.notes))
    w.close()
    pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
