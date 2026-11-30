"""Tools > Clear Results asks first and stops the work in progress.

Claude audit 4, L7-08 (Low): the menu item cleared at once (a bookmark gone
with no question), and during a parse it did not stop it: the status read
"Ready" while the worker ran on, and its 130,028 events came back when it
ended.  The "x" button already asked and stopped; the menu now does too.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_clear_results_menu.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_clrm_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])
    answer = {"v": QMessageBox.StandardButton.No}
    asked = []

    def _q(*a, **k):
        asked.append(1)
        return answer["v"]
    QMessageBox.question = staticmethod(_q)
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
    try:
        w._on_parse_finished(evs, None, False, False, None)
        pump(0.4)
        w._bookmark_event(w._events[0])
        act = next(a for m in w.menuBar().findChildren(type(w.menuBar().addMenu("x")))
                   for a in m.actions() if a.text().replace("&", "") == "Clear Results")
        stops = []
        real_stop = w._stop_background_work
        w._stop_background_work = lambda: (stops.append(1), real_stop())
        act.trigger()
        pump(0.2)
        check("Clear Results asks first", asked == [1], asked)
        check("…and No keeps the events and the bookmark", len(w._events) == 3 and len(w._bookmarks) == 1,
              (len(w._events), len(w._bookmarks)))
        answer["v"] = QMessageBox.StandardButton.Yes
        act.trigger()
        pump(0.2)
        check("Yes clears", len(w._events) == 0 and len(w._bookmarks) == 0, (len(w._events), len(w._bookmarks)))
        check("…after stopping the work in progress", stops == [1], stops)
    finally:
        w.close()
        pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
