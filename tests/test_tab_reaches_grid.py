"""The keyboard's Tab reaches the event grid in the merged view (the default).

Claude audit 4, L7-02 (High): Tab went through the left panel, the search
box, Filter and Clear All Filters, then stopped: the event grid, the detail
pane and the analysis tabs could not be reached.  The events tab widget took
focus through its tab bar, which is hidden in the merged view, so focus had
nowhere to go.  docs/23 promises tables work from the keyboard.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_tab_reaches_grid.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_tab_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui.main_window import MainWindow, _EventTableView
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    evs = [{"event_id": 4624, "channel": "Security", "computer": "H", "record_id": i, "source_file": "a.evtx",
            "timestamp": f"2024-01-01T00:00:0{i}Z", "event_data": {}} for i in range(1, 4)]
    w = MainWindow()
    w.show()
    w.activateWindow()
    w._on_parse_finished(evs, None, False, False, None)
    pump(1)
    start = w.findChild(type(w._search_edit)) if hasattr(w, "_search_edit") else None
    start = getattr(w, "_search_edit", None) or getattr(w, "_quick_search", None)
    check("the search box exists (start point)", start is not None)
    start.setFocus(Qt.FocusReason.TabFocusReason)
    pump(0.2)
    seen, reached = [], False
    for _ in range(12):
        QTest.keyClick(QApplication.focusWidget() or w, Qt.Key.Key_Tab)
        pump(0.05)
        fw = QApplication.focusWidget()
        seen.append(type(fw).__name__ if fw else None)
        if isinstance(fw, _EventTableView):
            reached = True
            break
    check("Tab from the search box reaches the event grid", reached, " > ".join(str(s) for s in seen))
    w.close()
    pump(0.5)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
