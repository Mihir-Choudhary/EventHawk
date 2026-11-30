"""Tab leaves the event grid; arrow keys move between cells.

Gemini audit 4, GEM4-05 (reproduced by Claude): once focus was in the
grid, Tab moved from cell to cell (Qt's tabKeyNavigation), so 30 presses
never left it and the detail pane and analysis tabs could not be reached
from the keyboard.  Tab now moves focus on.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_tab_leaves_grid.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_tabgrid_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    evs = [{"event_id": 4624, "channel": "Security", "computer": "H", "record_id": i, "source_file": "a.evtx",
            "timestamp": f"2024-01-01T00:00:0{i}Z", "event_data": {}} for i in range(1, 4)]
    w = MainWindow()
    try:
        w.show()
        w._on_parse_finished(evs, None, False, False, None)
        pump(0.5)
        tbl = w._active_table
        check("the grid does not trap Tab in its cells", not tbl.tabKeyNavigation())
        tbl.setFocus()
        pump(0.2)
        left = False
        for _ in range(5):
            QTest.keyClick(app.focusWidget() or tbl, Qt.Key.Key_Tab)
            pump(0.05)
            if app.focusWidget() is not tbl:
                left = True
                break
        check("Tab moves focus out of the grid", left, type(app.focusWidget()).__name__)
    finally:
        w.close()
        pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
