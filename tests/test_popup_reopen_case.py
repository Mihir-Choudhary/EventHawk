"""A reopened column filter popup ticks the values that filter is on (Normal mode).

Gemini audit 4, GEM4-03 (reproduced by Claude): after including "System"
from the Channel popup (1,259 of 2,829 real rows), reopening the popup
showed nothing ticked, and OK then emptied the grid to 0 rows: Normal mode
stores the value lowercased and the popup compared it as written.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_popup_reopen_case.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_popre_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui import models as M
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    evs = [{"event_id": 1, "channel": ch, "computer": "H", "record_id": i, "source_file": "a.evtx",
            "timestamp": f"2024-01-01T00:00:{i:02d}Z", "event_data": {}}
           for i, ch in enumerate(["System", "System", "Security", "Application"])]
    w = MainWindow()
    try:
        w._on_parse_finished(evs, None, False, False, None)
        pump(0.5)
        key = "channel"
        w._active_proxy.add_quick_filter(key, "System", include=True)
        pump(0.3)
        check("the include filter shows the System rows", w._active_proxy.rowCount() == 2,
              w._active_proxy.rowCount())
        w._show_col_filter_popup(M.COL_CHANNEL, {"System": 2, "Security": 1, "Application": 1})
        pump(0.3)
        pop = w._col_popup
        ticked = sorted(c.property("filter_value") for c in pop._checkboxes if c.isChecked())
        check("reopened, the popup ticks System only", ticked == ["System"], ticked)
        pop.close()
    finally:
        w.close()
        pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
