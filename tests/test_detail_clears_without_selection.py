"""The Event Detail pane empties when no row is selected (Normal and Juggernaut).

Gemini audit 4, GEM4-35 (reproduced by Claude): clearing the grid selection,
or a filter (in Juggernaut a model reset, which drops the selection without
selectionChanged), left the last event in the detail pane, where it
read as the selected one.  The pane now shows its placeholder.

Synthetic events; settings in a temp folder.
Run: QT_QPA_PLATFORM=offscreen python tests/test_detail_clears_without_selection.py
"""
import os
import sys
import tempfile
from datetime import datetime, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_detclr_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from PySide6.QtWidgets import QApplication
    evs = [T.ev(r"C:\c\a.evtx", i + 1, "H", datetime(2026, 3, 1, 10, i, tzinfo=timezone.utc)) for i in range(3)]
    for jm in (False, True):
        mode = "Juggernaut" if jm else "Normal"
        w = mw.MainWindow()
        m = T.Mode(mw, jm)
        try:
            m.load(w, evs)
            if jm:
                w._table.setModel(w._hw_model)
                # as the window wires a Juggernaut table (selection and reset)
                w._table.selectionModel().selectionChanged.connect(lambda *_: w._on_hw_row_selected())
                w._hw_model.modelReset.connect(w._on_hw_model_reset)
            T.wait_for(lambda: False, 3)        # the start-up filter pass ends first, as for a user
            t = w._active_table
            t.selectRow(1)
            T.wait_for(lambda: bool(w._detail_browser.toPlainText().strip()), 15)
            for _ in range(20):                 # let a late render land before clearing
                QApplication.processEvents()
            shown = w._detail_browser.toPlainText()
            check(f"{mode}: selecting a row shows it", bool(shown.strip()))
            if jm:
                # a filter resets the model: the selection goes without selectionChanged
                w._hw_model.beginResetModel()
                w._hw_model.endResetModel()
                what = "a model reset (a filter applied)"
            else:
                t.clearSelection()
                what = "clearing the selection"
            for _ in range(20):
                QApplication.processEvents()
            left = w._detail_browser.toPlainText()
            check(f"{mode}: {what} empties the pane", not left.strip(), left[:60])
        finally:
            w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
