"""Juggernaut export: a quick filter preselects "Current view"; parsed 0-event files are listed.

Gemini audit 5 (reproduced by Claude):
- GEM5-28: the scope chooser was told the view was filtered only for an
  Advanced Filter: with only a quick (right-click) filter it preselected
  "All files combined".
- GEM5-31: its file list came from the rows alone, so a parsed log with no
  events was missing (Normal mode and the file tree list it).

Synthetic data through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_jm_export_scope.py
"""
import os
import sys
from datetime import datetime, timedelta, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []
SEC = r"C:\synthetic\Security.evtx"
EMPTY = r"C:\synthetic\Empty.evtx"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from PySide6.QtWidgets import QDialog
    seen = []

    class Fake:
        def __init__(self, **kw):
            seen.append(kw)

        def exec(self):
            return QDialog.DialogCode.Rejected
    real = mw._ExportScopeDialog
    mw._ExportScopeDialog = Fake
    base = datetime(2024, 1, 1, tzinfo=timezone.utc)
    evs = [T.ev(SEC, i, "H", base + timedelta(seconds=i), 4624 if i % 2 else 4634) for i in range(1, 7)]
    w = mw.MainWindow()
    try:
        T.Mode(mw, True).load(w, evs)
        w._last_parsed_files = [SEC, EMPTY]
        w._table.setModel(w._hw_model)
        T.pump(200)
        w._hw_model.add_quick_filter("event_id", "4624", True)
        T.wait_for(lambda: w._hw_model._filter_thread._q.empty(), 30)
        T.pump(300)
        check("the quick filter applies (not vacuous)", w._hw_model.rowCount() == 3, w._hw_model.rowCount())
        w._export_juggernaut()
        kw = seen[-1] if seen else {}
        check("a quick filter alone: the chooser is told the view is filtered", kw.get("view_filtered") is True,
              kw.get("view_filtered"))
        check("the parsed log with no events is listed", EMPTY in (kw.get("all_file_paths") or []),
              kw.get("all_file_paths"))
    finally:
        mw._ExportScopeDialog = real
        w.close()
        T.pump(200)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
