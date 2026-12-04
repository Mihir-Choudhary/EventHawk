"""Juggernaut: a reopened column popup ticks every case form its quick filter matches.

Gemini audit 5, GEM5-32 (reproduced by Claude): Juggernaut's quick filter
matches lower(column), so including "HOST-B" shows "host-b" rows too, but
the reopened popup compared the text as written: "host-b" was shown
unticked (include) or ticked (exclude), unlike what the grid shows.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_jm_popup_reopen_case.py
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


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui import models as M
    base = datetime(2024, 1, 1, tzinfo=timezone.utc)
    evs = [T.ev(SEC, i + 1, h, base + timedelta(seconds=i), 4624) for i, h in enumerate(["HOST-B", "host-b", "HOST-C"])]
    w = mw.MainWindow()
    try:
        T.Mode(mw, True).load(w, evs)
        w._table.setModel(w._hw_model)
        T.pump(200)
        vals = {"HOST-B": 1, "host-b": 1, "HOST-C": 1}
        for incl in (True, False):
            w._hw_model.set_quick_filters([{"key": "computer", "value": "HOST-B", "include": incl}])
            T.wait_for(lambda: w._hw_model._filter_thread._q.empty(), 30)
            T.pump(300)
            want_rows = 2 if incl else 1
            check(f"{'include' if incl else 'exclude'} HOST-B: the grid holds {want_rows} rows (not vacuous)",
                  w._hw_model.rowCount() == want_rows, w._hw_model.rowCount())
            w._show_col_filter_popup(M.COL_COMPUTER, vals)
            T.pump(200)
            pop = w._col_popup
            ticked = sorted(c.property("filter_value") for c in pop._checkboxes if c.isChecked())
            want = ["HOST-B", "host-b"] if incl else ["HOST-C"]
            check(f"reopened after {'include' if incl else 'exclude'}: ticks {want}", ticked == want, ticked)
            pop.close()
    finally:
        w.close()
        T.pump(200)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
