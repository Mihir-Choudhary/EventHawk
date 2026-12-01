"""The Remote Assistance dialog opens in reconstruction order (Row ascending).

Gemini audit 4, GEM4-114 (reproduced by Claude): sorting was enabled with no
sort column set, so the table opened sorted by Type, descending: a
"Session (no source)" from late in the timeline came first.  It opens on
the Row column, ascending, which is time order.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ra_dialog_opens_in_row_order.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_ra_local_console_display as R
    mw = R.mw
    events = [R.ev(21, 0, "2", "LOCAL"), R.ev(23, 600, "2", "LOCAL"),
              R.ev(21, 1000, "3", "10.0.0.5"), R.ev(23, 1600, "3", "10.0.0.5"),
              R.ev(23, 2000, "4", None)]
    dlg = mw._RemoteAssistanceDialog(events=events, on_filter_fn=lambda *a, **k: None, parent=None)
    R.APP.processEvents()
    tbl = dlg._tbl
    col = dlg._HEADERS.index("Row")
    rows = [int(tbl.item(r, col).text() or 0) for r in range(tbl.rowCount())]
    check("three sessions (not vacuous)", len(rows) == 3, rows)
    check("rows run in Row order, ascending", rows == sorted(rows), rows)
    dlg.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
