"""A search in the Timestamp popup shows the matching days without loading every day's hours.

Gemini audit 5, GEM5-29 (reproduced by Claude: 20 queries for 20 days):
typing a search expanded the whole tree, and expanding a day loads its hours
-- in Juggernaut one DuckDB query per day, on the GUI thread.  The search
now opens the tree down to the days; a day's hours load when it is opened.

Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_date_search_lazy.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_a5ds_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def shown(item):
    p = item.parent()
    while p is not None:
        if not p.isExpanded() or p.isHidden():
            return False
        p = p.parent()
    return not item.isHidden()


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui.main_window import ColumnFilterPopup
    col = next(i for i, k in ColumnFilterPopup.FILTERABLE.items() if k == "timestamp_date")
    calls = []
    vals = {f"2024-05-{d:02d}": 1 for d in range(1, 21)}
    p = ColumnFilterPopup(col, vals, hour_provider=lambda d: (calls.append(d) or {"10": 1}))
    try:
        p._inp_search.setText("2024")
        app.processEvents()
        check("a search loads no day's hours", calls == [], len(calls))
        days = [c._item for c in p._checkboxes if str(c.property("filter_value")).startswith("2024-05-")]
        check("every matching day is in view", len(days) == 20 and all(shown(d) for d in days),
              sum(shown(d) for d in days))
        days[0].setExpanded(True)
        check("opening a day loads its hours (that day only)", calls == ["2024-05-01"], calls)
    finally:
        p.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
