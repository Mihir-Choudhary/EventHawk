"""The date tree leaves out an unticked row that is not a real date when some hours are unticked.

Gemini audit 5, GEM5-26 (reproduced by Claude): with a day only partly
ticked the popup filters at hour level, and a row whose date cannot be read
was skipped: unticked, its events stayed in view (the exclusion named only
hours) and it was ticked again on reopen.  Ticked hours are now included,
which leaves it out; ticked, it still passes (exclusion, as before).

Synthetic popup values.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_date_tree_unknown.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_a5dt_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def popup(untick_unknown):
    from PySide6.QtCore import Qt
    from evtx_tool.gui.main_window import ColumnFilterPopup
    date_col = next(i for i, k in ColumnFilterPopup.FILTERABLE.items() if k == "timestamp_date")
    p = ColumnFilterPopup(date_col, {"2024-05-14": 3, "2024-05-15": 6, "garbage-ti": 1},
                          hour_provider=lambda d: {"10": 2, "11": 1})
    day = next(c._item for c in p._checkboxes if c.property("filter_value") == "2024-05-14")
    day.setExpanded(True)
    day.child(0).setCheckState(0, Qt.CheckState.Unchecked)              # 2024-05-14 10 off
    unk = [c for c in p._checkboxes if c.property("filter_value") == "garbage-ti"]
    if untick_unknown and unk:
        unk[0].setChecked(False)
    got = []
    p.filterApplied.connect(lambda c, m, v: got.append((m, sorted(v))))
    p._apply()
    p.close()
    return bool(unk), got


def main() -> int:
    from PySide6.QtWidgets import QApplication
    QApplication.instance() or QApplication([])
    from evtx_tool.gui import models as M
    M._tz_state["mode"] = "utc"
    listed, got = popup(True)
    check("the unreadable date is listed in the tree (not vacuous)", listed)
    check("unticked with a partial day: an inclusion of the ticked hours, which leaves it out",
          len(got) == 1 and got[0][0] == "include" and "2024-05-14 10" not in got[0][1]
          and "2024-05-14 11" in got[0][1] and not any(v.startswith("garbage") for v in got[0][1]), str(got)[:200])
    listed, got = popup(False)
    check("ticked with a partial day: still an exclusion of the one hour (it passes)",
          got == [("exclude", ["2024-05-14 10"])], str(got)[:200])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
