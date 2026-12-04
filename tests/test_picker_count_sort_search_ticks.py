"""Filter value picker: Count sorts by number; ticks made while searching are kept.

Gemini audit 4 validation, VAL4-17 (reproduced by Claude): the Count column
held text, so sorting it gave 9, 85, 5, 2, 1000; and clearing the Search box
put back the ticks from before the search, wiping a value the analyst ticked
while searching.  Count is now a number, and clearing the search keeps the
analyst's own ticks made during it (the automatic ticks of the search are
still undone, Gemini 3-12).

Run: QT_QPA_PLATFORM=offscreen python tests/test_picker_count_sort_search_ticks.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", os.path.join(os.environ.get("TEMP", "."), "eh_picker_set"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui.picker_dialog import PickerDialog
    items = {"a": 9, "b": 85, "c": 5, "d": 2, "e": 1000, "admin_prod": 3, "admin_test": 4, "guest": 7}
    dlg = PickerDialog("Users", items)
    try:
        dlg._tree.sortByColumn(1, Qt.SortOrder.DescendingOrder)
        px = dlg._proxy
        order = [px.index(r, 1).data() for r in range(px.rowCount())]
        nums = [int(str(v).replace(",", "")) for v in order]
        check("Count sorts by number, largest first", nums == sorted(nums, reverse=True), order)
        # untick all; a search ticks what it shows; the analyst unticks
        # admin_test and ticks it again by hand; the search is cleared
        for r in range(dlg._model.rowCount()):
            dlg._model.item(r, 0).setCheckState(Qt.CheckState.Unchecked)
        dlg._search.setText("guest")
        dlg._search.setText("")
        before = dlg.selected_values()
        dlg._search.setText("adm")
        row = next(r for r in range(dlg._model.rowCount()) if dlg._model.item(r, 0).text() == "admin_test")
        dlg._model.item(row, 0).setCheckState(Qt.CheckState.Unchecked)
        dlg._model.item(row, 0).setCheckState(Qt.CheckState.Checked)          # ticked by hand
        dlg._search.setText("")
        check("a value ticked by hand while searching is still ticked after the search is cleared",
              "admin_test" in dlg.selected_values(), (sorted(before), sorted(dlg.selected_values())))
        # Gemini audit 5, GEM5-12: untick admin_test to keep admin_prod, clear the search
        for r in range(dlg._model.rowCount()):
            dlg._model.item(r, 0).setCheckState(Qt.CheckState.Unchecked)
        dlg._search.setText("adm")
        dlg._model.item(row, 0).setCheckState(Qt.CheckState.Unchecked)
        dlg._search.setText("")
        got = sorted(dlg.selected_values())
        check("unticking one match to keep the other keeps it after the search is cleared", got == ["admin_prod"], got)
        dlg._search.setText("guest")
        dlg._search.setText("")
        check("a search with no edit is still undone when cleared (3-12)", sorted(dlg.selected_values()) == got,
              sorted(dlg.selected_values()))
    finally:
        dlg.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
