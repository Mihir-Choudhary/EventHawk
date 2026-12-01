"""The IOC table's right-click menu acts on the row clicked, not the row selected before.

Gemini audit 4, GEM4-104 (b) (reproduced by Claude): the menu took
currentRow(): right-clicking another row (or empty space) copied, pivoted or
added to the case the value of the row selected earlier.  It takes the row
under the pointer now; empty space offers no row action.

Synthetic IOCs.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ioc_context_menu_row.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_iocmenu_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    from PySide6.QtCore import QPoint
    from PySide6.QtWidgets import QApplication, QMenu
    seen = {}

    class FakeMenu(QMenu):
        def exec(self, *a):                                       # never opens: picks "Copy as type:value"
            acts = {x.text(): x for x in self.actions()}
            seen["enabled"] = acts["Copy as type:value"].isEnabled()
            return acts["Copy as type:value"] if seen["enabled"] else None
    import PySide6.QtWidgets as _qw
    _qw.QMenu = FakeMenu                                          # the handler imports QMenu when it runs
    w = mw.MainWindow()
    try:
        w._iocs = {"ipv4": [{"value": "203.0.113.1", "count": 5, "score": 30},
                            {"value": "203.0.113.2", "count": 1, "score": 30}]}
        w._iocs_ran = True
        w._refresh_iocs_tab()
        w.show()
        T.pump(50)
        tbl = w._ioc_tabs.widget(0)
        tbl.setCurrentCell(0, 0)                                  # the first row selected
        r1 = tbl.visualItemRect(tbl.item(1, 0)).center()          # right-click the second
        QApplication.clipboard().setText("")
        w._ioc_table_context_menu(r1, tbl, "ipv4")
        clip = QApplication.clipboard().text()
        check("right-clicking row 2 copies row 2's value", "203.0.113.2" in clip, clip)
        below = QPoint(5, tbl.viewport().height() - 2)            # empty space under the rows
        seen.clear()
        w._ioc_table_context_menu(below, tbl, "ipv4")
        check("right-clicking empty space offers no row action", seen.get("enabled") is False, seen)
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
