"""The Bookmarks tab has a right-click menu that copies rows (as the docs say).

Claude audit 4, L6-06 (reproduced): the table had no context menu; the docs
say "Copy rows from the tab's menu".  It offers Copy rows, Copy all rows and
Show in the grid now.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_bookmarks_context_menu.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_bmctx_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QMenu
    import PySide6.QtWidgets as _qw

    class FakeMenu(QMenu):
        def exec(self, *a):
            return next(x for x in self.actions() if x.text().startswith("Copy 1 row"))
    _qw.QMenu = FakeMenu
    w = mw.MainWindow()
    try:
        w._case_dock.ask_analyst = lambda: "a"
        evs = [T.ev(r"C:\c\a.evtx", 7, "H", T.T0)]
        T.Mode(mw, False).load(w, evs)
        w._bookmark_event(evs[0])
        tbl = w._tbl_bookmarks
        check("the table offers a custom menu", tbl.contextMenuPolicy() == Qt.ContextMenuPolicy.CustomContextMenu)
        QApplication.clipboard().setText("")
        w._bookmarks_context_menu(tbl.visualItemRect(tbl.item(0, 0)).center())
        clip = QApplication.clipboard().text()
        check("Copy row puts the header and the row on the clipboard", clip.count("\n") == 1 and "7" in clip, clip)
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
