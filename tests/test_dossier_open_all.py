"""Process Dossier opened with nothing chosen lists every program (user report 2026-11-22).

Opened from the menu, with no event, search or logon session, the window showed
the coverage banner and an empty area: no process, no list, no hint.  Now it
lists every program in the loaded logs (instances under each, filled when
expanded); picking an instance opens its tree and details.  A dataset with no
process start says so instead of an empty list.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_dossier_open_all.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_process_index as TP        # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def events():
    t, s1 = TP.T, TP.s1
    return [s1(t(0), 10, 1000, "C:\\x\\a.exe"), s1(t(1), 11, 1100, "C:\\x\\b.exe", 10, 1000),
            s1(t(2), 12, 1200, "C:\\x\\b.exe", 10, 1000), s1(t(3), 13, 1300, "C:\\x\\b.exe", 10, 1000)]


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.analysis import process_index as P
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    from evtx_tool.gui import main_window as MW

    idx = P.build(events())
    win = ProcessDossierWindow(idx, None, fmt_ts=lambda t: t or "")
    win.resize(1000, 800)
    win.show()
    print("open_all: every program listed")
    has = hasattr(win, "open_all")
    check("the window can list every program", has)
    if has:
        win.open_all()
        r = win._results
        check("the list is shown", r.isVisibleTo(win))
        tops = [r.topLevelItem(i) for i in range(r.topLevelItemCount())]
        names = [it.text(0) for it in tops]
        check("one row per program, most instances first", names == ["C:\\x\\b.exe", "C:\\x\\a.exe"], str(names))
        check("instance counts", [it.text(1) for it in tops] == ["3", "1"], str([it.text(1) for it in tops]))
        check("no process open: no empty process area, the right side says what to do",
              not win.tabs.isVisibleTo(win) and win._hint.isVisibleTo(win) and "PID" in win._hint.text(),
              win._hint.text()[:60])
        b = tops[0]
        b.setExpanded(True)
        app.processEvents()
        refs = [b.child(i).data(0, Qt.ItemDataRole.UserRole) for i in range(b.childCount())]
        check("expanding a program lists its instances", len(refs) == 3 and all(x is not None for x in refs),
              str(b.childCount()))
        if refs and refs[0] is not None:
            win._on_result(b.child(0), 0)
            check("picking an instance opens its tree and details", win.tabs.count() == 1)
            check("the process shows below the list", win.tabs.isVisibleTo(win)
                  and win._results.isVisibleTo(win)
                  and win._results.mapTo(win, win._results.rect().topLeft()).y()
                  < win._proc_panel.mapTo(win, win._proc_panel.rect().topLeft()).y())
            win._btn_close.click()                      # the process box's Close
            app.processEvents()
            check("closing the last process leaves no empty process area", not win.tabs.isVisibleTo(win)
                  and win._hint.isVisibleTo(win))
    win.close()

    print("open_all on a dataset with no process start")
    win2 = ProcessDossierWindow(P.build([]), None, fmt_ts=lambda t: t or "")
    if hasattr(win2, "open_all"):
        win2.open_all()
        r2 = win2._results
        txt = r2.topLevelItem(0).text(0) if r2.topLevelItemCount() else ""
        check("says no process start is in the loaded logs", r2.topLevelItemCount() == 1
              and "no process start" in txt.lower(), txt)
    else:
        check("says no process start is in the loaded logs", False, "no open_all")
    win2.close()

    print("menu open (no event, search or logon) calls open_all")
    calls = []

    class FakeWin:
        def __init__(self):
            self.tabs = type("T", (), {"count": lambda s: 0})()

        def show(self):
            pass

        def raise_(self):
            pass

        def open_all(self):
            calls.append("all")

        def open_ref(self, ref):
            calls.append("ref")

        def open_search(self, s):
            calls.append("search")

        def open_logon(self, *a):
            calls.append("logon")

    class FakeMW:
        _v2_new_job = _v2_busy_done = lambda self: None

        def current_coverage(self, cb, busy=False):
            cb(None)

        def _with_process_index(self, cb, reopen):
            cb(idx)

        def _dossier_window(self, i, c):
            return fw

        def _set_status(self, s):
            pass
    fw = FakeWin()
    MW.MainWindow._open_process_dossier_for(FakeMW())
    check("menu open lists every program", calls == ["all"], str(calls))
    calls.clear()
    MW.MainWindow._open_process_dossier_for(FakeMW(), search="b.exe")
    check("a search still shows only the search", calls == ["search"], str(calls))

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
