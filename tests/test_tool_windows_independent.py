"""Every tool opens as a window of its own.

On 2.0.0 the tools were windows owned by the main window: none had a taskbar
button, all stayed on top of the main window, and minimising it hid them all.
Remote Assistance and Computer Normalisation also had no minimise button, and
each tool opened exactly over the last one.

Expected: no owner (so Windows gives each a taskbar button), minimise /
maximise / close on all, cascaded, still open when the main window is
minimised, closed with it; choosing a filter brings the main window forward.

Run: python tests/test_tool_windows_independent.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
import _tool_windows as TW                                          # noqa: E402
from test_around_pivot import check, CHECKS                         # noqa: E402

from PySide6.QtCore import Qt                                       # noqa: E402
from PySide6.QtWidgets import QApplication                          # noqa: E402
from shiboken6 import isValid                                       # noqa: E402

BUTTONS = {"minimise": Qt.WindowType.WindowMinimizeButtonHint, "maximise": Qt.WindowType.WindowMaximizeButtonHint,
           "close": Qt.WindowType.WindowCloseButtonHint}


def main() -> int:
    import evtx_tool.gui.main_window as mw
    w = TW.load(mw)
    wins = {}
    for key in TW.TOOLS:
        win = wins[key] = TW.open_tool(w, key)
        check(f"{key}: a window with no owner", win.windowHandle().transientParent() is None)
        f = win.windowFlags()
        missing = [n for n, b in BUTTONS.items() if not f & b]
        check(f"{key}: minimise, maximise and close buttons", win.isWindow() and not missing, str(missing))
        check(f"{key}: not modal", not win.isModal())
    check("all eight are open together", all(isValid(x) and x.isVisible() for x in wins.values()))
    at = [(x.pos().x(), x.pos().y()) for x in wins.values()]
    check("none covers another exactly", len(set(at)) == len(at), str(at))
    area = QApplication.primaryScreen().availableGeometry()
    check("every title bar is on the screen", all(area.contains(x.pos()) for x in wins.values()), f"{area} {at}")

    x = wins["wifi"]
    x.showMinimized()
    T.pump(50)
    check("one minimises alone", x.isMinimized() and not w.isMinimized() and not wins["logon"].isMinimized())
    x.showNormal()
    T.pump(50)
    check("...and comes back with no owner", x.windowHandle().transientParent() is None and x.isVisible())
    w.showMinimized()
    T.pump(50)
    check("minimising the main window leaves them", all(v.isVisible() and not v.isMinimized() for v in wins.values()))

    for k in ("logon", "dossier", "wifi"):
        wins[k].showMinimized()
        T.pump(30)
        x = TW.open_tool(w, k)
        wins[k] = x
        check(f"{k}: choosing a minimised tool again brings it back", x.isVisible() and not x.isMinimized())

    # A filter chosen in a tool shows its result, also from a minimised main window.
    w.showMinimized()
    T.pump(30)
    d = wins["logon"]
    d.activateWindow()
    d._tbl.selectRow(0)
    d._on_filter_clicked()
    T.pump(80)
    check("logon filter: the main window is restored and in front",
          not w.isMinimized() and QApplication.activeWindow() is w, type(QApplication.activeWindow()).__name__)
    wins["system"].activateWindow()
    T.pump(30)
    d._on_clear_filter()
    T.pump(50)
    check("clearing a filter does not bring it forward", QApplication.activeWindow() is not w)
    for name, act in (("remote filter", lambda: w._ra_dlg._filter_to_row(w._ra_dlg._tbl.model().index(0, 0))),
                      ("computer filter", lambda: w._apply_computer_norm_filter([TW.HOST])),
                      ("open in grid", lambda: w.show_events_in_grid(TW.events()[:2], "x")),
                      ("around", lambda: wins["system"].go_around(TW.events()[0], mw.timedelta(minutes=5), None))):
        wins["system"].activateWindow()
        T.pump(30)
        act()
        T.pump(80)
        check(f"{name}: the main window comes forward", QApplication.activeWindow() is w,
              type(QApplication.activeWindow()).__name__)

    wins["net"].close()
    T.pump(80)
    check("closing one leaves the rest", not isValid(wins["net"]) and isValid(wins["wifi"]) and wins["wifi"].isVisible())
    check("...and lets go of the closed one (its data stayed in memory)", all(isValid(x) for x in w._tool_windows)
          and len(w._tool_windows) == sum(isValid(x) for x in wins.values()), str(len(w._tool_windows)))
    again = TW.open_tool(w, "net")
    check("a reopened tool has no owner either", again.windowHandle().transientParent() is None)
    w.close()
    T.pump(300)
    left = [k for k, v in wins.items() if isValid(v) and v.isVisible()] + (["net"] if isValid(again) and again.isVisible() else [])
    check("closing EventHawk closes them all", not w.isVisible() and not left, str(left))

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    os._exit(rc)                     # Qt teardown after the checks is not what is tested
