"""Process Dossier summary box and grid lines (user request 2026-11-23).

* The program summary (Program, Instances, First start, ...) was one block of
  plain text capped at 150 px: it could not be enlarged and its values ran
  together.  It is a Field / Value table now (one value per line inside a
  cell), and the list, the summary and the process tabs share one vertical
  splitter, so each can be dragged larger.
* Grid lines are on by default, for every table and for every tree that shows
  column headers (trees have no grid of their own); View > Grid Lines still
  turns them all off.  A tree without headers (a plain navigation tree) is
  left alone.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_dossier_layout_grid.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_grid_set_"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_process_index as TP        # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def events():
    t, s1 = TP.T, TP.s1
    evs = [s1(t(0), 10, 1000, "C:\\x\\a.exe")]
    for k in range(3):
        e = s1(t(1 + k), 11 + k, 1100 + k, "C:\\x\\b.exe", 10, 1000)
        e["event_data"]["CommandLine"] = f"b.exe /run{k}"
        evs.append(e)
    return evs


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QImage
    from PySide6.QtWidgets import QApplication, QSplitter, QTableWidget, QTreeWidget, QTreeWidgetItem
    app = QApplication.instance() or QApplication([])
    from evtx_tool.analysis import process_index as P
    from evtx_tool.gui import main_window as MW
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    MW.install_calm_tables(app)
    from evtx_tool.gui import theme
    theme.apply_theme(app, "light")   # tree grid lines come from the theme's stylesheet, as in the app

    print("summary box: a Field / Value table")
    win = ProcessDossierWindow(P.build(events()), None, fmt_ts=lambda t: t or "")
    win.resize(1000, 800)
    win.show()
    win.show_summary("C:\\x\\b.exe")
    app.processEvents()
    s = win._summary
    check("the summary is a table", isinstance(s, QTableWidget), type(s).__name__)
    if isinstance(s, QTableWidget):
        fields = [s.item(r, 0).text() for r in range(s.rowCount())]
        check("one row per field", fields[:4] == ["Program", "Instances", "First start", "Last start"]
              and "Command lines" in fields and "Activity" in fields, str(fields))
        vals = {s.item(r, 0).text(): s.item(r, 1).text() for r in range(s.rowCount())}
        check("each command line on its own line", vals.get("Command lines", "").split("\n")
              == ["b.exe /run0", "b.exe /run1", "b.exe /run2"], repr(vals.get("Command lines")))
        check("instances", vals.get("Instances") == "3", vals.get("Instances"))
        check("tall values get tall rows", s.rowHeight(fields.index("Command lines")) > s.rowHeight(0),
              f"{s.rowHeight(fields.index('Command lines'))} vs {s.rowHeight(0)}")
    check("the summary text is unchanged for exports and tests", "Instances: 3" in win.summary_text(),
          win.summary_text()[:80])

    print("summary box can be enlarged")
    sp = getattr(win, "_vsplit", None)
    check("list, summary and process tabs share one vertical splitter",
          isinstance(sp, QSplitter) and sp.orientation() == Qt.Orientation.Vertical
          and sp.indexOf(win._results) >= 0 and sp.indexOf(win._summary) >= 0 and sp.indexOf(win.tabs) >= 0)
    check("the summary has no height cap", win._summary.maximumHeight() > 2000, str(win._summary.maximumHeight()))
    check("the list has no height cap", win._results.maximumHeight() > 2000, str(win._results.maximumHeight()))
    if isinstance(sp, QSplitter):
        i = sp.indexOf(win._summary)
        before = sp.sizes()[i]
        sp.moveSplitter(sp.handle(i + 1).pos().y() + 200 if i + 1 < sp.count() else 0, i + 1)
        app.processEvents()
        check("dragging the handle below the summary enlarges it", sp.sizes()[i] > before,
              f"{before} -> {sp.sizes()[i]}")
    win.open_all()
    app.processEvents()
    if isinstance(sp, QSplitter):
        check("no process open: the process area is hidden and the list has the room",
              not win.tabs.isVisible() and sp.sizes()[sp.indexOf(win._results)] > 300, str(sp.sizes()))
        b = win._results.topLevelItem(0)
        b.setExpanded(True)
        app.processEvents()
        win._on_result(b.child(0), 0)
        app.processEvents()
        check("a process opened: the process area takes most of the room",
              win.tabs.isVisible() and sp.sizes()[sp.indexOf(win.tabs)] > sp.sizes()[sp.indexOf(win._results)],
              str(sp.sizes()))
    win.close()

    print("grid lines on by default")
    t = QTableWidget(2, 2)
    t.show()
    app.processEvents()
    check("a table shows grid lines by default", t.showGrid())

    def tree(header=True):
        tr = QTreeWidget()
        tr.setColumnCount(2)
        tr.setHeaderLabels(["A", "B"])
        tr.setHeaderHidden(not header)
        for k in range(4):
            QTreeWidgetItem(tr, [f"row {k}", "value"])
        tr.resize(300, 200)
        tr.show()
        app.processEvents()
        return tr

    def shot(w):
        img = w.viewport().grab().toImage().convertToFormat(QImage.Format.Format_RGB32)
        return img
    tr = tree()
    on = shot(tr)
    MW.set_grid_lines(app, False)
    app.processEvents()
    off = shot(tr)
    check("a tree with column headers draws grid lines, and the switch turns them off", on != off)
    MW.set_grid_lines(app, True)
    app.processEvents()
    check("...and on again", shot(tr) == on)
    plain = tree(header=False)
    p_on = shot(plain)
    MW.set_grid_lines(app, False)
    app.processEvents()
    check("a tree without headers is left alone", shot(plain) == p_on)
    MW.set_grid_lines(app, True)
    t.close(); tr.close(); plain.close()

    print("main window: View > Grid Lines starts on")
    MW.set_grid_lines(app, False)      # so the checks below prove MainWindow turns it on
    w = MW.MainWindow()
    check("the menu item is checked", w._act_grid.isChecked())
    check("and the switch is on", MW._CalmTables.grid_on)
    w.close()

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
