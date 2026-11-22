"""Process Dossier summary box and grid lines (user request 2026-11-23).

* The program summary (Program, Instances, First start, ...) was one block of
  plain text capped at 150 px: it could not be enlarged and its values ran
  together.  It is a Field / Value table now (one value per line inside a
  cell); the process details too.
* Layout D11 (user 2026-11-23, designed with Codex; the process box was too
  small): the programs across the full width, the program summary on the left
  (resizable left to right), the process on the right: a header with the
  parent chain, key facts and command line, a menu of every page with its
  count, and the chosen page in the rest.  One process at a time with Back /
  Forward (no second tab bar); Programs / Summary / Focus show and hide.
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

    print("layout D11 (user 2026-11-23, with Codex): list across the top; summary left, process right")
    win.resize(1300, 820)
    app.processEvents()
    hs, sp = getattr(win, "_hsplit", None), getattr(win, "_vsplit", None)
    check("the list sits above, the summary and process below it",
          isinstance(sp, QSplitter) and sp.orientation() == Qt.Orientation.Vertical
          and sp.widget(0).isAncestorOf(win._results) and sp.widget(1) is hs)
    check("summary on the left, process on the right, in one horizontal splitter",
          isinstance(hs, QSplitter) and hs.orientation() == Qt.Orientation.Horizontal
          and hs.widget(0).isAncestorOf(win._summary) and hs.widget(1).isAncestorOf(win.tabs))
    check("the summary has no height cap", win._summary.maximumHeight() > 2000, str(win._summary.maximumHeight()))
    check("the summary starts about 330 px wide", 300 <= win._sum_panel.width() <= 360, str(win._sum_panel.width()))
    before = hs.sizes()[0]
    hs.moveSplitter(hs.handle(1).pos().x() + 150, 1)
    app.processEvents()
    check("dragging its edge widens the summary (user: resizable left to right)", hs.sizes()[0] > before + 100,
          f"{before} -> {hs.sizes()[0]}")
    hs.moveSplitter(before, 1)
    app.processEvents()
    win.open_all()
    app.processEvents()
    check("no process open: the process area says what to do, no blank area",
          win._results.isVisibleTo(win) and win._hint.isVisibleTo(win) and not win.tabs.isVisibleTo(win))
    r = win._results
    vis = [r.headerItem().text(c) for c in range(r.columnCount())
           if r.header().sectionViewportPosition(c) + 20 < r.viewport().width()]
    check("every list column is in view: Instances, First / Last seen, Hosts too", len(vis) == 6, str(vis))
    b = win._results.topLevelItem(0)
    b.setExpanded(True)
    app.processEvents()
    win._results.itemClicked.emit(b.child(0), 0)            # one click
    app.processEvents()
    check("one click on an instance shows its process", win.current() is not None and win.tabs.isVisibleTo(win))
    check("the list stays in view above it, a few rows high", win._results.isVisibleTo(win)
          and sp.sizes()[0] <= 260, str(sp.sizes()))
    check("its program summary sits beside the process", win._sum_panel.isVisibleTo(win)
          and win._sum_panel.x() < win._proc_panel.x() and "b.exe" in win._sum_panel.title.text(),
          win._sum_panel.title.text())
    check("no second tab bar: processes are not tabs", not win.tabs.tabBar().isVisibleTo(win))
    check("the process box names the process", "PID" in win._proc_panel.title.text(), win._proc_panel.title.text())
    t = win.current()
    check("a process opens on its tree page (user 2026-11-23)", t.current_page() == "tree", t.current_page())
    t.show_page("files")
    tbl = t._sec_widgets["files"]["table"]
    tbl.setVisible(True)                    # the synthetic process has no file events; measure the room it gets
    app.processEvents()
    rh = tbl.verticalHeader().defaultSectionSize()
    check("the activity page is large: room for 10+ rows of its real height at 1300 x 820 (Codex G-04)",
          tbl.viewport().height() // max(1, rh) >= 10 and tbl.width() >= 500,
          f"{tbl.width()}x{tbl.viewport().height()} px, rows {rh} px")
    t._set_info("files")

    print("process header and pages")
    check("the parent chain names the parent", "a.exe" in t.chain.text() and "b.exe" in t.chain.text(),
          t.chain.text()[:120])
    check("key facts: user, start, lifetime", all(k in t.facts.text() for k in ("User", "Start", "Lifetime")),
          t.facts.text()[:120])
    check("the command line is in the header", "b.exe /run" in t.command_text(), t.command_text())
    titles = t.page_titles()
    check("one menu of every page with its count", "Process tree" in titles[0] and "All process details" in titles[1]
          and any(x.startswith("Files") and "(" in x for x in titles) and len(titles) == 12, str(titles))
    t.show_page("details")
    app.processEvents()
    check("All process details fills the page", t.sections.currentWidget() is t.ident and t.ident.isVisibleTo(win))
    t.show_page("tree")
    app.processEvents()
    check("the process tree fills the page", t.tree.isVisibleTo(win) and t.tree.height() >= 250, str(t.tree.height()))
    t.show_page("files")
    t._chain_link("#0")
    app.processEvents()
    check("a name in the parent chain opens that process", win.current().node.image.endswith("a.exe"))
    win._btn_back.click()
    app.processEvents()

    print("a program row while a process is shown")
    a_item = next(win._results.topLevelItem(i) for i in range(win._results.topLevelItemCount())
                  if win._results.topLevelItem(i).text(0).endswith("a.exe"))
    win._results.itemClicked.emit(a_item, 0)
    app.processEvents()
    check("summary and process never describe two programs: it asks for an instance",
          "a.exe" in win._sum_panel.title.text() and not win.tabs.isVisibleTo(win)
          and "Choose one of" in win._hint.text(), win._hint.text()[:80])
    win._btn_back.click()
    app.processEvents()
    check("Back returns to the process shown before, with its summary",
          win.tabs.isVisibleTo(win) and "b.exe" in win._sum_panel.title.text(), win._sum_panel.title.text())

    print("hide, show again and focus")
    win._btn_show_sum.click()
    app.processEvents()
    check("Summary hides the summary and says how to get it back", not win._sum_panel.isVisibleTo(win)
          and win._hidden_note.isVisibleTo(win) and "Summary" in win._hidden_note.text())
    win._btn_restore.click()
    app.processEvents()
    check("Show again brings it back", win._sum_panel.isVisibleTo(win) and not win._hidden_note.isVisibleTo(win))
    win._sum_panel.btn_hide.click()
    app.processEvents()
    check("the summary's own Hide unchecks the toolbar button", not win._btn_show_sum.isChecked())
    win._btn_show_sum.click()
    win._btn_focus.click()
    app.processEvents()
    check("Focus gives the window to the process", not win._results.isVisibleTo(win)
          and not win._sum_panel.isVisibleTo(win) and win.tabs.isVisibleTo(win) and win._btn_focus.text() == "Restore")
    win._btn_focus.click()
    app.processEvents()
    check("Restore puts the list and the summary back", win._results.isVisibleTo(win)
          and win._sum_panel.isVisibleTo(win))

    print("Back / Forward over the processes viewed")
    first = win.current().node.ref
    win._results.itemClicked.emit(b.child(1), 0)
    app.processEvents()
    second = win.current().node.ref
    win._btn_back.click()
    app.processEvents()
    check("Back returns to the process viewed before", win.current().node.ref == first and first != second)
    win._btn_fwd.click()
    app.processEvents()
    check("Forward goes to the next one", win.current().node.ref == second)
    win._btn_close.click()
    app.processEvents()
    check("Close drops the process shown, the one before is shown", win.current().node.ref == first)

    print("process details: a Field / Value table")
    d = win.current().ident
    check("the process details are a table", isinstance(d, QTableWidget) and d.columnCount() == 2)
    check("details text unchanged for exports and tests", win.current().identity_text().startswith("Image:")
          or "Image: " in win.current().identity_text(), win.current().identity_text()[:60])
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
