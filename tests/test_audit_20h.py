"""2.0h audit fixes (Claude H-1..H-4, Codex H-01..H-08).

1. H-1: closing the Process Dossier while a Juggernaut page still loads does not abort EventHawk (subprocess).
2. H-2 / H-06: a column filter that hides the selected row clears the selection; the window no longer acts on it.
3. H-01: System Activity CSV exports ask "only the rows shown / all" and honour the answer.
4. H-02: a tree whose filters hide only child rows counts them, and its export asks.
5. H-03: Network Provenance keeps a changed join window for the session: after closing, case references to its
   rows still resolve and reopening shows the window chosen.
6. H-04: reopening a filter whose value lies past the popup's first 1,000 keeps it ticked.
7. H-05: a refill with the same number of rows re-applies the filters.
8. H-07: the 4688 note does not claim the audit setting was off (the log only shows the value is missing).
9. H-08: a session folder that cannot be deleted at close is reported, not dropped silently.
10. H-3: storing the process index of a large Normal-mode set is timed (printed; it must stay under 5 s).

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit_20h.py
"""
import os
import subprocess
import sys
import tempfile
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_20h_"))
os.environ.setdefault("EVENTHAWK_SESSION_DIR", tempfile.mkdtemp(prefix="eh_20h_s_"))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def h1_child() -> int:
    """Close the Dossier window while a slowed Juggernaut page load runs."""
    import test_around_pivot as T
    import test_net_provenance_gui as NG
    from PySide6.QtWidgets import QApplication, QMessageBox
    QApplication.instance() or QApplication([])
    QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
    import evtx_tool.gui.main_window as mw
    import evtx_tool.analysis.process_index as P
    w = mw.MainWindow()
    w._warn_blocking = lambda *a, **k: None
    m = T.Mode(mw, True)
    m.load(w, NG.dataset())
    w._table.setModel(w._hw_model)
    T.pump(200)
    w._on_show_process_dossier()
    T.wait_for(lambda: getattr(w, "_dossier_win", None) is not None, 60)
    win = w._dossier_win
    win.open_all()
    T.pump(100)
    ref = next(n.ref for n in win.index.nodes.values() if not n.placeholder)
    win.open_ref(ref)
    T.pump(100)
    real = P.ProcessIndex.section_page

    def slow(self, *a, **k):
        time.sleep(2)
        return real(self, *a, **k)
    P.ProcessIndex.section_page = slow
    tab = win.current()
    tab._pages.pop("files", None)
    tab.show_page("registry")
    tab.show_page("files")
    T.pump(200)
    running = [s for s, ld in tab._loaders.items() if ld.isRunning()]
    print("loader running:", running, flush=True)
    win.close()
    T.pump(3000)
    print("survived the close", flush=True)
    w.close()
    T.pump(500)
    return 0 if running else 3


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QMessageBox, QTableWidget, QTableWidgetItem, QWidget, QVBoxLayout
    app = QApplication.instance() or QApplication([])
    QMessageBox.information = staticmethod(lambda *a, **k: None)
    QMessageBox.question = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Yes)
    QMessageBox.critical = staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok)
    warned = []
    QMessageBox.warning = staticmethod(lambda *a, **k: (warned.append(a[2] if len(a) > 2 else ""),
                                                        QMessageBox.StandardButton.Ok)[1])
    from evtx_tool.gui import tool_filters as TF

    def pump(n=3):
        for _ in range(n):
            app.processEvents()

    def table(values, cols=1):
        box = QWidget()
        lay = QVBoxLayout(box)
        t = QTableWidget(len(values), cols)
        t.setHorizontalHeaderLabels([f"C{c}" for c in range(cols)])
        lay.addWidget(t)
        for r, v in enumerate(values):
            t.setItem(r, 0, QTableWidgetItem(str(v)))
        cf = TF.attach(t, "rows")
        return box, t, cf

    print("1 (H-1): closing the Dossier during a Juggernaut page load")
    env = dict(os.environ)
    p = subprocess.run([sys.executable, os.path.abspath(__file__), "--h1-child"], capture_output=True, text=True,
                       env=env, timeout=300)
    out = (p.stdout or "") + (p.stderr or "")
    check("the page load was running when the window closed", "loader running: ['" in out, out[-300:])
    check("EventHawk survives the close (exit 0)", p.returncode == 0 and "survived the close" in out,
          f"exit {p.returncode}")

    print("2 (H-2 / H-06): a filter that hides the selected row")
    box, t, cf = table(["a", "b", "c"])
    box.show()
    t.setCurrentCell(1, 0)
    t.selectRow(1)
    cf.set_filter(0, "include", ["a"])
    pump()
    check("table: the hidden row is no longer current",
          t.currentRow() < 0 or not t.isRowHidden(t.currentRow()),
          f"current {t.currentRow()} hidden {t.isRowHidden(t.currentRow()) if t.currentRow() >= 0 else '-'}")
    check("table: no hidden row stays selected",
          not any(t.isRowHidden(ix.row()) for ix in t.selectionModel().selectedRows()))
    box.close()
    import test_persistence as TPe
    from evtx_tool.analysis import persistence as PE
    from evtx_tool.gui.persistence_window import PersistenceWindow
    pev = [TPe.ev(TPe.SCM, 7045, TPe.T(1), ServiceName="Updater", ImagePath=r"C:\x\upd.exe",
                  ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem"),
           TPe.ev(TPe.TS, 140, TPe.T(20), TaskName=r"\Only Changed", UserName=r"HOST-A\u2")]
    pw = PersistenceWindow(PE.build(pev), [], fmt_ts=lambda x: x or "")
    pw.show()
    pump()
    pw.select_item("Updater")
    pump()
    got_around = []
    pw.around = lambda *a, **k: got_around.append(a)
    tcol = next(c for c in range(pw._items.columnCount()) if pw._items.horizontalHeaderItem(c).text() == "Type")
    pw._items._col_filters.set_filter(tcol, "include", ["Scheduled task"])
    pump()
    sel = pw._selected()
    check("Persistence: the hidden item is not the selected one", sel is None or sel.name != "Updater",
          sel.name if sel else None)
    check("Persistence: the hidden item's evidence is not shown", pw._ev.rowCount() == 0, str(pw._ev.rowCount()))
    vis = next(r for r in range(pw._items.rowCount()) if not pw._items.isRowHidden(r))
    pw._items.setCurrentCell(vis, 0)
    pw._items.selectRow(vis)
    pump()
    if pw._ev.rowCount():
        pw._ev.setCurrentCell(0, 0)
        pw._ev._col_filters.set_filter(0, "none", [])
        pump()
        pw.around_selected()
        check("Persistence: Around does nothing when the filter hides every evidence row", not got_around,
              f"{len(got_around)} call(s)")
    else:
        check("Persistence: the second item has evidence to filter", False)
    pw.close()

    print("3 (H-01): System Activity CSV exports and the column filters")
    import test_around_pivot as T
    import test_system_activity_gui as SG
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    w._warn_blocking = lambda *a, **k: None
    m = T.Mode(mw, False)
    import test_net_provenance_gui as NG
    m.load(w, SG.dataset() + NG.dataset())
    T.pump(200)
    w._system_activity_dlg = None
    w._on_show_system_activity()
    T.wait_for(lambda: getattr(w, "_system_activity_dlg", None) is not None, 60)
    dlg = w._system_activity_dlg
    import csv
    from PySide6.QtWidgets import QFileDialog
    out_csv = os.path.join(tempfile.mkdtemp(prefix="eh_20h_csv_"), "x.csv")
    QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (out_csv, ""))
    asked = []
    real_scope = TF.ColumnFilters.export_scope
    TF.ColumnFilters.export_scope = lambda self, parent=None: (asked.append(self.noun), True)[1] \
        if real_scope.__get__(self)._probe() else None
    TF.ColumnFilters.export_scope = real_scope

    def scope_shown(self, parent=None):
        asked.append(self.noun)
        return True if self.filters and self.hidden_count()[0] < self.hidden_count()[1] else None
    TF.ColumnFilters.export_scope = scope_shown
    for timeline, tbl in ((True, dlg._tbl), (False, dlg._tbl_pts)):
        cf = tbl._col_filters
        col = max(range(tbl.columnCount()), key=lambda c: len({tbl.item(r, c).text() for r in range(tbl.rowCount())
                                                               if tbl.item(r, c)}))
        cf.set_filter(col, "include", sorted(cf.counts(col))[:1])
        pump()
        shown = sum(1 for r in range(tbl.rowCount()) if not tbl.isRowHidden(r))
        asked.clear()
        dlg._export(timeline)
        with open(out_csv, encoding="utf-8-sig", newline="") as f:
            rows = list(csv.reader(f))[1:]
        name = "Timeline" if timeline else "Moments"
        check(f"{name}: the export asked about the filtered rows", bool(asked), str(asked))
        check(f"{name}: 'only the rows shown' writes {shown} of {tbl.rowCount()}",
              0 < shown < tbl.rowCount() and len(rows) == shown,
              f"{len(rows)} written")
        cf.clear()
    TF.ColumnFilters.export_scope = real_scope
    dlg.close()

    print("5 (H-03): Network Provenance keeps a changed join window")
    w._on_show_net_provenance()
    T.wait_for(lambda: getattr(w, "_net_win", None) is not None and w._net_win.isVisible(), 90)
    nw = w._net_win
    nw.set_window_s(600)
    pump()
    refs = {r.ref for r in nw.result.rows}
    nw.close()
    import test_tool_memory as TM
    TM.settle()
    res = w._store_load("net")
    check("after closing, the stored result has the window chosen (600 s)", res is not None and int(res.window_s) == 600,
          getattr(res, "window_s", None))
    ctx = w._case_context()
    check("after closing, the case context holds the 600 s result",
          "netprov" in ctx.extra and int(ctx.extra["netprov"].window_s) == 600)
    got = {r.ref for r in ctx.extra["netprov"].rows} if "netprov" in ctx.extra else set()
    check(f"after closing, the {len(refs)} row references taken at 600 s still resolve", refs and refs <= got,
          f"{len(refs & got)}/{len(refs)}")
    w._on_show_net_provenance()
    T.wait_for(lambda: getattr(w, "_net_win", None) is not None and w._net_win.isVisible(), 90)
    check("reopening shows 600 s", int(w._net_win._win.value()) == 600, w._net_win._win.value())

    print("4 (H-02): a tree whose filters hide only child rows")
    nw = w._net_win
    nw.set_mode("process")
    pump()
    tree = nw._tree
    cf = tree._col_filters
    heads = [tree.headerItem().text(c) for c in range(tree.columnCount())]
    dcol = next(c for c, h in enumerate(heads) if h.startswith("Domain"))
    leaves = []

    def walk(it):
        if it.childCount() == 0:
            leaves.append(it)
        for i in range(it.childCount()):
            walk(it.child(i))
    for i in range(tree.topLevelItemCount()):
        walk(tree.topLevelItem(i))
    parents = {}
    for lf in leaves:
        if lf.parent() is not None:
            parents.setdefault(id(lf.parent()), []).append(lf)
    grp = next((g for g in parents.values() if len({x.text(dcol) for x in g}) > 1), None)
    print(f"     {len(leaves)} child rows in {len(parents)} group(s)", flush=True)
    if grp is None:
        check("synthetic data has a group with two domains", False,
              str([[x.text(dcol) for x in g] for g in parents.values()]))
    else:
        drop = grp[0].text(dcol)
        cf.set_filter(dcol, "exclude", [drop])
        pump()
        n_drop = sum(1 for lf in leaves if lf.text(dcol) == drop)
        shown, total = cf.hidden_count()
        check("the count covers the hidden child rows", shown == total - n_drop,
              f"{shown} of {total}, {n_drop} hidden")
        asked.clear()

        def scope_ask(self, parent=None):
            asked.append(1)
            return "cancel"
        TF.ColumnFilters.export_scope = real_scope
        real_exec = QMessageBox.exec
        QMessageBox.exec = lambda self: (asked.append(1), 0)[1]
        try:
            r = cf.export_scope()
        finally:
            QMessageBox.exec = real_exec
        check("the export asks (only the rows shown / all)", r is not None and bool(asked), str(r))
        cf.clear()
    nw.close()
    TM.settle()

    print("9 (H-08): a session folder that cannot be deleted at close")
    from evtx_tool.gui.session_store import SessionStore
    st = SessionStore()
    st.save("x", 1, {"a": 1}, None)
    path = os.path.join(st.dir, os.listdir(st.dir)[0])
    fh = None
    try:
        import msvcrt  # noqa: F401
        fh = open(path, "rb")
    except Exception:                                              # noqa: BLE001
        fh = None
    if fh is not None:
        ok = st.close()
        check("close() says the folder could not be deleted", ok is False, repr(ok))
        fh.close()
        check("a later close() deletes it", st.close() is not False and not os.path.exists(st.dir))
    w_store = w._session_store
    w_store.close = lambda: False
    warned.clear()
    w.close()
    TM.settle()
    check("closing EventHawk reports a folder it could not delete", any("temporary" in str(x).lower()
                                                                        for x in warned), str(warned))

    print("6 (H-04): a filter value past the popup's first 1,000 values")
    vals = [f"v{k:04d}" for k in range(1001)] + ["v0000"]          # v0000 is the most frequent
    box, t, cf = table(vals)
    box.show()
    tail = sorted(set(vals) - {"v0000"})[-1]
    cf.set_filter(0, "include", [tail])
    pump()
    cf.open_popup(0)
    pop = cf._popup
    ticked = [c.property("filter_value") for c in pop._checkboxes if c.isChecked()]
    check("the reopened popup lists the chosen value, ticked", ticked == [tail], str(ticked[:3]))
    pop._apply()
    pump()
    shown = sum(1 for r in range(t.rowCount()) if not t.isRowHidden(r))
    check("OK without a change keeps the one row", shown == 1, str(shown))
    pop.close()
    box.close()

    print("7 (H-05): a refill with the same number of rows")
    box, t, cf = table(["r1", "r2"])
    box.show()
    cf.set_filter(0, "include", ["r1"])
    pump()
    t.setRowCount(2)
    t.setItem(0, 0, QTableWidgetItem("r3"))
    t.setItem(1, 0, QTableWidgetItem("r4"))
    pump(5)
    shown = sum(1 for r in range(t.rowCount()) if not t.isRowHidden(r))
    check("no row of the new contents matches; none is shown", shown == 0, str(shown))
    box.close()

    print("8 (H-07): the 4688 note")
    from evtx_tool.analysis import coverage_text as CT
    for name in ("P2", "P2_SOME"):
        txt = getattr(CT, name)
        check(f"{name} does not claim the setting was off", "was off" not in txt and "was not set" not in txt, txt)
        check(f"{name} names the setting and that it is off by default",
              "Include command line in process creation events" in txt and "default" in txt)

    print("10 (H-3): storing a large Normal-mode process index")
    import test_process_index as TP
    from evtx_tool.analysis import process_index as P
    from PySide6.QtCore import QTimer
    st = SessionStore()
    evs = []
    n = 150_000
    for k in range(n):
        evs.append(TP.s1(TP.T(k % 80000), 100000 + k, 4000 + (k % 5000), rf"C:\x\p{k % 300}.exe", None, None))
    idx = P.build(evs)
    t0 = time.monotonic()
    st.save("process_index", 1, idx, evs)
    sync = time.monotonic() - t0
    st.drop("process_index")
    gaps, last = [], [time.monotonic()]

    def tick():
        now = time.monotonic()
        gaps.append(now - last[0])
        last[0] = now
    tm = QTimer()
    tm.setInterval(20)
    tm.timeout.connect(tick)
    tm.start()
    t0 = time.monotonic()
    st.save_async("process_index", 1, idx, evs)
    returned = time.monotonic() - t0
    th = st._pending.get("process_index")
    while th is not None and th.is_alive():
        app.processEvents()
        time.sleep(0.005)
    tm.stop()
    worst = max(gaps) if gaps else 0.0
    print(f"     {n:,} events: written in {sync:.2f} s; in the background the call returned in {returned:.3f} s, "
          f"longest pause of the window {worst:.3f} s", flush=True)
    check("the store call returns at once (the write is in the background)", returned < 0.5, f"{returned:.3f} s")
    check("the window keeps running while it is written (no pause over 1 s)", worst < 1.0, f"{worst:.3f} s")
    back = st.load("process_index", 1, evs)
    check("the index written in the background reads back", back is not None and len(back.nodes) == len(idx.nodes))
    st.close()

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    if "--h1-child" in sys.argv:
        sys.exit(h1_child())
    sys.exit(main())
