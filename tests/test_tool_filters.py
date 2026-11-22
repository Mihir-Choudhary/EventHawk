"""Quick column filters in the tool windows (user 2026-11-23).

The main grid's header popup (values with counts, search, All / None, Sort, the date tree) on every tool
table: Process Dossier programs, Logon Sessions, Wi-Fi, Remote Assistance, Computer normalisation, System
Activity, Persistence (items and evidence), Network Provenance.  Rows are hidden, never removed; a line says
how many are shown and which columns filter; exports ask whether to save only the rows shown.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_tool_filters.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_tf_"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QTreeWidget
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui import main_window as MW
    from evtx_tool.gui import theme
    MW.install_calm_tables(app)
    theme.apply_theme(app, "light")

    def pump(n=4):
        for _ in range(n):
            app.processEvents()

    def col_of(view, title):
        if isinstance(view, QTreeWidget):
            ts = [view.headerItem().text(c) for c in range(view.columnCount())]
        else:
            ts = [view.horizontalHeaderItem(c).text() for c in range(view.columnCount())]
        return next(c for c, t in enumerate(ts) if t.split(" (")[0] == title)

    def visible(view):
        if isinstance(view, QTreeWidget):
            return [view.topLevelItem(i) for i in range(view.topLevelItemCount()) if not view.topLevelItem(i).isHidden()]
        return [r for r in range(view.rowCount()) if not view.isRowHidden(r)]

    def generic(label, view, title, date=False):
        cf = getattr(view, "_col_filters", None)
        check(f"{label}: the table has quick column filters", cf is not None)
        if cf is None:
            return None
        c = col_of(view, title)
        vals = cf.counts(c)
        check(f"{label}: '{title}' lists its values with counts", vals and all(n > 0 for n in vals.values()),
              str(list(vals.items())[:4]))
        cf.header.sectionClicked.emit(c)
        pump()
        p = cf._popup
        check(f"{label}: clicking the header opens the main grid's popup",
              p is not None and type(p).__name__ == "ColumnFilterPopup" and p.isVisible())
        if p is not None:
            check(f"{label}: '{title}' popup is {'the date tree' if date else 'a value list'}",
                  bool(p._is_date_tree) == date)
            p.close()
        n_all = len(visible(view))
        keep = sorted(vals, key=lambda k: vals[k])[0]
        cf.set_filter(c, "include", [keep])
        pump()
        shown = visible(view)
        check(f"{label}: a filter hides the other rows (kept {len(shown)} of {n_all})",
              0 < len(shown) <= n_all and all(keep in cf.values(r, c) for r in shown))
        check(f"{label}: a line says what is filtered", not cf.bar.isHidden() and "Showing" in cf.label.text()
              and title in cf.label.text(), cf.label.text())
        cf.clear()
        pump()
        check(f"{label}: Clear filters shows every row again", len(visible(view)) == n_all and cf.bar.isHidden())
        return cf

    print("Process Dossier: the programs list")
    import test_process_index as TP
    from evtx_tool.analysis import process_index as P
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    t, s1 = TP.T, TP.s1
    evs = [s1(t(0), 10, 1000, r"C:\x\a.exe")]
    for k in range(3):
        e = s1(t(1 + k), 11 + k, 1100 + k, r"C:\x\b.exe", 10, 1000)
        e["event_data"]["CommandLine"] = f"b.exe /run{k}"
        evs.append(e)
    idx = P.build(evs)
    w = ProcessDossierWindow(idx, None, fmt_ts=lambda x: x or "")
    w.resize(1300, 820)
    w.show()
    w.open_all()
    pump()
    r = w._results
    generic("Dossier programs", r, "Hosts")
    cf = getattr(r, "_col_filters", None)
    if cf is not None:
        cmd = col_of(r, "Command line")
        vals = cf.counts(cmd)
        check("Command line lists the real command lines, not 'N different command lines'",
              {"b.exe /run0", "b.exe /run1", "b.exe /run2"} <= set(vals)
              and not any("different command lines" in v for v in vals), str(list(vals)))
        cf.set_filter(cmd, "include", ["b.exe /run1"])
        pump()
        b = next(i for i in visible(r) if i.text(0).endswith("b.exe"))
        b.setExpanded(True)
        pump()
        kids = [b.child(i) for i in range(b.childCount()) if not b.child(i).isHidden()]
        check("filtering a command line keeps its program and only that instance",
              len(visible(r)) == 1 and len(kids) == 1 and kids[0].text(5) == "b.exe /run1",
              f"{[i.text(0) for i in visible(r)]} {[k.text(5) for k in kids]}")
        cf.clear()
        check("First seen filters by date (the date tree)", col_of(r, "First seen") in cf.date_columns)
    w.close()

    print("Logon Sessions")
    import test_logon_sessions_csv as LS
    lev = [LS.ev(0, 4624, 1, {"TargetLogonId": "0xa1", "LogonType": "2", "TargetUserName": "alice"}),
           LS.ev(100, 4624, 3, {"TargetLogonId": "0xb1", "LogonType": "3", "TargetUserName": "bob"}),
           LS.ev(200, 4624, 4, {"TargetLogonId": "0xc1", "LogonType": "10", "TargetUserName": "carol"})]
    d = MW._LogonSessionDialog(events=lev, on_filter_fn=lambda *a: None)
    d.show()
    pump()
    generic("Logon Sessions", d._tbl, "User")
    generic("Logon Sessions", d._tbl, "Start", date=True)
    lcf = getattr(d._tbl, "_col_filters", None)
    if lcf is not None:
        from PySide6.QtWidgets import QFileDialog, QMessageBox
        path = os.path.join(tempfile.mkdtemp(prefix="eh_tf_x_"), "l.csv")
        real = (QFileDialog.getSaveFileName, QMessageBox.information, type(lcf).export_scope)
        QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (path, ""))
        QMessageBox.information = staticmethod(lambda *a, **k: None)
        try:
            uc = col_of(d._tbl, "User")
            lcf.set_filter(uc, "include", ["alice"])
            type(lcf).export_scope = lambda self, parent=None: True
            d._on_export_csv()
            n_shown = sum(1 for _ in open(path, encoding="utf-8-sig")) - 1
            type(lcf).export_scope = lambda self, parent=None: False
            d._on_export_csv()
            n_all = sum(1 for _ in open(path, encoding="utf-8-sig")) - 1
            check("Logon export: 'only the rows shown' writes the filtered rows, 'all' every row",
                  n_shown == 1 and n_all == d._tbl.rowCount(), f"{n_shown} / {n_all}")
        finally:
            QFileDialog.getSaveFileName, QMessageBox.information = real[0], real[1]
            type(lcf).export_scope = real[2]
            lcf.clear()
    d.close()

    print("Wi-Fi")
    from test_wifi_boot_barrier import wlan
    wd = MW._WifiHistoryDialog([wlan("HOST-Z", 1, 0, 8001, "NetA"), wlan("HOST-Z", 2, 60, 8003, "NetA"),
                                wlan("HOST-Z", 3, 120, 8001, "NetB"), wlan("HOST-Z", 4, 180, 8003, "NetB")])
    wd.show()
    pump()
    generic("Wi-Fi", wd._tbl, "SSID")
    generic("Wi-Fi", wd._tbl, "Connected", date=True)
    wd.close()

    print("Remote Assistance")
    import test_ra_local_console_display as RA
    rd = MW._RemoteAssistanceDialog(events=[RA.ev(21, 0, "2", "LOCAL"), RA.ev(23, 600, "2", "LOCAL"),
                                            RA.ev(21, 1000, "3", "10.0.0.5"), RA.ev(23, 1600, "3", "10.0.0.5")],
                                    on_filter_fn=lambda *a, **k: None, parent=None)
    rd.show()
    pump()
    generic("Remote Assistance", rd._tbl, "Type")
    rd.close()

    print("System Activity")
    import test_wifi_boot_barrier as WB
    from evtx_tool.analysis import system_activity as sa
    from evtx_tool.gui.system_activity_dialog import SystemActivityDialog
    sevs = [WB.kernel_boot("HOST-S", 1, 0, start=0), WB.kernel_boot("HOST-S", 2, 3600, start=3600)]
    res = sa.build([e for e in sevs if sa.relevant(e)])
    sd = SystemActivityDialog(res, digits=0, events=sevs)
    sd.show()
    pump()
    generic("System Activity timeline", sd._tbl, "Activity")
    generic("System Activity moments", sd._tbl_pts, "What happened")
    sd.close()

    print("Persistence")
    import base64
    import test_persistence as TPe
    from evtx_tool.analysis import persistence as PE
    from evtx_tool.gui.persistence_window import PersistenceWindow
    pev = [TPe.ev(TPe.SCM, 7045, TPe.T(1), ServiceName="Updater", ImagePath="C:\\Users\\Public\\upd.exe",
                  ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem"),
           TPe.ev(TPe.SCM, 7040, TPe.T(2), param1="Updater", param2="auto start", param3="demand start",
                  param4="Updater"),
           TPe.ev(TPe.SCM, 7045, TPe.T(3), ServiceName="KDrv", ImagePath="\\SystemRoot\\System32\\drivers\\kd.sys",
                  ServiceType="kernel mode driver", StartType="system start", AccountName=""),
           TPe.ev(TPe.TS, 140, TPe.T(20), TaskName="\\Only Changed", UserName="HOST-A\\u2")]
    pw = PersistenceWindow(PE.build(pev), [], fmt_ts=lambda x: x or "")
    pw.show()
    pump()
    pcf = generic("Persistence items", pw._items, "Type")
    generic("Persistence items", pw._items, "Last changed", date=True)
    if pcf is not None:
        tc = col_of(pw._items, "Type")
        pcf.set_filter(tc, "include", ["Service"])
        pw._search.setText("u")                 # the window refills its table
        pump()
        rows = visible(pw._items)
        check("the filter stays applied after the window refills its table",
              rows and all(pw._items.item(x, tc).text() == "Service" for x in rows),
              [pw._items.item(x, tc).text() for x in rows])
        pw._search.setText("")
        pcf.clear()
    pw.close()

    print("Network Provenance")
    import test_net_provenance_parity as NP
    from evtx_tool.analysis import net_provenance as NPV
    from evtx_tool.gui.net_provenance_window import NetProvenanceWindow
    nevs = NP.dataset()
    nw = NetProvenanceWindow(NPV.build(P.build(nevs), nevs), fmt_ts=lambda x: x or "")
    nw.resize(1300, 820)
    nw.show()
    pump()
    generic("Network Provenance", nw._tree, "Domain")
    generic("Network Provenance", nw._tree, "Time", date=True)
    nw.close()

    print("sorting comes from the popup, as in the main grid")
    d = MW._LogonSessionDialog(events=lev, on_filter_fn=lambda *a: None)
    d.show()
    pump()
    cf = getattr(d._tbl, "_col_filters", None)
    if cf is not None:
        uc = col_of(d._tbl, "User")
        before = [d._tbl.item(x, uc).text() for x in range(d._tbl.rowCount())]
        cf.sort(uc, Qt.SortOrder.DescendingOrder)
        pump()
        after = [d._tbl.item(x, uc).text() for x in range(d._tbl.rowCount())]
        check("Sort Z-A orders the rows", after == sorted(before, reverse=True), str(after))
    d.close()

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
