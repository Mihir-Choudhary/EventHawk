"""2.0g audit fixes (Claude G-1..G-5, Codex G-01..G-04) and the user's follow-ups.

1. A program spelled in different cases (System32 / system32) is one program: clicking its own row keeps the
   process, and "choose an instance" counts every spelling (Claude G-1, Codex G-03).
2. Opened for an event (open_ref only), the programs list is filled too, the opened instance selected
   (Claude G-2).
3. No export while "choose an instance" is shown: the hidden process is not written (G-4 / G-01).
4. Alt+Right obeys the disabled Forward button (G-3 / G-02).
5. At 1300 x 820 the activity table has room for at least 10 rows of its real row height (G-04: 7 on the
   windows11 style).  Run with QT_QPA_PLATFORM=windows to check the real style.
6. "Full command" leaves no dialog behind (G-5).
7. A process opens on its Process tree page (user 2026-11-23), not Files.
8. The 4688 command-line note says plainly why the value is Unavailable (user 2026-11-23).
12. Network Provenance: the per-host observed times are a table, one host per row (user 2026-11-23).

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit_20g.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_20g_"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_process_index as TP        # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QDialog, QTableWidget
    app = QApplication.instance() or QApplication([])
    from evtx_tool.analysis import process_index as P
    from evtx_tool.gui import main_window as MW
    from evtx_tool.gui import theme
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    MW.install_calm_tables(app)
    theme.apply_theme(app, "light")

    def pump(n=3):
        for _ in range(n):
            app.processEvents()

    t, s1 = TP.T, TP.s1
    evs = [s1(t(0), 10, 1000, r"C:\x\a.exe"),
           s1(t(1), 11, 1100, r"C:\Windows\System32\cmd.exe", 10, 1000),
           s1(t(2), 12, 1101, r"C:\Windows\system32\cmd.exe", 10, 1000),
           s1(t(3), 13, 1102, r"C:\WINDOWS\system32\CMD.EXE", 10, 1000)]
    for k in range(3):
        e = s1(t(5 + k), 20 + k, 1200 + k, r"C:\x\b.exe", 10, 1000)
        e["event_data"]["CommandLine"] = f"b.exe /run{k}"
        evs.append(e)
    idx = P.build(evs)

    def mk():
        w = ProcessDossierWindow(idx, None, fmt_ts=lambda x: x or "")
        w.resize(1300, 820)
        w.show()
        pump()
        return w

    def row(w, part):
        r = w._results
        return next(r.topLevelItem(i) for i in range(r.topLevelItemCount()) if part in r.topLevelItem(i).text(0).lower())

    print("1: one program in several spellings")
    w = mk()
    w.open_all()
    pump()
    cmd = row(w, "cmd.exe")
    cmd.setExpanded(True)
    pump()
    w._on_result(cmd.child(2), 0)           # the instance spelled in capitals
    pump()
    w._on_result(cmd, 0)                    # its own program row
    pump()
    check("its own program row keeps the process shown", w.tabs.isVisibleTo(w) and w._pending_program is None,
          w._hint.text()[:60])
    w._on_result(row(w, "a.exe").child(0) if row(w, "a.exe").childCount() else row(w, "a.exe"), 0)
    pump()
    a_row = row(w, "a.exe")
    a_row.setExpanded(True)
    pump()
    w._on_result(a_row.child(0), 0)
    pump()
    w._on_result(row(w, "cmd.exe"), 0)
    pump()
    check("'choose an instance' counts every spelling (3, as the list and summary)",
          "3 instances" in w._hint.text() and row(w, "cmd.exe").text(1) == "3", w._hint.text()[:70])
    w.close()

    print("2: opened for an event, the programs list is there too")
    w = mk()
    b_ref = next(n.ref for n in idx.nodes.values() if n.image and n.image.endswith("b.exe"))
    w.open_ref(b_ref)
    pump()
    sel = w._results.currentItem()
    check("the programs list is shown", w._results.isVisibleTo(w) and w._results.topLevelItemCount() >= 3,
          str(w._results.topLevelItemCount()))
    check("the opened instance is selected in it", sel is not None and sel.data(0, Qt.ItemDataRole.UserRole) == b_ref,
          sel.text(0) if sel else None)
    w.close()

    print("3 and 4: 'choose an instance' state")
    w = mk()
    w.open_all()
    pump()
    b = row(w, "b.exe")
    b.setExpanded(True)
    pump()
    w._on_result(b.child(0), 0)
    w._on_result(b.child(1), 0)
    w._step(-1)                              # back to child 0: Forward exists
    pump()
    w._on_result(row(w, "a.exe"), 0)        # another program: choose an instance
    pump()
    exp = [x for x in w.findChildren(type(w._btn_back)) if x.text().startswith("Export")]
    check("Export is disabled while no process is shown", exp and not any(x.isEnabled() for x in exp),
          [x.isEnabled() for x in exp])
    calls = []
    w.export_current = lambda *a, **k: calls.append(a)
    from PySide6.QtWidgets import QFileDialog
    real_dlg = QFileDialog.getSaveFileName
    QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (calls.append("asked") or os.path.join(
        tempfile.gettempdir(), "eh_20g_never.json"), ""))
    try:
        w._on_export("json")
    finally:
        QFileDialog.getSaveFileName = real_dlg
    check("... and an export request writes nothing", not calls)
    before = w.current().node.ref
    w._step(1)                               # what Alt+Right does
    pump()
    check("Alt+Right does nothing while Forward is disabled", w.current().node.ref == before
          and "a.exe" in w._sum_panel.title.text() and w._pending_program is not None)
    w._step(-1)
    pump()
    check("Back still returns to the process shown before", w.current().node.ref == before and w.tabs.isVisibleTo(w))
    w.close()

    print("5: activity rows at 1300 x 820")
    w = mk()
    w.open_ref(b_ref)
    pump()
    d = w.current()
    tbl = d._sec_widgets["files"]["table"]
    d.show_page("files")
    tbl.setVisible(True)
    tbl.setRowCount(40)
    pump()
    rh = tbl.rowHeight(0) or tbl.verticalHeader().defaultSectionSize()
    rows = tbl.viewport().height() // max(1, rh)
    check(f"at least 10 rows of the real row height ({app.style().name()} style)", rows >= 10,
          f"viewport {tbl.viewport().height()} px, row {rh} px: {rows} rows")
    tbl.setRowCount(0)

    print("6: Full command leaves nothing behind")
    for _ in range(4):
        d._full_command()
        pump()
        d._cmd_dialog.accept()
        pump(5)
    from PySide6.QtCore import QCoreApplication, QEvent
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    pump()
    check("no dialogs left after closing them", len(d.findChildren(QDialog)) == 0, str(len(d.findChildren(QDialog))))
    w.close()

    print("7: a process opens on its Process tree page")
    w = mk()
    w.open_ref(b_ref)
    pump()
    check("the first page shown is the process tree", w.current().current_page() == "tree", w.current().current_page())
    w.close()

    print("8: the command-line note says why")
    from evtx_tool.analysis import coverage_text as CT
    for name in ("P2", "P2_SOME"):
        txt = getattr(CT, name)
        check(f"{name} says the command line was not recorded and what that does not mean",
              "not empty" not in txt and "not recorded" in txt.lower() or "never recorded" in txt.lower()
              and "does not mean" in txt, txt)

    print("12: Network Provenance, observed times per host")
    import test_net_provenance_parity as NP
    from evtx_tool.analysis import net_provenance as NPV
    from evtx_tool.gui.net_provenance_window import NetProvenanceWindow
    nevs = NP.dataset()
    res = NPV.build(P.build(nevs), nevs)
    nw = NetProvenanceWindow(res, fmt_ts=lambda x: x or "") if "fmt_ts" in NetProvenanceWindow.__init__.__code__.co_varnames \
        else NetProvenanceWindow(res)
    nw.resize(1300, 820)
    nw.show()
    pump()
    spans = getattr(nw, "_spans_table", None)
    hosts = sorted(res.spans)
    check("a table with one row per host", isinstance(spans, QTableWidget) and spans.rowCount() == len(hosts),
          f"{type(spans).__name__} rows {spans.rowCount() if isinstance(spans, QTableWidget) else '-'} hosts {len(hosts)}")
    if isinstance(spans, QTableWidget):
        heads = [spans.horizontalHeaderItem(c).text() for c in range(spans.columnCount())]
        check("columns: host, connections, lookups, both", heads[0] == "Host" and any("onnection" in h for h in heads)
              and any("ookup" in h for h in heads) and any("oth" in h for h in heads), str(heads))
        check("hosts are listed", [spans.item(r, 0).text() for r in range(spans.rowCount())] == hosts)
    nw.close()

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
