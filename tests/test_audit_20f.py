"""2.0f audit fixes: Process Dossier list, summary and grid lines.

* F-1: a search or logon list with no process open left the empty process area
  taking most of the window (the list got ~190 px of ~680).
* F-2: "Open process dossier" on an event that matches no process opened a
  blank window; it lists every program and says why.
* F-3: a time-zone change collapsed the programs expanded in the full list.
* F-4: the summary first appeared ~75 px tall (2 of 9 rows).
* F-5: the grid delegate's per-cell cost (measured, bounded).
* Codex F-01: scrolling the summary jumped over the middle of a tall value.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit_20f.py
"""
import os
import sys
import tempfile
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("EVENTHAWK_SETTINGS_DIR", tempfile.mkdtemp(prefix="eh_20f_"))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_process_index as TP        # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def events(n_cmd=3):
    t, s1 = TP.T, TP.s1
    evs = [s1(t(0), 10, 1000, "C:\\x\\a.exe")]
    for k in range(n_cmd):
        e = s1(t(1, k), 100 + k, 2000 + k, "C:\\x\\b.exe", 10, 1000)
        e["event_data"]["CommandLine"] = f"b.exe /arg{k:03d}"
        evs.append(e)
    return evs


def main() -> int:
    from PySide6.QtWidgets import QApplication, QTreeWidget, QTreeWidgetItem
    app = QApplication.instance() or QApplication([])
    from evtx_tool.analysis import process_index as P
    from evtx_tool.gui import main_window as MW
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    MW.install_calm_tables(app)
    from evtx_tool.gui import theme
    theme.apply_theme(app, "light")   # tree grid lines come from the theme's stylesheet, as in the app
    idx = P.build(events())

    def mk(index=idx):
        w = ProcessDossierWindow(index, None, fmt_ts=lambda x: x or "")
        w.resize(1100, 800)
        w.show()
        app.processEvents()
        return w

    def part(w, x):
        sp = w._vsplit
        return next(sp.sizes()[i] for i in range(sp.count()) if sp.widget(i).isAncestorOf(x))

    def shelf_h(w):
        return w._vsplit.sizes()[0]

    print("F-1: a search or logon list with no process open has the room")
    for label, act in (("search", lambda w: w.open_search("b.exe")),
                       ("logon list", lambda w: w.open_logon("host-a.example", "0x0")),
                       ("search with no match", lambda w: w.open_search("zzz"))):
        w = mk()
        act(w)
        app.processEvents()
        check(f"{label}: no empty process area, the list has the room",
              not w.tabs.isVisibleTo(w) and w._results.isVisibleTo(w) and w._hint.isVisibleTo(w)
              and shelf_h(w) >= sum(w._vsplit.sizes()) // 2, f"{w._vsplit.sizes()} {w._hint.text()[:40]}")
        w.close()

    print("F-2: an event that matches no process")
    calls = []

    class FW:
        tabs = type("T", (), {"count": lambda s: 0})()
        def show(self): pass
        def raise_(self): pass
        def open_all(self): calls.append("all")
        def open_ref(self, r): calls.append("ref")
        def open_search(self, s): calls.append("search")
        def open_logon(self, *a): calls.append("logon")
        def show_notice(self, text): calls.append("notice:" + text)

    class FM:
        _v2_new_job = _v2_busy_done = lambda self: None
        def current_coverage(self, cb, busy=False): cb(None)
        def _with_process_index(self, cb, reopen): cb(idx)
        def _dossier_window(self, i, c): return FW()
        def _set_status(self, s): calls.append("status")
    MW.MainWindow._open_process_dossier_for(FM(), {"event_id": 4624, "provider": "x", "event_data": {}})
    check("every program is listed", "all" in calls, str(calls))
    check("the window says no process matches the event",
          any(c.startswith("notice:") and "no process" in c.lower() for c in calls), str(calls))
    w = mk()
    has = hasattr(w, "show_notice")
    check("the dossier window can show a notice", has)
    if has:
        w.show_notice("No process in the loaded logs matches this event.")
        check("the notice is visible", w._notice.isVisibleTo(w) and "matches" in w._notice.text())
        w.open_ref(next(n.ref for n in idx.nodes.values() if not n.placeholder))
        app.processEvents()
        check("opening a process clears the notice", not w._notice.isVisibleTo(w))
    w.close()

    print("F-3: a time-zone change keeps expanded programs expanded")
    w = mk()
    w.open_all()
    top = w._results.topLevelItem(0)
    key = top.text(0)
    top.setExpanded(True)
    app.processEvents()
    w.refresh_times()
    app.processEvents()
    again = next(w._results.topLevelItem(i) for i in range(w._results.topLevelItemCount())
                 if w._results.topLevelItem(i).text(0) == key)
    check("the program is still expanded, with its instances", again.isExpanded() and again.childCount() == 3,
          f"{again.isExpanded()} {again.childCount()}")
    w.close()

    print("F-4 (D11): with the process shown too, the summary keeps its own full height")
    w = mk()
    w.open_all()
    top = w._results.topLevelItem(0)
    top.setExpanded(True)
    w._on_result(top.child(0), 0)
    app.processEvents()
    s = w._summary
    need = s.horizontalHeader().height() + sum(s.rowHeight(r) for r in range(s.rowCount()))
    check("the summary has the whole height below the list, beside the process",
          w._sum_panel.height() >= w._proc_panel.height() - 2 and w._sum_panel.x() < w._proc_panel.x(),
          f"summary {w._sum_panel.height()} vs process {w._proc_panel.height()}")
    w.close()
    w = mk()                                    # the usual order: the program first, then one of its PIDs
    w.open_all()
    top = w._results.topLevelItem(0)
    w._on_result(top, 0)
    top.setExpanded(True)
    app.processEvents()
    w._on_result(top.child(0), 0)
    app.processEvents()
    s = w._summary
    check("program then PID: the summary keeps its full height", w._sum_panel.height() >= w._proc_panel.height() - 2,
          f"summary {w._sum_panel.height()} vs process {w._proc_panel.height()}")
    w.close()

    print("Codex F-01: every line of a tall value can be scrolled to")
    big = P.build(events(200))
    w = mk(big)
    w.open_all()
    w.show_summary("C:\\x\\b.exe")
    app.processEvents()
    s = w._summary
    rows = [s.item(r, 0).text() for r in range(s.rowCount())]
    r = rows.index("Command lines")
    sb = s.verticalScrollBar()
    vh = s.viewport().height()
    row_h = s.rowHeight(r)
    seen = set()
    for v in range(sb.minimum(), sb.maximum() + 1, max(1, sb.singleStep())):
        sb.setValue(v)
        app.processEvents()
        y = s.rowViewportPosition(r)
        lo, hi = max(0, -y), min(row_h, vh - y)
        seen.update(range(max(0, lo), max(0, hi)))
    missing = row_h - len(seen)
    check("no part of the Command lines row is out of reach", row_h > vh and missing == 0,
          f"row {row_h}px, viewport {vh}px, unreachable {missing}px")
    w.close()

    print("F-5: grid lines cost on a dense tree (bounded)")
    tr = QTreeWidget()
    tr.setColumnCount(8)
    tr.setHeaderLabels([f"c{i}" for i in range(8)])
    for k in range(3000):
        QTreeWidgetItem(tr, [f"value {k} {i}" for i in range(8)])
    tr.resize(1600, 1200)
    tr.show()
    app.processEvents()

    def cost(n=15):
        t0 = time.perf_counter()
        for _ in range(n):
            tr.viewport().grab()
        return (time.perf_counter() - t0) / n
    MW.set_grid_lines(app, True)
    cost(3)
    on = min(cost() for _ in range(3))
    from PySide6.QtWidgets import QStyledItemDelegate
    gd = tr.itemDelegate()
    tr.setItemDelegate(QStyledItemDelegate(tr))
    cost(3)
    stock = min(cost() for _ in range(3))
    tr.setItemDelegate(gd)
    check("lines add at most 35 % to a full repaint", on <= stock * 1.35,
          f"{on * 1000:.1f} ms vs stock {stock * 1000:.1f} ms")
    tr.close()

    bad = [n for n, ok in CHECKS if not ok]
    print(f"\n{len(CHECKS) - len(bad)}/{len(CHECKS)} passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
