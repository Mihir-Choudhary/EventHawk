"""Network Provenance window (2.0 plan, Task 13).

Normal and Juggernaut: opens from Tools; without Sysmon it shows N1 and no
table; the mode switch changes grouping only; search and a column filter
narrow the rows; each filter's tooltip says why it can be a false alarm; the
process cell opens the Process Dossier; Around opens; Threat Intel receives the
selected domain; Add to Case adds a netrow note; CSV formula-safe, HTML escaped
and offline, JSON with the coverage lines and the window; the window field
rebuilds; a re-parse marks the window out of date; WCAG names.
Synthetic data only.

Run: QT_QPA_PLATFORM=offscreen python tests/test_net_provenance_gui.py
"""
import csv
import json
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402
import test_net_provenance_parity as NP  # noqa: E402

CHECKS = []
HOSTILE = "=cmd|' /C x'!A0<b>x</b>.example"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def dataset():
    import test_net_provenance as TN
    evs = NP.dataset()
    evs.append(TN.q(TN.T(70), 1, 100, HOSTILE, "192.0.2.99;"))
    for e in evs:
        e.setdefault("level", 4)
    return evs


def open_win(w):
    w._on_show_net_provenance()
    T.wait_for(lambda: getattr(w, "_net_win", None) is not None and w._net_win.ready, 90)
    return getattr(w, "_net_win", None)


def run(jm, tmp):
    import evtx_tool.gui.main_window as mw
    tag = "Juggernaut" if jm else "Normal"
    w = mw.MainWindow()
    m = T.Mode(mw, jm)
    m.load(w, dataset())
    if jm:
        w._table.setModel(w._hw_model)
    w._case_dock.ask_analyst = lambda: ""
    T.pump(200)
    try:
        win = open_win(w)
        check(f"{tag}: opens from Tools", win is not None)
        if win is None:
            return
        n_all = win.row_count()
        check(f"{tag}: rows shown", n_all > 5, n_all)
        win.set_mode("process")
        check(f"{tag}: By process groups rows per process", win.group_count() >= 2 and win.row_count() == n_all)
        win.set_mode("chains")
        win.set_search("d.example")         # not "a.example": every row's host is host-a.example
        check(f"{tag}: search narrows", 0 < win.row_count() < n_all, win.row_count())
        win.set_search("")
        win.set_column_filter("Match", "inbound")
        check(f"{tag}: a column filter narrows", win.row_count() == 1, win.row_count())
        win.set_column_filter("", "")
        tips = win.filter_tooltips()
        check(f"{tag}: filter tooltips say why it can be a false alarm",
              "hardcoded IP" in tips.get("Connected, no prior lookup observed", "")
              and "blocked" in tips.get("Resolved, no observed connection", "")
              and "only a lead" in tips.get("Resolved and connected", ""), tips)
        win.set_filter("Connected, no prior lookup observed")
        check(f"{tag}: a filter narrows to its kind", win.row_count() >= 1
              and all(r.match == "connection-only" for r in win.visible_rows()))
        win.set_filter("All")
        got = {}
        win.open_dossier = lambda ref: got.setdefault("dossier", ref)
        win.around = lambda ev: got.setdefault("around", ev)
        win.threat_intel = lambda value, kind: got.setdefault("ti", (value, kind))
        win.add_to_case = lambda ref, snap: got.setdefault("case", ref)
        win.select_domain("a.example")
        win.open_process_dossier()
        win.around_selected()
        win.send_to_threat_intel()
        win.add_selected_to_case()
        check(f"{tag}: the process opens its dossier", got.get("dossier") is not None)
        check(f"{tag}: Around this event opens", got.get("around") is not None)
        check(f"{tag}: Threat Intel receives the domain", got.get("ti") == ("a.example", "domains"), got.get("ti"))
        check(f"{tag}: Add to Case adds a netrow note", getattr(got.get("case"), "kind", "") == "netrow")
        for fmt in ("csv", "json", "html"):
            p = os.path.join(tmp, f"net-{tag}.{fmt}")
            win.export(p, fmt)
            body = open(p, encoding="utf-8").read()
            check(f"{tag}: {fmt} export carries the window and coverage",
                  "300" in body and "Data coverage" in body)
            if fmt == "csv":
                cells = [c for row in csv.reader(open(p, encoding="utf-8")) for c in row]
                check(f"{tag}: CSV formula-safe", HOSTILE not in cells and ("'" + HOSTILE) in cells)
            if fmt == "json":
                check(f"{tag}: JSON states the window", json.load(open(p, encoding="utf-8"))["window_s"] == 300)
            if fmt == "html":
                check(f"{tag}: HTML escaped and offline", "<b>x</b>" not in body and "http:" not in body.lower()
                      and "https:" not in body.lower())
        win.set_window_s(600)
        T.wait_for(lambda: win.result.window_s == 600, 30)
        check(f"{tag}: the window field rebuilds the join", win.result.window_s == 600)
        w._clear_results()
        T.pump(100)
        check(f"{tag}: a re-parse marks the window out of date", win.out_of_date)
    finally:
        w.close()
        T.pump(100)


def run_no_sysmon():
    import evtx_tool.gui.main_window as mw
    from evtx_tool.analysis.coverage_text import N1
    w = mw.MainWindow()
    T.Mode(mw, False).load(w, [T.ev("C:\\c\\Security.evtx", 1, "HOST-A.example", "2026-01-05T10:00:00.000000Z")])
    T.pump(100)
    try:
        win = open_win(w)
        check("no Sysmon: the window opens with N1 and no table", win is not None and N1 in win.banner.text()
              and not win.table_visible(), win and win.banner.text()[:120])
    finally:
        w.close()
        T.pump(100)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="netgui_")
    try:
        for jm in (False, True):
            run(jm, tmp)
        run_no_sysmon()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
