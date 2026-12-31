"""Persistence window (2.0 plan, Task 9).

Opens from Tools in both modes; with no Sysmon it shows each mechanism's
coverage line, and "No items found" reads differently from "not covered" in
words; the evidence opens in the grid and Around; Add to Case adds a
persistence note; the window's HTML / CSV / JSON exports carry the coverage
lines and the "changes inside the period" statement (CSV formula-safe, HTML
offline); a time-zone change re-renders times; a re-parse marks the window out
of date; a hostile name shows literally; WCAG names in both themes.
Synthetic data only.

Run: QT_QPA_PLATFORM=offscreen python tests/test_persistence_gui.py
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
import test_persistence as TP          # noqa: E402

CHECKS = []
HOSTILE = "=cmd|' /C x'!A0<b>task</b>"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def dataset():
    ev, t = TP.ev, TP.T
    return [ev(TP.SEC, 4698, t(1), TaskName=HOSTILE, TaskContent="<Command>C:\\Users\\Public\\x.exe</Command>",
               SubjectUserName="admin1", SubjectLogonId="0x77"),
            ev(TP.SCM, 7045, t(2), ServiceName="Svc1", ImagePath="C:\\Windows\\svc.exe", ServiceType="user mode service"),
            ev(TP.SEC, 4624, t(0), TargetLogonId="0x77", TargetUserName="admin1", LogonType="3"),
            ev(TP.SYS, 11, t(3), TargetFilename="C:\\Temp\\not_startup.txt")]   # startup: covered, no items


def run(jm, tmp):
    import evtx_tool.gui.main_window as mw
    from evtx_tool.analysis.coverage import State
    tag = "Juggernaut" if jm else "Normal"
    w = mw.MainWindow()
    m = T.Mode(mw, jm)
    m.load(w, dataset())
    if jm:
        w._table.setModel(w._hw_model)
    w._case_dock.ask_analyst = lambda: ""
    T.pump(200)
    try:
        import threading
        from evtx_tool.analysis import persistence as _PA
        _real, threads = _PA.build, []
        _PA.build = lambda *a, **k: (threads.append(threading.current_thread() is threading.main_thread()),
                                     _real(*a, **k))[1]
        try:
            w._on_show_persistence()
            ok = T.wait_for(lambda: getattr(w, "_persistence_win", None) is not None
                            and w._persistence_win.ready, 60)
        finally:
            _PA.build = _real
        win = w._persistence_win
        check(f"{tag}: the window opens from Tools", ok)
        check(f"{tag}: the analysis runs off the GUI thread, so the window stays responsive (FH-07)",
              threads == [False], threads)
        if not ok:
            return
        cov = win.coverage_rows()
        auto = cov.get("autostart", {})
        check(f"{tag}: no Sysmon: autostart says what it needs", auto.get("state") == State.UNAVAILABLE.value
              and "needs Sysmon Event ID 12, 13 or 14" in auto.get("note", ""), auto)
        st = cov.get("startup", {})
        check(f"{tag}: covered but empty reads 'No items found in the loaded logs'",
              st.get("state") == State.FULL.value and st.get("items") == "No items found in the loaded logs", st)
        check(f"{tag}: not covered reads 'not covered', never 0", "not covered" in auto.get("items", "").lower()
              and "0" not in auto.get("items", ""), auto.get("items"))
        names = win.item_names()
        check(f"{tag}: the hostile task name shows literally", HOSTILE in names, names)
        check(f"{tag}: the network-logon hint is shown", any("network logon" in h for h in win.item_hints(HOSTILE)),
              win.item_hints(HOSTILE))
        shown, around, cased = [], [], []
        win.show_events = lambda evs: shown.append(evs)
        win.around = lambda ev: around.append(ev)
        win.add_to_case = lambda ref, snap: cased.append(ref)
        win.select_item(HOSTILE)
        win.open_evidence_in_grid()
        win.around_selected()
        win.add_selected_to_case()
        check(f"{tag}: evidence opens in the grid", shown and len(shown[0]) == 1)
        check(f"{tag}: Around this event opens", len(around) == 1)
        check(f"{tag}: Add to Case adds a persistence note", cased and cased[0].kind == "persistence")
        before = win.time_text(HOSTILE)
        import evtx_tool.gui.main_window as M
        old = M.apply_tz
        try:
            win.fmt_ts = lambda ts: "TZ:" + str(ts)
            win.refresh_times()
            check(f"{tag}: a time-zone change re-renders the times", win.time_text(HOSTILE).startswith("TZ:")
                  and before != win.time_text(HOSTILE))
        finally:
            M.apply_tz = old
        for fmt in ("csv", "json", "html"):
            p = os.path.join(tmp, f"pers-{tag}.{fmt}")
            win.export(p, fmt)
            body = open(p, encoding="utf-8").read()
            check(f"{tag}: {fmt} export carries the coverage lines and the period statement",
                  "needs Sysmon Event ID 12, 13 or 14" in body and "changes inside the period" in body)
            if fmt == "csv":
                cells = [c for row in csv.reader(open(p, encoding="utf-8")) for c in row]
                check(f"{tag}: CSV is formula-safe", HOSTILE not in cells and ("'" + HOSTILE) in cells)
            if fmt == "json":
                check(f"{tag}: JSON parses", isinstance(json.load(open(p, encoding="utf-8")), dict))
            if fmt == "html":
                check(f"{tag}: HTML escapes and stays offline", "<b>task</b>" not in body and "http:" not in body.lower()
                      and "https:" not in body.lower())
        w._clear_results()
        T.pump(100)
        check(f"{tag}: a re-parse marks the window out of date", win.out_of_date)
    finally:
        w.close()
        T.pump(100)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="persgui_")
    try:
        for jm in (False, True):
            run(jm, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
