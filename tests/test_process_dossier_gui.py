"""Process Dossier window: tree and details in one view (2.0 plan, Task 11).

Normal mode and Juggernaut: opening from a Sysmon 3 event selects its actor;
the tree moves and collapses by keyboard and names every node; a parent not
loaded reads "parent not in loaded logs"; a 30,000-event section shows 200
rows, "page 1 of 150" and the total; hostile command lines show literally; an
encoded command is shown decoded beside the original; "Show all in grid"
shows exactly the section's events; a time-zone change re-renders; a re-parse
marks the window out of date; the HTML export is offline and carries the
coverage lines.  Security 4688 only: P1, links inferred, every activity section
says what it needs, P2 without command lines.  Closing the window during a
Juggernaut build exits cleanly (subprocess).  Synthetic data only.

Run: QT_QPA_PLATFORM=offscreen python tests/test_process_dossier_gui.py
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402
import test_process_index as TP        # noqa: E402
import evtx_tool.gui.process_dossier as PD  # noqa: E402

CHECKS = []
RLO = "\u202e"
HOSTILE = f"cmd.exe /c <b>bold</b> {RLO}gpj.exe"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sysmon_set(n_images=30000):
    t, s1, act = TP.T, TP.s1, TP.act
    enc = base64.b64encode("Get-Date".encode("utf-16-le")).decode()
    evs = [s1(t(0), 10, 1000, "C:\\x\\child.exe", 9, 900, "C:\\x\\gone.exe"),
           s1(t(1), 11, 1100, "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", 10, 1000)]
    evs[0]["event_data"]["CommandLine"] = HOSTILE
    evs[1]["event_data"]["CommandLine"] = f"powershell.exe -NoP -EncodedCommand {enc}"
    evs.append(act(3, t(2), 10, 1000, DestinationIp="192.0.2.5", Initiated="true"))
    evs[1]["event_data"]["LogonId"] = "0x5555"
    evs.append(TP.ev(TP.SEC, 4624, t(0), TargetLogonId="0x5555", TargetUserName="user1", LogonType="3"))
    evs.append({"provider": "Microsoft-Windows-PowerShell", "event_id": 4104, "timestamp": TP.T(1, 30),
                "computer": "HOST-A.example", "channel": "Microsoft-Windows-PowerShell/Operational",
                "source_file": "C:\\case\\PS.evtx", "record_id": 900001, "event_record_id": 900001, "process_id": 1100,
                "event_data": {"MessageNumber": "1", "MessageTotal": "1", "ScriptBlockText": "Get-Date",
                               "ScriptBlockId": "{33333333-0000-0000-0000-000000000003}", "Path": ""}})
    evs += [act(7, TP.T(3, i // 1000, i % 1000), 10, 1000, ImageLoaded=f"d{i}.dll") for i in range(n_images)]
    for e in evs:
        e.setdefault("level", 4)
        e.setdefault("level_name", "Information")
    return evs


def run_sysmon(jm, tmp):
    import evtx_tool.gui.main_window as mw
    tag = "Juggernaut" if jm else "Normal"
    evs = sysmon_set(30000 if not jm else 3000)
    w = mw.MainWindow()
    m = T.Mode(mw, jm)
    m.load(w, evs)
    if jm:
        w._table.setModel(w._hw_model)
    w._case_dock.ask_analyst = lambda: ""
    T.pump(200)
    try:
        w._open_process_dossier_for(evs[2])                     # the Sysmon 3 event
        ok = T.wait_for(lambda: getattr(w, "_dossier_win", None) is not None and w._dossier_win.current() is not None,
                        120)
        check(f"{tag}: opening from a Sysmon 3 event selects its actor", ok
              and w._dossier_win.current().node.image == "C:\\x\\child.exe")
        if not ok:
            return
        win = w._dossier_win
        tab = win.current()
        names = tab.tree_names()
        check(f"{tag}: the missing parent reads 'parent not in loaded logs'",
              any(n.startswith("parent not in loaded logs") for n in names), names)
        check(f"{tag}: every node has an accessible name", tab.tree_accessible_names_ok())
        before = tab.selected_name()
        tab.key("Down")
        moved = tab.selected_name() != before
        tab.key("Left")
        tab.key("Right")
        check(f"{tag}: arrow keys move, Left / Right collapse and expand", moved and tab.tree_has_focus_item())
        ident = tab.identity_text()
        check(f"{tag}: hostile command line shown literally (markup and RLO kept as text)",
              HOSTILE in ident, ident[:200])
        if not jm:
            p = tab.page_info("images")
            check(f"{tag}: 30,000 image loads: 200 rows, page 1 of 150, the total",
                  p == (200, 1, 150, 30000), p)
        else:
            p = tab.page_info("images")
            check(f"{tag}: image loads paged from the shards with the true total", p == (200, 1, 15, 3000), p)
        shown = []
        win.show_events = lambda evs_, label="": shown.append(len(evs_))
        tab.show_section_in_grid("network")
        check(f"{tag}: Show all in grid: exactly the section's events", shown == [1], shown)
        before = tab.identity_text()
        w._on_ts_precision_changed(6)
        T.pump(50)
        after = win.current().identity_text()
        w._on_ts_precision_changed(0)
        check(f"{tag}: the real precision setting re-renders the open dossier (FH-08)",
              after != before and ".000000" in after, (before[-80:], after[-80:]))
        before = tab.identity_text()
        win.fmt_ts = lambda ts: "TZ:" + str(ts)
        win.refresh_times()
        check(f"{tag}: a time-zone change re-renders", "TZ:" in win.current().identity_text()
              and before != win.current().identity_text())
        # the PowerShell child: decoded command beside the original
        pw = next(n for n in tab.index.nodes.values() if n.image.endswith("powershell.exe"))
        win.open_ref(pw.ref)
        T.wait_for(lambda: win.current().node is pw, 10)
        ptxt = win.current().identity_text()
        check(f"{tag}: encoded command decoded beside the original", "Get-Date" in ptxt and "-EncodedCommand" in ptxt,
              ptxt[-200:])
        pst = win.current().extra_info("powershell")
        check(f"{tag}: PowerShell section: the process's script block, matched by PID (inferred)",
              pst.startswith("1 PowerShell event") and "1 script block" in pst, pst)
        sst = win.current().extra_info("session")
        check(f"{tag}: Same logon session: the 4624 of its Logon ID", "0x5555" in sst and "type 3" in sst, sst)
        shown.clear()
        win.current().show_section_in_grid("powershell")
        check(f"{tag}: Show all in grid on the PowerShell section shows its event (FH-16)", shown == [1], shown)
        shown.clear()
        win.current().show_section_in_grid("session")
        check(f"{tag}: ... and on the session section its logon event (FH-16)", shown == [1], shown)
        pout = os.path.join(tmp, f"dossier-ps-{tag}.json")
        win.export_current(pout, "json")
        pj = json.load(open(pout, encoding="utf-8"))
        check(f"{tag}: the export carries the PowerShell and session sections (FH-16)",
              pj["sections"].get("powershell", {}).get("count") == 1 and pj["sections"].get("session", {}).get("count")
              == 1, {k: v.get("count") for k, v in pj["sections"].items()})
        ua = win.unattributed_text()
        check(f"{tag}: the window states what the index could not attribute (FH-18)",
              "not attributed" in ua.lower(), ua)
        bad = TP.s1(TP.T(0), 99, 9999, "x.exe")
        bad["event_data"]["ProcessGuid"] = "{00000000-0000-0000-0000-000000000000}"
        ul = PD.unattributed_lines(PD.P.build([bad]))
        check(f"{tag}: ... with the count and the reason when some are not (FH-18)",
              ul and ul[0].startswith("1 event(s)") and "(" in ul[0], ul)
        asked_big = []
        win.confirm = lambda text: (asked_big.append(text), False)[1]
        shown.clear()
        old_lim = PD.GRID_ASK
        PD.GRID_ASK = 100
        try:
            tab.show_section_in_grid("images")
        finally:
            PD.GRID_ASK = old_lim
        check(f"{tag}: Show all of a large section asks first, and 'no' loads nothing (FH-07)",
              len(asked_big) == 1 and shown == [], (asked_big, shown))
        win.open_search("child.exe")
        grp = win._results.topLevelItem(0)
        win._on_result(grp, 0)
        check(f"{tag}: activating a program row opens its summary over all instances (FH-19)",
              "Instances: 1" in win.summary_text(), win.summary_text()[:200])
        got = win.open_logon("HOST-A.example", "0x5555")
        check(f"{tag}: Processes in this session (from Logon Sessions)",
              [n.image.rsplit(chr(92), 1)[-1] for n in got] == ["powershell.exe"], [n.image for n in got])
        out = os.path.join(tmp, f"dossier-{tag}.html")
        win.export_current(out, "html")
        body = open(out, encoding="utf-8").read()
        check(f"{tag}: HTML export offline, escaped, with coverage lines", "http:" not in body.lower()
              and "https:" not in body.lower()
              and "<b>bold</b>" not in body and "Data coverage" in body)
        w._clear_results()
        T.pump(100)
        check(f"{tag}: a re-parse marks the window out of date", win.out_of_date)
    finally:
        w.close()
        T.pump(100)


def run_security_only():
    import evtx_tool.gui.main_window as mw
    from evtx_tool.analysis.coverage_text import P1, P2
    t = TP.T
    evs = [TP.p4688(t(0), 0x100, 0x4, "C:\\W\\explorer.exe", cmd=""), TP.p4688(t(1), 0x200, 0x100, "C:\\W\\cmd.exe", cmd="")]
    w = mw.MainWindow()
    T.Mode(mw, False).load(w, evs)
    w._case_dock.ask_analyst = lambda: ""
    T.pump(100)
    try:
        w._open_process_dossier_for(evs[1])
        ok = T.wait_for(lambda: getattr(w, "_dossier_win", None) is not None and w._dossier_win.current() is not None,
                        60)
        if not ok:
            check("4688 only: the dossier opens", False)
            return
        win = w._dossier_win
        check("4688 only: banner says P1 and P2", P1 in win.banner.text() and P2 in win.banner.text(),
              win.banner.text()[:160])
        tab = win.current()
        check("4688 only: the parent link is marked inferred", any("inferred" in n for n in tab.tree_names()),
              tab.tree_names())
        lines = tab.section_notes()
        check("4688 only: every activity section says what it needs", all(
            lines.get(s, "").startswith("Needs ") for s in ("files", "registry", "network", "dns", "images",
                                                            "injection", "pipes")), lines)
        check("4688 only: the command line reads Unavailable", "Unavailable" in tab.identity_text())
    finally:
        w.close()
        T.pump(100)


def close_during_build(tmp):
    """Close the window while a Juggernaut index build runs: must exit with code 0."""
    script = textwrap.dedent(f"""
        import os, sys, time
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        sys.path.insert(0, {repr(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))})
        sys.path.insert(0, {repr(os.path.dirname(os.path.abspath(__file__)))})
        import multiprocessing as mp
        if __name__ == "__main__":
            mp.freeze_support()
            import test_around_pivot as T, test_process_dossier_gui as D
            import evtx_tool.gui.main_window as mw
            w = mw.MainWindow()
            evs = D.sysmon_set(20000)
            m = T.Mode(mw, True); m.load(w, evs); w._table.setModel(w._hw_model)
            w._case_dock.ask_analyst = lambda: ""
            w._jm_load_ok = "Process index"
            w._open_process_dossier_for(evs[2])
            T.pump(30)
            w.close()
            T.pump(500)
            print("closed")
    """)
    p = os.path.join(tmp, "close_during_build.py")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(script)
    r = subprocess.run([sys.executable, p], capture_output=True, text=True, timeout=300,
                       env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
    check("closing during a Juggernaut build exits cleanly", r.returncode == 0 and "closed" in r.stdout,
          (r.returncode, r.stderr[-300:]))


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="dossier_")
    try:
        for jm in (False, True):
            run_sysmon(jm, tmp)
        run_security_only()
        close_during_build(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
