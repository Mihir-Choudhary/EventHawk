"""2.0 views say what they hold (Codex half-B audit B-05, B-08, B-09, B-10).

* B-05: a section that could not be read says so (it showed 0 rows, "page 1
  of 1" and an enabled Next); the export carries the failure.
* B-08: dossier and network exports name the display zone and give each
  time in UTC.
* B-09: search results and the program summary follow a time-zone change.
* B-10: the persistence export holds the items the filters show, and says so.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_v2_views_honest_gui.py
"""
import json
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402
import test_process_index as TP        # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def events():
    t, s1, act = TP.T, TP.s1, TP.act
    evs = [s1(t(0), 10, 1000, "C:\\x\\a.exe"), s1(t(1), 11, 1100, "C:\\x\\b.exe", 10, 1000)]
    evs += [act(11, t(2, i), 10, 1000, TargetFilename=f"f{i}") for i in range(3)]
    evs += [act(3, t(3), 10, 1000, DestinationIp="192.0.2.5", DestinationPort="443", Protocol="tcp", Initiated="true"),
            act(22, t(2, 50), 10, 1000, QueryName="a.example", QueryResults="192.0.2.5;", QueryStatus="0")]
    for k in range(2):
        evs.append(TP.ev(TP.SYS, 13, t(4, k), TargetObject=f"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\v{k}",
                         EventType="SetValue", Details=f"C:\\x\\v{k}.exe", ProcessGuid=TP.G(10), User="u"))
    return evs


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.analysis import process_index as P, net_provenance as N, persistence as PE
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    from evtx_tool.gui import models
    tmp = tempfile.mkdtemp(prefix="honest_")
    evs = events()
    idx = P.build(evs)
    ref = P.ref_for_process(P.host_of(evs[0], idx), guid=TP.G(10))
    try:
        print("B-05: a section that could not be read")
        win = ProcessDossierWindow(idx, None, fmt_ts=lambda t: t or "")
        real_page = idx.section_page

        def failing(r, s, off, lim, direction=None):
            if s == "files":
                raise OSError("shard unreadable (test)")
            return real_page(r, s, off, lim, direction)
        idx.section_page = failing

        def ps_fail(node):
            raise OSError("PowerShell read failed (test)")
        win.ps_events = ps_fail
        try:
            win.open_ref(ref)
        except Exception as exc:                          # noqa: BLE001
            check("opening a process whose section cannot be read raises nothing", False, f"{exc}")
        tab = win.current()
        if tab is None:
            raise SystemExit("no tab: the rest of B-05 cannot run")
        try:
            tab._ensure("files")
            raised = None
        except Exception as exc:                          # noqa: BLE001
            raised = f"{type(exc).__name__}: {exc}"
        check("a page that cannot be read raises nothing out of the view", raised is None, raised)
        info = tab._sec_widgets["files"]["info"].text()
        check("the files section says it could not be read", "could not be read" in info.lower(), info)
        check("... with Next disabled", not tab._sec_widgets["files"]["btns"]["next"].isEnabled())
        tab._ensure("powershell")
        pinfo = tab._sec_widgets["powershell"]["info"].text()
        check("a PowerShell provider failure is a read failure, not 'no events'",
              "could not be read" in pinfo.lower() and "no events" not in pinfo.lower(), pinfo)
        p = os.path.join(tmp, "d.json")
        try:
            win.export_current(p, "json")
            blob = open(p, encoding="utf-8").read().lower()
        except Exception as exc:                          # noqa: BLE001
            blob = f"export raised {exc}"
        check("the export carries both failures", "shard unreadable (test)" in blob
              and "powershell read failed (test)" in blob)
        win.ps_events = lambda node: []                  # the read works now
        tab.refresh()
        check("a later successful read clears the PowerShell failure (export included)",
              "powershell" not in tab.page_errors(), tab.page_errors())
        idx.section_page = real_page
        win.close()

        print("B-08: exports name the zone and give UTC")
        old = dict(models._tz_state)
        models._tz_state.update({"mode": "specific", "specific": "Asia/Kolkata"})
        try:
            win = ProcessDossierWindow(idx, None, fmt_ts=lambda t: f"[{t}]")
            win.open_ref(ref)
            pj, ph = os.path.join(tmp, "z.json"), os.path.join(tmp, "z.html")
            win.export_current(pj, "json")
            win.export_current(ph, "html")
            dj = json.load(open(pj, encoding="utf-8"))
            html = open(ph, encoding="utf-8").read()
            first = dj["sections"]["files"]["first_rows"][0]
            check("dossier JSON names the zone", dj.get("time_zone") == "Asia/Kolkata", dj.get("time_zone"))
            check("dossier rows give the UTC time beside the shown one",
                  first[0].endswith("Z") and first[1].startswith("["), first[:2])
            check("dossier HTML names the zone and a UTC column", "Asia/Kolkata" in html and "Time (UTC)" in html)
            win.close()
            from evtx_tool.output.net_provenance_export import export as nexport
            res = N.build(idx, evs)
            outs = {}
            for f in ("csv", "json", "html"):
                pth = os.path.join(tmp, f"n.{f}")
                nexport(res, [], pth, f, lambda t: f"[{t}]", zone=models.display_zone_label())
                outs[f] = open(pth, encoding="utf-8").read()
            check("network CSV / JSON / HTML name the zone and a UTC column",
                  all("Asia/Kolkata" in o and "Time (UTC)" in o for o in outs.values()),
                  {k: ("Asia/Kolkata" in o, "Time (UTC)" in o) for k, o in outs.items()})
        finally:
            models._tz_state.clear()
            models._tz_state.update(old)

        print("B-09: search results and summary follow the time setting")
        win = ProcessDossierWindow(idx, None, fmt_ts=lambda t: f"A{t}")
        win.open_search("a.exe")
        win.show_summary("C:\\x\\a.exe")
        win.fmt_ts = lambda t: f"B{t}"
        win.refresh_times()
        top = win._results.topLevelItem(0)
        check("search First / Last re-rendered", top is not None and top.text(3).startswith("B"),
              top.text(3) if top else None)
        check("program summary re-rendered", "First start: B" in win.summary_text(), win.summary_text()[:120])
        win.close()

        print("B-10: persistence export follows the filters")
        from evtx_tool.gui.persistence_window import PersistenceWindow
        pr = PE.build(evs)
        pw = PersistenceWindow(pr, [], fmt_ts=lambda t: t or "")
        pw._search.setText("v1")
        T.pump(50)
        shown = list(pw._visible())
        pp = os.path.join(tmp, "p.json")
        pw.export(pp, "json")
        dj = json.load(open(pp, encoding="utf-8"))
        check("the filter shows 1 of 2 items", len(shown) == 1 and len(pr.items) == 2, (len(shown), len(pr.items)))
        check("the export holds the 1 shown item", len(dj["items"]) == 1, len(dj["items"]))
        check("... and says it is 1 of 2 because of the filters",
              any("1 of 2" in ln for ln in dj["coverage"]), dj["coverage"][-2:])
        pw.close()
    except SystemExit as exc:
        print("  stopped:", exc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
