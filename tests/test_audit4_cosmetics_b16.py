"""Claude audit 4, the last Lows (batch 16), each reproduced first.

- L5-19: a tactic shown as "Command And Control" (MITRE: "Command and
  Control"); a registry key from a 4663 listed under Paths too;
  \\REGISTRY\\MACHINE\\SAM not under Registry; Sysmon 12 / 14 not read.
- L6-09: the Case dock's Evidence column read "2022-0..." with no tooltip.
- L6-12: the Around tooltip's link line gave the names in lower case and the
  rename time with no offset, and "record N" did not say it is the header
  Record Number.
- L7-11: with nothing loaded a theme switch changed the ATT&CK tab's text to
  "was not run ... Tick ATT&CK Mapping" with the box ticked; Esc on the search
  box left 'Search "x"' in the status line.
- L3-11: Program summary counted instances with no start in the logs unmarked.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit4_cosmetics_b16.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_b16c_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []
BS = chr(92)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    from evtx_tool.analysis import process_index as P
    check("L5-19: 'command and control' is spelt as MITRE spells it",
          getattr(mw, "_tactic_title", lambda t: t.title())("command and control") == "Command and Control")
    sam = BS + "REGISTRY" + BS + "MACHINE" + BS + "SAM" + BS + "SAM" + BS + "Domains"
    key = BS + "REGISTRY" + BS + "MACHINE" + BS + "SOFTWARE" + BS + "Synth"
    sec = lambda rid, name, typ: {"event_id": 4663, "provider": "Microsoft-Windows-Security-Auditing",  # noqa: E731
                                  "channel": "Security", "computer": "H", "timestamp": "2024-01-01T00:00:00Z",
                                  "record_id": rid, "source_file": "s.evtx",
                                  "event_data": {"ObjectName": name, "ObjectType": typ, "SubjectUserName": "u"}}
    s12 = {"event_id": 12, "provider": "Microsoft-Windows-Sysmon", "channel": "Microsoft-Windows-Sysmon/Operational",
           "computer": "H", "timestamp": "2024-01-01T00:00:01Z", "record_id": 3, "source_file": "y.evtx",
           "event_data": {"EventType": "CreateKey", "TargetObject": "HKLM" + BS + "SOFTWARE" + BS + "SynthRun"}}
    r = extract_iocs([sec(1, sam, "Key"), sec(2, key, "Key"), s12])
    reg = {e["value"] for e in r.get("registry", [])}
    paths = {e["value"] for e in r.get("filepaths", [])}
    check("L5-19: registry keys from a 4663 are not listed under Paths", not (paths & {sam, key}), sorted(paths))
    check("L5-19: \\REGISTRY\\MACHINE\\SAM is under Registry", sam in reg, sorted(reg))
    check("L5-19: Sysmon 12 is read", any("SynthRun" in v for v in reg), sorted(reg))

    from evtx_tool.gui.case_dock import CaseDock
    from evtx_tool.case.model import Case
    from evtx_tool.core.evidence_ref import ref_for_event, snapshot
    ev = {"event_id": 4624, "timestamp": "2022-01-01T10:00:00.000000Z", "computer": "HOST-NAME-01",
          "channel": "Security", "record_id": 1, "event_record_id": 1, "source_file": "s.evtx", "event_data": {}}
    dock = CaseDock()
    dock.case = Case.new("Synthetic")
    dock.case.analyst = "a"
    n = dock.add(ref_for_event(ev), snapshot("event", ev), "x")
    it = dock._find_item(n.id)
    fm = dock._tree.fontMetrics()
    check("L6-09: the Evidence column shows the time, host and Event ID (the rest is in the tooltip)",
          dock._tree.columnWidth(0) >= fm.horizontalAdvance("2022-01-01T10:00:00.000000Z  HOST-NAME-01  Event 4624"),
          (dock._tree.columnWidth(0), it.text(0)))
    check("L6-09: the Evidence cell has its text as tooltip", it.toolTip(0) == it.text(0), it.toolTip(0))
    dock.close()

    nodes = {}

    class Idx:
        def __init__(self):
            self.nodes = nodes

        def section_count(self, ref, sec):
            return 0
    from types import SimpleNamespace as NS
    nodes["a"] = NS(placeholder=False, image="C:" + BS + "x" + BS + "synth.exe", start="2024-01-01T00:00:00Z",
                    cmdline="", parent_ref=None, user="", host="h", ref="a")
    nodes["b"] = NS(placeholder=False, image="C:" + BS + "x" + BS + "synth.exe", start=None,
                    cmdline="", parent_ref=None, user="", host="h", ref="b")
    a = P.aggregate(Idx(), "synth.exe")
    check("L3-11: instances with no start in the logs are counted apart",
          a.instances == 2 and getattr(a, "start_unknown", None) == 1, a)

    w = mw.MainWindow()
    try:
        from evtx_tool.gui import theme
        from PySide6.QtWidgets import QApplication
        w._chk_attack.setChecked(True)
        theme.apply_theme(QApplication.instance(), "dark")
        w._refresh_attack_tab()
        txt = w._lbl_attack_summary.text()
        check("L7-11: nothing loaded, after a theme switch: the start-up text, not 'was not run'",
              "not run" not in txt, txt)
        theme.apply_theme(QApplication.instance(), "light")
        T.Mode(mw, False).load(w, T.dataset())
        T.pump(300)
        anchor = next(e for e in w._events if e.get("computer") == "WS01")
        _names, _disp, lines = w._around_hosts(anchor, "host")
        link = [x for x in lines if " = " in x]
        check("L6-12: the link line gives the names as recorded",
              link and "OLD-NAME" in link[0] and "WS01" in link[0], link)
        w._quick_search.setText("synthetic-term")
        w._apply_quick_search()
        T.pump(400)
        w._quick_search.clear()
        w._apply_quick_search()
        T.pump(400)
        check("L7-11: clearing the search says so in the status line",
              "synthetic-term" not in w._lbl_status.text(), w._lbl_status.text())
    finally:
        w.close()
        T.pump(200)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
