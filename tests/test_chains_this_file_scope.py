"""Separate view, "This File": the Chains tab shows the chains involving that file.

Gemini audit 4, GEM4-108 (the scope part; reproduced by Claude): with "This
File" scope the ATT&CK and IOC tabs showed the file's own data while Chains
stayed collection-wide.  Chains now show those with an event from the file
in front, and the summary says so; a chain whose events name no file cannot
be placed and stays listed.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_chains_this_file_scope.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_chscope_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(sf, rid):
    return {"event_id": 4624, "record_id": rid, "event_record_id": rid, "source_file": sf, "computer": "H",
            "timestamp": f"2026-01-01T00:00:{rid:02d}.000000Z", "channel": "Security",
            "provider": "Microsoft-Windows-Security-Auditing", "level_name": "Information", "event_data": {}}


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    A, B = r"C:\c\FileA.evtx", r"C:\c\FileB.evtx"
    evs = [ev(A, 1), ev(B, 2)]
    w = mw.MainWindow()
    try:
        w._radio_separate.setChecked(True)
        w._view_mode = "separate"
        w._on_parse_finished(evs, {}, False, False, None)
        T.pump(300)
        w._view_mode, w._analysis_scope = "separate", "file"
        ka = next(k for k in w._per_file_data if k.endswith("FileA.evtx"))
        w._create_file_tab(ka)
        T.pump(50)
        w._chains = [{"rule_name": "in A", "severity": "high", "events": [dict(evs[0])]},
                     {"rule_name": "in B", "severity": "high", "events": [dict(evs[1])]},
                     {"rule_name": "no file", "severity": "low", "events": [{"event_id": 1}]}]
        w._chains_ran = True
        w._events_tab_widget.setCurrentWidget(w._file_tabs[ka].table)
        T.pump(50)
        w._refresh_chains_tab()
        names = [w._tree_chains.topLevelItem(i).text(1) for i in range(w._tree_chains.topLevelItemCount())]
        check("FileA in front: its chain is listed", "in A" in names, names)
        check("FileB's chain is not", "in B" not in names, names)
        check("a chain naming no file stays listed", "no file" in names, names)
        check("the summary says the chains are this file's", "this file" in w._lbl_chains_summary.text(),
              w._lbl_chains_summary.text())
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
