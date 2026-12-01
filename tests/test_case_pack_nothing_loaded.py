"""A case pack made with no logs loaded says Unavailable, not "Sysmon: no".

Claude audit 4, L6-10 (reproduced, both modes): with nothing loaded the pack
header read "Sysmon events in the loaded logs: no" and the limits "No Sysmon
events were found in the loaded logs": a finding about logs never loaded.

Run: QT_QPA_PLATFORM=offscreen python tests/test_case_pack_nothing_loaded.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.coverage import Coverage
    from evtx_tool.gui.main_window import MainWindow
    lines, sysmon = MainWindow._coverage_lines(Coverage.from_events([]))
    check("the Sysmon line is Unavailable", sysmon.startswith("Unavailable"), sysmon)
    check("no line claims Sysmon events were not found", not any("No Sysmon events were found" in ln for ln in lines),
          lines)
    lines2, sysmon2 = MainWindow._coverage_lines(Coverage.from_events([
        {"event_id": 4624, "provider": "Microsoft-Windows-Security-Auditing", "channel": "Security",
         "computer": "H", "timestamp": "2026-01-01T00:00:00Z", "record_id": 1, "source_file": "s.evtx",
         "event_data": {}}]))
    check("with a log loaded and no Sysmon it still says no (not vacuous)", sysmon2 == "no", sysmon2)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
