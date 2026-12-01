"""The report's and case pack's event times say UTC; the pack's zone row says the times are UTC.

Claude audit 4, L6-11 (reproduced): the pack header's "Time zone setting"
named the display zone (e.g. Asia/Kolkata) while the Events table's
"Timestamp" column was UTC with no label, so the times read as the zone's.

Synthetic data.  Run: python tests/test_pack_times_labelled_utc.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.output.exporters import export_html
    from evtx_tool.output import case_sections as CS
    import inspect
    ev = {"event_id": 1, "record_id": 1, "timestamp": "2026-01-01T10:00:00Z", "source_file": "s.evtx",
          "computer": "H", "channel": "System", "event_data": {}}
    p = os.path.join(tempfile.mkdtemp(prefix="eh_utc_"), "r.html")
    export_html([ev], p)
    check("the events table's time column says UTC", ">Timestamp (UTC)<" in open(p, encoding="utf-8").read())
    check("the pack's zone row says the times are UTC", "the times in this pack are UTC" in inspect.getsource(CS))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
