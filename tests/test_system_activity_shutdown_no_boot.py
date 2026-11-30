"""System Activity shows logged shutdowns on a host with no logged start.

Gemini audit 4, GEM4-72 (reproduced by Claude): the shutdowns after the last
start were collected only when a start (Kernel-General 12 / 4608) was logged.
A host whose logs held clean shutdowns (Kernel-General 13, EventLog 6006 ...)
and no start opened with Timeline (0) while Moments listed the shutdowns
(3 real hosts).  Each shutdown is now a "Shut down" period; no running
period is drawn, since no start is logged.

Synthetic events only.
Run: python tests/test_system_activity_shutdown_no_boot.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
KG = "Microsoft-Windows-Kernel-General"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def kg13(ts, rid):
    return {"event_id": 13, "channel": "System", "provider": KG, "computer": "PC1", "timestamp": ts,
            "record_id": rid, "source_file": "System.evtx", "event_data": {"StopTime": ts}}


def main() -> int:
    from evtx_tool.analysis.system_activity import build
    res = build([kg13("2024-01-01T10:00:00.000000Z", 1), kg13("2024-01-03T18:00:00.000000Z", 2)])
    power = [r for r in res["rows"] if r["layer"] == "Power"]
    shut = [r for r in power if r["state"] == "Shut down"]
    check("both logged shutdowns are Shut down periods", len(shut) == 2, [(r["state"], r["start"]) for r in power])
    check("each starts at its shutdown and has no logged end",
          sorted(str(r["start"])[:16] for r in shut) == ["2024-01-01 10:00", "2024-01-03 18:00"]
          and all(r["end"] is None for r in shut), [(r["start"], r["end"]) for r in shut])
    on = [r for r in power if r["state"] == "On"]
    # An On period whose start is not logged is never drawn (as on hosts with
    # starts); nothing is claimed between the shutdowns either.
    check("no running period is claimed without a logged start", not on, [(r["start"], r["end"]) for r in on])
    ev6006 = {"event_id": 6006, "channel": "System", "provider": "EventLog", "computer": "PC1",
              "timestamp": "2024-01-01T10:00:03.000000Z", "record_id": 3, "source_file": "System.evtx",
              "event_data": {}}
    res = build([kg13("2024-01-01T10:00:00.000000Z", 1), ev6006])
    shut = [r for r in res["rows"] if r["layer"] == "Power" and r["state"] == "Shut down"]
    check("13 and 6006 of one shutdown are one period", len(shut) == 1, [(r["start"], r["started_by"]) for r in shut])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
