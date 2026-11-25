"""Two real startups minutes apart are two boots; the crash between them is shown.

Claude audit 4, L2-03 (Medium): startup records less than 5 minutes apart
with no shutdown between were merged into one startup.  That is right for
the records one boot writes (Kernel-General 12, Security 4608 seconds later,
copies of a log), but on the main test machine two Kernel-General 12 logged
4 minutes apart -- a crash and a second boot, reported by Kernel-Power 41 /
EventLog 6008 -- became one continuous "On" period with no unexpected
shutdown in the Timeline.  A boot writes ONE Kernel-General 12: two at
different times are two boots.

Synthetic events only.
Run: python tests/test_two_boots_not_merged.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
KG, KP = "Microsoft-Windows-Kernel-General", "Microsoft-Windows-Kernel-Power"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, prov, ts, rid, data=None, channel="System"):
    return {"event_id": eid, "channel": channel, "provider": prov, "computer": "WS1", "timestamp": ts,
            "record_id": rid, "source_file": "System.evtx", "event_data": data or {}}


def main() -> int:
    from evtx_tool.analysis.system_activity import build
    evs = [ev(12, KG, "2024-01-01T13:00:54.000000Z", 1, {"StartTime": "2024-01-01T13:00:54.000000Z"}),
           ev(12, KG, "2024-01-01T13:04:53.000000Z", 2, {"StartTime": "2024-01-01T13:04:53.000000Z"}),
           ev(41, KP, "2024-01-01T13:05:10.000000Z", 3, {"BugcheckCode": "0"}),
           ev(13, KG, "2024-01-01T21:00:00.000000Z", 4, {"StopTime": "2024-01-01T21:00:00.000000Z"})]
    res = build(evs)
    power = [r for r in res["rows"] if r["layer"] == "Power"]
    print("  periods:", [(r["state"], str(r.get("duration"))) for r in power])
    on = [r for r in power if r["state"] == "On"]
    check("two boots give two On periods", len(on) == 2, len(on))
    from datetime import datetime
    t1, t2 = datetime(2024, 1, 1, 13, 0, 54), datetime(2024, 1, 1, 13, 4, 53)
    between = [r for r in power if "unexpected" in str(r["state"]).lower() and r.get("end") is not None
               and t1 < r["end"] <= t2 + __import__("datetime").timedelta(seconds=1)]
    check("…with the unexpected shutdown BETWEEN them in the Timeline", len(between) == 1,
          [(r["state"], str(r.get("start")), str(r.get("end"))) for r in power])
    # One boot's own records (12 then 4608 seconds later) are still one startup.
    one = [ev(12, KG, "2024-01-01T13:00:54.000000Z", 1, {"StartTime": "2024-01-01T13:00:54.000000Z"}),
           ev(4608, "Microsoft-Windows-Security-Auditing", "2024-01-01T13:01:05.000000Z", 2, channel="Security"),
           ev(13, KG, "2024-01-01T21:00:00.000000Z", 4, {"StopTime": "2024-01-01T21:00:00.000000Z"})]
    on1 = [r for r in build(one)["rows"] if r["layer"] == "Power" and r["state"] == "On"]
    check("12 + 4608 of one boot are still one On period", len(on1) == 1, len(on1))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
