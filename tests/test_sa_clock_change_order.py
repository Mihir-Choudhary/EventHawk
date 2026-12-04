"""System Activity names a clock change by record order, not only by its stamp.

Claude audit 4, L2-13 (reproduced): a user set the date back 30 days; the
change's record is stamped inside an earlier Hibernate period (its clock was
then wrong) but written 10,867 records after that period's wake.  The period
read "the system clock was changed by -720h ... at <a time inside it>", as
if the clock moved while it ran.  It is still Unavailable (times inside it
also belong to events from after the change) and now says what happened.

Synthetic events.  Run: python tests/test_sa_clock_change_order.py
"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
T0 = datetime(2025, 11, 5, 20, 55, tzinfo=timezone.utc)
PT, KG = "Microsoft-Windows-Power-Troubleshooter", "Microsoft-Windows-Kernel-General"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ev(rid, t, provider, eid, **data):
    return {"event_id": eid, "provider": provider, "channel": "System", "computer": "HOST-A",
            "timestamp": iso(t), "record_id": rid, "source_file": "System.evtx", "event_data": data}


def main() -> int:
    from evtx_tool.analysis import system_activity as sa
    wake = T0 + timedelta(hours=18)
    stamp = T0 + timedelta(hours=15)                     # inside the period, by the wrong clock
    evs = [ev(20, wake, PT, 1, SleepTime=iso(T0), WakeTime=iso(wake), WakeSourceType="0", TargetState="5"),
           ev(30, stamp, KG, 1, OldTime=iso(stamp + timedelta(days=30)), NewTime=iso(stamp), Reason="2")]
    res = sa.build([e for e in evs if sa.relevant(e)])
    hib = [r for r in res["rows"] if r["state"] == "Hibernate"]
    notes = hib[0]["notes"] if hib else ""
    check("the Hibernate row (not vacuous)", len(hib) == 1, [r["state"] for r in res["rows"]])
    check("it stays Unavailable", hib and hib[0]["duration"] is None, notes)
    check("it names a later change that set the clock back into it", "a later clock change" in notes, notes)
    check("...not a change while it ran", "the system clock was changed by" not in notes, notes)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
