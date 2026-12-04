"""System Activity ends a sleep that became hibernation where the hibernation starts, as Wi-Fi does.

Claude audit 4, L2-12 (second half, reproduced: 3 real sleeps): a sleep
followed 15 minutes later by a hibernation whose zero-length record carries
no doze wake source read "Sleep ... wake time not logged" in System Activity,
while the Wi-Fi and Remote Assistance downtime (host_power) end it at the
hibernation's start when one Kernel-Power 566 session starts at the sleep's
Kernel-Power 42 and ends at the hibernation's wake.  Both now use that rule;
with no 566 the wake time stays "not logged" (never guessed).

Synthetic events.  Run: python tests/test_sa_sleep_before_hibernation.py
"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
T0 = datetime(2025, 11, 5, 20, 40, tzinfo=timezone.utc)
KP, PT = "Microsoft-Windows-Kernel-Power", "Microsoft-Windows-Power-Troubleshooter"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ev(rid, t, provider, eid, **data):
    return {"event_id": eid, "provider": provider, "channel": "System", "computer": "HOST-A",
            "timestamp": iso(t), "record_id": rid, "source_file": "System.evtx", "event_data": data}


def events(with_566):
    hib_start, wake = T0 + timedelta(minutes=15), T0 + timedelta(hours=5)
    evs = [ev(1, T0, KP, 42, TargetState="4", Reason="7"),
           ev(2, hib_start, PT, 1, SleepTime=iso(hib_start), WakeTime=iso(hib_start), WakeSourceType="0",
              TargetState="5"),                                           # the zero-length record, no doze source
           ev(3, wake, PT, 1, SleepTime=iso(hib_start), WakeTime=iso(wake), WakeSourceType="1",
              WakeSourceText="Power Button", TargetState="5")]
    if with_566:
        evs.append(ev(4, wake + timedelta(seconds=1), KP, 566, PreviousSessionType="3", NextSessionType="0",
                      PreviousSessionDurationInUs=str(int((wake - T0).total_seconds() * 1e6))))
    return evs


def sleep_rows(evs):
    from evtx_tool.analysis import system_activity as sa
    res = sa.build([e for e in evs if sa.relevant(e)])
    return [r for r in res["rows"] if r["layer"] == "Power" and r["state"] == "Sleep"]


def main() -> int:
    from evtx_tool.analysis.host_power import HostPower
    rows = sleep_rows(events(True))
    want_end = T0 + timedelta(minutes=15)
    check("one Sleep row (not vacuous)", len(rows) == 1, [(r["start"], r["end"], r["notes"]) for r in rows])
    check("it ends where the hibernation starts", rows and rows[0]["end"] is not None
          and abs((rows[0]["end"].replace(tzinfo=None) - want_end.replace(tzinfo=None)).total_seconds()) < 1,
          rows and rows[0]["end"])
    check("...and does not say its wake time is not logged", rows and "not logged" not in rows[0]["notes"],
          rows and rows[0]["notes"])
    hp = HostPower(events(True))
    per = [p for v in hp.sleeps.values() for p in v]
    check("the Wi-Fi side (host_power) gives the same sleep",
          any(abs((a.replace(tzinfo=None) - T0.replace(tzinfo=None)).total_seconds()) < 1
              and abs((b.replace(tzinfo=None) - want_end.replace(tzinfo=None)).total_seconds()) < 1
              for a, b, *_ in per), per)
    rows = sleep_rows(events(False))
    check("with no Kernel-Power 566: its wake time stays not logged", rows and rows[0]["end"] is None
          and "not logged" in rows[0]["notes"], [(r["end"], r["notes"]) for r in rows])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
