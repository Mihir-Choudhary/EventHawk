"""A doze-to-hibernate record whose WakeTime is just before its SleepTime is a doze in both analyses.

Claude audit 4, L2-12 (reproduced: 4 such records in a real log): Windows
writes some Power-Troubleshooter 1 doze records with WakeTime 1 ms before
SleepTime.  System Activity took them as dozes; host_power (Wi-Fi and Remote
Assistance downtime) required equal times and dropped them, so without a
Kernel-Power 566 the two disagreed.

Synthetic event.  Run: python tests/test_doze_record_parity.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.host_power import classify
    ev = {"event_id": 1, "provider": "Microsoft-Windows-Power-Troubleshooter", "channel": "System",
          "computer": "H", "timestamp": "2026-01-01T10:15:00.000000Z", "record_id": 1,
          "event_data": {"SleepTime": "2026-01-01T10:15:00.001000Z", "WakeTime": "2026-01-01T10:15:00.000000Z",
                         "WakeSourceType": "3", "WakeSourceText": "S4 Doze to Hibernate"}}
    c = classify(ev)
    check("host_power reads it as a doze", c is not None and c[0] == "doze", c)
    ev2 = dict(ev, event_data=dict(ev["event_data"], WakeSourceType="0", WakeSourceText=""))
    check("without the doze wake source it is still not a sleep", classify(ev2) is None, classify(ev2))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
