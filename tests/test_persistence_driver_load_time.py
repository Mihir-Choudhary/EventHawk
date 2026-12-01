"""Persistence: a driver load shows when it was loaded and sorts by that time.

Claude audit 4, L4-07 (reproduced: 5 items in the attack samples): driver
loads (Sysmon 6) have no creation or change time, so the list showed no time
and they sorted first.  The first and last load are kept: the list shows
"loaded <time>" and the item sorts by its first load.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_persistence_driver_load_time.py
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
    from evtx_tool.analysis.persistence import build
    B = chr(92)
    drv = {"event_id": 6, "provider": "Microsoft-Windows-Sysmon", "channel": "Microsoft-Windows-Sysmon/Operational",
           "computer": "H", "timestamp": "2026-01-02T10:00:00.000000Z", "record_id": 2, "source_file": "s.evtx",
           "event_data": {"ImageLoaded": "C:" + B + "x" + B + "drv.sys", "Hashes": "SHA256=" + "a" * 64}}
    svc = {"event_id": 7045, "provider": "Service Control Manager", "channel": "System", "computer": "H",
           "timestamp": "2026-01-01T10:00:00.000000Z", "record_id": 1, "source_file": "System.evtx",
           "event_data": {"ServiceName": "SynthSvc", "ImagePath": "C:" + B + "x" + B + "svc.exe",
                          "ServiceType": "user mode service", "StartType": "auto start"}}
    res = build([drv, svc])
    names = [i.mechanism for i in res.items]
    d = next((i for i in res.items if i.mechanism == "driver_loads"), None)
    check("a driver-load item (not vacuous)", d is not None, names)
    check("it keeps its load time", d is not None and d.loaded_first == drv["timestamp"][:len(d.loaded_first or "")]
          and bool(d.loaded_first), getattr(d, "loaded_first", None))
    check("it sorts by that time (after the earlier service)", names == ["services", "driver_loads"], names)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
