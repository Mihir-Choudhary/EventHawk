"""Persistence reads Sysmon's deletion of a service key and of its run value.

Gemini audit 4, GEM4-70 (reproduced by Claude): a Sysmon 12 DeleteKey of
...\\Services\\<name> was not read at all (204 in the real corpora), and a
DeleteValue of the service's ImagePath / ServiceDll was recorded as
"modified", so a removed service read "modified (creation not in the logs)"
with no deletion.  The key deletion is now the service's deletion, and a
deleted run value is "deleted", as Security 4657 already records it.

Synthetic events only.
Run: python tests/test_persistence_sysmon_service_delete.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SYS = "Microsoft-Windows-Sysmon"
KEY = "HKLM\\System\\CurrentControlSet\\Services\\synthsvc"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def reg(eid, ts, rid, et, target, details=""):
    return {"event_id": eid, "channel": "Microsoft-Windows-Sysmon/Operational", "provider": SYS,
            "computer": "WS1", "timestamp": ts, "record_id": rid, "source_file": "Sysmon.evtx",
            "event_data": {"EventType": et, "TargetObject": target, "Details": details,
                           "User": "WS1\\admin", "ProcessGuid": "{00000000-0000-0000-0000-000000000001}"}}


def svc_items(r):
    return [i for i in r.items if i.mechanism == "services" and i.name.lower() == "synthsvc"]


def main() -> int:
    from evtx_tool.analysis import persistence as P
    set_ = reg(13, "2024-01-01T10:00:00.000000Z", 1, "SetValue", KEY + "\\ImagePath", "C:\\x\\svc.exe")
    delk = reg(12, "2024-01-01T11:00:00.000000Z", 2, "DeleteKey", KEY)
    check("a DeleteKey of a service key is read", P.relevant(delk))
    check("a DeleteKey of another key under it is not taken as the service's", not P.relevant(
        reg(12, "2024-01-01T11:00:00Z", 9, "DeleteKey", KEY + "\\Enum")))
    items = svc_items(P.build([set_, delk]))
    it = items[0] if len(items) == 1 else None
    check("set then key deleted: one service item, deleted at the DeleteKey's time",
          it is not None and str(it.deleted or "").startswith("2024-01-01T11:00"), it.deleted if it else len(items))
    delv = reg(12, "2024-01-01T11:00:00.000000Z", 3, "DeleteValue", KEY + "\\ImagePath")
    items = svc_items(P.build([set_, delv]))
    it = items[0] if len(items) == 1 else None
    check("ImagePath value deleted: recorded as a deletion, not a modification",
          it is not None and any(e.ev.get("record_id") == 3 and e.action == "deleted" for e in it.evidence),
          [(e.ev.get("record_id"), e.action) for e in it.evidence] if it else len(items))
    items = svc_items(P.build([set_]))
    check("a SetValue stays a modification", items and items[0].evidence[0].action == "modified")
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
