"""Logon type 12 counts as remote desktop; accounts logged with SID "-" stay apart.

Claude audit 4, L1-12 (Low, synthetic): a type-12 (CachedRemoteInteractive)
session got no "(wall clock)" label and its 4624 / 4634 never reached the
RDP browser, which accepted type 10 only; the guide lists 12 as remote
desktop with cached credentials.  L4-04 (Low, synthetic): two accounts
whose TargetSid is "-" became one Persistence item named for the first.

Synthetic events only.
Run: python tests/test_type12_and_dash_sid.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, rid, ed):
    return {"event_id": eid, "provider": SA, "channel": "Security", "computer": "WS1", "timestamp": ts,
            "record_id": rid, "source_file": "Security.evtx", "event_data": ed}


def main() -> int:
    from evtx_tool.analysis import logon_sessions as LS
    on = ev(4624, "2024-01-01T10:00:00.000000Z", 1, {"TargetLogonId": "0x99", "LogonType": "12",
                                                    "TargetUserName": "u1", "TargetDomainName": "LAB",
                                                    "TargetUserSid": "S-1-5-21-1-2-3-1001"})
    off = ev(4634, "2024-01-01T10:10:00.000000Z", 2, {"TargetLogonId": "0x99", "LogonType": "12",
                                                     "TargetUserName": "u1", "TargetDomainName": "LAB"})
    dur = [str(r.get("duration", "")) for r in LS.build_sessions([on, off])]
    check("a type-12 session is labelled wall clock", any("wall clock" in d for d in dur), dur)
    from evtx_tool.analysis import inbound_rdp as IR
    check("a type-12 logon reaches the RDP browser",
          bool(IR.is_inbound_event(on, lambda e: e.get("event_data") or {})))
    from evtx_tool.analysis import persistence as PE
    a1 = ev(4720, "2024-01-01T10:00:00.000000Z", 3, {"TargetSid": "-", "TargetUserName": "u1",
                                                   "TargetDomainName": "LAB", "SubjectUserName": "admin"})
    a2 = ev(4720, "2024-01-01T10:05:00.000000Z", 4, {"TargetSid": "-", "TargetUserName": "u2",
                                                   "TargetDomainName": "LAB", "SubjectUserName": "admin"})
    items = [it for it in PE.build([a1, a2]).items if it.mechanism == "accounts"]
    check("two accounts with SID '-' are two items", len(items) == 2, [it.name for it in items])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
