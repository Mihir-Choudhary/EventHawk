"""Logon Sessions and inbound RDP count a logon once when two excerpts of one log are loaded.

Claude audit 4, L1-01 (Medium): two saved excerpts of the same log renumber
the header record number from 1, but keep Windows' EventRecordID.  The
session builders keyed copies on the header number, so the same 15 logons in
two public excerpts became 30 sessions (both modes).  They now use the
EventRecordID first, as core.record_identity does.

Synthetic events only.
Run: python tests/test_sessions_excerpt_copies.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def logon_pair(sf, hdr0, erid0):
    on = {"event_id": 4624, "channel": "Security", "provider": SA, "computer": "WS1",
          "timestamp": "2024-01-01T10:00:00.000000Z", "record_id": hdr0, "event_record_id": erid0,
          "source_file": sf, "event_data": {"TargetLogonId": "0x7a1", "LogonType": "10",
                                            "TargetUserName": "analyst", "TargetDomainName": "LAB"}}
    off = dict(on, event_id=4634, timestamp="2024-01-01T10:30:00.000000Z", record_id=hdr0 + 1,
               event_record_id=erid0 + 1, event_data={"TargetLogonId": "0x7a1", "LogonType": "10",
                                                      "TargetUserName": "analyst"})
    return [on, off]


def main() -> int:
    from evtx_tool.analysis.logon_sessions import build_sessions
    from evtx_tool.analysis.inbound_rdp import build_inbound_sessions
    a = logon_pair(r"C:\cases\excerpt-A.evtx", 1, 5001)     # same records, renumbered headers
    b = logon_pair(r"C:\cases\excerpt-B.evtx", 7, 5001)
    s = build_sessions(a + b)
    check("Logon Sessions: one session, not two", len(s) == 1, str(len(s)))
    f = lambda e: e.get("event_data") or {}
    one = build_inbound_sessions(a, f)
    r = build_inbound_sessions(a + b, f)
    check("inbound RDP: two excerpts give the rows of one", len(r) == len(one)
          and all(x["event_count"] == 1 for x in r), f"{len(r)} rows vs {len(one)}")
    # Different EventRecordIDs are different records: both kept.
    c = logon_pair(r"C:\cases\excerpt-C.evtx", 1, 9001)
    c = [dict(e, event_data=dict(e["event_data"], TargetLogonId="0x9b2")) for e in c]
    check("different records are still two sessions", len(build_sessions(a + c)) == 2,
          str(len(build_sessions(a + c))))
    ok = sum(1 for _, c2 in CHECKS if c2)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
