"""Persistence records an account's deletion (Security 4726).

Claude audit 4, L4-02 (Medium): 4726 "A user account was deleted" was not
read, so an account created and then deleted (two such in the public attack
samples) showed "created" with "No deletion logged".  4726 now ends the
account item: status "created and deleted", with the deletion time and its
event as evidence (both modes: the Juggernaut query comes from the same IDs).

Synthetic events only.
Run: python tests/test_persistence_account_deleted.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, rid):
    return {"event_id": eid, "channel": "Security", "provider": SA, "computer": "WS1", "timestamp": ts,
            "record_id": rid, "source_file": "Security.evtx",
            "event_data": {"TargetUserName": "tempuser", "TargetDomainName": "WS1",
                           "TargetSid": "S-1-5-21-1-2-3-1009", "SubjectUserName": "admin"}}


def main() -> int:
    from evtx_tool.analysis import persistence as P
    r = P.build([ev(4720, "2024-01-01T10:00:00.000000Z", 1), ev(4726, "2024-01-01T11:00:00.000000Z", 2)])
    items = [it for it in r.items if it.mechanism == "accounts"]
    check("one account item", len(items) == 1, len(items))
    it = items[0] if items else None
    check("its status says it was created and deleted", it is not None and it.status == "created and deleted",
          it.status if it else None)
    check("the deletion time is the 4726's", it is not None and str(it.deleted or "").startswith("2024-01-01T11:00"),
          it.deleted if it else None)
    check("the 4726 is in its evidence", it is not None and any(e.ev.get("event_id") == 4726 for e in it.evidence))
    check("Persistence reads 4726 (relevant, so Juggernaut fetches it)", P.relevant(ev(4726, "2024-01-01T11:00:00Z", 3)))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
