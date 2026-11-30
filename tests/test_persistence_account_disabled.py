"""Persistence records an account being disabled (Security 4725).

Gemini audit 4, GEM4-71 (reproduced by Claude): 4725 "A user account was
disabled" was not read, so a created-then-disabled account showed no later
change (Last changed = its creation), and an account only disabled in the loaded logs was not
listed at all (11 such events in the real corpora).  4725 is now a change to
the account, as 4722 (enabled) and 4738 (changed) are; both modes read it
(the Juggernaut query comes from the same IDs) and Collection Health names it.

4740 (locked out) stays out: Windows locks the account itself after failed
logons; that is a brute-force sign, not a persistence change.

Synthetic events only.
Run: python tests/test_persistence_account_disabled.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, rid, user="tempuser", sid="S-1-5-21-1-2-3-1009"):
    return {"event_id": eid, "channel": "Security", "provider": SA, "computer": "WS1", "timestamp": ts,
            "record_id": rid, "source_file": "Security.evtx",
            "event_data": {"TargetUserName": user, "TargetDomainName": "WS1",
                           "TargetSid": sid, "SubjectUserName": "admin"}}


def main() -> int:
    from evtx_tool.analysis import persistence as P
    from evtx_tool.analysis import coverage as C
    r = P.build([ev(4720, "2024-01-01T10:00:00.000000Z", 1), ev(4725, "2024-01-01T11:00:00.000000Z", 2)])
    items = [it for it in r.items if it.mechanism == "accounts"]
    it = items[0] if len(items) == 1 else None
    check("created then disabled: one item, with the 4725 in its evidence",
          it is not None and any(e.ev.get("event_id") == 4725 for e in it.evidence), len(items))
    check("its last change is the 4725's time", it is not None and str(it.last_changed or "").startswith("2024-01-01T11:00"),
          it.last_changed if it else None)
    r = P.build([ev(4725, "2024-01-01T11:00:00.000000Z", 3, user="other", sid="S-1-5-21-1-2-3-1010")])
    check("an account only disabled is listed", any(i.mechanism == "accounts" for i in r.items))
    check("Persistence reads 4725 (relevant, so Juggernaut fetches it)", P.relevant(ev(4725, "2024-01-01T11:00:00Z", 4)))
    src = C.S["accounts"]
    check("Collection Health's account source counts and names 4725",
          4725 in src.eids and "4725" in src.label, src.label)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
