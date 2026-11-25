"""Logon + Dangerous Privileges: an unlock is not a new logon, a local admin logon is not escalation.

Claude audit 4, L5-05 (Medium): every non-service logon whose 4672 listed an
administrator privilege became a HIGH "Privilege Escalation" chain.  On a
benign laptop (1.71M events) all 55 chains were this rule: 39 cached
interactive logons and 16 screen unlocks, all with the standard admin token.
Now: an unlock (type 7) reuses its session (already reported) and is
skipped; a local interactive logon (types 2, 11) is Medium; network,
remote and other logons stay High.

Synthetic events only.
Run: python tests/test_privesc_rule_noise.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"
RULE = "Logon + Dangerous Privileges"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def pair(lid, ltype, rid):
    on = {"event_id": 4624, "channel": "Security", "provider": SA, "computer": "WS1",
          "timestamp": f"2024-01-01T10:{rid:02d}:00.000000Z", "record_id": rid, "source_file": "Security.evtx",
          "event_data": {"TargetLogonId": lid, "LogonType": ltype, "TargetUserName": "analyst",
                         "TargetDomainName": "LAB"}}
    pv = dict(on, event_id=4672, record_id=rid + 100,
              event_data={"SubjectLogonId": lid, "SubjectUserName": "analyst",
                          "PrivilegeList": "SeDebugPrivilege\n\t\t\tSeImpersonatePrivilege"})
    return [on, pv]


def sev(ltype):
    from evtx_tool.analysis.correlator import correlate
    ch = [c for c in correlate(pair("0x1a" + ltype, ltype, 1)) if c["rule_name"].startswith(RULE)]
    return ch[0]["severity"] if ch else None


def main() -> int:
    check("an unlock (type 7) is not reported again", sev("7") is None, sev("7"))
    check("a local interactive logon (2) is Medium", sev("2") == "medium", sev("2"))
    check("a cached interactive logon (11) is Medium", sev("11") == "medium", sev("11"))
    check("a remote interactive logon (10) stays High", sev("10") == "high", sev("10"))
    check("a network logon (3) stays High", sev("3") == "high", sev("3"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
