"""A machine account's network logon (4624 Type 3, "NAME$") gets no ATT&CK tag.

Gemini audit 4, GEM4-51 (reproduced by Claude): the Type 3 rule tagged
T1078 + T1021 for every network logon, the computer accounts' own included
(90 of 90 on the attack samples); the Interactive and catch-all rules
already leave "NAME$" out.  A user's network logon is still tagged.

Run: python tests/test_sigma_type3_machine.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(user):
    return {"event_id": 4624, "channel": "Security", "provider": SA, "computer": "DC01",
            "timestamp": "2024-01-01T10:00:00Z", "record_id": 1, "source_file": "s.evtx",
            "event_data": {"LogonType": "3", "TargetUserName": user, "IpAddress": "198.51.100.3"}}


def main() -> int:
    from evtx_tool.analysis.sigma_rules import get_sigma_tags
    m = get_sigma_tags(ev("INERT-WS01$"))
    check("a machine account's Type 3 logon: no tag", not m, [t.get("tid") for t in m or []])
    u = get_sigma_tags(ev("alice"))
    check("a user's Type 3 logon: still T1078 + T1021", u and {"T1078", "T1021"} <= {t.get("tid") for t in u},
          [t.get("tid") for t in u or []])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
