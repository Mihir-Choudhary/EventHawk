"""Cross-log correlation rules match one host written in different case or as FQDN.

Gemini audit 4, GEM4-12 (reproduced by Claude): a network logon (Security,
"HOST-A.corp.example") followed by a service install (System, "host-a")
gave no "Network Logon -> Service Install" chain: the rule index keyed hosts
by the raw Computer text.

Synthetic events only.
Run: python tests/test_corr_host_name_forms.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.correlator import correlate
    logon = {"event_id": 4624, "provider": "Microsoft-Windows-Security-Auditing", "channel": "Security",
             "computer": "HOST-A.corp.example", "timestamp": "2024-01-01T10:00:00Z", "record_id": 1,
             "source_file": "Security.evtx",
             "event_data": {"LogonType": "3", "TargetUserName": "u1", "TargetDomainName": "LAB",
                            "IpAddress": "198.51.100.7", "TargetLogonId": "0x77"}}
    svc = {"event_id": 7045, "provider": "Service Control Manager", "channel": "System", "computer": "host-a",
           "timestamp": "2024-01-01T10:01:00Z", "record_id": 2, "source_file": "System.evtx",
           "event_data": {"ServiceName": "x", "ImagePath": r"C:\Users\Public\x.exe"}}
    same = dict(svc, computer="HOST-A.corp.example")
    rule = lambda evs: [c for c in correlate(evs) if "Service" in c["rule_name"] and "Logon" in c["rule_name"]]  # noqa: E731
    check("control: same host text gives the chain", len(rule([logon, same])) == 1, len(rule([logon, same])))
    check("FQDN vs short lower-case name gives the chain too", len(rule([logon, svc])) == 1, len(rule([logon, svc])))
    other = dict(svc, computer="host-b")
    check("another host does not", not rule([logon, other]))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
