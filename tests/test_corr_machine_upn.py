"""A machine account written as a UPN ("dc01$@corp") is a machine account.

Gemini audit 4, GEM4-55 (reproduced by Claude): _is_system_user() took only a
name ending in "$" as a machine account.  4769 logs a machine account's
service-ticket request as "dc01$@corp.example": it passed, and RC4 tickets
of machine accounts fired High "Kerberoasting" chains.

Synthetic events.  Run: python tests/test_corr_machine_upn.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def tgs(rid, user, svc, s):
    return {"event_id": 4769, "channel": "Security", "provider": SA, "computer": "DC01", "record_id": rid,
            "timestamp": f"2024-01-01T10:00:{s:02d}.000000Z", "source_file": "Security.evtx",
            "event_data": {"TargetUserName": user, "ServiceName": svc, "TicketEncryptionType": "0x17",
                           "IpAddress": "::ffff:198.51.100.5", "Status": "0x0"}}


def main() -> int:
    from evtx_tool.analysis.correlator import _is_system_user, correlate
    check("'dc01$@corp.example' is a machine account", _is_system_user("dc01$@corp.example"))
    check("'CORP\\dc01$' is a machine account", _is_system_user("CORP\\dc01$"))
    check("'alice@corp.example' is not", not _is_system_user("alice@corp.example"))
    evs = [tgs(i, "dc01$@corp.example", f"svc{i}", i) for i in range(1, 8)]
    kerb = [c for c in correlate(evs) if "erberoast" in c["rule_name"]]
    check("RC4 tickets requested by a machine account fire no Kerberoasting chain", not kerb,
          [c["rule_name"] for c in kerb])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
