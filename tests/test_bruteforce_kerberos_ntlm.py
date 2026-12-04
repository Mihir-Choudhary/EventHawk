"""Brute force and password spray read Kerberos (4771) and NTLM (4776) wrong-password failures.

Gemini audit 4, GEM4-126 (reproduced by Claude): both rules read failed
logons (4625) only, so a spray seen by the domain controller as Kerberos
pre-authentication failures (4771, Status 0x18) or NTLM validations (4776,
Status 0xC000006A) gave no chain.  Real samples: 1 spray (21 x 4771, 21
accounts in 60 s) found, 0 before.  A failure logged as both 4625 and 4776
on one computer is counted once.

Synthetic events.  Run: python tests/test_bruteforce_kerberos_ntlm.py
"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
T0 = datetime(2024, 1, 1, 10, tzinfo=timezone.utc)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sec(eid, s, rid, **ed):
    return {"event_id": eid, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
            "computer": "DC01", "timestamp": (T0 + timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "record_id": rid, "source_file": "Security.evtx", "event_data": ed}


def rules(evs):
    from evtx_tool.analysis.correlator import correlate
    return [c for c in correlate(evs) if "Spray" in c["rule_name"] or "Brute" in c["rule_name"]]


def main() -> int:
    spray = [sec(4771, i, i, TargetUserName=f"user{i}", Status="0x18", IpAddress="::ffff:198.51.100.40")
             for i in range(22)]
    got = rules(spray)
    check("22 Kerberos wrong-password failures on 22 accounts in 60 s: a password spray",
          any("Spray" in c["rule_name"] for c in got), [c["rule_name"] for c in got])
    ntlm = [sec(4776, i, 100 + i, TargetUserName=f"user{i}", Status="0xC000006A", Workstation="WS-SYNTH")
            for i in range(22)]
    check("the same with NTLM (4776): a password spray", any("Spray" in c["rule_name"] for c in rules(ntlm)))
    other = [sec(4771, i, 200 + i, TargetUserName=f"user{i}", Status="0x12", IpAddress="198.51.100.40")
             for i in range(22)]
    check("Kerberos failures for another reason (0x12, account disabled): no chain", rules(other) == [])
    bf = [sec(4771, i * 10, 300 + i, TargetUserName="victim", Status="0x18", IpAddress="198.51.100.41")
          for i in range(5)]
    bf.append(sec(4624, 45, 399, TargetUserName="victim", LogonType="3", IpAddress="198.51.100.41",
                  TargetLogonId="0x9"))
    check("5 Kerberos wrong passwords then a logon: brute force -> success",
          any("Brute" in c["rule_name"] for c in rules(bf)), [c["rule_name"] for c in rules(bf)])
    both = []
    for i in range(3):          # each attempt logged twice on the DC: 4625 and 4776
        both.append(sec(4625, i * 10, 500 + i, TargetUserName="victim2", LogonType="3", SubStatus="0xC000006A",
                        IpAddress="198.51.100.42"))
        both.append(sec(4776, i * 10, 600 + i, TargetUserName="victim2", Status="0xC000006A", Workstation="WS"))
    both.append(sec(4624, 25, 699, TargetUserName="victim2", LogonType="3", IpAddress="198.51.100.42",
                    TargetLogonId="0xA"))
    check("3 attempts logged as 4625 + 4776 count as 3, not 6 (below the 5 of brute force)", rules(both) == [],
          [c["rule_name"] for c in rules(both)])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
