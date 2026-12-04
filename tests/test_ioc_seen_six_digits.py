"""IOC First / Last Seen read the same in Normal and Juggernaut: six fraction digits.

Claude audit 4, L5-18 (reproduced): Normal kept the log's 7 to 9 fraction
digits ("...00.1234567Z"), Juggernaut stores 6 ("... 00.123456"): the same
IOC's times differed in the CSV export by mode.

Synthetic events.  Run: python tests/test_ioc_seen_six_digits.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def seen(ts):
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    ev = {"event_id": 4624, "provider": "Microsoft-Windows-Security-Auditing", "channel": "Security",
          "computer": "H", "timestamp": ts, "record_id": 1, "source_file": "s.evtx",
          "event_data": {"TargetUserName": "synthuser", "IpAddress": "198.51.100.23", "LogonType": "3"}}
    e = next((x for x in extract_iocs([ev]).get("ipv4", []) if x["value"] == "198.51.100.23"), None)
    return (e or {}).get("first_seen"), (e or {}).get("last_seen")


def main() -> int:
    normal = seen("2024-01-01T10:00:00.1234567Z")
    jm = seen("2024-01-01 10:00:00.123456")
    check("the IOC is found (not vacuous)", normal[0] is not None and jm[0] is not None, (normal, jm))
    check("Normal's First Seen has six fraction digits", normal[0] == "2024-01-01T10:00:00.123456Z", normal)
    check("Normal and Juggernaut give the same First / Last Seen", normal == jm, (normal, jm))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
