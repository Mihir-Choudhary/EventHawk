"""Version numbers and OID strings are not IP IOCs; .NET names are not domains.

Claude audit 4, L5-09 (Medium): 265 of 329 IPv4 IOCs on the attack samples
came only from the free-text scan of non-address fields, and 12 of the 24
amber IPv4 rows were four-part version or OID fragments ("1.3.6.1" out of
"1.3.6.1.4.1"); "System.Net.WebClient" in a command line became the domain
IOC "system.net".  The scan now skips a dotted number that is part of a
longer one, a name that continues as a longer dotted name, and version
fields.  Real addresses and domains in the same text are still found.

Synthetic events only.
Run: python tests/test_ioc_fulltext_false_ips.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def vals(r, k):
    return {(e["value"] if isinstance(e, dict) else e) for e in r.get(k) or []}


def main() -> int:
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    ev = {"event_id": 4688, "provider": "Microsoft-Windows-Security-Auditing", "channel": "Security",
          "computer": "H", "record_id": 1, "timestamp": "2024-01-01T00:00:00Z", "source_file": "a.evtx",
          "event_data": {"CommandLine": "tool.exe --oid 1.3.6.1.4.1.311 -u http://203.0.113.7/x "
                                        "(New-Object System.Net.WebClient) example.org",
                         "FileVersion": "2.5.6.1", "NewProcessName": r"C:\x\tool.exe"}}
    r = extract_iocs([ev])
    ips, doms = vals(r, "ipv4"), vals(r, "domains")
    check("an OID fragment is not an IP IOC", "1.3.6.1" not in ips and "3.6.1.4" not in ips, sorted(ips))
    check("a FileVersion value is not an IP IOC", "2.5.6.1" not in ips, sorted(ips))
    check("a real address in the same text is still found", "203.0.113.7" in ips, sorted(ips))
    check("a .NET name is not a domain IOC", "system.net" not in doms, sorted(doms))
    check("a real domain in the same text is still found", "example.org" in doms, sorted(doms))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
