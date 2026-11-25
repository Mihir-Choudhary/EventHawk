"""The IOC extractor reads the address fields of firewall, RDP and PowerShell events.

Claude audit 4, L5-07 (Medium): 1,143 occurrences of 18 known addresses on
the attack samples sat in records the extractor did not credit: RdpCoreTS
131 ClientIP, firewall 5156 SourceAddress / DestAddress, RemoteConnection-
Manager 1149, PowerShell 4104 script text; and the free-text scan stopped at
2,000 characters a field, so an address after 2,100 characters of a command
line was missed.  Counts, first / last seen and pivots were short.

Synthetic events only.
Run: python tests/test_ioc_address_fields.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, provider, ed, rid=1):
    return {"event_id": eid, "provider": provider, "channel": "X", "computer": "H", "record_id": rid,
            "timestamp": "2024-01-01T00:00:00Z", "source_file": "a.evtx", "event_data": ed}


def ips(events):
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    return {(e["value"] if isinstance(e, dict) else e) for e in extract_iocs(events).get("ipv4") or []}


def main() -> int:
    got = ips([ev(5156, "Microsoft-Windows-Security-Auditing",
                  {"SourceAddress": "198.51.100.11", "DestAddress": "203.0.113.12", "Application": "x"})])
    check("firewall 5156 SourceAddress and DestAddress", {"198.51.100.11", "203.0.113.12"} <= got, sorted(got))
    got = ips([ev(131, "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS", {"ConnType": "TCP",
                                                                             "ClientIP": "198.51.100.21:50123"})])
    check("RdpCoreTS 131 ClientIP (with its port)", "198.51.100.21" in got, sorted(got))
    got = ips([ev(1149, "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
                  {"Param1": "user", "Param2": "DOM", "Param3": "198.51.100.31"})])
    check("RemoteConnectionManager 1149 Param3", "198.51.100.31" in got, sorted(got))
    got = ips([ev(4104, "Microsoft-Windows-PowerShell", {"ScriptBlockText": "Invoke-WebRequest http://203.0.113.41/a",
                                                         "ScriptBlockId": "{1}"})])
    check("PowerShell 4104 script text", "203.0.113.41" in got, sorted(got))
    long_cmd = "cmd.exe /c echo " + "A" * 2100 + " 203.0.113.51"
    got = ips([ev(4688, "Microsoft-Windows-Security-Auditing", {"CommandLine": long_cmd,
                                                                "NewProcessName": r"C:\Windows\System32\cmd.exe"})])
    check("an address after 2,100 characters of a command line", "203.0.113.51" in got, sorted(got))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
