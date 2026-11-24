"""IOCs: Sysmon 22 DNS queries, Security 4697 services, and .com programs are not domains.

Gemini audit 3, confirmed:
- GEM3-03: docs/09 says domains come from "DNS queries (Sysmon 22)", but the
  extractor never read Event ID 22: no QueryName domain and no QueryResults
  address reached the IOCs tab.
- GEM3-04: service installs were read from System 7045 only; Security 4697
  (ServiceName, ServiceFileName) gave nothing.
- GEM3-05: Windows' own .com programs in a command line (chcp.com, tree.com,
  mode.com, format.com...) were listed as internet domains.

Synthetic events only (documentation addresses / example names).
Run: python tests/test_ioc_dns_service_com.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
S = "Microsoft-Windows-Sysmon/Operational"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def vals(res, key):
    return {(v.get("value") if isinstance(v, dict) else v) for v in res.get(key, [])}


def ev(eid, data, channel=S, provider="Microsoft-Windows-Sysmon", rid=1):
    return {"event_id": eid, "channel": channel, "provider": provider, "computer": "WS1",
            "timestamp": "2024-01-01T10:00:00Z", "record_id": rid, "source_file": "x.evtx", "event_data": data}


def main() -> int:
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    print("=== Sysmon 22 ===")
    r = extract_iocs([ev(22, {"QueryName": "updates.example-c2.net", "Image": r"C:\Tools\agent.exe",
                              "QueryResults": "type:  5 cdn.example.net;::ffff:198.51.100.25;2001:db8::7;"})])
    check("the queried name is a domain", "updates.example-c2.net" in vals(r, "domains"), vals(r, "domains"))
    check("an IPv4 answer is an address", "198.51.100.25" in vals(r, "ipv4"), vals(r, "ipv4"))
    check("an IPv6 answer is an address", any(v.startswith("2001:db8") for v in vals(r, "ipv6")), vals(r, "ipv6"))
    r = extract_iocs([ev(22, {"QueryName": "other.example.org"}, channel="Application", provider="SomeApp")])
    check("Event ID 22 from another provider is not a DNS query", "other.example.org" not in vals(r, "domains"),
          vals(r, "domains"))

    print("=== Security 4697 ===")
    r = extract_iocs([ev(4697, {"ServiceName": "TestSvc", "ServiceFileName": r"C:\Windows\Temp\testsvc.exe"},
                         channel="Security", provider="Microsoft-Windows-Security-Auditing")])
    check("the service name is a service IOC", "TestSvc" in vals(r, "services"), vals(r, "services"))
    check("its binary is a process IOC", r"C:\Windows\Temp\testsvc.exe" in vals(r, "processes"),
          vals(r, "processes"))
    r = extract_iocs([ev(7045, {"ServiceName": "Svc7045", "ImagePath": r"C:\x\s.exe"}, channel="System",
                         provider="Service Control Manager")])
    check("System 7045 still gives its service", "Svc7045" in vals(r, "services"), vals(r, "services"))

    print("=== .com programs ===")
    r = extract_iocs([ev(1, {"Image": r"C:\Windows\System32\cmd.exe",
                             "CommandLine": r"cmd /c chcp.com 65001 & tree.com C:\ & mode.com con & "
                                            r"C:\Windows\System32\format.com x: & ping beacon.example-c2.com",
                             "ParentImage": r"C:\Windows\explorer.exe"})])
    doms = vals(r, "domains")
    check("Windows .com programs are not domains",
          not ({"chcp.com", "tree.com", "mode.com", "format.com"} & doms), doms)
    check("a real domain in the same command line still is", "beacon.example-c2.com" in doms, doms)

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
