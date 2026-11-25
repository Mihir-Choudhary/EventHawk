"""BITS transfer URLs and their hosts are extracted as IOCs (the guide lists BITS as a source).

Claude audit 4, L5-08 (Medium): the attack samples hold BITS events (59 /
60 / 61) with a "url" field and 77 distinct URLs; only 2 of them were URL
IOCs, picked up from other events, and a synthetic BITS 59 event gave no
URL IOC.  URLs came only from command lines and script blocks.  The BITS
url now gives a URL IOC, and its host a domain (or IP address) IOC.

Synthetic events only.
Run: python tests/test_ioc_bits_urls.py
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


def bits(eid, url, rid):
    return {"event_id": eid, "provider": "Microsoft-Windows-Bits-Client",
            "channel": "Microsoft-Windows-Bits-Client/Operational", "computer": "H", "record_id": rid,
            "timestamp": "2024-01-01T00:00:00Z", "source_file": "b.evtx",
            "event_data": {"transferId": "{1}", "name": "job", "url": url, "peer": ""}}


def main() -> int:
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    r = extract_iocs([bits(59, "https://files.example.net/pkg/a.cab", 1),
                      bits(60, "http://198.51.100.20:8080/b.bin", 2)])
    urls, doms, ips = vals(r, "urls"), vals(r, "domains"), vals(r, "ipv4")
    check("a BITS 59 url is a URL IOC", "https://files.example.net/pkg/a.cab" in urls, sorted(urls))
    check("…its host a domain IOC", "files.example.net" in doms, sorted(doms))
    check("a BITS 60 url with an address host gives the address", "198.51.100.20" in ips, sorted(ips))
    other = dict(bits(59, "https://x.example.org/y", 3), provider="Example-App")
    r2 = extract_iocs([other])
    check("the same ID from another provider is not read as BITS", not vals(r2, "urls"), sorted(vals(r2, "urls")))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
