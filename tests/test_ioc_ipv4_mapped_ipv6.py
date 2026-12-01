"""IPv4-mapped IPv6 addresses are their IPv4 address, in the IOC lists and the score.

Gemini audit 4, GEM4-103 (reproduced by Claude): "::ffff:127.0.0.1" was
dropped from IPv4 (loopback) but kept in the IPv6 list.  The score half did
not reproduce: 198.51.100.44 is documentation space (not global), so 0 is
right for it in either form; a public mapped address scored as public, and
the scorer now reads every mapped address as its IPv4 explicitly.

Synthetic events.  Run: python tests/test_ioc_ipv4_mapped_ipv6.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    from evtx_tool.analysis.ioc_scorer import _score_ip
    evs = [{"event_id": 4624, "record_id": i, "source_file": "s.evtx", "timestamp": "2026-01-01T00:00:00Z",
            "computer": "H", "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
            "event_data": {"IpAddress": ip, "LogonType": "3"}}
           for i, ip in enumerate(("::ffff:127.0.0.1", "::ffff:198.51.100.44", "2001:db8::5"), 1)]
    iocs = extract_iocs(evs)
    v6 = {e["value"] for e in iocs.get("ipv6") or []}
    v4 = {e["value"] for e in iocs.get("ipv4") or []}
    check("loopback in mapped form is not an IPv6 IOC", "::ffff:127.0.0.1" not in v6, sorted(v6))
    check("a mapped public address is listed as its IPv4", "198.51.100.44" in v4, sorted(v4))
    check("a real IPv6 address is still listed (not vacuous)", "2001:db8::5" in v6, sorted(v6))
    s, why = _score_ip("::ffff:8.8.8.8")          # a public address (198.51.100.0/24 is documentation space)
    check("a mapped public address scores as public IPv4", s > 0 and "Private" not in " ".join(why), (s, why))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
