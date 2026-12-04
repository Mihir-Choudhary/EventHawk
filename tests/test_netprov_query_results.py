"""Sysmon QueryResults: commas too, and only "type: 5" is a CNAME.

Gemini audit 4, GEM4-64 (reproduced by Claude; synthetic only -- 654 real
Sysmon 22 events held none of these forms): parse_query_results split on ";"
only, so "198.51.100.1,198.51.100.2" gave no address; and every "type:"
token was taken for a CNAME, an address given as "type: 1 198.51.100.3"
(A) or "type: 28 2001:db8::1" (AAAA) included.  Now commas split too, type 5
is a CNAME, types 1 and 28 are addresses, other types stay unknown (kept).

Run: python tests/test_netprov_query_results.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.net_provenance import parse_query_results as P
    r = P("198.51.100.1,198.51.100.2")
    check("comma-separated addresses", r.ips == ["198.51.100.1", "198.51.100.2"], r)
    r = P("type:  1 198.51.100.3;type:  28 2001:db8::1;")
    check("type 1 / 28 tokens are addresses, not CNAMEs", "198.51.100.3" in r.ips and not r.cnames
          and any(ip.startswith("2001:db8") for ip in r.ips), r)
    r = P("type:  5 alias.example.test;198.51.100.4;")
    check("type 5 is a CNAME", r.cnames == ["alias.example.test"] and r.ips == ["198.51.100.4"], r)
    r = P("type:  16 some text;")
    check("another type is kept as unknown", r.unknown and not r.cnames and not r.ips, r)
    # Gemini audit 5, GEM5-13: no space after "type:"
    r = P("type:5 alias2.example.test;type:1 192.0.2.1;")
    check("'type:5 host' / 'type:1 ip' (no space) are a CNAME and an address",
          r.cnames == ["alias2.example.test"] and r.ips == ["192.0.2.1"] and not r.unknown, r)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
