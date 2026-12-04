"""Network Provenance "Resolved to" names each answer's record type.

Claude audit 4, L3-11 (reproduced: 27 NS, 146 SOA and 14 SRV answers in the
loaded logs): Sysmon 22 answers other than addresses and CNAMEs were listed
with the addresses, unlabelled, so a name server read like a resolved name.
CNAME, NS, SOA, SRV, PTR, MX and TXT answers are labelled now.

Synthetic row.  Run: python tests/test_netprov_answer_labels.py
"""
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.net_provenance import parse_query_results
    from evtx_tool.output.net_provenance_export import _resolved_text
    qr = parse_query_results("type: 5 alias.example;192.0.2.7;type: 2 ns1.example;type: 33 srv.example;type: 99 odd")
    txt = _resolved_text(SimpleNamespace(answers=qr.ips, cnames=qr.cnames, unknown=qr.unknown))
    check("the address is first, as it was", txt.startswith("192.0.2.7"), txt)
    check("CNAME labelled", "CNAME alias.example" in txt, txt)
    check("NS and SRV labelled", "NS ns1.example" in txt and "SRV srv.example" in txt, txt)
    check("an unknown type keeps its number", "type 99 odd" in txt, txt)
    # written with no space after "type:" (the form GEM5-13 found)
    qr = parse_query_results("type:6 soa.example;type:2 ns2.example")
    txt = _resolved_text(SimpleNamespace(answers=qr.ips, cnames=qr.cnames, unknown=qr.unknown))
    check("'type:6' / 'type:2' (no space) are labelled SOA / NS", "SOA soa.example" in txt and "NS ns2.example" in txt,
          txt)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
