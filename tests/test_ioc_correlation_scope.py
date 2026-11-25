"""IOC co-occurrence considers every category and says how many pairs it found.

Claude audit 4, L5-06 (Medium): co-occurrence took IOCs type by type up to
500 a type and 2,000 in all, so on the attack samples processes, command
lines, paths, registry, URLs, pipes, services, tasks, shares and DLLs
(11 of 18 categories) were never considered; it kept the top 100 pairs and
the tab read "Correlation (100)" with nothing saying more existed.  Now
every category is considered, and the result carries the total.

Synthetic IOCs only.
Run: python tests/test_ioc_correlation_scope.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.ioc_correlation import correlate_iocs
    k = lambda i: [["a.evtx", i]]                                   # noqa: E731
    iocs = {"ipv4": [{"value": f"198.51.{i // 250}.{i % 250}", "record_keys": k(i)} for i in range(2100)]}
    # 2 more IPs sharing one event each with a domain: real pairs among the IPs too
    for j in range(150):
        iocs["ipv4"][j]["record_keys"] = k(100000 + j)
    iocs["domains"] = [{"value": f"d{j}.example.org", "record_keys": k(100000 + j)} for j in range(150)]
    iocs["processes"] = [{"value": r"C:\x\tool.exe", "record_keys": k(9999)}]
    iocs["commandlines"] = [{"value": "tool.exe -a", "record_keys": k(9999)}]
    r = correlate_iocs(iocs)
    pairs = r.get("pairs") or []
    types = {(p["type_a"], p["type_b"]) for p in pairs} | {(p["type_b"], p["type_a"]) for p in pairs}
    check("a process / command-line pair is found (past 2,000 IPs)", ("processes", "commandlines") in types,
          sorted(types)[:6])
    check("the total number of pairs is reported", r.get("total_pairs") == 151, r.get("total_pairs"))
    check("more than 100 pairs are kept when they exist", len(pairs) == 151, len(pairs))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
