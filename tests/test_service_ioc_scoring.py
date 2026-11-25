"""Service-name IOCs are scored as service names, not as file paths.

Claude audit 4, L5-14 (Medium): service IOCs went through the process-path
scorer, so 323 of 325 carried "No path - possible LOLBin or injected
process" and 240 were amber because an ordinary long name scores high
entropy.  A service name now scores low unless it looks randomly generated
(case changing on most letters, as tool-made service names do) or is a path
(scored as one).

Synthetic values only.
Run: python tests/test_service_ioc_scoring.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.ioc_scorer import score_ioc
    for name in ("ExampleVendorUpdateService", "Example Telemetry Agent", "LabAgentSvc",
                 "FabrikamDeviceHealthMonitor"):
        s, r = score_ioc("services", name)
        check(f"an ordinary service name is green: {name}", s <= 30, (s, r))
        check(f"…and not called a path-less process: {name}", not any("No path" in x for x in r), r)
    s, r = score_ioc("services", "qWeRtZuIoPaSdFgH")
    check("a random-looking service name is flagged (amber or above)", s >= 31, (s, r))
    check("…with a reason that says it looks random", any("random" in x.lower() for x in r), r)
    s, r = score_ioc("services", r"C:\Users\Public\x.exe")
    check("a service value that is a path is scored as a path", s >= 31, (s, r))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
