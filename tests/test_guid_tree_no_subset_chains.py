"""A Sysmon process tree under an unlogged parent is one chain, not a chain plus its own subset.

Gemini audit 4, GEM4-14 (reproduced by Claude): when a parent that started
before the log spawned a subtree and another child, the subtree was a chain
and the unlogged parent's chain repeated the same events again (2 Critical
chains, [1,2] and [1,2,3], instead of 1; 5 of 7 real win7 chains were such
subsets).  Logged processes were visited before unlogged parents.

Synthetic events only.
Run: python tests/test_guid_tree_no_subset_chains.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SY = "Microsoft-Windows-Sysmon"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def p1(s, rid, guid, pguid, image, pimage, cmd):
    return {"event_id": 1, "provider": SY, "channel": "Microsoft-Windows-Sysmon/Operational", "computer": "WS1",
            "timestamp": f"2024-01-01T10:00:{s:02d}Z", "record_id": rid, "source_file": "Sysmon.evtx",
            "event_data": {"ProcessGuid": guid, "ParentProcessGuid": pguid, "Image": image, "ParentImage": pimage,
                           "CommandLine": cmd, "User": "LAB\\u1"}}


def main() -> int:
    from evtx_tool.analysis.correlator import correlate
    word = "{AAAAAAAA-0000-0000-0000-000000000001}"            # not in the log
    cmd, ps, net = ("{AAAAAAAA-0000-0000-0000-00000000000%d}" % i for i in (2, 3, 4))
    W = r"C:\Program Files\Office\winword.exe"
    evs = [p1(1, 1, cmd, word, r"C:\Windows\System32\cmd.exe", W, "cmd.exe /c x"),
           p1(2, 2, ps, cmd, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
              r"C:\Windows\System32\cmd.exe", "powershell -c y"),
           p1(3, 3, net, word, r"C:\Windows\System32\net.exe", W, "net user")]
    chains = [c for c in correlate(evs) if "Sysmon" in c["rule_name"]]
    sets = [frozenset(e["record_id"] for e in c["events"]) for c in chains]
    subset = [a for a in sets for b in sets if a is not b and a < b]
    check("no chain is a strict subset of another", not subset, [sorted(s) for s in sets])
    check("every process is in a chain", set().union(*sets) == {1, 2, 3} if sets else False,
          [sorted(s) for s in sets])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
