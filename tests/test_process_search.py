"""Process search and the per-program summary (2.0 plan, Tasks 10 and 10b).

Search by image name (case-insensitive), path fragment, command-line text, a
SHA-256 from Hashes, a decimal or hex PID, a GUID with braces; results grouped
by image and identical command line with counts; a blank query returns nothing.
The summary of an image adds up its instances, copies counted once.
Synthetic data only.

Run: python tests/test_process_search.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_process_index as TP   # noqa: E402

CHECKS = []
SHA = "A" * 64


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def dataset():
    T, s1, act = TP.T, TP.s1, TP.act
    r = "C:\\Windows\\System32\\rundll32.exe"
    evs = [s1(T(0), 1, 100, "C:\\Windows\\explorer.exe"),
           s1(T(1), 2, 4660, r, 1, 100, Hashes=f"SHA256={SHA},MD5={'B' * 32}"),
           s1(T(2), 3, 4661, r.upper(), 1, 100),
           s1(T(3), 4, 4662, r, 1, 100, host="HOST-B.example")]
    evs[2]["event_data"]["CommandLine"] = r + " x"          # same command line as #2 -> one group
    evs[1]["event_data"]["CommandLine"] = r + " x"
    evs[3]["event_data"]["CommandLine"] = r + " shell32.dll,Control_RunDLL"
    evs += [act(3, T(4), 2, 4660, DestinationIp="192.0.2.1"), act(3, T(5), 3, 4661, DestinationIp="192.0.2.2"),
            act(11, T(6), 4, 4662, host="HOST-B.example", TargetFilename="f")]
    evs.append(dict(evs[-1], source_file="C:\\case\\copy.evtx"))      # a copy
    return evs


def main() -> int:
    from evtx_tool.analysis import process_index as P
    idx = P.build(dataset())
    g = P.search(idx, "RUNDLL32.EXE")
    total = sum(len(x.instances) for x in g)
    check("image name, any case: every instance", total == 3, total)
    check("grouped by identical command line", sorted(len(x.instances) for x in g) == [1, 2],
          [(x.cmdline, len(x.instances)) for x in g])
    big = max(g, key=lambda x: len(x.instances))
    check("group: first and last seen, parents, users, hosts", big.first.startswith("2026-01-05T10:01")
          and big.last.startswith("2026-01-05T10:02") and big.parents == ["C:\\Windows\\explorer.exe"]
          and big.hosts == ["host-a.example"], (big.first, big.last, big.parents, big.hosts))
    check("path fragment", sum(len(x.instances) for x in P.search(idx, "system32\\rundll")) == 3)
    check("command-line text", sum(len(x.instances) for x in P.search(idx, "Control_RunDLL")) == 1)
    check("SHA-256 from Hashes", sum(len(x.instances) for x in P.search(idx, SHA.lower())) == 1)
    check("decimal PID", sum(len(x.instances) for x in P.search(idx, "4661")) == 1)
    check("hex PID", sum(len(x.instances) for x in P.search(idx, hex(4661))) == 1)
    check("GUID with braces", sum(len(x.instances) for x in P.search(idx, TP.G(3))) == 1)
    check("a blank query returns nothing, not everything", P.search(idx, "   ") == [])
    a = P.aggregate(idx, "rundll32.exe")
    check("summary: instances, command lines, hosts", a.instances == 3 and len(a.cmdlines) == 2
          and a.hosts == ["host-a.example", "host-b.example"], (a.instances, a.cmdlines, a.hosts))
    check("summary: section totals add up, copies once", a.section_totals.get("network") == 2
          and a.section_totals.get("files") == 1, a.section_totals)
    check("summary: first / last seen", a.first.startswith("2026-01-05T10:01") and a.last.startswith(
          "2026-01-05T10:03"), (a.first, a.last))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
