"""Of a record and its copies, the same one is cited whatever order the events arrive in.

Claude audit 4, L4-11 / L5-18 (reproduced): collapse_copies kept the first
copy in input order, and Normal and Juggernaut order events differently: 21
of 797 persistence items and 31 of 317 chains cited another copy's file and
record in each mode (content identical).  The copy in the first file by
path, then record number, is kept.  Real samples, chains under a reordered
input: 401 of 412 cited another copy before, 0 after.

Synthetic events.  Run: python tests/test_copy_representative_order.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
BS = chr(92)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(folder, rid):
    return {"event_id": 4624, "channel": "Security", "computer": "H", "timestamp": "2024-01-01T00:00:00Z",
            "record_id": rid, "event_record_id": 77, "source_file": "C:" + BS + folder + BS + "Security.evtx",
            "event_data": {"TargetUserName": "u"}}


def main() -> int:
    from evtx_tool.core.record_identity import collapse_copies
    a, b = ev("b-copy", 5), ev("a-orig", 9)
    kept1, cp1 = collapse_copies([a, b])
    kept2, cp2 = collapse_copies([b, a])
    files = lambda ks: [k["source_file"] for k in ks]                       # noqa: E731
    check("one record kept either way (not vacuous)", len(kept1) == len(kept2) == 1, (files(kept1), files(kept2)))
    check("the same copy is kept whatever the order", files(kept1) == files(kept2), (files(kept1), files(kept2)))
    check("it is the one in the first file by path", kept1 and "a-orig" in kept1[0]["source_file"], files(kept1))
    check("the other is listed as its copy", [c["source_file"] for c in cp1.get(id(kept1[0]), [])] == [a["source_file"]],
          cp1)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
