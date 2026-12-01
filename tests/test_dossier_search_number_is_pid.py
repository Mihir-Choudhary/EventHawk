"""Process Dossier search: a number is a PID, not text inside paths.

Claude audit 4, L3-08 (reproduced): searching "4" returned 6,486 processes of
which 23 had PID 4 ("4" anywhere in a path or command line matched).  A
decimal or 0x number now matches the PID only; text searches are unchanged.

Synthetic events.  Run: python tests/test_dossier_search_number_is_pid.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_process_index as TP
    from evtx_tool.analysis import process_index as P
    bs = chr(92)
    evs = [TP.s1(TP.T(1), 10, 4, "C:" + bs + "Windows" + bs + "System32" + bs + "smss.exe"),
           TP.s1(TP.T(2), 11, 500, "C:" + bs + "app4" + bs + "tool.exe"),
           TP.s1(TP.T(3), 12, 600, "C:" + bs + "x" + bs + "other.exe")]
    idx = P.build(evs)
    pids = lambda q: sorted(n.pid for g in P.search(idx, q) for n in g.instances)   # noqa: E731
    check("'4' finds PID 4 only", pids("4") == [4], pids("4"))
    check("'0x4' finds PID 4 only", pids("0x4") == [4], pids("0x4"))
    check("text still matches paths ('app4')", pids("app4") == [500], pids("app4"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
