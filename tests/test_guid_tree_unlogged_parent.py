"""An Office parent started before the log still makes the critical spawn chain.

Gemini audit GEM3-01, confirmed: WINWORD (its own process start not in the
log) -> cmd -> certutil.  The spawn-chain rule visited the logged processes
first: cmd's tree (cmd -> certutil) became a "high" LOLBAS chain, and when the
unlogged WINWORD came last, all its children were already reported, so it
was skipped.  The critical "winword.exe -> cmd.exe" macro-dropper chain was
lost as soon as cmd started anything.  Unlogged parents are now visited first,
so the whole tree is one chain at its highest severity.

Synthetic events only.
Run: python tests/test_guid_tree_unlogged_parent.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
S = "Microsoft-Windows-Sysmon/Operational"
W = r"C:\Program Files\Microsoft Office\WINWORD.EXE"
C = r"C:\Windows\System32\cmd.exe"
U = r"C:\Windows\System32\certutil.exe"
E = r"C:\Windows\explorer.exe"
G = {k: f"{k}0000000-0000-0000-0000-00000000000{n}" for n, k in enumerate("abcdef", 1)}


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def p(rid, ts, g, pg, img, pimg):
    return {"event_id": 1, "channel": S, "provider": "Microsoft-Windows-Sysmon", "computer": "H",
            "timestamp": ts, "record_id": rid, "source_file": "Sysmon.evtx",
            "event_data": {"ProcessGuid": G[g], "ParentProcessGuid": G[pg], "Image": img, "ParentImage": pimg}}


def spawn(evs):
    from evtx_tool.analysis.correlator import correlate
    return [c for c in correlate(evs) if "Spawn Chain" in c["rule_name"]]


def main() -> int:
    print("=== unlogged WINWORD -> cmd -> certutil ===")
    evs = [p(1, "2024-01-01T10:00:00Z", "b", "a", C, W), p(2, "2024-01-01T10:00:05Z", "c", "b", U, C)]
    ch = spawn(evs)
    crit = [c for c in ch if c["severity"] == "critical" and "winword.exe -> cmd.exe" in c["description"]]
    check("the critical winword -> cmd chain is reported", len(crit) == 1,
          str([(c["severity"], c["description"][:60]) for c in ch]))
    check("…and holds both processes", bool(crit) and {e["record_id"] for e in crit[0]["events"]} == {1, 2},
          str([e["record_id"] for e in crit[0]["events"]]) if crit else "")
    check("the same processes are not reported twice", sum(len(c["events"]) for c in ch) == 2,
          str([len(c["events"]) for c in ch]))

    print("=== logged WINWORD -> cmd -> certutil (unchanged) ===")
    evs = [p(1, "2024-01-01T09:59:00Z", "a", "d", W, E), p(2, "2024-01-01T10:00:00Z", "b", "a", C, W),
           p(3, "2024-01-01T10:00:05Z", "c", "b", U, C)]
    ch = spawn(evs)
    check("one critical chain with all three processes",
          len(ch) == 1 and ch[0]["severity"] == "critical" and len(ch[0]["events"]) == 3,
          str([(c["severity"], len(c["events"])) for c in ch]))

    print("=== unlogged explorer -> cmd -> certutil: still the LOLBAS chain ===")
    evs = [p(1, "2024-01-01T10:00:00Z", "b", "e", C, E), p(2, "2024-01-01T10:00:05Z", "c", "b", U, C)]
    ch = spawn(evs)
    check("one high chain naming certutil", len(ch) == 1 and ch[0]["severity"] == "high"
          and "certutil.exe" in ch[0]["description"], str([(c["severity"], c["description"][:60]) for c in ch]))

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
