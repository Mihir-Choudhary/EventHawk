"""IOC users and computers are counted once whatever the case; command lines are not folded.

Gemini audit 4, GEM4-102 (reproduced by Claude): "ALICE" and "alice", or
"WS01" and "ws01", were separate IOC rows splitting one account's count.
Windows names are case-insensitive: they are one row now, shown in the first
spelling seen.  Command lines stay case-sensitive (encoded arguments).

Synthetic events.  Run: python tests/test_ioc_user_computer_casefold.py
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
    evs = []
    for i, (user, comp, cmd) in enumerate((("ALICE", "WS01", "tool.exe -e QUJD"),
                                           ("alice", "ws01", "tool.exe -e qujd"),
                                           ("Alice", "Ws01", "tool.exe -e QUJD")), 1):
        evs.append({"event_id": 4688, "record_id": i, "source_file": "s.evtx",
                    "timestamp": f"2026-01-01T00:00:0{i}Z", "computer": comp, "channel": "Security",
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "event_data": {"SubjectUserName": user, "TargetUserName": user,
                                   "NewProcessName": r"C:\x\tool.exe", "CommandLine": cmd}})
    iocs = extract_iocs(evs)
    users = [(e["value"], e["count"]) for e in iocs.get("users") or []]
    comps = [(e["value"], e["count"]) for e in iocs.get("computers") or []]
    cmds = sorted(e["value"] for e in iocs.get("commandlines") or [])
    check("one user row, all three events", users == [("ALICE", 3)], users)
    check("one computer row, all three events", comps == [("WS01", 3)], comps)
    check("command lines differing in case stay apart", len(cmds) == 2, cmds)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
