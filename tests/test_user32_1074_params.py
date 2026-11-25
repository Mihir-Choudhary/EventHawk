"""System Activity names who requested a shutdown when User32 1074 uses param1..param7.

Claude audit 4, L2-02 (Medium): all 114 User32 1074 moments on the main
test machine read "by process , user , type , reason ()": newer Windows
writes the 1074 fields as named param1..param7, and System Activity read only
the unnamed <Data> values of older logs.  Both shapes now give the process,
user, type and reason.

Synthetic events only.
Run: python tests/test_user32_1074_params.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def details(ev):
    from evtx_tool.analysis.system_activity import build
    res = build([ev])
    return [p["details"] for p in res["points"] if "Shutdown or restart requested" in p["what"]]


def main() -> int:
    base = {"event_id": 1074, "channel": "System", "provider": "User32", "computer": "WS1",
            "timestamp": "2024-01-01T18:00:00.000000Z", "record_id": 1, "source_file": "System.evtx"}
    named = dict(base, event_data={"param1": r"C:\Windows\explorer.exe (WS1)", "param2": "WS1",
                                   "param3": "Other (Unplanned)", "param4": "0x0", "param5": "power off",
                                   "param6": "", "param7": r"WS1\analyst"})
    d = details(named)
    check("named param1..7: the moment is listed", len(d) == 1, d)
    check("…with the process", bool(d) and "explorer.exe" in d[0], d)
    check("…the user", bool(d) and r"WS1\analyst" in d[0], d)
    check("…the type and reason", bool(d) and "power off" in d[0] and "Other (Unplanned)" in d[0], d)
    unnamed = dict(base, event_data={"Data": [r"C:\Windows\explorer.exe (WS1)", "WS1", "Other (Unplanned)",
                                              "0x0", "restart", "", r"WS1\analyst"]})
    d = details(unnamed)
    check("unnamed <Data> (older logs) still works", bool(d) and "restart" in d[0] and "analyst" in d[0], d)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
