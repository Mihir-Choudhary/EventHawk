"""The PowerShell-spawn rule: one chain per spawn, parents matched by program name.

Gemini audit 4, GEM4-58 (reproduced by Claude), _rule_ps_exec_chain:
  1. two different svchost -> powershell spawns in the same second (.100 and
     .200) gave one chain: spawns were told apart by the second;
  2. a parent such as C:\\Users\\wscript_user\\runner.exe matched "wscript":
     the whole path was searched;
  3. one spawn logged by 4688 at .999 and by Sysmon 1 at .002 of the next
     second gave two chains.
A spawn is now its host, programs and PID within a second (4688's hex PID and
Sysmon's decimal one compared as numbers), and the parent is matched by name.

Synthetic events.  Run: python tests/test_ps_exec_chain_spawns.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
BS = chr(92)
PS = "C:" + BS + "Windows" + BS + "System32" + BS + "WindowsPowerShell" + BS + "v1.0" + BS + "powershell.exe"
SVC = "C:" + BS + "Windows" + BS + "System32" + BS + "svchost.exe"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def p4688(ts, rid, pid, parent=SVC):
    return {"event_id": 4688, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
            "computer": "H", "timestamp": ts, "record_id": rid, "source_file": "s.evtx",
            "event_data": {"NewProcessName": PS, "ParentProcessName": parent, "NewProcessId": hex(pid),
                           "ProcessId": "0x10", "SubjectUserName": "u"}}


def s1(ts, rid, pid, parent=SVC):
    return {"event_id": 1, "channel": "Microsoft-Windows-Sysmon/Operational", "provider": "Microsoft-Windows-Sysmon",
            "computer": "H", "timestamp": ts, "record_id": rid, "source_file": "y.evtx",
            "event_data": {"Image": PS, "ParentImage": parent, "ProcessId": str(pid), "ProcessGuid": f"{{{rid:08d}}}"}}


def ps(ts, rid):
    return {"event_id": 4104, "channel": "Microsoft-Windows-PowerShell/Operational",
            "provider": "Microsoft-Windows-PowerShell", "computer": "H", "timestamp": ts, "record_id": rid,
            "source_file": "p.evtx", "event_data": {"ScriptBlockText": "Get-Date"}}


def n_chains(evs):
    from evtx_tool.analysis.correlator import _EventIndex, _rule_ps_exec_chain
    return len(_rule_ps_exec_chain(_EventIndex(evs)))


def main() -> int:
    n = n_chains([p4688("2024-01-01T10:00:00.100000Z", 1, 600), p4688("2024-01-01T10:00:00.200000Z", 2, 700),
                  ps("2024-01-01T10:00:05.000000Z", 9)])
    check("two spawns in the same second: two chains", n == 2, n)
    odd = "C:" + BS + "Users" + BS + "wscript_user" + BS + "runner.exe"
    n = n_chains([p4688("2024-01-01T10:00:00.100000Z", 3, 600, parent=odd), ps("2024-01-01T10:00:05.000000Z", 9)])
    check("a parent whose folder is named like wscript: no chain", n == 0, n)
    n = n_chains([p4688("2024-01-01T10:00:00.999000Z", 4, 800), s1("2024-01-01T10:00:01.002000Z", 5, 800),
                  ps("2024-01-01T10:00:05.000000Z", 9)])
    check("one spawn in 4688 (.999) and Sysmon 1 (.002): one chain", n == 1, n)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
