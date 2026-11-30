"""Events logged before a logon are not chained to it through its LogonId.

Gemini audit 4, GEM4-01 (reproduced by Claude): a 4688 at 10:00 and a 4672
at 09:30 under LogonId 0x1234 joined a 4624 at 10:05 with that LogonId,
giving "Network Logon -> Process Execution" and "Logon + Dangerous
Privileges" chains whose cause came after its effect.  The session index
gave the 4624 the session the earlier events had opened.  Now those stay
with an earlier (unlogged) session; a 4672 in the logon's own second still
joins it.

Synthetic events only.
Run: python tests/test_logonid_no_backward_chain.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def e(eid, ts, rid, ed):
    return {"event_id": eid, "provider": SA, "channel": "Security", "computer": "WS1", "timestamp": ts,
            "record_id": rid, "source_file": "S.evtx", "event_data": ed}


def main() -> int:
    from evtx_tool.analysis.correlator import correlate
    proc = e(4688, "2024-01-01T10:00:00Z", 1, {"SubjectLogonId": "0x1234", "SubjectUserName": "u1",
                                              "NewProcessName": r"C:\Windows\System32\cmd.exe",
                                              "CommandLine": "cmd /c whoami",
                                              "ParentProcessName": r"C:\Windows\explorer.exe"})
    early = e(4672, "2024-01-01T09:30:00Z", 2, {"SubjectLogonId": "0x1234", "SubjectUserName": "u1",
                                               "PrivilegeList": "SeDebugPrivilege"})
    logon = e(4624, "2024-01-01T10:05:00Z", 3, {"TargetLogonId": "0x1234", "LogonType": "3",
                                               "TargetUserName": "u1", "TargetDomainName": "LAB"})
    same = e(4672, "2024-01-01T10:05:00Z", 4, {"SubjectLogonId": "0x1234", "SubjectUserName": "u1",
                                              "PrivilegeList": "SeDebugPrivilege"})
    later = dict(proc, timestamp="2024-01-01T10:06:00Z", record_id=5)
    chains = correlate([proc, early, logon])
    bad = [c["rule_name"] for c in chains if "LogonId" in c["rule_name"]]
    check("no LogonId chain from events before the logon", not bad, bad)
    chains = correlate([proc, early, logon, same, later])
    pv = [c for c in chains if c["rule_name"].startswith("Logon + Dangerous")]
    check("the logon's own-second 4672 still makes its privilege chain",
          len(pv) == 1 and [x["record_id"] for x in pv[0]["events"]] == [3, 4],
          [[x["record_id"] for x in c["events"]] for c in pv])
    pr = [c for c in chains if "Process Execution" in c["rule_name"]]
    check("a process after the logon is still chained to it",
          len(pr) == 1 and 5 in [x["record_id"] for x in pr[0]["events"]]
          and 1 not in [x["record_id"] for x in pr[0]["events"]],
          [[x["record_id"] for x in c["events"]] for c in pr])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
