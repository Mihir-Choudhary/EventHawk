"""Correlation: log clears read their nested fields; LogonId and spawn rules match one host in any form.

Gemini audit 5, reproduced by Claude:
- GEM5-02: Windows keeps a 104 / 1102's Channel and SubjectUserName inside
  <UserData><LogFileCleared>; the rule read only top-level fields, so every
  real 104 said "its name is not logged" and no clear had a user.  A 104
  forwarded by WEF (channel ForwardedEvents) gave no chain.
- GEM5-07: the LogonId session index and the PowerShell spawn de-duplication
  keyed hosts by the raw Computer text: "HOST-A.corp.example" (4624) and
  "host-a" (4672 / 4688) gave no LogonId chain, and one spawn logged by 4688
  (FQDN) and Sysmon 1 (short) gave two chains.  Gemini's naive/aware
  TypeError did not reproduce (the rule's parser returns aware times); the
  last check pins that.

Synthetic events (shaped as the parser nests UserData).  The real-corpus
counts are in the batch's commit message.
Run: python tests/test_audit5_correlator.py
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


def clear104(channel, rid):
    return {"event_id": 104, "channel": channel, "provider": "Microsoft-Windows-Eventlog", "computer": "H",
            "timestamp": f"2024-01-01T10:00:{rid:02d}Z", "record_id": rid, "source_file": "System.evtx",
            "event_data": {"LogFileCleared": {"#attributes": {"xmlns": "x"}, "SubjectUserName": "analyst1",
                                              "SubjectDomainName": "LAB", "Channel": "Application",
                                              "BackupPath": ""}}}


def clear1102(rid):
    return {"event_id": 1102, "channel": "Security", "provider": "Microsoft-Windows-Eventlog", "computer": "H",
            "timestamp": f"2024-01-01T10:01:{rid:02d}Z", "record_id": rid, "source_file": "Security.evtx",
            "event_data": {"LogFileCleared": {"#attributes": {"xmlns": "x"}, "SubjectUserName": "analyst2",
                                              "SubjectDomainName": "LAB", "SubjectLogonId": "0x1",
                                              "SubjectUserSid": "S-1-5-21-0-0-0-1000"}}}


def sec(eid, comp, ts, rid, **ed):
    return {"event_id": eid, "channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
            "computer": comp, "timestamp": ts, "record_id": rid, "source_file": "Security.evtx", "event_data": ed}


def main() -> int:
    from evtx_tool.analysis.correlator import correlate, _EventIndex, _rule_ps_exec_chain
    clears = lambda evs: [c for c in correlate(evs) if "Log Clearing" in c["rule_name"]]  # noqa: E731
    got = clears([clear104("System", 1)])
    desc = got[0]["description"] if got else ""
    check("104: the cleared log is named", got and "Application was cleared" in desc, desc)
    check("104: by its user", got and "analyst1" in desc and "analyst1" in got[0].get("users", []),
          (desc, got and got[0].get("users")))
    got = clears([clear104("ForwardedEvents", 2)])
    check("104 forwarded by WEF: a chain", len(got) == 1, len(got))
    got = clears([clear1102(3)])
    check("1102: the user who cleared it", got and "analyst2" in got[0].get("users", []),
          got and got[0].get("users"))

    fq, short = "HOST-A.corp.example", "host-a"

    def logon_rules(c2):
        evs = [sec(4624, fq, "2024-01-01T10:00:00Z", 1, LogonType="3", TargetUserName="u1",
                   TargetDomainName="LAB", IpAddress="198.51.100.7", TargetLogonId="0x77"),
               sec(4672, c2, "2024-01-01T10:00:01Z", 2, SubjectUserName="u1", SubjectLogonId="0x77",
                   PrivilegeList="SeDebugPrivilege"),
               sec(4688, c2, "2024-01-01T10:00:05Z", 3, SubjectUserName="u1", SubjectLogonId="0x77",
                   NewProcessName="C:" + BS + "Windows" + BS + "System32" + BS + "cmd.exe", NewProcessId="0x99",
                   ParentProcessName=SVC)]
        return sorted(c["rule_name"] for c in correlate(evs) if "LogonId" in c["rule_name"])
    ctrl = logon_rules(fq)
    check("control: one host text gives the LogonId chains", len(ctrl) == 2, ctrl)
    check("FQDN logon, short-name privileges and process: the same chains", logon_rules(short) == ctrl,
          logon_rules(short))

    def p4688(comp):
        return sec(4688, comp, "2024-01-01T10:00:00.999000Z", 4, NewProcessName=PS, ParentProcessName=SVC,
                   NewProcessId=hex(800), ProcessId="0x10", SubjectUserName="u")
    s1 = {"event_id": 1, "channel": "Microsoft-Windows-Sysmon/Operational", "provider": "Microsoft-Windows-Sysmon",
          "computer": short, "timestamp": "2024-01-01T10:00:01.002000Z", "record_id": 5, "source_file": "y.evtx",
          "event_data": {"Image": PS, "ParentImage": SVC, "ProcessId": "800", "ProcessGuid": "{00000005}"}}
    ps = {"event_id": 4104, "channel": "Microsoft-Windows-PowerShell/Operational",
          "provider": "Microsoft-Windows-PowerShell", "computer": short, "timestamp": "2024-01-01T10:00:05Z",
          "record_id": 9, "source_file": "p.evtx", "event_data": {"ScriptBlockText": "Get-Date"}}
    n = len(_rule_ps_exec_chain(_EventIndex([p4688(fq), s1, ps])))
    check("one spawn logged as FQDN (4688) and short (Sysmon 1): one chain", n == 1, n)

    mixed = [sec(4672, short, "2024-01-01T10:00:00", 6, SubjectUserName="u1", SubjectLogonId="0x88",
                 PrivilegeList="SeDebugPrivilege"),
             sec(4624, short, "2024-01-01T10:00:02Z", 7, LogonType="3", TargetUserName="u1",
                 TargetDomainName="LAB", IpAddress="198.51.100.7", TargetLogonId="0x88")]
    try:
        correlate(mixed)
        ok, err = True, ""
    except TypeError as e:
        ok, err = False, str(e)
    check("a naive and an aware time in one session: no TypeError", ok, err)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
