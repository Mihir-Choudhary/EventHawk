"""Repeated <Data Name=...> values (kept as lists) are read, not crashed on.

Gemini audit 4 validation, VAL4-03 (reproduced by Claude): record_json keeps
a repeated <Data Name="X"> as a list (27 real System 1046 records).  A list in
NewProcessName / Image / ParentImage / CommandLine:
  - crashed the ATT&CK context rules; ParseWorker swallowed it, so EVERY
    event after it (a 1102 log clear included) had no ATT&CK tags, and the
    user was not told;
  - crashed the correlator's PowerShell-spawn rule;
  - became IOCs such as "['SYSTEM', 'attacker']".
Now the values are read as text, one bad event no longer ends the ATT&CK pass
(and is counted), and each repeated value is its own IOC.

Also GEM4-53 (validation pass: the L5-10 fix was incomplete): the context
rules ran for an application's EID 1 / foreign 4688 and tagged T1566 / T1027.

Synthetic events only.
Run: python tests/test_repeated_data_lists.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def proc(rid, ts, image, parent, cmd, user="u1"):
    return {"event_id": 4688, "channel": "Security", "provider": SA, "computer": "H", "timestamp": ts,
            "record_id": rid, "source_file": "Security.evtx",
            "event_data": {"NewProcessName": image, "ParentProcessName": parent, "CommandLine": cmd,
                           "SubjectUserName": user, "SubjectLogonId": "0x99", "NewProcessId": "0x10",
                           "ProcessId": "0x4"}}


def main() -> int:
    from evtx_tool.analysis.attack_mapping import enrich_and_summarize
    bad = proc(1, "2024-01-01T10:00:00Z", [r"C:\Windows\System32\cmd.exe", r"C:\x\a.exe"],
               [r"C:\Windows\System32\wbem\wmiprvse.exe", r"C:\x\b.exe"], ["cmd /c whoami", "second"])
    clear = {"event_id": 1102, "channel": "Security", "provider": "Microsoft-Windows-Eventlog",
             "computer": "H", "timestamp": "2024-01-01T10:05:00Z", "record_id": 2,
             "source_file": "Security.evtx", "event_data": {"SubjectUserName": "u1"}}
    try:
        summary = enrich_and_summarize([bad, clear])
        err = ""
    except Exception as e:                                         # noqa: BLE001
        summary, err = None, repr(e)
    check("ATT&CK: a list-valued 4688 does not end the pass", summary is not None, err)
    check("ATT&CK: the 1102 after it is still tagged", bool(clear.get("attack_tags")), clear.get("attack_tags"))

    from evtx_tool.analysis.correlator import _EventIndex, _rule_ps_exec_chain
    ps = {"event_id": 4104, "channel": "Microsoft-Windows-PowerShell/Operational",
          "provider": "Microsoft-Windows-PowerShell", "computer": "H", "timestamp": "2024-01-01T10:00:05Z",
          "record_id": 3, "source_file": "PS.evtx", "event_data": {"ScriptBlockText": "whoami"}}
    try:
        _rule_ps_exec_chain(_EventIndex([bad, ps]))      # correlate() catches a rule's crash
        err = ""
    except Exception as e:                                         # noqa: BLE001
        err = repr(e)
    check("correlation: a list-valued 4688 does not crash it", not err, err)

    from evtx_tool.analysis.ioc_extractor import extract_iocs
    ev = {"event_id": 4624, "channel": "Security", "provider": SA, "computer": "H",
          "timestamp": "2024-01-01T10:00:00Z", "record_id": 4, "source_file": "Security.evtx",
          "event_data": {"TargetUserName": ["alice", "bob"], "IpAddress": "198.51.100.9"}}
    users = [e["value"] for e in extract_iocs([ev])["users"]]
    check("IOCs: each repeated value is its own user", "alice" in users and "bob" in users
          and not any("[" in u for u in users), users)

    # GEM4-53: another provider's 4688 (as Sysmon's EID 1 needs Sysmon) gets no context tags
    app1 = {"event_id": 4688, "channel": "Application", "provider": "CustomApp", "computer": "H",
            "timestamp": "2024-01-01T10:00:00Z", "record_id": 5, "source_file": "App.evtx",
            "event_data": {"NewProcessName": "C:/Windows/System32/powershell.exe".replace("/", chr(92)),
                           "ParentProcessName": "C:/Program Files/Microsoft Office/WINWORD.EXE".replace("/", chr(92)),
                           "CommandLine": "powershell -enc " + "QUJD" * 40}}
    enrich_and_summarize([app1])
    check("GEM4-53: another provider's 4688 gets no ATT&CK tags", not app1.get("attack_tags"),
          [t.get("tid") for t in app1.get("attack_tags") or []])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
