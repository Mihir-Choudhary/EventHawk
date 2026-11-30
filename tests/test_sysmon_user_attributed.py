"""Sysmon's User field gives the user to its chains and IOCs.

Gemini audit 4, GEM4-13 (reproduced by Claude): Sysmon writes the account as
"User" ("DOMAIN\\user"), which neither the correlator nor the IOC extractor
read: every Sysmon chain had users [] and Sysmon IOCs carried no user.

Synthetic events only.
Run: python tests/test_sysmon_user_attributed.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SY = "Microsoft-Windows-Sysmon"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sy(eid, s, rid, ed):
    return {"event_id": eid, "provider": SY, "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": "WS1", "timestamp": f"2024-01-01T10:00:{s:02d}Z", "record_id": rid,
            "source_file": "Sysmon.evtx", "event_data": ed}


def main() -> int:
    from evtx_tool.analysis.correlator import correlate
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    p = "{11111111-0000-0000-0000-000000000001}"
    c = "{11111111-0000-0000-0000-000000000002}"
    parent = sy(1, 0, 1, {"ProcessGuid": p, "Image": r"C:\Program Files\Office\winword.exe",
                          "CommandLine": "winword.exe doc.docx", "User": "LAB\\analyst1",
                          "ParentProcessGuid": "{00000000-0000-0000-0000-000000000000}"})
    child = sy(1, 5, 2, {"ProcessGuid": c, "ParentProcessGuid": p, "Image": r"C:\Windows\System32\cmd.exe",
                         "ParentImage": r"C:\Program Files\Office\winword.exe",
                         "CommandLine": "cmd.exe /c whoami", "User": "LAB\\analyst1"})
    chains = [x for x in correlate([parent, child]) if "Sysmon" in x["rule_name"]]
    check("a Sysmon chain is found", bool(chains), [x["rule_name"] for x in chains])
    check("…and names its user", bool(chains) and chains[0].get("users") == ["analyst1"],
          [x.get("users") for x in chains])
    r = extract_iocs([parent, child])
    users = {(e["value"] if isinstance(e, dict) else e) for e in r.get("users") or []}
    check("the IOC users list has the Sysmon user", "analyst1" in users, sorted(users))
    procs = [e for e in r.get("processes") or [] if isinstance(e, dict)]
    check("…and a Sysmon process IOC carries it",
          bool(procs) and all("analyst1" in (e.get("users") or []) for e in procs),
          [e.get("users") for e in procs])
    ok = sum(1 for _, c2 in CHECKS if c2)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
