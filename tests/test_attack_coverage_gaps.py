"""ATT&CK tags for the IDs that had none, and 4688 / Sysmon 1 tagged alike.

Gemini audit 4, GEM4-54 (reproduced by Claude):
  - PowerShell 4103 and Sysmon 2 / 6 / 12 / 14 / 17 / 18 / 19 / 20 / 21 had no
    ATT&CK tag (1,360 4103 and 469 such Sysmon events on the attack samples).
    Tagged now from their own providers; Sysmon 6 (driver load) and 17 / 18
    (pipes) at low confidence, as they are mostly routine.
  - 4688 read no command line: an encoded PowerShell command was the generic
    T1059.001 at medium; it is the encoded-command tag (high), as Sysmon 1.
  - Sysmon 1 did not suppress the system binaries 4688 suppresses (61 events
    tagged Execution), and a PowerShell "-ExecutionPolicy Bypass" lost its
    Execution tag.
  Defender detections (1116 / 1117) stay untagged: a detection does not say
  which technique was used, and naming one would be a guess.

Run: python tests/test_attack_coverage_gaps.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
BS = chr(92)
SYS = "Microsoft-Windows-Sysmon"
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def tags(eid, prov, **ed):
    from evtx_tool.analysis.attack_mapping import enrich_and_summarize
    ev = {"event_id": eid, "channel": "c", "provider": prov, "computer": "H", "timestamp": "2024-01-01T10:00:00Z",
          "record_id": 1, "source_file": "s.evtx", "event_data": ed}
    enrich_and_summarize([ev])
    return ev.get("attack_tags") or []


def tids(t):
    return {x.get("tid") for x in t}


def main() -> int:
    for eid, prov, want in ((4103, "Microsoft-Windows-PowerShell", "T1059.001"), (2, SYS, "T1070.006"),
                            (12, SYS, "T1112"), (14, SYS, "T1112"), (19, SYS, "T1546.003"),
                            (20, SYS, "T1546.003"), (21, SYS, "T1546.003"), (6, SYS, "T1014"), (17, SYS, "T1559"),
                            (18, SYS, "T1559")):
        t = tags(eid, prov)
        check(f"{prov.split('-')[-1]} {eid}: tagged {want}", want in tids(t), sorted(tids(t)))
    t = tags(6, SYS)
    check("Sysmon 6 (driver load) is low confidence", t and all(x.get("attack_confidence") == "low" for x in t),
          [x.get("attack_confidence") for x in t])
    check("PowerShell 4103 from another provider is not tagged", not tags(4103, "SomeApp"))
    ps = "C:" + BS + "Windows" + BS + "System32" + BS + "WindowsPowerShell" + BS + "v1.0" + BS + "powershell.exe"
    t = tags(4688, SA, NewProcessName=ps, ParentProcessName="C:" + BS + "x" + BS + "a.exe",
             CommandLine="powershell -nop -enc SQBFAFgA")
    enc = [x for x in t if x.get("tid") == "T1059.001"]
    check("4688 encoded PowerShell: the encoded-command tag, high", enc and enc[0].get("attack_confidence") == "high",
          [(x.get("tid"), x.get("attack_confidence"), x.get("name")) for x in t])
    t = tags(1, SYS, Image="C:" + BS + "Windows" + BS + "System32" + BS + "dllhost.exe",
             ParentImage="C:" + BS + "Windows" + BS + "System32" + BS + "services.exe", CommandLine="svchost -k x")
    check("Sysmon 1 dllhost: suppressed as in 4688", not tids(t) & {"T1059"}, sorted(tids(t)))
    t = tags(1, SYS, Image=ps, ParentImage="C:" + BS + "x" + BS + "a.exe",
             CommandLine="powershell -ExecutionPolicy Bypass -File x.ps1")
    check("Sysmon 1 PowerShell with Bypass keeps an Execution tag",
          any(x.get("tactic") == "Execution" for x in t), [(x.get("tactic"), x.get("tid")) for x in t])
    check("a Defender detection gets no technique", not tags(1116, "Microsoft-Windows-Windows Defender"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
