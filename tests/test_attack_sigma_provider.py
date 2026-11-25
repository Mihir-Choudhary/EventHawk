"""ATT&CK tags come only from the provider that defines the Event ID, sigma-covered IDs included.

Claude audit 4, L5-10 (Medium): the provider check guarded only the static
map; the sigma rules ran first with no provider test, so 38 real 4625
events from the EventSystem provider were tagged "Brute Force", and a
synthetic 4688 / 7045 / 4769 / 4672 from a foreign provider was tagged.
5140 had no provider scope at all.  Now the same check applies to both.

Synthetic events only.
Run: python tests/test_attack_sigma_provider.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def tags(eid, provider, ed):
    from evtx_tool.analysis.attack_mapping import enrich_and_summarize
    ev = {"event_id": eid, "provider": provider, "channel": "X", "computer": "H",
          "timestamp": "2024-01-01T00:00:00Z", "record_id": 1, "event_data": dict(ed)}
    enrich_and_summarize([ev])
    return [t["tid"] for t in ev.get("attack_tags") or []]


def main() -> int:
    cases = [
        (4625, {"LogonType": "3", "TargetUserName": "a", "Status": "0xc000006d"}),
        (4688, {"NewProcessName": r"C:\Windows\System32\cmd.exe", "CommandLine": "cmd.exe /c whoami"}),
        (4769, {"TicketEncryptionType": "0x17", "ServiceName": "svc1", "Status": "0x0"}),
        (4672, {"PrivilegeList": "SeDebugPrivilege", "SubjectUserName": "a"}),
        (5140, {"ShareName": r"\\*\ADMIN$"}),
    ]
    for eid, ed in cases:
        own = tags(eid, SA, ed)
        other = tags(eid, "Microsoft-Windows-EventSystem", ed)
        check(f"{eid} from another provider gets no ATT&CK tag", not other, other)
        if eid in (4688, 5140):
            check(f"{eid} from Security-Auditing is still tagged", bool(own), own)
    t = tags(7045, "Example-App", {"ServiceName": "x", "ImagePath": r"C:\x.exe"})
    check("7045 from an application gets no tag", not t, t)
    t = tags(7045, "Service Control Manager", {"ServiceName": "x", "ImagePath": r"C:\x.exe"})
    check("7045 from Service Control Manager is still tagged", bool(t), t)
    t = tags(1, "Example-App", {"Image": r"C:\Windows\System32\cmd.exe", "CommandLine": "cmd /c whoami"})
    check("ID 1 from a non-Sysmon provider gets no tag", not t, t)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
