"""The Sysmon spawn-chain rule never links processes through an unknown parent.

Sysmon writes ParentProcessGuid 00000000-0000-0000-0000-000000000000 when it
does not know the parent.  The rule compared GUIDs with the braced form
"{00000000-...}", but the parser stores them without braces, so the all-zero
GUID was taken as a real process: every process with an unknown parent, on
every host and date, became a child of one invented parent and was reported
as one "Suspicious Spawn Chain" (on the public attack samples: six unrelated
processes from five logs, nine months apart, on two hosts).  A braced GUID and
the same GUID without braces did not link either.

Synthetic events only.
Run: python tests/test_corr_null_parent_guid.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SYSMON = "Microsoft-Windows-Sysmon/Operational"
NULL = "00000000-0000-0000-0000-000000000000"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def proc(host, ts, guid, pguid, image, pimage, rid):
    return {"event_id": 1, "channel": SYSMON, "provider": "Microsoft-Windows-Sysmon", "computer": host,
            "timestamp": ts, "record_id": rid, "source_file": f"{host}.evtx",
            "event_data": {"ProcessGuid": guid, "ParentProcessGuid": pguid, "Image": image,
                           "ParentImage": pimage, "ProcessId": str(rid), "ParentProcessId": "4"}}


def spawn_chains(evs):
    from evtx_tool.analysis.correlator import correlate
    return [c for c in correlate(evs) if "Spawn Chain" in c["rule_name"]]


def main() -> int:
    print("=== 1. unknown parent (all-zero GUID, no braces, as the parser stores it) ===")
    evs = [
        proc("HOST-A", "2020-01-14T20:48:45.000000Z", "aaaa0001-0000-0000-0000-000000000001", NULL,
             r"C:\Windows\System32\certutil.exe", "", 1),
        proc("HOST-B", "2020-10-15T13:17:02.000000Z", "bbbb0001-0000-0000-0000-000000000001", NULL,
             r"C:\Windows\System32\mshta.exe", "", 2),
        proc("HOST-B", "2020-10-15T13:18:02.000000Z", "bbbb0002-0000-0000-0000-000000000002", NULL,
             r"C:\Windows\System32\rundll32.exe", "", 3),
    ]
    ch = spawn_chains(evs)
    joined = [c for c in ch if len({e["record_id"] for e in c["events"]}) > 1]
    check("no chain joins processes through the all-zero parent GUID", not joined,
          f"{[(c['description'][:60], len(c['events']), c['computers']) for c in joined]}")
    check("no chain spans two hosts through it", not any(len(c["computers"]) > 1 for c in ch),
          f"{[c['computers'] for c in ch]}")

    print("=== 2. the braced all-zero GUID is unknown too ===")
    evs2 = [dict(e, event_data=dict(e["event_data"], ParentProcessGuid="{" + NULL + "}")) for e in evs]
    joined = [c for c in spawn_chains(evs2) if len(c["events"]) > 1]
    check("braced all-zero GUID links nothing", not joined, f"{len(joined)} chains")

    print("=== 3. a real parent links, braced or not ===")
    word = proc("HOST-C", "2021-03-01T10:00:00.000000Z", "{CCCC0001-0000-0000-0000-00000000000A}",
                "cccc0000-0000-0000-0000-000000000009",
                r"C:\Program Files\Microsoft Office\WINWORD.EXE", r"C:\Windows\explorer.exe", 10)
    shell = proc("HOST-C", "2021-03-01T10:00:05.000000Z", "cccc0002-0000-0000-0000-00000000000b",
                 "cccc0001-0000-0000-0000-00000000000a",
                 r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                 r"C:\Program Files\Microsoft Office\WINWORD.EXE", 11)
    ch = spawn_chains([word, shell])
    linked = [c for c in ch if {e["record_id"] for e in c["events"]} == {10, 11}]
    check("WINWORD -> powershell is one chain with both events (braced parent, unbraced child)",
          len(linked) == 1, f"{[(c['severity'], [e['record_id'] for e in c['events']]) for c in ch]}")
    check("…rated critical", bool(linked) and linked[0]["severity"] == "critical",
          linked[0]["severity"] if linked else "")

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
