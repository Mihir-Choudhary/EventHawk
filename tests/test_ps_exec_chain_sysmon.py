"""The "Suspicious Process Spawn -> PowerShell Execution" rule reads Sysmon 1 too.

Gemini audit GEM-02, confirmed: the rule read Security 4688 only, so on a host
that records process starts with Sysmon (Event ID 1: Image / ParentImage)
alone, PowerShell started by wmiprvse, mshta, Office... and followed by its
script block never made a chain.  Event ID 1 counts only from Sysmon (other
providers use ID 1, e.g. Kernel-General's time change), and a spawn logged by
both Security 4688 and Sysmon 1 is one chain, not two.

Synthetic events only.
Run: python tests/test_ps_exec_chain_sysmon.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
RULE = "Suspicious Process Spawn -> PowerShell Execution"
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WMI = r"C:\Windows\System32\wbem\WmiPrvSE.exe"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sysmon1(ts, rid, image=PS, parent=WMI, pid="4242", provider="Microsoft-Windows-Sysmon",
            channel="Microsoft-Windows-Sysmon/Operational"):
    return {"event_id": 1, "provider": provider, "channel": channel, "computer": "HOST1", "timestamp": ts,
            "record_id": rid, "source_file": "Sysmon.evtx",
            "event_data": {"Image": image, "ParentImage": parent, "ProcessId": pid,
                           "ProcessGuid": f"aaaa{rid:04d}-0000-0000-0000-000000000001",
                           "ParentProcessGuid": "bbbb0000-0000-0000-0000-000000000001"}}


def sec4688(ts, rid, pid="0x1092"):
    return {"event_id": 4688, "provider": "Microsoft-Windows-Security-Auditing", "channel": "Security",
            "computer": "HOST1", "timestamp": ts, "record_id": rid, "source_file": "Security.evtx",
            "event_data": {"NewProcessName": PS, "ParentProcessName": WMI, "NewProcessId": pid}}


def block(ts, rid):
    return {"event_id": 4104, "provider": "Microsoft-Windows-PowerShell",
            "channel": "Microsoft-Windows-PowerShell/Operational", "computer": "HOST1", "timestamp": ts,
            "record_id": rid, "source_file": "PowerShell.evtx", "event_data": {"ScriptBlockText": "Write-Output 1"}}


def chains(evs):
    from evtx_tool.analysis.correlator import correlate
    return [c for c in correlate(evs) if c["rule_name"] == RULE]


def main() -> int:
    print("=== Sysmon-only host ===")
    got = chains([sysmon1("2026-01-01T12:00:00.000000Z", 1), block("2026-01-01T12:00:05.000000Z", 2)])
    check("a Sysmon 1 spawn followed by its script block is a chain", len(got) == 1, str(len(got)))

    print("=== not a spawn ===")
    got = chains([sysmon1("2026-01-01T12:00:00.000000Z", 1, parent=r"C:\Windows\explorer.exe"),
                  block("2026-01-01T12:00:05.000000Z", 2)])
    check("explorer -> PowerShell (normal) is not a chain", not got, str(len(got)))
    got = chains([sysmon1("2026-01-01T12:00:00.000000Z", 1, provider="Microsoft-Windows-Kernel-General",
                          channel="System"), block("2026-01-01T12:00:05.000000Z", 2)])
    check("Event ID 1 from another provider is not a process start", not got, str(len(got)))
    got = chains([sysmon1("2026-01-01T12:00:10.000000Z", 1), block("2026-01-01T12:00:05.000000Z", 2)])
    check("a script block BEFORE the spawn is not its effect", not got, str(len(got)))

    print("=== logged twice: Security 4688 and Sysmon 1 ===")
    got = chains([sec4688("2026-01-01T12:00:00.100000Z", 10, pid="0x1092"),
                  sysmon1("2026-01-01T12:00:00.110000Z", 11, pid="4242"),
                  block("2026-01-01T12:00:05.000000Z", 12)])
    check("one spawn, two logs: one chain", len(got) == 1, str([len(c["events"]) for c in got]))
    got = chains([sec4688("2026-01-01T12:00:00.000000Z", 20), block("2026-01-01T12:00:05.000000Z", 21)])
    check("Security 4688 alone still makes its chain", len(got) == 1, str(len(got)))

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
