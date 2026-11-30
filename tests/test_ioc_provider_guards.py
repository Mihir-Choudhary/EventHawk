"""IOC branches for an Event ID read only the provider that defines it.

Gemini audit 4 validation, VAL4-15 (reproduced by Claude): only Sysmon 22 and
BITS checked the provider.  An application writing EID 1 / 7 / 17 / 4698 with
fields named Image, CommandLine, ImageLoaded, PipeName or TaskName gave
processes, command lines, URLs, domains, DLLs, pipes and tasks as if Sysmon /
Security had logged them (3,110 real Application / System events went down
those branches).  The Event-ID branches now need the defining provider, as
ATT&CK does (attack_mapping.provider_defines).  Fields that are the same in any
log (users, IP addresses, hashes) are still read.

Synthetic events only.
Run: python tests/test_ioc_provider_guards.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, prov, rid, **ed):
    return {"event_id": eid, "channel": "Application", "provider": prov, "computer": "H",
            "timestamp": "2024-01-01T10:00:00Z", "record_id": rid, "source_file": "App.evtx", "event_data": ed}


def vals(res, key):
    return [e["value"] for e in res.get(key, [])]


def main() -> int:
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    app = [ev(1, "CustomApp", 1, Image=r"C:\fake\tool.exe", CommandLine="tool.exe http://example-synthetic.test/x"),
           ev(7, "CustomApp", 2, ImageLoaded=r"C:\fake\lib.dll"),
           ev(17, "CustomApp", 3, PipeName=r"\fakepipe"),
           ev(4698, "CustomApp", 4, TaskName=r"\FakeTask"),
           ev(4624, "CustomApp", 5, TargetUserName="appuser", IpAddress="198.51.100.44")]
    r = extract_iocs(app)
    check("an application's EID 1 gives no process", not vals(r, "processes"), vals(r, "processes"))
    check("... and no command line", not vals(r, "commandlines"), vals(r, "commandlines"))
    check("an application's EID 7 gives no DLL", not vals(r, "dlls"), vals(r, "dlls"))
    check("an application's EID 17 gives no named pipe", not vals(r, "named_pipes"), vals(r, "named_pipes"))
    check("an application's EID 4698 gives no task", not vals(r, "tasks"), vals(r, "tasks"))
    check("users and IP addresses are still read from any log",
          "appuser" in vals(r, "users") and "198.51.100.44" in vals(r, "ipv4"), (vals(r, "users"), vals(r, "ipv4")))
    sysmon = [ev(1, "Microsoft-Windows-Sysmon", 11, Image=r"C:\fake\tool.exe", CommandLine="tool.exe /x"),
              ev(7, "Microsoft-Windows-Sysmon", 12, ImageLoaded=r"C:\fake\lib.dll")]
    r = extract_iocs(sysmon)
    check("Sysmon's own EID 1 and 7 are still read", vals(r, "processes") and vals(r, "dlls"),
          (vals(r, "processes"), vals(r, "dlls")))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
