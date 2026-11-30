"""Windows service paths are not "Non-System Path"; an AES service ticket is not Kerberoasting.

Gemini audit 4, GEM4-09 (reproduced by Claude): \\SystemRoot\\..., a relative
system32\\..., and quoted "C:\\Program Files\\..." / "C:\\Windows\\..." 7045
ImagePaths missed the system-path list, so Windows drivers and services were
HIGH-confidence "New Service: Non-System Path".  GEM4-10: every non-RC4,
non-machine 4769 was tagged Kerberoasting (T1558.003).

Synthetic events only.
Run: python tests/test_sigma_service_paths_kerberos.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def conf(ip):
    from evtx_tool.analysis.attack_mapping import enrich_and_summarize
    e = {"event_id": 7045, "provider": "Service Control Manager", "channel": "System", "computer": "H",
         "timestamp": "2024-01-01T00:00:00Z", "record_id": 1, "event_data": {"ServiceName": "s", "ImagePath": ip}}
    enrich_and_summarize([e])
    return [t.get("attack_confidence") for t in e["attack_tags"]]


def kerb(et):
    from evtx_tool.analysis.attack_mapping import enrich_and_summarize
    e = {"event_id": 4769, "provider": "Microsoft-Windows-Security-Auditing", "channel": "Security",
         "computer": "H", "timestamp": "2024-01-01T00:00:00Z", "record_id": 1,
         "event_data": {"ServiceName": "http/web", "TicketEncryptionType": et, "Status": "0x0"}}
    enrich_and_summarize([e])
    return [t["tid"] for t in e["attack_tags"]]


def main() -> int:
    for ip in (r"\SystemRoot\System32\drivers\x.sys", r"system32\DRIVERS\y.sys",
               r'"C:\Program Files\Vendor\svc.exe"', r'"C:\Windows\System32\svchost.exe" -k netsvcs'):
        check(f"system path is low: {ip}", conf(ip) == ["low"], conf(ip))
    for ip in (r"C:\Users\Public\x.exe", r'"C:\ProgramData\x.exe"'):
        check(f"other path stays high: {ip}", conf(ip) == ["high"], conf(ip))
    check("an AES (0x12) service ticket is not Kerberoasting", kerb("0x12") == [], kerb("0x12"))
    check("an RC4 (0x17) service ticket still is", kerb("0x17") == ["T1558.003"], kerb("0x17"))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
