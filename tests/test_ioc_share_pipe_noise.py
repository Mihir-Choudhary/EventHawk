"""Default shares and system pipes are matched by their last part, as the noise lists mean.

Gemini audit 4, GEM4-45 (reproduced by Claude): the share and pipe noise
lists held "ipc$" and "\\lsass", but 5140 / 5145 log a share as "\\\\*\\IPC$" and
Sysmon logs a pipe as "\\Device\\NamedPipe\\lsass": the exact comparison never
matched, and the Shares tab was all default admin shares.  The last part of
the name is compared now; any other share or pipe is still listed.

Synthetic events.  Run: python tests/test_ioc_share_pipe_noise.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
BS = chr(92)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.ioc_extractor import extract_iocs
    sa, sy = "Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Sysmon"
    evs = []
    for i, share in enumerate((BS * 2 + "*" + BS + "IPC$", BS * 2 + "*" + BS + "C$", BS * 2 + "*" + BS + "ADMIN$",
                               BS * 2 + "*" + BS + "Finance"), 1):
        evs.append({"event_id": 5140, "channel": "Security", "provider": sa, "computer": "H", "record_id": i,
                    "timestamp": "2024-01-01T10:00:00Z", "source_file": "s.evtx",
                    "event_data": {"ShareName": share, "IpAddress": "198.51.100.8"}})
    for i, pipe in enumerate((BS + "Device" + BS + "NamedPipe" + BS + "lsass", BS + "lsass",
                              BS + "Device" + BS + "NamedPipe" + BS + "evilpipe"), 10):
        evs.append({"event_id": 17, "channel": "Microsoft-Windows-Sysmon/Operational", "provider": sy,
                    "computer": "H", "record_id": i, "timestamp": "2024-01-01T10:00:00Z", "source_file": "y.evtx",
                    "event_data": {"PipeName": pipe, "Image": "C:" + BS + "x.exe"}})
    r = extract_iocs(evs)
    shares = [e["value"] for e in r["shares"]]
    pipes = [e["value"] for e in r["named_pipes"]]
    check("default admin shares are left out", not any(s.upper().endswith(("IPC$", "C$", "ADMIN$")) for s in shares),
          shares)
    check("another share is still listed", any(s.endswith("Finance") for s in shares), shares)
    check("a system pipe under \\Device\\NamedPipe is left out", not any(p.lower().endswith("lsass") for p in pipes),
          pipes)
    check("another pipe is still listed", any(p.endswith("evilpipe") for p in pipes), pipes)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
