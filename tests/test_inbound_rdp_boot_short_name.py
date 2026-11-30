"""Inbound RDP: a reboot logged under the short name still ends the session.

Gemini audit 4 validation, VAL4-13 (reproduced by Claude): Inbound RDP keyed a
host by its Computer exactly.  When LocalSessionManager logged 21 / 23 as
"SRV01.corp.example" and the System log's Kernel-General 12 (the reboot) as
"SRV01", the reboot was missed and one "Completed" 2h 00m session was made
across it.  Hosts are now keyed as host_power keys them (one machine for its
short name and FQDN).

Synthetic events only.
Run: python tests/test_inbound_rdp_boot_short_name.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
LSM = "Microsoft-Windows-TerminalServices-LocalSessionManager"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def lsm(eid, ts, rid, host="SRV01.corp.example"):
    return {"event_id": eid, "channel": LSM + "/Operational", "provider": LSM, "computer": host,
            "timestamp": ts, "record_id": rid, "source_file": "LSM.evtx",
            "event_data": {"User": "CORP\\u1", "SessionID": "2", "Address": "198.51.100.20"}}


def main() -> int:
    from evtx_tool.analysis.inbound_rdp import build_inbound_sessions
    fields = lambda e: dict(e.get("event_data") or {})              # noqa: E731  (flat synthetic data)
    boot = {"event_id": 12, "channel": "System", "provider": "Microsoft-Windows-Kernel-General",
            "computer": "SRV01", "timestamp": "2024-01-01T09:00:00.000000Z", "record_id": 50,
            "source_file": "System.evtx", "event_data": {"StartTime": "2024-01-01T08:59:50.000000Z"}}
    evs = [lsm(21, "2024-01-01T08:00:00.000000Z", 1), boot, lsm(23, "2024-01-01T10:00:00.000000Z", 2)]
    rows = build_inbound_sessions(evs, fields)
    spans = [r for r in rows if r.get("start_ts", "Unavailable") != "Unavailable"
             and r.get("end_ts", "Unavailable") != "Unavailable"]
    check("no session spans the reboot", not spans, [(r["start_ts"], r["end_ts"], r["duration"]) for r in spans])
    check("the reboot is named on the session it cut", any("BOOT" in " ".join(map(str, r.get("flags") or []))
                                                            or "restart" in str(r).lower() for r in rows),
          [r.get("flags") for r in rows])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
