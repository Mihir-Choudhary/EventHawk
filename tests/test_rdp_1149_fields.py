"""An RDP authentication (RemoteConnectionManager 1149) row names its user, address and time.

Claude audit 4:
- L1-02 (High): every 1149 became a blank "Detected" row: User, Remote Host,
  Remote IP and the time empty (all 44 in the public attack samples).  1149
  carries the user, domain and source address in Param1-Param3, which the
  row builder never read.
- L1-03 (Medium): a row of events that cannot be paired (1149, LSM 41...)
  showed no time and did not name its event.  It still has no Start/End (an
  authentication is not a session start), but its Evidence names the event
  and when it was observed.

Synthetic events (documentation address).
Run: python tests/test_rdp_1149_fields.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
RCM = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.inbound_rdp import build_inbound_sessions
    ev = {"event_id": 1149, "channel": RCM, "provider": "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
          "computer": "SRV1", "timestamp": "2024-03-01T10:15:30.123456Z", "record_id": 7,
          "source_file": "RCM.evtx",
          "event_data": {"Param1": "analyst", "Param2": "LAB", "Param3": "198.51.100.23"}}
    rows = build_inbound_sessions([ev], lambda e: e.get("event_data") or {})
    check("one row", len(rows) == 1, str(len(rows)))
    r = rows[0] if rows else {}
    check("the user is named (domain\\user)", r.get("user") == "LAB\\analyst", r.get("user"))
    check("the source address is the Remote IP", r.get("remote_ip") == "198.51.100.23", r.get("remote_ip"))
    check("…and the Remote Host", r.get("remote_host") == "198.51.100.23", r.get("remote_host"))
    check("no Start is invented (an authentication is not a session start)", r.get("start_ts") in ("", None, "Unavailable"), r.get("start_ts"))
    ev_txt = str(r.get("evidence", ""))
    check("the Evidence names the event and when it was observed",
          "1149" in ev_txt and "2024-03-01 10:15:30" in ev_txt, ev_txt)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
