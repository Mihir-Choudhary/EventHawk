"""Logon sessions: an EventLog 6005 (service started) marks a boot; one boot's markers are one boundary.

Gemini audit 4, GEM4-112 (reproduced by Claude): only Security 4608 and
Kernel-General 12 ended a boot.  With only a System log's 6005 to show the
restart, a logon before it was paired with a logoff of the reused LogonId
after it: one session across a reboot.  6005 now marks a boot too.  The
markers of one boot (12, 4608, 6005 within seconds) are one boundary, so a
service logon between them is not cut from its own logoff.

Synthetic events.  Run: python tests/test_session_boot_6005.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
N = [0]
SEC = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, prov=SEC, chan="Security", **ed):
    N[0] += 1
    return {"event_id": eid, "timestamp": ts, "provider": prov, "channel": chan, "computer": "HOST-A.example",
            "source_file": f"C:\\case\\{chan}.evtx", "record_id": N[0], "event_record_id": N[0], "event_data": ed}


def logon(ts, lid):
    return ev(4624, ts, TargetLogonId=lid, TargetUserName="user1", TargetDomainName="HOST-A", LogonType="2")


def logoff(ts, lid):
    return ev(4634, ts, TargetLogonId=lid, TargetUserName="user1", TargetDomainName="HOST-A", LogonType="2")


def boot6005(ts):
    return ev(6005, ts, prov="EventLog", chan="System")


def pairs(sessions):
    return sorted((bool(s.get("logon_ev")), bool(s.get("logoff_ts"))) for s in sessions)


def main() -> int:
    from evtx_tool.analysis.logon_sessions import build_sessions
    a = build_sessions([logon("2026-01-01T10:00:00Z", "0x77"), boot6005("2026-01-02T08:00:00Z"),
                        logoff("2026-01-02T09:00:00Z", "0x77")])
    check("a 6005 between them: logon and logoff are not one session", pairs(a) == [(False, True), (True, False)],
          pairs(a))
    b = build_sessions([ev(12, "2026-01-02T08:00:00Z", prov="Microsoft-Windows-Kernel-General", chan="System"),
                        ev(4608, "2026-01-02T08:00:05Z"), logon("2026-01-02T08:00:08Z", "0x88"),
                        boot6005("2026-01-02T08:00:20Z"), logoff("2026-01-02T09:00:00Z", "0x88")])
    check("one boot's markers seconds apart: a logon between them keeps its logoff", pairs(b) == [(True, True)],
          pairs(b))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
