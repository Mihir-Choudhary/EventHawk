"""Logon sessions: the builder as its own module (2.0 plan, Task 8).

The Process Dossier and Persistence need logon sessions without the dialog, so
the builder moved out of main_window.  Three synthetic collections with the
expected sessions written out by hand: a logon and its logoff; a logon with no
logoff; a LogonId reused after a reboot.  The same test runs on the code
before the move (through the dialog) and after (through the module).

Run: QT_QPA_PLATFORM=offscreen python tests/test_logon_sessions_module.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CHECKS = []
SEC, KG = "Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Kernel-General"
N = [0]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, prov=SEC, chan="Security", **ed):
    N[0] += 1
    return {"event_id": eid, "timestamp": ts, "provider": prov, "channel": chan, "computer": "HOST-A.example",
            "source_file": f"C:\\case\\{chan}.evtx", "record_id": N[0], "event_record_id": N[0], "event_data": ed}


def logon(ts, lid, typ="2"):
    return ev(4624, ts, TargetLogonId=lid, TargetUserName="user1", TargetDomainName="HOST-A", LogonType=typ)


def logoff(ts, lid):
    return ev(4634, ts, TargetLogonId=lid, TargetUserName="user1", TargetDomainName="HOST-A", LogonType="2")


def build(events):
    try:
        from evtx_tool.analysis.logon_sessions import build_sessions
        return build_sessions(events), "module"
    except ImportError:
        from PySide6.QtWidgets import QApplication
        QApplication.instance() or QApplication([])
        from evtx_tool.gui.main_window import _LogonSessionDialog as D
        return D._build_sessions(D.__new__(D), events), "dialog"


def main() -> int:
    rows, via = build([logon("2026-01-05T10:00:00.000000Z", "0x1001"),
                       logoff("2026-01-05T10:05:30.000000Z", "0x1001")])
    print(f"  (built through the {via})")
    s = [r for r in rows if r["lid"] == "0x1001"]
    check("logon + logoff: one session", len(s) == 1, len(s))
    check("its duration is logoff - logon", s and s[0]["duration"] == "5m 30s", s and s[0]["duration"])
    check("type and user", s and s[0]["logon_type"] == "2" and s[0]["user"].lower().endswith("user1"),
          s and (s[0]["logon_type"], s[0]["user"]))

    if via == "module":
        from evtx_tool.analysis.logon_sessions import session_for
        hit = session_for(rows, "host-a.example.", "0x1001", "2026-01-05T10:02:00Z")
        check("session_for finds the session covering a time", hit is not None and hit["lid"] == "0x1001")
        check("... and nothing after its scope", session_for(rows, "HOST-A.example", "0x1001",
                                                             "2026-01-05T11:00:00Z") is None)
    rows, _ = build([logon("2026-01-05T11:00:00.000000Z", "0x2002")])
    s = [r for r in rows if r["lid"] == "0x2002"]
    check("no logoff: duration Unavailable, never a number",
          len(s) == 1 and s[0]["duration"] == "Unavailable (no logoff in log)", s and s[0]["duration"])

    rows, _ = build([logon("2026-01-05T12:00:00.000000Z", "0x3003"),
                     ev(12, "2026-01-05T12:10:00.000000Z", KG, "System", StartTime="2026-01-05T12:10:00.000000Z"),
                     logon("2026-01-05T12:20:00.000000Z", "0x3003"),
                     logoff("2026-01-05T12:30:00.000000Z", "0x3003")])
    s = sorted((r for r in rows if r["lid"] == "0x3003"), key=lambda r: r["start_ts"])
    check("a LogonId reused after a reboot: two sessions", len(s) == 2, len(s))
    check("the first has no logoff of its own", s and s[0]["duration"].startswith("Unavailable"),
          s and s[0]["duration"])
    check("the second pairs with the logoff", len(s) == 2 and s[1]["duration"] == "10m 0s",
          len(s) == 2 and s[1]["duration"])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
