"""One unreadable time no longer leaves the correlator's sessions unsorted.

Gemini audit 4, GEM4-56 (reproduced by Claude): _LogonSessionIndex sorts the
logon events by time, but used the list as given when any time could not be
read (or naive and aware times were mixed).  One 4624 with a blank time on
another host was enough: on a healthy host a process started after the
logoff, but listed before it, was put in the session that logoff closed.
(Gemini's "1 false chain" did not reproduce: no rule fired either way; the
wrong session is in the index the chains are built from.)

Synthetic events only.
Run: python tests/test_corr_session_sort_blank_time.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, rid, comp="HOST-A", **ed):
    return {"event_id": eid, "channel": "Security", "provider": SA, "computer": comp, "timestamp": ts,
            "record_id": rid, "source_file": "s.evtx", "event_data": ed}


def joined(evs):
    """Sessions on HOST-A holding both the 10:05 logoff and the 10:10 process."""
    from evtx_tool.analysis.correlator import _LogonSessionIndex
    idx = _LogonSessionIndex(evs)
    return sum(1 for k, s in idx.sessions.items() if k.startswith("host-a|")
               and s.get("logoff") is not None and any(p["record_id"] == 3 for p in s["procs"]))


def main() -> int:
    healthy = [
        ev(4688, "2024-01-01T10:10:00.000000Z", 3, SubjectLogonId="0x555", NewProcessName=r"C:\x\tool.exe",
           SubjectUserName="alice"),
        ev(4634, "2024-01-01T10:05:00.000000Z", 2, TargetLogonId="0x555", TargetUserName="alice"),
        ev(4624, "2024-01-01T10:00:00.000000Z", 1, TargetLogonId="0x555", LogonType="3", TargetUserName="alice"),
    ]
    base = joined(healthy)
    check("healthy host alone: the process after the logoff is not in its session", base == 0, base)
    blank = ev(4624, "", 99, comp="HOST-B", TargetLogonId="0x999", LogonType="3", TargetUserName="bob")
    got = joined([blank] + healthy)
    check("one blank time on another host changes nothing", got == base, got)
    naive = ev(4624, "2024-01-01 09:00:00", 98, comp="HOST-C", TargetLogonId="0x998", LogonType="3",
               TargetUserName="carol")
    got = joined([naive] + healthy)
    check("a naive time on another host changes nothing", got == base, got)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
