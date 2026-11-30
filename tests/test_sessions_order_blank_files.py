"""Logon sessions pair in time order, and a blank Computer is one host per file.

Gemini audit 4 (reproduced by Claude):
  GEM4-68: events were paired in the order they were loaded.  With an archive
           loaded after the active log, a later logon came first, the earlier
           one became the "next" session, and the later session's scope ended
           before it started: Filter to Selected Session showed 0 rows.
  GEM4-63: a blank <Computer/> made every file one host: a logon in one file
           and a logoff in another were paired, and identical records in two
           files collapsed as copies.  The process index keys a blank
           Computer per file; sessions now do the same.

Synthetic events only.
Run: python tests/test_sessions_order_blank_files.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"
N = [0]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def sec(eid, ts, host="HOST-A", src=r"C:\case\Security.evtx", rid=None, **ed):
    N[0] += 1
    return {"event_id": eid, "channel": "Security", "provider": SA, "computer": host, "timestamp": ts,
            "record_id": rid if rid is not None else N[0], "source_file": src, "event_data": ed}


def main() -> int:
    from evtx_tool.analysis.logon_sessions import build_sessions

    # GEM4-68: the later session is loaded first.
    late = sec(4624, "2024-01-01T12:00:00.000000Z", TargetLogonId="0x55", LogonType="2", TargetUserName="b")
    early = sec(4624, "2024-01-01T10:00:00.000000Z", TargetLogonId="0x55", LogonType="2", TargetUserName="a")
    ss = sorted(build_sessions([late, early]), key=lambda s: s["start_ts"])
    bad = [s for s in ss if s["scope_end_ts"] and s["scope_end_ts"] < s["scope_start_ts"]]
    check("no session's scope ends before it starts", not bad,
          [(s["scope_start_ts"], s["scope_end_ts"]) for s in ss])
    check("the earlier session ends where the later starts",
          len(ss) == 2 and ss[0]["scope_end_ts"] == "2024-01-01 12:00:00", [s["scope_end_ts"] for s in ss])
    # a logoff loaded before its logon still closes it
    off = sec(4634, "2024-01-01T10:30:00.000000Z", TargetLogonId="0x66", TargetUserName="a")
    on = sec(4624, "2024-01-01T10:00:00.000000Z", TargetLogonId="0x66", LogonType="2", TargetUserName="a")
    ss = build_sessions([off, on])
    check("a logoff loaded first still pairs with its logon",
          len(ss) == 1 and ss[0]["logoff_ts"].startswith("2024-01-01T10:30"), [s["logoff_ts"] for s in ss])

    # GEM4-63: blank Computer in two files.
    f1, f2 = r"C:\case\Host1\Security.evtx", r"C:\case\Host2\Security.evtx"
    on1 = sec(4624, "2024-01-01T10:00:00.000000Z", host="", src=f1, rid=1, TargetLogonId="0x3e7f",
              LogonType="2", TargetUserName="a")
    on2 = dict(on1, source_file=f2)
    ss = build_sessions([on1, on2])
    check("identical records in two blank-Computer files are two sessions", len(ss) == 2, len(ss))
    off2 = sec(4634, "2024-01-01T10:30:00.000000Z", host="", src=f2, TargetLogonId="0x3e7f", TargetUserName="a")
    ss = build_sessions([on1, off2])
    paired = [s for s in ss if s["logon_ev"] is not None and s["logoff_ts"]]
    check("a logoff in another blank-Computer file does not close the logon", not paired, len(paired))
    off1 = dict(off2, source_file=f1, record_id=999)
    ss = build_sessions([on1, off1])
    check("a logoff in the same blank-Computer file does", len(ss) == 1 and ss[0]["logoff_ts"], len(ss))
    # one file loaded twice is still one copy
    ss = build_sessions([on1, dict(on1)])
    check("the same file's record loaded twice is one session", len(ss) == 1, len(ss))

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
