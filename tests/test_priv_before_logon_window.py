"""A 4672 written just before its 4624 joins that logon; Logon IDs compare as numbers.

Gemini audit 4 validation (reproduced by Claude):
  VAL4-10: Windows writes the 4672 (special privileges) up to ~3.3 s BEFORE
           the 4624 of the same logon (17 of 99 real privilege chains).
           Logon Sessions merged it only within the same whole second, so a
           4672 at .999 and its 4624 at .001 of the next second were two rows:
           a "no logon in log" row holding the dangerous privilege and the
           real logon showing none (8 real logons).  The correlator moved it
           only within 1 s.  Both now take a 4672 up to 5 s before.
           "0x4F120", "0x4f120" and "0x0004f120" were three sessions; Logon IDs
           now pair as numbers (the logged text is kept for display).
  VAL4-02: an orphan 4634 (its 4624 before the log began) made a later 4624
           reusing the Logon ID join the closed session, and its 4672 / 4688
           were split off: 0 chains.  (Fixed by the GEM4-01 change in
           4eb4616; pinned here.)

Synthetic events only.
Run: python tests/test_priv_before_logon_window.py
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


def sec(eid, ts, **ed):
    N[0] += 1
    return {"event_id": eid, "channel": "Security", "provider": SA, "computer": "HOST-A", "timestamp": ts,
            "record_id": N[0], "source_file": "Security.evtx", "event_data": ed}


def logon(ts, lid, **kw):
    return sec(4624, ts, TargetLogonId=lid, LogonType="3", TargetUserName="u1", TargetDomainName="D",
               IpAddress="198.51.100.7", **kw)


def priv(ts, lid):
    return sec(4672, ts, SubjectLogonId=lid, SubjectUserName="u1", PrivilegeList="SeDebugPrivilege")


def main() -> int:
    from evtx_tool.analysis.logon_sessions import build_sessions
    from evtx_tool.analysis.correlator import _LogonSessionIndex
    for gap, p_ts, l_ts in (("2 ms across a second", "2024-01-01T10:00:00.999000Z", "2024-01-01T10:00:01.001000Z"),
                            ("3.3 s", "2024-01-01T10:00:00.000000Z", "2024-01-01T10:00:03.300000Z")):
        evs = [priv(p_ts, "0x777"), logon(l_ts, "0x777")]
        ss = build_sessions(evs)
        check(f"Logon Sessions, 4672 {gap} before: one session, with the privilege",
              len(ss) == 1 and ss[0]["priv_count"] == 1 and ss[0]["has_dangerous"],
              [(s["start_ts"], s["priv_count"]) for s in ss])
        idx = _LogonSessionIndex(evs)
        with_logon = [s for s in idx.sessions.values() if s["logon"] is not None]
        check(f"Correlator, 4672 {gap} before: it joins the logon",
              len(with_logon) == 1 and len(with_logon[0]["privs"]) == 1, [len(s["privs"]) for s in with_logon])
    evs = [priv("2024-01-01T09:59:50.000000Z", "0x778"), logon("2024-01-01T10:00:00.000000Z", "0x778")]
    ss = build_sessions(evs)
    check("Logon Sessions, a 4672 10 s before is not this logon's", len(ss) == 2, len(ss))
    evs = [logon("2024-01-01T10:00:00.000000Z", "0x4F120"), priv("2024-01-01T10:00:00.000000Z", "0x4f120"),
           sec(4634, "2024-01-01T10:30:00.000000Z", TargetLogonId="0x0004f120", TargetUserName="u1")]
    ss = build_sessions(evs)
    check("Logon IDs differing in case and zero padding are one session",
          len(ss) == 1 and ss[0]["priv_count"] == 1 and ss[0]["logoff_ts"], [(s["lid"], s["priv_count"]) for s in ss])
    check("the session keeps the logged Logon ID text", len(ss) == 1 and ss[0]["lid"] == "0x4F120",
          [s["lid"] for s in ss])
    # VAL4-02
    from evtx_tool.analysis.correlator import correlate
    evs = [sec(4634, "2024-01-01T09:00:00.000000Z", TargetLogonId="0x9999", TargetUserName="old"),
           logon("2024-01-01T10:00:00.000000Z", "0x9999"),
           priv("2024-01-01T10:00:00.100000Z", "0x9999")]
    chains = [c for c in correlate(evs) if "Privilege" in c["rule_name"] or "Dangerous" in c["rule_name"]]
    check("VAL4-02: an orphan 4634 before a reused Logon ID does not hide the new logon's privileges",
          len(chains) >= 1, [c["rule_name"] for c in correlate(evs)])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
