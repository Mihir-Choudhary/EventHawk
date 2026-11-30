"""An end stamped before its start keeps the boot / next-start bound of the lifetime.

Gemini audit 4, GEM4-66 (reproduced by Claude): a process whose end is
stamped before its start (the clock was changed; L3-01 keeps that end as
evidence) got NO bound at all, so it stayed "alive" forever: across a reboot
that reused its PID, its children were ambiguous between it and the new
process (20 of 20 such processes on a real domain controller).  It keeps the
bound it would have without that end: the next boot, or the PID's next start.

Synthetic events.  Run: python tests/test_end_before_start_keeps_bound.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
BS = chr(92)
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def T(m):
    return f"2026-01-05T10:{m:02d}:00.000000Z"


def sec(eid, m, rid, **ed):
    return {"provider": SA, "event_id": eid, "timestamp": T(m), "computer": "HOST-A", "channel": "Security",
            "record_id": rid, "source_file": "s.evtx", "event_data": ed}


def main() -> int:
    from evtx_tool.analysis import process_index as P
    old = "C:" + BS + "old.exe"
    sy = {"provider": "Microsoft-Windows-Sysmon", "channel": "Microsoft-Windows-Sysmon/Operational",
          "computer": "HOST-A", "source_file": "y.evtx"}
    g = "{00000000-0000-0000-0000-0000000000a1}"
    evs = [dict(sy, event_id=1, timestamp=T(10), record_id=1,
                event_data={"ProcessGuid": g, "ProcessId": "500", "Image": old, "LogonId": "0x1"}),
           dict(sy, event_id=5, timestamp=T(5), record_id=2,                           # end before start (by GUID)
                event_data={"ProcessGuid": g, "ProcessId": "500", "Image": old}),
           sec(4608, 20, 3),                                                          # reboot
           sec(4688, 30, 4, NewProcessId="0x1f4", NewProcessName="C:" + BS + "new.exe", ProcessId="0x10",
               SubjectLogonId="0x1"),
           sec(4688, 40, 5, NewProcessId="0x3e7", NewProcessName="C:" + BS + "child.exe", ProcessId="0x1f4",
               SubjectLogonId="0x1")]
    idx = P.build(evs)
    a = next(n for n in idx.nodes.values() if n.image == old)
    c = next(n for n in idx.nodes.values() if n.image.endswith("child.exe"))
    check("the old process is bounded by the reboot", a.alive_until is not None and a.alive_until.startswith(T(20)[:16]),
          (a.alive_until, a.end_bound))
    check("only the new process is alive with that PID at 10:40", len(idx.alive(a.host, 500, T(40))) == 1,
          len(idx.alive(a.host, 500, T(40))))
    par = idx.nodes.get(c.parent_ref) if c.parent_ref else None
    check("the child's parent is the new process, not ambiguous", par is not None and par.image.endswith("new.exe")
          and not c.ambiguous_parent, (par and par.image, len(c.ambiguous_parent)))
    check("the end stamped before the start is still kept as evidence", a.end is not None and a.end_ev is not None)
    ok = sum(1 for _, c2 in CHECKS if c2)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
