"""A failed logon after the success does not cancel "Brute Force -> Successful Logon".

Gemini audit 4, GEM4-15 (reproduced by Claude): five failures, a success,
then one more failure 5 s later gave no chain: the rule wanted the success
after the window's LAST failure.  It now wants a success after the fifth
failure, within 2 minutes of the failure before it.

Synthetic events only.
Run: python tests/test_brute_force_trailing_fail.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def e(eid, s, rid, ed):
    return {"event_id": eid, "provider": SA, "channel": "Security", "computer": "WS1",
            "timestamp": f"2024-01-01T10:{s // 60:02d}:{s % 60:02d}Z", "record_id": rid, "source_file": "S.evtx",
            "event_data": ed}


def main() -> int:
    from evtx_tool.analysis.correlator import correlate
    f = {"TargetUserName": "u1", "IpAddress": "198.51.100.5", "LogonType": "3"}
    fails = [e(4625, s, i, f) for i, s in enumerate(range(0, 41, 10))]
    ok = e(4624, 45, 10, dict(f, TargetLogonId="0x9"))
    late = e(4625, 50, 11, f)
    bf = lambda evs: [c for c in correlate(evs) if c["rule_name"].startswith("Brute Force")]   # noqa: E731
    check("five failures then a success: one chain", len(bf(fails + [ok])) == 1)
    got = bf(fails + [ok, late])
    check("…a failure after the success does not cancel it", len(got) == 1, len(got))
    check("…and the chain holds the five failures before it and the success",
          bool(got) and sorted(x["record_id"] for x in got[0]["events"]) == [0, 1, 2, 3, 4, 10],
          [sorted(x["record_id"] for x in c["events"]) for c in got])
    check("four failures then a success: no chain", not bf(fails[:4] + [ok]))
    far = e(4624, 300, 12, dict(f, TargetLogonId="0xa"))
    check("a success 4 min after the last failure: no chain", not bf(fails + [far]))
    ok_ = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok_}/{len(CHECKS)} checks passed")
    return 0 if ok_ == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
