"""The correlator orders times by the instant, not the text (mixed UTC offsets).

Gemini audit 4, GEM4-57 (reproduced by Claude): min / max / sorted ran on the
timestamp text.  With "+09:00" and "Z" times mixed: a chain's first and last
seen were swapped, and one 4719 policy-change burst five minutes long was
split in two.  Times are now compared as instants.

Synthetic events.  Run: python tests/test_corr_mixed_offsets.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
SA = "Microsoft-Windows-Security-Auditing"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, ts, rid, **ed):
    return {"event_id": eid, "channel": "Security", "provider": SA, "computer": "H", "timestamp": ts,
            "record_id": rid, "source_file": "s.evtx", "event_data": ed}


def main() -> int:
    from evtx_tool.analysis.correlator import _chain, correlate
    c = _chain("x", "t", "Low", "d", [ev(1, "2024-01-01T15:00:00.000000+09:00", 1),      # 06:00Z
                                       ev(1, "2024-01-01T07:00:00.000000Z", 2)])         # 07:00Z
    check("first seen is the earlier instant", c["first_ts"].startswith("2024-01-01T15:00:00"), c["first_ts"])
    check("last seen is the later instant", c["last_ts"].startswith("2024-01-01T07:00:00"), c["last_ts"])
    burst = [ev(4624, "2024-01-01T05:50:00.000000Z", 1, LogonType="2", TargetUserName="adm"),
             ev(4719, "2024-01-01T15:00:00.000000+09:00", 2),                             # 06:00Z
             ev(4719, "2024-01-01T06:05:00.000000Z", 3),                                  # 06:05Z
             ev(4719, "2024-01-01T06:12:00.000000Z", 4)]                                  # 06:12Z
    n = sum(1 for ch in correlate(burst) if "4719" in str(ch.get("rule_name")) or "Policy" in str(ch.get("rule_name"))
            or "Clearing" in str(ch.get("rule_name")))
    chains = [ch["rule_name"] for ch in correlate(burst)]
    check("one 4719 burst stays one chain", n == 1, chains)
    ok = sum(1 for _, c2 in CHECKS if c2)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
