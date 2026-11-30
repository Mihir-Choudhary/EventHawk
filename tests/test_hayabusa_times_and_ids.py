"""Hayabusa detections get real UTC times (in order) and numeric IDs.

Gemini audit 4, GEM4-23 (reproduced by Claude): Hayabusa writes
"YYYY-MM-DD HH:MM:SS.fff +HH:MM".  Compared as text, an event at 10:00
+05:30 (04:30 UTC) came after one at 05:00 +00:00, so first / last seen and
the chain order were wrong; parse_event_ts read the string as nothing; and
EventID / RecordID mixed "4624" and 4624, which crashed sorting.

Synthetic Hayabusa-shaped output only.
Run: python tests/test_hayabusa_times_and_ids.py
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.hayabusa_runner import parse_hayabusa_jsonl
    from evtx_tool.core.time_window import parse_event_ts
    p = os.path.join(tempfile.mkdtemp(prefix="eh_haytime_"), "o.jsonl")
    with open(p, "w", encoding="utf-8") as fh:
        for ts, eid, rid in (("2024-01-01 10:00:00.000 +05:30", "4624", "7"),     # 04:30 UTC
                             ("2024-01-01 05:00:00.000 +00:00", 4624, 8)):        # 05:00 UTC
            fh.write(json.dumps({"Timestamp": ts, "RuleTitle": "Synthetic rule", "Level": "med", "Computer": "H",
                                 "Channel": "Security", "EventID": eid, "RecordID": rid,
                                 "Details": "synthetic"}) + "\n")
    chains = parse_hayabusa_jsonl(p, problems=[])
    c = chains[0] if chains else {}
    check("first seen is the earlier instant (04:30 UTC)", str(c.get("first_ts", "")).startswith("2024-01-01T04:30"),
          c.get("first_ts"))
    check("last seen is the later one (05:00 UTC)", str(c.get("last_ts", "")).startswith("2024-01-01T05:00"),
          c.get("last_ts"))
    evs = c.get("events") or []
    check("the event times parse", evs and all(parse_event_ts(e["timestamp"]) is not None for e in evs),
          [e.get("timestamp") for e in evs])
    check("Event IDs and record IDs are numbers", evs and all(isinstance(e["event_id"], int) and
                                                             isinstance(e["record_id"], int) for e in evs),
          [(type(e["event_id"]).__name__, type(e["record_id"]).__name__) for e in evs])
    ok = sum(1 for _, c2 in CHECKS if c2)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
