"""System Activity: a logged shutdown followed by a start that reports Kernel-Power 41 says both.

Gemini audit 4, GEM4-116 (reproduced by Claude): when a Kernel-General 13
(shutdown) came before a start whose boot also logged Kernel-Power 41,
System Activity drew a plain "Shut down" period and dropped the 41, while
Host Power marked that restart unexpected.  The period now says Windows
reported the shutdown as unexpected, and names the record.

Synthetic events.  Run: python tests/test_system_activity_shutdown_and_41.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
KG = "Microsoft-Windows-Kernel-General"
KP = "Microsoft-Windows-Kernel-Power"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def e(eid, prov, ts, rid, **ed):
    return {"event_id": eid, "channel": "System", "provider": prov, "computer": "PC1", "timestamp": ts,
            "record_id": rid, "source_file": "System.evtx", "event_data": ed}


def main() -> int:
    from evtx_tool.analysis.system_activity import build
    evs = [e(12, KG, "2024-01-01T08:00:00.000000Z", 1, StartTime="2024-01-01T07:59:58.000000Z"),
           e(13, KG, "2024-01-01T18:00:00.000000Z", 2, StopTime="2024-01-01T18:00:00.000000Z"),
           e(12, KG, "2024-01-02T08:00:00.000000Z", 3, StartTime="2024-01-02T07:59:58.000000Z"),
           e(41, KP, "2024-01-02T08:00:05.000000Z", 4, BugcheckCode="0")]
    res = build(evs)
    off = [r for r in res["rows"] if r["layer"] == "Power" and r["end"] is not None
           and str(r["end"])[:10] == "2024-01-02" and r["state"] != "On"]
    check("one period before the second start (not vacuous)", len(off) == 1, [(r["state"], r["start"]) for r in off])
    notes = off[0]["notes"] if off else ""
    text = (off[0]["state"] + " " + (notes if isinstance(notes, str) else " ".join(notes))) if off else ""
    check("it says Windows reported the shutdown as unexpected (Kernel-Power 41)",
          "unexpected" in text.lower() and "41" in text, text[:200])
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
