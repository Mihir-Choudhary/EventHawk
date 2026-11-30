"""Sentinel's CSV lists critical (Tier 4) alerts first.

Gemini audit 4, GEM4-22 (confirmed by Claude): the CSV sorted by tier
ascending, so Tier 3 rows came before the critical Tier 4 ones; and
`sentinel analyze --report out.csv` wrote JSON into the .csv file (the CLI
part is a one-line dispatch, checked by reading it).

Synthetic scored events only.
Run: python tests/test_sentinel_csv_order.py
"""
import csv
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def scored(cmd, tier, score):
    from sentinel.models import NormalizedEvent, RawEvent, ScoredEvent
    raw = RawEvent(timestamp=datetime(2024, 6, 1, 12, 0, 0, tzinfo=timezone.utc), host="HOST1",
                   event_id=4688, process_guid="", pid=1000, ppid=4, parent_guid="",
                   process_name="cmd.exe", process_path="C:\\Windows\\cmd.exe",
                   parent_name="explorer.exe", parent_path="C:\\Windows\\explorer.exe",
                   cmdline=cmd, user="SYSTEM", integrity_level="High", image_hash="",
                   attck_tags=[], flags=set())
    n = NormalizedEvent(raw=raw, proc_norm="cmd.exe", parent_norm="explorer.exe",
                        cmdline_norm=cmd, ancestry_chain=["cmd.exe", "explorer.exe"])
    return ScoredEvent(normalized=n, surprisal_cmdline=1.0, surprisal_lineage=1.0,
                       trie_depth_score=0.5, ppid_flag=0.0, host_drift=0.1,
                       composite=score, tier=tier, justification_text="")


def main() -> int:
    from sentinel.models import BaselineMeta
    from sentinel.report.generator import generate_csv_report
    meta = BaselineMeta(host="HOST1", start_ts="2024-01-01T00:00:00+00:00",
                        end_ts="2024-01-07T00:00:00+00:00", stability_score=0.85,
                        event_count=10, build_ts="2024-01-07T12:00:00+00:00",
                        tier_boundaries={"suppress_max": 20.0, "aggregate_max": 45.0,
                                         "highlight_max": 70.0},
                        baseline_process_dist={}, input_file_hashes={})
    evs = [scored("t3 low", 3, 50.0), scored("t4 high", 4, 95.0), scored("t3 high", 3, 69.0),
           scored("t4 low", 4, 71.0)]
    out = Path(tempfile.mkdtemp(prefix="eh_sentord_")) / "r.csv"
    generate_csv_report(evs, {}, meta, out)
    with open(out, encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    order = [r["cmdline_raw"] for r in rows]
    check("Tier 4 first, each tier by score", order == ["t4 high", "t4 low", "t3 high", "t3 low"], order)
    src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sentinel", "cli.py"),
               encoding="utf-8").read()
    check("the CLI writes a .csv report as CSV", "generate_csv_report(scored, metrics, meta, report_path)" in src)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
