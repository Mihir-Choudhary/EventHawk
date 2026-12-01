"""HTML report: IOC First/Last Seen keep their seconds and say UTC; chain times say UTC.

Claude audit 4, L5-19 (reproduced): IOC times were cut to the minute
("2026-01-01 10:00") and neither they nor the chain times named their zone.

Synthetic data.  Run: python tests/test_html_report_ioc_times.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.output.exporters import export_html
    ev = {"event_id": 1, "record_id": 1, "timestamp": "2026-01-01T10:00:00Z", "source_file": "s.evtx",
          "computer": "H", "channel": "System", "event_data": {}}
    iocs = {"domains": [{"value": "synth.example", "count": 1, "score": 10,
                         "first_seen": "2026-01-01T10:00:37.000000Z", "last_seen": "2026-01-01T10:05:59.000000Z"}]}
    chains = [{"rule_name": "probe", "severity": "low", "tactic": "Execution", "description": "d",
               "first_ts": "2026-01-01T10:00:00Z", "last_ts": "2026-01-01T10:01:00Z", "event_count": 1,
               "computers": ["H"], "users": [], "events": [ev]}]
    p = os.path.join(tempfile.mkdtemp(prefix="eh_htmlt_"), "r.html")
    export_html([ev], p, iocs=iocs, chains=chains)
    html = open(p, encoding="utf-8").read()
    check("IOC first seen keeps its seconds", "2026-01-01 10:00:37" in html)
    check("IOC columns say UTC", "First Seen (UTC)" in html and "Last Seen (UTC)" in html)
    check("chain time says UTC", "Time (UTC):" in html)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
