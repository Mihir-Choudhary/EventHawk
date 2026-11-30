"""CLI times are kept when a saved date-only filter file is used too.

Gemini audit 4, GEM4-25 (reproduced by Claude): a GUI-saved filter with
"date_enabled" and no time, plus --date-from / --date-to with times (or a
--timeline-anchor), kept the date-only flag: the times were cut to whole days
and every event of those days passed.  A saved time-of-day filter cannot be
combined exactly with command-line times and is refused.

Synthetic events and a temp filter file.
Run: python tests/test_cli_date_only_file_times.py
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


def ev(ts):
    return {"event_id": 1, "channel": "C", "provider": "P", "computer": "H", "timestamp": ts, "record_id": 1,
            "event_data": {}}


def main() -> int:
    import click
    from evtx_tool.cli import _build_filter
    from evtx_tool.core.filters import passes_filter
    d = tempfile.mkdtemp(prefix="eh_clidate_")
    f = os.path.join(d, "f.json")
    with open(f, "w", encoding="utf-8") as fh:
        json.dump({"date_enabled": True, "time_enabled": False, "date_from": "2024-01-01T00:00:00",
                   "date_to": "2024-01-02T00:00:00"}, fh)
    fc = _build_filter((), (), "2024-01-01T10:00:00Z", "2024-01-01T11:00:00Z", (), (), (), (), "AND", (), f)
    inside = passes_filter(ev("2024-01-01T10:30:00.000000Z"), fc)
    outside = passes_filter(ev("2024-01-01T15:00:00.000000Z"), fc)
    check("an event inside the CLI times passes", inside)
    check("an event on the same day outside them does not", not outside, fc.get("date_from"))
    t = os.path.join(d, "t.json")
    with open(t, "w", encoding="utf-8") as fh:
        json.dump({"time_enabled": True, "date_enabled": False, "date_from": "2024-01-01T09:00:00",
                   "date_to": "2024-01-01T17:00:00"}, fh)
    try:
        _build_filter((), (), "2024-01-01T10:00:00Z", None, (), (), (), (), "AND", (), t)
        refused = False
    except click.UsageError:
        refused = True
    check("a time-of-day filter file with CLI times is refused", refused)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
