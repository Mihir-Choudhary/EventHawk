"""The CLI refuses a date range whose start is after its end.

Gemini audit 4, GEM4-86 (reproduced by Claude): --date-from 2026-02-01 with
--date-to 2026-01-01 matched nothing and exited 0 ("0 events matched"), as if
the logs held nothing in range.  It is refused, as a high-to-low Event ID
range is.

Run: python tests/test_cli_inverted_dates.py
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


def refused(*dates, filter_file=None):
    import click
    from evtx_tool.cli import _build_filter
    try:
        _build_filter((), (), dates[0], dates[1], (), (), (), (), "AND", (), filter_file)
        return False
    except click.UsageError:            # BadParameter is a UsageError
        return True


def main() -> int:
    check("start after end is refused", refused("2026-02-01T00:00:00", "2026-01-01T00:00:00"))
    check("start equal to end is kept", not refused("2026-01-01T00:00:00", "2026-01-01T00:00:00"))
    check("a normal range is kept", not refused("2026-01-01T00:00:00", "2026-02-01T00:00:00"))
    f = os.path.join(tempfile.mkdtemp(prefix="eh_inv_"), "f.json")
    with open(f, "w", encoding="utf-8") as fh:
        json.dump({"date_enabled": True, "time_enabled": True, "date_to": "2026-01-01T00:00:00Z"}, fh)
    check("a CLI start after the filter file's end is refused", refused("2026-02-01T00:00:00", None, filter_file=f))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
