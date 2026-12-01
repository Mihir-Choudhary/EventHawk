"""The CLI table, its sorts and the TUI events panel take None fields; CLI sorts by instant.

Gemini audit 4, GEM4-122 (reproduced by Claude): an event dict with
timestamp, event_id or level_name set to None (a damaged or injected record:
the parsers always fill them) raised TypeError / AttributeError in the CLI
table and sorts and in the TUI events panel.  The CLI's time sorts also
compared text ("+05:30" after a later "Z"); they order by instant now.

Synthetic events.  Run: python tests/test_cli_tui_none_fields.py
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def runs(fn):
    try:
        fn()
        return True, ""
    except Exception as e:                                         # noqa: BLE001
        return False, repr(e)


def main() -> int:
    import evtx_tool.cli as cli
    from rich.console import Console
    from evtx_tool.tui import EVTXParserTUI
    bad = {"event_id": None, "level_name": None, "timestamp": None, "channel": None, "computer": None,
           "source_file": None, "event_data": None}
    ok, err = runs(lambda: cli._print_events_table([dict(bad)]))
    check("CLI events table", ok, err)
    evs = [{"timestamp": "2026-01-01T07:00:00.000000Z", "n": 0}, {"timestamp": None, "n": 1},
           {"timestamp": "2026-01-01T12:00:00+05:30", "n": 2}]
    ok, err = runs(lambda: sorted(evs, key=cli._BY_TIMESTAMP))
    check("CLI time sort with a None time", ok, err)
    if ok:
        order = [e["n"] for e in sorted(evs, key=cli._BY_TIMESTAMP)]
        check("CLI time sort orders by instant (06:30 UTC before 07:00 UTC)", order.index(2) < order.index(0), order)
    con = Console(file=io.StringIO(), width=140, color_system=None)
    ok, err = runs(lambda: con.print(EVTXParserTUI(console=con)._make_events_panel({"recent_events": [dict(bad)]})))
    check("TUI events panel", ok, err)
    n = sum(1 for _, c in CHECKS if c)
    print(f"\n{n}/{len(CHECKS)} checks passed")
    return 0 if n == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
