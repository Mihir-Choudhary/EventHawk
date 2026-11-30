"""The live TUI keeps Event ID and Key Data visible at 80-160 columns.

Gemini audit 4, GEM4-89 (reproduced by Claude): the events table had fixed
widths adding up to about 125 characters with borders, and Key Data took
what was left: at 80, 100 and 120 columns Key Data was 0 wide (absent), and
at 80 the Event ID was blank too.  The table now leaves out Source File,
Computer and Channel, in that order, as the terminal narrows; the time,
Event ID and Key Data always show.

Run: python tests/test_tui_events_width.py
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from rich.console import Console
    from evtx_tool.tui import EVTXParserTUI
    ev = {"event_id": 4688, "level_name": "Information", "timestamp": "2024-01-01T10:00:00.000000Z",
          "channel": "Security", "computer": "WS-SYNTH-01", "source_file": "C:\\x\\Security.evtx",
          "event_data": {"NewProcessName": "C:\\Windows\\System32\\keydatamarker.exe",
                         "CommandLine": "keydatamarker.exe /x"}}
    for width in (80, 100, 120, 160):
        buf = io.StringIO()
        con = Console(file=buf, width=width, force_terminal=False, color_system=None)
        tui = EVTXParserTUI(console=con)
        con.print(tui._make_events_panel({"recent_events": [ev]}))
        out = buf.getvalue()
        check(f"{width} columns: the Event ID shows", "4688" in out, "")
        check(f"{width} columns: Key Data shows", "keydatama" in out, out.splitlines()[3:5] if not
              "keydatama" in out else "")
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
