"""Remote access: "Filter to Session" on an outbound RDP row reaches every copy of its log.

Claude audit 4, L1-06 (reproduced): with the same RDPClient log loaded from
four folders, an outbound row named the four files in Source Log, but its
filter keys came from the de-duplicated events, so the filter showed one
copy's events (5 of 20 in the grid).  Inbound rows reached every copy.  The
copies' keys are now part of the row's filter.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ra_filter_reaches_copies.py
"""
import os
import sys
from datetime import datetime, timedelta, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
CH = "Microsoft-Windows-TerminalServices-RDPClient/Operational"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(eid, second, folder):
    ts = (datetime(2024, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=second)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
    return {"event_id": eid, "channel": CH, "provider": "Microsoft-Windows-TerminalServices-ClientActiveXCore",
            "computer": "SYNTH-HOST", "timestamp": ts, "record_id": 100 + second, "event_record_id": 100 + second,
            "source_file": os.path.join("C:\\", folder, "RDPClient.evtx"), "event_data": {"Value": "SYNTH-DEST"}}


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])          # noqa: F841
    from evtx_tool.gui.main_window import _RemoteAssistanceDialog as Dialog
    folders = ("copy1", "copy2", "copy3", "copy4")
    events = [ev(e, s, f) for f in folders for e, s in ((1024, 0), (1025, 20), (1026, 60))]
    rows = [r for r in Dialog._build_sessions(events) if r["type"] == "RDP (Outbound)"]
    check("one outbound session from the four copies (not vacuous)", len(rows) == 1, len(rows))
    keys = rows[0]["related_keys"] if rows else frozenset()
    files = {k[0] for k in keys}
    check("its filter reaches all 12 events (3 per copy)", len(keys) == 12, len(keys))
    check("...in all four files", len(files) == 4, sorted(files))
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
