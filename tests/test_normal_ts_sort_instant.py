"""Normal mode: sorting the Timestamp column orders by instant, not by text.

Gemini audit 4, GEM4-99 (reproduced by Claude): the sort compared the stored
strings, so "2026-01-01T12:00:00+05:30" (06:30 UTC) sorted after
"2026-01-01T07:00:00.000000Z", and "...00Z" after "...00.5Z".

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_normal_ts_sort_instant.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])          # noqa: F841
    from evtx_tool.gui.models import EventTableModel, COL_TS
    tss = ["2026-01-01T07:00:00.000000Z",      # 07:00 UTC
           "2026-01-01T12:00:00+05:30",        # 06:30 UTC
           "2026-01-01T06:45:00Z",             # 06:45 UTC
           None]                               # no time: last
    evs = [{"event_id": 1, "record_id": i, "timestamp": t, "source_file": "s.evtx"} for i, t in enumerate(tss)]
    m = EventTableModel()
    m.set_events(evs)
    m.sort(COL_TS, Qt.SortOrder.AscendingOrder)
    got = [m.get_event(r)["record_id"] for r in range(m.rowCount())]
    check("ascending: 06:30, 06:45, 07:00, then no time", got == [1, 2, 0, 3], got)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
