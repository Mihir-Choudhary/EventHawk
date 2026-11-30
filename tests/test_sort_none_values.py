"""Normal mode sorts every column even when a record has None in it.

Gemini audit 4, GEM4-06 (reproduced by Claude): clicking the Event ID,
Timestamp or Record Number header raised "TypeError: '<' not supported
between ... and 'NoneType'" when a record held None there (salvaged or
damaged records); Juggernaut sorted them.  Empty values now sort together.

Synthetic events only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_sort_none_values.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_sortnone_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])  # noqa: F841
    from evtx_tool.gui import models as M
    evs = [{"event_id": None, "timestamp": None, "record_id": None, "computer": "H", "channel": "C",
            "event_data": {}},
           {"event_id": 4624, "timestamp": "2024-01-01T00:00:00Z", "record_id": 5, "computer": "H", "channel": "C",
            "event_data": {}},
           {"event_id": 1, "timestamp": "2023-01-01T00:00:00Z", "record_id": 2, "computer": "H", "channel": "C",
            "event_data": {}}]
    m = M.EventTableModel()
    m.set_events(evs)
    bad = []
    for col in range(m.columnCount()):
        for order in (Qt.SortOrder.AscendingOrder, Qt.SortOrder.DescendingOrder):
            try:
                m.sort(col, order)
            except Exception as exc:                                # noqa: BLE001
                bad.append((m.column_title(col), type(exc).__name__))
    check("every column sorts with None values", not bad, bad)
    m.sort(M.COL_EID, Qt.SortOrder.AscendingOrder)
    order = [e["event_id"] for e in m._events]
    check("…numbers in order, the empty one last", order == [1, 4624, None], order)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
