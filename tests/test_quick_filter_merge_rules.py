"""Right-click quick filters keep a column's multi-value choice, and a date filter clears the hour one.

Gemini audit 4, GEM4-96 (reproduced by Claude): a right-click "exclude"
replaced every filter on its column, so a popup choice of three channels
then "exclude" one showed every channel but that one; and filtering the date
left an hour filter in place.  Now an exclusion takes the value out of the
column's choice, and the date and hour filters are one column.

Both models.  Synthetic values.  Run: QT_QPA_PLATFORM=offscreen python tests/test_quick_filter_merge_rules.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def state(qf):
    return sorted((f["key"], str(f["value"]).lower(), f["include"]) for f in qf)


def run(tag, model):
    model.set_quick_filters([{"key": "channel", "value": v, "include": True} for v in ("A", "B", "C")])
    model.add_quick_filter("channel", "B", False)
    check(f"{tag}: excluding B from the choice A, B, C keeps A and C",
          state(model._quick_filters) == [("channel", "a", True), ("channel", "c", True)], state(model._quick_filters))
    model.set_quick_filters([{"key": "channel", "value": "A", "include": False}])
    model.add_quick_filter("channel", "B", False)
    check(f"{tag}: two exclusions on one column both stay",
          state(model._quick_filters) == [("channel", "a", False), ("channel", "b", False)], state(model._quick_filters))
    model.set_quick_filters([{"key": "timestamp_hour", "value": "2026-01-01 10", "include": True}])
    model.add_quick_filter("timestamp_date", "2026-01-02", True)
    check(f"{tag}: a date filter replaces the hour filter",
          state(model._quick_filters) == [("timestamp_date", "2026-01-02", True)], state(model._quick_filters))
    # Gemini audit 5, GEM5-30: excluding a day kept no hour filter at all
    model.set_quick_filters([{"key": "timestamp_hour", "value": h, "include": True}
                             for h in ("2026-01-01 10", "2026-01-02 11")])
    model.add_quick_filter("timestamp_date", "2026-01-02", False)
    check(f"{tag}: excluding a day keeps the other days' hour filters (that day's hours go)",
          state(model._quick_filters) == [("timestamp_date", "2026-01-02", False),
                                          ("timestamp_hour", "2026-01-01 10", True)], state(model._quick_filters))
    model.set_quick_filters([{"key": "timestamp_date", "value": "2026-01-02", "include": True}])
    model.add_quick_filter("timestamp_hour", "2026-01-02 11", False)
    check(f"{tag}: excluding an hour of an included day keeps the day and excludes the hour",
          state(model._quick_filters) == [("timestamp_date", "2026-01-02", True),
                                          ("timestamp_hour", "2026-01-02 11", False)], state(model._quick_filters))


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])          # noqa: F841
    from evtx_tool.gui.models import EventFilterProxyModel
    run("Normal", EventFilterProxyModel())
    import pyarrow as pa
    from evtx_tool.gui.heavyweight_model import ArrowTableModel
    m = ArrowTableModel(pa.table({"channel": ["A"]}), parquet_dir="")
    m._invalidate = lambda: None                                # the rule, not the query
    m._rebuild_quick_where = lambda: None
    try:
        run("Juggernaut", m)
    finally:
        m.close()                       # its worker thread must end before the interpreter does
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
