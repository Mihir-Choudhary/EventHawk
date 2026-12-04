"""Normal mode: a time zone change updates the event count when a date filter now matches other rows.

Gemini audit 5, GEM5-25 (reproduced by Claude): the zone change re-filtered
the view but left the "shown / total" count and the active-filter cue from
the old zone.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_tz_count_label.py
"""
import os
import sys
from datetime import datetime, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []
SEC = r"C:\synthetic\Security.evtx"


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui.main_window import ColumnFilterPopup
    date_col = next(i for i, k in ColumnFilterPopup.FILTERABLE.items() if k == "timestamp_date")
    when = [datetime(2024, 1, 1, 20, 0, tzinfo=timezone.utc), datetime(2024, 1, 2, 1, 0, tzinfo=timezone.utc),
            datetime(2024, 1, 2, 10, 0, tzinfo=timezone.utc), datetime(2024, 1, 2, 21, 0, tzinfo=timezone.utc)]
    evs = [T.ev(SEC, i + 1, "H", t, 4624) for i, t in enumerate(when)]
    w = mw.MainWindow()
    try:
        T.Mode(mw, False).load(w, evs)
        w._tz_mode = "utc"
        w._apply_tz_to_all_models()
        w._on_col_filter_applied(date_col, "include", ["2024-01-02"])
        T.pump(200)
        before = (w._proxy_model.rowCount(), w._lbl_count.text())
        check("UTC: 2024-01-02 holds 3 of 4 events (not vacuous)", before[0] == 3, before)
        w._tz_mode, w._tz_custom_offset_min = "custom", -300                # UTC-05:00
        w._apply_tz_to_all_models()
        T.pump(200)
        rows, text = w._proxy_model.rowCount(), w._lbl_count.text()
        check("UTC-05:00: the view now holds 2 events", rows == 2, rows)
        check("the count says 2 of 4", "2" in text.split("/")[0] and "4" in text, text)
    finally:
        w.close()
        T.pump(200)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
