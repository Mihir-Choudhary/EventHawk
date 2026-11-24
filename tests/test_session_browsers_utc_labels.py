"""Logon Sessions, WiFi History and Remote Assistance label their times UTC.

The three session browsers show raw UTC (by design), but their columns read
"Start", "End", "Connected"...  The grid and the 2.0 views show the display
zone (Local by default), so on a UTC+05:30 machine the same logon read 10:09
in Logon Sessions and 15:39 in Persistence, with nothing saying which zone
either was (found driving the GUI; docs/06b says these columns are labelled
UTC).  Every time column, on screen and in the CSV export, now says (UTC),
as System Activity's do.

Synthetic events only.
Run: QT_QPA_PLATFORM=offscreen python tests/test_session_browsers_utc_labels.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
CHECKS = []
TIME_COLS = {"Start", "End", "Connected", "Disconnected", "Last Activity"}


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    import evtx_tool.gui.main_window as MW
    for name, cls in (("Logon Sessions", MW._LogonSessionDialog), ("WiFi History", MW._WifiHistoryDialog),
                      ("Remote Assistance", MW._RemoteAssistanceDialog)):
        heads = list(cls._HEADERS)
        times = [h for h in heads if h.split(" (")[0] in TIME_COLS]
        check(f"{name}: has time columns", bool(times), heads)
        check(f"{name}: every time column is labelled (UTC)",
              bool(times) and all(h.endswith("(UTC)") for h in times), times)
        check(f"{name}: no other column is labelled (UTC)",
              not any(h.endswith("(UTC)") for h in heads if h not in times), heads)

    # On screen: the table's header text is the label (the CSV writes _HEADERS).
    d = MW._LogonSessionDialog(events=[], on_filter_fn=lambda *a: None)
    shown = [d._tbl.horizontalHeaderItem(c).text() for c in range(d._tbl.columnCount())]
    check("Logon Sessions: the table shows the labels", "Start (UTC)" in shown, shown)
    d.close()
    w = MW._WifiHistoryDialog(events=[])
    shown = [w._tbl.horizontalHeaderItem(c).text() for c in range(w._tbl.columnCount())]
    check("WiFi History: the table shows the labels", "Connected (UTC)" in shown, shown)
    w.close()
    app.processEvents()

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
