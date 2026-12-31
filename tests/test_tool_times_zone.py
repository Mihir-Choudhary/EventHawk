"""Logon Sessions, WiFi History, Remote Assistance and System Activity can show the main window's time zone.

They show UTC, whatever View > Time Zone says; the grid beside them shows the
chosen zone, so the same logon read 10:55 in one window and 16:25 in the other.

Expected: a "Times:" box in each: UTC (still the default) or the main window's
zone; the choice is the same in all four and remembered; headings, cells,
search, details and CSV exports all follow it and name the zone; changing
View > Time Zone redraws them.

Run: python tests/test_tool_times_zone.py
"""
import csv
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
import _tool_windows as TW                                          # noqa: E402
from test_around_pivot import check, CHECKS                         # noqa: E402

FOUR = {"logon": ("Start (UTC)", "10:55:25"), "wifi": ("Connected (UTC)", "10:56:25"),
        "remote": ("Start (UTC)", "10:59:25"), "system": ("Start (UTC)", "10:54:25")}
IST = {"logon": "16:25:25", "wifi": "16:26:25", "remote": "16:29:25", "system": "16:24:25"}


def zone(w, mode, specific="Asia/Kolkata"):
    w._tz_mode, w._tz_specific = mode, specific
    w._apply_tz_to_all_models()
    T.pump(50)


def heads(win):
    t = win._tbl
    return [t.horizontalHeaderItem(c).text() for c in range(t.columnCount())]


def cell(win, start):
    col = next(i for i, h in enumerate(heads(win)) if h.startswith(start))
    return win._tbl.item(0, col).text()


def exported(win, key):
    from PySide6.QtWidgets import QFileDialog, QMessageBox
    p = os.path.join(tempfile.mkdtemp(prefix="eh_tz_"), "x.csv")
    save, info = QFileDialog.getSaveFileName, QMessageBox.information
    QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (p, ""))
    QMessageBox.information = staticmethod(lambda *a, **k: None)
    try:
        win._export(timeline=True) if key == "system" else win._on_export_csv()
    finally:
        QFileDialog.getSaveFileName, QMessageBox.information = save, info
    with open(p, encoding="utf-8-sig", newline="") as f:
        return list(csv.reader(f))


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui import tool_times as Z
    w = TW.load(mw)
    zone(w, "specific")
    wins = {k: TW.open_tool(w, k) for k in FOUR}

    for k, (title, t) in FOUR.items():
        check(f"{k}: UTC by default, as before", title in heads(wins[k]) and t in cell(wins[k], title.split(" (")[0]),
              f"{cell(wins[k], title.split(' (')[0])}")
        box = wins[k].findChild(Z.TimesBox)
        check(f"{k}: has the Times box, on UTC", box is not None and box.isVisible() and box.currentData() == "utc")
        check(f"{k}: the box names the main window's zone", box is not None and "Asia/Kolkata" in box.itemText(1),
              box.itemText(1) if box else "")
    check("UTC export unchanged", "Start (UTC)" in exported(wins["logon"], "logon")[0])

    # One window's choice is every tool window's.
    box = wins["logon"].findChild(Z.TimesBox)
    box.setCurrentIndex(1)
    box.activated.emit(1)
    T.pump(100)
    for k, (title, _t) in FOUR.items():
        s = title.split(" (")[0]
        check(f"{k}: heading names the zone", f"{s} (Asia/Kolkata)" in heads(wins[k]) and not any("UTC" in h for h in heads(wins[k])),
              str(heads(wins[k])))
        check(f"{k}: the time is in that zone", IST[k] in cell(wins[k], s), cell(wins[k], s))
        check(f"{k}: its own box follows", wins[k].findChild(Z.TimesBox).currentData() == "main")
        rows = exported(wins[k], k)
        col = rows[0].index(f"{s} (Asia/Kolkata)") if f"{s} (Asia/Kolkata)" in rows[0] else -1
        check(f"{k}: the CSV says and holds the same", col >= 0 and rows[1][col] == cell(wins[k], s), str(rows[:2])[:200])
    def cut(win, t):
        h = t.horizontalHeader()
        return [t.horizontalHeaderItem(c).text() for c in range(t.columnCount()) if "Asia/" in t.horizontalHeaderItem(c).text()
                and h.sectionSize(c) < h.fontMetrics().horizontalAdvance(t.horizontalHeaderItem(c).text()) + 12]
    for k in FOUR:
        check(f"{k}: no time heading is cut", not cut(wins[k], wins[k]._tbl), str(cut(wins[k], wins[k]._tbl)))
    reopened = TW.open_tool(w, "wifi")
    check("...nor in a window opened in that zone", not cut(reopened, reopened._tbl), str(cut(reopened, reopened._tbl)))
    wins["wifi"] = reopened
    check("logon: the words stay words", "Unavailable" not in cell(wins["logon"], "End"))
    d = wins["system"]
    check("system: Moments follow too", d._tbl_pts.horizontalHeaderItem(1).text() == "Time (Asia/Kolkata)")
    d._tbl.selectRow(0)
    T.pump(30)
    check("system: the details line too", "16:24:25" in d._lbl_details.text() and "Asia/Kolkata" in d._lbl_details.text()
          and " UTC" not in d._lbl_details.text(), d._lbl_details.text()[:200])
    wins["logon"]._search_edit.setText("16:25:25")
    T.pump(30)
    check("logon: a time is found as it is shown", wins["logon"]._tbl.rowCount() == 1)
    wins["logon"]._search_edit.setText("")

    wins["logon"]._tbl.selectRow(0)
    wins["logon"]._on_filter_clicked()
    T.pump(50)
    badge = wins["logon"]._filter_badge
    check("the session badge says the time as the table does", "16:25:25 (Asia/Kolkata)" in badge.text(), badge.text())
    check("the main window's badge names its zone", "10:55:25 UTC" in w._lbl_session_filter.text(), w._lbl_session_filter.text())

    # View > Time Zone changes while they are open.
    zone(w, "custom")
    w._tz_custom_offset_min = 60
    w._apply_tz_to_all_models()
    T.pump(80)
    check("View > Time Zone redraws an open tool", "Start (UTC+01:00)" in heads(wins["logon"])
          and "11:55:25" in cell(wins["logon"], "Start"), f"{heads(wins['logon'])[5]} {cell(wins['logon'], 'Start')}")
    check("...and the badge", "11:55:25 (UTC+01:00)" in wins["logon"]._filter_badge.text(), wins["logon"]._filter_badge.text())
    check("...and the box's text", "UTC+01:00" in wins["logon"].findChild(Z.TimesBox).itemText(1))
    w._on_ts_precision_changed(3)
    T.pump(80)
    check("precision still applies", cell(wins["logon"], "Start").endswith("11:55:25.366"), cell(wins["logon"], "Start"))
    w._on_ts_precision_changed(0)

    # Remembered for the next window; and a day that changes with the zone.
    zone(w, "specific", "Pacific/Auckland")
    wins["wifi"].close()
    T.pump(100)
    win = TW.open_tool(w, "wifi")
    check("a new window opens in the remembered zone, next day there", "2022-02-07 23:56:25" == cell(win, "Connected"),
          cell(win, "Connected"))
    Z.set_mode("utc")
    T.pump(80)
    check("back to UTC", "Start (UTC)" in heads(wins["logon"]) and "10:55:25" in cell(wins["logon"], "Start"))

    # The hour that repeats when summer time ends: sorted by the instant, not the text.
    Z.set_mode("main")
    zone(w, "specific", "Europe/Berlin")
    a, b = Z.TimeItem("2026-10-25T00:30:00Z", 0), Z.TimeItem("2026-10-25T01:15:00Z", 0)
    check("repeated hour: shown 02:30 then 02:15, sorted by the instant",
          (a.text()[11:16], b.text()[11:16]) == ("02:30", "02:15") and a < b and not b < a, f"{a.text()} {b.text()}")
    check("a word beside times sorts after them, as before", a < Z.TimeItem("", 0, "Not logged"))
    check("not a time: shown as it is", Z.fmt("Unavailable", 3) == "Unavailable" and Z.fmt("", 3) == "")
    check("unreadable time: says it is UTC", Z.fmt("2026-99-99T00:00:00Z", 0) == "2026-99-99 00:00:00 UTC",
          Z.fmt("2026-99-99T00:00:00Z", 0))

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    os._exit(rc)                     # Qt teardown after the checks is not what is tested
