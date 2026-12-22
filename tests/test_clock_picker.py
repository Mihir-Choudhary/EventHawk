"""The Advanced Filter's From / To popup has a clock beside the calendar.

The popup had only a small "Time:" box to type in.  Expected: a 24-hour clock
face; a click sets the hour, then the minutes, in the field at once; the typed
box, the clock and the field always show the same time; picking a time turns
"Use times" on (without it the time was ignored).  And the field shows its
whole text at every View > Text Size: at 125 % it read "00:00:0(".

Run: python tests/test_clock_picker.py
"""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
from test_around_pivot import check, CHECKS                         # noqa: E402

from PySide6.QtCore import QDate, QDateTime, QPoint, QPointF, Qt, QTime   # noqa: E402
from PySide6.QtTest import QTest                                    # noqa: E402
from PySide6.QtWidgets import QStyle, QStyleOptionFrame             # noqa: E402


def at(face, value, kind):
    """The point of the dial that means *value*."""
    c, r = face.dial()
    if kind == "hour":
        k = face.INNER if value == 0 or value > 12 else face.OUTER
        a = (value % 12) * 30
    else:
        k, a = face.OUTER, value * 6
    a = math.radians(a - 90)
    return QPointF(c.x() + r * k * math.cos(a), c.y() + r * k * math.sin(a)).toPoint()


def click(face, value, kind):
    QTest.mouseClick(face, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, at(face, value, kind))
    T.pump(10)


def open_popup(edit):
    edit.setFocus()
    QTest.mouseClick(edit, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                     QPoint(edit.width() - 8, edit.height() // 2))
    T.pump(80)
    return edit.calendarWidget()


def main() -> int:
    from evtx_tool.gui import text_size as TS, theme
    from evtx_tool.gui.filter_dialog import FilterDialog
    theme.apply_theme(T.app, "light")
    TS.install_at_start(T.app)
    d = FilterDialog({})
    d.resize(1000, 900)
    d.show()
    T.pump(80)
    d._chk_date_enable.setChecked(True)
    e = d._dt_from
    e.setDateTime(QDateTime(QDate(2026, 11, 17), QTime(0, 0, 0)))
    cal = open_popup(e)
    face = cal.clock()
    check("the popup opens with the clock, the calendar and the typed time all visible",
          cal.isVisible() and face.isVisible() and cal.time_edit().isVisible())
    g, t = face.geometry(), cal.time_edit().mapTo(cal, QPoint(0, 0))
    check("the clock is beside the calendar, whole inside the popup",
          cal.rect().contains(g) and g.left() >= t.x() + cal.time_edit().width(), f"{g} {cal.rect()} {t}")
    check("the popup is as big as it asks to be", cal.width() >= cal.sizeHint().width()
          and cal.height() >= cal.sizeHint().height(), f"{cal.size()} {cal.sizeHint()}")
    check("opens on the field's time, choosing the hour", face.time() == QTime(0, 0, 0) and face.mode() == "hour")

    click(face, 17, "hour")
    check("a click sets the hour at once, in the field too", e.time() == QTime(17, 0, 0), e.text())
    check("...the typed box follows", cal.time_edit().time() == QTime(17, 0, 0))
    check("...and the clock goes on to the minutes", face.mode() == "minute")
    check("picking a time turns 'Use times' on", d._chk_time_enable.isChecked())
    click(face, 43, "minute")
    check("a click sets the minutes, to one minute", e.time() == QTime(17, 43, 0), e.text())
    check("the date is untouched", e.date() == QDate(2026, 11, 17))
    check("the popup stays open to correct it", cal.isVisible())

    bad = []
    for h in range(24):
        face.set_mode("hour")
        click(face, h, "hour")
        if e.time().hour() != h:
            bad.append((h, e.time().hour()))
    check("every hour 0-23 can be clicked", not bad, str(bad))
    bad = []
    for m in range(60):
        face.set_mode("minute")
        click(face, m, "minute")
        if e.time().minute() != m:
            bad.append((m, e.time().minute()))
    check("every minute 0-59 can be clicked", not bad, str(bad))

    cal.time_edit().setTime(QTime(8, 5, 30))
    T.pump(10)
    check("typing moves the clock and the field", face.time() == QTime(8, 5, 30) and e.time() == QTime(8, 5, 30))
    face.set_mode("hour")
    click(face, 9, "hour")
    check("the clock keeps the typed seconds", e.time() == QTime(9, 5, 30), e.text())
    face.set_mode("hour")
    c, r = face.dial()
    before = e.time()
    QTest.mouseClick(face, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier,
                     (c + QPointF(r * 1.45, -r * 1.45)).toPoint())
    check("a click outside the dial does nothing", e.time() == before)
    check("the reading above the dial switches hour / minutes",
          (QTest.mouseClick(face, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, face.reading("minute").center().toPoint()),
           face.mode())[1] == "minute")
    cal.setSelectedDate(QDate(2026, 11, 20))
    cal.clicked.emit(QDate(2026, 11, 20))
    T.pump(20)
    check("choosing a day keeps the time", e.time() == before, e.text())
    if cal.isVisible():
        QTest.keyClick(cal, Qt.Key.Key_Escape)
    T.pump(50)

    e.setDateTime(QDateTime(QDate(2026, 11, 20), QTime(9, 5, 30)))
    cal = open_popup(e)
    check("reopened: the typed time and the clock show the field's time (they said 00:00:00)",
          cal.time_edit().time() == QTime(9, 5, 30) and cal.clock().time() == QTime(9, 5, 30),
          cal.time_edit().time().toString())
    QTest.keyClick(cal, Qt.Key.Key_Escape)
    T.pump(30)

    # The dialog's result carries it.
    d._dt_to.setDateTime(QDateTime(QDate(2026, 11, 21), QTime(23, 59, 59)))
    check("the filter gets the picked time", d.get_filter_config().get("date_from") == "2026-11-20 09:05:30",
          str(d.get_filter_config().get("date_from")))
    d.close()

    # Picking From must not cut the last day: with dates alone To means the whole day.
    d = FilterDialog({}, time_range=("2026-11-01 10:00:00", "2026-11-17 16:00:00"))
    d.show()
    T.pump(40)
    d._chk_date_enable.setChecked(True)
    cal = open_popup(d._dt_from)
    click(cal.clock(), 9, "hour")
    QTest.keyClick(cal, Qt.Key.Key_Escape)
    c = d.get_filter_config()
    check("a picked From keeps the whole last day", (c.get("date_from"), c.get("date_to")) == ("2026-11-01 09:00:00", "2026-11-17 23:59:59"),
          f"{c.get('date_from')} {c.get('date_to')}")
    cal = open_popup(d._dt_to)
    click(cal.clock(), 15, "hour")
    QTest.keyClick(cal, Qt.Key.Key_Escape)
    check("a picked To is what was picked", d._dt_to.time().hour() == 15)
    d._dt_to.setTime(QTime(0, 0, 0))
    cal = open_popup(d._dt_from)
    click(cal.clock(), 10, "hour")
    QTest.keyClick(cal, Qt.Key.Key_Escape)
    check("once times are on, 00:00:00 set on purpose stays", d._dt_to.time() == QTime(0, 0, 0))
    d.close()

    # Both fields' whole text, at every text size, light and dark.
    for th in ("light", "dark"):
        theme.apply_theme(T.app, th)
        for pct in (80, 100, 125, 200):
            TS.apply(T.app, pct)
            d = FilterDialog({})
            d.resize(1000, 900)
            d.show()
            T.pump(40)
            d._chk_date_enable.setChecked(True)
            for name, ed, text in (("From", d._dt_from, "2026-08-28 00:00:00"), ("One day", d._de_specific_day, "2026-08-28")):
                le = ed.lineEdit()
                o = QStyleOptionFrame()
                le.initStyleOption(o)
                room = le.style().subElementRect(QStyle.SubElement.SE_LineEditContents, o, le).width() - 4
                need = le.fontMetrics().horizontalAdvance(text)
                # 7 % to spare: on Windows at 125 % display scale the text is drawn 5 % wider than here.
                check(f"{th} {pct} %: {name} shows its whole text", room >= need * 1.07, f"room {room}, text {need}")
            if pct in (100, 200):
                c2 = open_popup(d._dt_from)
                lab = c2.clock().label_overlap()
                check(f"{th} {pct} %: the clock's numbers do not touch", not lab, str(lab))
                QTest.keyClick(c2, Qt.Key.Key_Escape)
            d.close()
    TS.apply(T.app, 100)

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    os._exit(rc)                     # Qt teardown after the checks is not what is tested
