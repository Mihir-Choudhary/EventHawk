"""
Advanced Filter Dialog — Event Log Explorer style.

Full-featured filter dialog with:
  - Event type checkboxes (Verbose, Information, Warning, Error, Critical, etc.)
  - Source / Category / User / Computer fields with browse pickers & exclude toggles
  - Event ID range expressions (1-19,100,250-450!10,255)
  - Text-in-description with RegExp and Exclude toggles
  - Date/time from/to + relative time ("last N days M hours")
  - Custom field conditions (name / operator / value)
  - Save / Load filter presets + Case sensitive toggle
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timedelta
from typing import Any

logger = logging.getLogger(__name__)

from PySide6.QtCore import QEvent, Qt, QDateTime, QDate, QTime, Signal
from PySide6.QtGui import QFont, QIcon
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QGridLayout, QGroupBox,
    QCheckBox, QLabel, QLineEdit, QPushButton, QComboBox,
    QDateTimeEdit, QDateEdit, QTimeEdit, QSpinBox,
    QTabWidget, QTableWidget, QTableWidgetItem, QHeaderView,
    QWidget, QFrame, QFileDialog, QMessageBox, QAbstractItemView,
    QSizePolicy, QScrollArea, QCalendarWidget,
)

from .picker_dialog import PickerDialog
from .theme import COLORS


# ── Date+time popup widgets ───────────────────────────────────────────────────

class _TimeAwareCalendar(QCalendarWidget):
    """
    QCalendarWidget with a QTimeEdit row at the bottom of the popup and a
    clock face (clock_face.ClockFace) on its right.

    Used by _DateTimePickerEdit so the user can set both date AND time from
    a single popup instead of having to click inside the text field segments.

    Layout notes
    ------------
    Injecting an extra row into the calendar's internal VBoxLayout increases
    the required popup height by ~42 px.  Two things guarantee the popup is
    never clipped:

    1. sizeHint() is overridden so Qt's popup-creation code always reads the
       correct (taller) size.
    2. setMinimumWidth(280) prevents the 7 weekday column headers from being
       squeezed until they truncate to "…".
    """

    # Height added by the time row: QTimeEdit(23) + top/bottom margins(4+7) +
    # internal spacing(4) + a small fudge for borders = 42 px.
    _TIME_ROW_H: int = 42

    def __init__(self, parent=None):
        super().__init__(parent)

        # Remove the unlabelled week-number column (Qt doesn't support a header
        # label for it, so removing is cleaner than leaving it headerless).
        self.setVerticalHeaderFormat(
            QCalendarWidget.VerticalHeaderFormat.NoVerticalHeader
        )

        # Build the time row
        time_container = QWidget()
        row = QHBoxLayout(time_container)
        row.setContentsMargins(8, 4, 8, 7)
        row.setSpacing(8)

        lbl = QLabel("Time:")
        lbl.setStyleSheet(f"color:{COLORS['text']}; font-size:9pt;")
        row.addWidget(lbl)

        self._time_edit = QTimeEdit()
        self._time_edit.setDisplayFormat("HH:mm:ss")
        self._time_edit.setFixedHeight(23)
        self._time_edit.setStyleSheet(f"""
            QTimeEdit {{
                background: {COLORS['bg_main']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border']};
                border-radius: 3px;
                padding: 2px 4px;
                font-size: 9pt;
            }}
            QTimeEdit::up-button, QTimeEdit::down-button {{
                width: 14px;
            }}
        """)
        row.addWidget(self._time_edit, stretch=1)

        # Inject the time row into the bottom of the calendar's main VBoxLayout
        main_layout = self.layout()
        if main_layout is not None:
            main_layout.addWidget(time_container)

        # The clock, right of the calendar: in the space the layout's right
        # margin keeps free (the calendar's own layout is a single column).
        from evtx_tool.gui.clock_face import ClockFace
        self._clock = ClockFace(self)
        if main_layout is not None:
            main_layout.setContentsMargins(0, 0, self._clock.sizeHint().width(), 0)

        # Minimum width: enough for 7 full weekday-column headers without "…"
        self.setMinimumWidth(280 + self._clock.sizeHint().width())

    def sizeHint(self):
        """Include the injected time row height in the reported size hint.

        Qt's popup-creation code calls sizeHint() to determine the popup
        container size.  Without this override the base class ignores the
        injected widget, producing a clipped grid (last week hidden) and
        truncated column headers.
        """
        from PySide6.QtCore import QSize
        base = super().sizeHint()
        return self._with_clock(QSize(base.width(), base.height() + self._TIME_ROW_H))

    def minimumSizeHint(self):
        from PySide6.QtCore import QSize
        base = super().minimumSizeHint()
        return self._with_clock(QSize(base.width(), base.height() + self._TIME_ROW_H))

    def _with_clock(self, s):
        """Qt's size *s* (its width includes the layout's margin) with room for the clock."""
        from PySide6.QtCore import QSize
        c = self._clock.sizeHint()
        return QSize(max(s.width(), 280 + c.width()), max(s.height(), c.height()))

    def resizeEvent(self, ev) -> None:
        super().resizeEvent(ev)
        w = self._clock.sizeHint().width()
        self._clock.setGeometry(self.width() - w, 0, w, self.height())

    # ── Public helpers ────────────────────────────────────────────────────

    def get_time(self) -> QTime:
        return self._time_edit.time()

    def set_time(self, t: QTime) -> None:
        """Set the time widget without emitting signals (used for sync)."""
        self._time_edit.blockSignals(True)
        self._time_edit.setTime(t)
        self._time_edit.blockSignals(False)
        self._clock.set_time(t)

    def clock(self):
        return self._clock

    def time_edit(self) -> QTimeEdit:
        return self._time_edit


def _roomy(hint, edit, widest: str):
    """*hint* with room for the whole text: Qt's leaves 3 px, and Windows
    display scaling draws the text up to 5 % wider ("00:00:0(" at 125 %)."""
    hint.setWidth(hint.width() + max(12, edit.fontMetrics().horizontalAdvance(widest) // 8))
    return hint


class _DayEdit(QDateEdit):
    def sizeHint(self):
        return _roomy(super().sizeHint(), self, "2026-08-28")

    minimumSizeHint = sizeHint


class _DateTimePickerEdit(QDateTimeEdit):
    """
    QDateTimeEdit whose calendar popup includes an embedded time editor.

    Behaviour:
    - Opening the popup syncs the embedded time widget to the current value.
    - Changing the time widget or the clock immediately updates the QDateTimeEdit
      (date kept); all three show the same time.
    - Clicking a date in the calendar updates only the date (time preserved).
    - Double-clicking a date (or pressing Enter) confirms and closes the popup.
    """

    time_picked = Signal()          # a time was chosen in the popup (clock or typed)

    def __init__(self, parent=None):
        super().__init__(parent)
        # Enable popup FIRST so the internal container exists
        self.setCalendarPopup(True)
        # Create calendar with no parent — setCalendarWidget takes ownership
        # and reparents it to the popup container.  Passing parent=self would
        # make the full calendar grid render inside the QDateTimeEdit widget.
        self._cal = _TimeAwareCalendar()
        self.setCalendarWidget(self._cal)
        # Live-update the datetime when the embedded time widget changes
        self._cal.time_edit().timeChanged.connect(self._on_cal_time_changed)
        self._cal.time_edit().timeChanged.connect(self._cal.clock().set_time)
        self._cal.clock().picked.connect(self._on_clock_picked)
        self.dateTimeChanged.connect(lambda dt: self._cal.set_time(dt.time()))
        self._cal.installEventFilter(self)

    def eventFilter(self, obj, ev):
        # Qt opens the popup itself, not through showPopup(): it always opened
        # on 00:00:00.  Each opening shows the field's time and asks the hour.
        if obj is self._cal and ev.type() == QEvent.Type.Show:
            self._cal.set_time(self.time())
            self._cal.clock().set_mode("hour")
        return super().eventFilter(obj, ev)

    def sizeHint(self):
        return _roomy(super().sizeHint(), self, "2026-08-28 00:00:00")

    minimumSizeHint = sizeHint

    def _on_clock_picked(self, t: QTime) -> None:
        self._cal.time_edit().setTime(t)          # its timeChanged updates the field
        self.time_picked.emit()

    def showPopup(self) -> None:
        # Sync embedded time widget to the current datetime before the popup appears
        self._cal.set_time(self.time())
        super().showPopup()
        # Belt-and-suspenders: Qt may size the popup before our sizeHint()
        # override is consulted on some platform/style combinations.  After
        # the popup is open, check that its container is at least as large as
        # the calendar's own sizeHint and expand it if not.
        _popup = self._cal.parentWidget()
        if _popup is not None:
            _hint = self._cal.sizeHint()
            _cur  = _popup.size()
            _w = max(_cur.width(),  _hint.width())
            _h = max(_cur.height(), _hint.height())
            if _w != _cur.width() or _h != _cur.height():
                _popup.resize(_w, _h)

    def _on_cal_time_changed(self, t: QTime) -> None:
        """Update time portion only, keeping the current date."""
        self.blockSignals(True)
        self.setDateTime(QDateTime(self.date(), t))
        self.blockSignals(False)
        self.time_picked.emit()


# ── Helpers ───────────────────────────────────────────────────────────────────

def _styled_line(parent=None) -> QFrame:
    """Thin horizontal separator."""
    line = QFrame(parent)
    line.setFrameShape(QFrame.Shape.HLine)
    line.setStyleSheet(f"color:{COLORS['border']};")
    line.setFixedHeight(1)
    return line


def _lbl(text: str, bold: bool = False) -> QLabel:
    lbl = QLabel(text)
    if bold:
        f = lbl.font()
        f.setBold(True)
        lbl.setFont(f)
    return lbl


class FilterDialog(QDialog):
    """
    Advanced filter dialog.

    Parameters
    ----------
    metadata : dict
        Output of ``build_metadata(events)`` — field → {value → count}.
    current_filter : dict | None
        Previously applied filter config to restore state.
    juggernaut_mode : bool
        When True, the dialog disables filter controls whose backend does not
        yet support Juggernaut datasets — currently the "Text in description"
        field (plus its RegExp / Exclude flags).  The live JM search bar only
        covers extracted metadata columns; ``event_data_json`` is not part of
        the Arrow search blob, so a text-in-description filter would silently
        miss the data the user typically wants to find.  Disabling the widget
        is clearer than letting the filter run against a partial haystack.
    parent : QWidget | None
    """

    def __init__(
        self,
        metadata: dict,
        current_filter: dict | None = None,
        parent=None,
        juggernaut_mode: bool = False,
        time_range: "tuple[str, str] | None" = None,
    ):
        super().__init__(parent)
        self.setWindowTitle("Filter")
        self.resize(700, 800)          # every section visible; fitted to small screens
        self.setMinimumSize(580, 550)
        self._metadata = metadata
        # First and last loaded event ("yyyy-MM-dd HH:mm:ss", display zone):
        # where From and To start.
        self._time_range = time_range
        self._current = current_filter or {}
        # Restrictions a loaded filter file holds that have no field here
        # (CLI --save-filter: applied profiles, Event ID lists).  Kept through
        # Load / Save / OK and shown; Clear removes them (Codex C2-1: they were
        # silently dropped).
        self._hidden: dict = {}
        # Retained for callers/back-compat; no longer gates any control.
        self._juggernaut_mode = bool(juggernaut_mode)
        self._build_ui()
        if self._current:
            self._restore_state(self._current)
        self._apply_styles()
        # Text-in-description used to be disabled in Juggernaut Mode because the
        # JM filter pipeline searched the Arrow metadata columns only, so the
        # field would have missed event_data.  Phase 2 now scans the Parquet
        # shards including event_data_json, verified equal to Normal Mode on
        # every field kind, so the restriction is obsolete and the field works.

    # =====================================================================
    # UI CONSTRUCTION
    # =====================================================================

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(6)

        # Scrollable body
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        body_widget = QWidget()
        body = QVBoxLayout(body_widget)
        body.setContentsMargins(4, 2, 8, 4)
        body.setSpacing(16)

        # Sections, most used first: Find (IDs, text), Levels, Where and who,
        # Time, Field conditions.  Each has a heading and one line saying what
        # it does; whitespace separates them (no boxes, no divider lines: the
        # flat wall of controls read as overwhelming).
        def section(title: str, sub: str = "") -> QVBoxLayout:
            box = QWidget()
            lay = QVBoxLayout(box)
            lay.setContentsMargins(0, 0, 0, 0)
            lay.setSpacing(5)
            head = QLabel(title)
            head.setObjectName("filterSection")
            lay.addWidget(head)
            if sub:
                s = QLabel(sub)
                s.setObjectName("filterSectionSub")
                s.setWordWrap(True)
                s.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
                lay.addWidget(s)
            body.addWidget(box)
            return lay

        # ── Find ──────────────────────────────────────────────────────────
        find = section("Find")
        find_grid = QGridLayout()
        find_grid.setHorizontalSpacing(8)
        find_grid.setVerticalSpacing(6)
        find_grid.addWidget(_lbl("Event IDs:"), 0, 0)
        self._inp_event_ids = QLineEdit()
        self._inp_event_ids.setPlaceholderText("4624, 4634-4648 !4647")
        self._inp_event_ids.setToolTip("Event ID numbers and ranges, separated by commas.\n"
                                       "After an exclamation mark: IDs to leave out.\n"
                                       "Example: 4624,4634-4648!4647")
        find_grid.addWidget(self._inp_event_ids, 0, 1)
        self._chk_eid_exclude = QCheckBox("Exclude")
        find_grid.addWidget(self._chk_eid_exclude, 0, 3)
        hint = QLabel("Numbers and ranges separated by commas; after ! the IDs to leave out.")
        hint.setObjectName("filterSectionSub")
        hint.setWordWrap(True)
        hint.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
        find_grid.addWidget(hint, 1, 1, 1, 3)

        self._lbl_text = _lbl("Text:")
        find_grid.addWidget(self._lbl_text, 2, 0)
        self._inp_text = QLineEdit()
        self._inp_text.setPlaceholderText("Anywhere in the event: IP, user, path, hash, any word…")
        _scope = ("Searches the whole event: every System field (provider, event ID, "
                  "computer, channel, user SID, keywords, process/thread IDs, record ID, "
                  "timestamps, GUIDs), every EventData / UserData value and field name, "
                  "the description shown in the event details, the decoded labels "
                  "(logon type, keywords ...) and the System XML element names.")
        self._lbl_text.setToolTip(_scope)
        self._inp_text.setToolTip(_scope)
        find_grid.addWidget(self._inp_text, 2, 1)
        self._chk_regex = QCheckBox("RegExp")
        self._chk_regex.setToolTip("Treat search text as a regular expression")
        find_grid.addWidget(self._chk_regex, 2, 2)
        self._chk_text_exclude = QCheckBox("Exclude")
        find_grid.addWidget(self._chk_text_exclude, 2, 3)
        find_grid.setColumnStretch(1, 1)
        find_grid.setColumnMinimumWidth(0, 76)   # labels line up across sections
        find.addLayout(find_grid)

        # Kept (hidden) so any caller still referencing it does not break; the
        # Juggernaut restriction it explained no longer exists.
        self._lbl_text_disabled_hint = QLabel("")
        self._lbl_text_disabled_hint.setWordWrap(True)
        self._lbl_text_disabled_hint.setStyleSheet(
            f"color:{COLORS['text_dim']}; font-size:7pt;"
        )
        self._lbl_text_disabled_hint.setVisible(False)
        find.addWidget(self._lbl_text_disabled_hint)

        # ── Levels ────────────────────────────────────────────────────────
        levels = section("Levels")
        self._chk_verbose     = QCheckBox("Verbose")
        # Level 0 and level 4 together, as in Windows Event Viewer.  Level 0
        # had a box of its own, "LogAlways" (the user, 2026-11-12).
        self._chk_information = QCheckBox("Information")
        self._chk_information.setToolTip("Level 0 and level 4, as Windows Event Viewer shows them.\n"
                                         "For level 0 alone, add the condition: level equals 0")
        self._chk_warning     = QCheckBox("Warning")
        self._chk_error       = QCheckBox("Error")
        self._chk_critical    = QCheckBox("Critical")
        self._chk_audit_success = QCheckBox("Audit Success")
        self._chk_audit_failure = QCheckBox("Audit Failure")

        self._level_checks = {
            "Verbose":       self._chk_verbose,
            "Information":   self._chk_information,
            "Warning":       self._chk_warning,
            "Error":         self._chk_error,
            "Critical":      self._chk_critical,
            "Audit Success": self._chk_audit_success,
            "Audit Failure": self._chk_audit_failure,
        }
        lv_grid = QGridLayout()
        lv_grid.setHorizontalSpacing(18)
        lv_grid.setVerticalSpacing(4)
        for i, chk in enumerate(self._level_checks.values()):
            chk.setChecked(True)
            lv_grid.addWidget(chk, i // 4, i % 4)
        lv_links = QHBoxLayout()
        lv_links.setSpacing(4)
        for text, state in (("All", True), ("None", False)):
            b = QPushButton(text)
            b.setObjectName("filterLink")
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            b.setToolTip(f"{'Tick' if state else 'Untick'} every level")
            b.clicked.connect(lambda _=False, s=state: [c.setChecked(s) for c in self._level_checks.values()])
            lv_links.addWidget(b)
        lv_links.addStretch()
        lv_grid.addLayout(lv_links, 1, 3)
        lv_grid.setColumnStretch(4, 1)
        levels.addLayout(lv_grid)

        # ── Where and who ─────────────────────────────────────────────────
        who = section("Source, channel, user, computer",
                      "Events whose value contains the text; several values separated by commas. "
                      "… picks from the loaded events.")
        fields_grid = QGridLayout()
        fields_grid.setHorizontalSpacing(8)
        fields_grid.setVerticalSpacing(5)

        def field_row(row, label, placeholder, tip, browse_tip, field, title):
            fields_grid.addWidget(_lbl(label), row, 0)
            inp = QLineEdit()
            inp.setPlaceholderText(placeholder)
            inp.setToolTip(tip + "\nSeveral values: separate them with commas.")
            fields_grid.addWidget(inp, row, 1)
            btn = QPushButton("...")
            btn.setFixedWidth(30)
            btn.setToolTip(browse_tip)
            btn.clicked.connect(lambda: self._open_picker(field, title, inp))
            fields_grid.addWidget(btn, row, 2)
            exc = QCheckBox("Exclude")
            fields_grid.addWidget(exc, row, 3)
            return inp, btn, exc

        self._inp_source, self._btn_source, self._chk_source_exclude = field_row(
            0, "Source:", "Provider name", "Events whose provider or channel name contains this text.",
            "Browse available sources", "source", "Select sources")
        self._inp_category, self._btn_category, self._chk_category_exclude = field_row(
            1, "Channel:", "Channel name", "Events whose channel (log) name contains this text, e.g. Security.",
            "Browse available channels", "category", "Select categories")
        self._inp_user, self._btn_user, self._chk_user_exclude = field_row(
            2, "User:", "User / SID", "Events whose user name or SID contains this text.",
            "Browse available users", "user", "Select users")
        self._inp_computer, self._btn_computer, self._chk_computer_exclude = field_row(
            3, "Computer:", "Hostname", "Events whose Computer name contains this text.",
            "Browse available computers", "computer", "Select computers")
        fields_grid.setColumnStretch(1, 1)
        fields_grid.setColumnMinimumWidth(0, 76)
        who.addLayout(fields_grid)

        # ── Time ──────────────────────────────────────────────────────────
        tsec = section("Time", "In the display time zone. Pick one way: a range, the last days and hours, "
                               "or one day.")
        dt_header = QHBoxLayout()
        dt_header.setSpacing(16)
        self._chk_date_enable = QCheckBox("Use dates")
        self._chk_date_enable.setToolTip("Compare the calendar dates of From and To")
        self._chk_time_enable = QCheckBox("Use times")
        self._chk_time_enable.setToolTip("Compare the times of day of From and To.\n"
                                         "With Use dates and without “Times apply to every day”: "
                                         "one continuous range from From to To.")
        self._chk_separately  = QCheckBox("Times apply to every day")
        self._chk_separately.setToolTip("With Use dates and Use times: events on the dates From to To, "
                                        "and on each of those days only between the two times of day "
                                        "(for example 09:00 to 17:00 every day of a week).")
        dt_header.addWidget(self._chk_date_enable)
        dt_header.addWidget(self._chk_time_enable)
        dt_header.addWidget(self._chk_separately)
        dt_header.addStretch()
        tsec.addLayout(dt_header)

        dt_row = QHBoxLayout()
        dt_row.setSpacing(8)
        dt_row.addWidget(_lbl("From:"))
        self._dt_from = _DateTimePickerEdit()
        # Year-month-day, as the event table shows dates.
        self._dt_from.setDisplayFormat("yyyy-MM-dd HH:mm:ss")
        # Default time to 00:00:00 — user sets time explicitly via the "Time" checkbox
        self._dt_from.setDateTime(QDateTime(QDateTime.currentDateTime().addYears(-1).date(), QTime(0, 0, 0)))
        self._dt_from.setEnabled(False)
        self._dt_from.setAccessibleName("From")
        dt_row.addWidget(self._dt_from)
        dt_row.addWidget(_lbl("To:"))
        self._dt_to = _DateTimePickerEdit()
        self._dt_to.setDisplayFormat("yyyy-MM-dd HH:mm:ss")
        self._dt_to.setDateTime(QDateTime(QDateTime.currentDateTime().date(), QTime(0, 0, 0)))
        # Start at the loaded events' own days.  "One year ago .. today" showed
        # nothing as soon as Date was ticked on older logs (audit UX-5).
        if self._time_range:
            _lo = QDateTime.fromString(self._time_range[0], "yyyy-MM-dd HH:mm:ss")
            _hi = QDateTime.fromString(self._time_range[1], "yyyy-MM-dd HH:mm:ss")
            if _lo.isValid() and _hi.isValid():
                self._dt_from.setDateTime(QDateTime(_lo.date(), QTime(0, 0, 0)))
                self._dt_to.setDateTime(QDateTime(_hi.date(), QTime(23, 59, 59)))
        self._dt_to.setEnabled(False)
        self._dt_to.setAccessibleName("To")
        dt_row.addWidget(self._dt_to)
        self._chk_date_exclude = QCheckBox("Exclude")
        dt_row.addWidget(self._chk_date_exclude)
        dt_row.addStretch()
        tsec.addLayout(dt_row)

        # Enable/disable date pickers
        # A time picked in the popup is meant to count: it was ignored until
        # "Use times" was ticked too.
        for _dt in (self._dt_from, self._dt_to):
            _dt.time_picked.connect(lambda d=_dt: self._on_time_picked(d))
        self._chk_date_enable.toggled.connect(self._toggle_date)
        self._chk_time_enable.toggled.connect(self._toggle_date)

        # Relative time
        rel_row = QHBoxLayout()
        rel_row.setSpacing(6)
        rel_row.addWidget(_lbl("Or the last"))
        self._spn_days = QSpinBox()
        self._spn_days.setRange(0, 9999)
        self._spn_days.setValue(0)
        self._spn_days.setAccessibleName("Last days")
        rel_row.addWidget(self._spn_days)
        rel_row.addWidget(_lbl("days"))
        self._spn_hours = QSpinBox()
        self._spn_hours.setRange(0, 23)
        self._spn_hours.setValue(0)
        self._spn_hours.setAccessibleName("Last hours")
        rel_row.addWidget(self._spn_hours)
        rel_row.addWidget(_lbl("hours"))
        self._chk_rel_exclude = QCheckBox("Exclude")
        rel_row.addWidget(self._chk_rel_exclude)
        rel_row.addStretch()
        tsec.addLayout(rel_row)

        # Specific day
        specific_day_row = QHBoxLayout()
        specific_day_row.setSpacing(8)
        self._chk_specific_day = QCheckBox("Or one day:")
        self._chk_specific_day.setToolTip(
            "Filter events for a single calendar day (00:00:00 – 23:59:59)"
        )
        specific_day_row.addWidget(self._chk_specific_day)
        self._de_specific_day = _DayEdit()
        self._de_specific_day.setCalendarPopup(True)
        self._de_specific_day.setDate(QDate.currentDate())
        self._de_specific_day.setDisplayFormat("yyyy-MM-dd")
        if self._time_range:
            _day = QDate.fromString(self._time_range[1][:10], "yyyy-MM-dd")
            if _day.isValid():
                self._de_specific_day.setDate(_day)
        self._de_specific_day.setEnabled(False)
        self._de_specific_day.setAccessibleName("One day")
        specific_day_row.addWidget(self._de_specific_day)
        specific_day_row.addStretch()
        tsec.addLayout(specific_day_row)

        self._chk_specific_day.toggled.connect(self._toggle_specific_day)

        # ── Field conditions ──────────────────────────────────────────────
        cond = section("Field conditions",
                       "Any field of the event: name, operator, value. Every condition must match; "
                       "several “equals” on the same field mean either value.")
        cond_btn_row = QHBoxLayout()
        cond_btn_row.setSpacing(6)
        btn_new_cond = QPushButton("Add condition")
        btn_new_cond.clicked.connect(self._add_condition)
        btn_del_cond = QPushButton("Remove selected")
        btn_del_cond.clicked.connect(self._del_condition)
        btn_clear_cond = QPushButton("Clear list")
        btn_clear_cond.clicked.connect(self._clear_conditions)
        cond_btn_row.addWidget(btn_new_cond)
        cond_btn_row.addWidget(btn_del_cond)
        cond_btn_row.addWidget(btn_clear_cond)
        cond_btn_row.addStretch()
        cond.addLayout(cond_btn_row)

        self._tbl_conditions = QTableWidget(0, 3)
        self._tbl_conditions.setHorizontalHeaderLabels(["Name", "Operator", "Value"])
        hdr = self._tbl_conditions.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.resizeSection(0, 180)   # Name
        hdr.resizeSection(1, 130)   # Operator — wide enough for "not contains"
        hdr.setStretchLastSection(True)   # Value takes the rest (was a blank strip)
        self._tbl_conditions.verticalHeader().setVisible(False)
        self._tbl_conditions.setMinimumHeight(96)
        self._tbl_conditions.setMaximumHeight(170)
        cond.addWidget(self._tbl_conditions)
        body.addStretch()

        scroll.setWidget(body_widget)
        root.addWidget(scroll)

        # ── Bottom buttons ────────────────────────────────────────────────
        bottom = QHBoxLayout()
        btn_clear = QPushButton("Clear")
        btn_clear.setToolTip("Reset all filter fields")
        btn_clear.clicked.connect(self._clear_all)
        bottom.addWidget(btn_clear)

        btn_load = QPushButton("Load...")
        btn_load.setToolTip("Load filter preset from file")
        btn_load.clicked.connect(self._load_preset)
        bottom.addWidget(btn_load)

        btn_save = QPushButton("Save...")
        btn_save.setToolTip("Save current filter as preset")
        btn_save.clicked.connect(self._save_preset)
        bottom.addWidget(btn_save)

        bottom.addStretch()

        self._lbl_hidden = QLabel("")
        self._lbl_hidden.setWordWrap(True)
        self._lbl_hidden.setStyleSheet("color:#8a4800;")
        self._lbl_hidden.hide()
        root.addWidget(self._lbl_hidden)

        self._chk_case_sensitive = QCheckBox("Case sensitive")
        bottom.addWidget(self._chk_case_sensitive)

        btn_ok = QPushButton("OK")
        btn_ok.setDefault(True)
        btn_ok.setMinimumWidth(70)
        btn_ok.clicked.connect(self.accept)
        bottom.addWidget(btn_ok)

        btn_cancel = QPushButton("Cancel")
        btn_cancel.setMinimumWidth(70)
        btn_cancel.clicked.connect(self.reject)
        bottom.addWidget(btn_cancel)

        root.addLayout(bottom)

    # =====================================================================
    # STYLES
    # =====================================================================

    def _apply_styles(self) -> None:
        self.setStyleSheet(f"""
            QDialog {{
                background: {COLORS['bg_panel']};
                color: {COLORS['text']};
            }}
            QGroupBox {{
                color: {COLORS['text']};
                border: 1px solid {COLORS['border']};
                border-radius: 4px;
                margin-top: 8px;
                padding-top: 12px;
                font-size: 9pt;
                font-weight: bold;
            }}
            QGroupBox::title {{
                subcontrol-origin: margin;
                left: 8px;
                padding: 0 4px;
            }}
            QCheckBox {{
                color: {COLORS['text']};
                spacing: 4px;
                font-size: 9pt;
            }}
            QCheckBox::indicator {{
                width: 14px;
                height: 14px;
            }}
            QLabel {{
                color: {COLORS['text']};
                font-size: 9pt;
            }}
            QLabel#filterSection {{
                font-size: 10pt;
                font-weight: bold;
            }}
            QLabel#filterSectionSub {{
                color: {COLORS['text_dim']};
                font-size: 8pt;
            }}
            QPushButton#filterLink {{
                background: transparent;
                border: none;
                color: {COLORS.get('accent', '#73571c')};
                padding: 2px 4px;
            }}
            QPushButton#filterLink:hover {{
                background: transparent;
                color: {COLORS['text']};
                text-decoration: underline;
            }}
            QLineEdit {{
                background: {COLORS['bg_main']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border_input']};
                border-radius: 3px;
                padding: 3px 6px;
                font-size: 9pt;
            }}
            QLineEdit:focus {{
                border: 2px solid {COLORS.get('accent', '#73571c')};
                padding: 2px 5px;
            }}
            QPushButton {{
                background: {COLORS['bg_header']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border']};
                border-radius: 3px;
                padding: 4px 10px;
                font-size: 9pt;
            }}
            QPushButton:hover {{
                background: {COLORS['btn_hover']};
                color: {COLORS['text']};
            }}
            QPushButton:pressed {{
                background: {COLORS.get('accent_hover', '#9b7a2e')};
            }}
            QDateTimeEdit, QSpinBox {{
                background: {COLORS['bg_main']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border_input']};
                border-radius: 3px;
                padding: 2px 4px;
                font-size: 9pt;
            }}
            QTabWidget::pane {{
                border: 1px solid {COLORS['border']};
                background: {COLORS['bg_panel']};
            }}
            QTabBar::tab {{
                background: {COLORS['bg_header']};
                color: {COLORS['text_dim']};
                border: 1px solid {COLORS['border']};
                border-bottom: none;
                padding: 4px 10px;
                font-size: 8pt;
            }}
            QTabBar::tab:selected {{
                background: {COLORS['bg_panel']};
                color: {COLORS['text']};
            }}
            QTableWidget {{
                background: {COLORS['bg_main']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border']};
                gridline-color: {COLORS['border']};
                font-size: 9pt;
            }}
            QHeaderView::section {{
                background: {COLORS['bg_header']};
                color: {COLORS['text_dim']};
                border: none;
                border-bottom: 1px solid {COLORS['border']};
                padding: 3px 6px;
                font-size: 8pt;
                font-weight: bold;
            }}
            QScrollArea {{
                border: none;
            }}
            QComboBox {{
                background: {COLORS['bg_main']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border_input']};
                border-radius: 3px;
                padding: 3px 6px;
                font-size: 9pt;
            }}
        """)

    # =====================================================================
    # ACTIONS
    # =====================================================================

    def _on_time_picked(self, field) -> None:
        if self._chk_time_enable.isChecked():
            return
        # With dates alone To is a whole day, shown as 00:00:00: read as a
        # time, that would leave out the last day.
        if field is not self._dt_to and self._dt_to.time() == QTime(0, 0, 0):
            self._dt_to.setTime(QTime(23, 59, 59))
        self._chk_time_enable.setChecked(True)

    def _toggle_date(self) -> None:
        # Specific day takes priority — leave pickers disabled while it is active.
        if self._chk_specific_day.isChecked():
            return
        enabled = self._chk_date_enable.isChecked() or self._chk_time_enable.isChecked()
        self._dt_from.setEnabled(enabled)
        self._dt_to.setEnabled(enabled)
        # When Time checkbox is unchecked, reset time portion to 00:00:00 so
        # a date-only filter does not accidentally carry over a stale time.
        if not self._chk_time_enable.isChecked():
            _zero = QTime(0, 0, 0)
            self._dt_from.setTime(_zero)
            self._dt_to.setTime(_zero)

    def _toggle_specific_day(self, checked: bool) -> None:
        self._de_specific_day.setEnabled(checked)
        if checked:
            # Lock the From/To pickers while specific-day mode is active.
            self._dt_from.setEnabled(False)
            self._dt_to.setEnabled(False)
        else:
            # Restore From/To state based on the Date/Time checkboxes.
            enabled = self._chk_date_enable.isChecked() or self._chk_time_enable.isChecked()
            self._dt_from.setEnabled(enabled)
            self._dt_to.setEnabled(enabled)

    def _open_picker(self, field: str, title: str, line_edit: QLineEdit) -> None:
        items = self._metadata.get(field, {})
        if not items:
            QMessageBox.information(self, title, "No data available for this field.\nParse events first.")
            return

        # Pre-select values currently in the line edit
        current_text = line_edit.text().strip()
        pre_selected = set()
        if current_text:
            pre_selected = {v.strip() for v in current_text.split(",")}

        dlg = PickerDialog(title, items, pre_selected, parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            selected = dlg.selected_values()
            line_edit.setText(", ".join(sorted(selected)) if selected else "")

    # Common event_data field names shown in the Name dropdown.
    # Editable so users can still type any custom field name.
    _COMMON_FIELDS = [
        "",
        # ── Logon / Account ──────────────────────────────────
        "TargetUserName", "SubjectUserName",
        "TargetDomainName", "SubjectDomainName",
        "TargetUserSid", "SubjectUserSid",
        "TargetLogonId", "SubjectLogonId",
        "LogonType", "LogonProcessName", "AuthenticationPackageName",
        "WorkstationName", "IpAddress", "IpPort",
        "ElevatedToken", "TargetLinkedLogonId",
        # ── Process ──────────────────────────────────────────
        # ProcessId / SubjectProcessId / NewProcessId / ParentProcessId are
        # event_data fields — Windows writes them as hex strings ("0x790").
        # Decimal-or-hex matching is universal (filter_sql.expand_condition_value)
        # so the user can type either form for ANY numeric field, not just
        # these.  No curated allowlist is needed.
        "NewProcessName", "ParentProcessName", "CommandLine",
        "ProcessId", "NewProcessId", "ParentProcessId", "SubjectProcessId",
        # Top-level System/Execution PID + TID columns (decimal int).  Use
        # these when filtering by the value shown in the "Process ID" / "Thread
        # ID" event-table columns — those come from <Execution ProcessID=…/>
        # and are independent from the event_data ProcessId field above.
        "process_id", "thread_id",
        # ── Object / Access ──────────────────────────────────
        "ObjectName", "ObjectType", "AccessMask",
        "HandleId", "OperationType",
        # ── Privilege ────────────────────────────────────────
        "PrivilegeList",
        # ── Service / Task ───────────────────────────────────
        "ServiceName", "ImagePath", "StartType", "ServiceType",
        "TaskName", "TaskContent",
        # ── Network / Firewall ───────────────────────────────
        "DestAddress", "DestPort", "SourceAddress", "SourcePort",
        "Protocol", "Direction", "Application",
        # ── Sysmon ───────────────────────────────────────────
        "RuleName", "UtcTime", "Hashes", "TargetFilename",
        "PipeName", "SourceImage", "TargetImage",
        # ── Top-level event fields ───────────────────────────
        "event_id", "computer", "channel", "provider",
        "level_name", "user_id",
    ]

    def _add_condition(self) -> None:
        row = self._tbl_conditions.rowCount()
        self._tbl_conditions.insertRow(row)

        # Name column — editable combo with common field names
        name_cmb = QComboBox()
        name_cmb.setEditable(True)
        name_cmb.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        name_cmb.addItems(self._COMMON_FIELDS)
        name_cmb.setCurrentIndex(0)
        name_cmb.setPlaceholderText("Field name…")
        self._tbl_conditions.setCellWidget(row, 0, name_cmb)

        # Operator column — combo box
        cmb = QComboBox()
        cmb.addItems(["contains", "equals", "starts with", "ends with",
                       "not contains", "not equals", "regex", "greater than",
                       "less than"])
        self._tbl_conditions.setCellWidget(row, 1, cmb)

        # Value column — plain text
        self._tbl_conditions.setItem(row, 2, QTableWidgetItem(""))

    def _del_condition(self) -> None:
        row = self._tbl_conditions.currentRow()
        if row >= 0:
            self._tbl_conditions.removeRow(row)

    def _clear_conditions(self) -> None:
        self._tbl_conditions.setRowCount(0)

    _PASSTHROUGH = ("profile_groups", "profile_groups_also", "event_ids", "exclude_event_ids", "task_categories")

    def _show_hidden(self) -> None:
        h = self._hidden
        parts = []
        n = (1 if h.get("profile_groups") else 0) + len(h.get("profile_groups_also") or [])
        if n:
            parts.append(f"{n} set(s) of profiles ({sum(len(s) for s in [h.get('profile_groups') or []] + list(h.get('profile_groups_also') or []))} profile(s))")
        if h.get("event_ids"):
            parts.append(f"Event IDs {', '.join(map(str, h['event_ids'][:12]))}" + (" ..." if len(h["event_ids"]) > 12 else ""))
        if h.get("exclude_event_ids"):
            parts.append(f"excluded Event IDs {', '.join(map(str, h['exclude_event_ids'][:12]))}")
        if h.get("task_categories"):
            parts.append(f"task categories {', '.join(map(str, h['task_categories'][:12]))}")
        if h.get("levels"):
            parts.append(f"level(s) {', '.join(map(str, h['levels']))} (no box for them; kept)")
        if h.get("text_search"):
            j = {"OR": " OR ", "NOT": " / "}.get(h.get("search_mode", "AND"), " AND ")
            parts.append(("text search NOT containing " if h.get("search_mode") == "NOT" else "text search ")
                         + j.join(repr(x) for x in h["text_search"]) + " (typing a text search replaces it)")
        self._lbl_hidden.setText("This filter also applies, from a loaded filter file (no field here): "
                                 + "; ".join(parts) + ". Clear removes them.")
        self._lbl_hidden.setVisible(bool(parts))

    def _clear_all(self) -> None:
        """Reset every filter field to default."""
        self._hidden = {}
        self._extra_levels = []
        self._open_from = self._open_to = False
        self._show_hidden()
        for chk in self._level_checks.values():
            chk.setChecked(True)

        self._inp_source.clear()
        self._inp_category.clear()
        self._inp_user.clear()
        self._inp_computer.clear()
        self._chk_source_exclude.setChecked(False)
        self._chk_category_exclude.setChecked(False)
        self._chk_user_exclude.setChecked(False)
        self._chk_computer_exclude.setChecked(False)

        self._inp_event_ids.clear()
        self._chk_eid_exclude.setChecked(False)

        self._inp_text.clear()
        self._chk_regex.setChecked(False)
        self._chk_text_exclude.setChecked(False)

        self._chk_date_enable.setChecked(False)
        self._chk_time_enable.setChecked(False)
        self._chk_separately.setChecked(False)
        self._chk_date_exclude.setChecked(False)
        self._chk_specific_day.setChecked(False)
        self._spn_days.setValue(0)
        self._spn_hours.setValue(0)
        self._chk_rel_exclude.setChecked(False)

        self._clear_conditions()
        self._chk_case_sensitive.setChecked(False)

    # ── Save / Load presets ───────────────────────────────────────────────

    def _save_preset(self) -> None:
        # Validate first so we never persist a preset that would silently match
        # nothing (or, combined with an Exclude checkbox, everything) when the
        # user reloads it later.
        errors = self._validate_inputs()
        if errors:
            QMessageBox.warning(
                self,
                "Cannot save — invalid filter input",
                "\n\n".join(errors)
                + "\n\nFix the highlighted field(s) before saving the preset.",
            )
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Filter Preset", "", "JSON files (*.json)"
        )
        if not path:
            return
        cfg = self.get_filter_config()
        # The bounds above are display-zone wall time.  Also write the UTC
        # instants they mean, for a full date+time range or a specific day:
        # the CLI reads a preset in UTC and was hours off, and a reload under
        # another display zone showed a different instant (Gemini 4-05).
        _range = (cfg.get("specific_day_enabled")
                  or (cfg.get("date_enabled") and cfg.get("time_enabled")
                      and not cfg.get("separately_enabled")))
        if _range:
            from datetime import datetime as _dtp
            from evtx_tool.gui.models import display_naive_to_utc
            for _k in ("date_from", "date_to"):
                if cfg.get(_k):
                    try:
                        _u = display_naive_to_utc(_dtp.strptime(cfg[_k][:19], "%Y-%m-%d %H:%M:%S"),
                                                  upper=(_k == "date_to"))
                        cfg[_k + "_utc"] = _u.strftime("%Y-%m-%dT%H:%M:%SZ")
                    except ValueError:
                        pass
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, indent=2, ensure_ascii=False)
            QMessageBox.information(self, "Saved", f"Filter saved to:\n{path}")
        except Exception as e:
            logger.exception("Failed to save filter preset to %s", path)
            QMessageBox.critical(self, "Error", f"Failed to save filter:\n{e}")

    def _load_preset(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Load Filter Preset", "", "JSON files (*.json)"
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            # FINDING-21: validate schema before restoring state.
            # Without this, malformed values (e.g. "conditions": 42) raise a
            # cryptic TypeError inside _restore_state() instead of a clear message.
            if not isinstance(cfg, dict):
                raise ValueError("Preset file must be a JSON object at the top level")
            for _list_key in ("conditions", "levels", "event_ids", "sources",
                              "categories", "users", "computers"):
                if _list_key in cfg and not isinstance(cfg[_list_key], (list, type(None))):
                    raise ValueError(
                        f"Preset key '{_list_key}' must be a list, "
                        f"got {type(cfg[_list_key]).__name__}"
                    )
            self._restore_state(cfg)
            QMessageBox.information(self, "Loaded", f"Filter loaded from:\n{path}")
        except (json.JSONDecodeError, ValueError) as e:
            QMessageBox.warning(self, "Invalid Preset", str(e))
        except Exception as e:
            logger.exception("Failed to load filter preset from %s", path)
            QMessageBox.critical(self, "Error", f"Failed to load filter:\n{e}")

    # =====================================================================
    # STATE MANAGEMENT
    # =====================================================================

    def _restore_state(self, cfg: dict) -> None:
        """Populate dialog widgets from a filter config dict."""
        # An empty preset ({}) is "no restriction": it clears the dialog
        # instead of keeping the previous Load's filter (Codex RA-2).
        cfg = cfg or {}
        # Start from a clear dialog: a field the file does not set (null or
        # absent) kept the PREVIOUS Load's value -- an Error preset, then a
        # provider-only preset, still filtered on Error (Codex FO-10).
        self._clear_all()
        # A CLI-saved filter writes null for every list it does not set; those
        # failed the whole Load ("can only join an iterable").
        cfg = {k: v for k, v in cfg.items() if v is not None}
        self._hidden = {k: cfg[k] for k in self._PASSTHROUGH if cfg.get(k)}
        self._show_hidden()

        # Levels — empty list means "all checked = no filter"; treat as check-all.
        levels = cfg.get("levels")
        if levels is not None:
            if not levels:
                # Empty list = all checked (see get_filter_config() line 922-924)
                for chk in self._level_checks.values():
                    chk.setChecked(True)
            else:
                # The CLI saves level NUMBERS (--level error -> [2]); they ticked
                # no box, i.e. no level restriction (Codex FO-6).
                _num = {1: "Critical", 2: "Error", 3: "Warning", 5: "Verbose"}

                def _tok(lv):
                    s = str(lv).strip()
                    return _num.get(int(s), int(s)) if s.lstrip("-").isdigit() else s
                toks = [(lv, _tok(lv)) for lv in levels]
                have = {t for _, t in toks}
                # The Information box is level 0 and level 4 together.  It is
                # ticked for the name, or when both levels are named; level 0
                # alone (the old "LogAlways") or level 4 alone has no box and
                # is kept as it is, below -- never widened to both.
                info = "Information" in have or (bool(have & {0, "LogAlways"}) and 4 in have)
                level_set = {t for t in have if isinstance(t, str)} - {"Information", "LogAlways"}
                if info:
                    level_set.add("Information")
                for name, chk in self._level_checks.items():
                    chk.setChecked(name in level_set)
                # A level with no box (e.g. 6..15) is kept, not silently dropped.
                self._extra_levels = [lv for lv, t in toks
                                      if t not in self._level_checks
                                      and not (info and t in (0, 4, "LogAlways"))]
                if self._extra_levels:
                    self._hidden["levels"] = list(self._extra_levels)
                    self._show_hidden()

        # Source / Category / User / Computer
        self._inp_source.setText(", ".join(cfg.get("sources", [])))
        self._chk_source_exclude.setChecked(cfg.get("source_exclude", False))
        self._inp_category.setText(", ".join(cfg.get("categories", [])))
        self._chk_category_exclude.setChecked(cfg.get("category_exclude", False))
        self._inp_user.setText(", ".join(cfg.get("users", [])))
        self._chk_user_exclude.setChecked(cfg.get("user_exclude", False))
        self._inp_computer.setText(", ".join(cfg.get("computers", [])))
        self._chk_computer_exclude.setChecked(cfg.get("computer_exclude", False))

        # Event IDs
        self._inp_event_ids.setText(cfg.get("event_id_expr", ""))
        self._chk_eid_exclude.setChecked(cfg.get("event_id_exclude", False))

        # Text
        # A CLI-saved search is a list of terms with a mode (--search-mode);
        # the field holds one search, so one term goes in the field and more
        # (or NOT) are kept as a shown restriction (Codex DOC-4: Load crashed).
        _ts = cfg.get("text_search", "")
        _mode = str(cfg.get("search_mode") or "AND").upper()
        if isinstance(_ts, (list, tuple)):
            _terms = [str(x) for x in _ts if str(x).strip()]
            if len(_terms) > 1 or (_terms and _mode == "NOT"):
                self._hidden["text_search"] = _terms
                self._hidden["search_mode"] = _mode
                self._show_hidden()
                _ts = ""
            else:
                _ts = _terms[0] if _terms else ""
        self._inp_text.setText(str(_ts or ""))
        self._chk_regex.setChecked(cfg.get("text_regex", False))
        self._chk_text_exclude.setChecked(cfg.get("text_exclude", False))

        # Specific day — restore BEFORE the Date/Time checkboxes so that
        # _toggle_date() sees the correct _chk_specific_day state when it
        # fires and avoids a transient enable/disable flip on the pickers.
        specific_day_date = cfg.get("specific_day_date", "")
        if specific_day_date:
            d = QDate.fromString(specific_day_date, "yyyy-MM-dd")
            if d.isValid():
                self._de_specific_day.setDate(d)
        self._chk_specific_day.setChecked(cfg.get("specific_day_enabled", False))

        # Date/time
        self._chk_date_enable.setChecked(cfg.get("date_enabled", False))
        self._chk_time_enable.setChecked(cfg.get("time_enabled", False))
        self._chk_separately.setChecked(cfg.get("separately_enabled", False))
        self._open_from = self._open_to = False
        if self._load_utc_bounds(cfg):
            pass
        else:
            # Save writes an open side of a date range as null; it stays open
            # instead of taking the picker's default date (Codex RA-1).
            ranged = ((cfg.get("date_enabled") or cfg.get("time_enabled"))
                      and not cfg.get("specific_day_enabled"))
            if cfg.get("date_from"):
                self._dt_from.setDateTime(QDateTime.fromString(cfg["date_from"], "yyyy-MM-dd HH:mm:ss"))
            elif ranged:
                self._dt_from.setDateTime(self._dt_from.minimumDateTime())
                self._open_from = True
            if cfg.get("date_to"):
                self._dt_to.setDateTime(QDateTime.fromString(cfg["date_to"], "yyyy-MM-dd HH:mm:ss"))
            elif ranged:
                self._dt_to.setDateTime(self._dt_to.maximumDateTime())
                self._open_to = True
        self._chk_date_exclude.setChecked(cfg.get("date_exclude", False))

        self._spn_days.setValue(cfg.get("relative_days", 0))
        self._spn_hours.setValue(cfg.get("relative_hours", 0))
        self._chk_rel_exclude.setChecked(cfg.get("relative_exclude", False))

        # Custom conditions — FINDING-8: disable updates while populating to
        # avoid visible flicker when restoring presets with many conditions.
        self._clear_conditions()
        self._tbl_conditions.setUpdatesEnabled(False)
        try:
            for cond in cfg.get("conditions", []):
                self._add_condition()
                row = self._tbl_conditions.rowCount() - 1
                name_cmb = self._tbl_conditions.cellWidget(row, 0)
                if name_cmb:
                    name_cmb.setCurrentText(cond.get("name", ""))
                op_cmb = self._tbl_conditions.cellWidget(row, 1)
                if op_cmb:
                    idx = op_cmb.findText(cond.get("operator", "contains"))
                    if idx >= 0:
                        op_cmb.setCurrentIndex(idx)
                val_item = self._tbl_conditions.item(row, 2)
                if val_item:
                    val_item.setText(cond.get("value", ""))
        finally:
            self._tbl_conditions.setUpdatesEnabled(True)

        self._chk_case_sensitive.setChecked(cfg.get("case_sensitive", False))

    def _load_utc_bounds(self, cfg: dict) -> bool:
        """Put CLI-saved UTC date bounds into the pickers (Codex FO-8).

        The CLI saves --date-from/--date-to as UTC "YYYY-MM-DDTHH:MM:SS" with
        no dialog flags; the pickers hold display-zone wall time in another
        format, so the bounds were not read and the range was off.  Converted
        to the display zone and switched on as a date+time range; a missing
        side stays open.  Returns False for the dialog's own format."""
        df, dt_ = cfg.get("date_from"), cfg.get("date_to")
        _has_utc = bool(cfg.get("date_from_utc") or cfg.get("date_to_utc"))
        if _has_utc:
            # A preset saved by this dialog with its UTC instants: show them in
            # the zone in force NOW, not the saved wall time (Gemini 4-05).
            df, dt_ = cfg.get("date_from_utc"), cfg.get("date_to_utc")
        elif not any(isinstance(x, str) and "T" in x for x in (df, dt_)):
            return False
        elif cfg.get("date_enabled") or cfg.get("time_enabled") or cfg.get("specific_day_enabled"):
            return False
        from datetime import datetime as _dt, timezone as _tzu
        from evtx_tool.gui.models import utc_to_display_naive

        def _q(s):
            s = str(s).strip().replace(" ", "T")
            if s.endswith(("Z", "z")):
                s = s[:-1] + "+00:00"
            d = _dt.fromisoformat(s)
            d = d.replace(tzinfo=_tzu.utc) if d.tzinfo is None else d
            n = utc_to_display_naive(d)
            return QDateTime(QDate(n.year, n.month, n.day), QTime(n.hour, n.minute, n.second))

        # Boxes first: ticking Date while Time is unticked zeroes the times.
        # The saved UTC instants are the range: "Or one day" restored before
        # them won, and made the day of the zone in force now -- 5.5 h off
        # for a preset saved in UTC+05:30 (Gemini audit 4, GEM4-32).
        if _has_utc:
            self._chk_specific_day.setChecked(False)
        self._chk_separately.setChecked(False)
        self._chk_time_enable.setChecked(True)
        self._chk_date_enable.setChecked(True)
        if df:
            self._dt_from.setDateTime(_q(df))
        else:
            self._dt_from.setDateTime(self._dt_from.minimumDateTime())
            self._open_from = True
        if dt_:
            self._dt_to.setDateTime(_q(dt_))
        else:
            self._dt_to.setDateTime(self._dt_to.maximumDateTime())
            self._open_to = True
        return True

    def get_filter_config(self) -> dict:
        cfg = self._fields_config()
        h = getattr(self, "_hidden", {})
        # A kept multi-term search applies unless a search was typed in the field.
        if h.get("levels"):
            names = [n for n, c in self._level_checks.items() if c.isChecked()]
            cfg["levels"] = names + [x for x in h["levels"] if x not in names]
        if h.get("text_search") and not cfg.get("text_search"):
            cfg["text_search"] = h["text_search"]
            cfg["search_mode"] = h.get("search_mode", "AND")
        return cfg

    def _fields_config(self) -> dict:
        """
        Read dialog state into a filter config dict.

        The returned dict is used by ``EventFilterProxyModel.set_advanced_filter()``
        and can be serialized to JSON for save/load.
        """
        # Levels — return empty list when ALL checkboxes are checked.
        # All-checked means "no level filter" (show everything).  Returning the
        # full list would generate a level list that leaves out levels with
        # no box (6..15).
        levels = [name for name, chk in self._level_checks.items() if chk.isChecked()]
        if len(levels) == len(self._level_checks):
            levels = []

        # Helper to split comma-separated field into a list
        def _split(text: str) -> list[str]:
            return [v.strip() for v in text.split(",") if v.strip()] if text.strip() else []

        # Date/time
        date_from = None
        date_to = None
        if self._chk_specific_day.isChecked():
            # Specific-day mode: expand the chosen date to a full 24-hour window.
            d = self._de_specific_day.date().toString("yyyy-MM-dd")
            date_from = f"{d} 00:00:00"
            date_to   = f"{d} 23:59:59"
        elif self._chk_date_enable.isChecked() or self._chk_time_enable.isChecked():
            date_from = self._dt_from.dateTime().toString("yyyy-MM-dd HH:mm:ss")
            date_to = self._dt_to.dateTime().toString("yyyy-MM-dd HH:mm:ss")
            # A loaded one-sided bound stays open while its picker is untouched.
            if getattr(self, "_open_from", False) and self._dt_from.dateTime() == self._dt_from.minimumDateTime():
                date_from = None
            if getattr(self, "_open_to", False) and self._dt_to.dateTime() == self._dt_to.maximumDateTime():
                date_to = None

        # Custom conditions
        conditions = []
        for row in range(self._tbl_conditions.rowCount()):
            name_cmb  = self._tbl_conditions.cellWidget(row, 0)
            value_item = self._tbl_conditions.item(row, 2)
            op_cmb    = self._tbl_conditions.cellWidget(row, 1)
            name_text = (name_cmb.currentText().strip() if name_cmb else "")
            value_text = (value_item.text().strip() if value_item else "")
            if name_text:
                conditions.append({
                    "name":     name_text,
                    "operator": op_cmb.currentText() if op_cmb else "contains",
                    "value":    value_text,
                })

        hidden = {k: v for k, v in getattr(self, "_hidden", {}).items()
                  if v and k not in ("text_search", "search_mode", "levels")}
        return {
            **hidden,
            # Levels
            "levels": levels,
            # Source / Category / User / Computer
            "sources": _split(self._inp_source.text()),
            "source_exclude": self._chk_source_exclude.isChecked(),
            "categories": _split(self._inp_category.text()),
            "category_exclude": self._chk_category_exclude.isChecked(),
            "users": _split(self._inp_user.text()),
            "user_exclude": self._chk_user_exclude.isChecked(),
            "computers": _split(self._inp_computer.text()),
            "computer_exclude": self._chk_computer_exclude.isChecked(),
            # Event IDs
            "event_id_expr": self._inp_event_ids.text().strip(),
            "event_id_exclude": self._chk_eid_exclude.isChecked(),
            # Text-in-description works in BOTH modes: Juggernaut's Phase 2
            # scan reads the Parquet shards including event_data_json, so the
            # field no longer searches a partial haystack.
            "text_search": self._inp_text.text().strip(),
            "text_regex": self._chk_regex.isChecked(),
            "text_exclude": self._chk_text_exclude.isChecked(),
            # Date/time
            "date_enabled": self._chk_date_enable.isChecked(),
            "time_enabled": self._chk_time_enable.isChecked(),
            "separately_enabled": self._chk_separately.isChecked(),
            "date_from": date_from,
            "date_to": date_to,
            "date_exclude": self._chk_date_exclude.isChecked(),
            # Specific day
            "specific_day_enabled": self._chk_specific_day.isChecked(),
            "specific_day_date": self._de_specific_day.date().toString("yyyy-MM-dd"),
            # Relative time
            "relative_days": self._spn_days.value(),
            "relative_hours": self._spn_hours.value(),
            "relative_exclude": self._chk_rel_exclude.isChecked(),
            # Custom conditions
            "conditions": conditions,
            # Options
            "case_sensitive": self._chk_case_sensitive.isChecked(),
        }

    # =====================================================================
    # JUGGERNAUT MODE — disable widgets whose backend can't honour them
    # =====================================================================

    def _re2_problem(self, pattern: str) -> "str | None":
        """In Juggernaut mode, why DuckDB's regex engine (RE2) refuses *pattern*,
        or None.  A Python-valid lookaround or backreference passed the check,
        the query then failed and the view showed every row (Gemini audit 5,
        GEM5-09)."""
        if not self._juggernaut_mode:
            return None
        try:
            import duckdb
        except ImportError:
            return None
        con = duckdb.connect()
        try:
            con.execute("SELECT regexp_matches('', ?)", [pattern]).fetchall()
            return None
        except Exception as exc:                                    # noqa: BLE001
            why = str(exc).split("Error:", 1)[-1].strip()
            return (f"Juggernaut mode's regular expressions (RE2) do not support this pattern — {why}.\n"
                    "Lookarounds such as (?= and (?! and backreferences such as \\1 are not available there.")
        finally:
            con.close()

    def _validate_inputs(self) -> list[str]:
        """Return a list of human-readable error messages.

        Empty list means the dialog state is valid and ``accept()`` can proceed.

        Three classes of input were previously dropped silently and turned
        the filter into a no-op (which then *looked* like "show all rows"):

          1. Event ID expression — unparseable tokens caught by a bare
             ``except: pass`` in ``parse_event_id_expression``.
          2. Text-in-description with the RegExp checkbox on — invalid regex
             was caught by ``except _re.error`` in ``set_advanced_filter`` and
             fell back to plain substring without telling the user.
          3. Custom condition with ``operator == "regex"`` — invalid regex was
             also caught silently inside DuckDB at query time.

        All three now produce visible errors and block the dialog from closing.
        """
        from evtx_tool.core.filters import validate_event_id_expression

        errors: list[str] = []

        # ── Event Types: none ticked would read as "all" (levels == []) and
        # show every event (Gemini audit 3-05).
        if not any(c.isChecked() for c in self._level_checks.values()):
            errors.append("Event Types: tick at least one type (none ticked would match every event).")

        # ── From later than To matches nothing, silently (Gemini audit 4-09).
        _d_on, _t_on = self._chk_date_enable.isChecked(), self._chk_time_enable.isChecked()
        if _d_on or _t_on:
            _f, _t = self._dt_from.dateTime(), self._dt_to.dateTime()
            if _d_on and _t_on and not self._chk_separately.isChecked():
                _bad = _f > _t
            else:
                _bad = ((_d_on and _f.date() > _t.date())
                        or (_t_on and _f.time() > _t.time()))
            if _bad:
                errors.append("Date/time: From is later than To, so nothing would match.")

        # ── Event ID expression ───────────────────────────────────────────
        eid_expr = self._inp_event_ids.text().strip()
        if eid_expr:
            invalid = validate_event_id_expression(eid_expr)
            if invalid:
                tokens = ", ".join(repr(t) for t in invalid)
                errors.append(
                    f"Event ID(s): invalid token(s) — {tokens}.\n"
                    f"Use integers, low-to-high ranges, and commas (e.g. 1-19,100,250-450 "
                    f"or with excludes: 1-19,100!10,255)."
                )

        # ── Text-in-description regex ─────────────────────────────────────
        text_expr = self._inp_text.text().strip()
        if text_expr and self._chk_regex.isChecked():
            try:
                re.compile(text_expr)
            except re.error as exc:
                errors.append(
                    f"Text: invalid regular expression — {exc}.\n"
                    f"Uncheck 'RegExp' for a literal substring match, "
                    f"or fix the pattern."
                )
            else:
                _re2 = self._re2_problem(text_expr)
                if _re2:
                    errors.append(f"Text: {_re2}")

        # ── Custom conditions with regex / numeric operators ──────────────
        for row in range(self._tbl_conditions.rowCount()):
            name_cmb   = self._tbl_conditions.cellWidget(row, 0)
            op_cmb     = self._tbl_conditions.cellWidget(row, 1)
            value_item = self._tbl_conditions.item(row, 2)
            name_text  = (name_cmb.currentText().strip() if name_cmb else "")
            if not name_text:
                continue  # incomplete row — get_filter_config() drops it anyway
            op_text  = op_cmb.currentText() if op_cmb else "contains"
            val_text = (value_item.text().strip() if value_item else "")
            if not val_text:
                continue  # empty value — nothing to validate

            if op_text == "regex":
                try:
                    re.compile(val_text)
                except re.error as exc:
                    errors.append(
                        f"Condition #{row + 1} ({name_text} regex): "
                        f"invalid regular expression — {exc}."
                    )
                else:
                    _re2 = self._re2_problem(val_text)
                    if _re2:
                        errors.append(f"Condition #{row + 1} ({name_text} regex): {_re2}")
            elif op_text in ("greater than", "less than"):
                # DuckDB uses TRY_CAST so the query won't crash, but a
                # non-numeric value silently matches zero rows — warn the user.
                from evtx_tool.core.filters import condition_number
                # "0x"-hex is a number; NaN / infinity are not (Gemini 3-16).
                if condition_number(val_text) is None:
                    errors.append(
                        f"Condition #{row + 1} ({name_text} {op_text}): "
                        f"value {val_text!r} is not a number — "
                        f"this comparison will match no rows."
                    )

        return errors

    def accept(self) -> None:  # type: ignore[override]
        """Validate inputs before closing the dialog.

        Replaces the previous behaviour where invalid Event ID expressions,
        invalid regex patterns, and non-numeric numeric-comparison values were
        silently dropped — leaving the user with a filter that quietly matched
        nothing (or, combined with an Exclude checkbox, everything).
        """
        errors = self._validate_inputs()
        if errors:
            QMessageBox.warning(
                self,
                "Invalid filter input",
                "\n\n".join(errors)
                + "\n\nFix the highlighted field(s) and click OK again.",
            )
            return  # do NOT call super().accept() — dialog stays open
        super().accept()
