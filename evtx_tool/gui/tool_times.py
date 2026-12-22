"""The time zone of the session tools: UTC, or the one the main window shows.

Logon Sessions, WiFi History, Remote Assistance and System Activity show UTC;
the event grid shows the zone of View > Time Zone.  Each of the four has a
"Times:" box to show the main window's zone instead (user 2026-12-23).  One
choice for all four, remembered, so two of them never disagree; UTC stays the
default.  Headings, cells and CSV exports follow it, and headings name it.
The stored times stay UTC: only fmt() / fmt_dt() convert, for display.
"""
from __future__ import annotations

from datetime import datetime, timezone

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QComboBox, QHBoxLayout, QLabel, QTableWidgetItem, QWidget

from evtx_tool.gui import models as _m
from evtx_tool.gui.settings_store import gui_settings

_KEY = "tool_times_zone"
_mode: "str | None" = None              # "utc" | "main"; None = not read yet


def mode() -> str:
    global _mode
    if _mode is None:
        try:
            _mode = "main" if gui_settings().value(_KEY, "utc") == "main" else "utc"
        except Exception:                                          # noqa: BLE001
            _mode = "utc"
    return _mode


def set_mode(m: str) -> None:
    global _mode
    _mode = "main" if m == "main" else "utc"
    try:
        gui_settings().setValue(_KEY, _mode)
    except Exception:                                              # noqa: BLE001
        pass
    refresh_windows()


def main_zone_label() -> str:
    """The main window's zone; a local zone with one offset all year by that offset."""
    if _m._tz_state.get("mode") == "local":
        y = datetime.now().year
        offs = {datetime(y, mo, 1).astimezone().strftime("%z") for mo in (1, 4, 7, 10)}
        if len(offs) == 1:
            o = offs.pop()
            return f"UTC{o[:3]}:{o[3:5]}" if o.strip("+-0") else "UTC"
    return _m.display_zone_label()


def label() -> str:
    """The zone the tools show, for headings and text."""
    return "UTC" if mode() == "utc" else main_zone_label()


def headers(names) -> list:
    """*names* with their "(UTC)" naming the zone shown."""
    return [n.replace("(UTC)", f"({label()})") for n in names]


def set_headers(table, names) -> None:
    """Set a table's headings for the zone; a time column too narrow for a longer zone name is widened."""
    table.setHorizontalHeaderLabels(headers(names))
    if mode() == "utc":
        return                                   # the widths were made for "(UTC)"

    def fit():
        h = table.horizontalHeader()
        for c, n in enumerate(names):
            if "(UTC)" in n:
                table.setColumnWidth(c, max(table.columnWidth(c), h.sectionSizeHint(c) + 12))
    fit()
    QTimer.singleShot(0, table, fit)             # again with the window's own fonts, set once it is shown


def fmt(raw, digits: int) -> str:
    """A stored UTC time as the tools show it; a word ("Unavailable") as it is."""
    from evtx_tool.gui.main_window import _fmt_ts_precision
    utc = _fmt_ts_precision(raw, digits)
    ts = str(raw or "").strip()
    if mode() == "utc" or not (len(ts) >= 10 and ts[:4].isdigit() and ts[4] == "-"):
        return utc
    try:
        d = _m._to_display_zone(ts)
    except Exception:                                              # noqa: BLE001
        return f"{utc} UTC"                                        # under a heading that names another zone
    return d.strftime("%Y-%m-%d %H:%M:%S") + _m._frac_suffix(d.microsecond, digits)


def fmt_dt(d, digits: int) -> str:
    """As fmt(), for a naive UTC datetime."""
    if mode() == "main":
        d = _m.utc_to_display_naive(d.replace(tzinfo=timezone.utc))
    return d.strftime("%Y-%m-%d %H:%M:%S") + _m._frac_suffix(d.microsecond, digits)


class TimeItem(QTableWidgetItem):
    """A time cell that sorts by the instant: an hour repeats when summer time ends."""

    def __init__(self, raw, digits: int, text: "str | None" = None):
        super().__init__(fmt(raw, digits) if text is None else text)
        self._raw = str(raw or "").replace("T", " ").rstrip("Z")

    def __lt__(self, other):
        a, b = self._raw, getattr(other, "_raw", "")
        return a < b if a and b else self.text() < other.text()


class TimesBox(QComboBox):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAccessibleName("Time zone of the times shown")
        self.setToolTip("The time zone of this tool's times, here and in the CSV export.\n"
                        "The main window's zone is chosen in View > Time Zone.")
        # The theme's chevron: Logon Sessions' and WiFi History's own stylesheet
        # draws a drop-down arrow from borders, which shows as a small bar.
        from evtx_tool.gui import theme
        img = theme._ui_image("ui_chevron_down.svg", theme._SVG_CHEVRON)
        if img:
            self.setStyleSheet(f'QComboBox::down-arrow {{ image: url("{img}"); border: none; width: 10px; height: 10px; }}')
        self.sync()
        self.activated.connect(lambda i: set_mode(self.itemData(i)))

    def sync(self) -> None:
        self.blockSignals(True)
        self.clear()
        self.addItem("UTC", "utc")
        self.addItem(f"{main_zone_label()} (main window)", "main")
        self.setCurrentIndex(self.findData(mode()))
        self.blockSignals(False)


def times_box(win) -> QWidget:
    """ "Times: [UTC]" for a tool window's button row. """
    w = QWidget()
    lay = QHBoxLayout(w)
    lay.setContentsMargins(8, 0, 0, 0)
    lay.setSpacing(6)
    lay.addWidget(QLabel("Times:"))
    lay.addWidget(TimesBox())
    return w


def refresh_windows() -> None:
    """Redraw the open session tools in the zone now chosen."""
    for w in QApplication.topLevelWidgets():
        fn = getattr(w, "refresh_zone", None)
        if callable(fn):
            for box in w.findChildren(TimesBox):
                box.sync()
            fn()
