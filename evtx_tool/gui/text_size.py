"""View > Text Size: make the whole interface's text larger or smaller (user, 2026-11-22).

One percentage, remembered between runs (QSettings "EventHawk"/"GUI",
``text_size_pct``), applied live:

* the application font (the theme's 9 pt Segoe UI) is scaled;
* every ``font-size: N pt|px`` in a stylesheet is scaled -- the application's
  theme stylesheet and each widget's own, including widgets created later
  (an event filter catches StyleChange / Polish while the size is not 100 %).
  A scaled stylesheet carries ``/*eh-text:P*/`` so it is never scaled twice
  (the dark theme's colour remapper rewrites the same stylesheets);
* table rows that were fixed at a height for 9 pt text grow with the text,
  so a larger size never clips the rows' text.

Only presentation changes: no value shown is altered.
"""
from __future__ import annotations

import re

from .settings_store import gui_settings

LEVELS = (80, 90, 100, 110, 125, 150, 175, 200)
DEFAULT = 100
BASE_PT = 9.0                      # theme.apply_theme's application font
_SETTINGS_KEY = "text_size_pct"
_SIZE = re.compile(r"(font-size\s*:\s*)(\d+(?:\.\d+)?)(\s*)(pt|px)", re.I)
_MARK = re.compile(r"/\*eh-text:(\d+)\*/")
_pct: int | None = None
_filter = None


def current() -> int:
    """The text size in percent (the saved one on first use)."""
    global _pct
    if _pct is None:
        _pct = saved()
    return _pct


def saved() -> int:
    try:
        from PySide6.QtCore import QSettings
        v = int(gui_settings().value(_SETTINGS_KEY, DEFAULT) or DEFAULT)
    except Exception:                                              # noqa: BLE001
        v = DEFAULT
    return v if v in LEVELS else DEFAULT


def _num(x: float, unit: str) -> str:
    if unit.lower() == "px":
        return str(max(1, int(round(x))))
    return f"{round(x, 2):g}"


def scale_qss(qss: str, pct: int | None = None) -> str:
    """*qss* with its font sizes at *pct* % (default: the current size) of the
    unscaled values.  Idempotent: a stylesheet already at *pct* is unchanged."""
    if not qss:
        return qss
    pct = current() if pct is None else int(pct)
    m = _MARK.search(qss)
    old = int(m.group(1)) if m else 100
    if old == pct:
        return qss
    body = _MARK.sub("", qss)
    if not _SIZE.search(body):
        return body if pct == 100 else qss
    f = pct / old
    body = _SIZE.sub(lambda mm: f"{mm.group(1)}{_num(float(mm.group(2)) * f, mm.group(4))}{mm.group(3)}{mm.group(4)}",
                     body)
    return body if pct == 100 else f"{body}/*eh-text:{pct}*/"


def _fit_rows(view) -> None:
    """Rows fixed for 9 pt text (22 px) grow with the text; never shrink below
    the height the view was built with."""
    try:
        from PySide6.QtGui import QFontMetrics
        vh = view.verticalHeader()
        base = vh.property("_eh_row_base")
        if base is None:
            base = vh.defaultSectionSize()
            vh.setProperty("_eh_row_base", base)
        need = QFontMetrics(view.font()).height() + 6
        vh.setDefaultSectionSize(max(int(base), need))
    except RuntimeError:
        pass


def _make_filter():
    from PySide6.QtCore import QEvent, QObject, QTimer
    from PySide6.QtWidgets import QTableView, QWidget
    watched = (QEvent.Type.StyleChange, QEvent.Type.Polish)

    class _TextSizeFilter(QObject):
        _busy = False

        def eventFilter(self, obj, event):                         # noqa: N802
            if event.type() in watched and not self._busy and isinstance(obj, QWidget):
                ss = obj.styleSheet()
                if ss and "font-size" in ss:
                    new = scale_qss(ss)
                    if new != ss:
                        self._busy = True
                        try:
                            obj.setStyleSheet(new)
                        finally:
                            self._busy = False
                if event.type() == QEvent.Type.Polish and isinstance(obj, QTableView):
                    QTimer.singleShot(0, lambda v=obj: _fit_rows(v))
            return False

    return _TextSizeFilter()


def app_font_pt(pct: int | None = None) -> float:
    return BASE_PT * (current() if pct is None else pct) / 100.0


def apply(app, pct: int) -> int:
    """Set the text size to *pct* % (one of LEVELS) live, and remember it."""
    global _pct, _filter
    pct = int(pct) if int(pct) in LEVELS else DEFAULT
    _pct = pct
    try:
        from PySide6.QtCore import QSettings
        gui_settings().setValue(_SETTINGS_KEY, pct)
    except Exception:                                              # noqa: BLE001
        pass
    f = app.font()
    f.setPointSizeF(app_font_pt(pct))
    app.setFont(f)
    app.setStyleSheet(scale_qss(app.styleSheet(), pct))
    if pct != 100 and _filter is None:
        _filter = _make_filter()
        app.installEventFilter(_filter)
    elif pct == 100 and _filter is not None:
        app.removeEventFilter(_filter)
        _filter = None
    from PySide6.QtWidgets import QTableView
    for w in app.allWidgets():
        try:
            ss = w.styleSheet()
            if ss and "font-size" in ss:
                new = scale_qss(ss, pct)
                if new != ss:
                    w.setStyleSheet(new)
            if isinstance(w, QTableView):
                _fit_rows(w)
        except RuntimeError:
            pass
    return pct


def step(app, direction: int) -> int:
    """One level larger (+1) or smaller (-1); returns the new percentage."""
    cur = current()
    i = LEVELS.index(cur) if cur in LEVELS else LEVELS.index(DEFAULT)
    i = max(0, min(len(LEVELS) - 1, i + (1 if direction > 0 else -1)))
    return apply(app, LEVELS[i])


def install_at_start(app) -> None:
    """Startup: the theme has set its font and stylesheet; bring them to the saved size."""
    if current() != 100:
        apply(app, current())
