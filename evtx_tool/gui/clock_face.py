"""A 24-hour clock face to pick a time by clicking (the date popup's right side).

Click the hour (1-12 on the outer ring, 13-00 on the inner one), then the
minutes; press and drag also works.  The reading above the dial shows the time
and switches between hour and minutes.  Seconds are kept as typed.
"""
from __future__ import annotations

import math

from PySide6.QtCore import QPointF, QRectF, QSize, Qt, QTime, Signal
from PySide6.QtGui import QFont, QPainter, QPen
from PySide6.QtWidgets import QWidget

from evtx_tool.gui.theme import qc


class ClockFace(QWidget):
    picked = Signal(QTime)              # the user chose an hour or a minute

    OUTER, INNER = 0.83, 0.54           # the rings, as parts of the dial's radius

    def __init__(self, parent=None):
        super().__init__(parent)
        self._t = QTime(0, 0, 0)
        self._mode = "hour"
        self.setAccessibleName("Clock")
        self.setToolTip("Click the hour (outer ring 1-12, inner ring 13-00), then the minutes")
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    # ── state ────────────────────────────────────────────────────────────────
    def time(self) -> QTime:
        return self._t

    def set_time(self, t: QTime) -> None:
        """Show *t*; no signal."""
        if t.isValid() and t != self._t:
            self._t = t
            self.update()

    def mode(self) -> str:
        return self._mode

    def set_mode(self, m: str) -> None:
        self._mode = "minute" if m == "minute" else "hour"
        self.update()

    # ── geometry ─────────────────────────────────────────────────────────────
    def _head(self) -> int:
        f = QFont(self.font())
        f.setPointSizeF(f.pointSizeF() * 1.7)
        from PySide6.QtGui import QFontMetrics
        return QFontMetrics(f).height() + 8

    def sizeHint(self) -> QSize:
        d = max(196, self.fontMetrics().horizontalAdvance("00") * 13)
        return QSize(d + 16, d + 16 + self._head())

    minimumSizeHint = sizeHint

    def dial(self) -> tuple:
        """(centre, radius)"""
        top = self._head()
        r = min(self.width() - 12, self.height() - top - 10) / 2
        return QPointF(self.width() / 2, top + (self.height() - top) / 2), r

    def reading(self, part: str) -> QRectF:
        """Where the hour / minutes of the reading above the dial are."""
        w, h = self.width() / 2, float(self._head())
        return QRectF(0, 0, w - 4, h) if part == "hour" else QRectF(w + 4, 0, w - 4, h)

    def _labels(self) -> list:
        """(text, centre, value) of every number on the dial."""
        c, r = self.dial()

        def at(k, deg):
            a = math.radians(deg - 90)
            return QPointF(c.x() + r * k * math.cos(a), c.y() + r * k * math.sin(a))
        if self._mode == "minute":
            return [(f"{m:02d}", at(self.OUTER, m * 6), m) for m in range(0, 60, 5)]
        return ([(str(h), at(self.OUTER, h * 30), h) for h in range(1, 13)]
                + [(f"{h % 24:02d}", at(self.INNER, h * 30), h % 24) for h in range(13, 25)])

    def label_overlap(self) -> list:
        """Pairs of numbers whose text touches, in either mode (for the tests)."""
        out, keep, fm = [], self._mode, self.fontMetrics()
        for self._mode in ("hour", "minute"):
            boxes = []
            for text, p, _v in self._labels():
                w, h = fm.horizontalAdvance(text), fm.ascent()
                b = QRectF(p.x() - w / 2, p.y() - h / 2, w, h)
                out += [(text, t) for t, o in boxes if b.intersects(o)]
                boxes.append((text, b))
        self._mode = keep
        return out

    def _value_at(self, pos) -> "int | None":
        c, r = self.dial()
        dx, dy = pos.x() - c.x(), pos.y() - c.y()
        dist = math.hypot(dx, dy) / r if r > 0 else 9
        if dist > 1.08 or dist < 0.15:
            return None
        deg = (math.degrees(math.atan2(dy, dx)) + 90) % 360
        if self._mode == "minute":
            return round(deg / 6) % 60
        h = round(deg / 30) % 12
        if dist >= (self.OUTER + self.INNER) / 2:
            return h or 12
        return h + 12 if h else 0

    # ── mouse ────────────────────────────────────────────────────────────────
    def _take(self, pos) -> bool:
        v = self._value_at(pos)
        if v is None:
            return False
        t = QTime(v, self._t.minute(), self._t.second()) if self._mode == "hour" \
            else QTime(self._t.hour(), v, self._t.second())
        self._t = t
        self.update()
        self.picked.emit(t)
        return True

    def mousePressEvent(self, ev) -> None:
        self._drag = False
        if ev.button() != Qt.MouseButton.LeftButton:
            return
        for part in ("hour", "minute"):
            if self.reading(part).contains(ev.position()):
                self.set_mode(part)
                return
        self._drag = self._take(ev.position())

    def mouseMoveEvent(self, ev) -> None:
        if getattr(self, "_drag", False):
            self._take(ev.position())

    def mouseReleaseEvent(self, _ev) -> None:
        if getattr(self, "_drag", False) and self._mode == "hour":
            self.set_mode("minute")
        self._drag = False

    # ── painting ─────────────────────────────────────────────────────────────
    def paintEvent(self, _ev) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        text, accent, on_accent = qc("#1e1a14"), qc("#73571c"), qc("#fffdf8")
        base = QFont(self.font())
        big = QFont(base)
        big.setPointSizeF(base.pointSizeF() * 1.7)
        big.setBold(True)
        p.setFont(big)
        for part, val, align in (("hour", self._t.hour(), Qt.AlignmentFlag.AlignRight),
                                 ("minute", self._t.minute(), Qt.AlignmentFlag.AlignLeft)):
            p.setPen(accent if part == self._mode else text)
            p.drawText(self.reading(part), align | Qt.AlignmentFlag.AlignVCenter, f"{val:02d}")
        p.setPen(text)
        p.drawText(QRectF(0, 0, self.width(), self._head() - 3), Qt.AlignmentFlag.AlignCenter, ":")

        c, r = self.dial()
        p.setPen(QPen(qc("#c4bba8"), 1))
        p.setBrush(qc("#faf7f2"))
        p.drawEllipse(c, r, r)
        if self._mode == "hour":
            h = self._t.hour()
            k, deg, cur = (self.INNER if h == 0 or h > 12 else self.OUTER), (h % 12) * 30, h
        else:
            k, deg, cur = self.OUTER, self._t.minute() * 6, self._t.minute()
        a = math.radians(deg - 90)
        tip = QPointF(c.x() + r * k * math.cos(a), c.y() + r * k * math.sin(a))
        p.setPen(QPen(accent, 2))
        p.drawLine(c, tip)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(accent)
        p.drawEllipse(c, 3, 3)
        fm = self.fontMetrics()
        knob = max(fm.horizontalAdvance("00"), fm.ascent()) / 2 + 4
        p.drawEllipse(tip, knob, knob)
        p.setFont(base)
        shown = False
        for label, at, v in self._labels():
            on = v == cur
            shown |= on
            p.setPen(on_accent if on else text)
            p.drawText(QRectF(at.x() - 30, at.y() - 15, 60, 30), Qt.AlignmentFlag.AlignCenter, label)
        if not shown:                          # a minute between two numbers
            p.setPen(on_accent)
            p.drawText(QRectF(tip.x() - 30, tip.y() - 15, 60, 30), Qt.AlignmentFlag.AlignCenter, f"{cur:02d}")
        p.end()
