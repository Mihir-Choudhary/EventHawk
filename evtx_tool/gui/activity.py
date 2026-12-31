"""The status bar's progress bar, and the line that says how the work ended.

Loading showed a 4 px line in the side panel and a text; when it ended the text
changed and nothing said "done" (or that a load had stopped early).  One small
widget now does both for loading, analysis, tools and exports: a bar while
something runs, then "✓ Loading finished  (11.2 s)".  Only a clean end gets the
tick: a load with damaged or unread logs says so.
"""
from __future__ import annotations

import time

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QProgressBar, QSizePolicy, QWidget

from .text_size import scale_qss
from .theme import COLORS

#: outcome -> (sign, theme colour)
OUTCOMES = {"done": ("✓", "accent"), "problems": ("⚠", "level_warning"),
            "stopped": ("■", "level_warning"), "failed": ("✕", "level_error")}


def took(seconds: float) -> str:
    """A duration as it is read: 0.2 s, 11.2 s, 2 min 5 s."""
    tenths = round(max(0.0, seconds), 1)
    if tenths < 60:
        return f"{tenths:.1f} s"
    s = int(round(seconds))
    return f"{s // 60} min {s % 60} s"


class ActivityBar(QWidget):
    """What is running (the newest first), then how it ended."""

    def __init__(self, parent=None):
        super().__init__(parent)
        row = QHBoxLayout(self)
        row.setContentsMargins(6, 0, 6, 0)
        row.setSpacing(8)
        self.bar = QProgressBar()
        self.bar.setFixedWidth(160)
        self.bar.setAccessibleName("Progress")
        self.note = QLabel("")
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        row.addWidget(self.bar)
        row.addWidget(self.note)
        # Its own width: the status bar shares out spare room, which put the bar mid-way.
        self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Preferred)
        self._jobs: dict = {}              # job -> [text, percent or None, started]
        self.clear()

    def start(self, job: str, text: str = "", pct: "int | None" = None) -> None:
        """*job* runs.  Started again while it runs (a Juggernaut tool counts its
        events, then opens), it keeps its time."""
        t0 = self._jobs.pop(job, [None, None, time.monotonic()])[2]
        self._jobs[job] = [text, pct, t0]
        self._show_running()

    def progress(self, job: str, pct: "int | None") -> None:
        if job in self._jobs:
            self._jobs[job][1] = pct
            self._show_running()

    def running(self, job: str) -> bool:
        return job in self._jobs

    def finish(self, job: str, text: str = "", outcome: str = "done") -> None:
        """*job* ended; no *text*: it ended with nothing to say (a message box said it)."""
        if job not in self._jobs:
            return
        t0 = self._jobs.pop(job)[2]
        if self._jobs:                     # something else still runs: never a tick beside it
            self._show_running()
            return
        self.bar.hide()
        sign, colour = OUTCOMES[outcome]
        self.note.setStyleSheet(scale_qss(f"font-size: 8pt; font-weight: bold; color: {COLORS[colour]};"))
        self.note.setText(f"{sign} {text}  ({took(time.monotonic() - t0)})" if text else "")
        self.note.setVisible(bool(text))
        self.setVisible(bool(text))

    def clear(self) -> None:
        self._jobs.clear()
        self.bar.hide()
        self.note.clear()
        self.note.hide()
        self.hide()

    def paint_now(self) -> None:
        """Draw at once: the caller is about to keep this thread busy."""
        w = self.window()
        if w is not self and w.isVisible():
            p = self.parentWidget()
            if p is not None and p.layout() is not None:
                p.layout().activate()
            self.layout().activate()
            (p or self).repaint()

    def _show_running(self) -> None:
        text, pct, _t0 = next(reversed(self._jobs.values()))
        self.bar.setRange(0, 0 if pct is None else 100)
        self.bar.setTextVisible(pct is not None)
        if pct is not None:
            self.bar.setValue(max(0, min(100, int(pct))))
        self.note.setStyleSheet(scale_qss(f"font-size: 8pt; color: {COLORS['text_dim']};"))
        self.note.setText(text)
        self.note.setVisible(bool(text))
        self.bar.show()
        self.show()
