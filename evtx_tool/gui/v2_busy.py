"""The 'Please wait' pop-up of the 2.0 views (Process Dossier, Network
Provenance, Persistence).

Their work runs in the background (coverage, event fetch, process index, the
view's own build), which only the status bar reported: an analyst who did not
look there could not tell the tool was working (user, 2026-11-22).  This pop-up
says what is being done and for how long, like the other tools' "Please Wait"
dialogs, and adds Cancel because these builds can take minutes on large logs.
"""
from __future__ import annotations

import time

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import QDialog, QHBoxLayout, QLabel, QProgressBar, QPushButton, QVBoxLayout


class V2BusyDialog(QDialog):
    cancelled = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("EventHawk — Please Wait")
        self.setWindowFlags(Qt.WindowType.Dialog | Qt.WindowType.CustomizeWindowHint | Qt.WindowType.WindowTitleHint)
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setMinimumWidth(460)
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 22, 28, 18)
        root.setSpacing(10)
        from .text_size import scale_qss
        # Sizes in stylesheets, not QFonts: View > Text Size scales stylesheets (B-13).
        self.heading = QLabel("")
        self.heading.setStyleSheet(scale_qss("font-size: 11pt; font-weight: bold;"))
        self.heading.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.heading.setTextFormat(Qt.TextFormat.PlainText)
        root.addWidget(self.heading)
        self.detail = QLabel("")
        self.detail.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.detail.setTextFormat(Qt.TextFormat.PlainText)
        self.detail.setWordWrap(True)
        root.addWidget(self.detail)
        bar = QProgressBar()
        bar.setRange(0, 0)                   # indeterminate: the steps report no fraction
        bar.setTextVisible(False)
        bar.setFixedHeight(10)
        root.addWidget(bar)
        row = QHBoxLayout()
        self.elapsed = QLabel("")
        # The theme's dim text: "gray" was 3.5:1 on the light background
        # (Claude audit 4, L7-09).
        from .theme import COLORS
        self.elapsed.setStyleSheet(scale_qss(f"font-size: 8pt; color: {COLORS['text_dim']};"))
        row.addWidget(self.elapsed, 1)
        self.btn_cancel = QPushButton("Cancel")
        self.btn_cancel.clicked.connect(self._cancel)
        row.addWidget(self.btn_cancel)
        root.addLayout(row)
        self._finished = False
        self._t0 = time.monotonic()
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)
        self._tick()

    def set_text(self, heading: str, detail: str) -> None:
        self.heading.setText(heading)
        self.detail.setText(detail)

    def _tick(self) -> None:
        s = int(time.monotonic() - self._t0)
        self.elapsed.setText(f"Working for {s // 60}:{s % 60:02d}.  Large logs can take a few minutes.")

    def _cancel(self) -> None:
        if not self._finished:
            self.cancelled.emit()

    def finish(self) -> None:
        """Close because the work is done -- never Cancel.  QDialog.close()
        calls reject(), which is Cancel here: a completed build cancelled
        itself, and another build's late completion cancelled a new one (B-04)."""
        self._finished = True
        self._timer.stop()
        super().reject()                     # QDialog's own: hides it (our reject() only signals Cancel)

    def reject(self) -> None:                # Esc cancels the work, as the button does
        self._cancel()

    def closeEvent(self, event) -> None:      # noqa: N802
        self._timer.stop()
        super().closeEvent(event)
