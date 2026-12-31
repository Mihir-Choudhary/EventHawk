"""The start-up window: the program's name, the step it is on, and a bar.

Between the double-click and the main window nothing was on screen (about 2 s
here once the files are cached, longer on a first start), so a slow start
looked like a click that did not register.
"""
from __future__ import annotations

import os

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import QApplication, QFrame, QHBoxLayout, QLabel, QProgressBar, QVBoxLayout

from .text_size import scale_qss
from .theme import COLORS


class StartupSplash(QFrame):
    def __init__(self, version: str, logo: str = ""):
        super().__init__(None, Qt.WindowType.SplashScreen | Qt.WindowType.FramelessWindowHint)
        self.setObjectName("startupSplash")
        self.setStyleSheet(f"#startupSplash {{ background: {COLORS['bg_main']}; "
                           f"border: 1px solid {COLORS['border']}; }}")
        self.setWindowTitle("EventHawk")
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 22)
        root.setSpacing(14)
        top = QHBoxLayout()
        top.setSpacing(16)
        if logo and os.path.isfile(logo):
            pic = QLabel()
            k = self.devicePixelRatioF()
            pm = QPixmap(logo).scaled(int(56 * k), int(56 * k), Qt.AspectRatioMode.KeepAspectRatio,
                                      Qt.TransformationMode.SmoothTransformation)
            pm.setDevicePixelRatio(k)
            pic.setPixmap(pm)
            top.addWidget(pic)
        name = QLabel(f"EventHawk {version}")
        name.setStyleSheet(scale_qss(f"font-size: 15pt; font-weight: bold; color: {COLORS['text']};"))
        top.addWidget(name, 1)
        root.addLayout(top)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(8)
        root.addWidget(self.bar)
        self.text = QLabel("")
        self.text.setStyleSheet(scale_qss(f"font-size: 9pt; color: {COLORS['text_dim']};"))
        root.addWidget(self.text)
        self.setMinimumWidth(400)

    def step(self, text: str, pct: int) -> None:
        """Show *text*; drawn at once, because the step itself keeps this thread busy."""
        self.text.setText(text)
        self.bar.setValue(pct)
        if not self.isVisible():
            self.adjustSize()
            scr = QApplication.primaryScreen()
            if scr is not None:
                self.move(scr.availableGeometry().center() - self.rect().center())
            self.show()
        QApplication.processEvents()
        self.repaint()

    def finish(self, window) -> None:
        """*window* is up: this one goes."""
        self.close()
        self.deleteLater()
