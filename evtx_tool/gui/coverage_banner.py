"""The data-coverage banner every 2.0 view shows at its top.

Plain text (event-derived host names are never markup), an icon with a text
alternative so the state is not carried by colour or a glyph alone, a
"Details" link for the per-host table, and a collapse toggle that shrinks it
to its first line.  It cannot be closed: a view must always say what it could
not see.  Not modal.
"""
from __future__ import annotations

import html

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy

from evtx_tool.analysis.coverage import State
from evtx_tool.analysis.coverage_text import note

_ICON = {State.FULL: ("ℹ", "Information"),            # ℹ
         State.PARTIAL: ("⚠", "Warning: partial data"),  # ⚠
         State.UNAVAILABLE: ("⛔", "Unavailable")}      # ⛔


class CoverageBanner(QFrame):
    details_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("coverageBanner")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self._text = ""
        self._state = State.FULL
        self.collapsed = False
        lay = QHBoxLayout(self)
        lay.setContentsMargins(8, 6, 8, 6)
        self._icon = QLabel(self)
        self._icon.setTextFormat(Qt.TextFormat.PlainText)
        self._icon.setAlignment(Qt.AlignmentFlag.AlignTop)
        self._label = QLabel(self)
        self._label.setTextFormat(Qt.TextFormat.PlainText)
        self._label.setWordWrap(True)
        self._label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse
                                            | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self._label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self._details = QPushButton("Details", self)
        self._details.setAccessibleName("Data coverage details")
        self._details.clicked.connect(self._on_details)
        self._details_lines: list = []
        self._dlg = None
        self._toggle = QPushButton("Collapse", self)
        self._toggle.setAccessibleName("Collapse or expand the data coverage note")
        self._toggle.clicked.connect(lambda: self.set_collapsed(not self.collapsed))
        lay.addWidget(self._icon)
        lay.addWidget(self._label, 1)
        lay.addWidget(self._details, 0, Qt.AlignmentFlag.AlignTop)
        lay.addWidget(self._toggle, 0, Qt.AlignmentFlag.AlignTop)

    # ── content ──────────────────────────────────────────────────────────────

    def set_need(self, feature: str, section: str, need) -> None:
        self.set_note(note(feature, section, need), need.state)

    def set_note(self, text: str, state: State) -> None:
        self._text = text or ""
        self._state = state
        glyph, name = _ICON[state]
        self._icon.setText(glyph)
        self._icon.setAccessibleName(name)
        self.setAccessibleName(f"Data coverage: {state.value}")
        self.setAccessibleDescription(self._text)
        self._render()

    def text(self) -> str:
        return self._text

    # ── Details (per host, lost inputs) ──────────────────────────────────────

    def set_details(self, lines) -> None:
        self._details_lines = list(lines or [])

    def details_text(self) -> str:
        return "\n".join(self._details_lines) or "No details were worked out for this view."

    def _on_details(self) -> None:
        """Show the details in a plain-text, non-modal window (FH-06: the
        button had no receiver anywhere)."""
        from PySide6.QtWidgets import QDialog, QPlainTextEdit, QVBoxLayout
        if self._dlg is None:
            self._dlg = QDialog(self)
            self._dlg.setWindowTitle("Data coverage details")
            lay = QVBoxLayout(self._dlg)
            self._dlg_text = QPlainTextEdit(self._dlg)
            self._dlg_text.setReadOnly(True)
            self._dlg_text.setAccessibleName("Data coverage details")
            lay.addWidget(self._dlg_text)
            self._dlg.resize(720, 420)
        self._dlg_text.setPlainText(self.details_text())
        self._dlg.show()
        self._dlg.raise_()
        self.details_requested.emit()

    def details_shown(self) -> bool:
        return self._dlg is not None and self._dlg.isVisible()

    def close_details(self) -> None:
        if self._dlg is not None:
            self._dlg.close()

    def icon_label(self) -> QLabel:
        return self._icon

    def visible_text(self) -> str:
        return self._label.text()

    def set_collapsed(self, on: bool) -> None:
        self.collapsed = bool(on)
        self._toggle.setText("Expand" if self.collapsed else "Collapse")
        self._render()

    def _render(self) -> None:
        if self.collapsed:
            first = self._text.split("\n", 1)[0]
            cut = first.split(". ", 1)[0]
            self._label.setText(cut + ("…" if cut != self._text else ""))
        else:
            self._label.setText(self._text)
        # A tooltip is rendered as rich text when it looks like markup: escape it.
        self._label.setToolTip("<p>" + html.escape(self._text).replace("\n", "<br>") + "</p>"
                               if self.collapsed else "")
