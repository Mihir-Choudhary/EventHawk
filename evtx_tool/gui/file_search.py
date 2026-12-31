"""The search box above a list of logs: the inputs, and the Tab-per-file list.

It hides the rows that do not match, nothing else: what is parsed, loaded or
open does not change.  Every word typed must occur, in any case, in the row's
text, the file's own name or the name of its folder (a host, in a collection
with one folder per host).
"""
from __future__ import annotations

import os

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QLabel, QLineEdit, QTreeWidget

_PATH = Qt.ItemDataRole.UserRole


class FileSearch(QLineEdit):
    open_requested = Signal(object)              # Enter: the first matching row

    def __init__(self, view, is_file=None, group_key=None, parent=None):
        """*is_file(path)*: False for a row that is not a log (All Events, an
        Around tab): always shown, never counted.  *group_key*: the path value
        of a row that holds logs (Empty logs)."""
        super().__init__(parent)
        self.view, self._is_file, self._group = view, is_file or (lambda p: True), group_key
        self._opened: list = []                  # groups this search expanded
        self.setPlaceholderText("Search files")
        self.setAccessibleName("Search the file list")
        self.setToolTip("Show only the logs whose name or folder contains what you type (every word).\n"
                        "Enter opens the first one; Esc shows them all.")
        self.setClearButtonEnabled(True)
        self._count = QLabel(self)
        self._count.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self._count.setStyleSheet("background: transparent; border: none; font-size: 8pt;")
        self.textChanged.connect(self.apply)
        if not isinstance(view, QTreeWidget):
            view.itemSelectionChanged.connect(self._drop_hidden_selection)

    def count_text(self) -> str:
        return self._count.text()

    # ── matching ─────────────────────────────────────────────────────────────
    def _matches(self, item, words) -> bool:
        if isinstance(self.view, QTreeWidget):
            text, path = item.text(0), item.data(0, _PATH) or item.toolTip(0).split("\n")[0]
        else:
            text, path = item.text(), item.data(_PATH) or ""
        path = str(path).rstrip("\\/")
        hay = " ".join((text, os.path.basename(path), os.path.basename(os.path.dirname(path)))).casefold()
        return all(w in hay for w in words)

    def _rows(self):
        """(log rows, groups)"""
        v = self.view
        if not isinstance(v, QTreeWidget):
            return [v.item(i) for i in range(v.count())], []
        rows, groups = [], []
        for i in range(v.topLevelItemCount()):
            it = v.topLevelItem(i)
            p = it.data(0, _PATH)
            if self._group is not None and p == self._group:
                groups.append(it)
                rows += [it.child(j) for j in range(it.childCount())]
            elif self._is_file(p):
                rows.append(it)
        return rows, groups

    def apply(self, *_a) -> None:
        words = self.text().casefold().split()
        rows, groups = self._rows()
        shown = 0
        for it in rows:
            ok = not words or self._matches(it, words)
            it.setHidden(not ok)
            shown += ok
        for g in groups:
            hit = any(not g.child(j).isHidden() for j in range(g.childCount()))
            g.setHidden(bool(words) and not hit)
            if words and hit and not g.isExpanded():
                g.setExpanded(True)
                self._opened.append(g)
            elif not words and g in self._opened:
                g.setExpanded(False)
        if not words:
            self._opened = []
        self._count.setText(f"{shown:,} of {len(rows):,}" if words else "")
        self._place_count()
        if not isinstance(self.view, QTreeWidget):
            self._drop_hidden_selection()

    def _drop_hidden_selection(self) -> None:
        """A row that is not on screen is never selected: Remove would take it."""
        for it in self.view.selectedItems():
            if it.isHidden():
                it.setSelected(False)

    def refresh(self) -> None:
        """Rows were removed: count and hide again.  Called by the window, not
        by the model's signals: reading the rows from Python while Qt is still
        adding or removing them corrupted memory (a crash on exit)."""
        if self.text():
            self.apply()

    def first_match(self):
        return next((it for it in self._rows()[0] if not it.isHidden()), None) if self.text().strip() else None

    # ── keys and layout ──────────────────────────────────────────────────────
    def keyPressEvent(self, ev) -> None:
        if ev.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            it = self.first_match()
            if it is not None:
                self.open_requested.emit(it)
            return
        if ev.key() == Qt.Key.Key_Escape and self.text():
            self.clear()
            return
        super().keyPressEvent(ev)

    def resizeEvent(self, ev) -> None:
        super().resizeEvent(ev)
        self._place_count()

    def _place_count(self) -> None:
        self._count.adjustSize()
        w = self._count.width() if self._count.text() else 0
        self._count.setVisible(bool(w))
        self.setTextMargins(0, 0, w + 4 if w else 0, 0)
        self._count.move(self.width() - w - 28, (self.height() - self._count.height()) // 2)   # left of the x
