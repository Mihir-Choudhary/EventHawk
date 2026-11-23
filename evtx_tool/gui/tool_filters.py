"""Quick column filters for the tool windows' tables (user 2026-11-23).

The main grid's Excel-style header popup (``main_window.ColumnFilterPopup``:
every value with its count, search, All / None, Sort A-Z / Z-A, the
Year > Month > Day tree for dates) on any QTableWidget or QTreeWidget of a
tool window.  Clicking a header opens it; the view's own click-to-sort is
replaced by the popup's Sort buttons, as in the main grid.

* Hiding only: rows are hidden, never removed; nothing the tool computed is
  changed.  A line above the table says "Showing X of Y ... (column filters:
  ...)" with Clear filters, and each filtered header shows a filter icon, so
  a narrowed table never looks complete.
* Values are the cell text, or what ``values_for(item, col)`` returns for a
  row that stands for several (a program row stands for its instances: their
  command lines, hosts and start dates).  Dates filter on their date part.
* A tree row with children and no ``values_for`` answer is shown when any of
  its children is; a child's empty cell inherits its parent's value.
* The filters re-apply by themselves when the tool refills its table, also
  with the same number of rows (Codex H-05).
* A filter that hides the selected row clears the selection, so the window
  never acts on (or shows the evidence of) a row that is not on screen
  (audit 2.0h H-2 / H-06).
* Counts are of the rows that carry values: a tree's child rows, not its
  groups (Codex H-02).
* Exports: ``export_scope()`` asks, when filters hide rows, whether to save
  only the rows shown or all of them, and says how many each would be.
"""
from __future__ import annotations

import re

from PySide6.QtCore import QEvent, QObject, QPoint, Qt, QTimer, Signal
from PySide6.QtWidgets import (QApplication, QBoxLayout, QHBoxLayout, QLabel, QPushButton, QSplitter, QTreeWidget,
                               QVBoxLayout, QWidget)

_DATE = re.compile(r"\s*(\d{4}-\d{2}-\d{2})")
POPUP_CAP = 1000                    # values listed at first; a search finds the rest


class ColumnFilters(QObject):
    applied = Signal()               # after every application (a window's own counts follow it)

    def __init__(self, view, *, values_for=None, date_columns=(), noun: str = "rows", skip_columns=()):
        super().__init__(view)
        self.view = view
        self.is_tree = isinstance(view, QTreeWidget)
        self.values_for = values_for
        self.date_columns = set(date_columns)
        self.skip_columns = set(skip_columns)
        self.noun = noun
        self.filters: dict = {}      # column -> (mode, frozenset of values); mode include / exclude / none
        self._popup = None
        self.header = view.header() if self.is_tree else view.horizontalHeader()
        self.header.setSectionsClickable(True)
        self.header.sectionClicked.connect(self.open_popup)
        self.header.viewport().installEventFilter(self)
        self.bar = QWidget()
        bl = QHBoxLayout(self.bar)
        bl.setContentsMargins(2, 0, 2, 0)
        self.label = QLabel(self.bar)
        self.label.setTextFormat(Qt.TextFormat.PlainText)
        self.label.setAccessibleName("Column filters")
        bl.addWidget(self.label)
        self.btn_clear = QPushButton("Clear filters", self.bar)
        self.btn_clear.setAccessibleName("Clear the column filters")
        self.btn_clear.clicked.connect(self.clear)
        bl.addWidget(self.btn_clear)
        bl.addStretch()
        self.bar.setVisible(False)
        self._place_bar()
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(0)
        self._timer.timeout.connect(self.apply)
        m = view.model()
        for sig in (m.rowsInserted, m.rowsRemoved, m.modelReset, m.layoutChanged, m.dataChanged):
            sig.connect(self._schedule)
        if self.is_tree:
            view.itemExpanded.connect(lambda *_a: self._schedule())

    # ── placement ────────────────────────────────────────────────────────────

    def _place_bar(self) -> None:
        v = self.view
        p = v.parentWidget()
        if isinstance(p, QSplitter):
            # Not replaceWidget: PySide hands the replaced widget to Python
            # and dropping that return value deleted the view's children.
            idx = p.indexOf(v)
            box = QWidget()
            lay = QVBoxLayout(box)
            lay.setContentsMargins(0, 0, 0, 0)
            lay.setSpacing(2)
            p.insertWidget(idx, box)
            lay.addWidget(self.bar)
            lay.addWidget(v, 1)                     # moves the view out of the splitter into the box
            return
        lay = p.layout() if p is not None else None
        if isinstance(lay, QBoxLayout) and lay.indexOf(v) >= 0:
            lay.insertWidget(lay.indexOf(v), self.bar)

    # ── values ───────────────────────────────────────────────────────────────

    def _norm(self, col, text) -> str:
        text = "" if text is None else str(text)
        if col in self.date_columns:
            m = _DATE.match(text)
            if m:
                return m.group(1)
        return text

    def _text(self, row, col) -> str:
        if self.is_tree:
            return row.text(col)
        it = self.view.item(row, col)
        return it.text() if it is not None else ""

    def _custom(self, row, col):
        if self.values_for is None:
            return None
        return self.values_for(row, col)

    def values(self, row, col) -> list:
        """The values one row has in a column (several for a row standing for many)."""
        v = self._custom(row, col)
        if v is not None:
            return [self._norm(col, x) for x in v] or [""]
        t = self._text(row, col)
        if self.is_tree and t == "" and row.parent() is not None:
            return self.values(row.parent(), col)
        return [self._norm(col, t)]

    def _ok(self, row, col) -> bool:
        mode, vals = self.filters[col]
        if mode == "none":
            return False
        have = self.values(row, col)
        if mode == "include":
            return any(v in vals for v in have)
        return any(v not in vals for v in have)            # exclude: hidden only when every value is excluded

    def _own_ok(self, row, skip=None) -> bool:
        return all(self._ok(row, c) for c in self.filters if c != skip)

    def _units(self):
        """The rows that carry values: table rows; tree items that answer
        values_for or have no children (their parents follow them)."""
        if not self.is_tree:
            yield from range(self.view.rowCount())
            return

        def walk(it):
            if it.childCount() == 0 or self._custom(it, 0) is not None:
                yield it
                return
            for i in range(it.childCount()):
                yield from walk(it.child(i))
        for i in range(self.view.topLevelItemCount()):
            yield from walk(self.view.topLevelItem(i))

    def counts(self, col) -> dict:
        """{value: rows} over the rows the OTHER column filters leave."""
        out: dict = {}
        for u in self._units():
            if not self._own_ok(u, skip=col):
                continue
            for v in self.values(u, col):
                out[v] = out.get(v, 0) + 1
        return out

    # ── applying ─────────────────────────────────────────────────────────────

    def _schedule(self, *_a) -> None:
        if self.filters:
            self._timer.start()

    def apply(self) -> None:
        v = self.view
        shown = total = 0
        if not self.is_tree:
            for r in range(v.rowCount()):
                ok = self._own_ok(r) if self.filters else True
                v.setRowHidden(r, not ok)
                total += 1
                shown += ok
        else:
            def visit(it) -> bool:
                kids = [visit(it.child(i)) for i in range(it.childCount())]
                if not self.filters:
                    ok = True
                elif it.childCount() and self._custom(it, 0) is None:
                    ok = any(kids)
                else:
                    ok = self._own_ok(it)
                it.setHidden(not ok)
                return ok
            for i in range(v.topLevelItemCount()):
                visit(v.topLevelItem(i))
            for u in self._units():
                total += 1
                shown += not _hidden_in_tree(u)
        self._shown, self._total = shown, total
        self._drop_hidden_selection()
        self._decorate()
        self.applied.emit()

    def _drop_hidden_selection(self) -> None:
        """Deselect the rows the filters hide; a hidden current row stops
        being current (the window's details follow it)."""
        v = self.view
        sm = v.selectionModel()
        if sm is None:
            return
        # The current row first: a window that refills its details on a
        # selection change reads the current row (Persistence showed the
        # hidden item's evidence).
        if self.is_tree:
            cur = v.currentItem()
            if cur is not None and _hidden_in_tree(cur):
                sm.clearCurrentIndex()
            for it in v.selectedItems():
                if _hidden_in_tree(it):
                    it.setSelected(False)
            return
        from PySide6.QtCore import QItemSelectionModel
        r = v.currentRow()
        if r >= 0 and v.isRowHidden(r):
            sm.clearCurrentIndex()
        for r in sorted({ix.row() for ix in sm.selectedIndexes() if v.isRowHidden(ix.row())}):
            sm.select(v.model().index(r, 0), QItemSelectionModel.SelectionFlag.Deselect
                      | QItemSelectionModel.SelectionFlag.Rows)

    def _decorate(self) -> None:
        from evtx_tool.gui.icons import icon
        ic = icon("filter", "accent", 12)
        n = self.view.columnCount()
        for c in range(n):
            on = c in self.filters
            if self.is_tree:
                self.view.headerItem().setIcon(c, ic if on else _no_icon())
            else:
                hi = self.view.horizontalHeaderItem(c)
                if hi is not None:
                    hi.setIcon(ic if on else _no_icon())
        if self.filters:
            names = ", ".join(self.column_title(c) for c in sorted(self.filters))
            self.label.setText(f"Showing {self._shown:,} of {self._total:,} {self.noun} (column filters: {names})")
        self.bar.setVisible(bool(self.filters))

    def column_title(self, c) -> str:
        if self.is_tree:
            return self.view.headerItem().text(c)
        hi = self.view.horizontalHeaderItem(c)
        return hi.text() if hi is not None else str(c)

    def set_filter(self, col, mode, values) -> None:
        if mode == "clear":
            self.filters.pop(col, None)
        else:
            self.filters[col] = (mode, frozenset(str(x) for x in values))
        self.apply()

    def clear(self) -> None:
        self.filters.clear()
        self.apply()

    def shown(self, row) -> bool:
        """Whether a table row (index) or tree item passes the column filters."""
        if not self.filters:
            return True
        if self.is_tree and row.childCount() and self._custom(row, 0) is None:
            return any(self.shown(row.child(i)) for i in range(row.childCount()))
        return self._own_ok(row)

    def hidden_count(self) -> tuple:
        """(rows shown, rows in total): table rows; a tree's value rows (its
        child rows, not the groups above them)."""
        if not self.filters:
            n = sum(1 for _u in self._units()) if self.is_tree else self.view.rowCount()
            return n, n
        self.apply()
        return self._shown, self._total

    def export_scope(self, parent=None):
        """None when nothing is filtered (export as usual); True to export only
        the rows shown, False for all of them, "cancel" when the analyst cancels."""
        if not self.filters:
            return None
        shown, total = self.hidden_count()
        if shown == total:
            return None
        from PySide6.QtWidgets import QMessageBox
        box = QMessageBox(parent or self.view.window())
        box.setWindowTitle("Column filters are on")
        box.setText(f"Column filters show {shown:,} of {total:,} {self.noun}. Export only the {shown:,} shown, "
                    f"or all {total:,}?")
        b_shown = box.addButton(f"Only the {shown:,} shown", QMessageBox.ButtonRole.AcceptRole)
        b_all = box.addButton(f"All {total:,}", QMessageBox.ButtonRole.AcceptRole)
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.exec()
        if box.clickedButton() is b_shown:
            return True
        if box.clickedButton() is b_all:
            return False
        return "cancel"

    # ── the popup ────────────────────────────────────────────────────────────

    def eventFilter(self, obj, ev):
        # A header click opens the popup; sorting is its Sort buttons, as in
        # the main grid (the view's own click-to-sort would also fire).
        if ev.type() == QEvent.Type.MouseButtonPress:
            self.header.setSortIndicatorShown(False)
        return False

    def open_popup(self, col: int) -> None:
        if col in self.skip_columns:
            return
        from evtx_tool.gui.main_window import ColumnFilterPopup
        allv = self.counts(col)
        top = dict(sorted(allv.items(), key=lambda kv: (-kv[1], kv[0]))[:POPUP_CAP])
        if col in self.filters:
            # A chosen value past the first 1,000 is listed too, or reopening
            # the popup showed it unticked and OK dropped it (Codex H-04).
            for x in self.filters[col][1]:
                if x not in top:
                    top[x] = allv.get(x, 0)

        def search(term, deliver, allv=allv):
            t = term.lower()
            deliver({k: n for k, n in allv.items() if t in k.lower()})
        old = self._popup
        if old is not None:
            try:
                old.hide()
                old.deleteLater()
            except RuntimeError:
                pass
        p = ColumnFilterPopup(col, top, parent=self.view, search_provider=search if len(allv) > len(top) else None,
                              date_tree=col in self.date_columns)
        self._popup = p
        if col in self.filters:
            mode, vals = self.filters[col]
            for chk in p._checkboxes:
                v = chk.property("filter_value")
                chk.setChecked(v in vals if mode == "include" else (False if mode == "none" else v not in vals))
        p.filterApplied.connect(self.set_filter)
        p.sortRequested.connect(self.sort)
        hdr = self.header
        x = hdr.sectionViewportPosition(col)
        pos = hdr.viewport().mapToGlobal(QPoint(max(0, x), hdr.height()))
        p.adjustSize()
        scr = QApplication.screenAt(pos) or QApplication.primaryScreen()
        if scr is not None:
            av = scr.availableGeometry()
            if pos.x() + p.width() > av.right() + 1:
                pos.setX(max(av.left(), av.right() + 1 - p.width()))
            if pos.y() + p.height() > av.bottom() + 1:
                pos.setY(max(av.top(), pos.y() - hdr.height() - p.height()))
        p.move(pos)
        p.show()

    def sort(self, col, order) -> None:
        self.view.sortItems(col, order)
        self._schedule()


def _hidden_in_tree(it) -> bool:
    while it is not None:
        if it.isHidden():
            return True
        it = it.parent()
    return False


def _no_icon():
    from PySide6.QtGui import QIcon
    return QIcon()


# Column titles (without a "(UTC)"-style suffix) that hold a time: their
# popup is the Year > Month > Day tree.
DATE_TITLES = {"Start", "End", "Time", "Connected", "Disconnected", "First", "Last", "Last Activity",
               "First created", "Last changed", "Deleted", "First seen", "Last seen"}


def _titles(view) -> list:
    if isinstance(view, QTreeWidget):
        return [view.headerItem().text(c) for c in range(view.columnCount())]
    return [(view.horizontalHeaderItem(c).text() if view.horizontalHeaderItem(c) else "")
            for c in range(view.columnCount())]


def attach(view, noun: str = "rows", values_for=None, skip_columns=()) -> ColumnFilters:
    """Quick column filters on *view* (already in its layout or splitter)."""
    dates = {c for c, t in enumerate(_titles(view)) if t.split(" (")[0].strip() in DATE_TITLES}
    cf = ColumnFilters(view, values_for=values_for, date_columns=dates, noun=noun, skip_columns=skip_columns)
    view._col_filters = cf
    return cf


def wrap(view, noun: str = "rows", values_for=None) -> QWidget:
    """A widget holding the filter line and *view*, for a view that goes into
    a tab or another place without a box layout of its own."""
    box = QWidget()
    lay = QVBoxLayout(box)
    lay.setContentsMargins(0, 0, 0, 0)
    lay.setSpacing(2)
    lay.addWidget(view, 1)
    attach(view, noun, values_for)
    return box
