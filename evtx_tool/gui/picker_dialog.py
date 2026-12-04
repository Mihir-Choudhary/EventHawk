"""
Picker dialog for the advanced filter.

Shows a scrollable, checkable list of values with event counts,
a search bar, and OK / Cancel buttons.

Used for Source, Category, User, and Computer fields —
mirrors Event Log Explorer's "Select sources" / "Select users" popups.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, QSortFilterProxyModel
from PySide6.QtGui import QStandardItem, QStandardItemModel, QFont
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLineEdit, QPushButton,
    QTreeView, QHeaderView, QLabel, QAbstractItemView,
)

from .theme import COLORS


class PickerDialog(QDialog):
    """
    Modal dialog that presents a list of checkable values with counts.

    Parameters
    ----------
    title : str
        Dialog title, e.g. "Select sources".
    items : dict[str, int]
        Mapping of value → event count, e.g. {"Application Error": 793, ...}.
    pre_selected : set[str] | None
        Values that should start checked.  None = start unchecked.
    parent : QWidget | None
    """

    def __init__(
        self,
        title: str,
        items: dict[str, int],
        pre_selected: set[str] | None = None,
        parent=None,
    ):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(420, 480)
        self.setMinimumSize(300, 250)
        self._items = items
        self._pre_selected = pre_selected or set()
        self._build_ui()

    # ── Build UI ──────────────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        # ── Model ─────────────────────────────────────────────────────────
        self._model = QStandardItemModel()
        self._model.setHorizontalHeaderLabels(["Value", "Count"])

        for value, count in self._items.items():
            item_val = QStandardItem(value)
            item_val.setCheckable(True)
            item_val.setEditable(False)
            if value in self._pre_selected:
                item_val.setCheckState(Qt.CheckState.Checked)
            else:
                item_val.setCheckState(Qt.CheckState.Unchecked)

            # A number, so the column sorts by value: as text it sorted
            # 9, 85, 5, 2, 1000 (Gemini audit 4 validation, VAL4-17).
            item_cnt = QStandardItem()
            item_cnt.setData(int(count), Qt.ItemDataRole.DisplayRole)
            item_cnt.setEditable(False)
            item_cnt.setTextAlignment(
                Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
            )
            font = QFont("Consolas", 9)
            item_cnt.setFont(font)

            self._model.appendRow([item_val, item_cnt])

        # ── Proxy for search ──────────────────────────────────────────────
        # Ticks the analyst makes while a search is shown are kept when the
        # search is cleared (VAL4-17: they were overwritten by the ticks from
        # before the search); the search's own automatic ticks are not.
        self._auto_ticking = False
        self._search_edits: dict = {}
        self._model.itemChanged.connect(self._on_item_changed)
        self._proxy = QSortFilterProxyModel()
        self._proxy.setSourceModel(self._model)
        self._proxy.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self._proxy.setFilterKeyColumn(0)

        # ── Tree view ─────────────────────────────────────────────────────
        self._tree = QTreeView()
        self._tree.setModel(self._proxy)
        self._tree.setRootIsDecorated(False)
        self._tree.setAlternatingRowColors(True)
        self._tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._tree.setSortingEnabled(True)
        self._tree.header().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self._tree.header().setStretchLastSection(False)
        self._tree.setColumnWidth(0, 320)   # Name
        self._tree.setColumnWidth(1, 60)    # Size
        self._tree.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        layout.addWidget(self._tree)

        # ── Search + buttons ──────────────────────────────────────────────
        bottom = QHBoxLayout()
        lbl = QLabel("Search:")
        bottom.addWidget(lbl)

        self._search = QLineEdit()
        self._search.setPlaceholderText("Filter values...")
        self._search.setClearButtonEnabled(True)
        self._search.textChanged.connect(self._on_search_changed)
        bottom.addWidget(self._search)

        # Select all / none
        btn_all = QPushButton("All")
        btn_all.setToolTip("Check all visible items")
        btn_all.clicked.connect(self._check_all)
        bottom.addWidget(btn_all)

        btn_none = QPushButton("None")
        btn_none.setToolTip("Uncheck all items")
        btn_none.clicked.connect(self._uncheck_all)
        bottom.addWidget(btn_none)

        btn_ok = QPushButton("OK")
        btn_ok.setDefault(True)
        btn_ok.clicked.connect(self.accept)
        bottom.addWidget(btn_ok)

        btn_cancel = QPushButton("Cancel")
        btn_cancel.clicked.connect(self.reject)
        bottom.addWidget(btn_cancel)

        layout.addLayout(bottom)

        # ── Style ─────────────────────────────────────────────────────────
        self.setStyleSheet(f"""
            QDialog {{
                background: {COLORS['bg_panel']};
                color: {COLORS['text']};
            }}
            QTreeView {{
                background: {COLORS['bg_main']};
                color: {COLORS['text']};
                alternate-background-color: {COLORS.get('bg_alt_row', '#ede8d8')};
                border: 1px solid {COLORS['border']};
                font-size: 9pt;
            }}
            QTreeView::item {{
                padding: 2px 4px;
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
            QLineEdit {{
                background: {COLORS['bg_main']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border_input']};
                border-radius: 3px;
                padding: 3px 6px;
            }}
            QPushButton {{
                background: {COLORS['bg_header']};
                color: {COLORS['text']};
                border: 1px solid {COLORS['border']};
                border-radius: 3px;
                padding: 4px 12px;
                font-size: 9pt;
            }}
            QPushButton:hover {{
                background: {COLORS.get('accent', '#73571c')};
                color: white;
            }}
            QLabel {{
                color: {COLORS['text_dim']};
                font-size: 9pt;
            }}
        """)

    # ── Actions ───────────────────────────────────────────────────────────────

    def _on_item_changed(self, item) -> None:
        if (not self._auto_ticking and item.column() == 0
                and getattr(self, "_ticks_before_search", None) is not None):
            # An analyst who edits the search's ticks keeps what the search
            # shows as it now stands: unticking admin_test to keep admin_prod
            # lost admin_prod when the search was cleared (Gemini audit 5,
            # GEM5-12).  With no edit, the search's own ticks are undone (3-12).
            for proxy_row in range(self._proxy.rowCount()):
                src = self._proxy.mapToSource(self._proxy.index(proxy_row, 0)).row()
                shown = self._model.item(src, 0)
                if shown is not None:
                    self._search_edits[src] = shown.checkState()
            self._search_edits[item.row()] = item.checkState()

    def _on_search_changed(self, text: str) -> None:
        """Update filter and auto-select matching items (Excel-like behavior)."""
        self._proxy.setFilterFixedString(text)
        self._auto_ticking = True
        try:
            self._apply_search_ticks(text)
        finally:
            self._auto_ticking = False

    def _apply_search_ticks(self, text: str) -> None:
        if not text:
            # Search cleared: put back the ticks from before the search.  This
            # ticked EVERY item, losing the analyst's selection (Gemini 3-12).
            # The analyst's own ticks made during the search win (VAL4-17).
            saved = getattr(self, "_ticks_before_search", None)
            self._ticks_before_search = None
            edits, self._search_edits = self._search_edits, {}
            if saved is not None:
                for row in range(self._model.rowCount()):
                    item = self._model.item(row, 0)
                    if item:
                        item.setCheckState(edits.get(row, saved.get(row, item.checkState())))
            return
        if getattr(self, "_ticks_before_search", None) is None:
            self._ticks_before_search = {
                row: self._model.item(row, 0).checkState()
                for row in range(self._model.rowCount()) if self._model.item(row, 0)}
        # Build set of source rows that are visible after filtering
        visible_source_rows = set()
        for proxy_row in range(self._proxy.rowCount()):
            src_idx = self._proxy.mapToSource(self._proxy.index(proxy_row, 0))
            visible_source_rows.add(src_idx.row())
        # Check visible items, uncheck hidden items
        for row in range(self._model.rowCount()):
            item = self._model.item(row, 0)
            if item:
                state = Qt.CheckState.Checked if row in visible_source_rows else Qt.CheckState.Unchecked
                item.setCheckState(state)

    def _check_all(self) -> None:
        """Check all currently visible (not filtered out) items."""
        for row in range(self._proxy.rowCount()):
            src_idx = self._proxy.mapToSource(self._proxy.index(row, 0))
            item = self._model.itemFromIndex(src_idx)
            if item:
                item.setCheckState(Qt.CheckState.Checked)

    def _uncheck_all(self) -> None:
        """Uncheck every item (visible or not)."""
        for row in range(self._model.rowCount()):
            item = self._model.item(row, 0)
            if item:
                item.setCheckState(Qt.CheckState.Unchecked)

    # ── Result ────────────────────────────────────────────────────────────────

    def selected_values(self) -> set[str]:
        """Return the set of checked values after the dialog is accepted."""
        result: set[str] = set()
        for row in range(self._model.rowCount()):
            item = self._model.item(row, 0)
            if item and item.checkState() == Qt.CheckState.Checked:
                result.add(item.text())
        return result
