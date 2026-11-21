"""
EventHawk — Main Window (PySide6)

Layout (3-panel + status bar):
  Left  : Input panel  — files, profiles, filters, analysis toggles, parse/stop
  Center: Events table (top splitter) + event detail (bottom splitter)
  Bottom: Analysis tabs — ATT&CK | IOCs | Chains | Case
  Status: Stats bar
"""

from __future__ import annotations

import contextlib
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

# Juggernaut WiFi History / Remote Assistance / session filter load EVERY
# matching event (user, 2026-11-06: no limits).  They load only when opened, so
# above this many events the tool asks first, with the count and about how much
# memory the load takes (measured 2.0-2.5 KB per event on the corpus; 3 KB is
# quoted, never less than it will take).
JM_LOAD_CONFIRM_ROWS = 200_000
JM_LOAD_KB_PER_EVENT = 3


def _jm_load_question(tool: str, n: int) -> str:
    mb = n * JM_LOAD_KB_PER_EVENT / 1024
    size = f"about {mb / 1024:,.1f} GB" if mb >= 1024 else f"about {mb:,.0f} MB"
    return (f"{tool} will load {n:,} events into memory ({size}).\n\n"
            f"Large loads can take a while and use a lot of memory; nothing is left out.\n\nLoad them?")


# Every CSV this window writes is formula-safe (see exporters.csv_cell).
from evtx_tool.output.exporters import safe_csv_writer as _safe_csv_writer  # noqa: E402
from evtx_tool.output.exporters import SafeDictWriter as _SafeDictWriter    # noqa: E402
from evtx_tool.output.exporters import event_data_text as _event_data_text  # noqa: E402
from evtx_tool.output.exporters import export_open as _export_open          # noqa: E402

from PySide6.QtCore import (
    QEvent, QModelIndex, QObject, QPoint, QSortFilterProxyModel, Qt, QThread, QTimer, Signal, Slot,
    QPropertyAnimation, QEasingCurve, QSettings, QFileSystemWatcher, QByteArray,
)
from PySide6.QtGui import (
    QAction, QColor, QFont, QKeySequence, QIcon, QPainter, QPixmap, QShortcut,
    QStandardItem, QStandardItemModel,
)
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDateTimeEdit,
    QDialog, QDialogButtonBox, QFileDialog, QFrame, QGridLayout, QGroupBox, QHBoxLayout,
    QHeaderView, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMainWindow, QMessageBox, QProgressBar, QProgressDialog, QPushButton, QRadioButton,
    QScrollArea,
    QSizePolicy, QSplitter, QStatusBar, QStyle, QStyleOptionComboBox,
    QStylePainter, QTabWidget, QTableView, QTableWidget,
    QTableWidgetItem, QTextBrowser, QToolBar, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget, QSpinBox,
)
from PySide6.QtCore import QDateTime

from .models import (
    EventTableModel, EventFilterProxyModel, COLUMNS, COL_DEFAULT_COUNT,
    COL_RECORD_ID, COL_EVENT_RECORD_ID, set_tz_config, apply_tz, set_ts_precision, get_ts_precision,
    apply_tz_exact,
)
from .worker import ParseWorker, AnalysisWorker
from evtx_tool.analysis.analysis_runner import AnalysisRunner
from .theme import COLORS, qc, rebuild_on_theme, tc
from .filter_dialog import FilterDialog
from evtx_tool.core.heavyweight.sql_paths import sql_path_list as _sql_path_list  # Gemini 13-01


# ── helpers ───────────────────────────────────────────────────────────────────

def _sep(parent=None) -> QFrame:
    """Thin horizontal line separator."""
    f = QFrame(parent)
    f.setFrameShape(QFrame.Shape.HLine)
    f.setFrameShadow(QFrame.Shadow.Plain)
    return f


def _menu_icon(name: str):
    """Line icon for a context-menu entry (the entries used emoji / glyph
    prefixes, which drew in the emoji font's colours and sizes)."""
    from .icons import icon
    return icon(name, "text_dim", 16)


def _short_log_name(path: str) -> str:
    """A log's file name as people read it in the file list:
    "Microsoft-Windows-PowerShell%4Operational.evtx" -> "PowerShell / Operational".
    ("%4" is how Windows writes the "/" of a channel name in a file name.)
    Display only -- the path itself is kept with the item and shown as its
    tooltip."""
    name = os.path.basename(path)
    if name.lower().endswith(".evtx"):
        name = name[:-5]
    name = name.replace("%4", " / ")
    if name.startswith("Microsoft-Windows-") and len(name) > len("Microsoft-Windows-"):
        name = name[len("Microsoft-Windows-"):]
    return name or os.path.basename(path)


def _section_label(text: str) -> QLabel:
    lbl = QLabel(text.upper())
    lbl.setObjectName("sectionHeader")
    return lbl


def _escape_html(s: str) -> str:
    return (
        str(s)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


# ── CheckableComboBox ─────────────────────────────────────────────────────────

def unique_display_names(paths) -> dict:
    """Map each path to the shortest trailing path segment that is unambiguous.

    Pull Security.evtx from every domain controller in a forest and every file
    has the same basename. The DATA stays correct — the engine keys on the full
    path — but three tabs all labelled "Security.evtx" leave the analyst unable
    to say which host an event came from, which makes correct data unusable as
    evidence.

    So a label grows leftwards along its own path only as far as it must:

        DC01/Security.evtx , DC02/Security.evtx  ->  "DC01/Security.evtx", "DC02/Security.evtx"
        Security.evtx      , System.evtx         ->  "Security.evtx", "System.evtx"

    Files with unique basenames are unaffected. A tooltip still carries the
    full path; this is about what is readable without hovering.
    """
    seen: list = []
    for p in paths:                       # dedupe, keep caller order
        if p not in seen:
            seen.append(p)
    parts = {p: [seg for seg in os.path.normpath(str(p)).split(os.sep) if seg]
             for p in seen}
    out = {}
    for p in seen:
        segs = parts[p] or [str(p)]
        label = segs[-1]
        for depth in range(1, len(segs) + 1):
            cand = os.sep.join(segs[-depth:])
            label = cand
            if not any(q != p and os.sep.join(parts[q][-depth:]) == cand
                       for q in seen):
                break
        out[p] = label
    return out


def _relayout(model) -> None:
    """Tell the views a display-only change (time zone, precision) re-renders
    every row.  layoutChanged must follow layoutAboutToBeChanged: a filter
    proxy saves its persistent indexes on the first and remaps them on the
    second.  The lone layoutChanged these refreshes sent left the selection
    and the view holding indexes into the proxy's freed mapping, and the next
    selectedRows() crashed the app (access violation, about one time zone
    change in three in tests/test_detail_refresh_and_bookmark_clear.py)."""
    model.layoutAboutToBeChanged.emit()
    model.layoutChanged.emit()


class CheckableComboBox(QComboBox):
    """
    A QComboBox that shows checkable items in its popup.

    - Display text summarises selection: "All profiles", "3 of 7 selected", etc.
    - Popup stays open while the user checks / unchecks items (click-to-toggle).
    - All/None buttons in the parent layout call checkAll() / uncheckAll().
    """

    def __init__(self, placeholder: str = "— none —", parent=None):
        super().__init__(parent)
        self._placeholder = placeholder
        self._skip_hide   = False

        # Replace the default string model with a checkable item model
        self._chk_model = QStandardItemModel(self)
        self._proxy_model = QSortFilterProxyModel(self)
        self._proxy_model.setSourceModel(self._chk_model)
        self._proxy_model.setFilterCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        self.setModel(self._proxy_model)

        # Inject search bar into the popup container
        self._search_bar = QLineEdit()
        self._search_bar.setPlaceholderText("Search profiles...")
        self._search_bar.setClearButtonEnabled(True)
        self._search_bar.textChanged.connect(self.setFilterText)
        
        container = self.view().parentWidget()
        if container and container.layout():
            container.layout().insertWidget(0, self._search_bar)

        # Toggle check-state when the user clicks inside the dropdown.
        #
        # This MUST NOT use the view's pressed/clicked signals. Qt's own
        # ItemIsUserCheckable handling in QAbstractItemView already toggles a
        # checkable item on mouse RELEASE, so toggling again on press meant
        # every click toggled twice: the profile flicked on and instantly back
        # off, looking like it "deselects itself". Filtering the release and
        # consuming it leaves exactly one toggle per click, whatever the style
        # does with the indicator.
        self.view().viewport().installEventFilter(self)

    def setFilterText(self, text: str) -> None:
        """Filter the displayed items based on search text."""
        self._proxy_model.setFilterWildcard(f"*{text}*")

    # ── population ────────────────────────────────────────────────────────────

    def addCheckItem(self, text: str, checked: bool = False,
                     tooltip: str = "") -> None:
        """Append one checkable row."""
        item = QStandardItem(text)
        item.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
        item.setCheckState(
            Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        )
        if tooltip:
            item.setToolTip(tooltip)
        self._chk_model.appendRow(item)
        self.update()

    def clearItems(self) -> None:
        """Remove all rows."""
        self._chk_model.clear()
        self.update()

    # ── read checked state ────────────────────────────────────────────────────

    def checkedItems(self) -> list[str]:
        return [
            self._chk_model.item(i).text()
            for i in range(self._chk_model.rowCount())
            if self._chk_model.item(i).checkState() == Qt.CheckState.Checked
        ]

    def checkAll(self) -> None:
        """Check all currently visible (filtered) items."""
        for i in range(self._proxy_model.rowCount()):
            idx = self._proxy_model.index(i, 0)
            src_idx = self._proxy_model.mapToSource(idx)
            self._chk_model.itemFromIndex(src_idx).setCheckState(Qt.CheckState.Checked)
        self.update()

    def uncheckAll(self) -> None:
        """Uncheck all currently visible (filtered) items."""
        for i in range(self._proxy_model.rowCount()):
            idx = self._proxy_model.index(i, 0)
            src_idx = self._proxy_model.mapToSource(idx)
            self._chk_model.itemFromIndex(src_idx).setCheckState(Qt.CheckState.Unchecked)
        self.update()

    # ── popup stays open while clicking items ─────────────────────────────────

    def eventFilter(self, obj, event):  # noqa: N802  (Qt naming)
        """Own the click that toggles a row, so Qt does not toggle it too."""
        if (obj is self.view().viewport()
                and event.type() == QEvent.Type.MouseButtonRelease
                and event.button() == Qt.MouseButton.LeftButton):
            index = self.view().indexAt(event.position().toPoint())
            if index.isValid():
                self._toggle_index(index)
                self._skip_hide = True
                return True          # consumed: Qt must not toggle it as well
        return super().eventFilter(obj, event)

    def _toggle_index(self, index) -> None:
        src_index = self._proxy_model.mapToSource(index)
        item = self._chk_model.itemFromIndex(src_index)
        if item is None:
            return
        item.setCheckState(
            Qt.CheckState.Unchecked
            if item.checkState() == Qt.CheckState.Checked
            else Qt.CheckState.Checked
        )

    def _on_item_pressed(self, index) -> None:
        """Kept for any external caller; toggling now happens on release."""
        self._toggle_index(index)
        self._skip_hide = True

    def hidePopup(self) -> None:
        if self._skip_hide:
            self._skip_hide = False
            return
        if hasattr(self, '_search_bar'):
            self._search_bar.clear()
        super().hidePopup()

    # ── custom paint: show summary text in the closed combo ───────────────────

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QStylePainter(self)
        opt = QStyleOptionComboBox()
        self.initStyleOption(opt)

        checked = self.checkedItems()
        total   = self._chk_model.rowCount()
        if total == 0:
            opt.currentText = self._placeholder
        elif len(checked) == total:
            opt.currentText = f"All  ({total})"
        elif len(checked) == 0:
            opt.currentText = self._placeholder
        else:
            opt.currentText = f"{len(checked)} / {total}  selected"

        painter.drawComplexControl(QStyle.ComplexControl.CC_ComboBox, opt)
        painter.drawControl(QStyle.ControlElement.CE_ComboBoxLabel, opt)


# ── Column Filter Popup (Excel-style header dropdown) ─────────────────────────

# ── Date-tree support for the timestamp column filter ────────────────────────
# Roles used by the Year → Month → Day QTreeWidget built for the timestamp
# column.  Kept off Qt.DisplayRole so the visible label ("May  (1,203)") and
# the value the filter actually emits ("2024-05-14") can never drift apart.
_ROLE_FILTER_VALUE = Qt.ItemDataRole.UserRole + 1
_ROLE_HOURS_LOADED = Qt.ItemDataRole.UserRole + 6
_ROLE_SORT_KEY     = Qt.ItemDataRole.UserRole + 2
# Counts are stored as STRINGS, not ints.  Pushing a Python int through
# QTreeWidgetItem.setData goes via shiboken, which raises OverflowError for
# anything above 2**63-1 -- the same marshalling limit that produced the
# unsigned-64-bit corruption fixed elsewhere in this file.  A count that big is
# not realistic for COUNT(*), but the flat checkbox list survives it (it only
# formats a label), and the timestamp popup must not be the one column that
# fails to open.
_ROLE_COUNT        = Qt.ItemDataRole.UserRole + 3
_ROLE_SEARCH_KEY   = Qt.ItemDataRole.UserRole + 4

_MONTH_NAMES = (
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
)

# Dates that do not parse as YYYY-MM-DD are grouped here rather than dropped.
# Forensic integrity: an unparseable date is still evidence and must remain
# selectable, so the analyst can see it exists instead of it silently
# vanishing from the filter list.
_DATE_UNKNOWN_GROUP = "(unparsed date)"


class _DateLeafProxy:
    """Makes one day-leaf of the date tree quack like the flat list's QCheckBox.

    ``ColumnFilterPopup`` was written against a flat ``list[QCheckBox]``:
    ``_apply``, ``_check_all``, ``_check_none`` and the pre-check reflection in
    ``MainWindow._show_col_filter_popup`` all iterate ``self._checkboxes`` and
    call ``property("filter_value")`` / ``isChecked`` / ``setChecked`` /
    ``isVisible`` / ``setVisible``.

    Rather than fork that logic (it carries fixes for the popup-truncation bug
    and the include-vs-exclude mode heuristic, both of which users hit in the
    field), each *day* item is wrapped in this adapter and appended to
    ``_checkboxes``.  Every existing caller keeps working unchanged and still
    sees exactly the same flat ``YYYY-MM-DD`` values it saw before.

    Only leaves are wrapped.  Year and month rows are pure UI and are
    deliberately NOT in ``_checkboxes`` — emitting "2024" or "2024-05" as if it
    were a date would produce a filter that matches no rows.
    """

    __slots__ = ("_item", "_popup")

    def __init__(self, item: QTreeWidgetItem, popup: "ColumnFilterPopup"):
        self._item = item
        self._popup = popup

    def property(self, name: str):
        if name == "filter_value":
            return self._item.data(0, _ROLE_FILTER_VALUE)
        return None

    def isChecked(self) -> bool:
        return self._item.checkState(0) == Qt.CheckState.Checked

    def setChecked(self, checked: bool) -> None:
        # Routed through the popup so the parent month/year rows pick up the
        # resulting tri-state.  External callers (the pre-check reflection)
        # therefore leave the tree visually consistent without knowing it is
        # a tree at all.
        self._popup._set_leaf_checked(self._item, bool(checked))

    def isVisible(self) -> bool:
        return not self._item.isHidden()

    def setVisible(self, visible: bool) -> None:
        self._item.setHidden(not visible)


def _chevron_path(name: str) -> str:
    """Absolute path of a chevron image in evtx_tool/resources/images."""
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "resources", "images", name)


_TICK_DELEGATE_CLS = None


def _contrast_ratio(a, b) -> float:
    """WCAG contrast ratio of two QColors."""
    def lum(c):
        def ch(v):
            v /= 255
            return v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
        return 0.2126 * ch(c.red()) + 0.7152 * ch(c.green()) + 0.0722 * ch(c.blue())
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _tick_ink(fill):
    """Colour for a tick drawn on *fill*: white or near-black, else black.

    White or the theme's near-black, whichever contrasts more; if that is
    still under 4.5:1 (Dark's accent amber gives 4.48:1), pure black.
    """
    cands = (QColor("#ffffff"), QColor("#1e1a14"))
    best = max(cands, key=lambda c: _contrast_ratio(c, fill))
    # Qt's own black (not a hex literal: it is picked per theme by contrast,
    # so it has no light/dark pair of its own).
    return best if _contrast_ratio(best, fill) >= 4.5 else QColor(Qt.GlobalColor.black)


def _tick_delegate_class():
    """The date tree's tick-drawing delegate class, built once (imports kept local)."""
    global _TICK_DELEGATE_CLS
    if _TICK_DELEGATE_CLS is not None:
        return _TICK_DELEGATE_CLS
    from PySide6.QtCore import QPointF, QRectF
    from PySide6.QtGui import QPainterPath, QPen
    from PySide6.QtWidgets import QStyledItemDelegate, QStyleOptionViewItem, QStyle

    class _TickDelegate(QStyledItemDelegate):
        """Paints a tick (checked) or a dash (partly checked) in each checkbox.

        The popup's stylesheet draws the indicator as a filled square, so
        "all", "some" and "none" of a year, month or day differed only by a
        shade of amber.  A spreadsheet-style tick and dash make the three
        states readable at a glance.  Painting only: check state, lazy hour
        loading and the emitted filter values are untouched.
        """

        def paint(self, painter, option, index) -> None:
            super().paint(painter, option, index)
            state = index.data(Qt.ItemDataRole.CheckStateRole)
            if state is None:
                return
            state = Qt.CheckState(state)
            if state == Qt.CheckState.Unchecked:
                return
            opt = QStyleOptionViewItem(option)
            self.initStyleOption(opt, index)
            widget = option.widget
            style = widget.style() if widget is not None else QApplication.style()
            box = style.subElementRect(
                QStyle.SubElement.SE_ItemViewItemCheckIndicator, opt, widget)
            if not box.isValid():
                return
            # The indicator's fill (see _apply_popup_style) is the theme's
            # accent when checked and its focus amber when partly checked;
            # read it from COLORS so it follows whatever theme is active, and
            # draw with an ink that stays readable on it (_tick_ink).
            fill = QColor(COLORS["accent"] if state == Qt.CheckState.Checked
                          else COLORS["border_focus"])
            ink = _tick_ink(fill)
            pen = QPen(ink, 2)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.save()
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.setPen(pen)
            b = QRectF(box).adjusted(3, 3, -3, -3)
            if state == Qt.CheckState.Checked:
                path = QPainterPath()
                path.moveTo(b.left(), b.top() + b.height() * 0.55)
                path.lineTo(b.left() + b.width() * 0.38, b.bottom())
                path.lineTo(b.right(), b.top())
                painter.drawPath(path)
            else:
                y = b.center().y()
                painter.drawLine(QPointF(b.left(), y), QPointF(b.right(), y))
            painter.restore()

    _TICK_DELEGATE_CLS = _TickDelegate
    return _TickDelegate


class ColumnFilterPopup(QDialog):
    """
    Excel-style dropdown that appears when clicking a filterable column header.

    Shows checkboxes for every unique value in that column.
    Unchecked values are excluded via Quick Filter.
    """

    # Signal:  (column_index, mode, values)
    #   mode = "include"  → keep only rows whose value is IN values  (use when popup
    #                       was truncated or user picked a small subset)
    #   mode = "exclude"  → keep all rows EXCEPT those whose value is IN values
    #                       (efficient when user unchecked only a few)
    #   mode = "clear"    → no filter for this column
    # Sending mode explicitly (instead of always emitting "excluded") fixes the
    # truncation bug: the popup caps at the top 1000 unique values, so events
    # with values outside that set used to slip past an EXCLUDE filter.
    # Signal(object) for the value list, not Signal(list): a QVariantList
    # round-trip coerces ints to signed int64 (see _JMAnalysisMaterializeWorker).
    # Today these values are always str(), so nothing is corrupted -- this is
    # precautionary, so a future column that emits raw ints cannot silently
    # filter on a mangled value and hide the matching rows.
    filterApplied = Signal(int, str, object)
    sortRequested = Signal(int, Qt.SortOrder)  # (column_index, order)

    # Matches of one search added as checkboxes at most (the value typed is
    # always among them); see _merge_search_results.
    _SEARCH_SHOW = 5000

    # Columns that support dropdown filtering  →  event-dict key
    FILTERABLE = {
        1:  "event_id",        # Event ID
        2:  "level_name",      # Level
        3:  "timestamp_date",  # Timestamp — date-level grouping (YYYY-MM-DD)
        4:  "computer",        # Computer
        5:  "channel",         # Channel
        6:  "user_id",         # User
        8:  "source_file",     # Source File
        # ── Extended columns ──────────────────────────────────────────────
        9:  "keywords",        # Keywords
        10: "opcode",          # Operational Code
        11: "log",             # Log
        12: "process_id",      # Process ID
        13: "thread_id",       # Thread ID
        # 15 Session ID: no parser fills session_id, so its popup was always
        # empty (Gemini audit 3-18); not offered.
        19: "correlation_id",  # Correlation Id
        21: "provider",        # Provider
    }

    def __init__(self, col_index: int, values: dict, parent=None,
                 search_provider=None, hour_provider=None):
        """
        Parameters
        ----------
        col_index : int
            Column index (matches COLUMNS list).
        values : dict
            ``{display_value: count}`` — from metadata or live data.
        search_provider : callable | None
            ``search_provider(term: str, callback: Callable[[dict], None])``.
            When provided, typing in the search box triggers a debounced query
            of the FULL underlying dataset (not just the top-1000 values shown
            initially).  Matching values returned via ``callback`` are merged
            into the checkbox list so a rare value (e.g. a specific
            correlation_id outside the top-1000) can still be found & selected.
        hour_provider : callable | None
            Date tree only: ``hour_provider("YYYY-MM-DD") -> {"HH": count}`` for
            the events this popup counts.  When given, every day gets an hour
            level, loaded the first time the day is expanded.
        """
        super().__init__(parent, Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)
        self._hour_provider = hour_provider
        self._col = col_index
        self._all_values = values
        self._search_provider = search_provider
        self._pending_search_term = ""
        # The timestamp column renders as an expandable Year → Month → Day tree
        # instead of one flat row per date.  Every other column keeps the flat
        # checkbox list (whose search/check semantics carry field-reported bug
        # fixes that must not be disturbed).
        self._is_date_tree = self.FILTERABLE.get(col_index) == "timestamp_date"
        self._tree: QTreeWidget | None = None
        self._year_items: dict[str, QTreeWidgetItem] = {}
        self._month_items: dict[tuple[str, str], QTreeWidgetItem] = {}
        self._tree_sync = False          # re-entrancy guard for itemChanged
        self._tree_pre_search = None     # {value: was_checked}, see _filter_tree
        # The date tree is up to five levels deep ((Select All) > year > month
        # > day > hour); at 260 px the hour rows ("14:00–14:59  (1,234)") were
        # cut off.  320 fits them at normal font sizes, and the tree scrolls
        # sideways for anything wider (see _build_date_tree).
        self.setMinimumWidth(320 if self._is_date_tree else 220)
        self.setMaximumHeight(400)
        self._build_ui()
        self._apply_popup_style()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(4)

        # Search / filter input
        self._inp_search = QLineEdit()
        self._inp_search.setPlaceholderText("Search…")
        self._inp_search.textChanged.connect(self._on_search_changed)
        root.addWidget(self._inp_search)

        # Say when the list is not every value (user, 2026-11-06: option A):
        # the popup lists the most common values; the search box finds any.
        _total = getattr(self._all_values, "total", None)
        self._lbl_partial = QLabel("")
        self._lbl_partial.setWordWrap(True)
        self._lbl_partial.setStyleSheet("color:#7a4c00; font-size:8pt;")
        self._partial_text = ""
        if _total and _total > len(self._all_values):
            self._partial_text = (
                f"Showing the {len(self._all_values):,} most common of {_total:,} values. "
                f"Search to find any of them.")
            self._lbl_partial.setText(self._partial_text)
        else:
            self._lbl_partial.hide()
        root.addWidget(self._lbl_partial)

        # Debounce timer for the full-dataset re-query (only used when a
        # search_provider was supplied).  Keystrokes filter the in-memory list
        # instantly; the (potentially expensive) full-dataset query fires only
        # after the user pauses typing.
        self._search_debounce = QTimer(self)
        self._search_debounce.setSingleShot(True)
        self._search_debounce.setInterval(350)
        self._search_debounce.timeout.connect(self._run_full_search)

        # Sort buttons
        sort_row = QHBoxLayout()
        btn_sort_asc = QPushButton("▲ Sort A→Z")
        btn_sort_asc.setFixedHeight(22)
        btn_sort_asc.clicked.connect(lambda: self._emit_sort(Qt.SortOrder.AscendingOrder))
        btn_sort_desc = QPushButton("▼ Sort Z→A")
        btn_sort_desc.setFixedHeight(22)
        btn_sort_desc.clicked.connect(lambda: self._emit_sort(Qt.SortOrder.DescendingOrder))
        sort_row.addWidget(btn_sort_asc)
        sort_row.addWidget(btn_sort_desc)
        root.addLayout(sort_row)

        # Select All / None
        btn_row = QHBoxLayout()
        btn_all = QPushButton("All")
        btn_all.setFixedHeight(22)
        btn_all.clicked.connect(self._check_all)
        btn_none = QPushButton("None")
        btn_none.setFixedHeight(22)
        btn_none.clicked.connect(self._check_none)
        btn_row.addWidget(btn_all)
        btn_row.addWidget(btn_none)
        btn_row.addStretch()
        root.addLayout(btn_row)

        self._checkboxes: list = []
        # Checkboxes the current full-dataset search added (flat list only);
        # they belong to that search and go when the term changes (CK91-4).
        self._search_added: list = []
        if self._is_date_tree:
            self._build_date_tree(root)
        else:
            # Checkbox list (scrollable) — flat columns only.
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            self._list_widget = QWidget()
            self._list_layout = QVBoxLayout(self._list_widget)
            self._list_layout.setContentsMargins(0, 0, 0, 0)
            self._list_layout.setSpacing(1)

            sorted_values = sorted(self._all_values.items(), key=lambda kv: (-kv[1], str(kv[0])))
            for val, count in sorted_values:
                display = str(val) if val else "(empty)"
                chk = QCheckBox(f"{display}  ({count:,})" if isinstance(count, int) else f"{display}  ({count})")
                chk.setChecked(True)
                chk.setProperty("filter_value", str(val))
                self._checkboxes.append(chk)
                self._list_layout.addWidget(chk)

            self._list_layout.addStretch()
            scroll.setWidget(self._list_widget)
            root.addWidget(scroll)

        # OK / Cancel
        btn_row2 = QHBoxLayout()
        btn_row2.addStretch()
        btn_ok = QPushButton("OK")
        btn_ok.setFixedWidth(60)
        btn_ok.setFixedHeight(24)
        btn_ok.clicked.connect(self._apply)
        btn_cancel = QPushButton("Cancel")
        btn_cancel.setFixedWidth(60)
        btn_cancel.setFixedHeight(24)
        btn_cancel.clicked.connect(self.reject)
        btn_row2.addWidget(btn_ok)
        btn_row2.addWidget(btn_cancel)
        root.addLayout(btn_row2)

    # ── Date tree (timestamp column only) ────────────────────────────────────

    def _build_date_tree(self, root: QVBoxLayout) -> None:
        """Build the Year → Month → Day tree for the timestamp column.

        Ordering is chronological, not by frequency: years newest-first (the
        analyst almost always wants the recent end of the timeline), months in
        calendar order, days ascending.  The flat list's "sort by count
        descending" would put July above January inside a year, which makes a
        date tree unreadable.

        Year and month rows carry the summed event count of everything beneath
        them, so the busy day is visible while the tree is still collapsed.
        """
        self._tree = QTreeWidget()
        self._tree.setHeaderHidden(True)
        self._tree.setRootIsDecorated(True)
        self._tree.setUniformRowHeights(True)
        self._tree.setItemDelegate(_tick_delegate_class()(self._tree))
        # Never cut a row off with "…": size the column to its widest row and
        # scroll sideways when that is wider than the popup.  The horizontal
        # scrollbar is always shown, like the vertical one, so it is obvious
        # the deeper rows can be scrolled into view.
        self._tree.setTextElideMode(Qt.TextElideMode.ElideNone)
        self._tree.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self._tree.header().setStretchLastSection(False)
        # Sized ONCE after each expand / collapse / search, not continuously:
        # ResizeToContents re-measured every row on every change, so a search
        # that expands thousands of days took ~45 s instead of ~3 s.
        self._tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self._col_fit_timer = QTimer(self)
        self._col_fit_timer.setSingleShot(True)
        self._col_fit_timer.setInterval(0)
        self._col_fit_timer.timeout.connect(lambda: self._tree.resizeColumnToContents(0))
        self._tree.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self._tree.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        # "(Select All)" mirrors the spreadsheet idiom.  It is a pure UI row:
        # it never enters _checkboxes, so it can never be emitted as a filter
        # value.  The All / None buttons above remain and do the same job.
        self._all_item = QTreeWidgetItem(self._tree)
        self._all_item.setText(0, "(Select All)")
        self._all_item.setFlags(
            Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled
        )
        self._all_item.setCheckState(0, Qt.CheckState.Checked)
        self._all_item.setData(0, _ROLE_SORT_KEY, "")
        self._all_item.setData(0, _ROLE_SEARCH_KEY, "")

        for val, count in self._all_values.items():
            self._tree_add_value(str(val), count)

        self._refresh_group_labels()
        self._all_item.setExpanded(True)   # years visible; months stay collapsed
        self._tree.itemChanged.connect(self._on_tree_item_changed)
        self._tree.itemExpanded.connect(self._load_day_hours)   # also re-fits the column
        self._col_fit_timer.start()
        root.addWidget(self._tree)

    @staticmethod
    def _split_date(sval: str):
        """``"2024-05-14"`` → ``("2024", "05", "14")``; unparseable → ``None``.

        Deliberately strict: anything that is not a real Y-M-D goes to the
        "(unparsed date)" group rather than being coerced into a plausible
        bucket.  A wrong bucket would silently move an event to another day.
        """
        parts = sval.split("-")
        if len(parts) != 3:
            return None
        y, m, d = parts
        if not (len(y) == 4 and len(m) == 2 and len(d) == 2):
            return None
        if not (y.isdigit() and m.isdigit() and d.isdigit()):
            return None
        if not (1 <= int(m) <= 12 and 1 <= int(d) <= 31):
            return None
        return y, m, d

    @staticmethod
    def _insert_sorted(parent, child, key, reverse: bool) -> None:
        """Insert *child* under *parent* keeping children ordered by *key*."""
        idx = parent.childCount()
        for i in range(parent.childCount()):
            other = parent.child(i).data(0, _ROLE_SORT_KEY) or ""
            if (key > other) if reverse else (key < other):
                idx = i
                break
        parent.insertChild(idx, child)

    def _tree_add_value(self, sval: str, count: int):
        """Find-or-create the Year/Month rows for *sval* and add its day leaf.

        Returns the ``_DateLeafProxy`` for the new leaf, or ``None`` if this
        value is already present (so a merged search result never duplicates a
        day that the initial top-1000 already supplied).
        """
        parsed = self._split_date(sval)
        if parsed is None:
            # Unparseable → single flat leaf under an "(unparsed date)" group.
            ykey, mkey = _DATE_UNKNOWN_GROUP, ""
            leaf_text = sval if sval else "(empty)"
            search_key = sval.lower()
        else:
            y, m, d = parsed
            ykey, mkey = y, m
            leaf_text = d
            # Lets the analyst type "2024", "may", "2024-05" or the full date.
            search_key = f"{sval} {_MONTH_NAMES[int(m) - 1]} {y}".lower()

        year_item = self._year_items.get(ykey)
        if year_item is None:
            year_item = QTreeWidgetItem()
            year_item.setText(0, ykey)
            year_item.setFlags(
                Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled
            )
            year_item.setCheckState(0, Qt.CheckState.Checked)
            # Unparsed group sorts last; real years newest-first.
            year_item.setData(0, _ROLE_SORT_KEY,
                              "" if ykey == _DATE_UNKNOWN_GROUP else ykey)
            year_item.setData(0, _ROLE_SEARCH_KEY, ykey.lower())
            self._insert_sorted(self._all_item, year_item, 
                                "" if ykey == _DATE_UNKNOWN_GROUP else ykey,
                                reverse=True)
            self._year_items[ykey] = year_item

        if parsed is None:
            parent = year_item
        else:
            month_item = self._month_items.get((ykey, mkey))
            if month_item is None:
                month_item = QTreeWidgetItem()
                month_item.setText(0, _MONTH_NAMES[int(mkey) - 1])
                month_item.setFlags(
                    Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled
                )
                month_item.setCheckState(0, Qt.CheckState.Checked)
                month_item.setData(0, _ROLE_SORT_KEY, mkey)
                month_item.setData(
                    0, _ROLE_SEARCH_KEY,
                    f"{_MONTH_NAMES[int(mkey) - 1]} {ykey}".lower(),
                )
                self._insert_sorted(year_item, month_item, mkey, reverse=False)
                self._month_items[(ykey, mkey)] = month_item
            parent = month_item

        for i in range(parent.childCount()):
            if parent.child(i).data(0, _ROLE_FILTER_VALUE) == sval:
                return None          # already present

        leaf = QTreeWidgetItem()
        leaf.setText(0, f"{leaf_text}  ({count:,})")
        leaf.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
        leaf.setCheckState(0, Qt.CheckState.Checked)
        leaf.setData(0, _ROLE_FILTER_VALUE, sval)
        leaf.setData(0, _ROLE_SORT_KEY, leaf_text)
        leaf.setData(0, _ROLE_COUNT, str(int(count)))
        leaf.setData(0, _ROLE_SEARCH_KEY, search_key)
        if parsed is not None and self._hour_provider is not None:
            leaf.setChildIndicatorPolicy(
                QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
        self._insert_sorted(parent, leaf, leaf_text, reverse=False)

        proxy = _DateLeafProxy(leaf, self)
        self._checkboxes.append(proxy)
        return proxy

    def _refresh_group_labels(self) -> None:
        """Re-stamp year/month rows with the summed count beneath them."""
        for (ykey, mkey), month_item in self._month_items.items():
            total = sum(
                int(month_item.child(i).data(0, _ROLE_COUNT) or 0)
                for i in range(month_item.childCount())
            )
            name = _MONTH_NAMES[int(mkey) - 1]
            month_item.setText(0, f"{name}  ({total:,})")
        for ykey, year_item in self._year_items.items():
            total = 0
            for i in range(year_item.childCount()):
                child = year_item.child(i)
                if child.childCount():
                    total += sum(
                        int(child.child(j).data(0, _ROLE_COUNT) or 0)
                        for j in range(child.childCount())
                    )
                else:
                    total += int(child.data(0, _ROLE_COUNT) or 0)
            year_item.setText(0, f"{ykey}  ({total:,})")

    def _set_leaf_checked(self, item: QTreeWidgetItem, checked: bool) -> None:
        """Set one leaf's check state and refresh its ancestors' tri-state."""
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        self._tree_sync = True
        try:
            self._set_day_state(item, state)
        finally:
            self._tree_sync = False
        self._refresh_ancestors(item)

    @staticmethod
    def _set_day_state(item: QTreeWidgetItem, state) -> None:
        """Set a day row and any hours loaded under it (caller holds _tree_sync)."""
        item.setCheckState(0, state)
        for i in range(item.childCount()):
            item.child(i).setCheckState(0, state)

    def _load_day_hours(self, item: QTreeWidgetItem) -> None:
        """First expand of a day: add its hours, ticked like the day."""
        # Every expand lands here: re-fit the column once the expanding is
        # done (a search expands thousands of rows; one timer, one fit).  No
        # extra per-row signal connection -- each would cost a Python call
        # per expanded row, and the timer is started only if idle (restarting
        # a QTimer 100,000 times cost seconds on its own).
        if not self._col_fit_timer.isActive():
            self._col_fit_timer.start()
        if (self._hour_provider is None or item.childCount()
                or item.data(0, _ROLE_HOURS_LOADED)):
            return
        day = item.data(0, _ROLE_FILTER_VALUE)
        if not day or self._split_date(str(day)) is None:
            return
        item.setData(0, _ROLE_HOURS_LOADED, True)
        try:
            hours = self._hour_provider(str(day)) or {}
        except Exception:
            logger.warning("date tree: loading the hours of %s failed", day, exc_info=True)
            hours = {}
        state = (Qt.CheckState.Checked if item.checkState(0) == Qt.CheckState.Checked
                 else Qt.CheckState.Unchecked)
        self._tree_sync = True
        try:
            for hh in sorted(hours):
                child = QTreeWidgetItem()
                child.setText(0, f"{hh}:00–{hh}:59  ({int(hours[hh]):,})")
                child.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled)
                child.setCheckState(0, state)
                child.setData(0, _ROLE_FILTER_VALUE, f"{day} {hh}")
                child.setData(0, _ROLE_COUNT, str(int(hours[hh])))
                item.addChild(child)
            if not hours:
                item.setChildIndicatorPolicy(
                    QTreeWidgetItem.ChildIndicatorPolicy.DontShowIndicator)
        finally:
            self._tree_sync = False

    def preselect_hours(self, include: bool, values) -> None:
        """Reflect an active hour-level filter (``"YYYY-MM-DD HH"`` values)."""
        values = {str(v).lower() for v in values}
        self._tree_sync = True
        try:
            for proxy in self._checkboxes:
                item, day = proxy._item, str(proxy.property("filter_value") or "")
                listed = {h for h in range(24) if f"{day} {h:02d}" in values}
                keep = listed if include else set(range(24)) - listed
                if len(keep) == 24 or not keep:
                    self._set_day_state(item, Qt.CheckState.Checked if keep
                                        else Qt.CheckState.Unchecked)
                    continue
                self._tree_sync = False
                try:
                    self._load_day_hours(item)
                finally:
                    self._tree_sync = True
                for i in range(item.childCount()):
                    hh = int(str(item.child(i).data(0, _ROLE_FILTER_VALUE))[-2:])
                    item.child(i).setCheckState(
                        0, Qt.CheckState.Checked if hh in keep else Qt.CheckState.Unchecked)
        finally:
            self._tree_sync = False
        self._refresh_all_groups()

    def _refresh_ancestors(self, item: QTreeWidgetItem) -> None:
        """Walk up from *item*, setting each parent Checked/Unchecked/Partial."""
        self._tree_sync = True
        try:
            node = item.parent()
            while node is not None:
                n = node.childCount()
                checked = sum(
                    1 for i in range(n)
                    if node.child(i).checkState(0) == Qt.CheckState.Checked
                )
                partial = any(
                    node.child(i).checkState(0) == Qt.CheckState.PartiallyChecked
                    for i in range(n)
                )
                if partial or (0 < checked < n):
                    node.setCheckState(0, Qt.CheckState.PartiallyChecked)
                elif checked == n and n > 0:
                    node.setCheckState(0, Qt.CheckState.Checked)
                else:
                    node.setCheckState(0, Qt.CheckState.Unchecked)
                node = node.parent()
        finally:
            self._tree_sync = False

    def _refresh_all_groups(self) -> None:
        """Recompute every parent's tri-state from the leaves, bottom-up.

        One pass over the tree, not one ancestor-walk per leaf: the naive
        version re-scanned a month's 31 siblings once for each of its days,
        which cost ~650 ms to clear the search box on a 3000-date corpus.
        This is O(nodes).
        """
        self._tree_sync = True
        try:
            self._recompute_state(self._all_item)
        finally:
            self._tree_sync = False

    def _recompute_state(self, node: QTreeWidgetItem):
        """Set *node* from its descendants and return its resulting state."""
        n = node.childCount()
        if n == 0:
            return node.checkState(0)
        checked = partial = 0
        for i in range(n):
            st = self._recompute_state(node.child(i))
            if st == Qt.CheckState.Checked:
                checked += 1
            elif st == Qt.CheckState.PartiallyChecked:
                partial += 1
        if partial or 0 < checked < n:
            state = Qt.CheckState.PartiallyChecked
        elif checked == n:
            state = Qt.CheckState.Checked
        else:
            state = Qt.CheckState.Unchecked
        node.setCheckState(0, state)
        return state

    def _on_tree_item_changed(self, item: QTreeWidgetItem, column: int) -> None:
        """User clicked a checkbox in the tree → cascade down, then roll up.

        Clicking a year or month sets every day beneath it, which is the whole
        point of the hierarchy.  Hidden rows are skipped so that toggling a
        month while a search is active only affects the days the user can
        actually see.
        """
        if self._tree_sync or column != 0:
            return
        state = item.checkState(0)
        if state == Qt.CheckState.PartiallyChecked:
            return
        touched = []
        self._tree_sync = True
        try:
            stack = [item.child(i) for i in range(item.childCount())]
            while stack:
                node = stack.pop()
                if node.isHidden():
                    continue
                node.setCheckState(0, state)
                if node.childCount():
                    stack.extend(node.child(i) for i in range(node.childCount()))
                else:
                    touched.append(node)
        finally:
            self._tree_sync = False
        self._refresh_ancestors(item)
        if item.childCount() == 0:
            touched.append(item)
        self._record_search_edit(touched)

    def _record_search_edit(self, items) -> None:
        """Fold a mid-search check/uncheck into the pre-search snapshot.

        Without this the snapshot still holds the state from before the search
        began, so clearing the box silently reverts the edit: the analyst
        unchecks a date while filtered, clears the search, and the date is
        back in the results.  Only the leaves the user actually touched are
        updated — the ones the search is hiding keep their pre-search state.
        """
        if self._tree_pre_search is None:
            return
        for it in items:
            val = it.data(0, _ROLE_FILTER_VALUE)
            if val is not None:
                self._tree_pre_search[val] = (
                    it.checkState(0) == Qt.CheckState.Checked
                )

    def _filter_tree(self, text: str) -> None:
        """Search box handler for the date tree.

        Differs deliberately from the flat list's ``_filter_list``:

        * Clearing the box must NOT check everything.  The flat branch does
          ``setChecked(True)`` on every row, which through the tree would wipe
          a carefully-picked month the instant the user cleared their search.
          Instead the check state from just before the search began is
          snapshotted and restored.
        * While a term is active the visible (matching) days are checked and
          the rest unchecked, so "type a month, press OK" filters to exactly
          what is on screen — the behaviour the flat list gets from its
          exact-match rule.
        """
        text_lower = text.strip().lower()

        if text_lower and self._tree_pre_search is None:
            # Keyed by value, not a flat list, so a mid-search edit can be
            # folded into it per-leaf (see _record_search_edit).  Re-snapshotting
            # wholesale would be wrong: leaves hidden by the search are
            # currently unchecked, and would come back unchecked on clear even
            # though the user never touched them.
            self._tree_pre_search = {}
            for p in self._checkboxes:
                self._tree_pre_search[p.property("filter_value")] = p.isChecked()
                # A day with some hours ticked is not "checked": its hours
                # are kept one by one, or clearing the search would untick
                # the whole day (Codex audit-5 E5-01).
                it = p._item
                for i in range(it.childCount()):
                    h = it.child(i)
                    self._tree_pre_search[h.data(0, _ROLE_FILTER_VALUE)] = (
                        h.checkState(0) == Qt.CheckState.Checked)

        self._tree_sync = True
        try:
            for proxy in self._checkboxes:
                item = proxy._item
                key = str(item.data(0, _ROLE_SEARCH_KEY) or "")
                match = (not text_lower) or (text_lower in key)
                item.setHidden(not match)
                if text_lower:
                    self._set_day_state(
                        item,
                        Qt.CheckState.Checked if match else Qt.CheckState.Unchecked,
                    )
            # A month/year row is visible when any day under it is.
            for month_item in self._month_items.values():
                vis = any(not month_item.child(i).isHidden()
                          for i in range(month_item.childCount()))
                month_item.setHidden(not vis)
            for year_item in self._year_items.values():
                vis = any(not year_item.child(i).isHidden()
                          for i in range(year_item.childCount()))
                year_item.setHidden(not vis)
        finally:
            self._tree_sync = False

        if not text_lower and self._tree_pre_search is not None:
            snap = self._tree_pre_search
            self._tree_sync = True
            try:
                for proxy in self._checkboxes:
                    was = snap.get(proxy.property("filter_value"))
                    it = proxy._item
                    if it.childCount():
                        for i in range(it.childCount()):
                            h = it.child(i)
                            h_was = snap.get(h.data(0, _ROLE_FILTER_VALUE), was)
                            if h_was is not None:
                                h.setCheckState(0, Qt.CheckState.Checked if h_was
                                                else Qt.CheckState.Unchecked)
                        continue
                    if was is None:
                        continue
                    self._set_day_state(
                        proxy._item,
                        Qt.CheckState.Checked if was else Qt.CheckState.Unchecked,
                    )
            finally:
                self._tree_sync = False
            self._tree_pre_search = None

        self._refresh_all_groups()
        if text_lower:
            self._tree.expandAll()
        else:
            self._tree.collapseAll()
            self._all_item.setExpanded(True)
        self._col_fit_timer.start()

    def _apply_popup_style(self) -> None:
        self.setStyleSheet("""
            QDialog {
                background: #ede8df;
                border: 1px solid #c4bba8;
                border-radius: 4px;
            }
            QCheckBox { color: #1e1a14; font-size: 9pt; spacing: 4px; background: transparent; }
            QCheckBox::indicator { width: 13px; height: 13px; border: 1px solid #c4bba8;
                border-radius: 2px; background: #faf7f2; }
            QCheckBox::indicator:checked { background: #73571c; border-color: #9b7a2e; }
            QCheckBox::indicator:hover { border-color: #67594d; }
            QLineEdit { background: #faf7f2; color: #1e1a14; border: 1px solid #938464;
                border-radius: 2px; padding: 3px 6px; font-size: 9pt; }
            QLineEdit:focus { border-color: #73571c; }
            QPushButton { background: #e4ddd3; color: #1e1a14; border: 1px solid #c4bba8;
                border-radius: 2px; padding: 2px 8px; font-size: 8pt; }
            QPushButton:hover { background: #d8d1c5; }
            QScrollArea { border: none; background: transparent; }
            QTreeWidget { background: #faf7f2; color: #1e1a14; font-size: 9pt;
                border: 1px solid #c4bba8; border-radius: 2px; outline: none; }
            QTreeWidget::item { height: 18px; }
            QTreeWidget::item:hover { background: #e4ddd3; }
            QTreeWidget::indicator { width: 13px; height: 13px; border: 1px solid #c4bba8;
                border-radius: 2px; background: #faf7f2; }
            QTreeWidget::indicator:checked { background: #73571c; border-color: #9b7a2e; }
            QTreeWidget::indicator:indeterminate { background: #98783c; border-color: #9b7a2e; }
            QTreeWidget::indicator:hover { border-color: #67594d; }
            QTreeWidget::item:selected { background: #e4ddd3; color: #1e1a14; }
        """ + self._branch_qss())

    @staticmethod
    def _branch_qss() -> str:
        """Expand/collapse chevrons drawn from our own images.

        Left to the native Windows style, the branch arrow follows the OS
        dark/light setting while this popup's colours are fixed cream, so in OS
        dark mode the arrow was drawn light on light: the years looked like
        plain rows and only a double-click revealed the months.
        """
        def url(name: str) -> str:
            return _chevron_path(name).replace("\\", "/")
        return f"""
            QTreeWidget::branch {{ background: transparent; }}
            QTreeWidget::branch:closed:has-children {{ image: url("{url('chevron_closed.svg')}"); }}
            QTreeWidget::branch:open:has-children {{ image: url("{url('chevron_open.svg')}"); }}
            QTreeWidget::branch:closed:has-children:hover {{ image: url("{url('chevron_closed_hover.svg')}"); }}
            QTreeWidget::branch:open:has-children:hover {{ image: url("{url('chevron_open_hover.svg')}"); }}
        """

    def _filter_list(self, text: str) -> None:
        """Filter the checkbox list as the user types in the search box.

        Auto-check semantics — important for correctness:

          * Visibility uses **substring** match against the value (not the
            label-with-count) so the user sees every candidate that mentions
            their search term.
          * Auto-check is restricted to **exact** value matches.  Substring
            matches stay visible but are auto-UNCHECKED so the user can see
            them and opt in only if they want them.

        Without the exact-match gate, typing ``5464`` in a Process ID column
        would also auto-check ``54640``, ``15464``, ``5464221``, etc. — the
        resulting "exclude everything not containing 5464" filter would then
        let events from all those PIDs through.  Users perceived this as the
        filter "not working".

        The empty-search branch restores the default state (all checked) so
        the popup behaves like "no filter active" the moment the search is
        cleared.
        """
        if self._is_date_tree:
            # The tree has its own search semantics -- notably, clearing the
            # box restores the previous selection instead of checking every
            # row.  See _filter_tree.
            self._filter_tree(text)
            return
        text_lower = text.lower()
        for chk in self._checkboxes:
            val = str(chk.property("filter_value") or "").lower()
            # Visibility: substring against the value itself (not the label
            # "{value}  ({count})", which would also match the count digits).
            visible = not text_lower or text_lower in val
            chk.setVisible(visible)
        if text_lower and getattr(self, "_list_pre_search", None) is None:
            # Remember the ticks before the search, as the date tree does.
            self._list_pre_search = [chk.isChecked() for chk in self._checkboxes]
        if text_lower:
            # Hidden (no substring match) → unchecked.
            # Visible + exact match     → checked.
            # Visible + partial match   → unchecked (user opts in manually).
            for chk in self._checkboxes:
                if not chk.isVisible():
                    chk.setChecked(False)
                    continue
                val = str(chk.property("filter_value") or "").lower()
                chk.setChecked(val == text_lower)
        else:
            # Search cleared: put back the ticks from before the search.  This
            # ticked EVERY value, undoing what the analyst had unticked
            # (Gemini audit 5-10).
            saved = getattr(self, "_list_pre_search", None)
            self._list_pre_search = None
            if saved is not None and len(saved) == len(self._checkboxes):
                for chk, was in zip(self._checkboxes, saved):
                    chk.setChecked(was)

    def _on_search_changed(self, text: str) -> None:
        """Handle every keystroke in the search box.

        1. Immediately filter the already-loaded checkboxes in memory (fast).
        2. If a full-dataset ``search_provider`` is available and the term is
           non-trivial, (re)start the debounce timer so the underlying dataset
           is queried once the user pauses — surfacing values outside the
           initial top-1000.
        """
        if not text.strip():
            # Back to the list as it opened (Codex CK91-4: a cleared search
            # left its added values under the "1,000 most common" notice).
            self._drop_search_added()
        self._filter_list(text)
        # Until a search reports, the list holds the loaded values only: the
        # list's own notice, never the previous search's count.
        self._lbl_partial.setText(self._partial_text)
        self._lbl_partial.setVisible(bool(self._partial_text))
        if not self._search_provider:
            return
        term = text.strip()
        if term:
            self._pending_search_term = term
            self._search_debounce.start()
        else:
            self._search_debounce.stop()

    def _run_full_search(self) -> None:
        """Debounce fired → query the full dataset for the pending term."""
        if not self._search_provider:
            return
        term = self._pending_search_term
        if not term:
            return
        import shiboken6

        def _deliver(vals, t=term, popup=self):
            # The search can finish after the popup closed and was deleted.
            if shiboken6.isValid(popup):
                popup._merge_search_results(t, vals)
        try:
            self._search_provider(term, _deliver)
        except Exception:
            logger.exception("column-filter full-dataset search failed")

    def _merge_search_results(self, term: str, values: dict) -> None:
        """Merge full-dataset search hits into the checkbox list.

        Called (on the GUI thread) when the search worker finishes.  New
        values — ones not already present in the initial top-1000 — are added
        as checkboxes, then ``_filter_list`` is re-run so the existing
        auto-check-exact-match logic selects the value the user searched for.

        A stale-result guard drops results whose term no longer matches the
        current search box text (the user typed something else meanwhile).
        """
        if self._inp_search.text().strip() != term:
            return
        values = values or {}
        if self._is_date_tree:
            # Dates are never capped: every match is in the tree.
            self._lbl_partial.hide()
            if values:
                self._merge_search_results_tree(values)
            return
        # This search's matches replace the previous search's (Codex CK91-4:
        # they piled up, 5,001-5,952 shown under "5,000 of 7,000", and the
        # notice outlived the search).
        self._drop_search_added()
        # The search queries EVERY value.  Each match becomes a checkbox, so a
        # broad term (one digit over 200,000 record numbers) could not be drawn
        # in reasonable time: show at most _SEARCH_SHOW matches - the value
        # typed (exact match), the loaded ones that match (they are shown
        # anyway), then the most common others - and say how many matched.
        _matched = len(values)
        if _matched > self._SEARCH_SHOW:
            # Every value shown counts against the bound (Codex CK76-1: all
            # case spellings of the term were put first, uncounted - 7,001
            # shown).  Order: the loaded matches (on screen anyway), then the
            # literal value typed, other case spellings of it, the most common.
            low = term.lower()
            loaded = {chk.property("filter_value") for chk in self._checkboxes}
            first = {k: v for k, v in values.items() if str(k) in loaded}
            rest = sorted(((k, v) for k, v in values.items() if str(k) not in loaded),
                          key=lambda kv: (str(kv[0]) != term, str(kv[0]).lower() != low,
                                          -kv[1], str(kv[0])))
            values = dict(list(first.items()) + rest[:max(0, self._SEARCH_SHOW - len(first))])
        existing = {chk.property("filter_value") for chk in self._checkboxes}
        added = False
        for val, count in sorted(values.items(), key=lambda kv: (-kv[1], str(kv[0]))):
            sval = str(val)
            if sval in existing:
                continue
            display = sval if sval else "(empty)"
            chk = QCheckBox(f"{display}  ({count:,})" if isinstance(count, int) else f"{display}  ({count})")
            chk.setChecked(False)
            chk.setProperty("filter_value", sval)
            self._checkboxes.append(chk)
            self._search_added.append(chk)
            # Insert before the trailing stretch item added in _build_ui.
            self._list_layout.insertWidget(self._list_layout.count() - 1, chk)
            existing.add(sval)
            added = True
        # Re-apply visibility + auto-check so a newly-merged exact match
        # becomes checked, ready for the user to click OK.  _apply() keys
        # off the LIVE search text (not a merge flag) to decide include vs
        # exclude, so nothing extra needs to be recorded here.
        self._filter_list(self._inp_search.text())
        shown = sum(1 for chk in self._checkboxes if not chk.isHidden())
        if _matched > shown:
            self._lbl_partial.setText(
                f"{shown:,} of {_matched:,} matching values shown; type more to narrow the search.")
            self._lbl_partial.show()
        else:
            self._lbl_partial.hide()          # every match is shown

    def _drop_search_added(self) -> None:
        """Remove the checkboxes the previous full-dataset search added."""
        if not self._search_added:
            return
        gone = set(map(id, self._search_added))
        self._checkboxes[:] = [c for c in self._checkboxes if id(c) not in gone]
        for chk in self._search_added:
            self._list_layout.removeWidget(chk)
            chk.deleteLater()
        self._search_added = []

    def _merge_search_results_tree(self, values: dict) -> None:
        """Merge full-dataset search hits into the date tree.

        Dates beyond the popup's top-1000 cap (a corpus spanning more than
        ~3 years of daily activity) would otherwise be unreachable.  New days
        are grafted into the right Year/Month rows, start UNCHECKED like the
        flat branch, and then _filter_tree re-applies the search so the
        matching ones become checked.
        """
        added = False
        for val, count in values.items():
            proxy = self._tree_add_value(str(val), count)
            if proxy is not None:
                self._tree_sync = True
                try:
                    proxy._item.setCheckState(0, Qt.CheckState.Unchecked)
                finally:
                    self._tree_sync = False
                # Keep a pre-search snapshot consistent: a day the user never
                # saw must not be restored as checked when the box is cleared.
                if self._tree_pre_search is not None:
                    self._tree_pre_search[str(val)] = False
                added = True
        if added:
            self._refresh_group_labels()
            self._filter_tree(self._inp_search.text())

    def _check_all(self) -> None:
        self._set_visible_checked(True)

    def _check_none(self) -> None:
        self._set_visible_checked(False)

    def _set_visible_checked(self, checked: bool) -> None:
        """All / None buttons — act on the rows the user can currently see."""
        if self._is_date_tree:
            # Batch: flip the leaves with the signal guard held, then roll the
            # tri-state up once, instead of once per leaf.
            self._tree_sync = True
            try:
                state = (Qt.CheckState.Checked if checked
                         else Qt.CheckState.Unchecked)
                for proxy in self._checkboxes:
                    if not proxy._item.isHidden():
                        self._set_day_state(proxy._item, state)
            finally:
                self._tree_sync = False
            self._refresh_all_groups()
            # A snapshot taken for an active search must not undo this the
            # moment the search box is cleared.  Only the rows this acted on
            # (the visible ones) are folded in.
            self._record_search_edit(
                [p._item for p in self._checkboxes if not p._item.isHidden()]
            )
            return
        for chk in self._checkboxes:
            if chk.isVisible():
                chk.setChecked(checked)

    def _apply(self) -> None:
        """Emit the filter selection in the most efficient *and* correct mode.

        The popup is capped at the top 1000 unique values for performance
        (ColValueWorker / NormalColValueWorker LIMIT 1000).  When the dataset
        actually has more than 1000 unique values, events with values OUTSIDE
        the visible top-1000 are silently absent from the popup.

        The previous behaviour always emitted "exclude unchecked" — which
        broke for the most common use case (the user checks one value to
        keep it):

           User has 5000 unique PIDs, popup shows top 1000.
           User checks only "916", unchecks 999.
           Old emit → exclude=[999 visible values].
           SQL → process_id NOT IN (999 values).
           Result → 916 PLUS the 4000 invisible PIDs all pass through.

        The fix is to choose mode by *which side is smaller*, so the popup
        emits the side that fully describes the user's intent:

          • If checked set is the small side  → emit "include" on checked.
            Untruncated values are correctly excluded (since they're not
            in the include list), matching what the user sees.
          • If unchecked set is the small side → emit "exclude" on unchecked.
            Untruncated values pass through (since they're not in the
            exclude list), matching "I unchecked a few specific things".
          • All checked or empty popup → emit "clear" (no filter).
          • Nothing checked → emit "include" on empty list (matches no rows).
        """
        checked: list[str]   = []
        unchecked: list[str] = []
        keep_unknown = False
        if self._is_date_tree and any(
                p._item.checkState(0) == Qt.CheckState.PartiallyChecked
                for p in self._checkboxes):
            checked, unchecked, keep_unknown = self._hour_selection()
        else:
            for chk in self._checkboxes:
                val = chk.property("filter_value")
                (checked if chk.isChecked() else unchecked).append(val)

        total = len(checked) + len(unchecked)
        if keep_unknown and checked and unchecked:
            # A ticked row outside the hour grid (an unparsed date) cannot be
            # named at hour level; exclude-on-unticked lets it through rather
            # than silently hiding it.
            self.filterApplied.emit(self._col, "exclude", unchecked)
            self.accept()
            return
        # During a search the flat list holds only the matches, so "every
        # value ticked" means "these values", never "no filter" (Codex CK88-1:
        # All + OK on "1" showed all 14,001 events, not the 10,000 chosen).
        # The date tree lists every date, so all ticked there is still clear.
        searching = bool(self._inp_search.text().strip()) and not self._is_date_tree
        if total == 0 or (not unchecked and not searching):
            # Empty popup, or every value still checked → no filter on this column
            self.filterApplied.emit(self._col, "clear", [])
        elif not checked:
            # Every value unchecked: no event at all.  "Exclude the listed
            # values" let every value past the popup's 1,000-value cap through
            # (Codex audit-5 E5-09).  The window turns "none" into an include
            # of a value no event can hold.
            self.filterApplied.emit(self._col, "none", [])
        elif len(checked) <= len(unchecked) or self._inp_search.text().strip():
            # Include list is smaller → emit include.  Also fixes the truncation
            # bug for the common "pick one value to keep" case: untruncated
            # values are correctly excluded because they're absent from the
            # include list, matching what the user sees in the popup.
            #
            # An ACTIVE search term also forces this branch even when checked is
            # the LARGER side.  With a search term the checked set is a
            # search-scoped selection ("keep the values matching what I typed"),
            # and a full-dataset search may have merged extra rows in — so the
            # unchecked set no longer describes the whole tail (the untruncated
            # values that were never loaded are neither checked nor unchecked).
            # Emitting exclude-on-unchecked there would let that tail slip
            # through; include-on-checked names exactly the values to keep.
            #
            # Note this is deliberately gated on the LIVE search text, not a
            # sticky "a merge happened" flag: once the user CLEARS the search
            # and goes back to unchecking a few values, exclude-on-unchecked is
            # correct again (the tail should pass), so the smaller-side
            # heuristic below must be allowed to choose exclude.
            self.filterApplied.emit(self._col, "include", checked)
        else:
            # Exclude list is smaller → emit exclude.  Efficient + correct when
            # the user explicitly saw and unchecked each of these values.
            self.filterApplied.emit(self._col, "exclude", unchecked)
        self.accept()

    def _hour_selection(self) -> "tuple[list[str], list[str], bool]":
        """(ticked, unticked, keep_unknown) at hour level: ``"YYYY-MM-DD HH"``.

        Used when some day is only partly ticked.  A whole day stands for its
        24 hours; a day whose hours are loaded contributes them one by one.
        keep_unknown is True when a ticked row is not a real date.
        """
        checked: list[str] = []
        unchecked: list[str] = []
        keep_unknown = False
        for proxy in self._checkboxes:
            item, day = proxy._item, str(proxy.property("filter_value") or "")
            if self._split_date(day) is None:
                keep_unknown = keep_unknown or proxy.isChecked()
                continue
            if item.childCount():
                for i in range(item.childCount()):
                    h = item.child(i)
                    (checked if h.checkState(0) == Qt.CheckState.Checked
                     else unchecked).append(str(h.data(0, _ROLE_FILTER_VALUE)))
            else:
                (checked if proxy.isChecked() else unchecked).extend(
                    f"{day} {h:02d}" for h in range(24))
        return checked, unchecked, keep_unknown

    def _emit_sort(self, order: Qt.SortOrder) -> None:
        """Emit sortRequested and close the popup without changing filter state."""
        self.sortRequested.emit(self._col, order)
        self.accept()


# ── Empty-table overlay ───────────────────────────────────────────────────────

class _EventTableView(QTableView):
    """QTableView that explains itself when it has no rows to show.

    Two states, both painted in the empty viewport:

    * data is loaded but every row is filtered away -- says so and how to get
      the rows back;
    * nothing is loaded -- what to do next.  The window can supply that text
      through ``empty_hint`` (a callable returning ``(icon, title, body)`` or
      None), so it can say "8 files queued" or "Parsing..." instead.
    """

    _OVERLAY_TEXT = "No events match the current filters"
    _OVERLAY_BODY = "Loosen a filter, or use Clear All Filters to see every event."

    empty_hint = None   # callable -> (icon_name, title, body) | None
    copy_handler = None  # callable: Ctrl+C copies the selected event

    def keyPressEvent(self, event) -> None:  # noqa: N802
        if event.matches(QKeySequence.StandardKey.Copy) and callable(self.copy_handler):
            self.copy_handler()
            event.accept()
            return
        super().keyPressEvent(event)

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        mdl = self.model()
        if mdl is None or mdl.rowCount() > 0:
            return

        # • Proxy models (normal mode): source model has rows but proxy has 0.
        # • Direct models (JM / ArrowTableModel): expose total_unfiltered_rows.
        if hasattr(mdl, "sourceModel"):
            src = mdl.sourceModel()
            has_data = src is not None and src.rowCount() > 0
        else:
            has_data = bool(getattr(mdl, "total_unfiltered_rows", 0))

        if has_data:
            content = ("search-x", self._OVERLAY_TEXT, self._OVERLAY_BODY)
        else:
            content = None
            if callable(self.empty_hint):
                try:
                    content = self.empty_hint()
                except Exception:
                    content = None
            if not content:
                return
        self._paint_empty_state(*content)

    def _paint_empty_state(self, icon_name: str, title: str, body: str) -> None:
        from .icons import pixmap as _icon_pixmap
        vp = self.viewport()
        r = vp.rect()
        if r.height() < 90 or r.width() < 200:
            return
        painter = QPainter(vp)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing)

        width = min(r.width() - 48, 460)
        left = r.left() + (r.width() - width) // 2

        title_font = QFont(self.font())
        title_font.setPointSizeF(max(self.font().pointSizeF(), 9.0) + 2.5)
        title_font.setWeight(QFont.Weight.DemiBold)
        body_font = QFont(self.font())
        body_font.setPointSizeF(max(self.font().pointSizeF(), 9.0))

        flags = int(Qt.AlignmentFlag.AlignHCenter | Qt.TextFlag.TextWordWrap)
        from PySide6.QtGui import QFontMetrics
        from PySide6.QtCore import QRect
        t_rect = QFontMetrics(title_font).boundingRect(QRect(0, 0, width, 1000), flags, title)
        b_rect = QFontMetrics(body_font).boundingRect(QRect(0, 0, width, 1000), flags, body)
        icon_size = 40 if r.height() > 220 else 0
        gap = 12
        total = (icon_size + gap if icon_size else 0) + t_rect.height() + 6 + b_rect.height()
        y = r.top() + max(8, (r.height() - total) // 2 - 10)

        if icon_size:
            pm = _icon_pixmap(icon_name, COLORS["text_muted"], icon_size, stroke=1.25)
            painter.drawPixmap(r.left() + (r.width() - icon_size) // 2, y, pm)
            y += icon_size + gap
        painter.setFont(title_font)
        painter.setPen(QColor(COLORS["text"]))
        painter.drawText(QRect(left, y, width, t_rect.height()), flags, title)
        y += t_rect.height() + 6
        painter.setFont(body_font)
        painter.setPen(QColor(COLORS["text_dim"]))
        painter.drawText(QRect(left, y, width, b_rect.height()), flags, body)
        painter.end()


# ── Per-file tab state ────────────────────────────────────────────────────────

@dataclass
class FileTabState:
    """Holds model/proxy/table and cached data for one file's tab."""
    filepath: str
    display_name: str
    events: list
    search_cache: list
    model: object          # EventTableModel
    proxy: object          # EventFilterProxyModel
    table: object          # QTableView
    attack_summary: dict | None = None
    iocs: dict | None = None


_SUMMARY_INLINE_FILES = 25


def _written_files_list(written: list, out_paths: dict) -> str:
    """One line per file written: output name, event count, source.

    Spec R-9: the export summary names exactly which files were written.  It
    named only the outputs whose name differs from their source (Codex
    audit-5b A5B-R9: 2 of 36 in Normal, 57 of 664 in Juggernaut)."""
    return "\n".join(f"{os.path.basename(out_paths[fp])}  ({n:,} events)  from {fp}"
                      for fp, n in written)


def _separate_export_paths(file_paths: list[str], out_dir: str, ext: str) -> dict[str, str]:
    """One output path per source file, never shared and never an existing file.

    Naming each output after its source's base name alone sent two
    "Security.evtx" from two machines to the same Security.json: the second
    replaced the first (Codex PR review, PR-R2), and a file already in the
    folder was overwritten too.  Same-named sources get their parent folder
    in the name; anything still taken gets " (2)", " (3)", ...
    """
    stems: dict[str, list[str]] = {}
    for fp in file_paths:
        stem = os.path.splitext(os.path.basename(fp))[0]
        stems.setdefault(stem.casefold(), []).append(fp)
    taken: set[str] = set()
    out: dict[str, str] = {}
    for fp in file_paths:
        stem = os.path.splitext(os.path.basename(fp))[0]
        if len(stems[stem.casefold()]) > 1:
            parent = os.path.basename(os.path.dirname(fp)) or "source"
            stem = f"{stem} ({parent})"
        name, n = stem, 1
        while (name.casefold() in taken
               or os.path.exists(os.path.join(out_dir, f"{name}.{ext}"))):
            n += 1
            name = f"{stem} ({n})"
        taken.add(name.casefold())
        out[fp] = os.path.join(out_dir, f"{name}.{ext}")
    return out


def _log_folder() -> str:
    """Where the log files are (see evtx_tool.core.logsetup)."""
    from evtx_tool.core.logsetup import log_directory
    return log_directory()


def _is_pivot_tab_key(key: str) -> bool:
    """True for a chain tab or an "around this event" tab.

    Pivot tabs hold a fixed set of events chosen by the analyst, so global
    filters are not pushed into them, they are not offered as filter targets,
    and closing one removes its file-tree entry.
    """
    return key.startswith(("__chain__", "__around__"))


# ── Lightweight proxy shim for Juggernaut Mode per-file tabs ─────────────────
# In JM separate mode each file tab gets its own ArrowTableModel but the
# FileTabState.proxy slot expects an EventFilterProxyModel interface.
# This shim satisfies all the proxy calls made by main_window.py.

class _CallWorker(QThread):
    """Run one function on a thread the window owns; deliver its result or its
    error through queued signals (Gemini audit 12-04)."""

    done   = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, parent=None) -> None:
        super().__init__(parent)
        self._fn = fn
        self.error = None

    def run(self) -> None:
        try:
            self.done.emit(self._fn())
        except Exception as exc:              # reported to the caller
            self.error = exc
            self.failed.emit(str(exc))

    @classmethod
    def run_waiting(cls, fn, parent=None):
        """Run *fn* on a worker while a local event loop keeps the window alive;
        return its result or raise its error."""
        from PySide6.QtCore import QEventLoop
        wk = cls(fn, parent=parent)
        out: list = []
        loop = QEventLoop()
        wk.done.connect(lambda r: (out.append(r), loop.quit()))
        wk.failed.connect(lambda _m: loop.quit())
        wk.start()
        loop.exec()          # queued signals: delivered only once the loop runs
        wk.wait()
        wk.deleteLater()
        if wk.error is not None:
            raise wk.error
        return out[0] if out else []


class _JMSessionFetchWorker(QThread):
    """Two-phase background worker for the JM session-filter DuckDB query.

    Phase 1 — COUNT(*): fast metadata read, emits count_ready(n).
    Phase 2 — row fetch: waits for proceed() from the main thread, then
               runs the full SELECT and emits rows_ready(frozenset).

    Both phases run entirely on the worker thread so the main thread never
    blocks on a DuckDB query, regardless of the predicate complexity.

    Flow:
        worker.start()
        # main thread enters QEventLoop
        # worker emits count_ready(n)  →  main thread slot calls proceed(True/False)
        # worker emits rows_ready(keys) or query_failed(msg)
        # main thread slot calls loop.quit()
    """
    from PySide6.QtCore import Signal as _Sig
    count_ready  = _Sig(int)      # emitted after COUNT(*), before fetch
    rows_ready   = _Sig(object)   # frozenset[(source_file, record_id), ...]
    query_failed = _Sig(str)      # error message

    def __init__(self, duckdb_mod, scan_sql: str, where_sql: str,
                 params: list, row_limit: int, parent=None) -> None:
        # A parent, so the window's close and its Parquet clean-up see this
        # thread (Gemini audit 12-04).
        super().__init__(parent)
        self._duckdb    = duckdb_mod
        self._scan_sql  = scan_sql
        self._where_sql = where_sql
        self._params    = params
        self._row_limit = row_limit
        import threading
        self._proceed_event = threading.Event()
        self._do_fetch      = True

    def proceed(self, do_fetch: bool = True) -> None:
        """Call from the main thread after receiving count_ready."""
        self._do_fetch = do_fetch
        self._proceed_event.set()

    def request_stop(self) -> None:
        """The window is closing: end the wait for proceed() now, fetch nothing
        (it waited up to five minutes, holding the close)."""
        self._do_fetch = False
        self._proceed_event.set()

    def run(self) -> None:
        c = None
        try:
            c = self._duckdb.connect()

            # Phase 1: COUNT(*) — fast on Parquet (reads footer metadata).
            row = c.execute(
                f"SELECT COUNT(*) FROM {self._scan_sql} WHERE {self._where_sql}",
                self._params,
            ).fetchone()
            self.count_ready.emit(row[0] if row else 0)

            # Pause here until the main thread calls proceed() or the timeout
            # fires (5-minute safety net so the thread never hangs indefinitely).
            self._proceed_event.wait(timeout=300.0)
            if not self._do_fetch:
                return   # user canceled — rows_ready intentionally not emitted

            # Phase 2: full row fetch.
            rows = c.execute(
                f"SELECT source_file, record_id FROM {self._scan_sql} "
                f"WHERE {self._where_sql}"
                + (f" LIMIT {int(self._row_limit)}" if self._row_limit else ""),
                self._params,
            ).fetchall()
            keys = frozenset(
                (r[0] or "", r[1]) for r in rows if r[1] is not None
            )
            self.rows_ready.emit(keys)
        except Exception as exc:
            self.query_failed.emit(str(exc))
        finally:
            # Always close the connection — covers normal exit, early return,
            # and exception paths so the DuckDB connection is never leaked.
            if c is not None:
                try:
                    c.close()
                except Exception:
                    pass


class _JMProxyShim:
    """Duck-type shim so JM per-file tabs satisfy the proxy interface."""

    def __init__(self, model) -> None:
        self._model = model

    # Called by _close_file_tab / _clear_results
    def setSourceModel(self, _) -> None:
        self._model.close()

    # Called by _set_session_filter / _clear_session_filter
    # Session filter for JM is handled at the top-level _hw_model; per-file
    # tabs don't need it separately.  Accept **kwargs so callers can pass
    # linked_lid= (and any future keyword args) without a TypeError.
    def set_session_filter(
        self,
        _logon_id,
        _computer=None,
        _start_ts=None,
        _end_ts=None,
        _end_inclusive=False,
        **_kwargs,      # absorbs linked_lid= and any future keyword args
    ) -> None:
        pass

    # Called by bookmark / IOC pivot
    def set_record_id_filter(self, ids) -> None:
        self._model.apply_record_id_filter(frozenset(ids) if ids else frozenset())

    def clear_record_id_filter(self) -> None:
        self._model.clear_record_id_filter()

    # Called by the Remote Assistance / bookmark clear paths, which can run
    # in their Normal-mode branch while Clear tears Juggernaut down.
    def clear_bookmark_filter(self) -> None:
        self._model.clear_record_id_filter()

    def has_quick_filters(self) -> bool:
        return self._model.has_quick_filters()

    def get_quick_filters(self) -> list:
        return self._model.get_quick_filters()


# ── QTabWidget that can truly collapse its tab-bar gap ────────────────────────

class _EventsTabWidget(QTabWidget):
    """
    QTabWidget subclass used for the events panel.

    ``QTabWidget`` internally reads ``tabBar().sizeHint().height()`` inside
    ``initStyleOption()`` and offsets the pane by that amount — even when the
    tab bar is hidden.  Neither ``setVisible(False)`` nor a CSS
    ``max-height: 0`` on the tab bar changes ``sizeHint()``, so a ~30 px
    gap always remains above the pane content.

    This subclass overrides ``initStyleOption`` to report a zero-height
    tab bar when collapsed, eliminating the gap entirely.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._bar_collapsed: bool = False

    # ── public API ────────────────────────────────────────────────────
    def setBarCollapsed(self, collapsed: bool) -> None:
        """Hide/show the tab bar *and* eliminate the reserved gap."""
        self._bar_collapsed = collapsed
        self.tabBar().setVisible(not collapsed)
        self.updateGeometry()
        self.update()

    def isBarCollapsed(self) -> bool:
        return self._bar_collapsed

    # ── override ──────────────────────────────────────────────────────
    def initStyleOption(self, option) -> None:  # noqa: N802
        super().initStyleOption(option)
        if self._bar_collapsed:
            from PySide6.QtCore import QSize as _QSize
            option.tabBarSize = _QSize(0, 0)


# ── Time-zone dialog helpers ──────────────────────────────────────────────────

# (display_label, IANA_name) pairs — sorted West → East, used by the dialog combo.
_COMMON_TIMEZONES: list[tuple[str, str]] = [
    ("(UTC-12:00) International Date Line West",       "Etc/GMT+12"),
    ("(UTC-11:00) Coordinated Universal Time-11",      "Pacific/Midway"),
    ("(UTC-10:00) Hawaii",                             "Pacific/Honolulu"),
    ("(UTC-09:30) Marquesas Islands",                  "Pacific/Marquesas"),
    ("(UTC-09:00) Alaska",                             "America/Anchorage"),
    ("(UTC-08:00) Pacific Time (US & Canada)",         "America/Los_Angeles"),
    ("(UTC-07:00) Mountain Time (US & Canada)",        "America/Denver"),
    ("(UTC-06:00) Central Time (US & Canada)",         "America/Chicago"),
    ("(UTC-05:00) Eastern Time (US & Canada)",         "America/New_York"),
    ("(UTC-04:00) Atlantic Time (Canada)",             "America/Halifax"),
    ("(UTC-03:30) Newfoundland",                       "America/St_Johns"),
    ("(UTC-03:00) Buenos Aires",                       "America/Argentina/Buenos_Aires"),
    ("(UTC-02:00) Coordinated Universal Time-02",      "Etc/GMT+2"),
    ("(UTC-01:00) Azores",                             "Atlantic/Azores"),
    ("(UTC+00:00) London, Dublin, Lisbon",             "Europe/London"),
    ("(UTC+01:00) Amsterdam, Berlin, Paris, Rome",     "Europe/Paris"),
    ("(UTC+02:00) Cairo, Helsinki, Athens",            "Europe/Athens"),
    ("(UTC+03:00) Moscow, Kuwait, Riyadh",             "Europe/Moscow"),
    ("(UTC+03:30) Tehran",                             "Asia/Tehran"),
    ("(UTC+04:00) Abu Dhabi, Muscat, Dubai",           "Asia/Dubai"),
    ("(UTC+04:30) Kabul",                              "Asia/Kabul"),
    ("(UTC+05:00) Islamabad, Karachi, Tashkent",       "Asia/Karachi"),
    ("(UTC+05:30) Chennai, Kolkata, Mumbai, New Delhi","Asia/Kolkata"),
    ("(UTC+05:45) Kathmandu",                          "Asia/Kathmandu"),
    ("(UTC+06:00) Dhaka, Almaty",                      "Asia/Dhaka"),
    ("(UTC+06:30) Yangon (Rangoon)",                   "Asia/Rangoon"),
    ("(UTC+07:00) Bangkok, Hanoi, Jakarta",            "Asia/Bangkok"),
    ("(UTC+08:00) Beijing, Singapore, Hong Kong",      "Asia/Singapore"),
    ("(UTC+08:45) Eucla",                              "Australia/Eucla"),
    ("(UTC+09:00) Tokyo, Seoul, Osaka",                "Asia/Tokyo"),
    ("(UTC+09:30) Adelaide, Darwin",                   "Australia/Darwin"),
    ("(UTC+10:00) Sydney, Melbourne, Brisbane",        "Australia/Sydney"),
    ("(UTC+10:30) Lord Howe Island",                   "Australia/Lord_Howe"),
    ("(UTC+11:00) Solomon Islands, New Caledonia",     "Pacific/Guadalcanal"),
    ("(UTC+12:00) Auckland, Fiji",                     "Pacific/Auckland"),
    ("(UTC+12:45) Chatham Islands",                    "Pacific/Chatham"),
    ("(UTC+13:00) Samoa",                              "Pacific/Apia"),
    ("(UTC+14:00) Kiribati",                           "Pacific/Kiritimati"),
]


class EventTimeZoneDialog(QDialog):
    """
    Modal dialog for selecting how event timestamps are displayed.

    Appears with a light-grey background regardless of the application theme.
    Supports four modes: Local, UTC, Specific (IANA zone with DST), Custom offset.
    The custom offset sign is toggled via a clickable +/- button as per the UI spec.

    Cascade-isolation strategy
    --------------------------
    The dark app theme sets (a) a QApplication-level DARK_QSS stylesheet and
    (b) a dark QPalette via app.setPalette().  Both bleed into child dialogs.

    We counter this with three layers:
      1. setPalette() – resets native rendering (radio indicator, spinbox chrome)
         to light colours so Qt's style engine draws them correctly.
      2. setStyleSheet() with a comprehensive QWidget root rule – overrides the
         dark `QWidget { background:#0d1117 }` for every descendant in one shot.
      3. Explicit sub-control rules for QRadioButton::indicator, QSpinBox arrows,
         and QComboBox drop-down so the drawn chrome is visible on the light bg.
      4. combo.view().setStyleSheet() – the popup is a floating top-level window
         that inherits directly from the APPLICATION stylesheet, not the dialog's,
         so we must style its view widget independently.
    """

    # ── Light palette (class-level helper) ────────────────────────────────────
    @staticmethod
    def _make_light_palette():
        from PySide6.QtGui import QPalette
        p = QPalette()
        p.setColor(QPalette.ColorRole.Window,          qc("#f5f0e8"))
        p.setColor(QPalette.ColorRole.WindowText,      qc("#1e1a14"))
        p.setColor(QPalette.ColorRole.Base,            qc("#faf7f2"))
        p.setColor(QPalette.ColorRole.AlternateBase,   qc("#ede8df"))
        p.setColor(QPalette.ColorRole.Text,            qc("#1e1a14"))
        p.setColor(QPalette.ColorRole.Button,          qc("#e4ddd3"))
        p.setColor(QPalette.ColorRole.ButtonText,      qc("#1e1a14"))
        p.setColor(QPalette.ColorRole.Highlight,       qc("#73571c"))
        p.setColor(QPalette.ColorRole.HighlightedText, qc("#ffffff"))
        p.setColor(QPalette.ColorRole.ToolTipBase,     qc("#e4ddd3"))
        p.setColor(QPalette.ColorRole.ToolTipText,     qc("#1e1a14"))
        p.setColor(QPalette.ColorRole.PlaceholderText, qc("#67594d"))
        # Disabled group – warm-muted on cream background
        p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.WindowText, qc("#67594d"))
        p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text,       qc("#67594d"))
        p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, qc("#67594d"))
        p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Base,       qc("#ede8df"))
        p.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Button,     qc("#ede8df"))
        return p

    # ── Comprehensive cream stylesheet ─────────────────────────────────────────
    _LIGHT_QSS = """
        /* -- Base: every descendant starts from cream -- */
        QWidget {
            background: #f5f0e8;
            color: #1e1a14;
            font-family: "Segoe UI", Arial, sans-serif;
            font-size: 9pt;
        }

        /* -- Dialog frame -- */
        QDialog { background: #f5f0e8; }

        /* -- Labels -- */
        QLabel {
            background: transparent;
            color: #1e1a14;
        }

        /* -- Radio buttons + their indicator in all states -- */
        QRadioButton {
            background: transparent;
            color: #1e1a14;
            spacing: 8px;
        }
        QRadioButton:checked {
            color: #73571c;   /* #9b7a2e was 3.3:1 (Gemini 14-01) */
            font-weight: bold;
        }
        QRadioButton:disabled { color: #67594d; }

        QRadioButton::indicator {
            width: 12px;
            height: 12px;
            border-radius: 7px;
            border: 1px solid #67594d;
            background: #faf7f2;
        }
        QRadioButton::indicator:hover {
            border-color: #73571c;
        }
        QRadioButton::indicator:checked {
            width: 6px;
            height: 6px;
            border: 4px solid #73571c;
            background: #faf7f2;
        }
        QRadioButton::indicator:checked:hover {
            border-color: #9b7a2e;
        }
        QRadioButton::indicator:disabled {
            border-color: #c4bba8;
            background: #ede8df;
        }

        /* -- ComboBox body -- */
        QComboBox {
            background: #faf7f2;
            color: #1e1a14;
            border: 1px solid #938464;
            border-radius: 3px;
            padding: 3px 6px;
            min-height: 24px;
        }
        QComboBox:hover  { border-color: #73571c; }
        QComboBox:focus  { border-color: #73571c; }
        QComboBox:on     { border-color: #73571c; }
        QComboBox:disabled {
            background: #ede8df;
            color: #67594d;
            border-color: #c4bba8;
        }
        QComboBox::drop-down {
            subcontrol-origin: padding;
            subcontrol-position: top right;
            width: 22px;
            border-left: 1px solid #c4bba8;
            background: #ede8df;
            border-radius: 0 3px 3px 0;
        }
        QComboBox::drop-down:hover { background: #ccc5b5; }
        QComboBox::down-arrow {
            image: none;
            width: 0; height: 0;
            border-left:  5px solid transparent;
            border-right: 5px solid transparent;
            border-top:   6px solid #5a4e42;
        }

        /* -- SpinBox body + chrome -- */
        QSpinBox {
            background: #faf7f2;
            color: #1e1a14;
            border: 1px solid #938464;
            border-radius: 3px;
            padding: 2px 4px;
            min-height: 24px;
        }
        QSpinBox:hover { border-color: #73571c; }
        QSpinBox:focus { border-color: #73571c; }
        QSpinBox:disabled {
            background: #ede8df;
            color: #67594d;
            border-color: #c4bba8;
        }
        QSpinBox::up-button, QSpinBox::down-button {
            background: #e4ddd3;
            border: none;
            width: 16px;
        }
        QSpinBox::up-button:hover, QSpinBox::down-button:hover {
            background: #ccc5b5;
        }
        QSpinBox::up-button:disabled, QSpinBox::down-button:disabled {
            background: #ede8df;
        }
        QSpinBox::up-arrow {
            image: none;
            width: 0; height: 0;
            border-left:  4px solid transparent;
            border-right: 4px solid transparent;
            border-bottom: 5px solid #5a4e42;
        }
        QSpinBox::down-arrow {
            image: none;
            width: 0; height: 0;
            border-left:  4px solid transparent;
            border-right: 4px solid transparent;
            border-top:   5px solid #5a4e42;
        }
        QSpinBox::up-arrow:disabled, QSpinBox::down-arrow:disabled {
            border-top-color:    #67594d;
            border-bottom-color: #67594d;
        }

        /* -- Sign toggle button -- */
        QPushButton#signToggle {
            font-weight: bold;
            font-size: 14pt;
            color: #1e1a14;   /* amber was 3.2:1 on the dark theme (Gemini 14-01) */
            background: #e8e0cc;
            border: 1px solid #73571c;
            border-radius: 4px;
            min-width: 32px;
            max-width: 32px;
            min-height: 28px;
            max-height: 28px;
            padding: 0px;
        }
        QPushButton#signToggle:hover   { background: #d4c8a8; }
        QPushButton#signToggle:pressed { background: #c4b898; }
        QPushButton#signToggle:disabled {
            color: #67594d;
            border-color: #c4bba8;
            background: #ede8df;
        }

        /* -- OK button -- */
        QPushButton#okBtn {
            background: #73571c;
            color: #fffdf8;
            border: none;
            border-radius: 4px;
            padding: 5px 20px;
            font-weight: bold;
            font-size: 9pt;
            min-height: 0;
        }
        QPushButton#okBtn:hover   { background: #6b4e18; }
        QPushButton#okBtn:pressed { background: #5a3e10; }

        /* -- Cancel button -- */
        QPushButton#cancelBtn {
            background: #e4ddd3;
            color: #1e1a14;
            border: 1px solid #c4bba8;
            border-radius: 4px;
            padding: 5px 20px;
            font-size: 9pt;
            min-height: 0;
        }
        QPushButton#cancelBtn:hover   { background: #ccc5b5; }
        QPushButton#cancelBtn:pressed { background: #b8b0a0; }

        /* -- Scrollbar inside combo popup -- */
        QScrollBar:vertical {
            background: #f5f0e8;
            width: 10px;
            margin: 0;
        }
        QScrollBar::handle:vertical {
            background: #b8b0a0;
            border-radius: 5px;
            min-height: 20px;
        }
        QScrollBar::handle:vertical:hover { background: #67594d; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
    """

    # ── Popup view stylesheet (applied directly to QComboBox.view()) ──────────
    # The dropdown popup is a top-level window → inherits from the APPLICATION
    # stylesheet, not from the dialog's.  We must style it independently.
    _POPUP_QSS = """
        QAbstractItemView {
            background: #faf7f2;
            color: #1e1a14;
            selection-background-color: #73571c;
            selection-color: #fffdf8;
            border: 1px solid #c4bba8;
            outline: none;
            font-size: 9pt;
        }
        QAbstractItemView::item {
            padding: 4px 8px;
            min-height: 22px;
        }
        QAbstractItemView::item:hover {
            background: #e8e0d0;
            color: #1e1a14;
        }
        QAbstractItemView::item:selected {
            background: #73571c;
            color: #fffdf8;
        }
        QScrollBar:vertical {
            background: #f5f0e8;
            width: 10px;
            margin: 0;
        }
        QScrollBar::handle:vertical {
            background: #b8b0a0;
            border-radius: 5px;
            min-height: 20px;
        }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
    """

    def __init__(
        self,
        current_mode: str = "local",
        current_specific: str = "Asia/Kolkata",
        current_custom_offset_min: int = 330,
        parent=None,
    ):
        super().__init__(parent)
        self.setWindowTitle("Event time zone")
        self.setModal(True)
        self.setFixedWidth(500)

        # ── Reset palette so Qt's native rendering uses light colours ─────────
        self.setPalette(self._make_light_palette())
        # Propagate light palette to all child widgets (Qt default is True,
        # but being explicit avoids surprises on some platforms).

        # ── Apply comprehensive light stylesheet ──────────────────────────────
        self.setStyleSheet(self._LIGHT_QSS)

        # ── Custom-offset internal state ──────────────────────────────────────
        self._custom_sign: int = 1 if current_custom_offset_min >= 0 else -1
        _abs = abs(current_custom_offset_min)
        self._custom_hours:   int = _abs // 60
        self._custom_minutes: int = _abs % 60

        # ── Layout ────────────────────────────────────────────────────────────
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(22, 18, 22, 16)
        main_layout.setSpacing(10)

        # Title label
        lbl_title = QLabel("Display event time in")
        _f = lbl_title.font()
        _f.setPointSize(10)
        _f.setBold(True)
        lbl_title.setFont(_f)
        main_layout.addWidget(lbl_title)

        # ── Radio: Local ──────────────────────────────────────────────────────
        self._radio_local = QRadioButton("Local time zone")
        main_layout.addWidget(self._radio_local)

        # ── Radio: UTC ────────────────────────────────────────────────────────
        self._radio_utc = QRadioButton("UTC time zone")
        main_layout.addWidget(self._radio_utc)

        # ── Radio: Specific ───────────────────────────────────────────────────
        self._radio_specific = QRadioButton(
            "Specific time zone (respects daylight saving time)"
        )
        main_layout.addWidget(self._radio_specific)

        # Timezone combo (indented, below specific radio)
        _combo_wrap = QWidget()
        _combo_layout = QHBoxLayout(_combo_wrap)
        _combo_layout.setContentsMargins(28, 0, 0, 4)
        _combo_layout.setSpacing(0)

        self._combo_specific = QComboBox()
        self._combo_specific.setMinimumWidth(400)
        for _disp, _ in _COMMON_TIMEZONES:
            self._combo_specific.addItem(_disp)

        # Pre-select the saved IANA zone (fallback → India +05:30, index 23)
        _sel_idx = 23
        for _i, (_, _iana) in enumerate(_COMMON_TIMEZONES):
            if _iana == current_specific:
                _sel_idx = _i
                break
        self._combo_specific.setCurrentIndex(_sel_idx)

        # Style the floating popup view independently (app stylesheet would
        # otherwise override it with dark colours)
        self._combo_specific.view().setStyleSheet(self._POPUP_QSS)

        _combo_layout.addWidget(self._combo_specific)
        _combo_layout.addStretch()
        main_layout.addWidget(_combo_wrap)

        # ── Radio: Custom ─────────────────────────────────────────────────────
        self._radio_custom = QRadioButton("Custom time zone")
        main_layout.addWidget(self._radio_custom)

        # Custom offset row (indented): UTC [+/-] [HH] : [MM]
        _cust_wrap = QWidget()
        _cust_layout = QHBoxLayout(_cust_wrap)
        _cust_layout.setContentsMargins(28, 0, 0, 2)
        _cust_layout.setSpacing(6)

        _lbl_utc = QLabel("UTC")
        _lbl_utc.setStyleSheet(
            "font-weight: bold; background: transparent; color: #1e1a14;"
        )
        _cust_layout.addWidget(_lbl_utc)

        self._btn_sign = QPushButton("+" if self._custom_sign >= 0 else "-")
        self._btn_sign.setObjectName("signToggle")
        self._btn_sign.setToolTip("Click to flip the offset sign (+ / −)")
        self._btn_sign.clicked.connect(self._toggle_sign)
        _cust_layout.addWidget(self._btn_sign)

        self._spin_h = QSpinBox()
        self._spin_h.setRange(0, 14)
        self._spin_h.setValue(self._custom_hours)
        self._spin_h.setFixedWidth(54)
        _cust_layout.addWidget(self._spin_h)

        _lbl_colon = QLabel(":")
        _lbl_colon.setStyleSheet("background: transparent; color: #1e1a14;")
        _cust_layout.addWidget(_lbl_colon)

        self._spin_m = QSpinBox()
        self._spin_m.setRange(0, 59)
        self._spin_m.setSingleStep(15)
        self._spin_m.setValue(self._custom_minutes)
        self._spin_m.setFixedWidth(54)
        _cust_layout.addWidget(self._spin_m)

        _cust_layout.addStretch()
        main_layout.addWidget(_cust_wrap)

        # Instruction text (verbatim from spec)
        _lbl_hint = QLabel("Click on + / - to reverse.")
        _lbl_hint.setStyleSheet(
            "color: #666666; font-size: 8pt; background: transparent; padding-left: 28px;"
        )
        main_layout.addWidget(_lbl_hint)

        main_layout.addSpacing(8)

        # ── OK / Cancel ───────────────────────────────────────────────────────
        _btn_row = QHBoxLayout()
        _btn_row.setSpacing(8)
        _btn_row.addStretch()

        _btn_ok = QPushButton("OK")
        _btn_ok.setObjectName("okBtn")
        _btn_ok.setDefault(True)
        _btn_ok.clicked.connect(self.accept)

        _btn_cancel = QPushButton("Cancel")
        _btn_cancel.setObjectName("cancelBtn")
        _btn_cancel.clicked.connect(self.reject)

        _btn_row.addWidget(_btn_ok)
        _btn_row.addWidget(_btn_cancel)
        main_layout.addLayout(_btn_row)

        # ── Wire radio state → enable/disable sub-controls ────────────────────
        for _rb in (
            self._radio_local, self._radio_utc,
            self._radio_specific, self._radio_custom,
        ):
            _rb.toggled.connect(self._update_controls)

        # Set initial selection
        _mode_map = {
            "local":    self._radio_local,
            "utc":      self._radio_utc,
            "specific": self._radio_specific,
            "custom":   self._radio_custom,
        }
        _mode_map.get(current_mode, self._radio_local).setChecked(True)
        self._update_controls()

    # ── Internal slots ────────────────────────────────────────────────────────

    def _toggle_sign(self) -> None:
        """Flip the custom offset sign between + and − and update button label."""
        self._custom_sign = -self._custom_sign
        self._btn_sign.setText("+" if self._custom_sign >= 0 else "-")

    def _update_controls(self) -> None:
        """Enable/disable sub-controls based on active radio button."""
        is_specific = self._radio_specific.isChecked()
        is_custom   = self._radio_custom.isChecked()
        self._combo_specific.setEnabled(is_specific)
        self._btn_sign.setEnabled(is_custom)
        self._spin_h.setEnabled(is_custom)
        self._spin_m.setEnabled(is_custom)

    # ── Result accessors ──────────────────────────────────────────────────────

    def selected_mode(self) -> str:
        if self._radio_utc.isChecked():      return "utc"
        if self._radio_specific.isChecked(): return "specific"
        if self._radio_custom.isChecked():   return "custom"
        return "local"

    def selected_specific_iana(self) -> str:
        idx = self._combo_specific.currentIndex()
        if 0 <= idx < len(_COMMON_TIMEZONES):
            return _COMMON_TIMEZONES[idx][1]
        return "Asia/Kolkata"

    def selected_custom_offset_min(self) -> int:
        """Signed total minutes — e.g. +330 for +05:30, -300 for -05:00."""
        total = self._spin_h.value() * 60 + self._spin_m.value()
        return total * self._custom_sign


# ── Custom QTableWidgetItem subclasses for correct column sorting ─────────────

class _DurationItem(QTableWidgetItem):
    """Sort by total seconds so '2h 05m 30s' > '5m 10s' > '30s' > 'Active' > '?'."""

    @staticmethod
    def _secs(text: str) -> float:
        if not text or text in ("?", "Active", "(wall clock)") or text.startswith("Unavailable"):
            return -1.0
        import re as _re
        total = 0.0
        # Accept a fractional seconds component (e.g. '05.382194s') so the
        # millisecond/microsecond precision display sorts correctly.  The plain
        # '\d+' form used to grab '382194s' out of '5.382194s' and sort a 5-second
        # session as ~4.4 days — this float-aware pattern fixes that.
        for n, unit in _re.findall(r"(\d+(?:\.\d+)?)\s*([hms])", text):
            n = float(n)
            if unit == "h":   total += n * 3600
            elif unit == "m": total += n * 60
            else:             total += n
        return total

    def __lt__(self, other: "QTableWidgetItem") -> bool:
        return self._secs(self.text()) < self._secs(other.text())


class _IntItem(QTableWidgetItem):
    """Sort integer-valued cells numerically instead of lexicographically."""

    def __lt__(self, other: "QTableWidgetItem") -> bool:
        try:
            return int(self.text()) < int(other.text())
        except ValueError:
            return self.text() < other.text()


def _fmt_ts_precision(raw_ts: object, digits: int) -> str:
    """Format a raw ISO/UTC timestamp for a session-browser cell at the given
    fractional-second precision (0/3/6).  No timezone conversion — the session
    browsers show raw UTC, matching their historical behaviour.

    digits==0 returns the seconds-only 'YYYY-MM-DD HH:MM:SS' head, byte-identical
    to the previous ``replace("T"," ").rstrip("Z")[:19]`` display.  3/6 truncate a
    longer fraction and zero-pad a shorter one to the requested width.
    """
    ts = str(raw_ts or "").strip()
    if not ts:
        return ""
    ts = ts.rstrip("Z").replace("T", " ")
    head, _, frac = ts.partition(".")
    head = head[:19]
    if not digits:
        return head
    frac = ("".join(c for c in frac if c.isdigit()) + "000000")[:digits]
    return head + "." + frac


def _ts_disp(session: dict, which: str) -> str:
    """Session Start/End for display, at the analyst's chosen precision.

    Prefers the full-precision ``*_ts_full`` copy and falls back to the
    second-truncated value, so a session dict built before those fields
    existed still renders.
    """
    return _fmt_ts_precision(
        session.get(f"{which}_ts_full") or session.get(f"{which}_ts") or "",
        get_ts_precision(),
    )


# ── Logon Session Browser dialog ──────────────────────────────────────────────

class _LogonSessionDialog(QDialog):
    """
    Non-modal dialog that lists every logon session found in the loaded events.

    Columns: User | Computer | Logon Type | Session ID | Start | End | Duration
             | Processes | Priv Events | ⚠ Dangerous Privs

    Double-clicking a row (or pressing "Filter to Selected Session") applies a
    Layer-5 session filter to the main event table so only events belonging to
    that LogonId are visible.  The filter survives dialog closure and is
    indicated by the orange badge below the event table.
    """

    from evtx_tool.analysis import logon_sessions as _ls
    _SKIP_IDS = _ls.SKIP_IDS
    _TYPE_NAMES: dict[str, str] = _ls.TYPE_NAMES
    _TYPE_INITIATION: dict[str, str] = _ls.TYPE_INITIATION
    _DANGEROUS_PRIVS = _ls.DANGEROUS_PRIVS
    del _ls

    _HEADERS = [
        "User", "Computer", "Logon Type", "Initiation", "Session ID",
        "Start", "End", "Duration", "Procs", "Priv Events", "Dangerous privs",
        "Last Activity",
    ]

    # Windows' own accounts: the font driver (UMFD-n) and window manager
    # (DWM-n) get a session at every logon, SYSTEM / LOCAL SERVICE / NETWORK
    # SERVICE run services, NAME$ is the computer itself.  On a real log they
    # were most of the list and buried the people's sessions.
    _SYSTEM_USERS = frozenset({"system", "local service", "network service", "localservice",
                               "networkservice"})

    @classmethod
    def _is_system_account(cls, user: str) -> bool:
        u = str(user or "").strip().lower()
        if "\\" in u:
            u = u.rsplit("\\", 1)[1]
        return (u in cls._SYSTEM_USERS or u.endswith("$")
                or u.startswith(("dwm-", "umfd-", "font driver host", "window manager")))

    def __init__(self, events: list[dict], on_filter_fn, parent=None):
        super().__init__(parent)
        self._on_filter_fn   = on_filter_fn
        self._all_sessions   = self._build_sessions(events)
        self._shown_sessions = list(self._all_sessions)
        self._build_ui()
        self._apply_display_filters()   # honour default checkbox state on first render

    # ── Session building ───────────────────────────────────────────────────

    def _build_sessions(self, events: list[dict]) -> list[dict]:
        from evtx_tool.analysis.logon_sessions import build_sessions
        return build_sessions(events)

    @staticmethod
    def _calc_duration(start: str, end: str) -> str:
        from evtx_tool.analysis.logon_sessions import calc_duration
        return calc_duration(start, end)

    # ── UI construction ───────────────────────────────────────────────────

    def _build_ui(self) -> None:
        self.setWindowTitle("Logon Session Browser")
        self.setMinimumSize(1100, 520)
        self.resize(1340, 620)
        # Allow minimize / maximize so it can stay open alongside the main window
        self.setWindowFlags(
            Qt.WindowType.Window |
            Qt.WindowType.WindowMinMaxButtonsHint |
            Qt.WindowType.WindowCloseButtonHint
        )

        self.setPalette(EventTimeZoneDialog._make_light_palette())
        self.setStyleSheet(
            EventTimeZoneDialog._LIGHT_QSS + """
            QTableWidget {
                background: #faf7f2;
                color: #1e1a14;
                border: 1px solid #c4bba8;
                gridline-color: #e0d8cc;
                font-size: 8.5pt;
                alternate-background-color: #f3ede3;
            }
            QTableWidget::item:selected {
                background: #73571c;
                color: #fffdf8;
            }
            QHeaderView::section {
                background: #ede8df;
                color: #3a2a10;
                border: none;
                border-bottom: 1px solid #c4bba8;
                padding: 3px 6px;
                font-size: 8pt;
                font-weight: bold;
            }
            QLineEdit {
                background: #faf7f2;
                border: 1px solid #938464;
                border-radius: 3px;
                padding: 3px 6px;
                font-size: 9pt;
            }
        """)

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 10)
        root.setSpacing(8)

        # ── Summary (populated by _apply_display_filters on first render) ──
        self._lbl_summary = QLabel()
        self._lbl_summary.setTextFormat(Qt.TextFormat.RichText)
        self._lbl_summary.setStyleSheet("padding: 4px 0; font-size: 9pt; background:transparent;")
        root.addWidget(self._lbl_summary)

        # ── Search bar + display toggles ──────────────────────────────────
        search_row = QHBoxLayout()
        search_row.addWidget(QLabel("Search:"))
        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText(
            "Filter by user, computer, session ID, or logon type…"
        )
        self._search_edit.textChanged.connect(self._apply_display_filters)
        search_row.addWidget(self._search_edit, stretch=1)

        self._chk_hide_service = QCheckBox("Hide service sessions (Type 5)")
        self._chk_hide_service.setChecked(True)
        self._chk_hide_service.setToolTip(
            "Service-account logons (Type 5) are usually same-second noise. "
            "Uncheck to include them."
        )
        self._chk_hide_service.toggled.connect(self._apply_display_filters)
        search_row.addWidget(self._chk_hide_service)
        self._chk_hide_system = QCheckBox("Hide system accounts")
        self._chk_hide_system.setChecked(True)
        self._chk_hide_system.setToolTip(
            "Windows' own accounts: SYSTEM, LOCAL SERVICE, NETWORK SERVICE, the font driver (UMFD-n), "
            "the window manager (DWM-n) and the computer account (NAME$).\n"
            "Untick to include them.")
        self._chk_hide_system.toggled.connect(self._apply_display_filters)
        search_row.addWidget(self._chk_hide_system)
        root.addLayout(search_row)

        # What the row tints mean (they had no legend).
        legend = QHBoxLayout()
        legend.setSpacing(6)
        for text, colour in (("Dangerous privileges assigned", "#fde8e0"),
                             ("No logoff recorded", "#fdf5dc")):
            chip = QLabel(text)
            chip.setStyleSheet(f"background:{colour}; color:#1e1a14; border-radius:3px; "
                               "padding:1px 7px; font-size:8pt;")
            legend.addWidget(chip)
        legend.addStretch()
        root.addLayout(legend)

        # ── Table ─────────────────────────────────────────────────────────
        self._tbl = QTableWidget(0, len(self._HEADERS))
        self._tbl.setHorizontalHeaderLabels(self._HEADERS)
        self._tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._tbl.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._tbl.setSortingEnabled(True)
        self._tbl.setAlternatingRowColors(True)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.verticalHeader().setDefaultSectionSize(22)

        hdr = self._tbl.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(False)
        # Col order: User, Computer, Logon Type, Initiation, Session ID, Start, End, Duration, Procs, Priv Events,
        # Dangerous privs, Last Activity.  Every column fits a 1280 px screen without scrolling sideways:
        # the Initiation text (what the logon type means) is the Logon Type cell's tooltip instead.
        for i, w in enumerate([150, 80, 150, 0, 90, 130, 130, 150, 46, 70, 96, 120]):
            self._tbl.setColumnWidth(i, w)
        self._tbl.setColumnHidden(3, True)
        hdr.setStretchLastSection(True)

        self._tbl.doubleClicked.connect(self._on_filter_clicked)
        self._tbl.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tbl.customContextMenuRequested.connect(self._on_context_menu)
        root.addWidget(self._tbl)

        # ── Active filter badge ───────────────────────────────────────────
        self._filter_badge = QLabel()
        self._filter_badge.setStyleSheet(
            "background:#73571c; color:#fffdf8; border-radius:3px;"
            " padding:3px 8px; font-size:8.5pt; font-weight:bold;"
        )
        self._filter_badge.setVisible(False)
        root.addWidget(self._filter_badge)

        # ── Buttons ───────────────────────────────────────────────────────
        btn_row = QHBoxLayout()

        self._btn_filter = QPushButton("Filter to Selected Session")
        self._btn_filter.setToolTip(
            "Show only events belonging to this logon session in the main table"
        )
        self._btn_filter.clicked.connect(self._on_filter_clicked)
        btn_row.addWidget(self._btn_filter)

        self._btn_clear = QPushButton("Clear Session Filter")
        self._btn_clear.setToolTip("Remove the session filter and show all events")
        self._btn_clear.clicked.connect(self._on_clear_filter)
        btn_row.addWidget(self._btn_clear)

        # The other forensic dialogs export CSV; this one had no export at all
        # (Gemini audit 14-03).
        btn_export = QPushButton("Export CSV…")
        btn_export.setToolTip("Export the sessions as shown (filters and sort order) to a CSV file")
        btn_export.clicked.connect(self._on_export_csv)
        btn_row.addWidget(btn_export)

        btn_row.addStretch()

        btn_close = QPushButton("Close")
        btn_close.clicked.connect(self.close)
        btn_row.addWidget(btn_close)

        root.addLayout(btn_row)

    # ── Table population ──────────────────────────────────────────────────

    def _populate_table(self, sessions: list[dict]) -> None:
        self._tbl.setSortingEnabled(False)
        self._tbl.setRowCount(len(sessions))

        active_color  = qc("#fdf5dc")   # warm yellow for active (no logoff)
        danger_color  = qc("#fde8e0")   # pale red for dangerous privs
        danger_fg     = qc("#a01800")

        for row, s in enumerate(sessions):
            row_bg = None
            if s["has_dangerous"]:
                row_bg = danger_color
            elif not s["scope_end_ts"]:
                row_bg = active_color

            # Start/End honour the selected fractional-second precision (Duration
            # stays at seconds — logon sessions are long-form and its _calc_duration
            # is left untouched).  end_ts_full carries the raw source so every End
            # branch (explicit logoff / inferred next-logon / last-seen) can show
            # real sub-second detail rather than fabricated zeros.
            _digits = get_ts_precision()
            start_disp = _fmt_ts_precision(s["start_ts"], _digits) if s["start_ts"] else ""
            # End is the logoff, and only the logoff.  The last event seen is
            # its own column: it shows activity, not that the session ended.
            end_disp   = (
                _fmt_ts_precision(s["logoff_ts"], _digits) if s.get("logoff_ts") else "Not logged"
            )
            last_disp  = (
                _fmt_ts_precision(s["last_seen_ts_full"], _digits) if s.get("last_seen_ts_full") else ""
            )

            cells = [
                s["user"],
                s["computer"],
                s["logon_type_label"],
                s["initiation"],
                s["lid"],
                start_disp,
                end_disp,
                s["duration"],
                str(s["proc_count"]),
                str(s["priv_count"]),
                "Yes" if s["has_dangerous"] else "No",
                last_disp,
            ]
            right_align_cols = {8, 9}   # Procs, Priv Events (shifted +1 by new column)

            for col, text in enumerate(cells):
                if col == 7:          # Duration — sort by total seconds
                    item = _DurationItem(text)
                elif col in (8, 9):   # Procs, Priv Events — sort numerically
                    item = _IntItem(text)
                else:
                    item = QTableWidgetItem(text)
                align = (
                    Qt.AlignmentFlag.AlignRight if col in right_align_cols
                    else Qt.AlignmentFlag.AlignLeft
                )
                item.setTextAlignment(align | Qt.AlignmentFlag.AlignVCenter)
                # Store the concrete session identity so reused LUIDs on the same
                # host still resolve to the correct browser row.
                item.setData(Qt.ItemDataRole.UserRole, s["session_key"])
                # Annotate the Session ID cell with its split-token sibling, if any.
                if col == 4 and s.get("linked_lid"):
                    item.setToolTip(
                        f"Split-token / UAC pair — linked session: {s['linked_lid']}\n"
                        "Filtering will include events from both sessions."
                    )
                if row_bg:
                    item.setBackground(row_bg)
                if col == 10 and s["has_dangerous"]:   # Dangerous privs column
                    item.setForeground(danger_fg)
                    _f = item.font()
                    _f.setBold(True)
                    item.setFont(_f)
                if col == 2 and s.get("initiation"):    # what the logon type means
                    item.setToolTip(s["initiation"])
                self._tbl.setItem(row, col, item)

        self._tbl.setSortingEnabled(True)
        self._shown_sessions = sessions

    def _on_export_csv(self) -> None:
        """Write the table exactly as shown: its columns and text, the order
        the analyst sorted it in, only the rows the display filters leave."""
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Logon Sessions", "logon_sessions.csv",
            "CSV files (*.csv);;All files (*)"
        )
        if not path:
            return
        n = 0
        try:
            with _export_open(path, newline="", encoding="utf-8-sig") as f:
                writer = _safe_csv_writer(f)
                writer.writerow(self._HEADERS)
                for r in range(self._tbl.rowCount()):
                    if self._tbl.isRowHidden(r):
                        continue
                    writer.writerow([
                        (self._tbl.item(r, c).text() if self._tbl.item(r, c) else "")
                        for c in range(self._tbl.columnCount())
                    ])
                    n += 1
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not write CSV:\n{exc}")
            return
        QMessageBox.information(self, "Export Complete", f"Saved {n} session(s) to:\n{path}")

    # ── Interaction ───────────────────────────────────────────────────────

    def _apply_display_filters(self, *_) -> None:
        """Re-filter the session table applying both the search bar and the
        'Hide service sessions' checkbox, then refresh the summary line."""
        hide_service = self._chk_hide_service.isChecked()
        t = self._search_edit.text().strip().lower()
        sessions = self._all_sessions
        if hide_service:
            sessions = [s for s in sessions if s["logon_type"] != "5"]
        n_sys = sum(1 for s in sessions if self._is_system_account(s["user"]))
        self._chk_hide_system.setText(f"Hide system accounts ({n_sys:,})")
        if self._chk_hide_system.isChecked():
            sessions = [s for s in sessions if not self._is_system_account(s["user"])]
        if t:
            sessions = [
                s for s in sessions
                if t in s["user"].lower()
                or t in s["computer"].lower()
                or t in s["lid"].lower()
                or t in s["logon_type_label"].lower()
            ]
        self._populate_table(sessions)
        self._update_summary(sessions)

    @rebuild_on_theme
    def _update_summary(self, sessions: list) -> None:
        total     = len(sessions)
        with_4624 = sum(1 for s in sessions if s["logon_ev"])
        # Counted as the End column shows it ("Not logged").  It used to count
        # sessions with no END OF SCOPE, which is a different thing: 30
        # sessions all showing End "Not logged" were summed up as "0 active".
        no_logoff = sum(1 for s in sessions if not s.get("logoff_ts"))
        dangerous = sum(1 for s in sessions if s["has_dangerous"])
        danger_txt = (
            f"<span style='color:{tc('#a01800')};font-weight:bold;'>⚠ {dangerous} with dangerous privileges</span>"
            if dangerous else
            f"<span style='color:{tc('#2e6820')};'>✓ No dangerous privileges detected</span>"
        )
        self._lbl_summary.setText(
            f"<b>{total}</b> session(s) &nbsp;│&nbsp; "
            f"<b>{with_4624}</b> with logon event &nbsp;│&nbsp; "
            f"<b>{no_logoff}</b> with no logoff recorded &nbsp;│&nbsp; "
            f"{danger_txt}"
        )

    def _selected_session(self) -> dict | None:
        row = self._tbl.currentRow()
        if row < 0:
            return None
        item = self._tbl.item(row, 4)   # Session ID column (index 4 after Initiation added)
        if not item:
            return None
        key = item.data(Qt.ItemDataRole.UserRole)
        if isinstance(key, tuple) and len(key) == 3:
            for s in self._all_sessions:
                if s.get("session_key") == key:
                    return s
        else:
            # Fallback for any cell whose UserRole was not set (shouldn't happen).
            lid = key or item.text()
            for s in self._all_sessions:
                if s["lid"] == lid:
                    return s
        return None

    def _on_filter_clicked(self) -> None:
        import logging as _log
        sess = self._selected_session()
        if not sess:
            QMessageBox.information(self, "No Selection", "Select a session row first.")
            return
        try:
            _applied = self._on_filter_fn(sess["lid"], sess)
        except Exception:
            _log.getLogger("eventhawk.session").exception(
                "Session filter callback failed for LogonId=%s", sess.get("lid")
            )
            QMessageBox.critical(
                self, "Session Filter Error",
                "An error occurred applying the session filter.\n"
                f"Details are in eventhawk_gui.log, in {_log_folder()} "
                "(Help > Open Log Folder)."
            )
            return
        # False means the callback ran but no filter was applied (user canceled,
        # or no matching events).  None / True both mean "filter active".
        if _applied is False:
            return
        self._filter_badge.setText(
            f"\U0001f510  Filtering:  {sess['user'] or '?'}  \u2022  "
            f"{sess['logon_type_label'] or '?'}  \u2022  "
            f"LogonId {sess['lid']}  \u2022  "
            f"started {sess['start_ts'].replace('T',' ')[:19] if sess['start_ts'] else '?'}"
            + (f"  \u2022  duration {sess['duration']}" if sess["duration"] else "")
        )
        self._filter_badge.setVisible(True)

    def _on_clear_filter(self) -> None:
        self._on_filter_fn(None, None)
        self._filter_badge.setVisible(False)

    def notify_filter_cleared(self) -> None:
        """Called by the main window when the session filter is cleared externally
        (e.g. via the 'Clear Session Filter' or 'Clear All Filters' button) so the
        dialog's own badge stays in sync."""
        self._filter_badge.setVisible(False)

    def _on_context_menu(self, pos) -> None:
        """Right-click context menu on a session row."""
        from PySide6.QtWidgets import QMenu
        from PySide6.QtGui import QGuiApplication

        # Select the row under the cursor so _selected_session() picks it up
        index = self._tbl.indexAt(pos)
        if index.isValid():
            self._tbl.selectRow(index.row())

        sess = self._selected_session()

        menu = QMenu(self)
        menu.setStyleSheet(
            "QMenu { background:#2b2b2b; color:#e8e8e8; border:1px solid #555; }"
            "QMenu::item:selected { background:#4a6fa5; color:white; }"
            "QMenu::separator { height:1px; background:#555; margin:4px 8px; }"
        )

        if sess:
            # Primary action
            act_filter = menu.addAction(
                f"\U0001f50d  Filter events for this session  "
                f"({sess['user'] or '?'} \u2022 LogonId {sess['lid']})"
            )
            act_filter.triggered.connect(self._on_filter_clicked)
            _mw = self.parent()
            if hasattr(_mw, "_add_session_to_case"):
                act_case = menu.addAction("➕  Add this session to the case")
                act_case.triggered.connect(lambda: _mw._add_session_to_case(sess))
                act_pd = menu.addAction("🔍  Processes in this session (Process Dossier)")
                act_pd.triggered.connect(lambda: _mw._open_process_dossier_for(
                    logon=(sess.get("computer") or "", sess.get("lid") or "")))

            menu.addSeparator()

            # Copy helpers
            act_copy_lid = menu.addAction(f"\U0001f4cb  Copy Session ID  ({sess['lid']})")
            act_copy_lid.triggered.connect(
                lambda: QGuiApplication.clipboard().setText(sess["lid"])
            )

            act_copy_user = menu.addAction(f"\U0001f4cb  Copy Username  ({sess['user'] or '?'})")
            act_copy_user.triggered.connect(
                lambda: QGuiApplication.clipboard().setText(sess["user"] or "")
            )

            if sess["computer"]:
                act_copy_host = menu.addAction(f"\U0001f4cb  Copy Computer  ({sess['computer']})")
                act_copy_host.triggered.connect(
                    lambda: QGuiApplication.clipboard().setText(sess["computer"])
                )

            menu.addSeparator()

        # Clear filter — always available
        act_clear = menu.addAction("\u274c  Clear session filter")
        act_clear.setEnabled(self._filter_badge.isVisible())
        act_clear.triggered.connect(self._on_clear_filter)

        menu.exec(self._tbl.viewport().mapToGlobal(pos))


# ── Missing Record ID results dialog ──────────────────────────────────────────

class _MissingRecordIdDialog(QDialog):
    """Results dialog for the 'Identify Missing Record IDs' analysis."""

    def __init__(self, total_missing: int, file_count: int,
                 sections: list[str], parent=None, id_label: str = "Record ID"):
        super().__init__(parent)
        self.setWindowTitle(f"Missing {id_label} Analysis")
        self.setModal(True)
        self.setMinimumSize(620, 440)
        self.resize(720, 520)

        self.setPalette(EventTimeZoneDialog._make_light_palette())
        self.setStyleSheet(EventTimeZoneDialog._LIGHT_QSS)

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 12)
        root.setSpacing(10)

        # Summary header
        if total_missing == 0:
            summary_text = (
                f"<span style='color:{tc('#2e6820')};font-size:10pt;font-weight:bold;'>"
                f"No gaps found</span> &mdash; all {id_label} sequences are complete "
                f"across {file_count} file(s)."
            )
        else:
            summary_text = (
                f"<span style='color:{tc('#a01800')};font-size:10pt;font-weight:bold;'>"
                f"{total_missing:,} missing {id_label}(s)</span> detected across "
                f"{file_count} file(s). Gaps may indicate log tampering or clearing."
            )

        lbl_summary = QLabel(summary_text)
        lbl_summary.setWordWrap(True)
        lbl_summary.setTextFormat(Qt.TextFormat.RichText)
        lbl_summary.setStyleSheet("background:transparent; padding:6px 0;")
        root.addWidget(lbl_summary)

        # Separator
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setStyleSheet("color:#c4bba8;")
        root.addWidget(sep)

        # Per-file results in a scrollable text browser
        browser = QTextBrowser()
        browser.setOpenExternalLinks(False)
        browser.setStyleSheet(
            "QTextBrowser { background:#faf7f2; border:1px solid #c4bba8;"
            " border-radius:3px; padding:4px; font-size:9pt; color:#1e1a14; }"
            "QScrollBar:vertical { background:#f5f0e8; width:8px; margin:0; }"
            "QScrollBar::handle:vertical { background:#c4bba8; border-radius:3px; min-height:28px; }"
            "QScrollBar::handle:vertical:hover { background:#73571c; }"
            "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }"
        )
        browser.setHtml("<br>".join(sections))
        root.addWidget(browser)

        # Close button
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        btn_close = QPushButton("Close")
        btn_close.setObjectName("okBtn")
        btn_close.setFixedWidth(90)
        btn_close.clicked.connect(self.accept)
        btn_row.addWidget(btn_close)
        root.addLayout(btn_row)


# ── WiFi History Browser dialog ───────────────────────────────────────────────

class _WifiHistoryDialog(QDialog):
    """
    Non-modal dialog listing WiFi connection/disconnection sessions parsed from
    Microsoft-Windows-WLAN-AutoConfig/Operational events (EIDs 8001/8003/8004/
    11001/11006).  Mirrors the _LogonSessionDialog architecture.
    """

    _WLAN_CHANNEL = "Microsoft-Windows-WLAN-AutoConfig/Operational"

    _RELEVANT_EIDS = frozenset({8001, 8002, 8003, 8004, 11001, 11006})

    _REASON_CODES: dict[int, str] = {
        # ── 802.11 standard reason codes (IEEE 802.11-2020) ───────────────
        0:  "Success / clean disconnect",
        1:  "Unspecified failure",
        2:  "Authentication timeout / previous auth no longer valid",
        3:  "Deauthenticated — station left or is leaving",
        4:  "Disassociated — inactivity timeout",
        5:  "Disassociated — AP too busy / overloaded",
        6:  "Class 2 frame received from unauthenticated station",
        7:  "Class 3 frame received from unassociated station",
        8:  "Disassociated — STA left or is leaving BSS",
        9:  "Requesting STA is not authenticated",
        10: "Disassociated — power capability element unacceptable",
        11: "Disassociated — supported channels element unacceptable",
        12: "Disassociated — BSS transition management",
        13: "Invalid information element",
        14: "MIC failure",
        15: "4-Way handshake timeout",
        16: "Group key handshake timeout",
        17: "IE in 4-Way handshake differs from (re)assoc request",
        18: "Invalid group cipher",
        19: "Invalid pairwise cipher",
        20: "Invalid AKMP (key management)",
        21: "Unsupported RSNE version",
        22: "Invalid RSNE capabilities field",
        23: "802.1X authentication failed",
        24: "Cipher suite rejected by security policy",
        25: "TDLS direct-link teardown — peer unreachable",
        26: "TDLS direct-link teardown — unspecified reason",
        27: "Disassociated — SSP requested",
        28: "No SSP roaming agreement",
        29: "Requested service rejected — SSP cipher suite",
        30: "Requested service not authorized",
        31: "TS deleted — DLS teardown unreachable",
        32: "DLS teardown — unspecified reason",
        33: "Destination STA not present in DLS",
        34: "Destination STA not QoS-capable",
        35: "Disassociated — QoS listener timeout",
        36: "Disassociated — QoS-related failure",
        37: "Disassociated — insufficient QoS bandwidth",
        38: "Disassociated — excessive frames not acknowledged",
        39: "Disassociated — STA transmitting outside TXOP limit",
        40: "Peer STA requesting disconnect / BSS transition",
        41: "Peer STA not responding (end of TXOP)",
        42: "Peer STA declined addts request",
        43: "Requested from peer — DLS",
        44: "STA does not support requested bandwidth",
        45: "SME cancels authentication exchange",
        46: "Peer declined AddTS",
        47: "Requested from peer (DLS teardown)",
        48: "Mesh peering cancelled — no further reason",
        49: "Mesh maximum number of peers reached",
        50: "Mesh configuration policy violation",
        51: "Mesh close received from peer",
        52: "Mesh maximum retries exceeded — unable to confirm",
        53: "Mesh confirm timeout",
        54: "Mesh invalid GTK",
        55: "Mesh inconsistent parameters",
        56: "Mesh invalid security capability",
        57: "Mesh path selection failure",
        58: "No proxy information available (mesh)",
        59: "Destination not reachable in mesh",
        60: "MAC address already exists in MBSS",
        61: "Mesh channel switch completed",
        62: "Mesh channel switch failed",
        # Extended/non-standard codes used by Windows drivers
        65533: "Peer leaving",
        65534: "Deauthentication frame received",
        65535: "Association expired / lost",

        # ── Windows WLAN API — auto-connect failure codes (0x41000+) ─────
        # WLAN_REASON_CODE_CONNECT_BASE = 0x41000 = 266240
        266241: "Profile not compatible with detected network",          # 0x41001
        266242: "Network not compatible with profile settings",          # 0x41002
        266243: "Profile specifies manual connection only",              # 0x41003
        266244: "Network not visible / out of range",                    # 0x41004
        266245: "Connection blocked by Group Policy",                    # 0x41005
        266246: "Connection denied by user",                             # 0x41006
        266247: "BSS type (infrastructure/ad-hoc) not allowed",          # 0x41007
        266248: "Network is in the failed-connection list",              # 0x41008
        266249: "Network is in the blocked-connection list",             # 0x41009
        266250: "Preferred SSID list too long",                          # 0x4100A
        266251: "WlanConnect call failed",                               # 0x4100B
        266252: "WlanScan call failed",                                  # 0x4100C
        266253: "Network not available (no BSS found)",                  # 0x4100D
        266254: "Profile changed or deleted during connection attempt",  # 0x4100E
        266255: "WEP key mismatch",                                      # 0x4100F
        266256: "User did not respond to credentials prompt",            # 0x41010

        # ── Windows WLAN API — MSMSEC profile validation (0x44000+) ─────
        # WLAN_REASON_CODE_MSMSEC_CONNECT_BASE = 0x44000 = 278528
        278528: "MSMSEC: Invalid WEP key index in profile",              # 0x44000
        278529: "MSMSEC: PSK/passphrase present but not required",       # 0x44001
        278530: "MSMSEC: WEP key length invalid",                        # 0x44002
        278531: "MSMSEC: PSK/passphrase length invalid",                 # 0x44003
        278532: "MSMSEC: No auth/cipher pair specified in profile",      # 0x44004
        278533: "MSMSEC: Too many auth/cipher pairs in profile",         # 0x44005
        278534: "MSMSEC: Duplicate auth/cipher pair in profile",         # 0x44006
        278535: "MSMSEC: Profile raw data is invalid",                   # 0x44007
        278536: "MSMSEC: Invalid auth/cipher combination in profile",    # 0x44008
        278537: "MSMSEC: 802.1X enabled in profile but AP uses PSK",     # 0x44009
        278538: "MSMSEC: FIPS required but not supported by driver",     # 0x4400A
        278539: "MSMSEC: Profile requires key mapping but none found",   # 0x4400B
        278540: "MSMSEC: CSP does not support requested credentials",    # 0x4400C

        # ── Windows WLAN API — MSMSEC runtime/security failure (0x45000+)
        # WLAN_REASON_CODE_MSMSEC_DISCONNECT_BASE = 0x45000 = 282624
        282624: "MSMSEC: Security capability mismatch with AP",          # 0x45000
        282625: "MSMSEC: Security capability mismatch with profile",     # 0x45001
        282626: "MSMSEC: 802.1X authentication failed at runtime",       # 0x45002
        282627: "MSMSEC: IHV reported security capability mismatch",     # 0x45003
        282628: "MSMSEC: Security downgrade attempt detected",           # 0x45004
        282629: "MSMSEC: Authenticator reported failure",                # 0x45005
        282630: "MSMSEC: 802.1X UI request failed",                      # 0x45006
        282631: "MSMSEC: Crypto module failed to start",                 # 0x45007
        282632: "MSMSEC: Crypto module reporting failure",               # 0x45008
        282633: "MSMSEC: Key exchange failed",                           # 0x45009
        282634: "MSMSEC: Failed to set unicast key",                     # 0x4500A
        282635: "MSMSEC: Failed to set multicast/broadcast key",         # 0x4500B
        282636: "MSMSEC: Message 1 of 4-way handshake timeout",          # 0x4500C
        282637: "MSMSEC: Message 3 of 4-way handshake timeout",          # 0x4500D
        282638: "MSMSEC: Message 1 of group key handshake timeout",      # 0x4500E
        282639: "MSMSEC: Message 1 of group key handshake retry timeout",# 0x4500F
        282640: "MSMSEC: EAPOL-Start timeout (no response from AP)",     # 0x45010
        282641: "MSMSEC: Too many EAPOL-Start messages sent",            # 0x45011
        282642: "MSMSEC: 802.1X protocol not supported by AP",           # 0x45012
        282643: "MSMSEC: 802.1X module not available for auth",          # 0x45013
    }

    _OUI_TABLE: dict[str, str] = {
        "00:50:F2": "Microsoft",        "00:1A:A2": "Cisco",          "04:BF:6D": "TP-Link",
        "14:CC:20": "TP-Link",          "50:D4:F7": "TP-Link",        "A0:F3:C1": "TP-Link",
        "00:1B:2F": "ASUS",             "10:BF:48": "ASUS",           "2C:FD:A1": "ASUS",
        "00:24:D7": "Netgear",          "9C:3D:CF": "Netgear",        "A0:40:A0": "Netgear",
        "00:17:F2": "Apple",            "00:1C:B3": "Apple",          "04:26:65": "Apple",
        "7C:6D:62": "Apple",            "F8:FF:C2": "Apple",          "AC:BC:32": "Apple",
        "00:23:14": "Intel",            "40:25:C2": "Intel",          "5C:51:4F": "Intel",
        "7C:76:35": "Intel",            "8C:8D:28": "Intel",          "A4:C3:F0": "Qualcomm",
        "00:90:4C": "Broadcom",         "00:15:6D": "Ubiquiti",       "04:18:D6": "Ubiquiti",
        "F4:F5:D8": "Google",           "AC:63:BE": "Amazon",         "FC:A6:67": "Amazon",
        "00:12:47": "Samsung",          "84:C9:B2": "Samsung",        "00:E0:4C": "Realtek",
        "00:0B:86": "Aruba",            "20:4C:03": "Aruba",          "00:26:CB": "Cisco",
        "00:40:96": "Cisco",            "70:70:8B": "Cisco",          "00:1A:30": "Cisco",
        "00:1F:CA": "Cisco",            "00:22:90": "Cisco",          "E8:40:F2": "Cisco",
        "00:26:99": "Cisco",            "18:33:9D": "Cisco",          "B4:DE:31": "Cisco",
        "00:17:DF": "Ruckus",           "D4:68:4D": "Ruckus",         "00:24:39": "Motorola",
        "00:60:B3": "Motorola",         "00:1B:77": "Dell",           "F8:B1:56": "Dell",
        "00:21:9B": "Belkin",           "94:44:52": "Belkin",         "00:13:10": "Linksys",
        "00:18:F8": "Linksys",          "00:14:BF": "Linksys",        "00:26:B9": "D-Link",
        "C8:BE:19": "D-Link",           "1C:7E:E5": "D-Link",         "90:F6:52": "D-Link",
        "00:E0:4B": "D-Link",           "14:D6:4D": "D-Link",         "28:10:7B": "D-Link",
        "00:A0:C5": "ZyXEL",            "00:13:49": "ZyXEL",          "FC:F5:28": "ZyXEL",
        "5C:63:BF": "Xiaomi",           "F4:8B:32": "Xiaomi",         "8C:BE:BE": "Xiaomi",
        "10:2A:B3": "Huawei",           "54:89:98": "Huawei",         "04:F9:38": "Huawei",
        "28:31:52": "Huawei",           "68:CC:6E": "Huawei",         "A0:08:6F": "Huawei",
        "00:9A:CD": "Huawei",           "00:E0:FC": "Huawei",         "00:22:A1": "Motorola",
        "00:24:E8": "Motorola",         "84:10:0D": "Motorola",       "00:1C:10": "Meru Networks",
        "34:BD:C8": "HP",               "3C:D9:2B": "HP",             "9C:B6:54": "HP",
        "00:26:55": "HP",               "1C:98:EC": "HP",             "18:A9:05": "Juniper",
        "28:C0:DA": "Juniper",          "44:F4:77": "Juniper",        "00:05:85": "Juniper",
        "2C:21:72": "Juniper",          "00:80:C8": "D-Link",         "00:0C:E6": "Meru Networks",
    }

    _SECURITY_GRADE_MAP: dict[str, str] = {
        "sae":    "WPA3",
        "owe":    "WPA3",
        "wpa3":   "WPA3",
        "rsna":   "WPA2",
        "wpa2":   "WPA2",
        "ccmp":   "WPA2",
        "802.1x": "WPA2-ENT",
        "wpa":    "WPA",
        "tkip":   "WPA",
        "wep":    "WEP",
        "open":   "OPEN",
    }

    _HEADERS = [
        "SSID", "BSSID", "Vendor", "Adapter",
        "Connected", "Disconnected", "Duration",
        "Security", "Band/Channel", "PHY",
        "Disconnect Reason", "Flags", "Notes",
    ]

    def __init__(self, events: list[dict], truncated: bool = False, parent=None):
        super().__init__(parent)
        self._all_sessions:   list[dict] = self._build_sessions(events)
        self._shown_sessions: list[dict] = list(self._all_sessions)
        # Carry provenance so summary and export can reflect incomplete datasets.
        self._truncated: bool = truncated
        self._build_ui()
        self._apply_display_filters()

    # ── Session building ───────────────────────────────────────────────────

    @staticmethod
    def _extract_ed(event: dict) -> dict[str, str]:
        """Extract EventData fields — handles flat dict, list-of-Data, and #text shapes."""
        ed_raw = event.get("event_data") or {}
        if not isinstance(ed_raw, dict):
            return {}
        result: dict[str, str] = {}
        # Shape A: flat key→value dict (already expanded)
        if any(k not in ("Data", "#text") for k in ed_raw):
            for k, v in ed_raw.items():
                if not k.startswith("#") and not k.startswith("@"):
                    result[k] = str(v or "")
            return result
        data = ed_raw.get("Data")
        if data is None:
            # Shape C fallback: top-level #text with "Key=Value\n" lines
            raw_text = str(ed_raw.get("#text", ""))
            for line in raw_text.splitlines():
                if "=" in line:
                    k, _, v = line.partition("=")
                    result[k.strip()] = v.strip()
            return result
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    name = item.get("@Name", "")
                    val  = item.get("#text", "")
                    if name:
                        result[str(name)] = str(val or "")
            return result
        if isinstance(data, dict):
            name = data.get("@Name", "")
            val  = data.get("#text", "")
            if name:
                result[str(name)] = str(val or "")
            return result
        if isinstance(data, str):
            for line in data.splitlines():
                if "=" in line:
                    k, _, v = line.partition("=")
                    result[k.strip()] = v.strip()
        return result

    @staticmethod
    def _norm_iface(raw: str) -> str:
        return raw.strip("{}").lower().strip()

    @staticmethod
    def _norm_bssid(raw: str) -> str:
        return raw.upper().replace("-", ":").strip()

    @staticmethod
    def _lookup_oui(bssid: str) -> str:
        parts = bssid.split(":")
        if len(parts) < 3:
            return "Unknown"
        oui = ":".join(parts[:3]).upper()
        return _WifiHistoryDialog._OUI_TABLE.get(oui, "Unknown")

    @staticmethod
    def _derive_security(auth: str, cipher: str) -> str:
        a = (auth + " " + cipher).lower().replace("-", "").replace("_", "")
        for key, grade in _WifiHistoryDialog._SECURITY_GRADE_MAP.items():
            if key in a:
                return grade
        if not auth and not cipher:
            return "Unknown"
        return "Unknown"

    @staticmethod
    def _derive_band(channel: int) -> str:
        if channel == 0:
            return "Unknown"
        if 1 <= channel <= 14:
            return "2.4 GHz"
        if channel in {
            36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120,
            124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165, 169, 173, 177,
        }:
            return "5 GHz"
        return "5/6 GHz"

    @staticmethod
    def _phy_label(phy_raw: str) -> str:
        _MAP = {
            "1": "FHSS",          "2": "DSSS (802.11b)",   "3": "IR",
            "4": "OFDM (802.11a)", "5": "HR-DSSS (802.11b+)", "6": "ERP (802.11g)",
            "7": "802.11n (HT)",  "8": "802.11ac (VHT)",   "9": "DMG (802.11ad)",
            "10": "802.11ax (HE/WiFi 6)", "11": "802.11be (EHT/WiFi 7)",
            "dsss": "DSSS (802.11b)", "ofdm": "OFDM (802.11a)", "hrdsss": "HR-DSSS (802.11b+)",
            "erp": "ERP (802.11g)", "ht": "802.11n (HT)", "vht": "802.11ac (VHT)",
            "he": "802.11ax (HE/WiFi 6)", "eht": "802.11be (EHT/WiFi 7)",
        }
        return _MAP.get(str(phy_raw).lower(), str(phy_raw)) if phy_raw else ""

    @staticmethod
    def _calc_duration(ts_start: str, ts_end: str) -> tuple[str, float]:
        """Returns (display_str, total_seconds). total_seconds=-1 on parse error.

        Medium fix: negative durations are no longer silently flipped with abs().
        A negative result means disconnect < connect (mis-pairing or clock skew);
        the display label surfaces this as '⚠ Out-of-order' so it is visible in
        the table and anomaly-flag logic instead of being hidden as a short session.
        """
        try:
            fmt = "%Y-%m-%d %H:%M:%S"
            def _norm(ts: str) -> str:
                return ts.rstrip("Z").replace("T", " ").split(".")[0][:19]
            td    = datetime.strptime(_norm(ts_end), fmt) - datetime.strptime(_norm(ts_start), fmt)
            total = td.total_seconds()
            if total < 0:
                return "⚠ Out-of-order", -1.0
            h, rem = divmod(int(total), 3600)
            m, sec = divmod(rem, 60)
            if h > 0:
                return f"{h}h {m:02d}m {sec:02d}s", total
            if m > 0:
                return f"{m}m {sec:02d}s", total
            return f"{sec}s", total
        except Exception:
            return "?", -1.0

    @staticmethod
    def _norm_ts(raw_ts: object) -> str:
        ts = str(raw_ts or "").strip()
        if not ts:
            return ""
        return ts.rstrip("Z").replace("T", " ").split(".")[0][:19]

    @staticmethod
    def _norm_ts_full(raw_ts: object) -> str:
        """Full-precision timestamp 'YYYY-MM-DD HH:MM:SS.ffffff' (fraction padded to 6).

        Runs in PARALLEL to _norm_ts — the second-precision _norm_ts value still
        drives all the fragile pairing / dedup / 11001+11006 enrichment logic
        (kept byte-identical), while this full value feeds ONLY the display and
        the precise-duration formatting the analyst opts into.  Padding to a
        fixed 6-digit fraction keeps the string fixed-width so any lexicographic
        comparison stays chronologically correct.
        """
        ts = str(raw_ts or "").strip()
        if not ts:
            return ""
        ts = ts.rstrip("Z").replace("T", " ")
        head, dot, frac = ts.partition(".")
        head = head[:19]
        if not dot:
            return head + ".000000"
        frac = "".join(c for c in frac if c.isdigit())[:6].ljust(6, "0")
        return head + "." + frac

    @staticmethod
    def _fmt_disp_ts(ts: str, digits: int) -> str:
        """Format a stored timestamp for a table cell at the given precision.

        Accepts either a full-precision '...SS.ffffff' or a bare '...SS' string.
        digits==0 returns the seconds-only head (byte-identical to the historical
        display); 3/6 truncate/zero-pad the fraction.
        """
        ts = str(ts or "")
        if not ts:
            return ""
        head, dot, frac = ts.partition(".")
        if not digits:
            return head
        frac = (frac + "000000")[:digits]
        return head + "." + frac

    @staticmethod
    def _fmt_dur_precise(c_full: str, d_full: str, digits: int):
        """Recompute a session duration from full-precision endpoints, with a
        fractional-seconds component.  Returns a label string, or None if the
        endpoints can't be parsed (caller then falls back to the stored label).

        Only used when the analyst selects millisecond/microsecond precision; the
        stored second-precision `duration`/`duration_secs` (and the LONG_SESSION
        threshold that keys off it) are never recomputed here.
        """
        try:
            fmt = "%Y-%m-%d %H:%M:%S.%f"
            total = (datetime.strptime(d_full, fmt)
                     - datetime.strptime(c_full, fmt)).total_seconds()
        except (ValueError, TypeError):
            return None
        if total < 0:
            # This helper is only invoked for sessions the authoritative
            # second-precision pairing already accepted as forward
            # (duration_secs >= 0), so a negative here is always a sub-second
            # inversion within one second — Windows event timestamps can be
            # written out of order below ~1 s (clock granularity ~1-15 ms).  We
            # must NOT re-adjudicate ordering in a display-only formatter: a
            # genuine >=1 s inversion already carries "⚠ Out-of-order" from
            # _calc_duration and never reaches here.  Clamp the jitter to zero so
            # the label stays consistent with the seconds view (0s → 0.000000s).
            total = 0.0
        # Derive the whole-second and fractional parts from ONE microsecond
        # total so a fraction that rounds up at the display width carries into
        # the seconds instead of being dropped (computing int(total) and the
        # fraction separately printed 5.9996s as "5.000s").  round() to µs first
        # absorbs float-representation noise; the display fraction is then
        # TRUNCATED — matching how _frac_suffix truncates timestamp fractions and
        # the analyst's "truncate longer" choice.
        total_us = int(round(total * 1_000_000))
        whole, us = divmod(total_us, 1_000_000)
        h, rem = divmod(whole, 3600)
        m, sec = divmod(rem, 60)
        frac_str = f"{us:06d}"[:digits]
        sec_str = f"{sec:02d}.{frac_str}"
        if h > 0:
            return f"{h}h {m:02d}m {sec_str}s"
        if m > 0:
            return f"{m}m {sec_str}s"
        return f"{sec}.{frac_str}s"

    @staticmethod
    def _decode_reason(code: int) -> str:
        """Decode a WLAN disconnect/failure reason code to a human-readable string.

        Covers:
          - 802.11 standard codes (0–65535)
          - Windows WLAN API codes (0x41000–0x45xxx)
          - Unknown Windows codes: hex value + range description
        """
        if code == 0:
            return ""
        known = _WifiHistoryDialog._REASON_CODES.get(code)
        if known:
            return known
        # For unknown Windows WLAN API codes, show hex + range label so the
        # raw decimal (e.g. 294932) is at least identifiable at a glance.
        if code > 0xFFFF:
            h = f"0x{code:X}"
            if   0x41000 <= code <= 0x41FFF:  area = "WLAN auto-connect failure"
            elif 0x42000 <= code <= 0x42FFF:  area = "WLAN disconnect"
            elif 0x43000 <= code <= 0x43FFF:  area = "MSMSEC general"
            elif 0x44000 <= code <= 0x44FFF:  area = "MSMSEC profile validation"
            elif 0x45000 <= code <= 0x45FFF:  area = "MSMSEC security runtime"
            elif 0x46000 <= code <= 0x46FFF:  area = "WLAN IHV connect"
            elif 0x47000 <= code <= 0x47FFF:  area = "WLAN IHV security"
            elif 0x48000 <= code <= 0x4FFFF:  area = "WLAN driver/extended"
            elif code == 0xFFFF0000:           return "Unknown WLAN reason"
            else:                              area = "Windows WLAN API"
            return f"{area} ({h})"
        return f"Code {code}"

    @staticmethod
    def _is_boot(ev: dict) -> bool:
        """An OS start: Kernel-General 12 or Security 4608 (as Logon Sessions)."""
        try:
            eid = int(ev.get("event_id") or ev.get("EventID") or 0)
        except (TypeError, ValueError):
            return False
        if eid == 12:
            return str(ev.get("provider") or "") == "Microsoft-Windows-Kernel-General"
        return eid == 4608 and str(ev.get("channel") or "").casefold() == "security"

    @staticmethod
    def _build_sessions(events: list[dict]) -> list[dict]:
        """
        Single-pass WLAN event filter → sort → pair 8001↔8003 by InterfaceGuid.
        Orphan 8001s (still connected) are included with disconnect_ts="".
        Channel/PHY backfilled from nearest 11001 within 30 s.
        """
        WLAN_CH = _WifiHistoryDialog._WLAN_CHANNEL
        REL     = _WifiHistoryDialog._RELEVANT_EIDS
        _ex     = _WifiHistoryDialog._extract_ed
        _ni     = _WifiHistoryDialog._norm_iface
        _nb     = _WifiHistoryDialog._norm_bssid
        _nts    = _WifiHistoryDialog._norm_ts
        _ntsf   = _WifiHistoryDialog._norm_ts_full   # parallel full-precision ts

        # Collect and categorise WLAN events
        connect_ev:   list[dict] = []
        disco_ev:     list[dict] = []
        assoc_ev:     list[dict] = []   # EID 11001 — channel / PHY
        auth_fail_ev: list[dict] = []   # EID 11006
        # Shutdowns and startups per host (evtx_tool.analysis.host_power).  A
        # connection cannot survive a restart: a session spanning one has its
        # downtime subtracted when both the shutdown and the startup are logged
        # (marked, with every part in Notes -- user decision 2026-11-05), and
        # no duration otherwise (Codex audit-5b A5B-WIFI; retest R17, R19).
        from evtx_tool.analysis.host_power import HostPower, fmt_secs as _fmt_secs
        _power = HostPower(events)

        # Copies of a log (the same record loaded twice) count once: an 11006
        # in "WLAN.evtx" and "WLAN - Copy.evtx" was two auth failures
        # (Gemini audit 8-09).  Same identity AND content (record_identity).
        from evtx_tool.core.record_identity import collapse_copies as _collapse
        _wl, _ = _collapse([ev for ev in events
                            if str(ev.get("channel") or ev.get("Channel") or "").lower() == WLAN_CH.lower()])
        for ev in _wl:
            ch = str(ev.get("channel") or ev.get("Channel") or "")
            # Low/Medium fix: use exact equality instead of substring containment.
            # The old "ch not in WLAN_CH" let any short prefix like "Microsoft"
            # slip through because it IS a substring of the full channel name.
            # Exact match (case-insensitive) is both safer and faster.
            if ch.lower() != WLAN_CH.lower():
                continue
            try:
                eid = int(ev.get("event_id") or ev.get("EventID") or 0)
            except (ValueError, TypeError):
                eid = 0
            if eid not in REL:
                continue
            ed = _ex(ev)
            _raw_ts = ev.get("timestamp") or ev.get("Timestamp") or ev.get("TimeCreated") or ""
            ts = _nts(_raw_ts)
            ts_full = _ntsf(_raw_ts)     # full precision, display/duration only
            # Medium/High fix: use source_file as fallback when computer is blank
            # so events from different EVTX files are still separated even if the
            # Computer field is absent.  When both are empty we accept the residual
            # limitation — events genuinely share the ("", iface) namespace.
            computer = str(
                ev.get("computer") or ev.get("Computer") or
                ev.get("source_file") or ev.get("SourceFile") or ""
            ).lower()
            entry = {"eid": eid, "ts": ts, "ts_full": ts_full, "ed": ed, "computer": computer,
                     # the Computer value itself (blank stays blank) for the
                     # restart check: "computer" falls back to the file path
                     "host": str(ev.get("computer") or ev.get("Computer") or "")}

            if eid in (8001, 8004):
                connect_ev.append(entry)
            elif eid in (8002, 8003):
                disco_ev.append(entry)
            elif eid == 11001:
                assoc_ev.append(entry)
            elif eid == 11006:
                auth_fail_ev.append(entry)

        if not connect_ev and not disco_ev:
            return []
        def _apply_power(sess: dict, end_full: "str | None") -> None:
            """Adjust *sess* for restarts of its host during it (see host_power)."""
            res = _power.assess(sess.get("host", sess["computer"]),
                                sess.get("connect_ts_full") or sess["connect_ts"], end_full)
            if res is None:
                return
            kind = res["kind"]
            sess["notes"] = res["note"]
            if kind == "subtracted":
                sess["duration"] = f"{_fmt_secs(res['seconds'])} (downtime subtracted)"
                sess["duration_secs"] = res["seconds"]
                sess["anomaly_flags"].append("downtime_subtracted")
                return
            sess["duration_secs"] = -1.0
            if kind == "uncertain_sleep":
                sess["duration"] = "Unavailable (host asleep across the session's start or end)"
                sess["anomaly_flags"].append("sleep_uncertain")
            elif kind == "uncertain":
                sess["duration"] = ("Unavailable (host restarted near the session; restart time uncertain)"
                                    if end_full else
                                    "Unavailable (host restarted near the connect; restart time uncertain)")
                sess["anomaly_flags"].append("reboot_uncertain")
            elif kind == "open":
                sess["duration"] = "Unavailable (host restarted, no disconnect logged)"
                sess["anomaly_flags"].append("reboot_between")
            else:
                sess["duration"] = "Unavailable (host restarted in between)"
                sess["anomaly_flags"].append("reboot_between")

        # Pair connects with disconnects in chronological order per interface.
        # Key: (computer, iface) so events from different hosts in merged datasets
        # are never paired together, even if they share the same InterfaceGuid.
        # Sorted on the full-precision time: on whole seconds a disconnect and
        # a roam later in the same second ran connect-first, closing the new
        # session with the old one's disconnect (Gemini audit 8-02).
        all_conn_disco = sorted(connect_ev + disco_ev, key=lambda x: x["ts_full"] or x["ts"])

        # pending: (computer, iface) → list[open session dict] (FIFO)
        pending: dict[tuple, list[dict]] = {}
        sessions: list[dict] = []
        _missing_ctr = 0   # synthetic key counter for events with no InterfaceGuid

        for w in all_conn_disco:
            eid      = w["eid"]
            ed       = w["ed"]
            ts       = w["ts"]
            ts_full  = w["ts_full"]
            computer = w["computer"]

            iface_raw = ed.get("InterfaceGuid", "") or ed.get("InterfaceGUID", "")
            iface     = _ni(iface_raw)
            # High fix: empty InterfaceGuid must not share a bucket — events
            # with no GUID cannot be reliably paired, so give each a unique
            # synthetic key so they don't accidentally collide.
            if not iface:
                _missing_ctr += 1
                iface = f"__no_guid_{_missing_ctr}__"
            pkey = (computer, iface)

            if eid in (8001, 8004):
                ssid    = (ed.get("ProfileName") or ed.get("SSIDString")
                           or ed.get("SSID") or "(hidden)")
                bssid   = _nb(ed.get("BSSID") or ed.get("bssid") or "")
                auth    = ed.get("AuthenticationAlgorithm", "") or ed.get("Authentication", "")
                cipher  = ed.get("CipherAlgorithm", "") or ed.get("Cipher", "")
                adapter = ed.get("InterfaceDescription", "") or ed.get("Interface", "")
                sess = {
                    "ssid":              ssid,
                    "bssid":             bssid,
                    "oui_vendor":        _WifiHistoryDialog._lookup_oui(bssid) if bssid else "Unknown",
                    "adapter":           adapter,
                    "interface_guid":    iface,
                    # Low fix: carry computer into session so 11001/11006
                    # enrichment can constrain by host in merged datasets.
                    "computer":          computer,
                    "host":              w["host"],
                    "connect_ts":        ts,
                    "connect_ts_full":   ts_full,
                    "disconnect_ts":     "",
                    "disconnect_ts_full": "",
                    "duration":          "Active",
                    "duration_secs":     -1.0,
                    "auth":              auth,
                    "cipher":            cipher,
                    "security_grade":    _WifiHistoryDialog._derive_security(auth, cipher),
                    "channel":           0,
                    "frequency_band":    "Unknown",
                    "phy_label":         "",
                    "disconnect_reason": "",
                    "auth_failures":     0,
                    "connect_eid":       eid,
                    "anomaly_flags":     [],
                    "notes":             "",
                }
                # A new connect on an interface that STILL has an open session
                # means Windows never logged the previous session's disconnect
                # (8003).  Close the stale session as UNAVAILABLE rather than
                # (a) leaving it falsely "Active", or (b) letting a later
                # disconnect pair with this stale connect — the FIFO pairing bug
                # that produced absurd 36–40 h (and apparently "future")
                # durations by fabricating a span across two unrelated sessions.
                # This is the #4/#5 fix: when one side of the pair is missing we
                # flag the duration as unavailable instead of computing one.
                open_list = pending.setdefault(pkey, [])
                # Windows sometimes logs EID 8001 twice for ONE connection
                # (adapter + profile manager), a few seconds apart.  Treat a
                # near-duplicate (same SSID, same BSSID when both known, within
                # 5 s) as the SAME session — keep the existing open entry and
                # ignore this one — so the supersede below does not falsely mark
                # a genuine session "Unavailable".
                _is_dup = False
                for p in open_list:
                    # A failed attempt (8004) and a successful connect (8001)
                    # are NEVER the same session — never collapse them, or a
                    # real connect that follows a failed retry to the same AP
                    # would be silently dropped.
                    if p["connect_eid"] != sess["connect_eid"]:
                        continue
                    if p["ssid"] != sess["ssid"]:
                        continue
                    if p["bssid"] and sess["bssid"] and p["bssid"] != sess["bssid"]:
                        continue
                    try:
                        _f = "%Y-%m-%d %H:%M:%S"
                        if abs((datetime.strptime(sess["connect_ts"], _f)
                                - datetime.strptime(p["connect_ts"], _f)).total_seconds()) <= 5:
                            _is_dup = True
                            break
                    except Exception:
                        if sess["connect_ts"] == p["connect_ts"]:
                            _is_dup = True
                            break
                if not _is_dup:
                    for prev in open_list:
                        if prev["connect_eid"] == 8004:
                            prev["duration"] = "Failed (no close)"
                        else:
                            prev["duration"] = "Unavailable (no disconnect logged)"
                            prev["anomaly_flags"].append("no_disconnect")
                        prev["duration_secs"] = -1.0
                        sessions.append(prev)
                    open_list.clear()
                    open_list.append(sess)
                # else: duplicate 8001 for the same connection — ignore

            elif eid in (8002, 8003):
                open_list = pending.get(pkey, [])
                if open_list:
                    # After supersede there is at most one open session, but pop
                    # the MOST RECENT (LIFO) so a disconnect always closes the
                    # latest connect on this interface, never a stale one.
                    sess = open_list.pop()
                    if not open_list:
                        del pending[pkey]
                    reason_raw = ed.get("ReasonCode", "") or ed.get("Reason", "")
                    try:
                        reason_int = int(reason_raw, 0) if reason_raw else 0
                    except (ValueError, TypeError):
                        reason_int = 0
                    reason_str = _WifiHistoryDialog._decode_reason(reason_int)
                    dur_label, dur_secs    = _WifiHistoryDialog._calc_duration(sess["connect_ts"], ts)
                    sess["disconnect_ts"]  = ts
                    sess["disconnect_ts_full"] = ts_full
                    sess["duration"]       = dur_label
                    sess["duration_secs"]  = dur_secs
                    if dur_secs >= 0:
                        _apply_power(sess, ts_full or ts)
                    sess["disconnect_reason"] = reason_str
                    sessions.append(sess)
                # Orphaned disconnect (no matching connect) — skip

        # Remaining pending sessions = still connected (no disconnect recorded).
        # Medium fix: EID 8004 events are connection *attempts* that failed —
        # they never produced a real connection, so if no disconnect paired them
        # they must not appear as "Active".  Mark them "Failed (no close)" so
        # they are visually distinct from genuinely active sessions.
        for iface_list in pending.values():
            for s in iface_list:
                if s["connect_eid"] == 8004 and not s["disconnect_ts"]:
                    s["duration"] = "Failed (no close)"
                elif not s["disconnect_ts"]:
                    # Not "Active" when the host restarted after this connect,
                    # or may have (its restart time reaches across the connect).
                    _apply_power(s, None)
            sessions.extend(iface_list)

        # Backfill channel / PHY from nearest EID 11001 on same interface (within 30 s).
        # High fix: also constrain by computer so enrichment never leaks across
        # hosts in a merged dataset.  BSSID guard prevents roam-neighbour bleed.
        for sess in sessions:
            iface    = sess["interface_guid"]
            computer = sess["computer"]
            conn_ts  = sess["connect_ts"]
            best:       dict | None = None
            best_delta: float       = 1e18
            for a in assoc_ev:
                # Host-scope guard: skip if both sides have a computer name and they differ
                if computer and a["computer"] and a["computer"] != computer:
                    continue
                a_iface = _ni(a["ed"].get("InterfaceGuid", "") or a["ed"].get("InterfaceGUID", ""))
                if a_iface != iface:
                    continue
                # Medium fix: skip if BSSIDs are both known but differ
                a_bssid = _nb(a["ed"].get("BSSID") or "")
                if a_bssid and sess["bssid"] and a_bssid != sess["bssid"]:
                    continue
                try:
                    fmt    = "%Y-%m-%d %H:%M:%S"
                    a_dt   = datetime.strptime(a["ts"], fmt)
                    c_dt   = datetime.strptime(conn_ts, fmt)
                    delta  = abs((a_dt - c_dt).total_seconds())
                    if delta < best_delta:
                        best_delta = delta
                        best = a
                except Exception:
                    pass
            if best and best_delta < 30:
                aed = best["ed"]
                try:
                    ch = int(aed.get("Channel", 0) or 0)
                except (ValueError, TypeError):
                    ch = 0
                phy_raw = str(aed.get("PHYType", "") or aed.get("PhyType", ""))
                sess["channel"]        = ch
                sess["frequency_band"] = _WifiHistoryDialog._derive_band(ch)
                sess["phy_label"]      = _WifiHistoryDialog._phy_label(phy_raw)
                if not sess["bssid"] and aed.get("BSSID"):
                    bssid              = _nb(aed["BSSID"])
                    sess["bssid"]      = bssid
                    sess["oui_vendor"] = _WifiHistoryDialog._lookup_oui(bssid)

        # Attach EID 11006 auth-failure counts per session window.
        # High fix: constrain by computer to prevent cross-host leakage.
        # Medium fix: also constrain by ProfileName/SSID when both sides have it
        # so failures from a neighbouring network on the same adapter are excluded.
        # Bound a disconnect-less session's window at the NEXT connect on the
        # same (computer, interface) — a superseded session ended when the next
        # began.  Without this, a session with no logged disconnect (now common,
        # since missing disconnects are flagged "Unavailable" rather than
        # mis-paired) would use an open-ended window and count auth failures that
        # belong to every LATER session on the same adapter.
        _conn_ts_by_key: dict[tuple, list[str]] = {}
        for _s in sessions:
            _conn_ts_by_key.setdefault(
                (_s["computer"], _s["interface_guid"]), []
            ).append(_s["connect_ts"])
        for _v in _conn_ts_by_key.values():
            _v.sort()

        def _session_end(_sess: dict) -> str:
            if _sess["disconnect_ts"]:
                return _sess["disconnect_ts"]
            for _ts in _conn_ts_by_key.get(
                (_sess["computer"], _sess["interface_guid"]), []
            ):
                if _ts > _sess["connect_ts"]:
                    return _ts
            return "9999-12-31 23:59:59"

        for sess in sessions:
            iface    = sess["interface_guid"]
            computer = sess["computer"]
            conn_ts  = sess["connect_ts"]
            disc_ts  = _session_end(sess)
            count    = 0
            for af in auth_fail_ev:
                # Host-scope guard
                if computer and af["computer"] and af["computer"] != computer:
                    continue
                af_iface = _ni(af["ed"].get("InterfaceGuid", "") or af["ed"].get("InterfaceGUID", ""))
                if af_iface != iface or not (conn_ts <= af["ts"] <= disc_ts):
                    continue
                af_ssid = af["ed"].get("ProfileName") or af["ed"].get("SSID") or ""
                if af_ssid and sess["ssid"] and af_ssid.lower() != sess["ssid"].lower():
                    continue
                count += 1
            sess["auth_failures"] = count

        # Compute anomaly flags
        for sess in sessions:
            # Preserve flags already set during pairing (e.g. "no_disconnect")
            # instead of overwriting them with a fresh list.
            flags: list[str] = list(sess.get("anomaly_flags") or [])
            if sess["connect_eid"] == 8004:
                flags.append("FAILED_ATTEMPT")  # Medium fix: surface 8004 as anomaly
            if sess["security_grade"] == "OPEN":
                flags.append("OPEN")
            elif sess["security_grade"] == "WEP":
                flags.append("WEP")
            if sess["duration_secs"] >= 0 and sess["duration_secs"] < 60 and sess["disconnect_ts"]:
                flags.append("SHORT_SESSION")
            if sess["duration_secs"] >= 24 * 3600:
                # A very long computed session may be genuine (a desktop left
                # connected) OR a mis-pairing across a gap where BOTH the real
                # disconnect and a later connect went unlogged — event merging
                # cannot distinguish the two, so surface it for the analyst to
                # verify rather than trusting the span silently (issue #5).
                flags.append("LONG_SESSION")
            if sess["auth_failures"] > 0:
                flags.append("AUTH_FAILURES")
            if sess["connect_ts"]:
                try:
                    if int(sess["connect_ts"][11:13]) in {1, 2, 3, 4, 5}:
                        flags.append("UNUSUAL_HOURS")
                except Exception:
                    pass
            sess["anomaly_flags"] = flags

        # Deduplicate — Windows occasionally logs EID 8001 twice for the same
        # connection (adapter + profile manager), producing two identical pending
        # entries that both get paired with a disconnect → duplicate rows.
        # Key: (interface_guid, ssid, bssid, connect_ts, disconnect_ts).
        # bssid is included so two legitimate sessions to the same SSID on
        # different APs at the same timestamp are not collapsed.  Synthetic
        # __no_guid_N__ keys are intentionally unique and will never collapse.
        seen:    set[tuple] = set()
        unique:  list[dict] = []
        for s in sessions:
            # The host too: identical sessions of two hosts are two (8-09).
            key = (s["computer"], s["interface_guid"], s["ssid"], s["bssid"],
                   s["connect_ts"], s["disconnect_ts"])
            if key not in seen:
                seen.add(key)
                unique.append(s)
        sessions = unique

        # Sort: most recent connect first
        sessions.sort(key=lambda s: s["connect_ts"], reverse=True)
        return sessions

    # ── UI construction ───────────────────────────────────────────────────

    def _build_ui(self) -> None:
        self.setWindowTitle("WiFi History Browser")
        self.setMinimumSize(1200, 540)
        self.resize(1400, 640)
        self.setWindowFlags(
            Qt.WindowType.Window |
            Qt.WindowType.WindowMinMaxButtonsHint |
            Qt.WindowType.WindowCloseButtonHint
        )

        self.setPalette(EventTimeZoneDialog._make_light_palette())
        self.setStyleSheet(
            EventTimeZoneDialog._LIGHT_QSS + """
            QTableWidget {
                background: #faf7f2;
                color: #1e1a14;
                border: 1px solid #c4bba8;
                gridline-color: #e0d8cc;
                font-size: 8.5pt;
                alternate-background-color: #f3ede3;
            }
            QTableWidget::item:selected {
                background: #73571c;
                color: #fffdf8;
            }
            QHeaderView::section {
                background: #ede8df;
                color: #3a2a10;
                border: none;
                border-bottom: 1px solid #c4bba8;
                padding: 3px 6px;
                font-size: 8pt;
                font-weight: bold;
            }
            QLineEdit {
                background: #faf7f2;
                border: 1px solid #938464;
                border-radius: 3px;
                padding: 3px 6px;
                font-size: 9pt;
            }
        """)

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 10)
        root.setSpacing(8)

        # ── Summary label (filled by _apply_display_filters on first render) ──
        self._lbl_summary = QLabel()
        self._lbl_summary.setTextFormat(Qt.TextFormat.RichText)
        self._lbl_summary.setStyleSheet("padding:4px 0; font-size:9pt; background:transparent;")
        root.addWidget(self._lbl_summary)

        # ── Search bar + display toggles ──────────────────────────────────
        search_row = QHBoxLayout()
        search_row.addWidget(QLabel("Search:"))
        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText("Filter by SSID, BSSID, adapter, or vendor…")
        self._search_edit.textChanged.connect(self._apply_display_filters)
        search_row.addWidget(self._search_edit, stretch=1)

        self._chk_hide_failed = QCheckBox("Hide failed connections")
        self._chk_hide_failed.setToolTip("Remove EID 8004 (connection failed) rows")
        self._chk_hide_failed.toggled.connect(self._apply_display_filters)
        search_row.addWidget(self._chk_hide_failed)

        # Only show "Hide open networks" when open nets are present
        has_open = any(s["security_grade"] == "OPEN" for s in self._all_sessions)
        self._chk_hide_open = QCheckBox("Hide open networks")
        self._chk_hide_open.setToolTip("Remove unencrypted (OPEN) networks from the table")
        self._chk_hide_open.toggled.connect(self._apply_display_filters)
        self._chk_hide_open.setVisible(has_open)
        search_row.addWidget(self._chk_hide_open)

        root.addLayout(search_row)

        # ── Table ─────────────────────────────────────────────────────────
        self._tbl = QTableWidget(0, len(self._HEADERS))
        self._tbl.setHorizontalHeaderLabels(self._HEADERS)
        self._tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._tbl.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._tbl.setSortingEnabled(True)
        self._tbl.setAlternatingRowColors(True)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.verticalHeader().setDefaultSectionSize(22)

        hdr = self._tbl.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(False)
        # SSID, BSSID, Vendor, Adapter, Connected, Disconnected, Duration,
        # Security, Band/Channel, PHY, Disconnect Reason, Flags, Notes
        for i, w in enumerate([140, 145, 90, 160, 140, 140, 75, 75, 90, 90, 200, 120, 400]):
            self._tbl.setColumnWidth(i, w)

        self._tbl.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tbl.customContextMenuRequested.connect(self._on_context_menu)
        root.addWidget(self._tbl)

        # ── Buttons ───────────────────────────────────────────────────────
        btn_row = QHBoxLayout()

        btn_export = QPushButton("Export CSV")
        btn_export.setToolTip("Export currently-filtered sessions to a CSV file")
        btn_export.clicked.connect(self._on_export_csv)
        btn_row.addWidget(btn_export)

        btn_row.addStretch()

        btn_close = QPushButton("Close")
        btn_close.clicked.connect(self.close)
        btn_row.addWidget(btn_close)

        root.addLayout(btn_row)

    # ── Table population ──────────────────────────────────────────────────

    def _populate_table(self, sessions: list[dict]) -> None:
        self._tbl.setSortingEnabled(False)
        self._tbl.setRowCount(len(sessions))

        # Fractional-second display precision (0/3/6).  At 0 the connect/disconnect
        # cells fall back to the seconds-only stored value (byte-identical to the
        # historical display); at 3/6 they use the parallel full-precision fields.
        digits = get_ts_precision()

        col_failed   = qc("#fde8e0")   # pale red   — EID 8004 failed
        col_authfail = qc("#fff8dc")   # pale yellow — auth failures
        col_open     = qc("#fff3cd")   # amber      — open network
        col_active   = qc("#edf7ed")   # pale green — still connected

        for row, s in enumerate(sessions):
            if s["connect_eid"] == 8004:
                row_bg = col_failed
            elif s["security_grade"] == "OPEN":
                row_bg = col_open
            elif s["auth_failures"] > 0:
                row_bg = col_authfail
            elif s["duration"] == "Active":
                row_bg = col_active
            else:
                row_bg = None

            band_ch = (
                f"{s['frequency_band']} / Ch.{s['channel']}"
                if s["channel"] else s["frequency_band"]
            )

            _conn_disp, _disc_disp, _dur_disp = self._disp_times(s, digits)

            cells = [
                s["ssid"],
                s["bssid"],
                s["oui_vendor"],
                s["adapter"],
                _conn_disp,
                _disc_disp,
                _dur_disp,
                s["security_grade"],
                band_ch,
                s["phy_label"],
                s["disconnect_reason"],
                ", ".join(s["anomaly_flags"]),
                s.get("notes", ""),
            ]

            for col, text in enumerate(cells):
                item = _DurationItem(text) if col == 6 else QTableWidgetItem(text)
                item.setTextAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
                item.setData(Qt.ItemDataRole.UserRole, row)
                if row_bg is not None:
                    item.setBackground(row_bg)
                self._tbl.setItem(row, col, item)

        self._tbl.setSortingEnabled(True)
        self._shown_sessions = sessions

    @staticmethod
    def _disp_times(s: dict, digits: int) -> tuple:
        """(Connected, Disconnected, Duration) as the table shows them, which
        the CSV export writes too (Gemini audit 8-13).  Only a session still
        open reads "Active": a failed attempt or a session whose disconnect was
        not logged has no disconnect time either (8-08)."""
        conn = _WifiHistoryDialog._fmt_disp_ts(s.get("connect_ts_full") or s["connect_ts"], digits)
        if s["disconnect_ts"]:
            disc = _WifiHistoryDialog._fmt_disp_ts(s.get("disconnect_ts_full") or s["disconnect_ts"], digits)
        elif s["duration"] == "Active":
            disc = "Active"
        else:
            disc = "Not logged"
        dur = s["duration"]
        # Sub-second detail only when the analyst opted in AND the value is a
        # real computed span; not for a subtracted duration (connect-to-
        # disconnect would put the host's downtime back in).
        if (digits and s["duration_secs"] >= 0 and s.get("connect_ts_full") and s.get("disconnect_ts_full")
                and "downtime_subtracted" not in s["anomaly_flags"]):
            precise = _WifiHistoryDialog._fmt_dur_precise(s["connect_ts_full"], s["disconnect_ts_full"], digits)
            if precise is not None:
                dur = precise
        return conn, disc, dur

    # ── Filtering / summary ───────────────────────────────────────────────

    def _apply_display_filters(self, *_) -> None:
        t           = self._search_edit.text().strip().lower()
        hide_failed = self._chk_hide_failed.isChecked()
        hide_open   = self._chk_hide_open.isChecked()
        sessions    = self._all_sessions

        if hide_failed:
            sessions = [s for s in sessions if s["connect_eid"] == 8001]
        if hide_open:
            sessions = [s for s in sessions if s["security_grade"] != "OPEN"]
        if t:
            sessions = [
                s for s in sessions
                if t in s["ssid"].lower()
                or t in s["bssid"].lower()
                or t in s["adapter"].lower()
                or t in s["oui_vendor"].lower()
            ]
        self._populate_table(sessions)
        self._update_summary(sessions)

    @rebuild_on_theme
    def _update_summary(self, sessions: list[dict]) -> None:
        total  = len(sessions)
        ssids  = len({s["ssid"] for s in sessions})
        active = sum(1 for s in sessions if s["duration"] == "Active")
        open_n = sum(1 for s in sessions if s["security_grade"] == "OPEN")
        parts  = [
            f"<b>{total}</b> session(s)",
            f"<b>{ssids}</b> unique network(s)",
        ]
        if active:
            parts.append(f"<b>{active}</b> active (no disconnect recorded)")
        if open_n:
            parts.append(
                f"<span style='color:{tc('#a01800')};'>⚠ {open_n} open network(s) (no encryption)</span>"
            )
        self._lbl_summary.setText(" &nbsp;│&nbsp; ".join(parts))

    # ── Context menu ──────────────────────────────────────────────────────

    def _on_context_menu(self, pos) -> None:
        from PySide6.QtWidgets import QMenu
        from PySide6.QtGui     import QGuiApplication

        index = self._tbl.indexAt(pos)
        if not index.isValid():
            return
        self._tbl.selectRow(index.row())
        # After column sorting QTableWidget physically reorders items, so the
        # visual row index no longer matches insertion order.  UserRole stores
        # the original index into _shown_sessions at populate time — use that
        # instead of index.row() so we always read the correct session.
        cell = self._tbl.item(index.row(), 0)
        if cell is None:
            return
        orig_row = cell.data(Qt.ItemDataRole.UserRole)
        if orig_row is None or not (0 <= orig_row < len(self._shown_sessions)):
            return
        s = self._shown_sessions[orig_row]

        menu = QMenu(self)
        menu.setStyleSheet(
            "QMenu { background:#2b2b2b; color:#e8e8e8; border:1px solid #555; }"
            "QMenu::item:selected { background:#4a6fa5; color:white; }"
            "QMenu::separator { height:1px; background:#555; margin:4px 8px; }"
        )

        act_ssid = menu.addAction(f"\U0001f4cb  Copy SSID  ({s['ssid']})")
        act_ssid.triggered.connect(lambda: QGuiApplication.clipboard().setText(s["ssid"]))

        if s["bssid"]:
            act_bssid = menu.addAction(f"\U0001f4cb  Copy BSSID  ({s['bssid']})")
            act_bssid.triggered.connect(lambda: QGuiApplication.clipboard().setText(s["bssid"]))

        if s["adapter"]:
            act_adapt = menu.addAction(f"\U0001f4cb  Copy Adapter  ({s['adapter']})")
            act_adapt.triggered.connect(lambda: QGuiApplication.clipboard().setText(s["adapter"]))

        if s["auth_failures"] > 0:
            menu.addSeparator()
            act_af = menu.addAction(f"\u26a0  {s['auth_failures']} auth failure(s) in this session")
            act_af.setEnabled(False)

        menu.exec(self._tbl.viewport().mapToGlobal(pos))

    # ── Export ────────────────────────────────────────────────────────────

    def _on_export_csv(self) -> None:
        import csv
        path, _ = QFileDialog.getSaveFileName(
            self, "Export WiFi History", "wifi_history.csv",
            "CSV files (*.csv);;All files (*)"
        )
        if not path:
            return
        try:
            with _export_open(path, newline="", encoding="utf-8-sig") as f:
                writer = _safe_csv_writer(f)
                writer.writerow(self._HEADERS)
                # Low fix: rebuild row order from the table's current visual state
                # so an interactive column sort is reflected in the exported file.
                ordered: list[dict] = []
                for vis_row in range(self._tbl.rowCount()):
                    cell = self._tbl.item(vis_row, 0)
                    if cell is None:
                        continue
                    orig = cell.data(Qt.ItemDataRole.UserRole)
                    if orig is not None and 0 <= orig < len(self._shown_sessions):
                        ordered.append(self._shown_sessions[orig])
                if not ordered:
                    ordered = self._shown_sessions
                digits = get_ts_precision()
                for s in ordered:
                    band_ch = (
                        f"{s['frequency_band']} / Ch.{s['channel']}"
                        if s["channel"] else s["frequency_band"]
                    )
                    writer.writerow([
                        s["ssid"], s["bssid"], s["oui_vendor"], s["adapter"],
                        *self._disp_times(s, digits),
                        s["security_grade"], band_ch, s["phy_label"],
                        s["disconnect_reason"], ", ".join(s["anomaly_flags"]),
                        s.get("notes", ""),
                    ])
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not write CSV:\n{exc}")
            return
        QMessageBox.information(
            self, "Export Complete",
            f"Saved {len(ordered)} session(s) to:\n{path}"
        )


# ── WiFi JM background fetch worker ──────────────────────────────────────────

class _WifiJMFetchWorker(QThread):
    """Query Parquet shards for WLAN-AutoConfig events on a background thread.

    Prevents the UI from freezing on large shard sets — DuckDB parquet_scan()
    over many files can take several seconds on spinning-disk hardware.

    Emits ``finished(list)`` with the collected event dicts on success,
    or ``fetch_error(str)`` with a human-readable message on failure.
    (Signal is named ``fetch_error`` rather than ``error`` to avoid shadowing
    the built-in QThread.error() that exists on some Qt versions.)
    """

    finished    = Signal(object, bool)  # (list[dict], was_truncated)
    # NOT Signal(list): Qt marshals a list through QVariantList and
    # converts every int to a SIGNED 64-bit value. Windows event data
    # contains unsigned 64-bit sentinels -- BITS writes
    # bandwidthLimit/fileLength/bytesTotal as 18446744073709551615
    # (2**64-1, "unlimited") -- which does not fit. That raised an
    # OverflowError storm AND silently delivered -1 in its place:
    # corrupted evidence, not just noise. Signal(object) passes the
    # Python object by reference, untouched.

    fetch_error = Signal(str, str)    # (error_kind, detail_message)
    counted     = Signal(object)       # count_only: how many events a load would read  # object: a count can exceed a 32-bit int (Gemini audit 12-08)

    _WLAN_CHANNEL = "Microsoft-Windows-WLAN-AutoConfig/Operational"
    _RELEVANT_EIDS = (8001, 8002, 8003, 8004, 11001, 11006)

    def __init__(self, parquet_dir: str, parent=None, count_only: bool = False) -> None:
        super().__init__(parent)
        self._parquet_dir = parquet_dir
        self._count_only  = count_only

    def run(self) -> None:
        import json as _json
        import os  as _os
        import duckdb as _duckdb
        from evtx_tool.analysis.host_power import POWER_SQL as _POWER_SQL

        manifest_path = _os.path.join(self._parquet_dir, "parquet_manifest.json")
        # Structured manifest read — distinguish missing file from corrupt JSON
        # from generic I/O errors so the UI can show a targeted message.
        try:
            with open(manifest_path, "r", encoding="utf-8") as _f:
                _raw_manifest = _f.read()
        except FileNotFoundError:
            logger.error("WiFi JM [manifest_missing]: %s", manifest_path)
            self.fetch_error.emit(
                "manifest_missing",
                f"Parquet manifest not found:\n{manifest_path}\n\n"
                "The dataset may have been moved or the JM session was not fully built.",
            )
            return
        except OSError as exc:
            logger.error("WiFi JM [manifest_read_error]: %s — %s", manifest_path, exc)
            self.fetch_error.emit(
                "manifest_read_error",
                f"Cannot read Parquet manifest:\n{exc}",
            )
            return
        try:
            shards = _json.loads(_raw_manifest)
        except _json.JSONDecodeError as exc:
            logger.error("WiFi JM [manifest_parse_error]: %s — %s", manifest_path, exc)
            self.fetch_error.emit(
                "manifest_parse_error",
                f"Parquet manifest is not valid JSON:\n{exc}",
            )
            return

        if not shards:
            self.finished.emit([], False)
            return

        eids_csv   = ", ".join(str(e) for e in self._RELEVANT_EIDS)
        shard_list = (
            _sql_path_list(shards)
        )
        try:
            con = _duckdb.connect()
            try:
                _sql = (
                    # computer + source_file: sessions are paired per host
                    # (Normal mode has both).  Without them every host fell in
                    # one ("", interface) bucket, and two hosts sharing an
                    # interface GUID had their connects and disconnects paired
                    # across hosts (Codex audit-5 E5-15).
                    # Boots too: a session spanning a restart of its host
                    # has no measurable length (Codex audit-5b A5B-WIFI).
                    f"SELECT event_id, timestamp_utc, event_data_json, computer, source_file, "
                    f"       channel, provider, record_id, event_record_id "
                    f"FROM parquet_scan({shard_list}) "
                    f"WHERE (channel = ? AND event_id IN ({eids_csv})) "
                    # Shutdowns and startups: see evtx_tool.analysis.host_power.
                    f"   OR {_POWER_SQL} "
                    f"ORDER BY timestamp_utc"
                )
                # Every matching event (it stopped at 200,000).
                if self._count_only:
                    n = con.execute(f"SELECT count(*) FROM ({_sql})", [self._WLAN_CHANNEL]).fetchone()[0]
                    self.counted.emit(int(n))
                    return
                rows = con.execute(_sql, [self._WLAN_CHANNEL]).fetchall()
            finally:
                con.close()   # Low/Medium fix: guaranteed even on query exception
        except Exception as exc:
            logger.error("WiFi JM [duckdb_query_error]: %s", exc)
            self.fetch_error.emit("duckdb_query_error", str(exc))
            return

        truncated = False                  # no limit any more

        events: list[dict] = []
        for ev_id, ts_utc, ed_json, computer, source_file, channel, provider, rec_id, xml_rid in rows:
            try:
                ed = _json.loads(ed_json) if ed_json else {}
            except Exception:
                ed = {}
            events.append({
                "event_id":   ev_id,
                "timestamp":  str(ts_utc or ""),
                "event_data": ed,
                "channel":    channel or "",
                "provider":   provider or "",
                "computer":   computer or "",
                "source_file": source_file or "",
                # so copies of a log collapse as in Normal mode (8-09)
                "record_id":  rec_id,
                "event_record_id": xml_rid,
            })
        self.finished.emit(events, truncated)


# ── Numeric-sort helper ───────────────────────────────────────────────────────

class _NumericSortItem(QTableWidgetItem):
    """QTableWidgetItem whose sort order is determined by its numeric UserRole.

    Set ``item.setData(Qt.ItemDataRole.UserRole, float_value)`` where the value
    is the natural sort key.  ``None`` / non-numeric UserRole falls back to the
    default string comparison so mixed columns are safe.

    Callers should pass ``float("inf")`` for unknown/sentinel values so that
    "?" or similar display strings sort *last* in ascending order rather than
    first (as a raw ``-1.0`` would do).
    """

    def __lt__(self, other: "QTableWidgetItem") -> bool:
        sv = self.data(Qt.ItemDataRole.UserRole)
        ov = other.data(Qt.ItemDataRole.UserRole)
        try:
            return float(sv) < float(ov)   # type: ignore[arg-type]
        except (TypeError, ValueError):
            return super().__lt__(other)


# ── Remote Assistance Session Browser dialog ──────────────────────────────────

class _RemoteAssistanceDialog(QDialog):
    """
    Non-modal dialog listing Remote Assistance / Remote Help / RDP / Quick Assist
    sessions parsed from multiple Windows event channels.

    Channels covered:
      • Microsoft-Windows-RemoteAssistance/Operational  (Classic RA — EIDs 1/2/3)
      • Microsoft-Windows-RemoteHelp/Operational        (Remote Help)
      • Microsoft-Windows-TerminalServices-*            (RDP — EIDs 21/23/24/25/1149/261)
      • Security                                        (4624/4634 LogonType=10, 4778/4779)
      • Security EID 4688                               (Quick Assist process launch)

    *on_filter_fn* is called with ``(related_keys: frozenset, session_info: dict)``
    when the user chooses "Filter to Session" from the context menu.
    """

    _HEADERS = [
        "Type", "Computer", "Start", "End", "Duration",
        "User", "Remote Host", "Remote IP", "Control", "Status", "Events", "Flags",
        # Provenance: exactly which event proved the start/end, and which log
        # file(s) the session was reconstructed from.  A duration is only as
        # trustworthy as the two events it was measured between, so the analyst
        # must be able to see them without opening the event list.
        "Evidence", "Source Log", "Row", "Continuity", "Notes",
    ]

    # Hover text for the Flags column.  Several of these exist purely to warn
    # that a duration could not be proven; an unexplained token is a warning
    # the analyst cannot act on.
    _FLAG_HELP: dict[str, str] = {
        "CONTROL_GRANTED": "The remote party was granted control of this desktop.",
        "REMOTE_ACCT": "Account used to authenticate on the REMOTE host "
                       "(Security 4648 target), distinct from the local user.",
        "OUT_OF_ORDER": "The end event is timestamped BEFORE the start event — "
                        "check for a clock change or timezone skew.",
        "NO_DISCONNECT_LOGGED": "A new outbound connection opened while this one "
                                "was still open, so no later disconnect can be "
                                "attributed to it. Duration unknown.",
        "AMBIGUOUS_PAIRING": "This connection began before the previous one closed, "
                             "so a disconnect could belong to either. Duration "
                             "withheld rather than guessed.",
        "DISCONNECT_ONLY": "A disconnect with no matching connect in the log "
                           "(collection started mid-session, or the log rolled over).",
        "LOCAL_CONSOLE": "Terminal Services logged this session with source "
                         "Address 'LOCAL' — a console logon at the machine "
                         "itself, NOT a remote connection. Do not count it as "
                         "RDP access from elsewhere.",
        "END_INFERRED": "Ended by a multi-transport teardown (1105) that no "
                        "session disconnect (1026) ever confirmed — the session "
                        "may have continued past the End shown.",
        "UNDATED_EVENTS": "Some events in this session have a timestamp that "
                          "could not be parsed; they are included but cannot "
                          "bound the Start/End.",
        "LONG_SPAN_VERIFY": "Connect and disconnect are more than 24h apart. The "
                            "pairing is what the log shows, but corroborate against "
                            "reboot/sleep events before relying on the duration.",
        "SINGLE_EVENT": "Reconstructed from one event only — no elapsed time can "
                        "be derived from a single point in time.",
        "UNFILTERABLE_EVENTS": "Some events lack a record ID and cannot be included "
                               "when filtering the main view to this session.",
        "BOOT_BOUNDARY": "A loaded system-start event prevents pairing across the reboot.",
        "NO_END_BEFORE_NEW_START": "The ID was used by a new start before this interval logged an end.",
        "IDENTITY_CONFLICT": "The same ID carries conflicting users. The events were kept in separate rows.",
        "MISSING_ID_HOST_OR_TIME": "A missing identifier, computer or timestamp prevents a proved interval.",
        "DISCONNECT_DIAGNOSTIC": "LSM 39/40 reports a disconnect, not a logoff; Source in 39 is a session number.",
        "USER_NOT_CORROBORATED": "The ID matches, but one boundary has no user to corroborate the pairing.",
    }

    _TYPE_COLORS: dict[str, str] = {
        "Classic RA":  "#1e4d8c",
        "Remote Help": "#2e6820",
        "RDP Session": "#73571c",     # inbound / destination-side (this host was accessed)
        "RDP (Outbound)": "#0f6e6e",  # source-side (this host connected OUT to elsewhere)
        "Quick Assist":"#6b1e6b",
    }

    _BASE_QSS = """
        QDialog { background: #f5f0e8; }
        QLabel  { color: #1e1a14; font-size: 9pt; }
        QLineEdit {
            background: #faf7f2; color: #1e1a14;
            border: 1px solid #938464; border-radius: 3px;
            padding: 2px 6px; font-size: 9pt;
        }
        QLineEdit:focus { border-color: #73571c; }
        QComboBox {
            background: #faf7f2; color: #1e1a14;
            border: 1px solid #938464; border-radius: 3px;
            padding: 2px 6px; font-size: 9pt; min-width: 110px;
        }
        QComboBox QAbstractItemView {
            background: #faf7f2; color: #1e1a14;
            selection-background-color: #73571c;
        }
        QPushButton {
            background: #e4ddd3; color: #1e1a14;
            border: 1px solid #c4bba8; border-radius: 3px;
            padding: 3px 12px; font-size: 9pt;
        }
        QPushButton:hover    { background: #d6cdbf; }
        QPushButton:pressed  { background: #c4bba8; }
        QPushButton#okBtn {
            background: #73571c; color: #fffdf8;
            border: 1px solid #5a3e1e;
        }
        QPushButton#okBtn:hover   { background: #8a6c2e; }
        QPushButton#okBtn:pressed { background: #5a3e1e; }
        QTableWidget {
            background: #faf7f2; color: #1e1a14;
            border: 1px solid #c4bba8; gridline-color: #e0d8c4;
            font-size: 9pt; outline: none;
        }
        QTableWidget::item { padding: 1px 4px; }
        QTableWidget::item:selected {
            background: #73571c; color: #fffdf8;
        }
        QHeaderView::section {
            background: #e4ddd3; color: #1e1a14;
            border: none;
            border-bottom: 1px solid #c4bba8;
            padding: 3px 6px; font-size: 9pt; font-weight: bold;
        }
        QScrollBar:vertical { background: #f5f0e8; width: 8px; margin: 0; }
        QScrollBar::handle:vertical {
            background: #c4bba8; border-radius: 3px; min-height: 28px;
        }
        QScrollBar::handle:vertical:hover { background: #67594d; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
        QScrollBar:horizontal { background: #f5f0e8; height: 8px; margin: 0; }
        QScrollBar::handle:horizontal {
            background: #c4bba8; border-radius: 3px; min-width: 28px;
        }
        QScrollBar::handle:horizontal:hover { background: #67594d; }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
    """

    def __init__(
        self,
        events: list[dict],
        on_filter_fn=None,
        truncated: bool = False,
        parent=None,
    ):
        super().__init__(parent)
        self._on_filter_fn = on_filter_fn
        self._truncated    = truncated
        self._all_sessions:   list[dict] = self._build_sessions(events)
        self._shown_sessions: list[dict] = list(self._all_sessions)
        # L6: pre-compute type totals once so _update_summary() never O(n)-scans
        # all_sessions on every filter interaction.
        self._by_type_totals: dict[str, int] = {}
        for _s in self._all_sessions:
            self._by_type_totals[_s["type"]] = (
                self._by_type_totals.get(_s["type"], 0) + 1
            )
        self._build_ui()
        self._apply_display_filters()

    # ── Session building ───────────────────────────────────────────────────

    @staticmethod
    def _build_sessions(events: list[dict]) -> list[dict]:
        """Parse raw events into Remote Assistance session dicts."""
        from datetime import datetime as _dt
        # Shutdowns and startups per host, before anything filters the input.
        from evtx_tool.analysis.host_power import HostPower, fmt_secs as _pfmt
        _power = HostPower(events)

        _RA_CHAN    = "remoteassistance"
        _RH_CHAN    = "remotehelp"
        _TS_CHAN    = "terminalservices"
        _SEC_CHAN   = "security"
        _CORR_SECS  = 120.0
        # Explicit-key matching windows.
        _KEY_CORR_SECS      = 14400.0   # 4h: default explicit-key proximity
        # For still-open buckets we keep a much wider window than closed buckets
        # so long-lived sessions with sparse telemetry do not split prematurely.
        _OPEN_KEY_CORR_SECS = 604800.0  # 7 days
        # Provider metadata documents 16 as session begun, 18/19 as remote/local
        # disconnect, and 21 as shared control. IDs 1/2 are tracing and 3 is an
        # application error: retain them as observations, never boundaries.
        _RA_START_EIDS = frozenset({16})
        _RA_END_EIDS = frozenset({18, 19})
        _RA_CONTROL_EIDS = frozenset({21})
        # SOURCE-SIDE / OUTBOUND RDP (SANS 508.2 "RDP Logs - Source System").
        # TerminalServices-RDPClient/Operational is recorded on the system that
        # INITIATED the connection and details everywhere it moved OUT to.
        _RDPCLIENT_EIDS = frozenset({
            1024,  # ClientActiveX trying to connect — Value = destination host name
            1025,  # connection established
            1026,  # disconnect — Value = disconnect reason code
            1029,  # Base64(SHA256(username)) used for the connection
            1102,  # multi-transport connection — Value = destination IP
            1103,  # multi-transport established
            1105,  # multi-transport disconnected
        })

        from evtx_tool.core.time_window import parse_event_ts as _pets

        def _parse_ts(ts: str):
            # Naive UTC.  Offsets are converted, and "+00:00" with no fraction
            # parses (Gemini audit 8-12: "?" durations, +05:30 read as UTC).
            d = _pets(ts)
            if d is not None:
                return d.replace(tzinfo=None)
            ts = str(ts or "").strip().rstrip("Z")
            for fmt in (
                "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S",
            ):
                try:
                    return _dt.strptime(ts[:26], fmt)
                except Exception:
                    pass
            return None

        def _fmt_ts(d) -> str:
            return d.strftime("%Y-%m-%d %H:%M:%S") if d else ""

        def _ev_dt_of(e):
            """Parsed timestamp of a proof event, or None."""
            if not e:
                return None
            return _parse_ts(str(e.get("timestamp") or ""))

        def _fmt_ts_full(d) -> str:
            # Microsecond form, fed to _fmt_ts_precision() at display time so
            # this browser honours the Seconds/Milliseconds/Microseconds
            # setting like the Logon and WiFi browsers already do.
            return d.strftime("%Y-%m-%d %H:%M:%S.%f") if d else ""

        def _extract_ed(event: dict) -> dict:
            ed_raw = event.get("event_data") or {}
            if not isinstance(ed_raw, dict):
                return {}
            result: dict = {}
            # M2 fix: Shape A gate must fire only when there is at least one
            # *real* field key — not "Data", not "#text", and not an XML-attribute
            # / metadata prefix ("@..." or "#...").
            # Old guard: `any(k not in ("Data","#text") for k in ed_raw)` was
            # triggered by "@Version" (a metadata key), causing the function to
            # take the Shape A branch, skip all keys (stripped by the "@"/"#"
            # filter), return {}, and lose all Data entries.
            # New guard: only enters Shape A when a genuine payload key exists.
            if any(
                k not in ("Data", "#text")
                and not k.startswith("#")
                and not k.startswith("@")
                for k in ed_raw
            ):
                # L1: skip "Data" key itself; its contents are handled by
                # Shape B/C below.  Including it here would inject the raw
                # list/dict repr as a string field value.
                #
                # Shape A' — <UserData><EventXML>: TerminalServices-
                # LocalSessionManager (EID 21/23/24/25, the canonical INBOUND
                # RDP artifact) and RemoteAssistance put their payload in
                # UserData, which parses to a NESTED dict
                # {"EventXML": {"User": ..., "Address": ...}}.  Stringifying
                # that wrapper left User and Address unreachable, so every
                # inbound RDP session displayed a blank User and Remote IP.
                # Descend into nested wrappers instead; outer keys win, so no
                # existing flat field can be overwritten by a nested one.
                def _flatten_into(dst: dict, src: dict, depth: int = 0) -> None:
                    for _k, _v in src.items():
                        if (_k.startswith("#") or _k.startswith("@")
                                or _k == "Data"):
                            continue
                        if isinstance(_v, dict):
                            if depth < 3:      # guard against pathological XML
                                _flatten_into(dst, _v, depth + 1)
                        elif not isinstance(_v, list):
                            dst.setdefault(_k, str(_v or ""))

                _flatten_into(result, ed_raw)
                return result
            data = ed_raw.get("Data")
            if data is None:
                for line in str(ed_raw.get("#text", "")).splitlines():
                    if "=" in line:
                        k, _, v = line.partition("=")
                        result[k.strip()] = v.strip()
                return result
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        name = item.get("@Name", "")
                        val  = item.get("#text", "")
                        if name:
                            result[str(name)] = str(val or "")
                return result
            if isinstance(data, dict):
                name = data.get("@Name", "")
                val  = data.get("#text", "")
                if name:
                    result[str(name)] = str(val or "")
            return result

        def _classify(ev: dict, ed: dict) -> tuple | None:
            """Return (type_label, explicit_grouping_key) or None to skip."""
            try:
                eid = int(ev.get("event_id") or 0)
            except (TypeError, ValueError):
                eid = 0
            chan = str(ev.get("channel") or "").lower()
            if _RA_CHAN in chan:
                # Keep every provider record. Unrecognised/diagnostic events
                # are evidence, but do not prove session boundaries.
                # Use (LocalFQDNName | UserName) as explicit key when available
                # so distinct concurrent Classic RA sessions on the same host get
                # separate buckets rather than collapsing into one time cluster.
                fqdn = ed.get("LocalFQDNName", "").strip().lower()
                user = ed.get("UserName",      "").strip().lower()
                key  = f"{fqdn}|{user}" if (fqdn or user) else ""
                return "Classic RA", key
            if _RH_CHAN in chan:
                # SessionId / ConnectionId disambiguates concurrent Remote Help
                # sessions.  Require an explicit session key to avoid turning
                # generic channel noise into synthetic sessions.
                sid = (
                    ed.get("SessionId")
                    or ed.get("SessionID")
                    or ed.get("ConnectionId")
                    or ed.get("ConnectionID")
                    or ""
                ).strip()
                if not sid:
                    return None
                return "Remote Help", sid
            # OUTBOUND / source-side RDP must be matched BEFORE the generic
            # TerminalServices branch: the RDPClient channel name also contains
            # "terminalservices", so it would otherwise be mislabeled a
            # destination-side "RDP Session".
            if "rdpclient" in chan:
                if eid not in _RDPCLIENT_EIDS:
                    return None
                # RDPClient events carry no stable per-connection id, so bucket
                # by (computer, time-proximity); "" => time-based grouping.
                return "RDP (Outbound)", ""
            # NOTE: RemoteDesktopServices-RdpCoreTS is the *destination*-side
            # (server) stack — its EID 131 records an INBOUND connection attempt
            # (the IP is the connecting client), so it is deliberately NOT treated
            # as outbound; doing so would invert the direction on any host that
            # merely received RDP.  The client-side log is TerminalServices-RDPClient
            # (handled above).  RdpCoreTS could enrich the inbound "RDP Session"
            # type in future, but needs sample data to verify its field names.
            if _TS_CHAN in chan:
                return None  # inbound events were handled before bucketing
            if _SEC_CHAN in chan:
                from evtx_tool.analysis.event_scope import security_event as _sec_ev
                if not _sec_ev(ev):
                    return None          # not Windows' own auditing (8-06)
                if eid == 4648:
                    # "A logon was attempted using explicit credentials" — the
                    # SOURCE side of an outbound RDP (logged when NLA is enabled
                    # on the destination).  Subject = user who ran the RDP client.
                    # 4648 also fires for net use / runas /netonly / scheduled
                    # tasks, which likewise carry a TargetServerName — so the RDP
                    # discriminator is the Terminal Services SPN in TargetInfo
                    # ("TERMSRV/<host>", per SANS 508.2).  Without it we skip.
                    _tinfo = str(ed.get("TargetInfo") or "").strip().lower()
                    if "termsrv" not in _tinfo:
                        return None
                    # Time-bucket (key="") so the 4648 unifies with the RDPClient
                    # events of the same outbound connection — those carry no
                    # matching logon id, so a SubjectLogonId key would split them.
                    return "RDP (Outbound)", ""
                if eid == 4688:
                    # Broaden: check NewProcessName AND CommandLine AND Application
                    # so renamed paths and alternate field names are also caught.
                    _proc_fields = (
                        str(ed.get("NewProcessName", "")).lower(),
                        str(ed.get("CommandLine",    "")).lower(),
                        str(ed.get("Application",    "")).lower(),
                    )
                    if any("quickassist" in _f for _f in _proc_fields):
                        # Use a composite key to reduce PID-reuse collisions.
                        _qa_pid = str(ed.get("NewProcessId") or "").strip()
                        _qa_img = str(
                            ed.get("NewProcessName") or ed.get("Application") or ""
                        ).strip().lower()
                        _qa_ts  = str(ev.get("timestamp") or "").strip()[:19]
                        _qa_key = "|".join([x for x in (_qa_pid, _qa_img, _qa_ts) if x])
                        return "Quick Assist", _qa_key
                return None
            return None

        # Inbound intervals have explicit boundaries, not proximity buckets.
        # Keep the full input here so loaded reboot evidence is a barrier.
        from evtx_tool.analysis.inbound_rdp import build_inbound_sessions, is_inbound_event
        inbound_sessions = build_inbound_sessions(events, _extract_ed)
        events = [e for e in events if not is_inbound_event(e, _extract_ed)]

        import os as _os_mod   # local alias: this scope rebinds other names

        def _ident(e: dict):
            """Content identity of one physical record, or None if unknowable.

            Deliberately EXCLUDES source_file.  Keying on the filename missed
            the common real case: a collection folder holding "X.evtx",
            "X - Copy.evtx", "X - Copy (2).evtx".  Those are the same records
            under different names, and on the sample corpus they turned 7
            outbound sessions into 70 rows, every duration "Unavailable".

            EventRecordID is unique within a log, so a match on all of
            host + channel + event id + exact timestamp + record id is the
            same record seen twice.  Two genuinely distinct events cannot
            collide: within one file the record id differs, and across hosts
            the computer differs.
            """
            # Windows' XML EventRecordID (kept by a saved excerpt of the log);
            # the header number only when the XML has none.
            _x = e.get("event_record_id")
            rid = str(_x if _x is not None else (e.get("record_id") or "")).strip()
            if not rid:
                return None          # unidentifiable → never deduplicated
            return (
                str(e.get("computer") or "").strip().lower(),
                str(e.get("channel") or "").strip().lower(),
                str(e.get("event_id") or "").strip(),
                str(e.get("timestamp") or "").strip(),
                rid,
            )

        def _dedup_records(evts: list[dict]) -> tuple[list[dict], dict]:
            """Collapse repeats of the same physical record.

            A repeat is the same evidence ingested twice (file picked twice,
            folder holding copies, overlapping exports) — not a second event.
            Nothing is hidden: the dropped copies' file names are returned so
            the Source Log column can still name every file the record was
            found in, and only double-counting is removed.

            This matters most for outbound RDP, where every 1024 anchors a new
            session: an un-deduplicated repeat both invented a phantom session
            AND marked the real one AMBIGUOUS_PAIRING, discarding a duration
            the log genuinely proves.
            """
            # A repeat also has the same content (core/record_identity): two
            # cloned hosts' records sharing an identity are both kept
            # (Gemini audit 8-09).  srcs: id(kept record) -> {basenames}.
            from evtx_tool.core.record_identity import same_content as _same
            srcs: dict = {}
            kept: dict = {}          # identity -> [kept records]
            out:  list[dict] = []
            for e in evts:
                key  = _ident(e)
                base = _os_mod.path.basename(
                    str(e.get("source_file") or "").strip()
                )
                if key is None:
                    out.append(e)
                    continue
                variants = kept.setdefault(key, [])
                first = next((k for k in variants if _same(k, e)), None)
                if first is not None:
                    if base:
                        srcs[id(first)].add(base)   # same record, another file
                    continue
                variants.append(e)
                srcs[id(e)] = {base} if base else set()
                out.append(e)
            return out, srcs

        def _group_key(e: dict) -> str:
            # MUST derive the key exactly as the event loop below does.  If the
            # two disagree (e.g. a Computer value with stray whitespace, which
            # the loop strips and this did not), a host's events land in one
            # bucket but arrive out of chronological order — and the outbound
            # state machine, which pairs connects to disconnects by log order,
            # then pairs the wrong ones.
            return (str(e.get("computer") or "").strip().lower()
                    or str(e.get("source_file") or "").strip().lower())

        # Sort on the PARSED timestamp, not the raw string: string ordering
        # breaks across the two timestamp shapes the two engines emit
        # ("...T09:00:00Z" vs "... 09:00:00.123456") and puts a sub-second
        # timestamp before the whole-second one in the same second ('.' < 'Z').
        # Unparseable timestamps sort last so they cannot corrupt the ordering
        # of the events that do have a readable time.
        _TS_LAST = _dt.max
        # Drop, BEFORE the dedup, timestamp parse and sort, every event that
        # _classify is certain to reject on channel + event ID alone (the loop
        # skips those at once).  In Normal mode this receives every loaded
        # event: 74k of them cost 5 s here, most of it with the GUI thread
        # blocked, for 60 sessions.  Juggernaut already narrows in SQL.
        # MUST mirror the channel/EID gates of _classify, in its order.
        _SEC_EIDS = frozenset({4624, 4634, 4648, 4688, 4778, 4779})

        def _may_classify(e: dict) -> bool:
            chan = str(e.get("channel") or "").lower()
            try:
                eid = int(e.get("event_id") or 0)
            except (TypeError, ValueError):
                eid = 0
            if _RA_CHAN in chan:
                return True
            if _RH_CHAN in chan:
                return True
            if "rdpclient" in chan:
                return eid in _RDPCLIENT_EIDS
            if _TS_CHAN in chan:
                return False  # inbound reconstruction has its own boundaries
            if _SEC_CHAN in chan:
                return eid in _SEC_EIDS
            return False

        events = [e for e in events if _may_classify(e)]
        _events_unique, _dup_sources = _dedup_records(events)
        events_sorted: list[dict] = sorted(
            _events_unique,
            key=lambda e: (
                _group_key(e),
                _parse_ts(str(e.get("timestamp") or "")) or _TS_LAST,
                str(e.get("timestamp") or ""),
            ),
        )

        # Explicit-key buckets are stored as lists so the same key value reused
        # later can create a new bucket instead of collapsing into an old one.
        # Still-open buckets are allowed a larger match window to avoid splitting
        # long-running sessions that emit sparse events.
        open_by_key:  dict = {}   # (computer, type, explicit_key) → list[(last_dt, bucket)]
        open_by_time: dict = {}   # (computer, type) → list[(last_dt, bucket)]
        all_buckets:  list = []
        syn_ctr = [0]
        # L3: define once outside the event loop (frozenset is constant).
        _USER_BLOCK = frozenset({
            "-", "system", "local service", "network service",
            "anonymous logon", "window manager", "dcom launch",
            "font driver host", "umfd-0", "umfd-1",
        })

        def _norm_user_for_match(raw: str) -> str:
            user = str(raw or "").strip()
            if not user:
                return ""
            local = user.rpartition("\\")[2].lower() if "\\" in user else user.lower()
            if local in _USER_BLOCK or local.endswith("$"):
                return ""
            return local

        def _norm_remote_for_match(raw: str) -> str:
            r = str(raw or "").strip().lower()
            if r in ("", "-", "::1", "127.0.0.1"):
                return ""
            return r

        def _next_syn() -> str:
            syn_ctr[0] += 1
            return f"__syn_{syn_ctr[0]:04d}__"

        def _new_bucket(
            type_label: str, computer_key: str, key: str,
            computer_display: str = "",
        ) -> dict:
            # Classic RA starts at "No" — EID 2 is the only explicit grant.
            # All other types start at "Unknown" — no explicit grant event exists
            # in Windows logs for RDP/Quick Assist/Remote Help.
            ctrl_default = "No" if type_label == "Classic RA" else "Unknown"
            b: dict = {
                "_type": type_label, "_computer": computer_key,
                # Preserve original casing for UI/export; grouping/lookup uses
                # the lowercase _computer key, not _computer_display.
                "_computer_display": computer_display or computer_key,
                "_key": key,
                "_events": [], "_start_dt": None, "_end_dt": None,
                "_has_start": False, "_has_end": False,
                "_control": ctrl_default, "_user": "", "_remote_host": "",
                "_remote_ip": "", "_remote_acct": "",
                "_user_norm": "", "_remote_norm": "",
                # Provenance: the actual event that proved the start (first one
                # seen) and the end (last one seen), for the Evidence column.
                "_start_ev": None, "_end_ev": None,
            }
            all_buckets.append(b)
            return b

        # ── Outbound (source-side) RDP session state machine ─────────────────
        # TerminalServices-RDPClient logs a strictly sequential state machine per
        # outbound connection:
        #     1024 (connecting to <dest>) → 1029/1025/1102/1103 → 1105 → 1026
        # There is NO per-connection id in these events (verified against a real
        # log: no Correlation ActivityID reuse, no session field), so the ONLY
        # honest way to pair a disconnect with its connect is by the log's own
        # sequencing.  Plain time-proximity bucketing is wrong here in both
        # directions: a multi-hour session splits into two rows (the 1026 lands
        # far outside the window), while two back-to-back sessions merge into one
        # (a fresh 1024 seconds after the previous 1026 falls inside it).
        #
        # Rules:
        #   * EID 1024 ALWAYS opens a new session — it is the per-connection
        #     anchor, so two 1024s can never share a row.
        #   * A disconnect attaches to the session that is currently open, which
        #     is what makes a real duration measurable.
        #   * If a 1024 arrives while a previous session is still open, we cannot
        #     tell which of the two a later disconnect belongs to.  Both are
        #     flagged and neither reports a duration — that is precisely the
        #     "1024 from one session paired with 1026 from another" false
        #     positive, which would otherwise invent an hours-long session.
        _OB_TYPE           = "RDP (Outbound)"
        # 1025 means that the client connected.  1024 is only an attempt;
        # 1102/1103/1105 are multi-transport telemetry, not session boundaries.
        _OB_CONNECT_ANCHOR = frozenset({1025})
        # 1026 ("disconnect", with a reason code) is the authoritative end of
        # the client connection.  1105 says only that a multi-transport
        # side-channel went away, so it remains observed evidence and cannot
        # close a session row or contribute to a duration.
        _OB_END_DEFINITIVE = frozenset({1026})
        _OB_END_TENTATIVE  = frozenset()
        _OB_END_EIDS       = _OB_END_DEFINITIVE | _OB_END_TENTATIVE
        # Grace window for adopting a Security 4648 or attempt into the 1025 that follows it
        # (see the connect branch).  Deliberately NOT used to pair disconnects —
        # that is decided by log semantics above, not by an arbitrary window.
        _OB_TRAIL_SECS     = 120.0
        # Above this, a proven connect→disconnect span is still shown but gets
        # LONG_SPAN_VERIFY (see the Duration block) — a prompt to corroborate
        # against reboots/sleep, not a claim that the pairing is wrong.
        _OB_LONG_SPAN_SECS = 24 * 3600.0
        ob_state: dict = {}   # computer → {"cur": bucket|None, "ended": bool}

        def _outbound_bucket(computer_key: str, computer_disp: str,
                             eid: int, dt) -> dict:
            st  = ob_state.setdefault(computer_key, {"cur": None, "ended": False})
            cur = st["cur"]

            def _open(ambiguous: bool = False) -> dict:
                b = _new_bucket(_OB_TYPE, computer_key, _next_syn(), computer_disp)
                if ambiguous:
                    b["_ob_ambiguous"] = True
                st["cur"], st["ended"] = b, False
                return b

            if eid in _OB_END_EIDS:
                if cur is not None:
                    if not st["ended"]:
                        st["ended"] = True          # this teardown closes it
                        if eid not in _OB_END_DEFINITIVE:
                            # Only the transport went away; the session may yet
                            # prove it continued by logging its own 1026.
                            cur["_ob_end_tentative"] = True
                        return cur
                    if (eid in _OB_END_DEFINITIVE
                            and cur.get("_ob_end_tentative")):
                        # The real session teardown, after a transport-level
                        # 1105 had provisionally closed it.  No 1024 intervened,
                        # so this can only belong to that same connection —
                        # regardless of how long the TCP session ran on.
                        cur.pop("_ob_end_tentative", None)
                        return cur
                # Nothing open to close: a disconnect whose connect is not in the
                # log (log rollover, or collection started mid-session).
                b = _new_bucket(_OB_TYPE, computer_key, _next_syn(), computer_disp)
                b["_ob_orphan_end"] = True
                if eid not in _OB_END_DEFINITIVE:
                    # Same rule as above: a 1105 only provisionally ends things,
                    # so the 1026 of this same teardown joins this row rather
                    # than becoming a second orphan for one disconnect.
                    b["_ob_end_tentative"] = True
                st["cur"], st["ended"] = b, True
                return b

            # Connect-side event (1024 / 1025 / 1029 / 1102 / 1103 / 4648).
            if eid in _OB_CONNECT_ANCHOR:
                if cur is not None and not st["ended"]:
                    # A Security 4648 or RDP attempt can precede 1025 and opens
                    # an observation row. If it has no connected anchor yet,
                    # adopt it rather than splitting one connection into two rows.
                    _last = cur["_end_dt"]
                    if (not cur.get("_ob_anchored") and dt is not None
                            and _last is not None
                            and 0 <= (dt - _last).total_seconds() <= _OB_TRAIL_SECS):
                        cur["_ob_anchored"] = True
                        return cur
                    # Otherwise a second connection opened while the first was
                    # still running: neither can claim a later disconnect.
                    cur["_ob_superseded"] = True
                    b = _open(ambiguous=True)
                    b["_ob_anchored"] = True
                    return b
                b = _open()
                b["_ob_anchored"] = True
                return b
            if cur is None or st["ended"]:
                # A connect-side event with no anchor ahead of it (e.g. a lone
                # 4648, or the log starting mid-burst) begins its own session.
                return _open()
            return cur

        for ev in events_sorted:
            ed  = _extract_ed(ev)
            cls = _classify(ev, ed)
            if cls is None:
                continue
            type_label, explicit_key = cls
            try:
                eid = int(ev.get("event_id") or 0)
            except (TypeError, ValueError):
                eid = 0
            # L2 + H fix: separate display value (basename) from grouping key.
            # Display: basename for readability ("Security.evtx").
            # Grouping key: FULL source_file path (lowercased) so two files
            # that share the same filename but live in different directories
            # (e.g. Security.evtx from two different host captures) are never
            # merged into the same bucket.
            _comp_val = str(ev.get("computer") or "").strip()
            _src_val  = str(ev.get("source_file") or "").strip()
            if _comp_val:
                computer_raw = _comp_val
                computer     = _comp_val.lower()
            elif _src_val:
                import os as _os_inner
                computer_raw = _os_inner.path.basename(_src_val) or "(unknown)"
                computer     = _src_val.lower()   # full path → unique per capture
            else:
                computer_raw = "(unknown)"
                computer     = "(unknown)"
            dt           = _parse_ts(str(ev.get("timestamp") or ""))
            _ev_user_norm = _norm_user_for_match(
                ed.get("User")
                or ed.get("TargetUserName")
                or ed.get("SubjectUserName")
                or str(ev.get("user_id") or "")
            )
            _ev_remote_norm = _norm_remote_for_match(
                ed.get("IpAddress") or ed.get("Source") or ""
            )

            # A Classic RA start (EID 16) begins a new session: it never joins
            # one that already ended, or two completed sessions merged into
            # one row spanning the gap between them (Gemini audit 8-01).
            _fresh_start = type_label == "Classic RA" and eid in _RA_START_EIDS

            # ── Bucket selection ──────────────────────────────────────────
            if type_label == _OB_TYPE:
                # Source-side RDP is reconstructed by the RDPClient state machine
                # above, not by time proximity — see the rationale there.
                bucket = _outbound_bucket(computer, computer_raw, eid, dt)
            elif explicit_key and explicit_key not in ("0x0", "0", "-1", ""):
                # H1 fix: maintain a list per explicit key so the same key
                # value recycled weeks later (RDP SessionID, FQDN|user reuse)
                # creates a new bucket instead of collapsing into the old one.
                bk       = (computer, type_label, explicit_key)
                key_list = open_by_key.setdefault(bk, [])
                best_bkt:   "dict | None" = None
                best_delta: "float | None" = None
                best_idx = -1
                if dt is not None:
                    for _i, (_ldt, _bkt) in enumerate(key_list):
                        if _ldt is None or (_fresh_start and _bkt.get("_has_end")):
                            continue
                        _delta = (dt - _ldt).total_seconds()
                        _max_corr = (
                            _OPEN_KEY_CORR_SECS
                            if not _bkt.get("_has_end")
                            else _KEY_CORR_SECS
                        )
                        if 0 <= _delta <= _max_corr:
                            # Long-gap explicit-key matches are high-risk for
                            # recycled IDs. Require corroborating identity.
                            if _delta > _KEY_CORR_SECS:
                                _user_match = bool(
                                    _bkt.get("_user_norm")
                                    and _ev_user_norm
                                    and _bkt["_user_norm"] == _ev_user_norm
                                )
                                _remote_match = bool(
                                    _bkt.get("_remote_norm")
                                    and _ev_remote_norm
                                    and _bkt["_remote_norm"] == _ev_remote_norm
                                )
                                if not (_user_match or _remote_match):
                                    continue
                            if best_delta is None or _delta < best_delta:
                                best_bkt, best_delta, best_idx = _bkt, _delta, _i
                if best_bkt is not None:
                    bucket = best_bkt
                    key_list[best_idx] = (dt, best_bkt)   # advance last_dt
                elif dt is None and key_list and not (_fresh_start and key_list[-1][1].get("_has_end")):
                    # No timestamp — attach to most recent bucket with this key.
                    bucket = key_list[-1][1]
                else:
                    bucket = _new_bucket(type_label, computer, explicit_key,
                                         computer_raw)
                    key_list.append((dt, bucket))
            else:
                # Time-based clustering: maintain a LIST of open buckets per
                # (computer, type) so concurrent same-type sessions on the same
                # host are not erroneously merged into one bucket.
                # Pick the open bucket whose last_dt is closest within _CORR_SECS.
                #
                # M3 fix: if no time-cluster match exists, also scan explicit-key
                # buckets for the same (computer, type) — this handles Classic RA
                # events that carry no LocalFQDNName/UserName (empty key) but
                # temporally belong to an already-open keyed session on that host.
                tk        = (computer, type_label)
                open_list = open_by_time.setdefault(tk, [])
                bucket:   "dict | None" = None
                if dt is not None:
                    best_delta2: "float | None" = None
                    best_idx2 = -1
                    for _i, (_ldt, _bkt) in enumerate(open_list):
                        if _ldt is None or (_fresh_start and _bkt.get("_has_end")):
                            continue
                        _delta = (dt - _ldt).total_seconds()
                        if 0 <= _delta <= _CORR_SECS:
                            if best_delta2 is None or _delta < best_delta2:
                                best_delta2, best_idx2 = _delta, _i
                    if best_idx2 >= 0:
                        bucket = open_list[best_idx2][1]
                        open_list[best_idx2] = (dt, bucket)   # advance last_dt
                    else:
                        # Spill: check explicit-key buckets (M3)
                        best_spill: "float | None" = None
                        for _bk_tuple, _kl in open_by_key.items():
                            if _bk_tuple[0] != computer or _bk_tuple[1] != type_label:
                                continue
                            for _ldt, _bkt in _kl:
                                if _ldt is None or (_fresh_start and _bkt.get("_has_end")):
                                    continue
                                _delta = (dt - _ldt).total_seconds()
                                if 0 <= _delta <= _CORR_SECS:
                                    if best_spill is None or _delta < best_spill:
                                        bucket, best_spill = _bkt, _delta
                if bucket is None:
                    syn_key = _next_syn()
                    bucket  = _new_bucket(type_label, computer, syn_key,
                                          computer_raw)
                    open_list.append((dt, bucket))

            bucket["_events"].append(ev)
            # The Computer value itself (blank stays blank) for the restart
            # check: the display falls back to the file name (8-03).
            bucket.setdefault("_power_host", _comp_val)

            # Timestamps
            if dt is not None:
                if bucket["_start_dt"] is None or dt < bucket["_start_dt"]:
                    bucket["_start_dt"] = dt
                if bucket["_end_dt"] is None or dt > bucket["_end_dt"]:
                    bucket["_end_dt"] = dt
            else:
                # An event whose timestamp will not parse cannot be placed on
                # the timeline, so it can neither bound this session nor be
                # ruled out of it.  It is kept (never drop evidence) and
                # counted, so the row can say so instead of implying the
                # session covers it.
                bucket["_undated"] = bucket.get("_undated", 0) + 1

            # User / remote host (first non-trivial value wins)
            # L3: _USER_BLOCK defined once above the loop.
            if type_label == "RDP (Outbound)":
                # Source-side: the "User" is the LOCAL account that INITIATED the
                # outbound connection (Subject), not the account used on the remote
                # host — that remote account is captured separately as a flag.
                user = (ed.get("SubjectUserName") or ed.get("User") or "").strip()
                _racct = (ed.get("TargetUserName") or "").strip()
                if (_racct and not _racct.endswith("$")
                        and _racct.lower() not in _USER_BLOCK
                        and not bucket.get("_remote_acct")):
                    bucket["_remote_acct"] = _racct
            else:
                user = (
                    ed.get("User") or ed.get("TargetUserName") or
                    ed.get("SubjectUserName") or str(ev.get("user_id") or "")
                ).strip()
            # Machine-account ("WORKSTATION01$") and domain-prefix strip:
            # "NT AUTHORITY\SYSTEM".lower() == "nt authority\\system" ≠ "system",
            # so strip any "DOMAIN\" prefix before blocklist matching (M3 fix).
            _user_local = (
                user.rpartition("\\")[2].lower() if "\\" in user else user.lower()
            )
            if (user and _user_local not in _USER_BLOCK
                    and not user.endswith("$") and not bucket["_user"]):
                bucket["_user"] = user
                bucket["_user_norm"] = _user_local
            # Peer extraction is DIRECTION-AWARE.  For inbound RDP/RA the peer is
            # the SOURCE that connected in (IpAddress/Source).  For OUTBOUND RDP
            # the peer is the DESTINATION we connected out to — RDPClient EID 1024
            # carries the host name and 1102 the IP, both in the "Value" field;
            # Security 4648 carries TargetServerName.  Host and IP are captured
            # into separate fields so both surface in their own columns.
            def _is_ipish(v: str) -> bool:
                v = v.strip()
                if not v or v in ("-", "::1", "127.0.0.1"):
                    return False
                return (v.count(".") == 3 and v.replace(".", "").isdigit()) or (":" in v and v.count(":") >= 2)

            if type_label == "RDP (Outbound)":
                _val = str(ed.get("Value") or "").strip()
                _dest_host = ""
                _dest_ip   = ""
                if eid == 1024:                      # RDPClient: destination host name
                    _dest_host = _val
                elif eid == 1102:                    # RDPClient: destination IP
                    _dest_ip = _val
                _tsn = str(ed.get("TargetServerName") or "").strip()
                if _tsn:
                    _dest_host = _dest_host or _tsn
                # If a "host" field actually holds an IP, file it as the IP.
                if _dest_host and not _dest_ip and _is_ipish(_dest_host):
                    _dest_ip, _dest_host = _dest_host, ""
                if _dest_host and not bucket["_remote_host"]:
                    bucket["_remote_host"] = _dest_host
                    bucket["_remote_norm"] = _norm_remote_for_match(_dest_host)
                if _dest_ip and not bucket["_remote_ip"]:
                    bucket["_remote_ip"] = _dest_ip
            else:
                # "Address" is what TerminalServices-LocalSessionManager calls
                # the source — the canonical inbound RDP artifact.  Without it
                # the Remote IP column was blank for every LSM-derived session.
                remote = (ed.get("IpAddress") or ed.get("Source")
                          or ed.get("Address") or "").strip()
                if remote.upper() == "LOCAL":
                    # LSM records console logons too, with Address "LOCAL".
                    # That is not a remote connection: keep the row (it is real
                    # session activity) but mark it so it is never counted as
                    # RDP access from elsewhere.
                    bucket["_local_console"] = True
                    remote = ""
                if remote and remote not in ("-", "::1", "127.0.0.1"):
                    if not bucket["_remote_host"]:
                        bucket["_remote_host"] = remote
                        bucket["_remote_norm"] = _ev_remote_norm
                    if not bucket["_remote_ip"] and _is_ipish(remote):
                        bucket["_remote_ip"] = remote

            # EID semantics.  _mark_start/_mark_end also capture WHICH event
            # carried the proof, so the Evidence column can name it: the first
            # start event and the last end event define the measured span.
            def _mark_start() -> None:
                bucket["_has_start"] = True
                if bucket["_start_ev"] is None:
                    bucket["_start_ev"] = ev

            def _mark_end() -> None:
                bucket["_has_end"] = True
                bucket["_end_ev"] = ev

            if type_label == "Classic RA":
                if eid in _RA_START_EIDS:
                    _mark_start()
                elif eid in _RA_CONTROL_EIDS:
                    bucket["_control"] = "Yes"   # explicit control grant
                elif eid in _RA_END_EIDS:
                    _mark_end()
            elif type_label == "RDP Session":
                if eid in (21, 1149, 4624, 4778):
                    _mark_start()
                if eid in (23, 24, 4634, 4779):
                    _mark_end()
                # No control assignment — Windows logs carry no explicit RDP
                # "control granted" event; value stays "Unknown" (set in _new_bucket).
            elif type_label == "RDP (Outbound)":
                if eid == 1025:                 # documented connected state
                    _mark_start()
                if eid == 1026:                 # documented disconnect state
                    _mark_end()

        # ── Build final session dicts ─────────────────────────────────────
        sessions: list[dict] = []
        for bkt in all_buckets:
            if bkt.get("_absorbed"):
                continue   # M2: this bucket was merged into another
            evs = bkt["_events"]
            if not evs:
                continue
            type_label = bkt["_type"]
            # Bound the session by the events that actually PROVE its start and
            # end — the ones the Evidence column names — falling back to first/
            # last seen when no such event exists (Evidence then says so).
            #
            # Using the bucket's min/max instead made Duration disagree with its
            # own Evidence: an inbound session citing "Start: EID 21 · End: EID
            # 23" was measured to the trailing 22/41/42 events that follow the
            # logoff, reporting spans several seconds longer than the 21→23
            # span it claimed to describe.  Outbound was unaffected (1024 and
            # 1026 are already the first and last events), and stays identical.
            _sp = _ev_dt_of(bkt.get("_start_ev"))
            _ep = _ev_dt_of(bkt.get("_end_ev"))
            start_dt   = _sp if _sp is not None else bkt["_start_dt"]
            end_dt     = _ep if _ep is not None else bkt["_end_dt"]
            start_ts   = _fmt_ts(start_dt)
            end_ts     = _fmt_ts(end_dt)

            # Duration.  Reset every iteration: these are read again in the
            # Status/Flags blocks below, and a value left over from a previous
            # session would silently mislabel this one.
            _ob_proven = False
            _ob_long_span = False
            _out_of_order = bool(
                start_dt and end_dt and (end_dt - start_dt).total_seconds() < 0
            )
            if start_dt and end_dt:
                secs = (end_dt - start_dt).total_seconds()
                if secs < 0:
                    dur_str, dur_secs = "⚠ Out-of-order", -1.0
                else:
                    h, rem  = divmod(int(secs), 3600)
                    m, sec  = divmod(rem, 60)
                    dur_str = (f"{h}h {m:02d}m {sec:02d}s" if h else
                               f"{m}m {sec:02d}s"          if m else f"{sec}s")
                    dur_secs = secs
            else:
                dur_str, dur_secs = "?", -1.0
            if len(evs) == 1 and not (bkt["_has_start"] and bkt["_has_end"]):
                # Single-point evidence cannot prove elapsed session duration.
                dur_str, dur_secs = "?", -1.0
            if (type_label not in ("RDP Session", "RDP (Outbound)")
                    and not (bkt["_has_start"] and bkt["_has_end"])):
                # A span from the first to the last event seen is not a
                # session duration unless both its start and its end are
                # logged: a Classic RA start + control event showed "10s", and
                # Remote Help (whose start/end events are not documented, so
                # never proved) showed one too (Codex audit-2 A2).  Inbound
                # RDP's pairing is its own open item; outbound RDP has its
                # stricter rule below.
                dur_str, dur_secs = "Unavailable", -1.0
            if type_label == "RDP (Outbound)":
                # A source-side duration is only real when this session logged
                # BOTH its own connect and its own disconnect and the pairing
                # between them was never in doubt.  Otherwise the span would be
                # measured between events that may belong to different
                # connections — the exact way a short session gets reported as
                # hours long — so we say we do not know instead of guessing.
                # Start/End still show the real observed event timestamps, and
                # the Evidence column names what bounded them.
                _ob_proven = (
                    bkt["_has_start"] and bkt["_has_end"]
                    and not bkt.get("_ob_ambiguous")
                    and not bkt.get("_ob_superseded")
                    and not bkt.get("_ob_orphan_end")
                    and not _out_of_order
                )
                if not _ob_proven:
                    dur_str, dur_secs = "Unavailable", -1.0
                # A proven pair spanning more than a day is what the log
                # literally says, so the duration stands — but a workstation
                # rarely holds one RDP connection open that long without a
                # reboot or sleep in between, and a stale 1026 is exactly how a
                # short session would come to look like days.  Flag it for
                # corroboration rather than either hiding it or presenting it
                # with the same confidence as a 6-minute session.
                elif dur_secs > _OB_LONG_SPAN_SECS:
                    _ob_long_span = True

            # Status
            if type_label == "Classic RA":
                if bkt["_has_start"] and bkt["_has_end"]:
                    status = "Completed"
                elif bkt["_has_start"]:
                    status = "Start logged (no end)"
                elif bkt["_has_end"]:
                    status = "Partial (no start)"
                else:
                    status = "Unknown"
            elif type_label == "RDP Session":
                if bkt["_has_start"] and bkt["_has_end"]:
                    status = "Completed"
                elif bkt["_has_start"]:
                    status = "Active / Ongoing"
                elif bkt["_has_end"]:
                    status = "Disconnected (no auth logged)"
                else:
                    status = "Unknown"
            elif type_label == "RDP (Outbound)":
                if bkt["_has_start"] and bkt["_has_end"]:
                    # "Completed" alone would imply the connect and disconnect
                    # provably belong together; say so only when they do.
                    status = ("Completed" if _ob_proven
                              else "Completed (pairing uncertain)")
                elif bkt["_has_start"]:
                    status = "Outbound (no disconnect logged)"
                elif bkt["_has_end"]:
                    status = "Partial (no connect)"
                else:
                    status = "Detected"
            elif type_label == "Remote Help":
                # L5: Remote Help EID semantics are not publicly documented.
                # For now status is always "Detected"; future work can wire
                # specific EIDs to _has_start / _has_end once confirmed.
                status = "Detected"
            else:
                # Quick Assist and any future types
                status = "Detected"

            # Flags
            flags: list[str] = []
            if type_label == "Classic RA" and bkt["_control"] == "Yes":
                flags.append("CONTROL_GRANTED")
            if bkt.get("_remote_acct"):
                # Outbound RDP: the account used to authenticate ON the remote
                # host (SANS "Account Whose Credentials Were Used" / the 4648
                # target).  Surfaced so the source-side row shows both actors.
                flags.append(f"REMOTE_ACCT:{bkt['_remote_acct']}")
            # Was: `dur_secs < 0 and start_dt and end_dt`, which mislabelled any
            # session whose duration is merely UNKNOWN (also dur_secs = -1) as
            # having out-of-order timestamps.  Test the ordering directly.
            if _out_of_order:
                flags.append("OUT_OF_ORDER")
            if bkt.get("_ob_superseded"):
                flags.append("NO_DISCONNECT_LOGGED")
            if bkt.get("_ob_ambiguous"):
                # Opened while a previous outbound connection was still open, so
                # a later disconnect cannot be attributed to one of them.
                flags.append("AMBIGUOUS_PAIRING")
            if bkt.get("_ob_orphan_end"):
                flags.append("DISCONNECT_ONLY")
            if _ob_long_span:
                flags.append("LONG_SPAN_VERIFY")
            if bkt.get("_ob_end_tentative"):
                # Closed by a multi-transport 1105 that no 1026 ever confirmed:
                # the session may have continued past the timestamp shown.
                flags.append("END_INFERRED")
            if bkt.get("_undated"):
                flags.append(f"UNDATED_EVENTS:{bkt['_undated']}")
            if bkt.get("_local_console"):
                flags.append("LOCAL_CONSOLE")
            if len(evs) == 1:
                flags.append("SINGLE_EVENT")

            # related_keys: (source_file, record_id) composite — used for filter-to-session.
            # Only include events that have a real record_id; the -1 fallback is
            # omitted because multiple events from the same source_file could all
            # map to (source_file, -1) and collide when the filter is applied.
            # M2 fix: guard int() cast — a non-integer record_id (malformed parse
            # output) would otherwise raise ValueError and abort all session building.
            def _safe_rid(v):
                try:
                    return int(v)
                except (TypeError, ValueError):
                    return None

            _pairs: set[tuple[str, int]] = set()
            _unfilterable_count = 0
            for e in evs:
                _rid_raw = e.get("record_id")
                if _rid_raw is None:
                    _unfilterable_count += 1
                    continue
                _rid = _safe_rid(_rid_raw)
                if _rid is None:
                    _unfilterable_count += 1
                    continue
                _pairs.add((str(e.get("source_file") or ""), _rid))
            related_keys: frozenset = frozenset(_pairs)
            if _unfilterable_count > 0:
                flags.append(f"UNFILTERABLE_EVENTS:{_unfilterable_count}")

            # ── Provenance: Evidence + Source Log ─────────────────────────
            # Name the exact events the Start/End columns rest on.  Where an
            # event proves the boundary we cite it; where none exists we say so
            # and cite the first/last event merely OBSERVED instead, so a
            # last-seen timestamp is never mistaken for a real session end.
            def _chan_short(e: dict) -> str:
                ch = str(e.get("channel") or "").strip()
                if not ch:
                    return "?"
                # "Microsoft-Windows-TerminalServices-RDPClient/Operational"
                #   → "RDPClient";  "Security" → "Security"
                return ch.rsplit("/", 1)[0].rsplit("-", 1)[-1] or ch

            def _ev_label(e: "dict | None") -> str:
                if not e:
                    return "?"
                return f"EID {e.get('event_id', '?')} ({_chan_short(e)})"

            _evs_ordered = sorted(evs, key=lambda e: str(e.get("timestamp") or ""))
            _start_ev = bkt.get("_start_ev")
            _end_ev   = bkt.get("_end_ev")
            if _start_ev is not None:
                _start_txt = f"Start: {_ev_label(_start_ev)}"
            else:
                _start_txt = (
                    f"Start: not logged (first seen {_ev_label(_evs_ordered[0])})"
                )
            if _end_ev is not None:
                _end_txt = f"End: {_ev_label(_end_ev)}"
            else:
                _end_txt = (
                    f"End: not logged (last seen {_ev_label(_evs_ordered[-1])})"
                )
            evidence = f"{_start_txt} · {_end_txt}"

            # Every file each record was found in — including copies collapsed
            # by _dedup_records, so a deduplicated row still discloses that the
            # same evidence appeared under several file names.
            _srcs: set = set()
            for e in evs:
                _extra = _dup_sources.get(id(e))
                if _extra:
                    _srcs |= _extra
                else:
                    _b = _os_mod.path.basename(
                        str(e.get("source_file") or "").strip()
                    )
                    if _b:
                        _srcs.add(_b)
            source_log = "; ".join(sorted(_srcs))

            sessions.append({
                "type":          type_label,
                "session_key":   bkt["_key"],
                "computer":      bkt.get("_computer_display") or bkt["_computer"],
                "power_host":    bkt.get("_power_host", ""),
                "start_ts":      start_ts,
                "end_ts":        end_ts,
                # Full-precision copies for display only.  start_ts/end_ts stay
                # second-truncated so existing sorting and callers are
                # unaffected; the sub-second detail matters here because
                # outbound sessions can be seconds apart (two of the sample
                # log's sessions are separated by 0.28 s).
                "start_ts_full": _fmt_ts_full(start_dt),
                "end_ts_full":   _fmt_ts_full(end_dt),
                "duration":      dur_str,
                "duration_secs": dur_secs,
                "user":          bkt["_user"],
                "remote_host":   bkt["_remote_host"],
                "remote_ip":     bkt.get("_remote_ip", ""),
                "control":       bkt["_control"],
                "status":        status,
                "event_count":   len(evs),
                "filterable_event_count": len(related_keys),
                "unfilterable_event_count": _unfilterable_count,
                "flags":         flags,
                "evidence":      evidence,
                "source_log":    source_log,
                "related_keys":  related_keys,
            })

        # Sort on the full-precision start: ordering by the second-truncated
        # value left sessions that begin in the same second in arbitrary order,
        # which reads as a bug once the display is set to milliseconds.
        sessions.extend(inbound_sessions)
        # A session cannot survive its host being switched off.  Across a clean
        # restart the downtime is subtracted, marked, with every part in Notes;
        # otherwise there is no duration (user decision 2026-11-05; see
        # evtx_tool.analysis.host_power).
        for s in sessions:
            s.setdefault("notes", "")
            _end = s.get("end_ts_full") or s.get("end_ts")
            _end = None if not _end or _end == "Unavailable" else _end
            _start = s.get("start_ts_full") or s.get("start_ts")
            if not _start or _start == "Unavailable":
                continue
            if s.get("duration_secs", -1) < 0 and _end is not None:
                continue                     # no duration to adjust
            res = _power.assess(s.get("power_host", s.get("computer")), _start,
                                _end if s.get("duration_secs", -1) >= 0 else None)
            if res is None:
                continue
            s["notes"] = res["note"]
            if res["kind"] == "subtracted":
                s["duration"] = f"{_pfmt(res['seconds'])} (downtime subtracted)"
                s["duration_secs"] = res["seconds"]
                s["flags"].append("DOWNTIME_SUBTRACTED")
            elif res["kind"] == "uncertain":
                if s.get("duration_secs", -1) >= 0:
                    s["duration"], s["duration_secs"] = ("Unavailable (host restarted near the session; "
                                                         "restart time uncertain)"), -1.0
                s["flags"].append("REBOOT_UNCERTAIN")
            elif res["kind"] == "restarted":
                s["duration"], s["duration_secs"] = "Unavailable (host restarted in between)", -1.0
                s["flags"].append("REBOOT_BETWEEN")
            elif res["kind"] == "uncertain_sleep":
                s["duration"], s["duration_secs"] = ("Unavailable (host asleep across the session's "
                                                     "start or end)"), -1.0
                s["flags"].append("SLEEP_UNCERTAIN")
            else:                            # "open": no end logged, a restart followed
                s["flags"].append("REBOOT_AFTER_START")
        sessions.sort(key=lambda s: (s.get("_observed_order") or s.get("start_ts_full") or s["start_ts"] or ""))
        row_numbers = {id(s): n for n, s in enumerate(sessions, 1)}
        for n, s in enumerate(sessions, 1):
            previous = s.pop("_continuation_row", None)
            s.pop("_observed_order", None)
            s["row_ref"] = n
            s["continuity"] = (
                f"continues the session in row {row_numbers[id(previous)]} (reconnect)"
                if previous is not None else ""
            )
        return sessions

    # ── UI building ────────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        self.setWindowTitle("Remote Assistance Sessions")
        self.resize(1150, 650)
        self.setStyleSheet(self._BASE_QSS)
        self.setAttribute(Qt.WA_DeleteOnClose)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(8)

        # ── Filter row ─────────────────────────────────────────────────────
        frow = QHBoxLayout()
        frow.setSpacing(6)

        frow.addWidget(QLabel("Type:"))
        self._cmb_type = QComboBox()
        self._cmb_type.addItems(
            ["All Types", "Classic RA", "Remote Help", "RDP Session",
             "RDP (Outbound)", "Quick Assist"]
        )
        frow.addWidget(self._cmb_type)

        frow.addWidget(QLabel("Status:"))
        self._cmb_status = QComboBox()
        self._cmb_status.addItems([
            "All Statuses", "Completed", "Active / Ongoing",
            "Start logged (no end)",
            "Partial (no start)", "Disconnected (no auth logged)",
            # Source-side (outbound) RDP statuses — previously produced by
            # _build_sessions but missing here, so they could not be filtered.
            "Completed (pairing uncertain)",
            "Outbound (no disconnect logged)", "Partial (no connect)",
            "Detected", "Unknown",
        ])
        frow.addWidget(self._cmb_status)

        frow.addWidget(QLabel("Search:"))
        self._txt_search = QLineEdit()
        self._txt_search.setPlaceholderText("computer / user / remote host…")
        self._txt_search.setFixedWidth(200)
        self._txt_search.returnPressed.connect(self._apply_display_filters)
        frow.addWidget(self._txt_search)

        btn_apply = QPushButton("Apply")
        btn_apply.setFixedWidth(60)
        btn_apply.clicked.connect(self._apply_display_filters)
        frow.addWidget(btn_apply)

        btn_clr = QPushButton("Clear")
        btn_clr.setFixedWidth(60)
        btn_clr.clicked.connect(self._clear_filters)
        frow.addWidget(btn_clr)

        frow.addStretch()
        root.addLayout(frow)

        # ── Table ──────────────────────────────────────────────────────────
        self._tbl = QTableWidget(0, len(self._HEADERS))
        self._tbl.setHorizontalHeaderLabels(self._HEADERS)
        self._tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._tbl.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._tbl.setAlternatingRowColors(False)
        self._tbl.setSortingEnabled(True)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.verticalHeader().setDefaultSectionSize(22)
        hdr = self._tbl.horizontalHeader()
        hdr.setStretchLastSection(True)
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self._tbl.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tbl.customContextMenuRequested.connect(self._on_context_menu)
        root.addWidget(self._tbl, 1)

        # ── Summary bar ────────────────────────────────────────────────────
        self._lbl_summary = QLabel("")
        self._lbl_summary.setWordWrap(True)
        self._lbl_summary.setTextFormat(Qt.TextFormat.RichText)
        self._lbl_summary.setStyleSheet(
            "background:#faf7f2; border:1px solid #c4bba8;"
            " border-radius:3px; padding:4px 8px; color:#1e1a14;"
        )
        root.addWidget(self._lbl_summary)

        # ── Button row ─────────────────────────────────────────────────────
        brow = QHBoxLayout()
        brow.setSpacing(8)

        btn_export = QPushButton("Export CSV…")
        btn_export.clicked.connect(self._on_export_csv)
        brow.addWidget(btn_export)

        brow.addStretch()

        btn_close = QPushButton("Close")
        btn_close.setObjectName("okBtn")
        btn_close.setFixedWidth(80)
        btn_close.clicked.connect(self.close)
        brow.addWidget(btn_close)

        root.addLayout(brow)

    # ── Display logic ──────────────────────────────────────────────────────

    def _apply_display_filters(self) -> None:
        type_flt   = self._cmb_type.currentText()   if hasattr(self, "_cmb_type")   else "All Types"
        status_flt = self._cmb_status.currentText() if hasattr(self, "_cmb_status") else "All Statuses"
        needle     = (self._txt_search.text().strip().lower()
                      if hasattr(self, "_txt_search") else "")

        shown: list[dict] = []
        for s in self._all_sessions:
            if type_flt   != "All Types"    and s["type"]   != type_flt:
                continue
            if status_flt != "All Statuses" and s["status"] != status_flt:
                continue
            if needle:
                haystack = " ".join([
                    s["computer"], s["user"], s["remote_host"], s.get("remote_ip", ""),
                    s["session_key"], s["status"], ", ".join(s["flags"]),
                    s.get("evidence", ""), s.get("source_log", ""), s.get("continuity", ""),
                ]).lower()
                if needle not in haystack:
                    continue
            shown.append(s)

        self._shown_sessions = shown
        self._populate_table()
        self._update_summary()

    def _clear_filters(self) -> None:
        if hasattr(self, "_cmb_type"):
            self._cmb_type.setCurrentIndex(0)
        if hasattr(self, "_cmb_status"):
            self._cmb_status.setCurrentIndex(0)
        if hasattr(self, "_txt_search"):
            self._txt_search.clear()
        self._apply_display_filters()

    def _populate_table(self) -> None:
        tbl = self._tbl
        tbl.setSortingEnabled(False)
        tbl.setRowCount(0)
        for orig_row, s in enumerate(self._shown_sessions):
            r = tbl.rowCount()
            tbl.insertRow(r)
            _origin = self._rdp_origin(s)
            cells = [
                # An inbound Terminal Services session is RDP access only when
                # its source is a remote address.  Every one used to read "RDP
                # Session" in the accent colour -- remote access at a glance --
                # also console logons (Address 'LOCAL') and sessions whose
                # events carry no source at all (logoff, disconnect).
                {"local": "Console (local)", "unknown": "Session (no source)"}.get(_origin, s["type"]),
                s["computer"],
                _ts_disp(s, "start"),
                _ts_disp(s, "end"),
                s["duration"],
                s["user"],
                s["remote_host"],
                s.get("remote_ip", ""),
                s["control"],
                s["status"],
                str(s["event_count"]),
                ", ".join(s["flags"]),
                s.get("evidence", ""),
                s.get("source_log", ""),
                str(s.get("row_ref", "")),
                s.get("continuity", ""),
                s.get("notes", ""),
            ]
            _COL_TYPE     = 0
            _COL_DURATION = 4
            _COL_EVENTS   = 10
            _COL_FLAGS    = 11
            _COL_EVIDENCE = 12
            for c, text in enumerate(cells):
                if c == _COL_DURATION:
                    # Numeric sort: unknown/out-of-order durations (duration_secs < 0)
                    # map to inf so "?" rows sort last in ascending order, not first.
                    _dsecs = s["duration_secs"]
                    _sort_key = float("inf") if _dsecs < 0 else _dsecs
                    item = _NumericSortItem(text)
                    item.setData(Qt.ItemDataRole.UserRole, _sort_key)
                elif c == 14:  # stable reconstruction row number
                    item = _NumericSortItem(text)
                    item.setData(Qt.ItemDataRole.UserRole, s.get("row_ref", 0))
                    item.setToolTip("Stable row reference; sorting and filtering do not renumber it.")
                elif c == _COL_EVENTS:
                    # Numeric sort: UserRole = integer event count
                    item = _NumericSortItem(text)
                    item.setData(Qt.ItemDataRole.UserRole, s["event_count"])
                else:
                    item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                if c == _COL_FLAGS and s["flags"]:
                    # These flags are the only warning an analyst gets that a
                    # duration is not trustworthy, and nothing else in the UI
                    # defines them — spell them out on hover.
                    item.setToolTip("\n".join(
                        f"{f}: {self._FLAG_HELP[f.split(':', 1)[0]]}"
                        for f in s["flags"]
                        if f.split(":", 1)[0] in self._FLAG_HELP
                    ) or text)
                elif c == _COL_EVIDENCE and text:
                    item.setToolTip(text)   # long; the column elides it
                if c == _COL_TYPE:
                    # Store the shown_sessions index for context-menu lookup.
                    item.setData(Qt.ItemDataRole.UserRole, orig_row)
                    if _origin == "local":
                        item.setForeground(qc("#5a4e42"))
                        item.setToolTip(f"{s['type']} record with source Address 'LOCAL'.\n"
                                        + self._FLAG_HELP["LOCAL_CONSOLE"])
                    elif _origin == "unknown":
                        item.setForeground(qc("#5a4e42"))
                        item.setToolTip(
                            f"{s['type']} record whose events name no source address "
                            "(e.g. only a logoff or disconnect was logged).\nOn its own it "
                            "cannot show remote access: the same events are logged for "
                            "console sessions.  RDP access needs a remote source address.")
                    else:
                        color = self._TYPE_COLORS.get(s["type"], "#1e1a14")
                        item.setForeground(qc(color))
                tbl.setItem(r, c, item)
        tbl.setSortingEnabled(True)

    @rebuild_on_theme
    def _update_summary(self) -> None:
        total   = len(self._all_sessions)
        shown   = len(self._shown_sessions)
        # L6: use the totals cached at construction time (avoid O(n) per filter)
        by_type = getattr(self, "_by_type_totals", {})

        type_parts = " | ".join(
            f"<b>{t}</b>: {n}" for t, n in sorted(by_type.items())
        )
        html = (
            f"<span style='color:{tc('#1e1a14')};'>"
            f"Showing <b>{shown}</b> of <b>{total}</b> session(s)"
            f"</span>"
        )
        if type_parts:
            html += f"&ensp;—&ensp;<span style='color:{tc('#5a4030')};'>{type_parts}</span>"
        origins = [self._rdp_origin(s) for s in self._all_sessions]
        n_rdp = sum(1 for o in origins if o is not None)
        if n_rdp:
            n_remote, n_local, n_unknown = (origins.count("remote"), origins.count("local"),
                                            origins.count("unknown"))
            html += (f"<br><span style='color:{tc('#7a4c00')};'>Of the {n_rdp} RDP session record(s): "
                     f"<b>{n_remote}</b> from a remote address &ensp;·&ensp; <b>{n_local}</b> local "
                     f"console (Address LOCAL) &ensp;·&ensp; <b>{n_unknown}</b> with no source address"
                     f"</span>")
        if hasattr(self, "_lbl_summary"):
            self._lbl_summary.setText(html)

    @staticmethod
    def _is_local_console(s: dict) -> bool:
        return any(str(f).split(":", 1)[0] == "LOCAL_CONSOLE" for f in s.get("flags", ()))

    @classmethod
    def _rdp_origin(cls, s: dict):
        """For an inbound "RDP Session" record: "remote" (a remote source
        address or host), "local" (Address 'LOCAL'), "unknown" (no source in
        its events); None for any other type."""
        if s.get("type") != "RDP Session":
            return None
        if (s.get("remote_ip") or "").strip() or (s.get("remote_host") or "").strip():
            return "remote"
        if cls._is_local_console(s):
            return "local"
        return "unknown"

    # ── Context menu ───────────────────────────────────────────────────────

    def _on_context_menu(self, pos) -> None:
        from PySide6.QtWidgets import QMenu
        from PySide6.QtGui     import QGuiApplication

        index = self._tbl.indexAt(pos)
        if not index.isValid():
            return
        self._tbl.selectRow(index.row())
        cell = self._tbl.item(index.row(), 0)
        if cell is None:
            return
        orig_row = cell.data(Qt.ItemDataRole.UserRole)
        if orig_row is None or not (0 <= orig_row < len(self._shown_sessions)):
            return
        s = self._shown_sessions[orig_row]

        menu = QMenu(self)
        menu.setStyleSheet(
            "QMenu { background:#2b2b2b; color:#e8e8e8; border:1px solid #555; }"
            "QMenu::item:selected { background:#4a6fa5; color:white; }"
            "QMenu::separator { height:1px; background:#555; margin:4px 8px; }"
        )

        act_type = menu.addAction(f"\U0001f4cb  Copy Type  ({s['type']})")
        act_type.triggered.connect(
            lambda: QGuiApplication.clipboard().setText(s["type"])
        )
        if s["computer"]:
            _comp = s["computer"]
            act_comp = menu.addAction(f"\U0001f4cb  Copy Computer  ({_comp})")
            act_comp.triggered.connect(lambda: QGuiApplication.clipboard().setText(_comp))
        if s["user"]:
            _usr = s["user"]
            act_usr = menu.addAction(f"\U0001f4cb  Copy User  ({_usr})")
            act_usr.triggered.connect(lambda: QGuiApplication.clipboard().setText(_usr))
        if s["remote_host"]:
            _rh = s["remote_host"]
            act_rh = menu.addAction(f"\U0001f4cb  Copy Remote Host  ({_rh})")
            act_rh.triggered.connect(lambda: QGuiApplication.clipboard().setText(_rh))

        if self._on_filter_fn and s["related_keys"]:
            menu.addSeparator()
            _rk = s["related_keys"]
            _si = dict(s)   # snapshot — avoid closure-over-loop-variable issues
            act_flt = menu.addAction("\U0001f50d  Filter to Session Events")
            act_flt.triggered.connect(lambda: self._on_filter_fn(_rk, _si))

        menu.exec(self._tbl.viewport().mapToGlobal(pos))

    # ── Export ─────────────────────────────────────────────────────────────

    def _on_export_csv(self) -> None:
        import csv
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Remote Assistance Sessions",
            "ra_sessions.csv", "CSV files (*.csv);;All files (*)"
        )
        if not path:
            return
        try:
            # Respect the user's current column-sort order when exporting.
            ordered: list[dict] = []
            for vis_row in range(self._tbl.rowCount()):
                cell = self._tbl.item(vis_row, 0)
                if cell is None:
                    continue
                orig = cell.data(Qt.ItemDataRole.UserRole)
                if orig is not None and 0 <= orig < len(self._shown_sessions):
                    ordered.append(self._shown_sessions[orig])
            if not ordered:
                ordered = list(self._shown_sessions)

            with _export_open(path, newline="", encoding="utf-8-sig") as f:
                writer = _safe_csv_writer(f)
                # L2 fix: extractors are ordered to match _HEADERS exactly.
                # Adding a new column to _HEADERS must be accompanied by a
                # corresponding entry here; the assertion below catches the mismatch
                # at runtime so a future maintainer cannot silently break the export.
                _EXTRACTORS = [
                    lambda s: s["type"],
                    lambda s: s["computer"],
                    # Same precision the analyst is looking at on screen, so an
                    # exported CSV cannot disagree with the table it came from.
                    lambda s: _ts_disp(s, "start"),
                    lambda s: _ts_disp(s, "end"),
                    lambda s: s["duration"],
                    lambda s: s["user"],
                    lambda s: s["remote_host"],
                    lambda s: s.get("remote_ip", ""),
                    lambda s: s["control"],
                    lambda s: s["status"],
                    lambda s: s["event_count"],
                    lambda s: ", ".join(s["flags"]),
                    lambda s: s.get("evidence", ""),
                    lambda s: s.get("source_log", ""),
                    lambda s: s.get("row_ref", ""),
                    lambda s: s.get("continuity", ""),
                    lambda s: s.get("notes", ""),
                ]
                assert len(_EXTRACTORS) == len(self._HEADERS), (
                    f"CSV extractors ({len(_EXTRACTORS)}) out of sync with "
                    f"_HEADERS ({len(self._HEADERS)})"
                )
                writer.writerow(self._HEADERS)
                for s in ordered:
                    writer.writerow([fn(s) for fn in _EXTRACTORS])
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not write CSV:\n{exc}")
            return
        QMessageBox.information(
            self, "Export Complete",
            f"Saved {len(ordered)} session(s) to:\n{path}"
        )


# ── Remote Assistance JM background fetch worker ──────────────────────────────

class _RemoteAssistJMFetchWorker(QThread):
    """Fetch Remote Assistance-related events from Parquet shards (Juggernaut mode).

    Queries five Windows event channels relevant to remote access:
      • Microsoft-Windows-RemoteAssistance/Operational
      • Microsoft-Windows-RemoteHelp/Operational
      • Microsoft-Windows-TerminalServices-LocalSessionManager/Operational
      • Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational
      • Security  (EIDs 4624/4634 with LogonType=10, 4778/4779, 4688 QuickAssist)

    Signal naming matches _WifiJMFetchWorker conventions:
      finished(list, bool)   — (events, was_truncated)
      fetch_error(str, str)  — (error_kind, detail_message)
    """

    finished    = Signal(object, bool)   # (list[dict], truncated)
    # NOT Signal(list): Qt marshals a list through QVariantList and
    # converts every int to a SIGNED 64-bit value. Windows event data
    # contains unsigned 64-bit sentinels -- BITS writes
    # bandwidthLimit/fileLength/bytesTotal as 18446744073709551615
    # (2**64-1, "unlimited") -- which does not fit. That raised an
    # OverflowError storm AND silently delivered -1 in its place:
    # corrupted evidence, not just noise. Signal(object) passes the
    # Python object by reference, untouched.

    fetch_error = Signal(str, str)     # (error_kind, detail_message)
    counted     = Signal(object)       # count_only: how many events a load would read  # object: a count can exceed a 32-bit int (Gemini audit 12-08)

    _RA_CHANNELS = (
        "Microsoft-Windows-RemoteAssistance/Operational",
        "Microsoft-Windows-RemoteHelp/Operational",
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
        # Source-side / OUTBOUND RDP (SANS 508.2 "RDP Logs - Source System").
        # RdpCoreTS is intentionally excluded — it is the destination-side stack
        # (its 131 records an inbound connection attempt), so treating it as
        # outbound would invert the direction. See _classify note.
        "Microsoft-Windows-TerminalServices-RDPClient/Operational",
    )
    # Security legs are handled inline in run() with per-leg SQL predicates
    # (LogonType=10 for 4624/4634, LIKE filter for 4688) rather than a simple
    # EID IN list — so no class-level _SECURITY_EIDS constant is needed.

    def __init__(self, parquet_dir: str, parent=None, count_only: bool = False) -> None:
        super().__init__(parent)
        self._parquet_dir = parquet_dir
        self._count_only  = count_only

    def run(self) -> None:
        from evtx_tool.analysis.host_power import POWER_SQL as _POWER_SQL
        import json  as _json
        import os    as _os
        import duckdb as _duckdb

        manifest_path = _os.path.join(self._parquet_dir, "parquet_manifest.json")
        try:
            with open(manifest_path, "r", encoding="utf-8") as _f:
                _raw = _f.read()
        except FileNotFoundError:
            logger.error("RA JM [manifest_missing]: %s", manifest_path)
            self.fetch_error.emit(
                "manifest_missing",
                f"Parquet manifest not found:\n{manifest_path}\n\n"
                "The dataset may have been moved or the JM session was not fully built.",
            )
            return
        except OSError as exc:
            logger.error("RA JM [manifest_read_error]: %s — %s", manifest_path, exc)
            self.fetch_error.emit(
                "manifest_read_error",
                f"Cannot read Parquet manifest:\n{exc}",
            )
            return

        try:
            shards = _json.loads(_raw)
        except _json.JSONDecodeError as exc:
            logger.error("RA JM [manifest_parse_error]: %s — %s", manifest_path, exc)
            self.fetch_error.emit(
                "manifest_parse_error",
                f"Parquet manifest is not valid JSON:\n{exc}",
            )
            return

        if not shards:
            self.finished.emit([], False)
            return

        shard_list = (
            _sql_path_list(shards)
        )
        chan_placeholders = ", ".join("?" * len(self._RA_CHANNELS))

        # Four-leg Security filter — each leg as narrow as possible.
        #
        #   Leg 1: RA/RH/TS channels — all EIDs (already narrow channels)
        #   Leg 2: 4778/4779 — always remote; no extra predicate needed
        #   Leg 3: 4624/4634 — detect LogonType=10 in both flat-dict and list-of-Data
        #           event_data shapes.
        #   Leg 4: 4688 — Quick Assist process detection with normal-mode parity:
        #           NewProcessName OR CommandLine OR Application (plus list-of-Data fallback).
        sql = (
            f"SELECT event_id, timestamp_utc, event_data_json, channel, "
            f"       computer, record_id, source_file, provider, event_record_id "
            f"FROM parquet_scan({shard_list}) "
            f"WHERE ("
            f"    channel IN ({chan_placeholders})"
            f"    OR (channel = 'Security' AND event_id IN (4778, 4779))"
            # Shutdown / startup evidence: an inbound ID never joins across
            # boots, and a measured session spanning a restart is adjusted
            # (evtx_tool.analysis.host_power).
            f"    OR {_POWER_SQL}"
            f"    OR (channel = 'Security' AND event_id IN (4624, 4634)"
            f"        AND ("
            f"            json_extract_string(event_data_json, '$.LogonType') = '10'"
            f"            OR event_data_json LIKE '%\"LogonType\": \"10\"%'"
            f"            OR event_data_json LIKE '%\"LogonType\":\"10\"%'"
            f"            OR ("
            f"                ("
            f"                    lower(event_data_json) LIKE '%\"@name\":\"logontype\"%'"
            f"                    OR lower(event_data_json) LIKE '%\"@name\": \"logontype\"%'"
            f"                )"
            f"                AND ("
                    f"                    lower(event_data_json) LIKE '%\"#text\":\"10\"%'"
                    f"                    OR lower(event_data_json) LIKE '%\"#text\": \"10\"%'"
                f"                )"
            f"            )"
            f"        ))"
            f"    OR (channel = 'Security' AND event_id = 4688"
            f"        AND ("
            f"            lower(coalesce(json_extract_string(event_data_json, '$.NewProcessName'), '')) LIKE '%quickassist%'"
            f"            OR lower(coalesce(json_extract_string(event_data_json, '$.CommandLine'), '')) LIKE '%quickassist%'"
            f"            OR lower(coalesce(json_extract_string(event_data_json, '$.Application'), '')) LIKE '%quickassist%'"
            f"            OR ("
            f"                ("
            f"                    lower(event_data_json) LIKE '%\"@name\":\"newprocessname\"%'"
            f"                    OR lower(event_data_json) LIKE '%\"@name\": \"newprocessname\"%'"
            f"                )"
            f"                AND ("
            f"                    lower(event_data_json) LIKE '%\"#text\":\"%quickassist%'"
            f"                    OR lower(event_data_json) LIKE '%\"#text\": \"%quickassist%'"
            f"                )"
            f"            )"
            f"            OR ("
            f"                ("
            f"                    lower(event_data_json) LIKE '%\"@name\":\"commandline\"%'"
            f"                    OR lower(event_data_json) LIKE '%\"@name\": \"commandline\"%'"
            f"                )"
            f"                AND ("
            f"                    lower(event_data_json) LIKE '%\"#text\":\"%quickassist%'"
            f"                    OR lower(event_data_json) LIKE '%\"#text\": \"%quickassist%'"
            f"                )"
            f"            )"
            f"            OR ("
            f"                ("
            f"                    lower(event_data_json) LIKE '%\"@name\":\"application\"%'"
            f"                    OR lower(event_data_json) LIKE '%\"@name\": \"application\"%'"
            f"                )"
            f"                AND ("
            f"                    lower(event_data_json) LIKE '%\"#text\":\"%quickassist%'"
            f"                    OR lower(event_data_json) LIKE '%\"#text\": \"%quickassist%'"
            f"                )"
            f"            )"
            f"        ))"
            f"    OR (channel = 'Security' AND event_id = 4648"
            f"        AND lower(event_data_json) LIKE '%termsrv%')"
            f") "
            f"ORDER BY timestamp_utc"
        )
        params = list(self._RA_CHANNELS)

        try:
            con = _duckdb.connect()
            try:
                # Every matching event (it stopped at 200,000).
                if self._count_only:
                    n = con.execute(f"SELECT count(*) FROM ({sql})", params).fetchone()[0]
                    self.counted.emit(int(n))
                    return
                rows = con.execute(sql, params).fetchall()
            finally:
                con.close()
        except Exception as exc:
            logger.error("RA JM [duckdb_query_error]: %s", exc)
            self.fetch_error.emit("duckdb_query_error", str(exc))
            return

        truncated = False                  # no limit any more

        events: list[dict] = []
        for eid, ts_utc, ed_json, channel, computer, record_id, source_file, provider, xrid in rows:
            try:
                ed = _json.loads(ed_json) if ed_json else {}
            except Exception:
                ed = {}
            events.append({
                "event_id":    eid,
                "timestamp":   str(ts_utc or ""),
                "event_data":  ed,
                "channel":     str(channel or ""),
                "computer":    str(computer or ""),
                "record_id":   record_id,
                "event_record_id": xrid,
                "source_file": str(source_file or ""),
                "provider":    str(provider or ""),
            })
        self.finished.emit(events, truncated)


# ── Computer Normalisation helpers ────────────────────────────────────────────

# Moved to core so host identity (no Qt) uses the same rule; kept importable here.
from evtx_tool.core.host_identity import is_forwarded_source as _is_forwarded_source  # noqa: E402


# ── Computer Normalisation JM worker ──────────────────────────────────────────

class _JMAnalysisMaterializeWorker(QThread):
    """Build the in-memory event list Juggernaut Mode does not normally keep.

    IOC extraction and the Correlation Engine need whole event dicts, including
    event_data -- which the Arrow table deliberately excludes.  Rather than
    leaving both features silently dead in JM (GitHub issue #3: the checkboxes
    were disabled and the IOC/Chains tabs just showed nothing), the rows are
    rebuilt from the Parquet shards here, on a worker, so the caller can gate it
    on available RAM first and the window stays alive while it runs.
    """

    progress    = Signal(object, object)     # (rows built, total)  # object: a count can exceed a 32-bit int (Gemini audit 12-08)
    finished_ok = Signal(object)        # list[dict] — see note below
    # NOT Signal(list): Qt marshals a list through QVariantList and
    # converts every int to a SIGNED 64-bit value. Windows event data
    # contains unsigned 64-bit sentinels -- BITS writes
    # bandwidthLimit/fileLength/bytesTotal as 18446744073709551615
    # (2**64-1, "unlimited") -- which does not fit. That raised an
    # OverflowError storm AND silently delivered -1 in its place:
    # corrupted evidence, not just noise. Signal(object) passes the
    # Python object by reference, untouched.
    failed      = Signal(str)

    _CHUNK = 50_000

    def __init__(self, parquet_dir: str, where_sql: str = "1=1",
                 params: "list | None" = None, limit: int = 0, parent=None):
        super().__init__(parent)
        self._parquet_dir = parquet_dir
        self._where_sql   = where_sql or "1=1"
        self._params      = list(params or [])
        self._limit       = limit
        self._cancel      = False

    def cancel(self) -> None:
        self._cancel = True

    def run(self) -> None:
        import json as _json
        import duckdb as _duckdb
        con = None
        try:
            manifest = os.path.join(self._parquet_dir, "parquet_manifest.json")
            with open(manifest, "r", encoding="utf-8") as fh:
                shards = _json.load(fh)
            if not shards:
                self.finished_ok.emit([])
                return
            quoted = _sql_path_list(shards)[1:-1]
            con = _duckdb.connect()
            con.execute(f"SET threads={max(2, min((os.cpu_count() or 4) - 1, 16))}")
            lim = f" LIMIT {int(self._limit)}" if self._limit else ""
            cur = con.execute(
                f"SELECT record_id, event_id, level_name, timestamp_utc, channel, "
                f"       provider, event_source_name, computer, user_id, keywords, "
                f"       source_file, event_data_json, event_record_id "
                f"FROM parquet_scan([{quoted}]) WHERE {self._where_sql} "
                f"ORDER BY timestamp_utc{lim}",
                self._params,
            )
            total = self._limit or 0
            events: list[dict] = []
            while not self._cancel:
                rows = cur.fetchmany(self._CHUNK)
                if not rows:
                    break
                for r in rows:
                    try:
                        ed = _json.loads(r[11]) if r[11] else {}
                    except Exception:
                        ed = {}
                    # Stored "YYYY-MM-DD HH:MM:SS.ffffff"; the analysers get
                    # Normal Mode's exact text "YYYY-MM-DDTHH:MM:SS.ffffffZ"
                    # (Codex CK91-5: the space form made every correlation
                    # time window miss - 13 chains in Normal, 0 here).
                    ts = r[3] or ""
                    if ts and "T" not in ts:
                        ts = ts.replace(" ", "T", 1) + "Z"
                    events.append({
                        "record_id":   r[0],
                        "event_id":    r[1],
                        "level_name":  r[2] or "",
                        "timestamp":   ts,
                        "channel":     r[4] or "",
                        "provider":    r[5] or "",
                        "event_source_name": r[6] or "",
                        "computer":    r[7] or "",
                        "user_id":     r[8] or "",
                        "keywords":    r[9] or "",
                        "source_file": r[10] or "",
                        "event_data":  ed,
                        "event_record_id": r[12],
                    })
                self.progress.emit(len(events), total)
            if self._cancel:
                self.failed.emit("__cancelled__")
                return
            self.finished_ok.emit(events)
        except Exception as exc:                       # noqa: BLE001
            logger.exception("JM analysis materialisation failed")
            self.failed.emit(str(exc))
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass


class _JMExportWorker(QThread):
    """Runs a Juggernaut export off the GUI thread.

    The export used to run inline: a DuckDB query plus a row-by-row writer over
    (potentially) millions of rows, with no thread, no progress and no
    processEvents -- so the window froze solid for the whole export with no way
    to tell whether it had hung.

    Cancellation deletes the partial file.  A truncated export that looks
    complete is worse than no export: it would be read as the full evidence set.
    """

    progress   = Signal(object)     # rows written so far  # object: a count can exceed a 32-bit int (Gemini audit 12-08)
    finished_ok = Signal(object, str)  # (rows written, path)  # object: a count can exceed a 32-bit int (Gemini audit 12-08)
    failed     = Signal(str)

    _BATCH = 5_000

    def __init__(self, full_table, shard_paths, where_sql, params, order_sql,
                 path, ext, row_limit, parent=None, custom_columns=()):
        super().__init__(parent)
        self._full_table  = full_table
        self._shard_paths = shard_paths
        self._where_sql   = where_sql
        self._params      = list(params)
        self._order_sql   = order_sql
        self._path        = path
        self._ext         = ext
        self._row_limit   = row_limit
        # Custom columns of the tab the export was started from (spec R-7).
        self._custom      = list(custom_columns or ())
        self._cancel      = False

    def cancel(self) -> None:
        self._cancel = True

    # ── helpers ───────────────────────────────────────────────────────────
    # CSV / JSON are written to a temporary file next to the destination and
    # moved over it only when complete (HTML / XML go through
    # exporters.export, which does the same).  Failure or cancellation removes
    # that temporary file only: it used to delete self._path, the analyst's
    # existing file, even when the export had refused it or failed before
    # opening anything (Codex audit A2-01).
    _tmp: str | None = None

    def _discard_partial(self) -> None:
        tmp, self._tmp = self._tmp, None
        if not tmp:
            return
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError as exc:
            logger.warning("Could not remove partial export %s: %s", tmp, exc)

    def _open_tmp(self, **open_kw):
        import tempfile
        dest_dir = os.path.dirname(os.path.abspath(self._path))
        os.makedirs(dest_dir, exist_ok=True)
        fd, self._tmp = tempfile.mkstemp(prefix=".eventhawk_export_", suffix="." + self._ext,
                                         dir=dest_dir)
        return os.fdopen(fd, "w", **open_kw)

    def _commit_tmp(self) -> None:
        if self._cancel or not self._tmp:
            return
        # Checked again just before replacing: the file may have changed since.
        from evtx_tool.output.exporters import _refuse_evtx_destination
        _refuse_evtx_destination(self._path)
        os.replace(self._tmp, self._path)
        self._tmp = None

    def run(self) -> None:
        import duckdb as _duckdb
        con = None
        try:
            # Never over an event log, whatever its name (Gemini 6-11): the
            # streaming CSV / JSON path used to skip this check.
            from evtx_tool.output.exporters import _refuse_evtx_destination
            _refuse_evtx_destination(self._path)
            con = _duckdb.connect()
            con.execute(f"SET threads={max(2, min((os.cpu_count() or 4) - 1, 16))}")
            con.register("events", self._full_table)
            if self._ext in ("csv", "json"):
                written = self._run_streaming(con)
            else:
                written = self._run_reconstructed(con)
            if self._cancel:
                self._discard_partial()
                self.failed.emit("__cancelled__")
                return
            self.finished_ok.emit(written, self._path)
        except Exception as exc:
            logger.exception("Juggernaut export failed: %s", self._path)
            self._discard_partial()
            self.failed.emit(str(exc))
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass

    # ── CSV / JSON: streaming, no full-set buffer ─────────────────────────
    #
    # Same layout as a Normal-mode export of the same events: each row is
    # rebuilt as the event record Normal mode holds and written by the same
    # exporter code.  This used to stream the storage columns instead
    # (record_id, timestamp_utc without T/Z, an internal row_id, EventData as
    # one JSON string), so a report built on one mode's export broke on the
    # other's.
    _EVENT_COLS = (
        "e.record_id", "e.event_id", "p._q", "e.timestamp_utc", "e.channel", "e.provider",
        "e.event_source_name", "p._pg", "e.computer", "e.level", "e.level_name", "e.task",
        "e.opcode", "e.keywords", "p._ver", "e.process_id", "e.thread_id",
        "e.correlation_id", "e.user_id", "p._ed", "e.source_file", "e.event_record_id",
    )

    @staticmethod
    def _event_of(r) -> dict:
        """One export row as Normal mode's event record (engine field order).

        event_source_name is kept although Normal mode does not capture it:
        dropping a value the log holds would lose evidence.
        """
        # orjson when installed (~3x json.loads), the stdlib otherwise: a bare
        # `import orjson` failed every JM CSV/JSON export without it.
        from evtx_tool.core._json_compat import fast_loads as _loads
        (rid, eid, q, ts, ch, prov, esn, pg, comp, lvl, lvln, task, op, kw, ver,
         pid, tid, corr, uid, ed, sf, xrid) = r
        return {
            "record_id": rid, "event_record_id": xrid, "event_id": eid, "qualifiers": q,
            "timestamp": f"{ts.replace(' ', 'T')}Z" if ts else "",
            "channel": ch or "", "provider": prov or "", "event_source_name": esn or "",
            "provider_guid": pg or "", "computer": comp or "", "level": lvl,
            "level_name": lvln or "", "task": task, "opcode": op, "keywords": kw or "",
            "version": ver, "process_id": pid, "thread_id": tid,
            "correlation_id": corr or "", "user_id": uid or "",
            # Written by the parser as JSON; a record that cannot be read
            # fails the export loudly rather than going out without its data.
            "event_data": _loads(ed) if ed else {},
            "source_file": sf or "",
        }

    def _run_streaming(self, con) -> int:
        import csv as _csv
        from evtx_tool.output.exporters import csv_headers, csv_row, fast_dumps
        # EventData (and the header fields the Arrow table does not load) come
        # from the Parquet shards: a 1:1 composite-key LEFT JOIN keeps the
        # exact filtered, ordered row set (no dup, no loss) while streaming.
        # Without the shards (or with an event missing from them) every such
        # event would go out with no EventData and the export would report
        # success: refuse instead (Gemini audit 6-02).
        self._require_shards(con)
        src = (f"FROM events e LEFT JOIN (SELECT record_id AS _jrid, source_file AS _jsf, "
               f"event_data_json AS _ed, qualifiers AS _q, provider_guid AS _pg, "
               f"version AS _ver FROM parquet_scan({_sql_path_list(self._shard_paths)})) p "
               f"ON e.record_id = p._jrid AND e.source_file = p._jsf "
               f"WHERE {self._where_sql}")
        n_missing = con.execute(
            f"SELECT count(*) FROM events e LEFT JOIN (SELECT record_id AS _jrid, source_file AS _jsf "
            f"FROM parquet_scan({_sql_path_list(self._shard_paths)})) p "
            f"ON e.record_id = p._jrid AND e.source_file = p._jsf "
            f"WHERE ({self._where_sql}) AND p._jrid IS NULL", self._params).fetchone()[0]
        if n_missing:
            raise RuntimeError(self._missing_data_message(n_missing))
        cols = ", ".join(self._EVENT_COLS)
        written = 0
        if self._ext == "csv":
            # The header exactly as export_csv builds it: the EventData field
            # names and the row count of the exported set decide the layout.
            keys = [k for (k,) in con.execute(
                f"SELECT DISTINCT unnest(json_keys(p._ed)) {src}", self._params).fetchall()
                if k is not None]
            n_rows = con.execute(f"SELECT count(*) {src}", self._params).fetchone()[0]
            from evtx_tool.core.custom_columns import export_titles, with_custom_columns
            headers = csv_headers(keys, n_rows, export_titles(self._custom))
            pos, width = {h: i for i, h in enumerate(headers)}, len(headers)
            cursor = con.execute(f"SELECT {cols} {src} ORDER BY {self._order_sql}", self._params)
            with self._open_tmp(newline="", encoding="utf-8-sig") as fh:
                writer = _safe_csv_writer(fh)
                writer.writerow(headers)
                while not self._cancel:
                    batch = cursor.fetchmany(self._BATCH)
                    if not batch:
                        break
                    evs = [self._event_of(row) for row in batch]
                    if self._custom:
                        evs = with_custom_columns(evs, self._custom)
                    writer.writerows(csv_row(ev, pos, width) for ev in evs)
                    written += len(batch)
                    self.progress.emit(written)
        else:
            # Normal mode's events carry the semantic *_desc keys (and the
            # _normalized marker) that ParseWorker adds before they reach the
            # table, so its JSON does too; add the same here.  (CSV is
            # unaffected: its columns are fixed.)
            from evtx_tool.analysis.normalizer import SemanticNormalizer
            normalize = SemanticNormalizer.get().enrich
            cursor = con.execute(f"SELECT {cols} {src} ORDER BY {self._order_sql}", self._params)
            with self._open_tmp(encoding="utf-8") as fh:
                fh.write("[\n")
                first = True
                while not self._cancel:
                    batch = cursor.fetchmany(self._BATCH)
                    if not batch:
                        break
                    for row in batch:
                        if not first:
                            fh.write(",\n")
                        ev = self._event_of(row)
                        normalize(ev)
                        if self._custom:
                            from evtx_tool.core.custom_columns import with_custom_columns
                            ev = with_custom_columns([ev], self._custom)[0]
                        fh.write(fast_dumps(ev, indent=2))
                        first = False
                    written += len(batch)
                    self.progress.emit(written)
                fh.write("\n]\n")
        self._commit_tmp()
        return written

    def _require_shards(self, con) -> None:
        """The event data must be readable: a shard list, and every shard in it."""
        if not self._shard_paths:
            n = con.execute(f"SELECT count(*) FROM events WHERE {self._where_sql}", self._params).fetchone()[0]
            if n:
                raise RuntimeError(
                    "The event data of this Juggernaut session cannot be found (its Parquet shard list "
                    "is missing or unreadable), so the export would have no EventData. Re-parse the "
                    "logs and export again.")

    @staticmethod
    def _missing_data_message(n: int) -> str:
        return (f"{n:,} of the events to export have no record in this Juggernaut session's Parquet "
                f"shards (removed or damaged), so they would go out without their EventData. Re-parse "
                f"the logs and export again.")

    # ── HTML / XML: reconstruct dicts, then hand to the exporter ──────────
    def _run_reconstructed(self, con) -> int:
        from evtx_tool.output.exporters import export

        events: list[dict] = []
        offset = 0
        while len(events) < self._row_limit and not self._cancel:
            batch_limit = min(self._BATCH, self._row_limit - len(events))
            cursor = con.execute(
                f"SELECT * EXCLUDE (ed_values) FROM events "
                f"WHERE {self._where_sql} "
                f"ORDER BY {self._order_sql} "
                f"LIMIT {batch_limit} OFFSET {offset}",
                self._params,
            )
            col_names = [d[0].strip() for d in cursor.description]
            rows = cursor.fetchall()
            if not rows:
                break
            for r in rows:
                d = dict(zip(col_names, r, strict=True))   # see note above
                events.append({
                    "record_id":      d.get("record_id"),
                    "event_record_id": d.get("event_record_id"),
                    "event_id":       d.get("event_id"),
                    # Left out, so every Juggernaut XML <Level> was empty
                    # (Codex release audit C3).  None stays None, 0 stays 0.
                    "level":          d.get("level"),
                    "level_name":     d.get("level_name") or "",
                    # ISO-8601 UTC, as the CSV/JSON path and Normal mode write it:
                    # the stored "YYYY-MM-DD HH:MM" form broke the HTML report's
                    # From/To filter (" " sorts before "T") (Gemini 4-01 / 6-01).
                    "timestamp":      (f"{d['timestamp_utc'].replace(' ', 'T')}Z"
                                       if d.get("timestamp_utc") else ""),
                    "computer":       d.get("computer") or "",
                    "channel":        d.get("channel") or "",
                    "user_id":        d.get("user_id") or "",
                    "source_file":    d.get("source_file") or "",
                    "provider":       d.get("provider") or "",
                    "keywords":       d.get("keywords") or "",
                    "task":           d.get("task") or 0,
                    "opcode":         d.get("opcode") or 0,
                    "process_id":     d.get("process_id"),
                    "thread_id":      d.get("thread_id"),
                    "correlation_id": d.get("correlation_id") or "",
                    "event_data":     {},
                    "_heavyweight":   True,
                })
            offset += len(rows)
            self.progress.emit(len(events))
            if len(rows) < batch_limit:
                break
        if self._cancel:
            return len(events)

        # Enrich event_data from Parquet shards (Arrow table holds metadata only).
        # Mandatory, not best effort: a read error, a missing shard or an event
        # missing from the shards used to be logged and the file written with
        # empty EventData, reported as a success (Gemini audit 6-02).
        if events:
            self._require_shards(con)
            import pyarrow as _pa_ed
            from evtx_tool.core._json_compat import fast_loads as _loads_ed
            key_tbl = _pa_ed.table({
                "k_src": [ev["source_file"] or "" for ev in events],
                "k_rid": [ev["record_id"] for ev in events],
            })
            con.register("_export_keys", key_tbl)
            ed_rows = con.execute(
                f"SELECT p.source_file, p.record_id, p.event_data_json "
                f"FROM parquet_scan({_sql_path_list(self._shard_paths)}) p "
                f"INNER JOIN _export_keys k "
                f"  ON p.source_file = k.k_src AND p.record_id = k.k_rid"
            ).fetchall()
            ed_map = {(r[0], r[1]): r[2] for r in ed_rows}
            n_missing = sum(1 for ev in events if (ev["source_file"], ev["record_id"]) not in ed_map)
            if n_missing:
                raise RuntimeError(self._missing_data_message(n_missing))
            for ev in events:
                ed_json = ed_map[(ev["source_file"], ev["record_id"])]
                if ed_json:
                    # A record whose EventData cannot be read fails the export
                    # loudly, as in CSV / JSON, rather than going out without it.
                    ev["event_data"] = _loads_ed(ed_json)
        if self._cancel:
            return len(events)
        if self._custom:
            from evtx_tool.core.custom_columns import with_custom_columns
            events = with_custom_columns(events, self._custom)
        return export(events, self._path, None,
                      attack_summary=None, iocs=None, chains=[])


class _ComputerNormJMWorker(QThread):
    """Aggregate distinct (computer, source_file, count) tuples in JM mode.

    Single DuckDB GROUP BY against the full parquet shard set — much cheaper
    than the WiFi / Remote Assistance fetchers because we never read
    event_data_json, only the small columnar fields.  No LIMIT needed: even
    on a 50 M-event dataset the GROUP BY produces at most a few thousand rows.

    Signal naming mirrors _RemoteAssistJMFetchWorker:
      finished(list)       — list[dict] with keys: computer, source_file, n
      fetch_error(str,str) — (error_kind, detail_message)
    """

    finished    = Signal(object)        # list[dict] — see note below
    # NOT Signal(list): Qt marshals a list through QVariantList and
    # converts every int to a SIGNED 64-bit value. Windows event data
    # contains unsigned 64-bit sentinels -- BITS writes
    # bandwidthLimit/fileLength/bytesTotal as 18446744073709551615
    # (2**64-1, "unlimited") -- which does not fit. That raised an
    # OverflowError storm AND silently delivered -1 in its place:
    # corrupted evidence, not just noise. Signal(object) passes the
    # Python object by reference, untouched.
    fetch_error = Signal(str, str)

    def __init__(self, parquet_dir: str, parent=None) -> None:
        super().__init__(parent)
        self._parquet_dir = parquet_dir

    def run(self) -> None:
        import json   as _json
        import os     as _os
        import duckdb as _duckdb

        manifest_path = _os.path.join(self._parquet_dir, "parquet_manifest.json")
        try:
            with open(manifest_path, "r", encoding="utf-8") as _f:
                _raw = _f.read()
        except FileNotFoundError:
            logger.error("ComputerNorm JM [manifest_missing]: %s", manifest_path)
            self.fetch_error.emit(
                "manifest_missing",
                f"Parquet manifest not found:\n{manifest_path}",
            )
            return
        except OSError as exc:
            logger.error("ComputerNorm JM [manifest_read_error]: %s — %s",
                         manifest_path, exc)
            self.fetch_error.emit("manifest_read_error",
                                  f"Cannot read Parquet manifest:\n{exc}")
            return

        try:
            shards = _json.loads(_raw)
        except _json.JSONDecodeError as exc:
            logger.error("ComputerNorm JM [manifest_parse_error]: %s", exc)
            self.fetch_error.emit("manifest_parse_error",
                                  f"Parquet manifest is not valid JSON:\n{exc}")
            return

        if not shards:
            self.finished.emit([])
            return

        shard_list = (
            _sql_path_list(shards)
        )
        sql = (
            f"SELECT COALESCE(computer, '') AS computer, "
            f"       COALESCE(source_file, '') AS source_file, "
            f"       COUNT(*) AS n "
            f"FROM parquet_scan({shard_list}) "
            f"GROUP BY computer, source_file"
        )

        try:
            con = _duckdb.connect()
            try:
                rows = con.execute(sql).fetchall()
            finally:
                con.close()
        except Exception as exc:
            logger.error("ComputerNorm JM [duckdb_query_error]: %s", exc)
            self.fetch_error.emit("duckdb_query_error", str(exc))
            return

        out: list[dict] = []
        for computer, source_file, n in rows:
            out.append({
                "computer":    str(computer or ""),
                "source_file": str(source_file or ""),
                "n":           int(n or 0),
            })
        self.finished.emit(out)


# ── Computer Normalisation dialog ─────────────────────────────────────────────

class _ComputerNormalisationDialog(QDialog):
    """Browse all Computer-field values grouped into machines.

    Each row is one machine of the dataset's HostIdentity.  The Variants
    column shows how many distinct raw strings belong to it; the Variant
    Details column lists them comma-separated (truncated); the Evidence
    column says why (rename, domain suffix, confirmed link) and lists open
    suggestions, which the context menu confirms or rejects.
    The Forwarded column flags rows that include events from a
    ForwardedEvents.evtx collector log — a single such file can inflate the
    distinct-Computer count by dozens because WEF preserves the original
    source machine in each forwarded event.

    *counts* is the raw aggregation: list[dict] with keys
        ``computer``, ``source_file``, ``n``.
    *on_filter_fn* is invoked with ``(variants: list[str])`` when the user
    chooses "Filter Events to This Computer" from the context menu.
    *on_identity_changed* is invoked after a suggestion is confirmed or
    rejected, so other views can re-read the grouping.
    """

    _HEADERS = [
        "Normalised Name", "Variants", "Events", "Source Files",
        "Forwarded?", "Variant Details", "Evidence",
    ]

    _BASE_QSS = """
        QDialog { background: #f5f0e8; }
        QLabel  { color: #1e1a14; font-size: 9pt; }
        QLineEdit {
            background: #faf7f2; color: #1e1a14;
            border: 1px solid #938464; border-radius: 3px;
            padding: 2px 6px; font-size: 9pt;
        }
        QLineEdit:focus { border-color: #73571c; }
        QComboBox {
            background: #faf7f2; color: #1e1a14;
            border: 1px solid #938464; border-radius: 3px;
            padding: 2px 6px; font-size: 9pt; min-width: 130px;
        }
        QComboBox QAbstractItemView {
            background: #faf7f2; color: #1e1a14;
            selection-background-color: #73571c;
        }
        QPushButton {
            background: #e4ddd3; color: #1e1a14;
            border: 1px solid #c4bba8; border-radius: 3px;
            padding: 3px 12px; font-size: 9pt;
        }
        QPushButton:hover    { background: #d6cdbf; }
        QPushButton:pressed  { background: #c4bba8; }
        QPushButton#okBtn {
            background: #73571c; color: #fffdf8;
            border: 1px solid #5a3e1e;
        }
        QPushButton#okBtn:hover   { background: #8a6c2e; }
        QPushButton#okBtn:pressed { background: #5a3e1e; }
        QTableWidget {
            background: #faf7f2; color: #1e1a14;
            border: 1px solid #c4bba8; gridline-color: #e0d8c4;
            font-size: 9pt; outline: none;
        }
        QTableWidget::item { padding: 1px 4px; }
        QTableWidget::item:selected {
            background: #73571c; color: #fffdf8;
        }
        QHeaderView::section {
            background: #e4ddd3; color: #1e1a14;
            border: none;
            border-bottom: 1px solid #c4bba8;
            padding: 3px 6px; font-size: 9pt; font-weight: bold;
        }
        QScrollBar:vertical { background: #f5f0e8; width: 8px; margin: 0; }
        QScrollBar::handle:vertical {
            background: #c4bba8; border-radius: 3px; min-height: 28px;
        }
        QScrollBar::handle:vertical:hover { background: #67594d; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
        QScrollBar:horizontal { background: #f5f0e8; height: 8px; margin: 0; }
        QScrollBar::handle:horizontal {
            background: #c4bba8; border-radius: 3px; min-width: 28px;
        }
        QScrollBar::handle:horizontal:hover { background: #67594d; }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
    """

    def __init__(self, identity, counts: list[dict], on_filter_fn=None,
                 on_identity_changed=None, parent=None) -> None:
        super().__init__(parent)
        self._on_filter_fn = on_filter_fn
        self._on_identity_changed = on_identity_changed
        self._identity = identity
        self._counts = counts
        self._all_rows:    list[dict] = self._build_rows(counts, identity)
        self._shown_rows:  list[dict] = list(self._all_rows)
        self._build_ui()
        self._apply_display_filters()

    # ── Aggregation ────────────────────────────────────────────────────────

    @staticmethod
    def _evidence_text(group, suggestions) -> str:
        from evtx_tool.core.host_identity import link_reason
        from evtx_tool.gui.models import apply_tz
        parts: list[str] = []
        for ln in group.links:
            reason = link_reason(ln, apply_tz)
            parts.append(f"confirmed: {reason}" if ln.state == "confirmed" else reason)
        for ln in suggestions:
            parts.append(f"suggested: {link_reason(ln, apply_tz)} ({ln.a} / {ln.b})")
        return "; ".join(dict.fromkeys(parts))

    @staticmethod
    def _build_rows(raw_rows: list[dict], identity) -> list[dict]:
        """Group (computer, source_file, n) tuples by host identity.

        One row per machine: names joined by a rename (EID 6011), a single
        domain suffix, or a confirmed suggestion.  This used to group by "the
        part before the first dot", which split a renamed machine in two and
        merged every IP of a /8 ("10.0.0.5" and "10.0.0.6" both became "10").

        Each output row carries:
          norm_name        — the machine's display name (its latest name)
          variants         — list[str] of raw Computer strings (originals)
          variant_counts   — dict[variant → event_count]
          source_files     — list[str] of basenames the variants appear in
          source_files_full— list[str] of FULL source paths (for filtering)
          forwarded        — True if any source_file is a ForwardedEvents log
          event_count      — sum of n across all (variant, source_file) entries
          evidence         — why the names are grouped, and open suggestions
          suggestions      — the open suggestion Links for this machine
        """
        import os as _os
        agg: dict[str, dict] = {}
        for r in raw_rows:
            comp = str(r.get("computer") or "")
            sf   = str(r.get("source_file") or "")
            n    = int(r.get("n") or 0)
            group = identity.group_of(comp)
            key  = "\x00".join(group.members)
            slot = agg.get(key)
            if slot is None:
                sugg = identity.suggestions_for(comp)
                slot = agg[key] = {
                    "norm_name":         group.display_name or "(unknown)",
                    "variants_set":      set(),
                    "variant_counts":    {},
                    "source_files_set":  set(),
                    "source_files_full": set(),
                    "forwarded":         False,
                    "event_count":       0,
                    "evidence":          _ComputerNormalisationDialog._evidence_text(group, sugg),
                    "suggestions":       sugg,
                }
            slot["variants_set"].add(comp)
            slot["variant_counts"][comp] = slot["variant_counts"].get(comp, 0) + n
            slot["source_files_full"].add(sf)
            if sf:
                slot["source_files_set"].add(_os.path.basename(sf))
            if _is_forwarded_source(sf):
                slot["forwarded"] = True
            slot["event_count"] += n

        out: list[dict] = []
        for slot in agg.values():
            variants_sorted = sorted(slot["variants_set"], key=lambda x: x.lower())
            out.append({
                "norm_name":         slot["norm_name"],
                "variants":          variants_sorted,
                "variant_count":     len(variants_sorted),
                "variant_counts":    slot["variant_counts"],
                "source_files":      sorted(slot["source_files_set"]),
                "source_files_full": sorted(slot["source_files_full"]),
                "source_file_count": len(slot["source_files_set"]),
                "forwarded":         slot["forwarded"],
                "event_count":       slot["event_count"],
                "evidence":          slot["evidence"],
                "suggestions":       slot["suggestions"],
            })
        # Sort: most variants first (so ambiguous / FQDN-vs-short rises to top)
        out.sort(key=lambda d: (-d["variant_count"], -d["event_count"],
                                 d["norm_name"]))
        return out

    # ── UI building ────────────────────────────────────────────────────────

    def _build_ui(self) -> None:
        self.setWindowTitle("Computer Normalisation")
        self.resize(1100, 600)
        self.setStyleSheet(self._BASE_QSS)
        self.setAttribute(Qt.WA_DeleteOnClose)

        root = QVBoxLayout(self)
        root.setContentsMargins(12, 10, 12, 10)
        root.setSpacing(8)

        # ── Filter row ─────────────────────────────────────────────────────
        frow = QHBoxLayout()
        frow.setSpacing(6)

        frow.addWidget(QLabel("Show:"))
        self._cmb_show = QComboBox()
        self._cmb_show.addItems([
            "All hosts",
            "Only hosts with multiple variants",
            "Only hosts in Forwarded logs",
            "Hide Forwarded-only hosts",
        ])
        self._cmb_show.currentIndexChanged.connect(self._apply_display_filters)
        frow.addWidget(self._cmb_show)

        frow.addWidget(QLabel("Search:"))
        self._txt_search = QLineEdit()
        self._txt_search.setPlaceholderText("hostname / variant / source file…")
        self._txt_search.setFixedWidth(220)
        self._txt_search.returnPressed.connect(self._apply_display_filters)
        frow.addWidget(self._txt_search)

        btn_apply = QPushButton("Apply")
        btn_apply.setFixedWidth(60)
        btn_apply.clicked.connect(self._apply_display_filters)
        frow.addWidget(btn_apply)

        btn_clear = QPushButton("Clear")
        btn_clear.setFixedWidth(60)
        btn_clear.clicked.connect(self._clear_filters)
        frow.addWidget(btn_clear)

        frow.addStretch()
        root.addLayout(frow)

        # ── Table ──────────────────────────────────────────────────────────
        self._tbl = QTableWidget(0, len(self._HEADERS))
        self._tbl.setHorizontalHeaderLabels(self._HEADERS)
        self._tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._tbl.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._tbl.setAlternatingRowColors(False)
        self._tbl.setSortingEnabled(True)
        self._tbl.verticalHeader().setVisible(False)
        self._tbl.verticalHeader().setDefaultSectionSize(22)
        hdr = self._tbl.horizontalHeader()
        hdr.setStretchLastSection(True)
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self._tbl.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tbl.customContextMenuRequested.connect(self._on_context_menu)
        root.addWidget(self._tbl, 1)

        # ── Summary bar ────────────────────────────────────────────────────
        self._lbl_summary = QLabel("")
        self._lbl_summary.setWordWrap(True)
        self._lbl_summary.setTextFormat(Qt.TextFormat.RichText)
        self._lbl_summary.setStyleSheet(
            "background:#faf7f2; border:1px solid #c4bba8;"
            " border-radius:3px; padding:4px 8px; color:#1e1a14;"
        )
        root.addWidget(self._lbl_summary)

        # ── Button row ─────────────────────────────────────────────────────
        brow = QHBoxLayout()
        brow.setSpacing(8)

        btn_export = QPushButton("Export CSV…")
        btn_export.clicked.connect(self._on_export_csv)
        brow.addWidget(btn_export)

        brow.addStretch()

        btn_close = QPushButton("Close")
        btn_close.setObjectName("okBtn")
        btn_close.setFixedWidth(80)
        btn_close.clicked.connect(self.close)
        brow.addWidget(btn_close)

        root.addLayout(brow)

    # ── Display logic ──────────────────────────────────────────────────────

    def _apply_display_filters(self) -> None:
        mode   = self._cmb_show.currentText() if hasattr(self, "_cmb_show") else "All hosts"
        needle = (self._txt_search.text().strip().lower()
                  if hasattr(self, "_txt_search") else "")
        shown: list[dict] = []
        for r in self._all_rows:
            if mode == "Only hosts with multiple variants" and r["variant_count"] < 2:
                continue
            if mode == "Only hosts in Forwarded logs" and not r["forwarded"]:
                continue
            if mode == "Hide Forwarded-only hosts":
                # Drop rows where EVERY source file is a ForwardedEvents log —
                # these are the most likely "extra" hosts inflating the count.
                _all_fwd = all(
                    _is_forwarded_source(sf) for sf in r["source_files_full"]
                ) if r["source_files_full"] else False
                if _all_fwd:
                    continue
            if needle:
                hay = " ".join([
                    r["norm_name"],
                    " ".join(r["variants"]),
                    " ".join(r["source_files"]),
                ]).lower()
                if needle not in hay:
                    continue
            shown.append(r)
        self._shown_rows = shown
        self._populate_table()
        self._update_summary()

    def _clear_filters(self) -> None:
        if hasattr(self, "_cmb_show"):
            self._cmb_show.setCurrentIndex(0)
        if hasattr(self, "_txt_search"):
            self._txt_search.clear()
        self._apply_display_filters()

    def _populate_table(self) -> None:
        tbl = self._tbl
        tbl.setSortingEnabled(False)
        tbl.setRowCount(0)
        for orig_row, r in enumerate(self._shown_rows):
            # Compact variant detail string (truncated)
            _vd_full = ", ".join(r["variants"])
            _vd_show = _vd_full if len(_vd_full) <= 100 else _vd_full[:97] + "…"
            cells = [
                r["norm_name"],
                str(r["variant_count"]),
                f"{r['event_count']:,}",
                str(r["source_file_count"]),
                "Yes" if r["forwarded"] else "No",
                _vd_show,
                r["evidence"],
            ]
            row = tbl.rowCount()
            tbl.insertRow(row)
            for c, text in enumerate(cells):
                if c in (1, 3):       # Variants / Source Files (int sort)
                    item = _NumericSortItem(text)
                    item.setData(Qt.ItemDataRole.UserRole,
                                 r["variant_count"] if c == 1 else r["source_file_count"])
                elif c == 2:          # Events (int sort, comma-formatted)
                    item = _NumericSortItem(text)
                    item.setData(Qt.ItemDataRole.UserRole, r["event_count"])
                else:
                    item = QTableWidgetItem(text)
                item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                if c == 0:
                    # Stash orig_row index for context-menu lookup.
                    item.setData(Qt.ItemDataRole.UserRole, orig_row)
                    if r["variant_count"] > 1:
                        item.setForeground(qc("#73571c"))   # highlight
                if c == 4 and r["forwarded"]:
                    item.setForeground(qc("#8a4800"))       # amber
                if c == 5:
                    # Full variant list as tooltip so truncation is non-lossy
                    item.setToolTip(_vd_full)
                if c == 6:
                    item.setToolTip(r["evidence"])
                    if r["suggestions"]:
                        item.setForeground(qc("#8a4800"))   # open suggestion
                tbl.setItem(row, c, item)
        tbl.setSortingEnabled(True)

    @rebuild_on_theme
    def _update_summary(self) -> None:
        total = len(self._all_rows)
        shown = len(self._shown_rows)
        multi = sum(1 for r in self._all_rows if r["variant_count"] > 1)
        fwd   = sum(1 for r in self._all_rows if r["forwarded"])
        total_events  = sum(r["event_count"] for r in self._all_rows)
        total_raw_vars = sum(r["variant_count"] for r in self._all_rows)
        html = (
            f"<span style='color:{tc('#1e1a14')};'>"
            f"Showing <b>{shown}</b> of <b>{total}</b> normalised host(s)"
            f"</span>"
            f"&ensp;—&ensp;<span style='color:{tc('#5a4030')};'>"
            f"<b>{total_raw_vars}</b> raw Computer string(s) collapsed&ensp;|"
            f"&ensp;<b>{multi}</b> with multiple variants&ensp;|"
            f"&ensp;<b>{fwd}</b> seen in Forwarded logs&ensp;|"
            f"&ensp;<b>{total_events:,}</b> event(s)"
            f"</span>"
        )
        bad = getattr(self._identity, "unreadable_renames", 0)
        if bad:
            html += (f"<br><span style='color:{tc('#8a4800')};'><b>{bad}</b> rename event(s) "
                     f"(EID 6011) could not be read, or do not rename the computer that logged them, "
                     f"and were not used for grouping.</span>")
        coll = getattr(self._identity, "collected_files", [])
        if coll:
            import html as _html
            import os as _os
            from evtx_tool.core.host_identity import MAX_LOCAL_NAMES
            shown = ", ".join(_html.escape(_os.path.basename(f)) for f in coll[:5])
            html += (f"<br><span style='color:{tc('#8a4800')};'><b>{len(coll)}</b> log file(s) hold more "
                     f"than {MAX_LOCAL_NAMES} host names, so they are treated as collected logs "
                     f"and suggest no shared-file links: {shown}"
                     f"{' …' if len(coll) > 5 else ''}</span>")
        if hasattr(self, "_lbl_summary"):
            self._lbl_summary.setText(html)

    # ── Context menu ───────────────────────────────────────────────────────

    def _on_context_menu(self, pos) -> None:
        from PySide6.QtWidgets import QMenu, QMessageBox
        from PySide6.QtGui     import QGuiApplication
        index = self._tbl.indexAt(pos)
        if not index.isValid():
            return
        self._tbl.selectRow(index.row())
        cell = self._tbl.item(index.row(), 0)
        if cell is None:
            return
        orig = cell.data(Qt.ItemDataRole.UserRole)
        if orig is None or not (0 <= orig < len(self._shown_rows)):
            return
        r = self._shown_rows[orig]

        menu = QMenu(self)
        menu.setStyleSheet(
            "QMenu { background:#2b2b2b; color:#e8e8e8; border:1px solid #555; }"
            "QMenu::item:selected { background:#4a6fa5; color:white; }"
            "QMenu::separator { height:1px; background:#555; margin:4px 8px; }"
        )

        act_n = menu.addAction(f"\U0001f4cb  Copy Normalised Name  ({r['norm_name']})")
        act_n.triggered.connect(lambda: QGuiApplication.clipboard().setText(r["norm_name"]))

        if r["variants"]:
            act_v = menu.addAction(f"\U0001f4cb  Copy All Variants  ({r['variant_count']})")
            act_v.triggered.connect(
                lambda: QGuiApplication.clipboard().setText("\n".join(r["variants"]))
            )

        if r["source_files"]:
            act_s = menu.addAction(
                f"\U0001f4cb  Copy Source Files  ({r['source_file_count']})"
            )
            act_s.triggered.connect(
                lambda: QGuiApplication.clipboard().setText("\n".join(r["source_files"]))
            )

        # Show variant breakdown popup with per-variant event counts.
        act_d = menu.addAction("\U0001f4cb  Show Variant Breakdown…")
        act_d.triggered.connect(lambda: self._show_variant_breakdown(r))

        if self._on_filter_fn and r["variants"]:
            menu.addSeparator()
            _vars = list(r["variants"])
            act_f = menu.addAction(
                f"\U0001f50d  Filter Events to This Computer  "
                f"({r['variant_count']} variant{'s' if r['variant_count'] != 1 else ''})"
            )
            act_f.triggered.connect(lambda: self._on_filter_fn(_vars))

        if r["suggestions"]:
            menu.addSeparator()
            for ln in r["suggestions"]:
                what = self._link_label(ln)
                act_c = menu.addAction(_menu_icon("check"), f"Confirm suggested link  ({what})")
                act_c.triggered.connect(lambda _=False, l=ln: self._confirm_link(l))
                act_r = menu.addAction(_menu_icon("x"), f"Reject suggested link  ({what})")
                act_r.triggered.connect(lambda _=False, l=ln: self._reject_link(l))

        menu.exec(self._tbl.viewport().mapToGlobal(pos))

    @staticmethod
    def _link_label(ln) -> str:
        from evtx_tool.core.host_identity import link_reason
        from evtx_tool.gui.models import apply_tz
        return f"{ln.a} = {ln.b}, {link_reason(ln, apply_tz)}"

    def _confirm_link(self, link) -> None:
        self._identity.confirm(link)
        self._identity_changed()

    def _reject_link(self, link) -> None:
        self._identity.reject(link)
        self._identity_changed()

    def _identity_changed(self) -> None:
        self._all_rows = self._build_rows(self._counts, self._identity)
        self._apply_display_filters()
        if self._on_identity_changed:
            self._on_identity_changed()

    def _show_variant_breakdown(self, r: dict) -> None:
        from PySide6.QtWidgets import QMessageBox
        lines = [f"Normalised:  {r['norm_name']}",
                 f"Total events: {r['event_count']:,}", ""]
        lines.append("Variants (raw Computer values):")
        for v in r["variants"]:
            n = r["variant_counts"].get(v, 0)
            disp = v if v else "(empty)"
            lines.append(f"  • {disp}  —  {n:,} event(s)")
        lines.append("")
        lines.append("Source files:")
        for sf in r["source_files"]:
            mark = "  (FORWARDED)" if _is_forwarded_source(sf) else ""
            lines.append(f"  • {sf}{mark}")
        QMessageBox.information(self, f"Variant Breakdown — {r['norm_name']}",
                                "\n".join(lines))

    # ── Export ─────────────────────────────────────────────────────────────

    def _on_export_csv(self) -> None:
        import csv
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Computer Normalisation",
            "computer_normalisation.csv", "CSV files (*.csv);;All files (*)"
        )
        if not path:
            return
        try:
            # Respect current sort order
            ordered: list[dict] = []
            for vis in range(self._tbl.rowCount()):
                cell = self._tbl.item(vis, 0)
                if cell is None:
                    continue
                orig = cell.data(Qt.ItemDataRole.UserRole)
                if orig is not None and 0 <= orig < len(self._shown_rows):
                    ordered.append(self._shown_rows[orig])
            if not ordered:
                ordered = list(self._shown_rows)

            with _export_open(path, newline="", encoding="utf-8-sig") as f:
                writer = _safe_csv_writer(f)
                writer.writerow([
                    "Normalised Name", "Variants", "Events",
                    "Source Files", "Forwarded?", "Variant Details",
                    "Source File Details", "Evidence",
                ])
                for r in ordered:
                    writer.writerow([
                        r["norm_name"],
                        r["variant_count"],
                        r["event_count"],
                        r["source_file_count"],
                        "Yes" if r["forwarded"] else "No",
                        " | ".join(r["variants"]),
                        " | ".join(r["source_files"]),
                        r["evidence"],
                    ])
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed",
                                 f"Could not write CSV:\n{exc}")
            return
        QMessageBox.information(self, "Export Complete",
                                f"Saved {len(ordered)} row(s) to:\n{path}")


# ── Add / Remove Columns dialog ───────────────────────────────────────────────

class AddRemoveColumnsDialog(QDialog):
    """
    Light-themed modal for managing which columns are shown and their order.

    Layout mirrors Windows Event Viewer:
      [Available cols]  [Add->/<-Remove]  [Displayed cols]  [Up/Down]
                                     [Restore Defaults]  [OK]  [Cancel]

    Uses the same palette/QSS isolation as EventTimeZoneDialog so the dark
    application theme does not bleed into the controls.
    """

    _DEFAULT_VISIBLE: list[int] = list(range(COL_DEFAULT_COUNT))  # 0-8

    # Extra QSS on top of the base cream QSS — styles the list widgets
    _EXTRA_QSS = """
        QListWidget {
            background: #faf7f2;
            color: #1e1a14;
            border: 1px solid #c4bba8;
            border-radius: 0px;
            outline: none;
            font-size: 9pt;
        }
        QListWidget::item {
            /* Zero vertical padding + minimal horizontal so text
               sits flush — no gap between rows or beside the border. */
            padding: 0px 2px;
            color: #1e1a14;
            background: transparent;
            border: none;
        }
        QListWidget::item:selected {
            background: #73571c;
            color: #fffdf8;
        }
        QListWidget::item:hover:!selected {
            background: #e0d8c4;
            color: #1e1a14;
        }
        QPushButton {
            background: #e4ddd3;
            color: #1e1a14;
            border: 1px solid #c4bba8;
            border-radius: 3px;
            padding: 4px 14px;
            min-height: 0;
            font-size: 9pt;
        }
        QPushButton:hover   { background: #ccc5b5; }
        QPushButton:pressed { background: #b8b0a0; }
        QPushButton:disabled { color: #67594d; background: #ede8df; border-color: #c4bba8; }
        QPushButton#okBtn {
            background: #73571c;
            color: #fffdf8;
            border: none;
            border-radius: 3px;
            padding: 4px 18px;
            font-weight: bold;
        }
        QPushButton#okBtn:hover   { background: #6b4e18; }
        QPushButton#okBtn:pressed { background: #5a3e10; }
        QPushButton#cancelBtn {
            background: #e4ddd3;
            color: #1e1a14;
            border: 1px solid #c4bba8;
            border-radius: 3px;
            padding: 4px 14px;
        }
        QPushButton#cancelBtn:hover { background: #ccc5b5; }
    """

    def __init__(self, visible_cols: list[int], parent=None):
        super().__init__(parent)
        self.setWindowTitle("Add/Remove Columns")
        self.setModal(True)
        self.setMinimumSize(660, 400)

        # Light theme (same isolation strategy as EventTimeZoneDialog)
        self.setPalette(EventTimeZoneDialog._make_light_palette())
        self.setStyleSheet(EventTimeZoneDialog._LIGHT_QSS + self._EXTRA_QSS)

        # ── Root layout ───────────────────────────────────────────────────────
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 12)
        root.setSpacing(10)

        # ── Middle row ────────────────────────────────────────────────────────
        mid = QHBoxLayout()
        mid.setSpacing(8)

        # Available columns (left)
        _avail_vbox = QVBoxLayout()
        _avail_vbox.setSpacing(4)
        _avail_lbl = QLabel("Available columns:")
        _avail_lbl.setStyleSheet("font-size:9pt; color:#1e1a14; background:transparent;")
        _avail_vbox.addWidget(_avail_lbl)
        self._list_avail = QListWidget()
        self._list_avail.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._list_avail.setUniformItemSizes(True)   # uniform row height = compact look
        self._list_avail.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._list_avail.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self._list_avail.itemDoubleClicked.connect(self._do_add)
        _avail_vbox.addWidget(self._list_avail)
        mid.addLayout(_avail_vbox, 2)

        # Add / Remove buttons (centre column)
        _btn_col = QVBoxLayout()
        _btn_col.setSpacing(6)
        _btn_col.addStretch()
        self._btn_add = QPushButton("Add  →")
        self._btn_add.clicked.connect(self._do_add)
        _btn_col.addWidget(self._btn_add)
        self._btn_remove = QPushButton("←  Remove")
        self._btn_remove.clicked.connect(self._do_remove)
        _btn_col.addWidget(self._btn_remove)
        _btn_col.addStretch()
        mid.addLayout(_btn_col)

        # Displayed columns (right)
        _disp_vbox = QVBoxLayout()
        _disp_vbox.setSpacing(4)
        _disp_lbl = QLabel("Displayed columns:")
        _disp_lbl.setStyleSheet("font-size:9pt; color:#1e1a14; background:transparent;")
        _disp_vbox.addWidget(_disp_lbl)
        self._list_disp = QListWidget()
        self._list_disp.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._list_disp.setUniformItemSizes(True)   # matches Available list row height
        self._list_disp.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._list_disp.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self._list_disp.itemDoubleClicked.connect(self._do_remove)
        _disp_vbox.addWidget(self._list_disp)
        mid.addLayout(_disp_vbox, 2)

        # Move Up / Move Down (far right)
        _move_col = QVBoxLayout()
        _move_col.setSpacing(6)
        _move_col.addSpacing(22)   # align with list (label height)
        self._btn_up = QPushButton("Move Up")
        self._btn_up.clicked.connect(self._do_move_up)
        _move_col.addWidget(self._btn_up)
        self._btn_dn = QPushButton("Move Down")
        self._btn_dn.clicked.connect(self._do_move_down)
        _move_col.addWidget(self._btn_dn)
        _move_col.addStretch()
        mid.addLayout(_move_col)

        root.addLayout(mid, 1)

        # ── Bottom row ────────────────────────────────────────────────────────
        _bot = QHBoxLayout()
        _bot.setSpacing(8)
        _btn_restore = QPushButton("Restore Defaults")
        _btn_restore.clicked.connect(self._do_restore)
        _bot.addWidget(_btn_restore)
        _bot.addStretch()
        _btn_ok = QPushButton("OK")
        _btn_ok.setObjectName("okBtn")
        _btn_ok.setDefault(True)
        _btn_ok.clicked.connect(self.accept)
        _btn_cancel = QPushButton("Cancel")
        _btn_cancel.setObjectName("cancelBtn")
        _btn_cancel.clicked.connect(self.reject)
        _bot.addWidget(_btn_ok)
        _bot.addWidget(_btn_cancel)
        root.addLayout(_bot)

        # Populate from current state
        self._populate(visible_cols)

    # ── List population ───────────────────────────────────────────────────────

    def _populate(self, visible_cols: list[int]) -> None:
        """Rebuild both list widgets from a visible_cols order list."""
        visible_set = set(visible_cols)

        self._list_disp.clear()
        for col_idx in visible_cols:
            item = QListWidgetItem(COLUMNS[col_idx])
            item.setData(Qt.ItemDataRole.UserRole, col_idx)
            self._list_disp.addItem(item)

        self._list_avail.clear()
        for col_idx in range(len(COLUMNS)):
            if col_idx not in visible_set:
                item = QListWidgetItem(COLUMNS[col_idx])
                item.setData(Qt.ItemDataRole.UserRole, col_idx)
                self._list_avail.addItem(item)

    # ── Slot: Add ─────────────────────────────────────────────────────────────

    def _do_add(self) -> None:
        """Move selected item from Available → Displayed."""
        sel = self._list_avail.selectedItems()
        if not sel:
            return
        item = sel[0]
        col_idx = item.data(Qt.ItemDataRole.UserRole)
        self._list_avail.takeItem(self._list_avail.row(item))
        new_item = QListWidgetItem(COLUMNS[col_idx])
        new_item.setData(Qt.ItemDataRole.UserRole, col_idx)
        self._list_disp.addItem(new_item)
        self._list_disp.setCurrentItem(new_item)

    # ── Slot: Remove ──────────────────────────────────────────────────────────

    def _do_remove(self) -> None:
        """Move selected item from Displayed → Available (sorted by col index)."""
        sel = self._list_disp.selectedItems()
        if not sel:
            return
        item = sel[0]
        col_idx = item.data(Qt.ItemDataRole.UserRole)
        self._list_disp.takeItem(self._list_disp.row(item))
        # Re-insert into Available in ascending column-index order
        new_item = QListWidgetItem(COLUMNS[col_idx])
        new_item.setData(Qt.ItemDataRole.UserRole, col_idx)
        insert_at = self._list_avail.count()
        for i in range(self._list_avail.count()):
            if self._list_avail.item(i).data(Qt.ItemDataRole.UserRole) > col_idx:
                insert_at = i
                break
        self._list_avail.insertItem(insert_at, new_item)
        self._list_avail.setCurrentItem(new_item)

    # ── Slot: Move Up / Down ──────────────────────────────────────────────────

    def _do_move_up(self) -> None:
        sel = self._list_disp.selectedItems()
        if not sel:
            return
        row = self._list_disp.row(sel[0])
        if row <= 0:
            return
        item = self._list_disp.takeItem(row)
        self._list_disp.insertItem(row - 1, item)
        self._list_disp.setCurrentRow(row - 1)

    def _do_move_down(self) -> None:
        sel = self._list_disp.selectedItems()
        if not sel:
            return
        row = self._list_disp.row(sel[0])
        if row >= self._list_disp.count() - 1:
            return
        item = self._list_disp.takeItem(row)
        self._list_disp.insertItem(row + 1, item)
        self._list_disp.setCurrentRow(row + 1)

    # ── Slot: Restore Defaults ────────────────────────────────────────────────

    def _do_restore(self) -> None:
        self._populate(self._DEFAULT_VISIBLE)

    # ── Result ────────────────────────────────────────────────────────────────

    def get_visible_cols(self) -> list[int]:
        """Return ordered list of logical column indices to display."""
        return [
            self._list_disp.item(i).data(Qt.ItemDataRole.UserRole)
            for i in range(self._list_disp.count())
        ]


# ── Export scope chooser ──────────────────────────────────────────────────────

class _FilterTargetDialog(QDialog):
    """
    Shown in separate-tabs mode when the user applies any filter.
    Lets them pick which open file tabs the filter should be applied to.
    """

    def __init__(self, file_tabs: dict, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Apply Filter To…")
        self.setWindowFlags(
            self.windowFlags() & ~Qt.WindowType.WindowContextHelpButtonHint
        )
        self.setMinimumWidth(340)

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Apply filter to:"))

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        inner = QWidget()
        inner_layout = QVBoxLayout(inner)
        inner_layout.setSpacing(4)

        self._checkboxes: list[tuple[str, QCheckBox]] = []
        for fp, state in file_tabs.items():
            if _is_pivot_tab_key(fp):
                continue
            cb = QCheckBox(state.display_name)
            cb.setToolTip(fp)
            cb.setChecked(True)
            inner_layout.addWidget(cb)
            self._checkboxes.append((fp, cb))
        inner_layout.addStretch()
        scroll.setWidget(inner)
        layout.addWidget(scroll)

        btn_row = QHBoxLayout()
        btn_all  = QPushButton("Select All")
        btn_none = QPushButton("Select None")
        btn_all.setFixedHeight(22)
        btn_none.setFixedHeight(22)
        btn_all.clicked.connect(lambda: [cb.setChecked(True)  for _, cb in self._checkboxes])
        btn_none.clicked.connect(lambda: [cb.setChecked(False) for _, cb in self._checkboxes])
        btn_row.addWidget(btn_all)
        btn_row.addWidget(btn_none)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        btns = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)

    def selected(self) -> list[str]:
        return [fp for fp, cb in self._checkboxes if cb.isChecked()]


class _AroundCustomDialog(QDialog):
    """Custom "Around this event" window: before and after the event, each a
    number and a unit, from 0 up to 365 days a side."""

    _UNITS = (("minutes", 60), ("hours", 3600), ("days", 86400))

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        from evtx_tool.core.time_window import MAX_SIDE
        self._max_side = MAX_SIDE
        self.setWindowTitle("Around This Event — Custom Window")
        self.setWindowFlags(
            self.windowFlags() & ~Qt.WindowType.WindowContextHelpButtonHint
        )
        self.setMinimumWidth(340)

        layout = QVBoxLayout(self)
        self._sides: list[tuple[QSpinBox, QComboBox]] = []
        for name in ("Before the event:", "After the event:"):
            row = QHBoxLayout()
            lbl = QLabel(name)
            lbl.setMinimumWidth(110)
            row.addWidget(lbl)
            spin = QSpinBox()
            spin.setRange(0, 525_600)
            spin.setValue(5)
            combo = QComboBox()
            combo.addItems([u for u, _ in self._UNITS])
            spin.valueChanged.connect(self._update_ok)
            combo.currentIndexChanged.connect(self._update_ok)
            row.addWidget(spin)
            row.addWidget(combo)
            row.addStretch()
            layout.addLayout(row)
            self._sides.append((spin, combo))

        self._lbl_limit = QLabel("Each side can be at most 365 days.")
        layout.addWidget(self._lbl_limit)

        btns = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        self._ok_button = btns.button(QDialogButtonBox.StandardButton.Ok)
        layout.addWidget(btns)
        self._update_ok()

    def _side(self, i: int) -> timedelta:
        spin, combo = self._sides[i]
        return timedelta(seconds=spin.value() * dict(self._UNITS)[combo.currentText()])

    def values(self) -> tuple[timedelta, timedelta]:
        return self._side(0), self._side(1)

    def _update_ok(self, *_args) -> None:
        ok = all(self._side(i) <= self._max_side for i in range(2))
        self._ok_button.setEnabled(ok)
        self._lbl_limit.setStyleSheet("" if ok else "color: #a01800;")


# Export formats: (key, label, one-line hint).  The hints say what each is
# for, and that the PDF is a summary report, not a full event dump.
_EXPORT_FORMATS: list[tuple[str, str, str]] = [
    ("html", "HTML report",
     "Opens in any web browser \u2014 summary and the events."),
    ("pdf",  "PDF report",
     "Printable summary report \u2014 counts, ATT&CK, IOCs and the first 500 events."),
    ("csv",  "CSV",
     "Spreadsheet (Excel, LibreOffice) \u2014 one row per event."),
    ("json", "JSON",
     "Full structured data \u2014 for scripts and other tools."),
    ("xml",  "XML",
     "Structured data \u2014 for tools that need XML."),
]
_EXPORT_FILTERS: dict[str, str] = {
    "html": "HTML Report (*.html)", "pdf": "PDF Report (*.pdf)",
    "csv": "CSV (*.csv)", "json": "JSON (*.json)", "xml": "XML (*.xml)",
}
# What each export path can write -- the same lists those paths offered before
# (the Save window filter for one file; the format prompt for one per source).
_EXPORT_FORMATS_FOR: dict[tuple[str, bool], tuple[str, ...]] = {
    ("normal", False): ("html", "pdf", "csv", "json", "xml"),
    ("normal", True):  ("csv", "json", "html", "xml"),
    ("jm", False):     ("html", "csv", "json", "xml"),
    ("jm", True):      ("csv", "json", "html", "xml"),
}
_EXPORT_FORMAT_KEY = "export_format"        # QSettings("EventHawk", "GUI")


def _export_save_path(parent, title: str, fmt: str,
                      allowed: tuple[str, ...] = ()) -> tuple[str, str]:
    """Save dialog offering *fmt*; returns (path, format), ("", fmt) if cancelled.

    A name typed with the extension of another format this export can write
    (``report.csv`` while HTML is chosen) is taken at its word, as export has
    always inferred the format from the extension.  A name with no such
    extension gets *fmt*'s.  When the extension has to be appended, the Save
    dialog never saw the final name, so it could not ask about replacing an
    existing file -- that question is asked here.
    """
    while True:
        # Offer a name: the box used to be empty.
        _name = f"EventHawk_export_{time.strftime('%Y%m%d_%H%M%S')}.{fmt}"
        path, _ = QFileDialog.getSaveFileName(parent, title, _name, _EXPORT_FILTERS[fmt])
        if not path:
            return "", fmt
        typed = os.path.splitext(path)[1].lstrip(".").lower()
        if typed in (allowed or (fmt,)):
            return path, typed
        if not path.lower().endswith("." + fmt):
            path += "." + fmt
            if os.path.exists(path):
                reply = QMessageBox.question(
                    parent, "Replace File?",
                    f"{os.path.basename(path)} already exists in\n{os.path.dirname(path)}\n\n"
                    "Replace it?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if reply != QMessageBox.StandardButton.Yes:
                    continue          # back to the Save window for another name
        return path, fmt


class _ExportScopeDialog(QDialog):
    """
    Clean export-scope chooser with four radio-button options:

      • Export Current View   — whatever is visible/filtered in the active tab
      • Export All Combined   — all events merged into one output file
      • Export All Separate   — one output file per source EVTX file
      • Export Specific Files — user picks which source files to include

    When "Specific Files" is chosen the dialog reveals a scrollable checklist
    of all loaded source files.
    """

    def __init__(
        self,
        all_file_paths: list[str],
        active_file: str | None,
        view_mode: str,
        total_events: int,
        parent=None,
        backend: str = "normal",
        view_filtered: bool = False,
    ):
        super().__init__(parent)
        self.setWindowTitle("Export")
        self.setMinimumWidth(440)
        self._backend = backend if backend in ("normal", "jm") else "normal"
        self._all_file_paths = all_file_paths
        self._scope = "combined"       # default
        self._file_checks: list[tuple[QCheckBox, str]] = []

        from .theme import COLORS

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        # ── Title ─────────────────────────────────────────────────────────
        title = QLabel("Choose what to export:")
        font = title.font()
        font.setBold(True)
        font.setPointSize(font.pointSize() + 1)
        title.setFont(font)
        root.addWidget(title)

        # ── Radio buttons ─────────────────────────────────────────────────
        from PySide6.QtWidgets import QRadioButton, QButtonGroup, QScrollArea, QGroupBox

        self._btn_grp = QButtonGroup(self)

        active_name = os.path.basename(active_file) if active_file else "current view"
        n_files = len(all_file_paths)

        self._rb_view = QRadioButton(
            f"Current view  —  {active_name} (with active filters)"
        )
        self._rb_combined = QRadioButton(
            f"All files combined  —  {total_events:,} events, {n_files} file(s)"
        )
        self._rb_separate = QRadioButton(
            f"All files separate  —  one output file per source ({n_files} file(s))"
        )
        self._rb_specific = QRadioButton("Specific files  —  choose below")

        for i, rb in enumerate([self._rb_view, self._rb_combined,
                                  self._rb_separate, self._rb_specific]):
            self._btn_grp.addButton(rb, i)
            root.addWidget(rb)

        # With a filter on, offer what the analyst is looking at; "All files"
        # was preselected even then and exported everything (audit UX-7).
        (self._rb_view if view_filtered else self._rb_combined).setChecked(True)

        # ── File checklist (revealed when "Specific" is chosen) ────────────
        self._files_box = QGroupBox("Select files to export:")
        files_layout = QVBoxLayout(self._files_box)
        files_layout.setSpacing(3)
        files_layout.setContentsMargins(8, 8, 8, 8)

        # Filter by file name: with hundreds of collected logs, scrolling for
        # one host's Security.evtx is not workable.  Hidden rows keep their tick.
        self._inp_file_search = QLineEdit()
        self._inp_file_search.setPlaceholderText("Filter files by name\u2026")
        self._inp_file_search.setClearButtonEnabled(True)
        self._inp_file_search.textChanged.connect(self._apply_file_filter)
        files_layout.addWidget(self._inp_file_search)
        self._lbl_file_count = QLabel()
        files_layout.addWidget(self._lbl_file_count)

        scroll = QScrollArea()
        self._file_scroll = scroll
        scroll.setWidgetResizable(True)
        scroll.setFixedHeight(min(180, 32 * max(1, len(all_file_paths))))
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        inner = QWidget()
        inner_layout = QVBoxLayout(inner)
        inner_layout.setSpacing(2)
        inner_layout.setContentsMargins(0, 0, 0, 0)

        # Shift+click ticks or unticks a range in one go (see eventFilter):
        # the anchor is the last row clicked or toggled with Space.
        self._anchor: int | None = None
        for fp in all_file_paths:
            chk = QCheckBox(os.path.basename(fp))
            chk.setChecked(True)
            chk.setToolTip(fp)
            chk.toggled.connect(self._update_file_count)
            chk.setProperty("_export_row", len(self._file_checks))   # O(1) row lookup
            chk.installEventFilter(self)
            inner_layout.addWidget(chk)
            self._file_checks.append((chk, fp))

        scroll.setWidget(inner)
        files_layout.addWidget(scroll)
        self._lbl_range_tip = QLabel("Click a file, then Shift+click another to tick or untick all between.")
        self._lbl_range_tip.setStyleSheet(f"color: {COLORS['text_dim']}; font-size: 8pt;")
        self._lbl_range_tip.setToolTip(
            "Mouse: click ticks or unticks one file; Shift+click gives every shown file\n"
            "between the last click and this one the same state.\n"
            "Keyboard: Up/Down move, Space ticks or unticks, Shift+Up/Down carry the\n"
            "tick to the next file, Ctrl+A ticks every shown file.")
        files_layout.addWidget(self._lbl_range_tip)

        # Select All / None mini-buttons inside the box
        mini_row = QHBoxLayout()
        btn_all_files = QPushButton("All")
        btn_all_files.setMaximumWidth(50)
        btn_all_files.clicked.connect(lambda: [c.setChecked(True) for c, _ in self._file_checks])
        btn_none_files = QPushButton("None")
        btn_none_files.setMaximumWidth(55)
        btn_none_files.clicked.connect(lambda: [c.setChecked(False) for c, _ in self._file_checks])
        mini_row.addWidget(btn_all_files)
        mini_row.addWidget(btn_none_files)
        self._btn_select_shown = QPushButton("Select shown")
        self._btn_select_shown.clicked.connect(lambda: self._tick_shown(True))
        self._btn_clear_shown = QPushButton("Clear shown")
        self._btn_clear_shown.clicked.connect(lambda: self._tick_shown(False))
        mini_row.addWidget(self._btn_select_shown)
        mini_row.addWidget(self._btn_clear_shown)
        mini_row.addStretch()
        files_layout.addLayout(mini_row)

        # How the selected files are written.
        self._rb_specific_one = QRadioButton("Into one file")
        self._rb_specific_each = QRadioButton("One file per EVTX")
        self._specific_grp = QButtonGroup(self)
        self._specific_grp.addButton(self._rb_specific_one)
        self._specific_grp.addButton(self._rb_specific_each)
        self._rb_specific_one.setChecked(True)
        out_row = QHBoxLayout()
        out_row.addWidget(self._rb_specific_one)
        out_row.addWidget(self._rb_specific_each)
        out_row.addStretch()
        files_layout.addLayout(out_row)
        self._update_file_count()

        self._files_box.setVisible(False)
        root.addWidget(self._files_box)

        # ── Format ────────────────────────────────────────────────────────
        # Chosen here instead of in the Save window's "Save as type" list (or
        # a second prompt for one file per source).  Only the formats the
        # chosen backend and scope can write are enabled; the others stay
        # visible, greyed, with the reason in their tooltip.
        self._fmt_box = QGroupBox("Format:")
        fmt_lay = QVBoxLayout(self._fmt_box)
        fmt_lay.setContentsMargins(8, 8, 8, 8)
        fmt_lay.setSpacing(4)
        fmt_row = QHBoxLayout()
        fmt_row.setSpacing(14)
        self._fmt_grp = QButtonGroup(self)
        self._fmt_buttons: dict[str, QRadioButton] = {}
        for i, (key, label, _hint) in enumerate(_EXPORT_FORMATS):
            rb = QRadioButton(label)
            self._fmt_grp.addButton(rb, i)
            self._fmt_buttons[key] = rb
            fmt_row.addWidget(rb)
        fmt_row.addStretch()
        fmt_lay.addLayout(fmt_row)
        # One line, never wrapped: a wrapped label's height depends on its
        # width and the window is not resized when the text changes, so a
        # two-line hint (PDF's) was cut off.  Unwrapped, the layout widens the
        # dialog to fit it; see _fit_hint_width.
        self._lbl_fmt_hint = QLabel()
        fmt_lay.addWidget(self._lbl_fmt_hint)
        root.addWidget(self._fmt_box)
        try:
            self._fmt_pref = str(QSettings("EventHawk", "GUI").value(_EXPORT_FORMAT_KEY, "html") or "html")
        except Exception:
            self._fmt_pref = "html"
        self._fmt_grp.idToggled.connect(self._on_fmt_toggled)
        # Remember only a format the user picked: a fallback forced by the
        # scope (PDF -> HTML in Juggernaut) must not replace their choice.
        self._fmt_picked = False
        self._fmt_grp.buttonClicked.connect(lambda _b: setattr(self, "_fmt_picked", True))
        for _rb in (self._rb_view, self._rb_combined, self._rb_separate,
                    self._rb_specific, self._rb_specific_one, self._rb_specific_each):
            _rb.toggled.connect(lambda _on: self._refresh_formats())
        self._refresh_formats()

        # ── OK / Cancel ───────────────────────────────────────────────────
        root.addSpacing(4)
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        btn_ok = QPushButton("Export")
        btn_ok.setDefault(True)
        btn_ok.setMinimumWidth(80)
        btn_ok.clicked.connect(self._on_ok)
        btn_cancel = QPushButton("Cancel")
        btn_cancel.setMinimumWidth(70)
        btn_cancel.clicked.connect(self.reject)
        btn_row.addWidget(btn_ok)
        btn_row.addWidget(btn_cancel)
        root.addLayout(btn_row)

        # Wire visibility of file list
        self._rb_specific.toggled.connect(self._files_box.setVisible)
        self._rb_specific.toggled.connect(lambda _: self.adjustSize())

        # Apply theme styles
        self.setStyleSheet(f"""
            QDialog {{ background: {COLORS['bg_panel']}; color: {COLORS['text']}; }}
            QLabel  {{ color: {COLORS['text']}; font-size: 9pt; }}
            QRadioButton {{ color: {COLORS['text']}; font-size: 9pt; spacing: 6px; }}
            QCheckBox {{ color: {COLORS['text']}; font-size: 9pt; spacing: 4px; }}
            QCheckBox::indicator {{ width: 13px; height: 13px; }}
            QGroupBox {{
                color: {COLORS['text']}; border: 1px solid {COLORS['border']};
                border-radius: 4px; margin-top: 8px; padding-top: 10px;
                font-size: 9pt; font-weight: bold;
            }}
            QGroupBox::title {{ subcontrol-origin: margin; left: 8px; padding: 0 4px; }}
            QPushButton {{
                background: {COLORS['bg_header']}; color: {COLORS['text']};
                border: 1px solid {COLORS['border']}; border-radius: 3px;
                padding: 4px 12px; font-size: 9pt;
            }}
            QPushButton:hover {{ background: {COLORS.get('accent', '#73571c')}; color: white; }}
            QScrollArea {{ border: none; background: transparent; }}
        """)

    def _on_ok(self) -> None:
        bid = self._btn_grp.checkedId()
        self._scope = ["view", "combined", "separate", "specific"][bid]
        if self._scope == "specific" and not self.selected_files():
            from PySide6.QtWidgets import QMessageBox
            QMessageBox.warning(self, "No Files Selected",
                                "Please check at least one file to export.")
            return
        if self._fmt_picked:
            try:
                QSettings("EventHawk", "GUI").setValue(_EXPORT_FORMAT_KEY, self.selected_format())
            except Exception:
                pass
        self.accept()

    # ── Format choice ─────────────────────────────────────────────────────

    def _writes_one_per_source(self) -> bool:
        return (self._rb_separate.isChecked()
                or (self._rb_specific.isChecked() and self._rb_specific_each.isChecked()))

    def available_formats(self) -> tuple[str, ...]:
        """Formats the current backend and scope can write."""
        return _EXPORT_FORMATS_FOR[(self._backend, self._writes_one_per_source())]

    def _refresh_formats(self) -> None:
        avail = self.available_formats()
        where = "Juggernaut Mode" if self._backend == "jm" else "one file per source"
        for key, label, hint in _EXPORT_FORMATS:
            rb = self._fmt_buttons[key]
            rb.setEnabled(key in avail)
            rb.setToolTip(hint if key in avail else
                          f"{label} isn\u2019t available for {where} \u2014 "
                          "use HTML for a report.")
        cur = next((k for k, rb in self._fmt_buttons.items() if rb.isChecked()), None)
        if cur not in avail:
            # Prefer the remembered choice; otherwise the first available.
            want = self._fmt_pref if self._fmt_pref in avail else avail[0]
            self._fmt_buttons[want].setChecked(True)
        self._update_fmt_hint()

    def _on_fmt_toggled(self, _id: int, on: bool) -> None:
        if on:
            self._update_fmt_hint()

    def _update_fmt_hint(self) -> None:
        key = self.selected_format()
        self._lbl_fmt_hint.setText(next(h for k, _l, h in _EXPORT_FORMATS if k == key))

    def _fit_hint_width(self) -> None:
        """Make room for the widest hint, so picking a format never resizes the box.

        Also give the radio buttons that sit in a tight row a few pixels past
        their size hint.  The app stylesheet draws a ticked indicator 2 px
        smaller than an unticked one (1 px border instead of 2 px), and a
        button measures its size hint once, while it may be ticked -- so a
        button that starts ticked is 2 px short once another is picked, and
        loses its last letter ("CSV" drawn as "CSv", "Into one file" as
        "Into one fil").
        """
        lab = self._lbl_fmt_hint
        lab.ensurePolished()
        fm = lab.fontMetrics()
        lab.setMinimumWidth(max(fm.horizontalAdvance(h) for _k, _l, h in _EXPORT_FORMATS) + 4)
        for rb in (*self._fmt_buttons.values(), self._rb_specific_one, self._rb_specific_each):
            rb.ensurePolished()
            rb.setMinimumWidth(rb.sizeHint().width() + 4)

    def showEvent(self, event) -> None:  # noqa: N802
        # Fonts are final here (the dialog's stylesheet is set last in __init__).
        self._fit_hint_width()
        super().showEvent(event)

    def selected_format(self) -> str:
        """'html' | 'pdf' | 'csv' | 'json' | 'xml' -- always one the scope can write."""
        cid = self._fmt_grp.checkedId()
        return _EXPORT_FORMATS[cid][0] if cid >= 0 else self.available_formats()[0]

    def selected_scope(self) -> str:
        """Returns 'view' | 'combined' | 'separate' | 'specific'."""
        return self._scope

    def selected_files(self) -> list:
        """The full paths ticked, in list order (only meaningful for 'specific').
        A set gave a different file order on every run (Gemini audit 6-16)."""
        return [fp for chk, fp in self._file_checks if chk.isChecked()]

    def specific_separate(self) -> bool:
        """'Specific files': True = one output per EVTX, False = one combined file."""
        return self._rb_specific_each.isChecked()

    def _apply_file_filter(self, text: str) -> None:
        needle = text.strip().lower()
        for chk, fp in self._file_checks:
            chk.setHidden(bool(needle) and needle not in os.path.basename(fp).lower())
        self._update_file_count()

    def _tick_shown(self, checked: bool) -> None:
        for chk, _fp in self._file_checks:
            if not chk.isHidden():
                chk.setChecked(checked)
        self._update_file_count()

    def _update_file_count(self, *_args) -> None:
        if getattr(self, "_bulk", False):
            return
        shown = sum(1 for chk, _ in self._file_checks if not chk.isHidden())
        self._lbl_file_count.setText(
            f"{shown} of {len(self._file_checks)} shown, "
            f"{len(self.selected_files())} selected")

    # ── Ranges and keyboard ───────────────────────────────────────────────
    #
    # One kind of selection only: the tick (= will be exported).  A range is
    # applied to the rows the filter shows; hidden rows keep their tick.

    _ROW_EVENTS = (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonDblClick,
                   QEvent.Type.MouseButtonRelease, QEvent.Type.KeyPress)

    def _shown_rows(self) -> list[int]:
        return [i for i, (c, _fp) in enumerate(self._file_checks) if not c.isHidden()]

    def _set_range(self, a: int, b: int, checked: bool) -> None:
        lo, hi = sorted((a, b))
        self._bulk = True             # one count update at the end, not one per row
        try:
            for i in range(lo, hi + 1):
                c = self._file_checks[i][0]
                if not c.isHidden():
                    c.setChecked(checked)
        finally:
            self._bulk = False
        self._update_file_count()

    def eventFilter(self, obj, event) -> bool:  # noqa: N802
        # Every row is watched, and rows get many events (paint, resize, ...):
        # leave everything but clicks and key presses at once, and find the
        # row from its property, so thousands of files stay fast.
        et = event.type()
        if et not in self._ROW_EVENTS:
            return super().eventFilter(obj, event)
        i = obj.property("_export_row") if isinstance(obj, QCheckBox) else None
        if i is None or i >= len(self._file_checks) or self._file_checks[i][0] is not obj:
            return super().eventFilter(obj, event)
        if et != QEvent.Type.KeyPress:
            if event.button() != Qt.MouseButton.LeftButton:
                return super().eventFilter(obj, event)
            if not obj.hitButton(event.position().toPoint()):
                return super().eventFilter(obj, event)    # blank part of the row: as before
            shift = bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier)
            if shift and et == QEvent.Type.MouseButtonDblClick:
                # The second press of a quick double Shift+click: the first one
                # already applied the range, so it must not toggle this row too.
                return True
            anchor = self._anchor
            if (shift and anchor is not None and anchor != i
                    and not self._file_checks[anchor][0].isHidden()):
                # Every shown row from the anchor to here takes the anchor's
                # state: None, click file 1, Shift+click file 10 = those 10.
                # (An anchor the filter hides counts as none: its state is
                # not on screen.)
                if et == QEvent.Type.MouseButtonPress:
                    self._set_range(anchor, i, self._file_checks[anchor][0].isChecked())
                    self._anchor = i
                    obj.setFocus()
                return True
            if et == QEvent.Type.MouseButtonPress:
                self._anchor = i          # a plain click ticks / unticks as before
            return False
        key, mods = event.key(), event.modifiers()
        if key == Qt.Key.Key_A and mods == Qt.KeyboardModifier.ControlModifier:
            self._tick_shown(True)
            return True
        if key in (Qt.Key.Key_Up, Qt.Key.Key_Down):
            shown = self._shown_rows()
            if not shown:
                return False
            pos = shown.index(i) if i in shown else 0
            nxt = shown[max(0, pos - 1)] if key == Qt.Key.Key_Up else shown[min(len(shown) - 1, pos + 1)]
            if mods & Qt.KeyboardModifier.ShiftModifier:
                # Carry this row's tick on to the next one; a Shift+click
                # afterwards ranges from where this ended.
                self._file_checks[nxt][0].setChecked(obj.isChecked())
                self._anchor = nxt
            target = self._file_checks[nxt][0]
            target.setFocus()
            self._file_scroll.ensureWidgetVisible(target)
            return True
        if key == Qt.Key.Key_Space:
            self._anchor = i              # the checkbox toggles itself
        return super().eventFilter(obj, event)


# ── Main Window ───────────────────────────────────────────────────────────────

class _CustomColumnWorker(QThread):
    """Computes a custom column's values off the GUI thread."""
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, parent=None):
        super().__init__(parent)
        self._fn = fn
        self._cancelled = False

    def cancel(self) -> None:
        """Ask the computation to stop (Exit, a new dataset); *fn* polls it."""
        self._cancelled = True

    def is_cancelled(self) -> bool:
        return self._cancelled

    def run(self) -> None:
        try:
            self.done.emit(self._fn())
        except Exception as exc:          # surfaced to the user, never swallowed
            logger.exception("custom column computation failed")
            self.failed.emit(str(exc))


def fit_rect_to_screen(x: int, y: int, w: int, h: int,
                       ax: int, ay: int, aw: int, ah: int, margin: int = 24):
    """Geometry for a window (x, y, w, h) so it fits the available screen area
    (ax, ay, aw, ah): shrunk to at most the area less *margin* on each side,
    and moved inside it.  A window that already fits is returned unchanged."""
    max_w, max_h = max(200, aw - 2 * margin), max(150, ah - 2 * margin)
    if w <= aw and h <= ah and x >= ax and y >= ay and x + w <= ax + aw and y + h <= ay + ah:
        return x, y, w, h
    nw, nh = min(w, max_w), min(h, max_h)
    nx = min(max(x, ax + margin), ax + aw - nw - margin)
    ny = min(max(y, ay + margin), ay + ah - nh - margin)
    if w > max_w:
        nx = ax + (aw - nw) // 2
    if h > max_h:
        ny = ay + (ah - nh) // 2
    return nx, ny, nw, nh


class _FitWindowsToScreen(QObject):
    """App-wide: a window opened larger than its screen is fitted to it.

    Several tool windows were sized for a big monitor (Logon Sessions 1340,
    WiFi 1400, System Activity 1450 px wide; the profile editor 740 px tall)
    and opened past the edges of a 1366x768 or 1280x720 laptop screen, with
    their buttons out of reach.  Runs once per window, on its first show.
    """

    def eventFilter(self, obj, event):  # noqa: N802
        if event.type() == QEvent.Type.Show and isinstance(obj, (QDialog, QMainWindow)) \
                and obj.isWindow() and not obj.property("_eh_fitted"):
            obj.setProperty("_eh_fitted", True)
            try:
                scr = obj.screen()
                if scr is not None:
                    a = scr.availableGeometry()
                    g = obj.frameGeometry() if obj.isVisible() else obj.geometry()
                    x, y, w, h = fit_rect_to_screen(g.x(), g.y(), obj.width(), obj.height(),
                                                    a.x(), a.y(), a.width(), a.height())
                    if (w, h) != (obj.width(), obj.height()):
                        obj.resize(w, h)
                    if (x, y) != (g.x(), g.y()):
                        obj.move(x, y)
            except RuntimeError:
                pass
        return False


class _ElidedCellTooltip(QObject):
    """A cell whose text is cut off shows its full text on hover.

    Long values (notes, paths, command lines) were clipped with "…" and could
    be read only by dragging the column wider.  A cell with a tooltip of its
    own keeps it.
    """

    def eventFilter(self, obj, event):  # noqa: N802
        if event.type() != QEvent.Type.ToolTip:
            return False
        view = obj.parent()
        if not isinstance(view, QAbstractItemView):
            return False
        try:
            idx = view.indexAt(event.pos())
            if not idx.isValid() or idx.data(Qt.ItemDataRole.ToolTipRole):
                return False
            text = idx.data(Qt.ItemDataRole.DisplayRole)
            if text is None:
                return False
            text = str(text)
            rect = view.visualRect(idx)
            if view.fontMetrics().horizontalAdvance(text) + 14 <= rect.width():
                return False
            from PySide6.QtWidgets import QToolTip
            QToolTip.showText(event.globalPos(), text if len(text) <= 3000 else text[:3000] + "\u2026",
                              view, rect)
            return True
        except RuntimeError:
            return False


def _name_for_assistive_tech(w, refresh: bool = False) -> None:
    """WCAG 4.1.2: a control a screen reader cannot name is unusable to its
    user.  Icon-only buttons (sidebar, refresh, close tab, "..." browse) and
    unlabelled boxes take their tooltip -- or a text box its placeholder --
    as accessible name, unless the code gave them one.  Re-derived when the
    tooltip changes (the Brief/Bookmark buttons change theirs)."""
    try:
        from PySide6.QtWidgets import QAbstractButton, QAbstractSpinBox, QComboBox as _QCB, QLineEdit as _QLE
        if not isinstance(w, (QAbstractButton, _QLE, _QCB, QAbstractSpinBox)):
            return
        auto = bool(w.property("_eh_auto_name"))
        if w.accessibleName() and not (refresh and auto):
            return
        name = ""
        if isinstance(w, QAbstractButton):
            if w.text().strip(" .…&"):
                return                         # its text is its name
            name = w.toolTip()
            if not name and isinstance(w.parent(), _QLE):
                # The x Qt puts in a text box with a clear button.
                name = "Clear text"
                w.setToolTip(name)
        elif isinstance(w, _QLE):
            name = w.placeholderText() or w.toolTip()
        else:
            name = w.toolTip()
        name = " ".join(str(name).split())[:140]
        if name:
            w.setAccessibleName(name)
            w.setProperty("_eh_auto_name", True)
    except RuntimeError:
        pass


class _CalmTables(QObject):
    """App-wide: tables draw no grid lines unless View > Grid Lines is on,
    and every item view shows the full text of a clipped cell on hover.

    The tool windows each turned the grid on, which drew a line at every
    row AND column boundary -- the "divider lines" that made dense tables
    hard to read.  Alternating row shading carries the eye along a row;
    an analyst who prefers the grid turns it on for every table at once.
    """

    grid_on = False

    def __init__(self, parent=None):
        super().__init__(parent)
        self._tips = _ElidedCellTooltip(self)

    def eventFilter(self, obj, event):  # noqa: N802
        et = event.type()
        if et == QEvent.Type.Polish or et == QEvent.Type.ToolTipChange:
            _name_for_assistive_tech(obj, et == QEvent.Type.ToolTipChange)
        if event.type() == QEvent.Type.Polish and isinstance(obj, QAbstractItemView):
            vp = obj.viewport()
            if vp is not None and not vp.property("_eh_tips"):
                vp.setProperty("_eh_tips", True)
                vp.installEventFilter(self._tips)
            if isinstance(obj, QTableView):
                if obj.showGrid() != _CalmTables.grid_on:
                    obj.setShowGrid(_CalmTables.grid_on)
                if not obj.alternatingRowColors():
                    obj.setAlternatingRowColors(True)
        return False


def set_grid_lines(app, on: bool) -> None:
    """View > Grid Lines: every table, open now or later."""
    _CalmTables.grid_on = bool(on)
    for w in app.allWidgets():
        if isinstance(w, QTableView):
            w.setShowGrid(_CalmTables.grid_on)


def install_calm_tables(app) -> None:
    if app is None or getattr(app, "_eh_calm_tables", None) is not None:
        return
    f = _CalmTables(app)
    app.installEventFilter(f)
    app._eh_calm_tables = f


def install_fit_windows_to_screen(app) -> None:
    """Install _FitWindowsToScreen once (not on headless test platforms,
    whose virtual screen is far smaller than any real one)."""
    if app is None or getattr(app, "_eh_fit_filter", None) is not None:
        return
    if QApplication.platformName() in ("offscreen", "minimal"):
        return
    f = _FitWindowsToScreen(app)
    app.installEventFilter(f)
    app._eh_fit_filter = f


class _OnEnabled(QObject):
    """Call *callback* whenever *widget* becomes enabled (and *on_disabled*,
    if given, whenever it becomes disabled)."""

    def __init__(self, widget: QWidget, callback, on_disabled=None):
        super().__init__(widget)
        self._cb = callback
        self._off = on_disabled
        widget.installEventFilter(self)

    def eventFilter(self, obj, event):  # noqa: N802
        if event.type() == QEvent.Type.EnabledChange:
            cb = self._cb if obj.isEnabled() else self._off
            if cb is not None:
                try:
                    cb()
                except RuntimeError:
                    pass
        return False


class _IocColumnFitter(QObject):
    """IOC tables: the value keeps room to be read.  The other columns had
    fixed widths (395 px together), so on a laptop-width pane the stretching
    Value column was left ~45 px ("255.2...").  Now First/Last Seen give way
    first, down to the date (the time of day elides, the tooltip and the
    events still have it), and only then does the value narrow."""

    VALUE_MIN, TIME_MAX, TIME_MIN = 160, 140, 84

    @classmethod
    def install(cls, tbl) -> None:
        f = cls(tbl)
        tbl.viewport().installEventFilter(f)
        tbl._ioc_col_fitter = f          # keep it alive with the table
        f.fit()

    def fit(self) -> None:
        tbl = self.parent()
        try:
            fixed = tbl.columnWidth(1) + tbl.columnWidth(4)
            spare = tbl.viewport().width() - fixed - self.VALUE_MIN
        except RuntimeError:
            return
        t = max(self.TIME_MIN, min(self.TIME_MAX, spare // 2))
        for c in (2, 3):
            if tbl.columnWidth(c) != t:
                tbl.setColumnWidth(c, t)

    def eventFilter(self, obj, event):  # noqa: N802
        if event.type() == QEvent.Type.Resize:
            self.fit()
        return False


def _wrap_summary(label) -> None:
    """A summary line above an analysis table wraps instead of setting the
    pane's minimum width.  Unwrapped, the IOC summary (a sentence plus two
    buttons) made its tab 660 px wide the first time it was shown: the
    splitter pushed Event Detail left and never gave the width back."""
    from PySide6.QtWidgets import QSizePolicy
    label.setWordWrap(True)
    label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
    label.setMinimumWidth(120)


def _make_wrap_name_delegate(tree):
    """Item delegate for the file list's name column: the row is as tall as
    its wrapped name.  Qt's own size hint ignores wrapping when the tree has
    a stylesheet with item padding, so a long name wrapped inside a one-line
    row and its second line was cut off with an ellipsis."""
    from PySide6.QtCore import QRect, QSize
    from PySide6.QtGui import QColor
    from PySide6.QtWidgets import QStyle, QStyledItemDelegate, QStyleOptionViewItem

    # Measured and painted with the same rules, so a wrapped name always fits
    # the row it was measured for (Qt's painter wrapped differently and clipped).
    # Lines break at spaces and after hyphens; inside a word only when that
    # one word is wider than the column ("LessPrivilegedAppContainer").
    import re as _re
    _WORD = int(Qt.TextFlag.TextWordWrap)
    _ANY = int(Qt.TextFlag.TextWordWrap | Qt.TextFlag.TextWrapAnywhere)

    def _layout(text, width, fm):
        """(text to draw, flags).  A word wider than the column gets break
        points at its capitals (LessPrivileged|App|Container); only if a piece
        is still too wide does the line break anywhere."""
        def fit(part):
            return fm.horizontalAdvance(part + "-") <= width
        out = []
        for tok in _re.split(r"(\s+|-)", text):
            if tok and not tok.isspace() and tok != "-" and not fit(tok):
                tok = _re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "\u200b", tok)
            out.append(tok)
        shown = "".join(out)
        for piece in _re.split(r"[\s\u200b-]+", shown):
            if piece and not fit(piece):
                return shown, _ANY
        return shown, _WORD

    class _D(QStyledItemDelegate):
        _PAD_W, _PAD_H = 16, 8           # QTreeWidget::item { padding: 4px 8px }

        def paint(self, painter, option, index):
            if index.column() != 0:
                return super().paint(painter, option, index)
            opt = QStyleOptionViewItem(option)
            self.initStyleOption(opt, index)
            text = opt.text
            opt.text = ""                 # background, selection, hover: the style draws them
            style = opt.widget.style() if opt.widget is not None else QApplication.style()
            style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)
            fg = index.data(Qt.ItemDataRole.ForegroundRole)
            colour = fg.color() if hasattr(fg, "color") else QColor(COLORS["text"])
            painter.save()
            painter.setFont(opt.font)
            painter.setPen(colour)
            r = option.rect.adjusted(self._PAD_W // 2, self._PAD_H // 2, -self._PAD_W // 2, -self._PAD_H // 2)
            shown, flags = _layout(text, r.width(), opt.fontMetrics)
            painter.drawText(r, int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter) | flags, shown)
            painter.restore()

        def sizeHint(self, option, index):  # noqa: N802
            base = super().sizeHint(option, index)
            if index.column() != 0:
                return base
            text = str(index.data() or "")
            depth, parent = 0, index.parent()
            while parent.isValid():
                depth, parent = depth + 1, parent.parent()
            # Top-level rows are not indented when the root has no branch marks.
            levels = depth + (1 if tree.rootIsDecorated() else 0)
            width = tree.header().sectionSize(0) - self._PAD_W - tree.indentation() * levels
            if width <= 20 or not text:
                return base
            # The item's own font: an open file's name is bold, and bold is
            # wider, so a name that fits one line in the regular weight can
            # need two (measured in the regular font, the second line was cut).
            opt = QStyleOptionViewItem(option)
            self.initStyleOption(opt, index)
            fm = opt.fontMetrics
            shown, flags = _layout(text, width, fm)
            r = fm.boundingRect(QRect(0, 0, width, 10_000), flags, shown)
            return QSize(base.width(), max(base.height(), r.height() + self._PAD_H))

    return _D(tree)


class _FileQueueList(QListWidget):
    """The queued inputs: long paths elided in the middle, a hint while empty."""

    _HINT = "Drop .evtx files or folders here"

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setWordWrap(False)

    def paintEvent(self, event) -> None:  # noqa: N802
        super().paintEvent(event)
        if self.count():
            return
        p = QPainter(self.viewport())
        p.setPen(QColor(COLORS["text_muted"]))
        f = QFont(self.font())
        f.setPointSizeF(max(f.pointSizeF(), 8.0))
        p.setFont(f)
        p.drawText(self.viewport().rect().adjusted(8, 0, -8, 0),
                   int(Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap), self._HINT)
        p.end()


class _DropOverlay(QWidget):
    """Drop-zone highlight shown over the window while files are dragged in."""

    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.hide()

    def show_over(self, widget: QWidget) -> None:
        self.setGeometry(widget.rect())
        self.raise_()
        self.show()

    def paintEvent(self, event) -> None:  # noqa: N802
        from PySide6.QtGui import QPen
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor(122, 92, 30, 40))
        pen = QPen(QColor(COLORS["accent"]), 3, Qt.PenStyle.DashLine)
        p.setPen(pen)
        p.drawRoundedRect(self.rect().adjusted(12, 12, -12, -12), 10, 10)
        f = p.font(); f.setPointSize(16); f.setBold(True); p.setFont(f)
        p.setPen(QColor(COLORS["accent"]))
        p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Drop EVTX files or folders")
        p.end()


def _qt_alive(w) -> bool:
    """True while the Qt object behind *w* still exists (a closed window is deleted)."""
    try:
        w.objectName()
        return True
    except RuntimeError:
        return False

class MainWindow(QMainWindow):
    """
    Main application window.
    All parsing runs in ParseWorker(QThread) — GUI never freezes.
    """

    def __init__(self, initial_paths: list[str] | None = None):
        super().__init__()
        self.setWindowTitle("EventHawk  v2.0")
        self.resize(1420, 860)
        self.setMinimumSize(900, 600)
        install_fit_windows_to_screen(QApplication.instance())
        install_calm_tables(QApplication.instance())


        # ── Live state (set after parse finishes) ──────────────────────────
        self._events:         list[dict]  = []
        self._attack_summary: dict | None = None
        self._iocs:           dict | None = None
        self._chains:         list        = []
        self._worker:         ParseWorker | None = None
        self._analysis_runner: AnalysisRunner | None = None
        # IOC pivot map: (category_key, value) → frozenset[record_id].
        # Built in _on_analysis_finished; cleared when analysis restarts.
        # category_key matches the keys in the ioc_types list in _refresh_iocs_tab.
        self._ioc_pivot_map: dict[tuple[str, str], frozenset] = {}
        # Bookmark storage — session-scoped.
        # _bookmarked_keys uses (source_file, record_id) composite key so that events
        # with the same record_id from different files are distinguished in merge mode.
        self._bookmarks: list[dict] = []
        self._bookmarked_keys: set[tuple[str, int]] = set()
        # RA session filter tracking — L1 fix: explicit init so the attribute
        # is always present and _clear_ra_filter_if_active() can safely reference
        # it without relying on getattr's default-value fallback.
        self._ra_filter_active: bool = False
        self._ra_dlg = None
        # Computer Normalisation dialog tracking (single instance, JM async).
        self._computer_norm_dlg = None
        # Which Computer names are one machine; built on first use per dataset.
        self._host_identity_cache = None
        # JM around tabs waiting for their first load to select the anchor.
        self._around_anchor_pending: dict = {}
        self._computer_norm_jm_req_id: int = 0
        self._computer_norm_jm_workers: list = []
        # Detail-pane render cache: skip re-building HTML when the same event
        # and display mode are re-selected.  Key: (record_id, source_file, full_mode).
        self._last_detail_key: tuple | None = None
        self._parse_start_ts: float = 0.0
        self._metadata:       dict        = {}   # field → {value → count}


        # ── ATT&CK tactic filter state ──────────────────────────────────────
        self._active_tactic_filter:    str | None = None   # lowercase tactic name
        self._active_technique_filter: str | None = None   # lowercase TID or None

        # ── Advanced filter state ────────────────────────────────────────────
        self._adv_filter_cfg:  dict | None = None   # last-used FilterDialog config
        # Profiles in the live view: set by Apply Profiles (and after a parse,
        # from the profiles ticked when Parse was clicked).  A profile that is
        # only ticked does not filter.  The view is always the Advanced Filter
        # AND these profiles; they never filter the parse itself.
        self._applied_profiles: list[str] = []

        # ── Column header dropdown filter state ─────────────────────────────
        # col_idx → (mode, values) where mode in {"include", "exclude"}.
        # "include" means "keep only rows whose value is in values".
        # "exclude" means "drop rows whose value is in values".
        # An entry exists only while a non-trivial filter is active on the column.
        # Column filters per tab (key: _filter_tab_key()), then per column:
        # (mode, values, quick-filter key).  A filter belongs to the tab it was
        # set in; it used to be one window-wide dict that every tab shared.
        self._col_filters: dict[str, dict[int, tuple[str, list[str], str]]] = {}

        # ── Per-file tab/tree state ───────────────────────────────────────────
        self._view_mode: str = "merged"                   # "merged" or "separate"
        self._per_file_data: dict[str, dict] = {}         # filepath → {events, search_cache}
        self._file_tabs: dict[str, FileTabState] = {}     # filepath → tab state
        self._active_file_tab: str | None = None          # filepath of current tab
        self._analysis_scope: str = "file"                # "file" or "all"

        # ── Timezone display state ───────────────────────────────────────────
        self._tz_mode:              str = "local"        # "local"|"utc"|"specific"|"custom"
        self._tz_specific:          str = "Asia/Kolkata" # IANA name for "specific" mode
        self._tz_custom_offset_min: int = 330            # signed minutes (+330 = +05:30)

        # ── Column visibility state ──────────────────────────────────────────
        # Ordered list of column indices currently shown (default = first 9)
        self._visible_cols: list[int] = list(range(COL_DEFAULT_COUNT))

        # ── Event detail pane mode ────────────────────────────────────────────
        # True = Full (all fields shown);  False = Brief (header block only)
        self._detail_full_mode: bool = True

        # ── Left panel collapse state ────────────────────────────────────────
        self._panel_open:         bool   = True
        self._panel_stored_width: int    = 290
        self._panel_anim:         object = None   # keep QPropertyAnimation alive

        # ── Build UI ───────────────────────────────────────────────────────
        self._build_menu()
        self._build_central()
        self._build_status_bar()
        self._connect_signals()

        # Pre-populate profiles list
        self._refresh_profiles()

        # Watch profiles directories for auto-refresh
        self._profile_watcher = QFileSystemWatcher(self)
        self._profile_watcher_timer = QTimer(self)
        self._profile_watcher_timer.setSingleShot(True)
        self._profile_watcher_timer.setInterval(500)  # 500ms debounce
        self._profile_watcher_timer.timeout.connect(self._refresh_profiles)
        self._profile_watcher.directoryChanged.connect(
            lambda _: self._profile_watcher_timer.start()
        )
        self._setup_profile_watcher()

        # Pre-load any paths passed on launch
        # Drag and drop of .evtx files and folders onto the window.
        self.setAcceptDrops(True)
        self._drop_overlay = _DropOverlay(self)

        if initial_paths:
            for p in initial_paths:
                self._add_path(p)

        self._build_case_dock()
        self._restore_layout()
        self._set_status("Ready")

    # =========================================================================
    # MENU BAR
    # =========================================================================

    def _build_menu(self) -> None:
        mb = self.menuBar()

        # ── File ──────────────────────────────────────────────────────────
        fm = mb.addMenu("File")
        a = fm.addAction("Add File(s)...")
        a.setShortcut(QKeySequence("Ctrl+O"))
        a.triggered.connect(self._on_add_files)

        a = fm.addAction("Add Directory...")
        a.setShortcut(QKeySequence("Ctrl+Shift+O"))
        a.triggered.connect(self._on_add_dir)

        # Recently added files and folders: a case is usually reopened.
        self._recent_menu = fm.addMenu("Open Recent")
        self._recent_menu.setToolTipsVisible(True)
        self._recent_menu.aboutToShow.connect(self._populate_recent_menu)

        fm.addSeparator()
        self._act_export = fm.addAction("Export Events...")
        self._act_export.setShortcut(QKeySequence("Ctrl+S"))
        self._act_export.setEnabled(False)
        self._act_export.triggered.connect(self._on_export_clicked)

        fm.addSeparator()
        a = fm.addAction("New Case")
        a.setToolTip("Start a new case: notes on events, IOCs, chains, sessions and processes")
        a.triggered.connect(lambda: (self._show_case_dock(), self._case_dock.new_case()))
        a = fm.addAction("Open Case…")
        a.triggered.connect(lambda: (self._show_case_dock(), self._case_dock._on_open()))
        a = fm.addAction("Save Case As…")
        a.triggered.connect(lambda: (self._show_case_dock(), self._case_dock._on_save_as()))
        a = fm.addAction("Show Case Panel")
        a.triggered.connect(self._show_case_dock)

        fm.addSeparator()
        a = fm.addAction("Exit")
        a.setShortcut(QKeySequence("Ctrl+Q"))
        a.triggered.connect(self.close)

        # ── Tools ─────────────────────────────────────────────────────────
        tm = mb.addMenu("Tools")
        a = tm.addAction("View Logon Sessions\u2026")
        a.setToolTip("Browse all logon sessions, view durations and types, filter events to a session")
        a.triggered.connect(self._on_show_logon_sessions)

        a = tm.addAction("WiFi History\u2026")
        a.setToolTip("Browse WiFi connection/disconnection history from WLAN-AutoConfig events")
        a.triggered.connect(self._on_show_wifi_history)

        a = tm.addAction("Remote Assistance Sessions\u2026")
        a.setToolTip(
            "Browse Remote Assistance, Remote Help, RDP, and Quick Assist sessions "
            "reconstructed from Windows event logs"
        )
        a.triggered.connect(self._on_show_remote_assist)

        a = tm.addAction("System Activity\u2026")
        a.setToolTip(
            "When each computer was on, screen on or off, asleep, hibernating, shut down "
            "or locked, with the events that prove each period"
        )
        a.triggered.connect(self._on_show_system_activity)

        a = tm.addAction("Process Dossier…")
        a.setToolTip("Find a process and see its tree, its full details and everything it did")
        a.triggered.connect(self._on_show_process_dossier)

        a = tm.addAction("Network Provenance…")
        a.setToolTip("Which process looked up which name (Sysmon 22), then connected to which address (Sysmon 3)")
        a.triggered.connect(self._on_show_net_provenance)

        a = tm.addAction("Persistence…")
        a.setToolTip("Everything installed or changed to run again after a reboot or logon: services, scheduled "
                     "tasks, accounts, autostart registry, WMI, drivers, Startup folder, BITS")
        a.triggered.connect(self._on_show_persistence)

        a = tm.addAction("Computer Normalisation\u2026")
        a.setToolTip(
            "Group the Computer names that belong to one machine (renames, FQDN and "
            "short name), with the evidence for each; flag computers introduced by "
            "ForwardedEvents.evtx (Windows Event Forwarding) so they can be excluded "
            "from host counts"
        )
        a.triggered.connect(self._on_show_computer_norm)

        tm.addSeparator()
        self._act_ps_extract = tm.addAction("PowerShell History\u2026")
        self._act_ps_extract.setToolTip(
            "Export PowerShell artifacts — commands and scripts executed"
        )
        self._act_ps_extract.setEnabled(False)
        self._act_ps_extract.triggered.connect(self._on_ps_extract)

        tm.addSeparator()
        a = tm.addAction("Clear Results")
        a.triggered.connect(self._clear_results)

        tm.addSeparator()
        a = tm.addAction("Baseline Analysis (Sentinel)...")
        a.setToolTip("Differential EVTX log analysis — compare target against a known-good baseline")
        a.triggered.connect(self._launch_sentinel)

        # ── View: time zone, timestamp precision, theme ───────────────────
        view_menu = mb.addMenu("View")
        view_menu.setToolTipsVisible(True)
        tz_act = view_menu.addAction("Time Zone\u2026")
        tz_act.setToolTip("Configure how event timestamps are displayed")
        tz_act.triggered.connect(self._on_timezone_action)

        # ── Timestamp precision ────────────────────────────────────────────
        # Fractional-second precision for displayed timestamps.  Off (Seconds)
        # by default; the underlying value is stored at full precision so this
        # is display-only and applies live with no re-parse.
        from PySide6.QtGui import QActionGroup
        prec_menu = view_menu.addMenu("Timestamp Precision")
        prec_menu.setToolTip(
            "Fractional-second precision for displayed timestamps "
            "(connect/disconnect times and WiFi session durations)"
        )
        try:
            _saved_prec = int(QSettings("EventHawk", "GUI").value("ts_precision_digits", 0) or 0)
        except (ValueError, TypeError):
            _saved_prec = 0
        if _saved_prec not in (0, 3, 6):
            _saved_prec = 0
        set_ts_precision(_saved_prec)
        self._prec_group = QActionGroup(self)
        self._prec_group.setExclusive(True)
        for _label, _d in (("Seconds", 0), ("Milliseconds", 3), ("Microseconds", 6)):
            _act = prec_menu.addAction(_label)
            _act.setCheckable(True)
            _act.setChecked(_d == _saved_prec)
            _act.setData(_d)
            self._prec_group.addAction(_act)
            _act.triggered.connect(lambda _checked=False, dd=_d: self._on_ts_precision_changed(dd))

        # ── Theme ──────────────────────────────────────────────────────────
        # Light (warm cream) or Dark.  Applies live and is remembered.
        from .theme import current_theme, add_theme_listener
        theme_menu = view_menu.addMenu("Theme")
        theme_menu.setToolTip("Switch between the light and dark colour themes")
        self._theme_group = QActionGroup(self)
        self._theme_group.setExclusive(True)
        for _label, _name in (("Light", "light"), ("Dark", "dark")):
            _act = theme_menu.addAction(_label)
            _act.setCheckable(True)
            _act.setChecked(_name == current_theme())
            self._theme_group.addAction(_act)
            _act.triggered.connect(lambda _checked=False, nn=_name: self._on_theme_changed(nn))
        add_theme_listener(self._on_theme_applied)
        from .theme import remove_theme_listener
        _listener = self._on_theme_applied
        self.destroyed.connect(lambda *_a: remove_theme_listener(_listener))

        # ── Keyboard shortcuts with no menu item of their own ─────────────
        for _keys, _slot in (("Ctrl+Shift+F", self._on_advanced_filter_clicked),
                             ("Ctrl+B", self._shortcut_bookmark),
                             ("Ctrl+\\", lambda: self._toggle_left_panel())):
            _sc = QShortcut(QKeySequence(_keys), self)
            _sc.activated.connect(_slot)

        # The analysis tabs beside the event detail: on by default, remembered.
        view_menu.addSeparator()
        self._act_analysis_panel = view_menu.addAction("Analysis Panel")
        self._act_analysis_panel.setCheckable(True)
        self._act_analysis_panel.setChecked(True)
        self._act_analysis_panel.setShortcut(QKeySequence("Ctrl+Shift+A"))
        self._act_analysis_panel.setToolTip("ATT&CK, IOCs, Chains and Bookmarks beside the event detail")
        self._act_analysis_panel.toggled.connect(self._set_analysis_panel_visible)
        if self._persist_layout_enabled():
            try:
                if not QSettings("EventHawk", "GUI").value("analysis_panel_visible", True, type=bool):
                    QTimer.singleShot(0, lambda: self._set_analysis_panel_visible(False))
            except Exception:
                pass

        # Grid lines between cells: off by default (calm), one switch for all.
        view_menu.addSeparator()
        self._act_grid = view_menu.addAction("Grid Lines")
        self._act_grid.setCheckable(True)
        self._act_grid.setToolTip("Lines between the cells of every table")
        _grid = False
        if self._persist_layout_enabled():
            try:
                _grid = QSettings("EventHawk", "GUI").value("grid_lines", False, type=bool)
            except Exception:
                _grid = False
        self._act_grid.setChecked(bool(_grid))
        self._act_grid.toggled.connect(self._on_grid_lines)
        if _grid:
            QTimer.singleShot(0, lambda: self._on_grid_lines(True))

        # ── Help ──────────────────────────────────────────────────────────
        hm = mb.addMenu("Help")
        a = hm.addAction("Keyboard Shortcuts")
        a.setShortcut(QKeySequence("Ctrl+/"))
        a.triggered.connect(self._show_shortcuts)
        hm.addSeparator()
        a = hm.addAction("About EventHawk")
        a.triggered.connect(self._on_about)
        a = hm.addAction("Open Log Folder")
        a.setToolTip("Open the folder holding EventHawk's log files")
        a.triggered.connect(self._open_log_folder)
        self._act_open_log_folder = a


    # =========================================================================
    # CENTRAL WIDGET (3-panel splitter)
    # =========================================================================

    def _build_central(self) -> None:
        root_splitter = QSplitter(Qt.Orientation.Horizontal)
        root_splitter.setChildrenCollapsible(False)

        # Left: filter panel wrapped with a collapse-toggle button on its right edge
        left_wrapper = self._build_left_wrapper()

        # Right side: vertical splitter (events table | detail + analysis)
        right_splitter = QSplitter(Qt.Orientation.Vertical)
        right_splitter.setChildrenCollapsible(False)

        top_panel = self._build_events_panel()
        bottom_panel = self._build_bottom_panel()

        right_splitter.addWidget(top_panel)
        right_splitter.addWidget(bottom_panel)
        right_splitter.setSizes([540, 300])
        self._right_splitter = right_splitter
        # The events table takes extra height; the detail/analysis strip keeps
        # its size, so a short laptop screen still shows a useful number of rows.
        right_splitter.setStretchFactor(0, 1)
        right_splitter.setStretchFactor(1, 0)

        root_splitter.addWidget(left_wrapper)
        root_splitter.addWidget(right_splitter)
        # 270 panel + 16 toggle button = 286 for the left wrapper
        root_splitter.setSizes([306, 1114])

        self.setCentralWidget(root_splitter)

        # Restore saved open/collapsed state after the window geometry is settled
        QTimer.singleShot(50, self._restore_panel_state)

    # =========================================================================
    # LEFT PANEL WRAPPER  (filter panel + collapse toggle)
    # =========================================================================

    def _build_left_wrapper(self) -> QWidget:
        """
        Thin QWidget that holds the filter panel and a 16-px collapse/expand
        toggle button at its right edge.  The toggle button is always visible;
        only the scroll area animates in/out.

        The WRAPPER's maximumWidth is animated (not the inner scroll area's),
        so the QSplitter sees the size change and expands the right panel.
        """
        wrapper = QWidget()
        # While open the panel never gets narrower than its controls (it used
        # to shrink with the window and clip its own buttons on a laptop
        # screen); folded, it is just the toggle strip.
        wrapper.setMinimumWidth(self._PANEL_OPEN_MIN_WIDTH)
        self._left_panel_wrapper = wrapper   # stored for animation

        hbox = QHBoxLayout(wrapper)
        hbox.setContentsMargins(0, 0, 0, 0)
        hbox.setSpacing(0)

        # ── Filter panel ──────────────────────────────────────────────────
        self._left_panel_scroll = self._build_left_panel()
        self._left_panel_scroll.setMinimumWidth(0)  # let the layout shrink it when wrapper collapses
        # No explicit maximumWidth on the scroll area — the wrapper's maxWidth drives sizing
        hbox.addWidget(self._left_panel_scroll)

        # ── Collapse / expand toggle button (right edge of left panel) ────
        self._btn_panel_toggle = QPushButton()
        # 24 px with a 16 px amber arrow when folded: the 16 px strip with a
        # faint 12 px arrow was easy to miss, and the panel looked stuck.
        self._btn_panel_toggle.setFixedWidth(self._RAIL_WIDTH)
        self._btn_panel_toggle.setAccessibleName("Show or hide the side panel")
        self._btn_panel_toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_panel_toggle.setSizePolicy(
            QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding
        )
        self._btn_panel_toggle.setToolTip("Collapse / expand filter panel")
        self._btn_panel_toggle.setStyleSheet(f"""
            QPushButton {{
                background: {COLORS['bg_panel']};
                color: {COLORS['text_dim']};
                border: none;
                border-left: 1px solid {COLORS['border']};
                border-radius: 0;
                font-size: 7pt;
                padding: 0;
                min-height: 0;
            }}
            QPushButton:hover {{
                background: {COLORS['bg_header']};
                color: {COLORS['text']};
            }}
            QPushButton:pressed {{
                background: {COLORS['bg_main']};
                color: {COLORS['accent_hover']};
            }}
        """)
        self._btn_panel_toggle.clicked.connect(lambda: self._toggle_left_panel())
        hbox.addWidget(self._btn_panel_toggle)
        self._sync_panel_toggle_icon()

        return wrapper

    # =========================================================================
    # LEFT PANEL
    # =========================================================================

    def _build_left_panel(self) -> QWidget:
        """Set-up panel: inputs, profiles, analysis options, Parse.

        Laid out for a laptop screen first: no separator rules (spacing does
        the grouping), settings that only matter for one option appear with
        that option (the Hayabusa path), and the parse progress appears once a
        parse starts.  Every widget keeps its attribute name.
        """
        from .icons import set_icon

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        container = QWidget()
        container.setObjectName("leftPanel")
        layout = QVBoxLayout(container)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(6)

        def _section(title: str, first: bool = False) -> None:
            if not first:
                layout.addSpacing(10)
            layout.addWidget(_section_label(title))

        def _icon_button(name: str, tip: str) -> QPushButton:
            b = QPushButton()
            set_icon(b, name)
            b.setToolTip(tip)
            b.setFixedWidth(30)
            return b

        # ── FILES ─────────────────────────────────────────────────────────
        _section("Files", first=True)

        self._file_list = _FileQueueList()
        self._file_list.setMaximumHeight(96)
        self._file_list.setSpacing(0)
        self._file_list.setToolTip("Files and folders to parse")
        layout.addWidget(self._file_list)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(6)
        btn_add_files = QPushButton("Add files")
        self._btn_add_files = btn_add_files
        set_icon(btn_add_files, "file-plus")
        btn_add_files.setToolTip("Add .evtx files  (Ctrl+O)")
        btn_add_files.clicked.connect(self._on_add_files)
        btn_add_dir = QPushButton("Add folder")
        set_icon(btn_add_dir, "folder-plus")
        btn_add_dir.setToolTip("Add every .evtx file in a folder  (Ctrl+Shift+O)")
        btn_add_dir.clicked.connect(self._on_add_dir)
        btn_clear_files = _icon_button("x", "Clear the file list and the parsed results")
        btn_clear_files.clicked.connect(self._on_clear_files)
        btn_row.addWidget(btn_add_files, 1)
        btn_row.addWidget(btn_add_dir, 1)
        btn_row.addWidget(btn_clear_files)
        layout.addLayout(btn_row)

        # ── PROFILES ──────────────────────────────────────────────────────
        _section("Profiles")

        prof_top = QHBoxLayout()
        prof_top.setSpacing(6)
        self._profile_combo = CheckableComboBox(placeholder="No profile")
        self._profile_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self._profile_combo.setMinimumContentsLength(8)
        self._profile_combo.setToolTip(
            "Tick the profiles to use, then Apply.\n"
            "The list stays open while you tick."
        )
        btn_refresh = _icon_button("refresh", "Reload profiles from disk")
        btn_refresh.clicked.connect(self._refresh_profiles)
        prof_top.addWidget(self._profile_combo, 1)
        prof_top.addWidget(btn_refresh)
        layout.addLayout(prof_top)

        prof_btn_row = QHBoxLayout()
        prof_btn_row.setSpacing(6)
        # Explicit apply — profiles do NOT auto-apply on toggle.  The user ticks
        # the profiles they want, then clicks Apply so a single filter pass runs.
        # Works in BOTH Juggernaut and normal mode WITHOUT re-parsing the logs.
        self._btn_apply_profiles = QPushButton("Apply")
        set_icon(self._btn_apply_profiles, "check")
        self._btn_apply_profiles.setToolTip(
            "Apply the ticked profiles to the parsed events.\n"
            "Filters in place — the logs are not parsed again."
        )
        self._btn_apply_profiles.clicked.connect(self._on_apply_profiles_clicked)
        btn_all = QPushButton("All")
        btn_all.setToolTip("Tick every profile")
        btn_all.clicked.connect(self._select_all_profiles)
        btn_none = QPushButton("None")
        btn_none.setToolTip("Untick every profile")
        btn_none.clicked.connect(self._select_no_profiles)
        btn_new_profile = _icon_button("plus", "New profile")
        btn_new_profile.clicked.connect(self._on_new_profile)
        self._btn_edit_profile = _icon_button(
            "pencil",
            "Edit or view the selected profile\n"
            "(a built-in profile can be copied to a new custom profile)",
        )
        self._btn_edit_profile.clicked.connect(self._on_edit_profile)
        prof_btn_row.addWidget(self._btn_apply_profiles, 1)
        prof_btn_row.addWidget(btn_all)
        prof_btn_row.addWidget(btn_none)
        prof_btn_row.addWidget(btn_new_profile)
        prof_btn_row.addWidget(self._btn_edit_profile)
        layout.addLayout(prof_btn_row)

        # ── ANALYSIS ──────────────────────────────────────────────────────
        _section("Analysis")
        self._chk_attack   = QCheckBox("ATT&&CK Mapping")
        self._chk_attack.setChecked(True)
        self._chk_attack.setToolTip("Tag events with MITRE ATT&CK tactics and techniques")
        self._chk_ioc      = QCheckBox("IOC Extraction")
        self._chk_ioc.setToolTip("Pull IPs, domains, hashes, processes, users and more out of the events")
        self._chk_correlate = QCheckBox("Correlation Engine")
        self._chk_correlate.setToolTip("Link related events into attack chains")
        self._chk_hayabusa  = QCheckBox("Hayabusa Rules")
        self._chk_hayabusa.setToolTip(
            "Run Hayabusa sigma-based threat detection rules against the loaded EVTX files.\n"
            "Hayabusa is a free, open-source Windows event log fast-forensics tool.\n"
            "Requires the Hayabusa executable — set its path with Browse.\n"
            "Download: https://github.com/Yamato-Security/hayabusa/releases"
        )
        for _chk in (self._chk_attack, self._chk_ioc, self._chk_correlate, self._chk_hayabusa):
            layout.addWidget(_chk)

        # Hayabusa binary path: shown with the Hayabusa option, since it only
        # matters when that is ticked.
        self._hayabusa_box = QWidget()
        hayabusa_row = QHBoxLayout(self._hayabusa_box)
        hayabusa_row.setContentsMargins(22, 0, 0, 0)
        hayabusa_row.setSpacing(6)
        self._lbl_hayabusa_path = QLabel("Not configured")
        self._lbl_hayabusa_path.setStyleSheet(f"font-size: 8pt; color: {COLORS['text_dim']};")
        self._btn_hayabusa_path = QPushButton("Browse…")
        self._btn_hayabusa_path.setToolTip(
            "Select the Hayabusa executable (hayabusa.exe or hayabusa on Linux/macOS).\n\n"
            "Hayabusa is a standalone .exe — download the latest release from:\n"
            "  github.com/Yamato-Security/hayabusa/releases\n\n"
            "After selecting, the path is saved automatically for future sessions."
        )
        self._btn_hayabusa_path.clicked.connect(self._pick_hayabusa_path)
        hayabusa_row.addWidget(self._lbl_hayabusa_path, 1)
        hayabusa_row.addWidget(self._btn_hayabusa_path)
        layout.addWidget(self._hayabusa_box)
        self._hayabusa_box.setVisible(False)
        self._chk_hayabusa.toggled.connect(self._hayabusa_box.setVisible)

        # Auto-detect or load saved path
        self._hayabusa_path: str | None = None
        self._load_hayabusa_path()

        threads_row = QHBoxLayout()
        threads_row.setSpacing(8)
        lbl_threads = QLabel("Threads")
        lbl_threads.setToolTip("How many worker processes parse files in parallel")
        self._cmb_threads = QComboBox()
        self._cmb_threads.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self._cmb_threads.setMinimumContentsLength(6)
        self._cmb_threads.setToolTip("How many worker processes parse files in parallel")
        cpu = os.cpu_count() or 4
        self._cmb_threads.addItem(f"Auto ({max(1, cpu - 1)})", None)
        # Build dynamic list: powers of 2, half-cpu, cpu-1 — all < cpu, deduped, sorted
        _seen: set[int] = set()
        _cands: list[int] = []
        _p = 1
        while _p < cpu:
            _cands.append(_p); _seen.add(_p); _p *= 2
        for _extra in (max(1, cpu // 2), max(1, cpu - 1)):
            if _extra not in _seen:
                _cands.append(_extra); _seen.add(_extra)
        for n in sorted(_cands):
            self._cmb_threads.addItem(str(n), n)
        threads_row.addWidget(lbl_threads)
        threads_row.addWidget(self._cmb_threads, 1)
        layout.addSpacing(2)
        layout.addLayout(threads_row)

        # ── VIEW ──────────────────────────────────────────────────────────
        _section("View")
        vm_row = QHBoxLayout()
        vm_row.setSpacing(12)
        self._radio_merge = QRadioButton("Merge all")
        self._radio_merge.setChecked(True)
        self._radio_merge.setToolTip("Combine all files into a single chronological view")
        self._radio_separate = QRadioButton("Tab per file")
        self._radio_separate.setToolTip("Each file gets its own tab — browse via file tree")
        vm_row.addWidget(self._radio_merge)
        vm_row.addWidget(self._radio_separate)
        vm_row.addStretch()
        layout.addLayout(vm_row)

        # ── PARSE ─────────────────────────────────────────────────────────
        layout.addSpacing(12)
        action_row = QHBoxLayout()
        action_row.setSpacing(6)
        self._btn_parse = QPushButton("Parse")
        self._btn_parse.setObjectName("parseBtn")
        self._btn_parse.setMinimumHeight(32)
        self._btn_parse.setToolTip("Parse the queued files")
        set_icon(self._btn_parse, "play", "#ffffff", size=14)
        self._btn_stop = QPushButton()
        self._btn_stop.setObjectName("stopBtn")
        self._btn_stop.setMinimumHeight(32)
        self._btn_stop.setFixedWidth(36)
        self._btn_stop.setToolTip("Stop parsing")
        set_icon(self._btn_stop, "stop", "level_error", size=12)
        self._btn_stop.setEnabled(False)
        action_row.addWidget(self._btn_parse, 1)
        action_row.addWidget(self._btn_stop)
        layout.addLayout(action_row)

        # Progress + run stats: appear with the first parse.
        self._run_stats_box = QWidget()
        rs = QVBoxLayout(self._run_stats_box)
        rs.setContentsMargins(0, 2, 0, 0)
        rs.setSpacing(4)
        self._progress_bar = QProgressBar()
        self._progress_bar.setRange(0, 100)
        self._progress_bar.setValue(0)
        self._progress_bar.setFormat("%p%")
        # A slim line: the numbers are in the row below and the status bar.
        self._progress_bar.setTextVisible(False)
        self._progress_bar.setFixedHeight(4)
        rs.addWidget(self._progress_bar)
        stats_row = QHBoxLayout()
        stats_row.setSpacing(10)
        self._lbl_matched = QLabel("Events: —")
        self._lbl_matched.setObjectName("statsLabel")
        self._lbl_speed = QLabel("Speed: —")
        self._lbl_speed.setObjectName("statsLabel")
        self._lbl_elapsed = QLabel("Time: —")
        self._lbl_elapsed.setObjectName("statsLabel")
        stats_row.addWidget(self._lbl_matched)
        stats_row.addStretch()
        stats_row.addWidget(self._lbl_speed)
        stats_row.addWidget(self._lbl_elapsed)
        rs.addLayout(stats_row)
        layout.addWidget(self._run_stats_box)
        self._run_stats_box.setVisible(False)
        # Every parse path (Normal, Juggernaut, analysis) enables Stop when it
        # starts, so that one signal reveals the progress for all of them.
        # The bar itself shows only while something runs: left full after a
        # parse it was a heavy block saying what the stats row and the status
        # bar already say.  Its space is kept, so nothing below jumps.
        _keep = self._progress_bar.sizePolicy()
        _keep.setRetainSizeWhenHidden(True)
        self._progress_bar.setSizePolicy(_keep)

        def _running():
            self._run_stats_box.setVisible(True)
            self._progress_bar.setVisible(True)
        self._stop_enable_watch = _OnEnabled(
            self._btn_stop, _running, on_disabled=lambda: self._progress_bar.setVisible(False))

        layout.addSpacing(6)
        self._btn_export = QPushButton("Export report…")
        self._btn_export.setObjectName("exportBtn")
        self._btn_export.setToolTip("Export the events in view to CSV, JSON, HTML, PDF and more  (Ctrl+S)")
        set_icon(self._btn_export, "download")
        self._btn_export.setEnabled(False)
        layout.addWidget(self._btn_export)

        layout.addStretch()

        scroll.setWidget(container)
        return scroll

    # =========================================================================
    # CENTER: EVENTS TABLE + FILTER BAR
    # =========================================================================

    def _build_events_panel(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # ── Live filter bar ───────────────────────────────────────────────
        filter_row = QHBoxLayout()
        # Qt assigns 9 px style-based margins to sub-layouts by default;
        # explicitly zero them so there is no blank gap above/below the filter bar.
        filter_row.setContentsMargins(6, 4, 8, 4)
        filter_row.setSpacing(6)
        from .icons import set_icon

        # Advanced filter button (funnel icon)
        # Quick search: the Advanced Filter's Text criterion, without the dialog.
        self._quick_search = QLineEdit()
        self._quick_search.setObjectName("quickSearch")
        self._quick_search.setPlaceholderText("Search all event text\u2026")
        self._quick_search.setClearButtonEnabled(True)
        self._quick_search.setMinimumWidth(160)
        self._quick_search.setMaximumWidth(360)
        self._quick_search.setToolTip(
            "Search every field of every event — the same as the Text box in Filter\u2026\n"
            "Enter applies, Esc clears.  Ctrl+F jumps here.")
        _qs_act = self._quick_search.addAction(QIcon(), QLineEdit.ActionPosition.LeadingPosition)
        set_icon(_qs_act, "search", "text_muted")
        self._quick_search.returnPressed.connect(self._apply_quick_search)
        self._quick_search.textChanged.connect(self._on_quick_search_edited)
        _qs_esc = QShortcut(QKeySequence(Qt.Key.Key_Escape), self._quick_search)
        _qs_esc.setContext(Qt.ShortcutContext.WidgetShortcut)
        _qs_esc.activated.connect(self._quick_search.clear)
        _qs_find = QShortcut(QKeySequence(QKeySequence.StandardKey.Find), self)
        _qs_find.activated.connect(self._focus_quick_search)
        self._quick_search_owned_cfg = False   # the Advanced Filter cfg exists only for the search
        self._quick_search_applied = ""
        filter_row.addWidget(self._quick_search, 1)

        self._btn_adv_filter = QPushButton("Filter\u2026")
        self._btn_adv_filter.setObjectName("advFilterBtn")
        set_icon(self._btn_adv_filter, "filter")
        self._btn_adv_filter.setToolTip(
            "Advanced filter: event IDs, levels, sources, users, time range, text and field conditions")
        self._btn_adv_filter.clicked.connect(self._on_advanced_filter_clicked)
        filter_row.addWidget(self._btn_adv_filter)

        # Advanced filter active badge (hidden by default)
        self._lbl_adv_filter_badge = QLabel("Filter active")
        self._lbl_adv_filter_badge.setToolTip("An advanced filter is narrowing the events shown")
        self._lbl_adv_filter_badge.setStyleSheet(
            f"color:{COLORS['accent']}; background:{COLORS['selected_bg']}; font-size:8pt; "
            f"font-weight:bold; padding:2px 8px; border-radius:4px;"
        )
        self._lbl_adv_filter_badge.setVisible(False)
        filter_row.addWidget(self._lbl_adv_filter_badge)

        # Clear advanced filter button (hidden by default)
        self._btn_clear_adv = QPushButton()
        set_icon(self._btn_clear_adv, "x", size=12)
        self._btn_clear_adv.setFixedSize(22, 22)
        self._btn_clear_adv.setToolTip("Clear the advanced filter")
        self._btn_clear_adv.setStyleSheet(
            "QPushButton{padding:0; border:none; background:transparent; min-height:0;}"
            f"QPushButton:hover{{background:{COLORS['bg_hover']};}}"
        )
        self._btn_clear_adv.setVisible(False)
        self._btn_clear_adv.clicked.connect(self._clear_advanced_filter)
        filter_row.addWidget(self._btn_clear_adv)

        # ── Clear ALL filters — always visible ─────────────────────────────
        self._btn_clear_all_filters = QPushButton("Clear All Filters")
        set_icon(self._btn_clear_all_filters, "filter-x")
        self._btn_clear_all_filters.setToolTip(
            "Reset everything: text search, advanced filter, quick filters, "
            "session filter, tactic filter, bookmark/IOC pivot"
        )
        self._btn_clear_all_filters.clicked.connect(self._clear_all_filters)
        filter_row.addWidget(self._btn_clear_all_filters)

        filter_row.addStretch(1)
        self._lbl_mode_chip = QLabel("Juggernaut")
        self._lbl_mode_chip.setObjectName("modeChip")
        self._lbl_mode_chip.setToolTip(
            "Juggernaut Mode: for large collections. Events stay on disk and are "
            "read as you scroll, filter and search.\n"
            "ATT&CK mapping is not available; IOC extraction and correlation run "
            "on events rebuilt from disk.")
        self._lbl_mode_chip.setVisible(False)
        filter_row.addWidget(self._lbl_mode_chip)
        self._lbl_count = QLabel("0 events")
        self._lbl_count.setObjectName("countLabel")
        self._lbl_count.setMinimumWidth(100)
        self._lbl_count.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        filter_row.addWidget(self._lbl_count)
        layout.addLayout(filter_row)

        # ── Tactic filter indicator (hidden until a tactic filter is active) ─
        self._tactic_filter_widget = QWidget()
        tactic_ind_row = QHBoxLayout(self._tactic_filter_widget)
        tactic_ind_row.setContentsMargins(2, 0, 2, 0)
        tactic_ind_row.setSpacing(6)

        self._lbl_tactic_active = QLabel()
        self._lbl_tactic_active.setStyleSheet(
            "color:#7a4c00; font-size:8pt; font-weight:bold; padding:1px 4px;"
        )
        self._btn_clear_tactic = QPushButton("Clear Tactic Filter")
        set_icon(self._btn_clear_tactic, "x", size=12)
        self._btn_clear_tactic.setMaximumHeight(22)
        self._btn_clear_tactic.setStyleSheet(
            "QPushButton{font-size:8pt; padding:0 6px;}"
        )
        self._btn_clear_tactic.clicked.connect(self._clear_tactic_filter)

        tactic_ind_row.addWidget(self._lbl_tactic_active)
        tactic_ind_row.addStretch()
        tactic_ind_row.addWidget(self._btn_clear_tactic)
        layout.addWidget(self._tactic_filter_widget)
        self._tactic_filter_widget.setVisible(False)

        # ── Quick Filter indicator (hidden until a quick filter is applied) ──
        self._quick_filter_widget = QWidget()
        qf_row = QHBoxLayout(self._quick_filter_widget)
        qf_row.setContentsMargins(2, 0, 2, 0)
        qf_row.setSpacing(6)

        self._btn_clear_quick = QPushButton("Clear Quick Filters")
        set_icon(self._btn_clear_quick, "x", size=12)
        self._btn_clear_quick.setMaximumHeight(22)
        self._btn_clear_quick.setStyleSheet(
            "QPushButton{font-size:8pt; padding:0 6px;}"
        )
        self._btn_clear_quick.clicked.connect(lambda: self._clear_quick_filters())

        qf_row.addStretch()
        qf_row.addWidget(self._btn_clear_quick)
        layout.addWidget(self._quick_filter_widget)
        self._quick_filter_widget.setVisible(False)

        # ── Session filter indicator (hidden until a session filter is active) ─
        self._session_filter_widget = QWidget()
        sf_row = QHBoxLayout(self._session_filter_widget)
        sf_row.setContentsMargins(2, 0, 2, 0)
        sf_row.setSpacing(6)

        self._lbl_session_filter = QLabel()
        self._lbl_session_filter.setStyleSheet(
            "color:#7a3a00; font-size:8pt; font-weight:bold; padding:1px 4px;"
        )
        self._btn_clear_session = QPushButton("Clear Session Filter")
        set_icon(self._btn_clear_session, "x", size=12)
        self._btn_clear_session.setMaximumHeight(22)
        self._btn_clear_session.setStyleSheet(
            "QPushButton{font-size:8pt; padding:0 6px;}"
        )
        self._btn_clear_session.clicked.connect(self._clear_session_filter)

        sf_row.addWidget(self._lbl_session_filter)
        sf_row.addStretch()
        sf_row.addWidget(self._btn_clear_session)
        layout.addWidget(self._session_filter_widget)
        self._session_filter_widget.setVisible(False)

        # ── Merged-mode table (always exists) ────────────────────────────
        self._event_model  = EventTableModel()
        self._proxy_model = EventFilterProxyModel()
        self._proxy_model.filter_failed.connect(self._on_jm_filter_failed)   # Gemini 3-07
        self._wire_filter_feedback(self._proxy_model )
        self._proxy_model.setSourceModel(self._event_model)

        self._table = self._create_configured_table(self._proxy_model)
        self._table.empty_hint = self._main_table_empty_hint
        _fl_model = self._file_list.model()
        for _sig in (_fl_model.rowsInserted, _fl_model.rowsRemoved, _fl_model.modelReset):
            _sig.connect(self._refresh_empty_table_hint)

        # ── File tree panel (left side, hidden until separate mode) ────
        self._file_tree_panel = QWidget()
        self._file_tree_panel.setMinimumWidth(120)
        tree_layout = QVBoxLayout(self._file_tree_panel)
        tree_layout.setContentsMargins(0, 0, 0, 0)
        tree_layout.setSpacing(0)

        tree_hdr_row = QHBoxLayout()
        tree_hdr_row.setContentsMargins(6, 4, 4, 4)
        lbl_tree = QLabel("FILES")
        lbl_tree.setStyleSheet(
            f"color:{COLORS['text_dim']}; font-size:7pt; font-weight:bold; letter-spacing:1px;"
        )
        tree_hdr_row.addWidget(lbl_tree)
        tree_hdr_row.addStretch()
        tree_layout.addLayout(tree_hdr_row)

        self._file_tree = QTreeWidget()
        self._file_tree.setObjectName("fileTree")
        self._file_tree.setHeaderHidden(True)
        # Name | event count (right-aligned, so counts line up and a long
        # name never pushes its count out of sight).
        self._file_tree.setColumnCount(2)
        self._file_tree.setRootIsDecorated(False)
        self._file_tree.setIndentation(8)
        # Entries show a short log name (see _short_log_name); the full path
        # is the tooltip.
        self._file_tree.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._file_tree.header().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self._file_tree.header().setSectionResizeMode(
            1, QHeaderView.ResizeMode.ResizeToContents
        )
        self._file_tree.header().setStretchLastSection(False)
        # Long log names wrap onto a second line instead of ending in "…"
        # ("Resource-Exhaustion-Detector / Operational"); rows take the
        # height their name needs and are re-measured when the panel resizes.
        self._file_tree.setWordWrap(True)
        self._file_tree.setUniformRowHeights(False)
        self._file_tree.setTextElideMode(Qt.TextElideMode.ElideNone)
        self._file_tree.setItemDelegateForColumn(0, _make_wrap_name_delegate(self._file_tree))
        self._file_tree.header().sectionResized.connect(
            lambda *_a: self._file_tree.doItemsLayout())
        self._file_tree.itemClicked.connect(self._on_tree_item_clicked)
        self._file_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._file_tree.customContextMenuRequested.connect(self._on_tree_context_menu)
        self._file_tree.setStyleSheet(f"""
            QTreeWidget {{
                background: {COLORS['bg_main']};
                border: none;
                border-right: 1px solid {COLORS['border']};
            }}
            QTreeWidget::item {{
                padding: 4px 8px;
            }}
            QTreeWidget::item:selected {{
                background: {COLORS.get('selected_bg', '#ddd4bc')};
                color: {COLORS.get('text', '#1e1a14')};
            }}
            QTreeWidget::item:hover {{
                background: {COLORS.get('bg_hover', '#1c2130')};
            }}
        """)
        tree_layout.addWidget(self._file_tree)
        self._file_tree_panel.setVisible(False)  # hidden in merged mode

        # ── Tab widget for events (holds merged table or per-file tabs) ─
        self._events_tab_widget = _EventsTabWidget()
        self._events_tab_widget.setBarCollapsed(True)   # merged mode: no tab bar gap
        self._events_tab_widget.setTabsClosable(True)
        self._events_tab_widget.setMovable(True)
        self._events_tab_widget.tabCloseRequested.connect(self._on_file_tab_close_requested)
        self._events_tab_widget.currentChanged.connect(self._on_file_tab_changed)

        # Add merged table as default tab (not closeable)
        self._events_tab_widget.addTab(self._table, "All Events")
        # Remove close button from the "All Events" tab
        self._events_tab_widget.tabBar().setTabButton(0, self._events_tab_widget.tabBar().ButtonPosition.RightSide, None)

        # ── Splitter: tree panel (left) + tab widget (right) ──────────
        self._events_content_splitter = QSplitter(Qt.Orientation.Horizontal)
        self._events_content_splitter.setChildrenCollapsible(False)
        self._events_content_splitter.addWidget(self._file_tree_panel)
        self._events_content_splitter.addWidget(self._events_tab_widget)
        self._events_content_splitter.setSizes([0, 1])  # tree hidden initially
        # A horizontal QSplitter has vertical size-policy=Preferred by default,
        # which means it does NOT absorb extra vertical space from the parent
        # VBoxLayout.  When the right_splitter gives this panel more height,
        # the leftover space is distributed to other items (including the filter
        # bar), making it grow and center its content with gaps above/below.
        # Setting Expanding + stretch=1 ensures the splitter always claims all
        # spare vertical space, keeping the filter bar at its natural height.
        self._events_content_splitter.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        layout.addWidget(self._events_content_splitter, 1)  # stretch=1: absorbs all extra height

        # ── Tree toggle button (in filter bar, left of adv filter) ────
        self._btn_tree_toggle = QPushButton()
        from .icons import set_icon as _set_icon
        _set_icon(self._btn_tree_toggle, "sidebar")
        self._btn_tree_toggle.setToolTip("Show or hide the file list (Tab per file view)")
        self._btn_tree_toggle.setFixedWidth(30)
        self._btn_tree_toggle.setCheckable(True)
        self._btn_tree_toggle.setChecked(False)
        self._btn_tree_toggle.setEnabled(False)  # disabled until separate mode
        self._btn_tree_toggle.clicked.connect(self._toggle_file_tree)
        # Insert into filter_row (before adv filter button)
        filter_row.insertWidget(0, self._btn_tree_toggle)

        return w

    # ── Table factory (reused for merged + per-file tabs) ─────────────

    def _wire_filter_feedback(self, proxy) -> None:
        """Show a wait dialog around EVERY filter pass on *proxy*.

        Connected once per proxy rather than at each of the ~30 call sites that
        can change a filter, so a path added later cannot silently lose its
        feedback.
        """
        if proxy is None or getattr(proxy, "_feedback_wired", False):
            return
        try:
            proxy.filtering_started.connect(self._on_proxy_filter_started)
            proxy.filtering_finished.connect(self._on_proxy_filter_finished)
            proxy._feedback_wired = True
        except Exception:
            pass

    @Slot()
    def _on_proxy_filter_started(self) -> None:
        # Only for datasets big enough that the pass is visible; below that a
        # dialog would flash on every keystroke-fast operation.
        try:
            _src = self.sender().sourceModel() if self.sender() else None
            _rows = _src.rowCount() if _src is not None else 0
        except Exception:
            _rows = 0
        if _rows < self._NORMAL_BUSY_MIN_ROWS or self._hw_loading_dlg is not None:
            self._proxy_busy_shown = False
            return
        try:
            self._show_hw_loading_dialog(
                heading="Please Wait — Filtering",
                detail=f"Applying filter to {_rows:,} events…",
            )
            # The thread that paints the dialog is the one about to block.
            QApplication.processEvents()
            self._proxy_busy_shown = True
        except Exception:
            self._proxy_busy_shown = False

    @Slot()
    def _on_proxy_filter_finished(self) -> None:
        if getattr(self, "_proxy_busy_shown", False):
            self._close_hw_loading_dialog()
            self._proxy_busy_shown = False
        QTimer.singleShot(0, self._restore_focus_after_filter)

    # ── Keep the event being read in view across filter changes ─────────────

    def _remember_focus(self, ev: dict, proxy, proxy_row) -> None:
        """The event the analyst has selected: its identity, and (Normal mode)
        where it sits in its source model, so a filter pass can find it again."""
        rid = ev.get("record_id")
        try:
            rid = int(rid) if rid is not None else None
        except (TypeError, ValueError):
            rid = None
        src_row = None
        if proxy is not None and proxy_row is not None:
            try:
                src_row = proxy.mapToSource(proxy.index(proxy_row, 0)).row()
            except Exception:
                src_row = None
        self._focus_event = (ev.get("source_file", ""), rid, src_row)

    def _restore_focus_after_filter(self) -> None:
        """After a filter change, re-select the event that was being read and
        scroll it to the middle when it is still in the view.  The table used to
        stay wherever the pass left it, so after applying a profile the detail
        pane described an event scrolled far out of sight."""
        fe = getattr(self, "_focus_event", None)
        if not fe or fe[1] is None:
            return
        sf, rid, src_row = fe
        try:
            table = self._active_table
            model = table.model()
            if model is None or model.rowCount() == 0:
                return
            row = None
            if hasattr(model, "find_row"):                       # Juggernaut tab
                row = model.find_row(sf, rid)
            elif hasattr(model, "mapFromSource"):                # Normal: proxy
                src = model.sourceModel()
                events = getattr(src, "_events", None) or []
                if src_row is None or not (0 <= src_row < len(events)) or not (
                        events[src_row].get("source_file", "") == sf
                        and events[src_row].get("record_id") == rid):
                    src_row = next((i for i, e in enumerate(events)
                                    if e.get("record_id") == rid and e.get("source_file", "") == sf), None)
                if src_row is not None:
                    pidx = model.mapFromSource(src.index(src_row, 0))
                    row = pidx.row() if pidx.isValid() else None
            if row is None or row < 0:
                return
            sel = table.selectionModel().selectedRows() if table.selectionModel() else []
            if sel and sel[0].row() == row:
                table.scrollTo(model.index(row, 0), QAbstractItemView.ScrollHint.PositionAtCenter)
            else:
                self._select_and_centre(table, row)
        except RuntimeError:
            pass

    _DEFAULT_COL_WIDTHS = {
        0: 58,   # #  (six-digit row numbers)
        1: 70,   # Event ID
        2: 112,  # Level (marker + "Information")
        3: 170,  # Timestamp
        4: 130,  # Computer
        5: 150,  # Channel
        6: 110,  # User
        7: 80,   # ATT&CK
        8: 130,  # Source File
        9: 110,  # Keywords
        10: 100, # Operational Code
        11: 130, # Log
        12: 75,  # Process ID
        13: 75,  # Thread ID
        14: 80,  # Processor ID
        15: 75,  # Session ID
        16: 80,  # Kernel Time
        17: 80,  # User Time
        18: 90,  # Processor Time
        19: 120, # Correlation Id
        20: 90,  # Record Number
        22: 100, # Event Record ID
    }

    def _apply_default_col_widths(self, table) -> None:
        """Default column widths.  Re-applied after every setModel(): swapping
        the model resets the header, which left per-file tabs with every column
        at Qt's 100 px default (a wide # column, a clipped Timestamp)."""
        for i, w_val in self._DEFAULT_COL_WIDTHS.items():
            table.setColumnWidth(i, w_val)

    def _create_configured_table(self, proxy: EventFilterProxyModel) -> _EventTableView:
        """Create and configure a QTableView with standard settings."""
        table = _EventTableView()
        table.setModel(proxy)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.setShowGrid(False)
        table.setWordWrap(False)
        
        # Fixed row height is enforced via setDefaultSectionSize(22) +
        # setSectionResizeMode(Fixed) below — no per-row query needed.
        # (setUniformRowHeights is QTreeView-only, not available on QTableView.)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(22)
        table.verticalHeader().setMinimumSectionSize(22)
        table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        table.customContextMenuRequested.connect(self._on_table_context_menu)

        hdr = table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        hdr.setStretchLastSection(True)     # no blank strip right of the last column
        hdr.setSectionsClickable(True)
        hdr.sectionClicked.connect(self._on_col_header_clicked)

        # ── Header right-click: context menu ──────────────────────────────
        hdr.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        hdr.customContextMenuRequested.connect(
            lambda pos, tbl=table: self._on_header_context_menu(pos, tbl)
        )

        hdr.setSortIndicatorShown(False)

        self._apply_default_col_widths(table)

        # Apply current column visibility
        self._apply_col_visibility(table, self._visible_cols)
        table.copy_handler = self._copy_selected_event

        return table

    # =========================================================================
    # BOTTOM PANEL (detail + analysis tabs)
    # =========================================================================

    def _build_bottom_panel(self) -> QWidget:
        bottom_split = QSplitter(Qt.Orientation.Horizontal)
        bottom_split.setChildrenCollapsible(False)

        # Event detail (left half of bottom)
        detail_widget = self._build_detail_widget()
        # Analysis tabs (right half of bottom)
        analysis_widget = self._build_analysis_tabs()

        bottom_split.addWidget(detail_widget)
        bottom_split.addWidget(analysis_widget)
        # The event detail is what an analyst reads most: it gets the larger
        # share (it was 50/50, which left the viewer cramped), and the
        # analysis tabs can be hidden to give it the whole width.
        bottom_split.setSizes([640, 460])
        bottom_split.setStretchFactor(0, 3)
        bottom_split.setStretchFactor(1, 2)
        self._bottom_split = bottom_split
        self._analysis_widget = analysis_widget
        return bottom_split

    def _build_detail_widget(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        from .icons import set_icon
        header = QWidget()
        header.setObjectName("detailHeader")
        header.setFixedHeight(32)
        header.setStyleSheet(f"QWidget#detailHeader{{background:{COLORS['bg_panel']};"
                             f"border-bottom:1px solid {COLORS['border']};}}")
        hdr_layout = QHBoxLayout(header)
        hdr_layout.setContentsMargins(10, 0, 6, 0)
        hdr_layout.setSpacing(6)
        lbl = QLabel("EVENT DETAIL")
        lbl.setObjectName("sectionHeader")
        lbl.setStyleSheet(f"color:{COLORS['text_dim']};font-size:8pt;font-weight:bold;letter-spacing:1px;border:none;")
        # Full | Brief: a two-part switch that always shows both modes and
        # highlights the one in use.  A single "Brief" button read as the
        # opposite state (backlog item 4).  _btn_detail_mode stays the Brief
        # half (checked = Brief) so the rest of the window is unchanged.
        from PySide6.QtWidgets import QButtonGroup
        self._btn_detail_full = QPushButton("Full")
        self._btn_detail_full.setCheckable(True)
        self._btn_detail_full.setChecked(True)    # Full is the default
        self._btn_detail_full.setToolTip("Full: every field of the event, its description and the XML")
        self._btn_detail_mode = QPushButton("Brief")
        self._btn_detail_mode.setCheckable(True)
        self._btn_detail_mode.setChecked(False)
        self._btn_detail_mode.setToolTip("Brief: only the header and the event's description")
        self._detail_mode_group = QButtonGroup(self)
        self._detail_mode_group.setExclusive(True)
        seg_css = (f"QPushButton{{border:1px solid {COLORS['border']};background:{COLORS['bg_input']};"
                   f"color:{COLORS['text_dim']};padding:2px 10px;min-height:20px;}}"
                   f"QPushButton:hover{{color:{COLORS['text']};}}"
                   f"QPushButton:checked{{background:{COLORS['border']};color:{COLORS['text']};"
                   f"font-weight:bold;}}")
        # Corner and seam rules go after the base rule's "border" shorthand
        # (which would reset them) and zero the app-wide radius first, so the
        # two halves read as one control.
        for b, radius in ((self._btn_detail_full, "border-radius:0;border-top-left-radius:4px;"
                                                  "border-bottom-left-radius:4px;border-right:none;"),
                          (self._btn_detail_mode, "border-radius:0;border-top-right-radius:4px;"
                                                  "border-bottom-right-radius:4px;")):
            self._detail_mode_group.addButton(b)
            b.setStyleSheet(seg_css.replace("}", radius + "}", 1))
            b.setCursor(Qt.CursorShape.PointingHandCursor)
        self._btn_detail_mode.toggled.connect(self._on_detail_mode_toggled)
        detail_mode = QWidget()
        detail_mode.setAccessibleName("Event detail: Full or Brief")
        dm_lay = QHBoxLayout(detail_mode)
        dm_lay.setContentsMargins(0, 0, 0, 0)
        dm_lay.setSpacing(0)
        dm_lay.addWidget(self._btn_detail_full)
        dm_lay.addWidget(self._btn_detail_mode)

        # Bookmark toggle button — disabled until an event is selected
        self._btn_bookmark_event = QPushButton("Bookmark")
        set_icon(self._btn_bookmark_event, "star", checked_name="star-filled")
        self._btn_bookmark_event.setMaximumHeight(22)
        self._btn_bookmark_event.setCheckable(True)
        self._btn_bookmark_event.setEnabled(False)
        self._btn_bookmark_event.setToolTip("Bookmark this event for quick reference (Bookmarks tab)")
        self._btn_bookmark_event.setMinimumHeight(24)
        self._btn_bookmark_event.clicked.connect(self._on_bookmark_toggle)

        self._btn_analysis_panel = QPushButton("Analysis")
        self._btn_analysis_panel.setCheckable(True)
        self._btn_analysis_panel.setChecked(True)
        self._btn_analysis_panel.setMinimumHeight(24)
        self._btn_analysis_panel.setToolTip(
            "Show or hide the ATT&CK, IOCs, Chains and Bookmarks panel (Ctrl+Shift+A).\n"
            "Hidden, the event detail takes the whole width.")
        set_icon(self._btn_analysis_panel, "sidebar")
        self._btn_analysis_panel.toggled.connect(self._set_analysis_panel_visible)

        hdr_layout.addWidget(lbl)
        hdr_layout.addStretch()
        hdr_layout.addWidget(self._btn_analysis_panel)
        hdr_layout.addWidget(self._btn_bookmark_event)
        hdr_layout.addWidget(detail_mode)
        layout.addWidget(header)

        self._detail_browser = QTextBrowser()
        self._detail_browser.setOpenLinks(False)
        self._detail_browser.setPlaceholderText(
            "Select an event to see its fields, description and XML here.")
        layout.addWidget(self._detail_browser)
        return w

    def _build_analysis_tabs(self) -> QWidget:
        # Wrapper so we can add a scope toggle above the tabs
        wrapper = QWidget()
        wrapper_layout = QVBoxLayout(wrapper)
        wrapper_layout.setContentsMargins(0, 0, 0, 0)
        wrapper_layout.setSpacing(0)

        # ── Analysis scope row (hidden until separate mode) ───────────────
        # Sits in the tab bar's top-right corner (it was a 28 px row of its own
        # above the tabs, with a 20 px combo that clipped "This File").
        self._scope_row_widget = QWidget()
        scope_row = QHBoxLayout(self._scope_row_widget)
        scope_row.setContentsMargins(8, 2, 6, 2)
        scope_row.setSpacing(6)

        lbl_scope = QLabel("Analysis:")
        lbl_scope.setStyleSheet(
            f"color:{COLORS['text_dim']}; font-size:8pt; background:transparent; border:none;"
        )
        scope_row.addWidget(lbl_scope)

        self._cmb_analysis_scope = QComboBox()
        self._cmb_analysis_scope.addItems(["This File", "All Files"])
        self._cmb_analysis_scope.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        self._cmb_analysis_scope.setAccessibleName("Analysis scope")
        self._cmb_analysis_scope.setToolTip(
            "This File — show analysis for the currently active file tab\n"
            "All Files — show analysis for all parsed events combined"
        )
        self._cmb_analysis_scope.currentTextChanged.connect(self._on_analysis_scope_changed)
        scope_row.addWidget(self._cmb_analysis_scope)

        self._scope_row_widget.setVisible(False)  # shown only in separate mode

        # ── Main analysis tab widget ──────────────────────────────────────
        self._analysis_tabs = QTabWidget()
        self._analysis_tabs.setCornerWidget(self._scope_row_widget, Qt.Corner.TopRightCorner)

        # ATT&CK tab
        self._tab_attack = self._build_attack_tab()
        self._analysis_tabs.addTab(self._tab_attack, "ATT&&CK")

        # IOCs tab
        self._tab_iocs = self._build_iocs_tab()
        self._analysis_tabs.addTab(self._tab_iocs, "IOCs")

        # Chains tab
        self._tab_chains = self._build_chains_tab()
        self._analysis_tabs.addTab(self._tab_chains, "Chains")

        # Bookmarks tab
        self._tab_bookmarks = self._build_bookmarks_tab()
        self._analysis_tabs.addTab(self._tab_bookmarks, "Bookmarks")

        wrapper_layout.addWidget(self._analysis_tabs)
        return wrapper

    def _build_attack_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(4, 4, 4, 4)

        self._lbl_attack_summary = QLabel("No ATT&CK data — run with ATT&CK Mapping enabled.")
        self._lbl_attack_summary.setObjectName("statsLabel")
        _wrap_summary(self._lbl_attack_summary)
        layout.addWidget(self._lbl_attack_summary)

        self._tbl_attack = QTableWidget(0, 4)
        self._tbl_attack.setHorizontalHeaderLabels(["Tactic", "Events", "Top Technique", "TID"])
        self._tbl_attack.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._tbl_attack.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        _atk_hdr = self._tbl_attack.horizontalHeader()
        _atk_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)  # all cols user-draggable
        _atk_hdr.setStretchLastSection(False)
        _atk_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._tbl_attack.setColumnWidth(0, 160)  # Tactic
        self._tbl_attack.setColumnWidth(1, 80)   # Events
        self._tbl_attack.setColumnWidth(2, 200)  # Top Technique
        self._tbl_attack.setColumnWidth(3, 90)   # TID
        self._tbl_attack.verticalHeader().setVisible(False)
        self._tbl_attack.setShowGrid(False)
        self._tbl_attack.setAlternatingRowColors(True)

        # Left-click → context menu (or clear if same tactic already filtered)
        self._tbl_attack.cellClicked.connect(self._on_attack_row_clicked)
        # Right-click → same context menu
        self._tbl_attack.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tbl_attack.customContextMenuRequested.connect(
            self._on_attack_context_menu_requested
        )

        layout.addWidget(self._tbl_attack)
        return w

    def _build_iocs_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)

        # Header row: summary label + buttons
        hdr = QHBoxLayout()
        self._lbl_ioc_summary = QLabel("No IOC data — run with IOC Extraction enabled.")
        self._lbl_ioc_summary.setObjectName("statsLabel")
        _wrap_summary(self._lbl_ioc_summary)
        hdr.addWidget(self._lbl_ioc_summary, 1)

        self._btn_threat_intel = QPushButton("Threat Intel")
        from .icons import set_icon as _set_icon
        _set_icon(self._btn_threat_intel, "shield-search")
        self._btn_threat_intel.setObjectName("exportBtn")
        self._btn_threat_intel.setToolTip(
            "Check IOC values against offline known-bad lists or VirusTotal API.\n"
            "Supports CSV, TXT, STIX 2.1 JSON (offline) and VT API v3 (online).\n"
            "Free VT tier: 4 req/min · 500 req/day."
        )
        self._btn_threat_intel.setEnabled(False)
        self._btn_threat_intel.clicked.connect(self._on_threat_intel_clicked)
        hdr.addWidget(self._btn_threat_intel)

        self._btn_export_iocs = QPushButton("Export IOCs")
        _set_icon(self._btn_export_iocs, "download")
        self._btn_export_iocs.setObjectName("exportBtn")
        self._btn_export_iocs.setToolTip(
            "Save extracted IOC values to CSV, TXT, STIX 2.1, MISP, YARA, or clipboard.\n"
            "Right-click any row in the tables below to copy individual values."
        )
        self._btn_export_iocs.setEnabled(False)
        self._btn_export_iocs.clicked.connect(self._on_export_iocs_clicked)
        hdr.addWidget(self._btn_export_iocs)
        layout.addLayout(hdr)

        # Up to 18 categories.  While their tabs fit they show as tabs; when
        # they would not (scroll arrows hid categories off to the side on a
        # laptop-width pane) a "Category" drop-down with every category and
        # its count takes the tab bar's place.  Same pages, same order.
        cat_row = QHBoxLayout()
        cat_row.setContentsMargins(0, 0, 0, 0)
        self._lbl_ioc_cat = QLabel("Category:")
        self._cmb_ioc_cat = QComboBox()
        self._cmb_ioc_cat.setAccessibleName("IOC category")
        self._cmb_ioc_cat.setToolTip("Every IOC category in these events, with its count")
        self._cmb_ioc_cat.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToContents)
        cat_row.addWidget(self._lbl_ioc_cat)
        cat_row.addWidget(self._cmb_ioc_cat)
        cat_row.addStretch()
        self._ioc_cat_row = QWidget()
        self._ioc_cat_row.setLayout(cat_row)
        self._ioc_cat_row.hide()
        layout.addWidget(self._ioc_cat_row)

        self._ioc_tabs = QTabWidget()
        self._ioc_tabs.setObjectName("iocTabs")
        self._ioc_tabs.setDocumentMode(True)
        self._ioc_tabs.setStyleSheet(
            "QTabWidget#iocTabs QTabBar::tab { padding: 4px 9px; font-size: 8pt; }")
        self._cmb_ioc_cat.currentIndexChanged.connect(
            lambda i: self._ioc_tabs.setCurrentIndex(i) if i >= 0 else None)
        self._ioc_tabs.currentChanged.connect(self._sync_ioc_cat_combo)
        self._ioc_tabs.installEventFilter(self)
        layout.addWidget(self._ioc_tabs)
        return w

    def _sync_ioc_cat_combo(self, i: int) -> None:
        if self._cmb_ioc_cat.currentIndex() != i:
            self._cmb_ioc_cat.blockSignals(True)
            self._cmb_ioc_cat.setCurrentIndex(i)
            self._cmb_ioc_cat.blockSignals(False)

    def _fit_ioc_categories(self) -> None:
        """Tabs while every category's tab fits the pane, else the drop-down."""
        try:
            tabs, bar = self._ioc_tabs, self._ioc_tabs.tabBar()
            need = sum(bar.tabSizeHint(i).width() for i in range(bar.count()))
            narrow = bar.count() > 1 and need > tabs.width()   # Qt scrolls exactly then
            bar.setVisible(not narrow)
            self._ioc_cat_row.setVisible(narrow)
        except RuntimeError:
            pass

    def _fill_ioc_cat_combo(self) -> None:
        self._cmb_ioc_cat.blockSignals(True)
        self._cmb_ioc_cat.clear()
        for i in range(self._ioc_tabs.count()):
            self._cmb_ioc_cat.addItem(self._ioc_tabs.tabIcon(i), self._ioc_tabs.tabText(i))
        self._cmb_ioc_cat.setCurrentIndex(self._ioc_tabs.currentIndex())
        self._cmb_ioc_cat.blockSignals(False)
        self._fit_ioc_categories()

    def eventFilter(self, obj, event):  # noqa: N802  (Qt naming)
        if event.type() == QEvent.Type.Resize and obj is getattr(self, "_ioc_tabs", None):
            self._fit_ioc_categories()
        return super().eventFilter(obj, event)

    def _build_chains_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(4, 4, 4, 4)

        self._lbl_chains_summary = QLabel("No correlation data — run with Correlation Engine enabled.")
        self._lbl_chains_summary.setObjectName("statsLabel")
        _wrap_summary(self._lbl_chains_summary)
        layout.addWidget(self._lbl_chains_summary)

        self._tree_chains = QTreeWidget()
        self._tree_chains.setColumnCount(5)
        self._tree_chains.setHeaderLabels(["Severity", "Rule", "Computers", "Events", "First Seen"])
        self._tree_chains.setAlternatingRowColors(True)
        self._tree_chains.setRootIsDecorated(True)
        _ch_hdr = self._tree_chains.header()
        _ch_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        # The rule name takes the spare width (it was cut off while First Seen
        # had room to spare); the other columns fit their content.
        _ch_hdr.setStretchLastSection(False)
        for _ci, _cw in enumerate([80, 260, 90, 60, 150]):
            self._tree_chains.setColumnWidth(_ci, _cw)
        _ch_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        # Allow the user to Ctrl/Shift-click multiple chains, then right-click → new tab
        self._tree_chains.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._tree_chains.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._tree_chains.customContextMenuRequested.connect(self._on_chains_context_menu)
        self._tree_chains.itemDoubleClicked.connect(self._on_chain_double_click)
        # A chain's event rows are built when it is expanded (all 739 chains'
        # rows up front was half a second of frozen window as the analysis ended).
        self._tree_chains.itemExpanded.connect(self._fill_chain_events)
        layout.addWidget(self._tree_chains)
        return w

    # =========================================================================
    # STATUS BAR
    # =========================================================================

    def _build_status_bar(self) -> None:
        sb = QStatusBar()
        self._lbl_status       = QLabel("Ready")
        self._lbl_status_files = QLabel("")
        self._lbl_status_stats = QLabel("")
        self._lbl_analysis_progress = QLabel("")
        self._lbl_analysis_progress.setStyleSheet(
            f"font-size: 8pt; color: {COLORS['accent']}; padding-right: 10px;"
        )
        self._lbl_analysis_progress.setVisible(False)
        self._component_pcts: dict[str, int] = {}
        sb.addWidget(self._lbl_status)
        sb.addPermanentWidget(self._lbl_analysis_progress)
        sb.addPermanentWidget(self._lbl_status_stats)
        sb.addPermanentWidget(self._lbl_status_files)
        self.setStatusBar(sb)

    def _set_status(self, text: str, files: str = "", stats: str = "") -> None:
        self._last_say = None
        self._status_seq = getattr(self, "_status_seq", 0) + 1
        self._lbl_status.setText(text)
        self._lbl_status_files.setText(files)
        self._lbl_status_stats.setText(stats)
        # The empty table's guidance follows the state (queued, parsing ...).
        self._refresh_empty_table_hint()

    def _say_after(self, message: str) -> None:
        """Status line message once the current action has finished, with the
        resulting count.  Only the message changes (the run statistics on the
        right stay); it used to keep saying whatever the last long operation
        said ("Column 'Path' ready") through searches, filters and profiles."""
        self._last_say = message

        def _go():
            if getattr(self, "_last_say", None) != message:
                return
            try:
                self._lbl_status.setText(f"{message}  —  {self._lbl_count.text()}")
            except RuntimeError:
                pass
        QTimer.singleShot(0, _go)

    def _refresh_empty_table_hint(self, *_args) -> None:
        try:
            self._table.viewport().update()
        except (AttributeError, RuntimeError):   # not built yet / already torn down
            pass

    def _main_table_empty_hint(self):
        """What the empty events table should say: (icon, title, body)."""
        try:
            parsing = ((self._worker is not None and self._worker.isRunning())
                       or (getattr(self, "_hw_worker", None) is not None
                           and self._hw_worker.isRunning()))
        except RuntimeError:
            parsing = False
        if parsing:
            # Progress where the analyst is looking (it was only a thin bar in
            # the side panel and a line in the status bar).
            st = getattr(self, "_parse_state", None)
            if st:
                done, total, events, rate, elapsed = st
                pct = int(done / total * 100) if total else 0
                return ("clock", f"Parsing {done:,} of {total:,} files ({pct}%)",
                        f"{events:,} events so far  \u00b7  {rate:,.0f} events/s  \u00b7  {elapsed:,.0f} s\n\n"
                        "Events appear here when parsing finishes. "
                        "Stop (beside Parse) cancels.")
            return ("clock", "Parsing\u2026",
                    "Events appear here when parsing finishes. "
                    "Stop (beside Parse) cancels.")
        queued = self._file_list.count()
        if queued:
            paths = [self._file_list.item(i).data(Qt.ItemDataRole.UserRole) or ""
                     for i in range(queued)]
            n_dirs = sum(1 for p in paths if os.path.isdir(p))
            n_files = queued - n_dirs
            parts = []
            if n_files:
                parts.append("1 file" if n_files == 1 else f"{n_files} files")
            if n_dirs:
                parts.append("1 folder" if n_dirs == 1 else f"{n_dirs} folders")
            return ("circle-play", " and ".join(parts) + " queued",
                    "Press Parse in the side panel to load the events. "
                    "Tick profiles or analysis options first if you need them.")
        return ("inbox", "No event logs loaded",
                "Add .evtx files or a folder from the side panel, or drop them "
                "anywhere on this window.\n\nCtrl+O  add files      Ctrl+Shift+O  add a folder")

    def _warn_blocking(self, title: str, text: str, *,
                       icon=None, detail: "str | None" = None) -> None:
        """A modal warning that cannot end up hidden behind the main window.

        ``QMessageBox.warning()`` runs a NESTED event loop: until it is
        dismissed the whole GUI is frozen — the window repaints and looks
        alive, but every click is discarded.  On Windows a modal can be placed
        behind its parent (focus-stealing prevention, or it opens on another
        monitor), and the user then has a window that appears responsive,
        does nothing, and can only be killed.  That is precisely how GitHub
        issue #4 was experienced: "the buttons/ui appear responsive but I
        can't effectively do anything else".

        Raising and activating the box means a dialog that freezes the GUI is
        always a dialog the user can actually see and dismiss.  Use this for
        any blocking warning raised automatically at the end of a long
        operation, where the user may well have switched away.
        """
        box = QMessageBox(icon if icon is not None else QMessageBox.Icon.Warning,
                          title, text, QMessageBox.StandardButton.Ok, self)
        if detail:
            box.setDetailedText(detail)
        self._exec_on_top(box)

    @staticmethod
    def _exec_on_top(box: QMessageBox) -> None:
        """exec() a prepared message box raised and on top (see _warn_blocking);
        for boxes that need their own buttons, e.g. "Open Folder"."""
        box.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
        box.show()            # realise the window so the next two calls apply
        box.raise_()
        box.activateWindow()
        box.exec()

    # =========================================================================
    # SIGNAL CONNECTIONS
    # =========================================================================

    def _connect_signals(self) -> None:
        self._btn_parse.clicked.connect(self._on_parse_clicked)
        self._btn_stop.clicked.connect(self._on_stop_clicked)
        self._btn_export.clicked.connect(self._on_export_clicked)

        # Table selection → detail panel
        self._table.selectionModel().selectionChanged.connect(self._on_row_selected)

    # =========================================================================
    # ACTIVE TAB INDIRECTION (merged vs per-file)
    # =========================================================================

    @property
    def _active_model(self) -> EventTableModel:
        if self._active_file_tab:
            state = self._file_tabs.get(self._active_file_tab)
            if state:
                return state.model
        return self._event_model

    @property
    def _active_proxy(self) -> EventFilterProxyModel:
        if self._active_file_tab:
            state = self._file_tabs.get(self._active_file_tab)
            if state:
                return state.proxy
        return self._proxy_model

    @property
    def _global_proxy(self) -> EventFilterProxyModel:
        """The proxy a GLOBAL filter (profiles, merged Advanced Filter) goes to.

        The active tab's proxy, except when that tab is an Around/pivot tab:
        its window is fixed, so the global filter goes to All Events instead.
        Using ``_active_proxy`` here narrowed the Around window (6 -> 1) and
        left All Events untouched (Codex review-1 F1).
        """
        if self._active_file_tab and _is_pivot_tab_key(self._active_file_tab):
            return self._proxy_model
        return self._active_proxy

    @property
    def _active_table(self) -> QTableView:
        if self._active_file_tab:
            state = self._file_tabs.get(self._active_file_tab)
            if state:
                return state.table
        return self._table

    @property
    def _active_events(self) -> list[dict]:
        if self._active_file_tab:
            state = self._file_tabs.get(self._active_file_tab)
            if state:
                return state.events
        return self._events

    # =========================================================================
    # FILE TREE + TAB MANAGEMENT
    # =========================================================================

    def _toggle_file_tree(self) -> None:
        """Show/hide the file tree panel."""
        visible = self._btn_tree_toggle.isChecked()
        self._file_tree_panel.setVisible(visible)
        if visible:
            self._events_content_splitter.setSizes([180, 800])
        else:
            self._events_content_splitter.setSizes([0, 1])

    def _on_tree_item_clicked(self, item: QTreeWidgetItem, column: int) -> None:
        """Click on file tree item → open or switch to that file's tab."""
        filepath = item.data(0, Qt.ItemDataRole.UserRole)
        if not filepath:
            return
        if filepath == "__all_events__":
            self._open_all_events_tab()
            return
        if filepath == self._EMPTY_GROUP_KEY:
            self._toggle_empty_group(item)
            return
        if filepath in self._file_tabs:
            # Tab exists — switch to it
            state = self._file_tabs[filepath]
            idx = self._events_tab_widget.indexOf(state.table)
            if idx >= 0:
                self._events_tab_widget.setCurrentIndex(idx)
        elif self._hw_model is not None and filepath in getattr(self, "_jm_pending", {}):
            # Juggernaut separate mode — create tab on demand
            self._open_jm_file_tab(filepath)
        else:
            # Normal mode — create tab from per-file data
            self._create_file_tab(filepath)

    def _open_jm_file_tab(self, filepath: str) -> None:
        """Create and open a per-file tab in Juggernaut separate-tabs mode."""
        from evtx_tool.gui.heavyweight_model import ArrowTableModel

        pending = getattr(self, "_jm_pending", {})
        arrow_table = pending.get(filepath)
        if arrow_table is None or self._hw_model is None:
            return

        parquet_dir  = self._hw_db_path or ""
        display_name = self._tab_label_for(filepath)

        # Pass the shared full arrow_table with a fixed source_file filter rather
        # than materialising a filtered copy — saves one copy of per-file rows.
        file_model = ArrowTableModel(
            arrow_table,
            parquet_dir=parquet_dir,
            fixed_where="source_file = ?",
            fixed_params=[filepath],
            parent=self,
        )
        self._jm_file_models.append(file_model)

        # Inherit active session filter so a newly opened per-file tab is
        # already filtered to the same session as the merged view.
        _active_keys = getattr(self, "_active_jm_session_keys", frozenset())
        # A session filter that matched nothing has no keys but is still on
        # (its badge shows): the new tab must show nothing too, not everything.
        if _active_keys or not self._session_filter_widget.isHidden():
            file_model.apply_bookmark_filter(_active_keys, empty_shows_nothing=True)
        # ...and the applied profiles, as a Normal-mode tab does (a profile
        # ticked before Parse left later-opened JM tabs unfiltered: Codex
        # audit-5 E5-08).
        # And the active Advanced Filter: base=None dropped it, so a tab opened
        # under "Filter Active" showed events it excludes (Gemini audit 3-11).
        if getattr(self, "_applied_profiles", None) or self._adv_filter_cfg:
            file_model.apply_filter(self._build_filter_config(base=self._adv_filter_cfg))

        file_view = self._create_configured_table(file_model)
        file_view.horizontalHeader().setSortIndicatorShown(False)
        self._apply_default_col_widths(file_view)
        self._apply_col_visibility(file_view, self._visible_cols)
        file_view.selectionModel().selectionChanged.connect(self._on_hw_row_selected)
        file_model.busy_started.connect(self._on_hw_filter_busy_started)
        file_model.busy_finished.connect(self._on_hw_filter_busy_finished)
        self._connect_jm_model_signals(file_model)

        tab_idx = self._events_tab_widget.addTab(file_view, display_name)
        self._events_tab_widget.setTabToolTip(tab_idx, filepath)

        # Close button
        _btn_x = self._make_tab_close_button(
            lambda _=False, t=file_view: self._on_file_tab_close_requested(
                self._events_tab_widget.indexOf(t)
            )
        )
        self._events_tab_widget.tabBar().setTabButton(
            tab_idx,
            self._events_tab_widget.tabBar().ButtonPosition.RightSide,
            _btn_x,
        )

        shim = _JMProxyShim(file_model)
        self._file_tabs[filepath] = FileTabState(
            filepath=filepath,
            display_name=display_name,
            events=[],
            search_cache=[],
            model=file_model,
            proxy=shim,
            table=file_view,
        )

        self._update_tree_item_style(filepath, is_open=True)
        self._events_tab_widget.setCurrentIndex(tab_idx)

    def _on_tree_context_menu(self, pos) -> None:
        """Right-click context menu on file tree items."""
        item = self._file_tree.itemAt(pos)
        if not item:
            return
        filepath = item.data(0, Qt.ItemDataRole.UserRole)
        if not filepath:
            return

        from PySide6.QtWidgets import QMenu
        menu = QMenu(self)

        if filepath == "__all_events__":
            if self._events_tab_widget.isTabVisible(0):
                act = menu.addAction("Close Tab")
                act.triggered.connect(lambda: self._on_file_tab_close_requested(0))
            else:
                act = menu.addAction("Open All Events")
                act.triggered.connect(self._open_all_events_tab)
            menu.exec(self._file_tree.viewport().mapToGlobal(pos))
            return
        if _is_pivot_tab_key(filepath):
            # Chain / around tab: only allow closing it (no real file to remove)
            act_close = menu.addAction(
                "Close Chain Tab" if filepath.startswith("__chain__") else "Close Tab")
            act_close.triggered.connect(lambda: self._close_file_tab(filepath))
        elif filepath in self._file_tabs:
            act_close = menu.addAction("Close Tab")
            act_close.triggered.connect(lambda: self._close_file_tab(filepath))
            menu.addSeparator()
            act_remove = menu.addAction("Remove File")
            act_remove.triggered.connect(lambda: self._remove_loaded_file(filepath))
        else:
            act_open = menu.addAction("Open in Tab")
            act_open.triggered.connect(lambda: self._create_file_tab(filepath))
            menu.addSeparator()
            act_remove = menu.addAction("Remove File")
            act_remove.triggered.connect(lambda: self._remove_loaded_file(filepath))

        menu.exec(self._file_tree.viewport().mapToGlobal(pos))

    def _create_file_tab(self, filepath: str) -> FileTabState | None:
        """Create a new tab for a specific file's events."""
        if filepath not in self._per_file_data:
            return None
        if filepath in self._file_tabs:
            # Already open — just switch to it
            state = self._file_tabs[filepath]
            idx = self._events_tab_widget.indexOf(state.table)
            if idx >= 0:
                self._events_tab_widget.setCurrentIndex(idx)
            return state

        data = self._per_file_data[filepath]
        events = data["events"]
        cache = data["search_cache"]

        model = EventTableModel()
        proxy = EventFilterProxyModel()
        proxy.filter_failed.connect(self._on_jm_filter_failed)   # Gemini 3-07
        self._wire_filter_feedback(proxy)
        proxy.setSourceModel(model)

        table = self._create_configured_table(proxy)

        # Load data with detach/re-attach optimization
        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        proxy.setDynamicSortFilter(False)
        table.setModel(None)

        model.set_events(events, search_cache=cache)
        # Build the advanced-search haystack in the background NOW.
        # Left until the first text search it froze the GUI for ~30 s
        # on 1.7M events.
        model.start_adv_cache_build()

        proxy.setDynamicSortFilter(False)
        table.setModel(proxy)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.selectionModel().selectionChanged.connect(self._on_row_selected)

        # setModel(None) above reset the header: widths and visibility again.
        self._apply_default_col_widths(table)
        self._apply_col_visibility(table, self._visible_cols)

        proxy.setDynamicSortFilter(True)
        table.setUpdatesEnabled(True)

        display_name = self._tab_label_for(filepath)
        tab_idx = self._events_tab_widget.addTab(table, display_name)
        self._events_tab_widget.setTabToolTip(tab_idx, filepath)

        # Brown × close button (replaces Qt's default platform close button)
        _btn_close = self._make_tab_close_button(
            lambda _=False, t=table: self._on_file_tab_close_requested(
                self._events_tab_widget.indexOf(t)
            )
        )
        self._events_tab_widget.tabBar().setTabButton(
            tab_idx,
            self._events_tab_widget.tabBar().ButtonPosition.RightSide,
            _btn_close,
        )

        state = FileTabState(
            filepath=filepath,
            display_name=display_name,
            events=events,
            search_cache=cache,
            model=model,
            proxy=proxy,
            table=table,
        )
        self._file_tabs[filepath] = state
        # A tab opened after Apply Profiles shows the same profiles as the rest
        # (it used to open unfiltered: Codex audit-3 P1).
        if getattr(self, "_applied_profiles", None) or self._adv_filter_cfg:   # Gemini 3-11
            proxy.set_advanced_filter(self._build_filter_config(base=self._adv_filter_cfg))

        # Bold the tree item
        self._update_tree_item_style(filepath, is_open=True)

        # Switch to the new tab
        self._events_tab_widget.setCurrentIndex(tab_idx)
        return state

    def _close_file_tab(self, filepath: str) -> None:
        """Close a file tab by filepath (works for both real-file tabs and chain tabs)."""
        state = self._file_tabs.get(filepath)
        if not state:
            return
        idx = self._events_tab_widget.indexOf(state.table)
        if idx >= 0:
            self._events_tab_widget.removeTab(idx)
        # Free model resources
        state.proxy.setSourceModel(None)
        state.model.set_events([])
        del self._file_tabs[filepath]
        self._col_filters.pop(filepath, None)
        self._around_anchor_pending.pop(filepath, None)

        if _is_pivot_tab_key(filepath):
            # Remove the chain's entry from the file tree
            root = self._file_tree.invisibleRootItem()
            for i in range(root.childCount()):
                _ti = root.child(i)
                if _ti and _ti.data(0, Qt.ItemDataRole.UserRole) == filepath:
                    root.removeChild(_ti)
                    break

            # In merged mode: if no chain tabs remain, restore the collapsed state
            if self._view_mode != "separate":
                _remaining = [k for k in self._file_tabs if _is_pivot_tab_key(k)]
                if not _remaining:
                    self._events_tab_widget.setBarCollapsed(True)
                    self._file_tree_panel.setVisible(False)
                    self._btn_tree_toggle.setEnabled(False)
                    self._btn_tree_toggle.setChecked(False)
                    self._events_content_splitter.setSizes([0, 1])
        else:
            self._update_tree_item_style(filepath, is_open=False)

    def _on_file_tab_close_requested(self, index: int) -> None:
        """Handle tab close button click."""
        widget = self._events_tab_widget.widget(index)
        if widget is self._table:
            # In separate mode the All Events tab is closeable (hide, not destroy)
            if self._view_mode == "separate":
                self._events_tab_widget.setTabVisible(0, False)
                self._update_tree_item_style("__all_events__", is_open=False)
            return
        for fp, state in list(self._file_tabs.items()):
            if state.table is widget:
                self._close_file_tab(fp)
                return

    def _on_file_tab_changed(self, index: int) -> None:
        """Handle switching between file tabs."""
        if index < 0:
            return
        # Column-popup values belong to the tab they were computed for.
        self._invalidate_col_value_cache()
        widget = self._events_tab_widget.widget(index)
        if widget is None:
            return

        # Determine which file this tab belongs to
        old_active = self._active_file_tab
        if widget is self._table:
            self._active_file_tab = None
        else:
            for fp, state in self._file_tabs.items():
                if state.table is widget:
                    self._active_file_tab = fp
                    break
            else:
                self._active_file_tab = None

        self._update_count_label()
        self._update_adv_filter_badge()
        # Bug 6 fix: refresh header ▼ indicators to match the newly active tab.
        # Guard with _table (plain attribute) — _active_table is a property that
        # always exists, so hasattr on it would never be False.
        if hasattr(self, "_table"):
            self._update_header_indicators()
        # The quick-filter badge belongs to the tab in front, too.
        if hasattr(self, "_quick_filter_widget"):
            self._update_quick_filter_badge()
        # _detail_browser is built in _build_bottom_panel(), which runs after
        # _build_events_panel().  The first addTab() fires currentChanged(0)
        # before _detail_browser exists, so guard against that.
        if hasattr(self, "_detail_browser"):
            self._detail_browser.clear()
            self._last_detail_key = None  # invalidate render cache on tab switch

        # Bug 12 fix: ATT&CK refresh only relevant in normal mode (not JM)
        if self._view_mode == "separate" and self._hw_model is None:
            QTimer.singleShot(0, self._refresh_attack_tab)

        # Invalidate the logon-session browser cache when the active tab changes
        # in normal mode.  Close the existing dialog so it can no longer apply
        # stale session filters against the newly active dataset.
        if self._hw_model is None:
            self._close_logon_sessions_dlg()
            self._close_ra_dlg()
            self._close_computer_norm_dlg()

    def _remove_loaded_file(self, filepath: str) -> None:
        """Remove a file completely — close tab + free memory."""
        self._close_file_tab(filepath)
        self._per_file_data.pop(filepath, None)
        # Remove from tree (an empty log sits inside the Empty logs group)
        from PySide6.QtWidgets import QTreeWidgetItemIterator
        it = QTreeWidgetItemIterator(self._file_tree)
        while it.value():
            item = it.value()
            if item.data(0, Qt.ItemDataRole.UserRole) == filepath:
                parent = item.parent() or self._file_tree.invisibleRootItem()
                parent.removeChild(item)
                if parent is not self._file_tree.invisibleRootItem():
                    if parent.childCount():
                        parent.setText(1, f"{parent.childCount():,}")
                    else:
                        self._file_tree.invisibleRootItem().removeChild(parent)
                break
            it += 1

    def _update_tree_item_style(self, filepath: str, is_open: bool) -> None:
        """Bold tree items that have an open tab (also inside the empty group)."""
        from PySide6.QtWidgets import QTreeWidgetItemIterator
        it = QTreeWidgetItemIterator(self._file_tree)
        while it.value():
            item = it.value()
            if item.data(0, Qt.ItemDataRole.UserRole) == filepath:
                f = item.font(0)
                f.setBold(is_open)
                item.setFont(0, f)
                break
            it += 1

    def _add_tree_entry(self, item) -> None:
        """Add a top-level entry (a pivot tab) above the Empty logs group."""
        root = self._file_tree.invisibleRootItem()
        for i in range(root.childCount()):
            if root.child(i).data(0, Qt.ItemDataRole.UserRole) == self._EMPTY_GROUP_KEY:
                self._file_tree.insertTopLevelItem(i, item)
                return
        self._file_tree.addTopLevelItem(item)

    def _make_tab_close_button(self, on_click) -> QPushButton:
        """The close button on an event tab: a small line icon that shows a
        soft background on hover (it was a bold 12 pt amber "x" glyph)."""
        from .icons import set_icon
        btn = QPushButton()
        set_icon(btn, "x", "text_muted", size=10)
        btn.setFixedSize(18, 18)
        btn.setToolTip("Close this tab")
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setStyleSheet(
            "QPushButton { border: none; background: transparent; padding: 0; margin: 0;"
            " min-height: 0; border-radius: 3px; }"
            f"QPushButton:hover {{ background: {COLORS['bg_hover']}; }}"
        )
        btn.clicked.connect(on_click)
        return btn

    def _attach_all_events_close_btn(self) -> None:
        """Attach a close button to the All Events tab (index 0) for separate mode."""
        bar = self._events_tab_widget.tabBar()
        # Remove any existing button first to avoid duplicates on re-parse
        existing = bar.tabButton(0, bar.ButtonPosition.RightSide)
        if existing is not None:
            existing.deleteLater()
        btn = self._make_tab_close_button(lambda: self._on_file_tab_close_requested(0))
        bar.setTabButton(0, bar.ButtonPosition.RightSide, btn)

    def _open_all_events_tab(self) -> None:
        """Show the All Events tab (restoring it if previously closed)."""
        self._events_tab_widget.setTabVisible(0, True)
        self._attach_all_events_close_btn()
        self._events_tab_widget.setCurrentIndex(0)
        self._active_file_tab = None
        self._update_tree_item_style("__all_events__", is_open=True)

    def _populate_file_tree(self) -> None:
        """Fill the file tree with loaded file names."""
        counts = {fp: len(d.get("events") or []) for fp, d in self._per_file_data.items()}
        self._fill_file_tree(counts, empty_openable=True)

    _EMPTY_GROUP_KEY = "__empty_logs__"

    def _fill_file_tree(self, counts: dict, empty_openable: bool) -> None:
        """The Tab-per-file list: "All Events (total)", then each log with its
        event count, then a collapsed "Empty logs (N)" group.

        Empty logs are grouped, not dropped: an empty Security log can be the
        finding (cleared), and a collection often holds dozens of empty logs
        that only push the ones with events out of sight.  *empty_openable*:
        whether an empty log's entry opens a tab (Normal mode keeps one per
        file; Juggernaut Mode has no rows to show for it).
        """
        from .icons import icon as _icon
        self._file_tree.clear()
        total = sum(counts.values())
        # "All Events" entry at top so user can reopen the merged tab
        all_item = QTreeWidgetItem(["All Events", f"{total:,}"])
        all_item.setData(0, Qt.ItemDataRole.UserRole, "__all_events__")
        all_item.setToolTip(0, "View all events from all files combined")
        f = all_item.font(0)
        f.setBold(True)
        all_item.setFont(0, f)
        self._file_tree.addTopLevelItem(all_item)
        self._style_count_column(all_item)
        names = {fp: _short_log_name(fp) for fp in counts}
        order = sorted(counts, key=lambda fp: (names[fp].casefold(), fp))
        empty = [fp for fp in order if not counts[fp]]
        for filepath in order:
            if not counts[filepath]:
                continue
            item = QTreeWidgetItem([names[filepath], f"{counts[filepath]:,}"])
            item.setData(0, Qt.ItemDataRole.UserRole, filepath)
            item.setToolTip(0, f"{filepath}\n{counts[filepath]:,} events")
            self._style_count_column(item)
            self._file_tree.addTopLevelItem(item)
        if empty:
            grp = QTreeWidgetItem(["Empty logs", f"{len(empty):,}"])
            grp.setData(0, Qt.ItemDataRole.UserRole, self._EMPTY_GROUP_KEY)
            grp.setToolTip(0, "Logs with no events -- empty, or cleared. Click to show them.")
            grp.setIcon(0, _icon("chevron-right", "text_muted", 12))
            grp.setForeground(0, QColor(COLORS["text_dim"]))
            self._style_count_column(grp)
            self._file_tree.addTopLevelItem(grp)
            for filepath in empty:
                ch = QTreeWidgetItem([names[filepath]])
                ch.setData(0, Qt.ItemDataRole.UserRole, filepath if empty_openable else None)
                ch.setToolTip(0, f"{filepath}\nNo events: the log is empty or was cleared")
                ch.setForeground(0, QColor(COLORS["text_muted"]))
                grp.addChild(ch)
            grp.setExpanded(False)

    @staticmethod
    def _style_count_column(item) -> None:
        item.setTextAlignment(1, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        item.setForeground(1, QColor(COLORS["text_dim"]))

    def _toggle_empty_group(self, item) -> None:
        from .icons import icon as _icon
        item.setExpanded(not item.isExpanded())
        item.setIcon(0, _icon("chevron-down" if item.isExpanded() else "chevron-right",
                              "text_muted", 12))

    # =========================================================================
    # FILE MANAGEMENT
    # =========================================================================

    def _add_path(self, path: str) -> None:
        """Add a single path to the file list widget (dedup)."""
        # Strip argv artifacts (surrounding quotes / whitespace) at the door so
        # a directly-passed path is stored the same way a dialog-picked one is.
        path = self._normalize_path(path)
        if not path:
            return
        existing = [self._file_list.item(i).data(Qt.ItemDataRole.UserRole)
                    for i in range(self._file_list.count())]
        if path in existing:
            return
        if os.path.isfile(path) and not path.lower().endswith(".evtx"):
            # It was listed and only refused at Parse (audit UX-6).
            self._set_status(f"Not added: {os.path.basename(path)} is not an .evtx file")
            return
        item = QListWidgetItem(os.path.basename(path) if os.path.isfile(path) else path)
        item.setData(Qt.ItemDataRole.UserRole, path)
        item.setToolTip(path)
        self._file_list.addItem(item)
        if self._persist_layout_enabled():
            self._remember_input(path)
        self._act_ps_extract.setEnabled(True)

    # ── Recent inputs ─────────────────────────────────────────────────────────

    _RECENT_KEY = "recent_inputs"
    _RECENT_MAX = 10

    def _recent_inputs(self) -> list[str]:
        try:
            v = QSettings("EventHawk", "GUI").value(self._RECENT_KEY, []) or []
        except Exception:
            return []
        if isinstance(v, str):
            v = [v]
        return [str(x) for x in v if str(x).strip()]

    def _remember_input(self, path: str) -> None:
        if not path:
            return
        norm = os.path.normcase(os.path.abspath(path))
        items = [x for x in self._recent_inputs() if os.path.normcase(os.path.abspath(x)) != norm]
        items.insert(0, path)
        QSettings("EventHawk", "GUI").setValue(self._RECENT_KEY, items[: self._RECENT_MAX])

    def _populate_recent_menu(self) -> None:
        m = self._recent_menu
        m.clear()
        items = self._recent_inputs()
        if not items:
            a = m.addAction("No recent files or folders")
            a.setEnabled(False)
            return
        for path in items:
            label = path if len(path) <= 70 else path[:30] + "\u2026" + path[-38:]
            a = m.addAction(label.replace("&", "&&"))
            a.setToolTip(path)
            a.triggered.connect(lambda _c=False, pp=path: self._open_recent(pp))
        m.addSeparator()
        m.addAction("Clear Recent").triggered.connect(
            lambda: QSettings("EventHawk", "GUI").remove(self._RECENT_KEY))

    def _open_recent(self, path: str) -> None:
        if not os.path.exists(path):
            items = [x for x in self._recent_inputs() if x != path]
            QSettings("EventHawk", "GUI").setValue(self._RECENT_KEY, items)
            self._set_status(f"Not found, removed from Open Recent: {path}")
            return
        self._add_path(path)
        self._set_status(f"Queued {os.path.basename(path.rstrip(os.sep)) or path} \u2014 press Parse to load it")

    # ── Keyboard shortcuts ────────────────────────────────────────────────────

    SHORTCUTS = (
        ("Ctrl+O", "Add files"),
        ("Ctrl+Shift+O", "Add a folder"),
        ("Ctrl+F", "Search all event text (Enter applies, Esc clears)"),
        ("Ctrl+Shift+F", "Advanced filter"),
        ("Ctrl+B", "Bookmark / unbookmark the selected event"),
        ("Ctrl+C", "Copy the selected event (in the event table)"),
        ("Ctrl+\\", "Show / hide the side panel"),
        ("Ctrl+Shift+A", "Show / hide the analysis panel (ATT&CK, IOCs, Chains, Bookmarks)"),
        ("Ctrl+S", "Export events"),
        ("Ctrl+/", "This list"),
        ("Ctrl+Q", "Exit"),
    )

    def _set_analysis_panel_visible(self, on: bool) -> None:
        """Show or hide the analysis tabs beside the event detail (remembered)."""
        w = getattr(self, "_analysis_widget", None)
        if w is None:
            return
        on = bool(on)
        w.setVisible(on)
        for ctl in (getattr(self, "_btn_analysis_panel", None), getattr(self, "_act_analysis_panel", None)):
            if ctl is not None and ctl.isChecked() != on:
                ctl.blockSignals(True)
                ctl.setChecked(on)
                ctl.blockSignals(False)
        if self._persist_layout_enabled():
            QSettings("EventHawk", "GUI").setValue("analysis_panel_visible", on)

    def _shortcut_bookmark(self) -> None:
        if self._btn_bookmark_event.isEnabled():
            self._btn_bookmark_event.click()

    def _show_shortcuts(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("Keyboard Shortcuts")
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(18, 16, 18, 14)
        lay.setSpacing(10)
        grid = QGridLayout()
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(6)
        for r, (keys, what) in enumerate(self.SHORTCUTS):
            k = QLabel(keys)
            k.setStyleSheet(
                f"font-family: Consolas, monospace; color: {COLORS['text']}; "
                f"background: {COLORS['bg_header']}; border-radius: 3px; padding: 2px 6px;")
            grid.addWidget(k, r, 0, Qt.AlignmentFlag.AlignLeft)
            grid.addWidget(QLabel(what), r, 1)
        lay.addLayout(grid)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        bb.rejected.connect(dlg.reject)
        bb.accepted.connect(dlg.accept)
        lay.addWidget(bb)
        dlg.exec()

    # ── Drag and drop ─────────────────────────────────────────────────────────

    def _connect_jm_model_signals(self, model) -> None:
        """Signals every Juggernaut model in a table needs beyond busy state."""
        if hasattr(model, "filter_failed"):
            model.filter_failed.connect(self._on_jm_filter_failed)

    def _on_jm_filter_failed(self, message: str) -> None:
        """A Juggernaut filter could not be run: the view shows MORE events than
        the filter asks for (never fewer), so say so plainly instead of
        letting it pass as filtered (Codex audit-5 E5-05)."""
        now = time.monotonic()
        last = getattr(self, "_last_filter_failure", None)
        if last and last[0] == message and now - last[1] < 3:
            return      # the same filter mirrored to several tabs fails once each
        self._last_filter_failure = (message, now)
        self._set_status("Filter could not be applied — the table is NOT filtered")
        self._warn_blocking(
            "Filter could not be applied",
            f"{message}\n\nThe table is NOT filtered: it shows every event of this view, "
            "as if no such filter were set. Change or clear the filter.",
            icon=QMessageBox.Icon.Critical)

    def _parse_running(self) -> bool:
        return any(wk is not None and wk.isRunning()
                   for wk in (getattr(self, "_worker", None), getattr(self, "_hw_worker", None)))

    @staticmethod
    def _drop_candidate(url) -> bool:
        """Cheap check for drag-enter: a local folder or a local .evtx file."""
        if not url.isLocalFile():
            return False
        p = url.toLocalFile()
        return os.path.isdir(p) or p.lower().endswith(".evtx")

    @staticmethod
    def _paths_from_drop(urls) -> "tuple[list[str], list[tuple[str, str]]]":
        """Split dropped URLs into paths to add and (path, reason) skipped.

        A folder is added only when it holds at least one .evtx file somewhere
        beneath it (the parse collects them recursively); anything not added
        is returned with the reason so the caller can say so.
        """
        added: list[str] = []
        skipped: list[tuple[str, str]] = []
        for url in urls:
            if not url.isLocalFile():
                skipped.append((url.toString(), "not a local file"))
                continue
            p = os.path.normpath(url.toLocalFile())
            if os.path.isdir(p):
                has_evtx = any(f.lower().endswith(".evtx")
                               for _d, _s, files in os.walk(p) for f in files)
                if has_evtx:
                    added.append(p)
                else:
                    skipped.append((p, "no .evtx files inside"))
            elif not os.path.exists(p):
                skipped.append((p, "not found"))
            elif p.lower().endswith(".evtx"):
                added.append(p)
            else:
                skipped.append((p, "not an .evtx file"))
        return added, skipped

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if self._parse_running():
            self._set_status("Parsing in progress — files can be added when it finishes")
            event.ignore()
            return
        md = event.mimeData()
        if md.hasUrls() and any(self._drop_candidate(u) for u in md.urls()):
            event.acceptProposedAction()
            self._drop_overlay.show_over(self)
        else:
            event.ignore()

    def dragMoveEvent(self, event) -> None:  # noqa: N802
        if self._drop_overlay.isVisible():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragLeaveEvent(self, event) -> None:  # noqa: N802
        self._drop_overlay.hide()
        event.accept()

    def dropEvent(self, event) -> None:  # noqa: N802
        self._drop_overlay.hide()
        if self._parse_running():
            self._set_status("Parsing in progress — files can be added when it finishes")
            event.ignore()
            return
        added, skipped = self._paths_from_drop(event.mimeData().urls())
        before = self._file_list.count()
        for p in added:
            self._add_path(p)
        n_new = self._file_list.count() - before
        msg = f"Added {n_new} item(s) by drag and drop"
        if len(added) > n_new:
            msg += f" ({len(added) - n_new} already in the list)"
        if skipped:
            msg += (f"; {len(skipped)} skipped — "
                    + ", ".join(f"{os.path.basename(p) or p} ({why})" for p, why in skipped))
            for p, why in skipped:
                logger.warning("drag and drop: skipped %s (%s)", p, why)
        self._set_status(msg)
        event.acceptProposedAction()

    def _on_add_files(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Select EVTX Files", "", "EVTX Files (*.evtx);;All Files (*)"
        )
        for p in paths:
            self._add_path(p)

    def _on_add_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Select Directory containing EVTX files")
        if d:
            self._add_path(d)

    @staticmethod
    def _normalize_path(p: str) -> str:
        """Clean a path that may carry argv artifacts before filesystem checks.

        Strips surrounding whitespace and a single layer of surrounding quotes
        (a directly-passed path, e.g. via a shell or "Open with", can arrive
        wrapped in quotes or with a trailing space).  Does NOT alter the inner
        characters — in particular a ``%4`` in an EVTX channel filename is left
        intact; if a shell/batch layer already stripped it upstream, that damage
        happened before we ever saw the path (see _collect_files_report's
        unresolved reporting, which surfaces such a path instead of dropping it).
        """
        if not p:
            return ""
        p = str(p).strip()
        if len(p) >= 2 and p[0] == p[-1] and p[0] in ('"', "'"):
            p = p[1:-1].strip()
        return os.path.expanduser(p)

    def _collect_files_report(self) -> tuple[list[str], list[str]]:
        """Collect .evtx files from the list, and report entries that matched none.

        Returns ``(files, unresolved)`` where *unresolved* holds the raw list
        entries that resolved to ZERO .evtx files (a bad/mangled path or an
        empty directory).  Surfacing these is what stops a directly-passed file
        from failing silently: previously such an entry was dropped without a
        trace, so the parse looked like it simply "did nothing".
        """
        files: list[str] = []
        seen: set[str] = set()
        unresolved: list[str] = []
        for i in range(self._file_list.count()):
            raw = self._file_list.item(i).data(Qt.ItemDataRole.UserRole)
            pp = Path(self._normalize_path(raw))
            matched = 0
            if pp.is_dir():
                for f in sorted(pp.rglob("*.evtx")):
                    matched += 1
                    s = str(f)
                    if s not in seen:
                        seen.add(s)
                        files.append(s)
            elif pp.is_file() and pp.suffix.lower() == ".evtx":
                matched = 1
                s = str(pp)
                if s not in seen:
                    seen.add(s)
                    files.append(s)
            if matched == 0:
                unresolved.append(str(raw))
        return files, unresolved

    def _collect_files(self) -> list[str]:
        """Recursively collect .evtx files from all entries in the file list."""
        return self._collect_files_report()[0]

    # ── Volume validation (Safety Gate) ──────────────────────────────────

    # ── RAM budgeting ────────────────────────────────────────────────────
    # Measured, not guessed: loading 210 MB of real EVTX into Normal Mode cost
    # 863 MB of RSS (548 MB event dicts + 112 MB table model + 203 MB search
    # caches) = 4.1x the on-disk size once every cache is warm.  Rounded up a
    # little because event shape varies by channel.
    _RAM_PER_EVTX_BYTE = 4.5
    # Per materialised event dict, for analysis in Juggernaut Mode:
    # 337,558 events cost 548 MB of dicts => ~1.7 KB each.
    _RAM_PER_EVENT = 1_700
    # Never hand more than this share of FREE memory to one dataset; the OS,
    # Qt, and whatever else the analyst is running need the rest.
    _RAM_BUDGET_SHARE = 0.5
    # Floor/ceiling so a machine reporting odd numbers still gets a sane gate.
    _RECOMMENDED_MIN_SIZE = 200 * 1024 ** 2
    _RECOMMENDED_MAX_CAP  = 8 * 1024 ** 3

    @staticmethod
    def _available_ram() -> int:
        """Bytes of RAM actually free right now, or 0 if it cannot be read."""
        try:
            import psutil
            return int(psutil.virtual_memory().available)
        except Exception:
            return 0

    # Responsiveness ceiling, separate from the RAM ceiling and measured
    # rather than guessed.  On 1,710,518 real events Normal Mode blocks the GUI
    # for ~6 s on a single event-id filter, ~3.7 s on a sort and ~18 s clearing
    # a text filter -- QSortFilterProxyModel rebuilds its row mapping on every
    # change and that cost is in the row count, not in RAM.  Around 750k events
    # those stalls are still ~2-3 s; past it the tool stops feeling usable even
    # on a machine with memory to spare.
    _RESPONSIVE_MAX_EVENTS = 750_000
    # Bytes of EVTX per event, measured on the sample corpus
    # (1,466 MB -> 1,710,518 events).  Used only to estimate the event count
    # BEFORE parsing, which is the only moment the gate can still help.
    _BYTES_PER_EVENT = 860

    @classmethod
    def _estimated_events(cls, total_bytes: int) -> int:
        return int(total_bytes / cls._BYTES_PER_EVENT) if total_bytes > 0 else 0

    @classmethod
    def _recommended_max_size(cls) -> int:
        """Largest EVTX volume Normal Mode should attempt, given free RAM.

        Was a hardcoded 700 MB, which is simultaneously too strict on a 64 GB
        workstation and too generous on an 8 GB laptop that already has a
        browser open.  Falls back to the old constant when free RAM is
        unreadable, so the gate never disappears entirely.
        """
        avail = cls._available_ram()
        if avail <= 0:
            return 700 * 1024 ** 2
        budget = int(avail * cls._RAM_BUDGET_SHARE / cls._RAM_PER_EVTX_BYTE)
        return max(cls._RECOMMENDED_MIN_SIZE, min(budget, cls._RECOMMENDED_MAX_CAP))

    @staticmethod
    def _human_size(n: int) -> str:
        """Convert bytes to a human-readable string (e.g. '1.23 GB')."""
        for unit in ("B", "KB", "MB", "GB", "TB"):
            if abs(n) < 1024:
                return f"{n:.2f} {unit}" if unit != "B" else f"{n} B"
            n /= 1024  # type: ignore[assignment]
        return f"{n:.2f} PB"

    def _check_volume(self, files: list[str]) -> str:
        """
        Calculate total size of EVTX files and warn if over the limit.

        Returns
        -------
        'proceed'    – user accepted Normal Mode risk
        'juggernaut' – user chose Juggernaut Mode
        'cancel'     – user cancelled
        """
        import os
        total = sum(os.path.getsize(f) for f in files if os.path.isfile(f))
        limit = self._recommended_max_size()
        est_events = self._estimated_events(total)
        # Two independent ceilings. RAM is not the only way Normal Mode becomes
        # unusable: a machine with plenty free still stalls for seconds per
        # filter once the proxy is mapping millions of rows, and that is the
        # complaint users actually report.
        _laggy = est_events > self._RESPONSIVE_MAX_EVENTS
        if total <= limit and not _laggy:
            return "proceed"

        human = self._human_size(total)
        _avail = self._available_ram()
        msg = QMessageBox(self)
        msg.setWindowTitle("\u26a0  Large Data Volume Detected")
        msg.setIcon(QMessageBox.Icon.Warning)
        msg.setText(
            f"<b>Total size: {human}</b>  ({len(files)} files)<br><br>"
            + (f"That is roughly <b>{est_events:,} events</b>. Past about "
               f"{self._RESPONSIVE_MAX_EVENTS:,}, Normal Mode stalls for "
               f"<b>seconds on every filter and sort</b> — measured at ~6 s to "
               f"filter and ~18 s to clear a text search on 1.7M events — "
               f"because the table rebuilds its row mapping each time. That "
               f"happens even with memory to spare.<br><br>"
               if _laggy else
               f"This exceeds the recommended limit of "
               f"<b>{self._human_size(limit)}</b> for Normal Mode "
               f"on this machine.<br><br>")
            + (f"That limit is computed from the "
               f"<b>{self._human_size(_avail)} of RAM free right now</b> — "
               f"Normal Mode needs roughly {self._RAM_PER_EVTX_BYTE:g}× the "
               f"on-disk size once search caches are warm, so this load would "
               f"want about <b>{self._human_size(int(total * self._RAM_PER_EVTX_BYTE))}</b>."
               f"<br><br>" if _avail else
               "Free RAM could not be read, so the historical 700 MB limit is "
               "being used.<br><br>")
            + f"Loading this much data in-memory may cause the tool to "
            f"<b>lag or crash</b>.<br><br>"
            f"<span style='color:#2a5a8a'>&#9889; <b>Juggernaut Mode</b></span> "
            f"processes large log sets without loading everything into RAM."
        )
        msg.setStyleSheet(
            "QLabel { font-size: 13px; } "
            "QPushButton { min-width: 140px; padding: 6px 14px; }"
        )
        btn_juggernaut = msg.addButton("\u26a1 Use Juggernaut Mode", QMessageBox.ButtonRole.ApplyRole)
        btn_proceed    = msg.addButton("Proceed Anyway",          QMessageBox.ButtonRole.AcceptRole)
        btn_cancel     = msg.addButton("Cancel",                   QMessageBox.ButtonRole.RejectRole)
        msg.setDefaultButton(btn_juggernaut)
        msg.exec()

        clicked = msg.clickedButton()
        if clicked == btn_juggernaut:
            return "juggernaut"
        if clicked == btn_proceed:
            return "proceed"
        return "cancel"

    # =========================================================================
    # JUGGERNAUT MODE (HEAVYWEIGHT)
    # =========================================================================

    _hw_worker  = None   # type: HeavyweightParseWorker | None
    _hw_model   = None   # type: HeavyweightTableModel  | None
    _hw_con     = None   # type: object | None  (sqlite3.Connection)
    _hw_db_path = None   # type: str | None  (path to SQLite session file)
    _hw_profile_signal_connected = False
    _hw_profile_filter_timer = None   # type: QTimer | None  (150ms debounce)
    _hw_profile_signal_cb    = None   # type: callable | None  (stored for disconnect)
    _hw_loading_dlg       = None   # type: QDialog | None  — "Please Wait" modal overlay
    _hw_loading_lbl       = None   # type: QLabel  | None  — detail line inside loading dlg
    _hw_loading_bar       = None   # type: QProgressBar | None  — progress bar inside loading dlg
    _hw_filter_busy_timer = None   # type: QTimer | None  — delays overlay so fast ops don't flash

    # ── Juggernaut loading overlay ────────────────────────────────────────────────

    def _show_hw_loading_dialog(
        self,
        heading: str = "Please Wait — Loading Events",
        detail: str = "Starting parse…",
    ) -> None:
        """Show a modal 'Please Wait' dialog that blocks the main window.

        The dialog has no close button and cannot be dismissed manually.
        Closed automatically by _close_hw_loading_dialog() when the operation
        completes (parse, filter, or sort).

        Parameters
        ----------
        heading : str
            Bold title line shown inside the dialog.
        detail : str
            Smaller subtitle; can be updated live via _hw_loading_lbl.
        """
        # Guard: only one dialog at a time
        if self._hw_loading_dlg is not None:
            return

        dlg = QDialog(self)
        # Shared by Normal mode too (host names, logon sessions, big filters);
        # titling it "Juggernaut Mode" there told the analyst the wrong mode.
        _w = getattr(self, "_hw_worker", None)
        _jm = self._hw_model is not None or (_w is not None and self._thread_running(_w))
        dlg.setWindowTitle("⚡  Juggernaut Mode" if _jm else "EventHawk — Please Wait")
        # Remove the close / minimise / maximise buttons entirely
        dlg.setWindowFlags(
            Qt.WindowType.Dialog |
            Qt.WindowType.CustomizeWindowHint |
            Qt.WindowType.WindowTitleHint
        )
        # Window-modal: blocks this window only (other open dialogs still work)
        dlg.setWindowModality(Qt.WindowModality.WindowModal)
        dlg.setFixedSize(440, 155)

        root = QVBoxLayout(dlg)
        root.setContentsMargins(28, 22, 28, 22)
        root.setSpacing(10)

        # ── Heading ───────────────────────────────────────────────────────────
        heading_lbl = QLabel(heading)
        hf = heading_lbl.font()
        hf.setPointSize(11)
        hf.setBold(True)
        heading_lbl.setFont(hf)
        heading_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        root.addWidget(heading_lbl)

        # ── Detail line (updated live by callers) ─────────────────────────────
        detail_lbl = QLabel(detail)
        detail_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        root.addWidget(detail_lbl)

        # ── Progress bar (indeterminate — marquee animation) ──────────────────
        bar = QProgressBar()
        bar.setRange(0, 0)
        bar.setTextVisible(False)
        bar.setFixedHeight(10)
        root.addWidget(bar)

        # ── Hint text ─────────────────────────────────────────────────────────
        hint = QLabel("The window will unlock automatically when done.")
        hnt_f = hint.font()
        hnt_f.setPointSize(8)
        hint.setFont(hnt_f)
        hint.setStyleSheet("color: gray;")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        root.addWidget(hint)

        dlg.show()

        # Centre on the parent window
        parent_geo = self.frameGeometry()
        dlg.move(parent_geo.center() - dlg.rect().center())

        self._hw_loading_dlg = dlg
        self._hw_loading_lbl = detail_lbl
        self._hw_loading_bar = bar

    # Below this many events a normal-mode filter pass is fast enough that a
    # dialog would only flash. Measured: ~40k events filter in well under 100ms.
    _NORMAL_BUSY_MIN_ROWS = 25_000

    # Logon Sessions builds its sessions on the GUI thread in both modes
    # (Juggernaut also queries the shards there).  Measured ~0.4 s per 122k
    # events, so a large Security log froze the window for tens of seconds
    # with nothing on screen to say it was working.
    _LOGON_BUSY_MIN_ROWS = 100_000

    class _BusyHandle:
        def __init__(self, owner: "MainWindow", shown: bool) -> None:
            self._owner, self.shown = owner, shown

        def dismiss(self) -> None:
            """Close the wait dialog now, e.g. before showing a message box."""
            if self.shown:
                self.shown = False
                self._owner._close_hw_loading_dialog()

    @contextlib.contextmanager
    def _busy_wait(self, heading: str, detail: str, rows: int, min_rows: int):
        """Show the Please-Wait dialog around GUI-thread work on *rows* events.

        Shown only when *rows* >= *min_rows* and no other wait dialog is up
        (it is never taken over or closed on another job's behalf).  Yields a
        handle whose dismiss() closes it early; it is always closed on exit.
        """
        shown = False
        if rows >= min_rows and self._hw_loading_dlg is None:
            try:
                self._show_hw_loading_dialog(
                    heading=heading, detail=f"{detail}  ({rows:,} events)")
                QApplication.processEvents()   # paint it before the thread blocks
                shown = True
            except Exception:
                shown = False
        handle = MainWindow._BusyHandle(self, shown)
        try:
            yield handle
        finally:
            handle.dismiss()

    @contextlib.contextmanager
    def _normal_filter_busy(self, detail: str = "Applying filter…",
                            rows: "int | None" = None,
                            heading: str = "Please Wait — Applying Filter"):
        """Show the Please-Wait dialog around a NORMAL-mode filter pass.

        Juggernaut filtering runs on a worker and already drives this dialog
        from busy_started/busy_finished.  Normal mode filters on the GUI
        thread, so until now the window simply froze -- seconds of no repaint,
        no cursor change, nothing to distinguish "working" from "hung".

        processEvents() is needed because the very thread that would paint the
        dialog is the one about to block; without it the dialog is created but
        never drawn.
        """
        # A column-popup sweep still running from the last filter change is stale
        # now, and competing with this filter for the interpreter lock made every
        # other filter 3-4x slower (dynamic filter timing, 2026-11-01): stop it.
        _t = getattr(self, "_norm_prewarm_timer", None)
        if _t is not None:
            _t.stop()
        _sweep = getattr(self, "_norm_prewarm_worker", None)
        if self._thread_running(_sweep):
            _sweep.cancel()
            _sweep.wait(2000)
        shown = False
        if rows is not None:
            _rows = rows
        else:
            try:
                _src = self._active_proxy.sourceModel()
                _rows = _src.rowCount() if _src is not None else 0
            except Exception:
                _rows = 0
        if _rows >= self._NORMAL_BUSY_MIN_ROWS and self._hw_loading_dlg is None:
            try:
                self._show_hw_loading_dialog(
                    heading=heading,
                    detail=f"{detail}  ({_rows:,} events)",
                )
                QApplication.processEvents()
                shown = True
            except Exception:
                shown = False
        try:
            yield
        finally:
            if shown:
                self._close_hw_loading_dialog()
            # The visible slice just changed, so any cached popup values are
            # for the OLD slice. Drop them and warm the new ones in the
            # background, so the next header click is instant.
            self._col_value_cache = {}
            self._schedule_normal_col_prewarm()

    def _close_hw_loading_dialog(self) -> None:
        """Dismiss and destroy the 'Please Wait' loading dialog."""
        if self._hw_loading_dlg is not None:
            self._hw_loading_dlg.close()
            self._hw_loading_dlg.deleteLater()
            self._hw_loading_dlg = None
            self._hw_loading_lbl = None
            self._hw_loading_bar = None

    # ── Filter / sort busy overlay (Juggernaut mode only) ─────────────────────
    #
    # HeavyweightTableModel emits busy_started when _invalidate() or sort() is
    # called and busy_finished when the deferred COUNT(*) completes.
    #
    # A 150 ms delay timer prevents a flash for fast index-covered queries
    # (e.g. event_id filter with idx_event_id) while still showing the overlay
    # for slow INSTR text searches (200–500 ms on large datasets).

    @Slot()
    def _on_hw_filter_busy_started(self) -> None:
        """Model signalled that a filter/sort invalidation has started."""
        if self._hw_filter_busy_timer is None:
            self._hw_filter_busy_timer = QTimer(self)
            self._hw_filter_busy_timer.setSingleShot(True)
            self._hw_filter_busy_timer.timeout.connect(self._on_hw_filter_busy_show)
        # (Re-)start the delay; if busy_finished fires within 150 ms the timer
        # is cancelled and no dialog appears — zero visual disruption for fast ops.
        self._hw_filter_busy_timer.start(150)

    @Slot()
    def _on_hw_filter_busy_finished(self) -> None:
        """Model signalled that the filter/sort COUNT has completed."""
        if self._hw_filter_busy_timer is not None:
            self._hw_filter_busy_timer.stop()
        self._close_hw_loading_dialog()
        # A per-file or around tab starts empty and fills here; the count was
        # last set on the tab switch, so without this it kept saying 0 events.
        self._update_count_label()
        QTimer.singleShot(0, self._restore_focus_after_filter)
        # The view has settled — get the column popups ready NOW rather than
        # when the analyst clicks a header.
        self._schedule_col_prewarm()

    # ── Column-popup prewarming ───────────────────────────────────────────
    # Values are cached per (col_key, cascade WHERE), so the cache is
    # self-invalidating: change the filter and the key changes with it. There
    # is no staleness window and nothing to remember to clear.
    # NOT a mutable class default: that would be shared by every MainWindow
    # until someone happened to rebind it. _col_cache() hands out a per-instance
    # dict on first use.
    _col_prewarm_workers = ()       # type: tuple  (one sweep = one per WHERE group)
    _col_prewarm_timer  = None      # type: QTimer | None

    def _invalidate_col_value_cache(self) -> None:
        """Drop cached column-popup values: the visible slice just changed.

        The normal-mode cache key is ("normal", col_key, len(visible_events),
        id(proxy)) --
        a COUNT, not the filter's identity -- so two different filters that
        happen to select the same number of events collide, and the second is
        served the first's values.  On the real corpus event_id 8193 and 1025
        both select 402 events but span 50 and 2 dates: every one of the 52
        dates would carry a wrong count, and 48 of the dates offered would
        match no rows at all.  ``_normal_filter_busy`` already drops the cache
        for the paths that route through it; these are the ones that do not.

        Clearing (rather than widening the key) is deliberate -- a wider key
        still breaks silently the moment a filter dimension is forgotten,
        whereas an empty cache can only cost a recompute.
        """
        self._col_value_cache = {}

    def _col_cache(self) -> dict:
        _c = self.__dict__.get("_col_value_cache")
        if _c is None:
            _c = {}
            self._col_value_cache = _c
        return _c

    def _col_cache_key(self, col_key: str):
        try:
            where_sql, where_params = self._build_col_cascade_where(col_key)
        except Exception:
            return None
        # The table is part of the key: a snapshot around tab counts over its
        # own subset, so the same WHERE there means different values.
        return (col_key, where_sql or "", tuple(where_params or []), id(self._jm_col_table()))

    def _schedule_col_prewarm(self) -> None:
        """Debounced: rapid filter changes must not start a sweep each time."""
        if self._hw_model is None:
            return
        if self._col_prewarm_timer is None:
            self._col_prewarm_timer = QTimer(self)
            self._col_prewarm_timer.setSingleShot(True)
            self._col_prewarm_timer.timeout.connect(self._start_col_prewarm)
        self._col_prewarm_timer.start(300)

    def _start_col_prewarm(self) -> None:
        from evtx_tool.gui.jm_col_worker import ColValuePrewarmWorker
        if self._hw_model is None:
            return
        # Supersede the in-flight sweep: its results are for the previous filter.
        # A sweep is one worker PER WHERE GROUP -- each filterable column shares a
        # cascade except its own quick filter, so N active quick filters produce
        # N+1 groups.  This used to keep only the last worker it created, leaving
        # the other N running: they finished their DuckDB sweeps and emitted
        # column_ready for the OLD filter, which _on_col_prewarmed then filed
        # under the CURRENT cache key.
        for _old in self._col_prewarm_workers:
            if self._thread_running(_old):
                _old.cancel()
        self._col_value_cache = {}

        cols = list(ColumnFilterPopup.FILTERABLE.values())
        if not cols:
            return
        # Every filterable column shares one cascade EXCEPT its own quick
        # filter, so group by the WHERE each column actually needs.
        by_where: dict = {}
        for ck in cols:
            key = self._col_cache_key(ck)
            if key is None:
                continue
            by_where.setdefault((key[1], key[2]), []).append(ck)
        _started = []
        _table = self._jm_col_table()
        if _table is None:
            return
        for (where_sql, where_params), keys in by_where.items():
            w = ColValuePrewarmWorker(
                _table, keys,
                where_sql=where_sql or None, where_params=list(where_params),
                parent=self,
            )
            # Bind the WHERE (and table) this sweep was issued for, so a result
            # that lands after the filter moved on is filed under the key it
            # was actually computed for (where it will simply miss) instead of
            # the key that is current when it arrives (where it would be served
            # as if fresh).
            w.column_ready.connect(
                lambda ck, vals, _ws=where_sql, _wp=tuple(where_params), _t=id(_table):
                    self._on_col_prewarmed(ck, vals, _ws, _wp, _t)
            )
            _started.append(w)
            w.start()
            self._track_col_worker(w)
        self._col_prewarm_workers = tuple(_started)

    def _schedule_normal_col_prewarm(self) -> None:
        """Debounced prewarm of the column popups for NORMAL mode."""
        if self._hw_model is not None:
            return                      # Juggernaut has its own sweep
        if getattr(self, "_norm_prewarm_timer", None) is None:
            self._norm_prewarm_timer = QTimer(self)
            self._norm_prewarm_timer.setSingleShot(True)
            self._norm_prewarm_timer.timeout.connect(self._start_normal_col_prewarm)
        self._norm_prewarm_timer.start(350)

    def _start_normal_col_prewarm(self) -> None:
        from evtx_tool.gui.jm_col_worker import NormalColValuePrewarmWorker
        if self._hw_model is not None or self._active_proxy is None:
            return
        _old = getattr(self, "_norm_prewarm_worker", None)
        if self._thread_running(_old):
            _old.cancel()
        by_col: dict = {}
        _sizes: dict = {}
        for _idx, _ck in list(ColumnFilterPopup.FILTERABLE.items()):
            try:
                _evs = self._active_proxy.collect_source_events_for_popup(_ck)
            except Exception:
                continue
            if not _evs:
                continue
            _sizes[_ck] = len(_evs)
            if ("normal", _ck, len(_evs), id(self._active_proxy)) in self._col_cache():
                continue
            by_col[_ck] = _evs
        if not by_col:
            return
        # ONE worker for all columns. One thread per column would be ~15
        # threads each walking the event list in Python, contending on the GIL
        # and stuttering the UI this prewarm exists to keep smooth.
        _w = NormalColValuePrewarmWorker(by_col, parent=self)

        def _ready(ck, vals, w=_w, sz=_sizes, px=id(self._active_proxy), cache=self._col_cache()):
            # Every change of the visible slice replaces the cache dict.  A
            # sweep started for the old slice could still deliver (its signals
            # were already queued, or nothing cancelled it) and filed the old
            # slice's values in the new cache, keyed by the old slice's SIZE:
            # a later filter selecting the same number of events was then
            # offered the old values (wrong counts, dates matching no rows).
            # So a sweep files only into the cache it started with, and only
            # while it is the current, uncancelled sweep.
            if (not vals or w._cancel or w is not getattr(self, "_norm_prewarm_worker", None)
                    or self.__dict__.get("_col_value_cache") is not cache):
                return
            cache[("normal", ck, sz.get(ck, 0), px)] = vals
        _w.column_ready.connect(_ready)
        self._norm_prewarm_worker = _w
        _w.start()
        self._track_col_worker(_w)

    @Slot(str, object)
    def _on_col_prewarmed(self, col_key: str, values: dict,
                          where_sql=None, where_params=None, table_id=None) -> None:
        """File a prewarmed column's values under the key they belong to.

        *where_sql* / *where_params* are the ones the sweep was issued with.
        Recomputing the key here instead would file values computed for the
        previous filter under whatever filter is current when the signal is
        delivered -- the emit happens on the worker thread and the slot runs on
        the GUI thread, so the filter can change in between.
        """
        if where_sql is None and where_params is None:
            key = self._col_cache_key(col_key)
        else:
            key = (col_key, where_sql or "", tuple(where_params or []),
                   table_id if table_id is not None else id(self._jm_col_table()))
        if key is not None:
            self._col_cache()[key] = values

    def _on_hw_filter_busy_show(self) -> None:
        """Called 150 ms after busy_started if the query is still running."""
        self._show_hw_loading_dialog(
            heading="Please Wait — Updating Results",
            detail="Querying events…",
        )

    def _launch_juggernaut_mode(self, files: list[str]) -> None:
        """Start Juggernaut Mode: parse via pyevtx-rs → SQLite."""
        from evtx_tool.gui.heavyweight_worker import HeavyweightParseWorker

        # Capture view mode NOW — the normal parse path sets this AFTER the
        # juggernaut branch so it would always stay "merged" without this fix.
        self._view_mode = "separate" if self._radio_separate.isChecked() else "merged"

        # Cancel any running analysis from previous parse
        if self._analysis_runner is not None and self._analysis_runner.is_running():
            self._analysis_runner.request_stop()
            self._analysis_runner = None

        self._last_parsed_files = files   # needed by Hayabusa in JM mode

        self._clear_results()
        self._parse_start_ts = time.monotonic()
        self._parse_state = None
        self._progress_bar.setValue(0)
        self._btn_parse.setEnabled(False)
        self._btn_stop.setEnabled(True)

        # Parse EVERYTHING.  Ticked profiles used to be passed here as the
        # parse filter, so the events outside them were never loaded: unticking,
        # None + Apply or Clear All Filters could not bring them back (only a
        # re-parse could), and the Tools menu saw only the profile's events.
        # The ticked profiles are applied to the VIEW once loading finishes.
        logger.info("Parse started: %d file(s), Juggernaut Mode", len(files))
        # parent=self: the window owns the thread, so dropping the Python
        # reference (cleanup, Stop, a new parse) can never destroy it while it
        # runs -- that was a native abort on File > Exit mid-parse (Codex
        # audit-5b A5B-PARSE-EXIT).  closeEvent waits for it to end.
        self._retired_hw_workers = self._reap_finished_workers(
            getattr(self, "_retired_hw_workers", []))
        self._hw_worker = HeavyweightParseWorker(
            files=files,
            filter_config=None,
            parent=self,
        )
        self._hw_worker.progress.connect(self._on_hw_progress)
        self._hw_worker.finished.connect(self._on_hw_finished)
        self._hw_worker.error.connect(self._on_parse_error)
        self._hw_worker.cancelled.connect(self._on_hw_cancelled)
        self._hw_worker.start()

        # Show the "Please Wait" overlay — disables the main window until
        # _on_hw_finished (or _on_parse_error) calls _close_hw_loading_dialog().
        self._show_hw_loading_dialog()

        self._set_status("Parsing (Juggernaut Mode)...")

    @Slot(int, int, int, float)
    def _on_hw_progress(self, done_files: int, total_files: int,
                        done_events: int, eps: float) -> None:
        """Update progress bar, status, and loading dialog during heavyweight parse."""
        if total_files > 0:
            pct = int(done_files / total_files * 100)
            self._progress_bar.setValue(pct)
        _t0 = getattr(self, "_parse_start_ts", None)
        self._parse_state = (done_files, total_files, done_events, eps,
                             (time.monotonic() - _t0) if _t0 else 0)
        self._table.viewport().update()
        self._set_status(
            f"Juggernaut: {done_files}/{total_files} files",
            stats=f"{done_events:,} events  |  {eps:,.0f} rec/s",
        )
        # Keep the loading dialog's detail line in sync with parse progress
        if self._hw_loading_lbl is not None and self._hw_loading_bar is not None:
            all_done = total_files > 0 and done_files >= total_files
            if all_done:
                # Files are parsed — now in the post-load phase (indexes, ANALYZE…)
                self._hw_loading_lbl.setText(
                    f"Finalizing — building indexes…  ({done_events:,} events parsed)"
                )
                # Switch bar back to indeterminate for the index-build gap
                self._hw_loading_bar.setRange(0, 0)
            else:
                self._hw_loading_lbl.setText(
                    f"Parsing file {done_files + 1} of {total_files} "
                    f"— {done_events:,} events  ({eps:,.0f} ev/s)"
                )
                if total_files > 0:
                    # Determinate progress while files are being consumed
                    self._hw_loading_bar.setRange(0, total_files)
                    self._hw_loading_bar.setValue(done_files)

    @Slot(str)
    def _on_hw_finished(self, parquet_dir: str) -> None:
        """Juggernaut parse complete — load Arrow table and build ArrowTableModel."""
        from evtx_tool.core.heavyweight.engine import load_arrow_table, empty_arrow_table
        from evtx_tool.gui.heavyweight_model import ArrowTableModel

        self._hw_db_path = parquet_dir   # stored for cleanup (dir deletion)
        QTimer.singleShot(0, self._case_reattach)      # notes find their events again
        self._hw_con     = None          # no persistent DuckDB connection needed
        self._reset_host_identity()

        # ── Parse-integrity check: unparsed records must be visible ──────────
        # A skipped-record count is a forensic finding (possible corruption,
        # tampering, or tool limitation) — surface it, never bury it in logs.
        try:
            _stats = getattr(self._hw_worker, "parse_stats", {}) or {}

            def _file_problem(v: dict) -> str:
                """Return a short problem description for one file's stats, or ''."""
                bits = []
                _sk = v.get("json_errors", 0) + v.get("extract_errors", 0)
                if _sk:
                    bits.append(f"{_sk:,} unparsed record(s)")
                if v.get("stream_error"):
                    _sal = v.get("salvaged", 0)
                    _unrec = v.get("salvage_unrecoverable", 0)
                    if _sal or _unrec:
                        # Salvage ran — report recovery, not a bare abort.
                        _txt = (f"parse aborted mid-file but RECOVERED "
                                f"{_sal:,} record(s) via chunk salvage")
                        if _unrec:
                            _txt += f"; {_unrec} chunk(s) unrecoverable"
                        bits.append(_txt)
                    else:
                        bits.append(f"parse ABORTED mid-file ({v['stream_error']})")
                if v.get("open_error"):
                    # Keep the OS's own reason ("Access is denied. (os error
                    # 5)"): without it a locked file and a missing one read the
                    # same, and the explanation below keys on it.
                    bits.append(f"file could not be opened ({v['open_error']})")
                if v.get("rows_lost_to_write_failure"):
                    bits.append(
                        f"{v['rows_lost_to_write_failure']:,} row(s) lost to shard-write failure"
                    )
                if v.get("missing_vs_expected"):
                    bits.append(
                        f"{v['missing_vs_expected']:,} record(s) declared in chunk headers "
                        f"not parsed (see Missing Record IDs)"
                    )
                if v.get("truncation"):
                    bits.append(v["truncation"])
                return "; ".join(bits)

            _problems = []
            _labels = unique_display_names(
                [k for k in _stats if k != "__shard_write_loss__"])
            for k, v in _stats.items():
                desc = _file_problem(v)
                if desc:
                    # Unique label, not basename: three DCs' Security.evtx
                    # would otherwise produce three identical prefixes in the
                    # one dialog that says which evidence failed to load.
                    _name = ("[storage]" if k == "__shard_write_loss__"
                             else _labels.get(k, os.path.basename(k)))
                    _problems.append(f"{_name}: {desc}")

            if _problems:
                from evtx_tool.core.open_errors import explain_open_errors
                _why = explain_open_errors(
                    str(v.get("open_error")) for v in _stats.values()
                    if isinstance(v, dict) and v.get("open_error"))
                # The ABORT note describes a parse that stopped mid-file; shown
                # for a file that never opened, it misdescribes what happened.
                _aborted = any(isinstance(v, dict) and v.get("stream_error")
                               for v in _stats.values())
                self._warn_blocking(
                    "Parse Integrity Warning",
                    "Some evidence did NOT fully load — results may be "
                    "incomplete:\n\n"
                    + "\n".join(_problems[:15])
                    + (f"\n…and {len(_problems) - 15:,} more (see parse_stats.json)"
                       if len(_problems) > 15 else "")
                    + (f"\n\n{_why}" if _why else "")
                    + ("\n\nA parse ABORT means all records after the failure "
                       "point are missing from this session.\n" if _aborted else "\n\n")
                    + "Details: parse_stats.json in the session directory.",
                )
        except Exception as _ie:
            # The integrity check failing invisibly is worse than any single
            # warning being dropped: a clean-looking parse reads as "nothing
            # wrong" when in fact nothing was checked.
            logger.warning("Parse-integrity check failed", exc_info=True)
            self._warn_blocking(
                "Parse Integrity Check Failed",
                "The parse-integrity check could not run, so this session is "
                "NOT confirmed complete.\n\n"
                f"Reason: {_ie}\n\n"
                "Verify against parse_stats.json before relying on these results.",
            )

        # Load all events into an in-memory Arrow table (~114 MB for 6M rows).
        # ArrowTableModel's _FilterThread owns the single DuckDB connection.
        #
        # Discriminate a legitimate 0-event result from genuine corruption
        # (the worker only emits finished() after run() returns cleanly — a
        # crash would have gone to error()/_on_parse_error):
        #   • manifest absent or empty  → engine completed with ZERO shards
        #     (filter matched nothing, or every file failed; per-file problems,
        #     if any, were already surfaced by the integrity dialog above).
        #     load_arrow_table() would raise FileNotFoundError here and, being
        #     an unguarded Qt slot, freeze the GUI (stuck loading overlay, parse
        #     button never re-enabled).  Render an empty table so the UI shows
        #     "0 events" and falls through the normal reset tail below instead.
        #   • manifest present but the load/model build raises → real corruption
        #     (missing shard file, unreadable parquet) → surface an error dialog.
        # Check the manifest by content, not by catching FileNotFoundError —
        # that exception also fires on the missing-shard corruption case, which
        # must NOT be silently treated as "0 events".
        _manifest_path = os.path.join(parquet_dir, "parquet_manifest.json")
        _zero_shards = True
        if os.path.isfile(_manifest_path):
            try:
                import json as _json
                with open(_manifest_path, encoding="utf-8") as _mf:
                    _zero_shards = not _json.load(_mf)
            except Exception:
                _zero_shards = False  # present but unreadable → load-error path
        if _zero_shards:
            arrow_table = empty_arrow_table()
        else:
            try:
                arrow_table = load_arrow_table(parquet_dir)
            except Exception as exc:
                logger.exception("Juggernaut load failed for %s", parquet_dir)
                self._on_parse_error(
                    "Juggernaut Mode could not load the parsed results:\n\n"
                    f"{exc}\n\nDetails are in eventhawk_gui.log, in {_log_folder()} "
                    "(Help > Open Log Folder)."
                )
                return
        self._hw_model = ArrowTableModel(
            arrow_table, parquet_dir=parquet_dir, parent=self
        )

        # ── Helper: wire a QTableView to a JM ArrowTableModel ─────────────────
        def _wire_jm_table(tbl, mdl) -> None:
            tbl.horizontalHeader().setSortIndicatorShown(False)
            self._apply_col_visibility(tbl, self._visible_cols)
            tbl.selectionModel().selectionChanged.connect(self._on_hw_row_selected)
            mdl.busy_started.connect(self._on_hw_filter_busy_started)
            mdl.busy_finished.connect(self._on_hw_filter_busy_finished)
            self._connect_jm_model_signals(mdl)

        # ── Set main "All Events" model ────────────────────────────────────────
        main_table = self._table   # always the merged "All Events" QTableView
        main_table.setModel(self._hw_model)
        _wire_jm_table(main_table, self._hw_model)

        # ── Separate-tabs mode: populate file tree, open tabs on demand ───────
        # No tabs are pre-created. The user clicks a file in the tree to open
        # it — _on_tree_item_clicked detects JM mode and calls _open_jm_file_tab.
        if self._view_mode == "separate":
            # unique() on a dict-encoded column is O(n_dictionary) not O(n_rows)
            # — 23 ms vs 4000+ ms for to_pylist() on the full 6M-row column.
            source_files = sorted(
                v for v in arrow_table["source_file"].unique().to_pylist() if v
            )

            # Store the full Arrow table keyed by filepath so _open_jm_file_tab
            # can filter it on demand. Zero-copy — all file references share
            # the same underlying Arrow buffers.
            self._jm_pending: dict[str, object] = {
                fp: arrow_table for fp in source_files
            }
            self._jm_file_models: list = []

            # Populate file tree — "All Events" at top, then per-file entries
            # with their counts (value_counts on the dictionary-encoded column
            # is as cheap as unique()), and the parsed files that produced no
            # rows grouped as empty logs.
            try:
                _vc = arrow_table["source_file"].value_counts()
                _counts = {str(v["values"]): int(v["counts"]) for v in _vc.to_pylist() if v["values"]}
            except Exception:
                _counts = {fp: 1 for fp in source_files}   # names without counts beats nothing
            for _fp in getattr(self, "_last_parsed_files", None) or []:
                _counts.setdefault(_fp, 0)
            self._fill_file_tree(_counts, empty_openable=False)

            # Show the All Events tab with a close button
            self._events_tab_widget.setTabVisible(0, True)
            self._attach_all_events_close_btn()

            # Show file tree panel — per-file tabs open on demand
            self._events_tab_widget.setBarCollapsed(False)
            self._file_tree_panel.setVisible(True)
            self._btn_tree_toggle.setEnabled(True)
            self._btn_tree_toggle.setChecked(True)
            self._events_content_splitter.setSizes([180, 800])
            self._scope_row_widget.setVisible(True)

        # ── Populate FilterDialog metadata from DuckDB (deferred) ────────────
        # In Juggernaut mode the analysis runner never fires, so _metadata
        # stays {}. Query distinct values directly from DuckDB so the Filter
        # dialog dropdowns (computers, channels, providers, event IDs) work.
        #
        # Deferred via QTimer.singleShot(0, ...) so the table view renders
        # first (user sees data immediately) and THEN we run the 4 DISTINCT
        # queries.  On 10M-row databases each DISTINCT took 100-500 ms;
        # running them synchronously here caused a visible freeze right after
        # the parse-complete status update appeared.
        QTimer.singleShot(0, lambda p=parquet_dir: self._load_jm_metadata(p))

        # ── Analysis availability in Juggernaut Mode ──────────────────────
        # IOC extraction and Correlation used to be disabled here, which left
        # the IOC/Chains tabs silently empty (GitHub issue #3).  They only need
        # whole event dicts, which can be rebuilt from the Parquet shards, so
        # they are enabled and gated on a RAM estimate at run time instead of
        # being refused outright.
        #
        # ATT&CK stays disabled: it TAGS the events themselves (attack_tags is
        # read back by the table and the search cache), and the Arrow-backed
        # model has nowhere to write those tags.  Enabling it would produce a
        # populated tab over a grid that disagrees with it.
        self._chk_attack.setEnabled(False)
        self._chk_attack.setToolTip(
            "Not available in Juggernaut Mode — ATT&CK tagging annotates the "
            "in-memory events, which this mode does not hold"
        )
        self._refresh_attack_tab()      # say so on the ATT&CK tab too
        for chk in (self._chk_ioc, self._chk_correlate):
            chk.setEnabled(True)
            chk.setToolTip(
                "Available in Juggernaut Mode. Events are rebuilt from disk "
                "first; you will be warned if this dataset needs more RAM than "
                "is free."
            )
        # Ticking one AFTER the dataset is loaded must actually do something.
        # Analysis otherwise only fires at parse time, which is precisely the
        # "I enabled it and the tab stayed empty" confusion from issue #3.
        # Connected once per session; the flag survives because it is set on the
        # instance, and _cleanup_juggernaut disconnects on the way out.
        if not getattr(self, "_jm_analysis_toggle_connected", False):
            def _on_toggle(checked: bool, _pd=parquet_dir) -> None:
                if checked and self._hw_model is not None:
                    self._jm_launch_analysis(_pd)
            self._jm_analysis_toggle_cb = _on_toggle
            self._chk_ioc.toggled.connect(_on_toggle)
            self._chk_correlate.toggled.connect(_on_toggle)
            self._jm_analysis_toggle_connected = True

        self._chk_hayabusa.setEnabled(True)
        self._chk_hayabusa.setToolTip("Run Hayabusa threat-detection rules against the loaded .evtx files")

        # Launch Hayabusa if the checkbox is ticked
        QTimer.singleShot(0, lambda: self._jm_launch_analysis(parquet_dir))

        # ── Profiles are applied MANUALLY via the "Apply Profiles" button ──
        # Deliberately NOT auto-applied on toggle: ticking several profiles used
        # to fire a filter pass per checkbox (and, on systems that fall back to
        # normal mode, a full re-parse each time).  The explicit button runs a
        # single filter pass over the already-loaded data in either mode.
        # _hw_profile_signal_connected stays False so the cleanup disconnect is
        # a no-op.  (Left here intentionally — see _on_apply_profiles_clicked.)
        pass

        total = self._hw_model.total_event_count()
        elapsed = time.monotonic() - self._parse_start_ts
        rps = total / elapsed if elapsed > 0 else 0

        # ── Diagnostic: verify model sees the events ─────────────────────
        import logging as _logging
        _mw_log = _logging.getLogger(__name__)
        if total == 0:
            _mw_log.warning(
                "_on_hw_finished: model reports 0 events - parquet_dir=%s  "
                "Check worker/engine logs above for root cause.",
                parquet_dir,
            )
        else:
            _mw_log.info(
                "_on_hw_finished: model loaded %d events from %s", total, parquet_dir,
            )

        if total:
            QTimer.singleShot(250, self._fold_panel_for_room)
            QTimer.singleShot(0, self._carry_custom_columns)
        self._progress_bar.setValue(100)
        self._btn_parse.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self._set_status(
            f"\u26a1 Juggernaut Mode",
            stats=f"{total:,} events  |  {rps:,.0f} rec/s  |  {elapsed:.1f}s",
        )
        self.setWindowTitle(
            f"EventHawk \u2014 \u26a1 Juggernaut Mode ({total:,} events)"
        )
        self._update_count_label()
        self._btn_export.setEnabled(True)
        self._act_export.setEnabled(True)
        # Dismiss the "Please Wait" overlay — data is now visible in the table.
        self._close_hw_loading_dialog()
        self._hw_worker = None
        # Profiles ticked when Parse was clicked now filter the view.
        if self._get_checked_profiles():
            QTimer.singleShot(0, self._on_apply_profiles_clicked)

    def _load_jm_metadata(self, parquet_dir: str) -> None:
        """Populate FilterDialog metadata from the Arrow table in a background thread.

        Runs in a daemon thread; the result is posted back to the main thread
        via QTimer.singleShot(0, ...) once all queries finish.
        """
        import threading

        if self._hw_model is None:
            return
        # Capture Arrow table reference on the main thread (immutable, thread-safe).
        arrow_table = self._hw_model._full_table

        def _worker() -> dict:
            import logging as _log
            _logger = _log.getLogger(__name__)
            meta: dict = {}
            try:
                import duckdb
                _con = duckdb.connect()
                _con.register("events", arrow_table)
                # Keys must match build_metadata() in metadata.py so FilterDialog
                # picker buttons ("...") work identically in normal and Juggernaut mode.
                for col, key in (
                    ("provider", "source"),
                    ("channel",  "category"),
                    ("user_id",  "user"),
                    ("computer", "computer"),
                ):
                    rows = _con.execute(
                        f"SELECT {col}, COUNT(*) FROM events "
                        f"WHERE {col} IS NOT NULL AND {col} != '' "
                        f"GROUP BY {col} "
                        f"ORDER BY COUNT(*) DESC LIMIT 500"
                    ).fetchall()
                    meta[key] = {r[0]: r[1] for r in rows}
                eid_rows = _con.execute(
                    "SELECT event_id, COUNT(*) FROM events "
                    "GROUP BY event_id ORDER BY COUNT(*) DESC LIMIT 2000"
                ).fetchall()
                meta["event_id"] = {str(r[0]): r[1] for r in eid_rows}
                # Level names for the filter dialog level checkboxes
                lvl_rows = _con.execute(
                    "SELECT level_name, COUNT(*) FROM events "
                    "WHERE level_name IS NOT NULL AND level_name != '' "
                    "GROUP BY level_name ORDER BY COUNT(*) DESC"
                ).fetchall()
                meta["level"] = {r[0]: r[1] for r in lvl_rows}
            except Exception as exc:
                _logger.warning("_load_jm_metadata background worker failed: %s", exc)
            finally:
                try:
                    _con.close()
                except Exception:
                    pass

            return meta

        # A thread the window owns, delivering through a queued signal.  It was
        # a plain daemon thread posting with QTimer.singleShot, which a thread
        # without a Qt event loop cannot run: the result never arrived, and
        # nothing tied it to the dataset it was computed for (Gemini audit 12-04).
        wk = _CallWorker(_worker, parent=self)
        wk.done.connect(lambda m, t=arrow_table: self._on_jm_metadata_loaded(m, t))
        self._jm_meta_worker = wk
        wk.start()

    def _on_jm_metadata_loaded(self, meta: dict, table=None) -> None:
        """Receive FilterDialog metadata loaded by the background worker thread.
        A result for a dataset that is no longer loaded is ignored."""
        if table is not None and (self._hw_model is None or self._hw_model._full_table is not table):
            return
        self._metadata = meta

    def _query_jm_metadata_sync(self) -> dict:
        """Query JM metadata synchronously from the Arrow table (main-thread fallback).

        Called when the user opens the Advanced Filter dialog and the background
        metadata loader hasn't completed (or silently failed).  Typically finishes
        in < 200 ms even on multi-million-row tables thanks to DuckDB's vectorised
        GROUP BY on dict-encoded Arrow columns.
        """
        import logging as _log
        _logger = _log.getLogger(__name__)
        meta: dict = {}
        if self._hw_model is None:
            return meta
        try:
            import duckdb
            arrow_table = self._hw_model._full_table
            _con = duckdb.connect()
            _con.register("events", arrow_table)
            for col, key in (
                ("provider", "source"),
                ("channel",  "category"),
                ("user_id",  "user"),
                ("computer", "computer"),
            ):
                rows = _con.execute(
                    f"SELECT {col}, COUNT(*) FROM events "
                    f"WHERE {col} IS NOT NULL AND {col} != '' "
                    f"GROUP BY {col} "
                    f"ORDER BY COUNT(*) DESC LIMIT 500"
                ).fetchall()
                meta[key] = {r[0]: r[1] for r in rows}
            eid_rows = _con.execute(
                "SELECT event_id, COUNT(*) FROM events "
                "GROUP BY event_id ORDER BY COUNT(*) DESC LIMIT 2000"
            ).fetchall()
            meta["event_id"] = {str(r[0]): r[1] for r in eid_rows}
            lvl_rows = _con.execute(
                "SELECT level_name, COUNT(*) FROM events "
                "WHERE level_name IS NOT NULL AND level_name != '' "
                "GROUP BY level_name ORDER BY COUNT(*) DESC"
            ).fetchall()
            meta["level"] = {r[0]: r[1] for r in lvl_rows}
            _con.close()
            _logger.info("_query_jm_metadata_sync: loaded %d sources, %d categories, %d users, %d computers",
                         len(meta.get("source", {})), len(meta.get("category", {})),
                         len(meta.get("user", {})), len(meta.get("computer", {})))
        except Exception as exc:
            _logger.warning("_query_jm_metadata_sync failed: %s", exc)
        return meta

    def _on_hw_row_selected(self) -> None:
        """Handle row selection in Juggernaut Mode — fetch event via active tab's model."""
        if self._hw_model is None:
            return
        indexes = self._active_table.selectionModel().selectedRows()
        if not indexes:
            return
        # In separate-tabs mode each file tab has its own ArrowTableModel.
        # Use the model directly set on the active QTableView so row indices
        # map to the right file's events, not the merged "All Events" model.
        from evtx_tool.gui.heavyweight_model import ArrowTableModel as _ATM
        active_model = self._active_table.model()
        model = active_model if isinstance(active_model, _ATM) else self._hw_model
        ev = model.get_event(indexes[0].row())
        if ev:
            self._remember_focus(ev, None, None)
        if ev:
            self._render_event_detail(ev)
            self._update_bookmark_button(ev)

    def _tab_label_for(self, filepath: str) -> str:
        """Tab label that stays distinguishable when basenames collide."""
        pool = list(getattr(self, "_jm_pending", {}) or {}) or \
               list(getattr(self, "_last_parsed_files", []) or [])
        if filepath not in pool:
            pool = list(pool) + [filepath]
        return unique_display_names(pool).get(filepath, os.path.basename(filepath))

    def _cleanup_juggernaut(self) -> None:
        """Release heavyweight resources and restore normal-mode UI state."""
        # Stop the Parquet-backed workers FIRST.  _col_value_workers below get
        # a disconnect-cancel-wait "so their finished signals don't fire into a
        # torn-down state"; the materialize/export workers were skipped, and
        # that asymmetry is a real defect.  Both read the Parquet directory
        # this method later rmtree's, and this method runs on "start a new
        # parse", "parse error" and "clear results" -- not just on app exit.
        #
        # What is disconnected is deliberately NARROW, per worker:
        #
        #   _jm_mat_worker.finished_ok  MUST be dropped.  It starts a full
        #       AnalysisRunner over events rebuilt from the OLD dataset, so
        #       the IOC / Correlation tabs could show findings from the
        #       previous logs while a different set is loaded -- evidence
        #       attributed to the wrong source.  Its `progress` goes too (it
        #       writes into the loading dialog cleanup just closed).
        #       Its `failed` is KEPT: on cancel it only sets the status line.
        #
        #   _jm_export_worker keeps ALL of its signals.  They touch nothing
        #       that is torn down here (just its own progress dialog and a
        #       message box), and cancelling deletes the partial file -- so
        #       silencing `failed` would delete an analyst's export with no
        #       notification at all.  "Export was cancelled and the partial
        #       file was deleted" must still reach them.
        _drop_signals = {"_jm_mat_worker": ("finished_ok", "progress"),
                         "_jm_export_worker": ()}
        for _attr, _drop in _drop_signals.items():
            _mw = getattr(self, _attr, None)
            if _mw is None:
                continue
            if _mw.isRunning():
                import warnings as _warnings
                with _warnings.catch_warnings():
                    # PySide emits a RuntimeWarning (not an exception) when a
                    # signal has no connections; disconnecting defensively is
                    # the point, so it is suppressed for this block only.
                    _warnings.simplefilter("ignore", RuntimeWarning)
                    for _sn in _drop:
                        _sg = getattr(_mw, _sn, None)
                        if _sg is None:
                            continue
                        try:
                            _sg.disconnect()
                        except (RuntimeError, TypeError):
                            pass
                try:
                    _mw.cancel()
                except Exception:
                    pass
                # 500 ms, matching the col-worker budget below -- NOT the 5 s
                # that closeEvent can afford.  This runs on the GUI thread from
                # the ✕ button and from "start a new parse", where a multi-
                # second freeze is exactly the "is it stuck?" behaviour we were
                # asked to remove.  Cancel latency here is not bounded by the
                # 50k-row fetch loop: the worker's DuckDB `execute()` does an
                # ORDER BY over the whole corpus before the first cancel check,
                # and that is not interruptible at all.
                #
                # Waiting is therefore belt-and-braces, not the safety
                # mechanism.  The disconnect above is what closes the hole, and
                # `parent=self` keeps the QThread from being destroyed while it
                # is still running, so letting it finish in the background is
                # safe.  A shard opened after the rmtree just raises inside the
                # worker, which its own error path already handles.
                _mw.wait(500)
            setattr(self, _attr, None)
        # Prewarmed column values belong to the dataset being torn down.
        if self._col_prewarm_timer is not None:
            self._col_prewarm_timer.stop()
        for _pw in self._col_prewarm_workers:
            if self._thread_running(_pw):
                _pw.cancel()
        self._col_prewarm_workers = ()
        self._col_value_cache = {}
        # Safety: close loading dialog and cancel any pending busy timer so
        # they don't fire into a torn-down model after cleanup.
        if self._hw_filter_busy_timer is not None:
            self._hw_filter_busy_timer.stop()
        self._close_hw_loading_dialog()

        # Stop any in-flight column popup workers FIRST so their finished signals
        # don't fire into a torn-down state after the connection is closed.
        for _w in getattr(self, "_col_value_workers", []):
            if self._thread_running(_w):
                # Detach every result signal this worker might carry so a late
                # emit cannot land in torn-down state.  The prewarm workers
                # expose column_ready/finished_all rather than finished, and
                # disconnecting a signal with no connections raises — hence the
                # per-signal guard rather than one blanket try.
                # PySide emits a RuntimeWARNING (not an exception) when a
                # signal has no connections, so try/except cannot silence it.
                # Disconnecting defensively is the point here, so the warning
                # is suppressed for exactly this block rather than globally.
                import warnings as _warnings
                with _warnings.catch_warnings():
                    _warnings.simplefilter("ignore", RuntimeWarning)
                    for _sig_name in ("column_ready", "finished_all", "finished"):
                        _sig = getattr(_w, _sig_name, None)
                        if _sig is None:
                            continue
                        try:
                            _sig.disconnect()
                        except (RuntimeError, TypeError):
                            pass
                if hasattr(_w, "cancel"):
                    try:
                        _w.cancel()
                    except Exception:
                        pass
                _w.quit()
                _w.wait(500)  # fast GROUP BY — 500ms is generous
        # Reap rather than just drop the list: parent=self means clearing the
        # Python references leaves the QThreads alive as children of the window.
        self._reap_finished_workers(getattr(self, "_col_value_workers", []))
        self._col_value_workers = []

        if self._hw_worker is not None:
            _hw = self._hw_worker
            self._hw_worker = None
            if self._thread_running(_hw):
                # Its late results belong to the run being torn down: a
                # finished parse arriving after this cleanup would load a
                # dataset nobody asked for.  Keep a reference until it ends
                # (it is the window's child; closeEvent waits for it).
                import warnings as _warnings
                with _warnings.catch_warnings():
                    _warnings.simplefilter("ignore", RuntimeWarning)
                    for _sn in ("finished", "error", "cancelled", "progress"):
                        try:
                            getattr(_hw, _sn).disconnect()
                        except (RuntimeError, TypeError, AttributeError):
                            pass
                _hw.request_stop()
                self._retired_hw_workers = self._reap_finished_workers(
                    getattr(self, "_retired_hw_workers", [])) + [_hw]
        # Close the model BEFORE closing the connection.
        # Pending QTimer.singleShot(50, ...) prefetch lambdas and the
        # _count_timer hold a reference to the model and will fire after
        # this method returns.  model.close() nulls _con so every guard in
        # _get_page/_prefetch_page/_refresh_count short-circuits safely —
        # the connection can then be closed without a use-after-close crash.
        if self._hw_model is not None:
            self._hw_model.close()
            self._hw_model = None

        # Clear pending JM file table references
        self._jm_pending = {}

        # Close per-file ArrowTableModels created in JM separate-tabs mode
        for _fm in getattr(self, "_jm_file_models", []):
            try:
                _fm.close()
            except Exception:
                pass
        self._jm_file_models = []
        # Reset session-filter state so stale keys are not reapplied to tabs
        # opened in a subsequent JM load.
        self._active_jm_session_keys = frozenset()
        if self._hw_con is not None:
            try:
                self._hw_con.close()
            except Exception:
                pass
            self._hw_con = None

        # Remove the Parquet session directory (parquet_dir) and all its contents.
        # DuckDB session file + .parquet shards are all inside this directory.
        if self._hw_db_path:
            # Not while a thread may still read it (a custom column, a column
            # prewarm, an export): deleting it under a running worker made it
            # fail mid-Exit and open an error box that held Exit open.
            self._pending_parquet_dirs = getattr(self, "_pending_parquet_dirs", []) + [self._hw_db_path]
            self._remove_pending_parquet_dirs()
            self._hw_db_path = None
        self._reset_host_identity()

        # Leaving JM: drop the toggle hook so it cannot fire against a
        # parquet_dir that no longer exists.
        if getattr(self, "_jm_analysis_toggle_connected", False):
            _cb = getattr(self, "_jm_analysis_toggle_cb", None)
            for _c in (self._chk_ioc, self._chk_correlate):
                try:
                    _c.toggled.disconnect(_cb)
                except (TypeError, RuntimeError):
                    pass
            self._jm_analysis_toggle_connected = False
            self._jm_analysis_toggle_cb = None

        # Re-enable Analysis checkboxes for normal mode
        for chk in (
            self._chk_attack, self._chk_ioc, self._chk_correlate,
            self._chk_hayabusa,
        ):
            chk.setEnabled(True)
            chk.setToolTip("")

        # Disconnect the profile combo debounce callback (only if connected)
        if self._hw_profile_signal_connected and self._hw_profile_signal_cb is not None:
            try:
                self._profile_combo._chk_model.itemChanged.disconnect(
                    self._hw_profile_signal_cb
                )
            except Exception:
                pass
            self._hw_profile_signal_connected = False
        # Stop the debounce timer so a pending callback doesn't fire after cleanup
        if self._hw_profile_filter_timer is not None:
            self._hw_profile_filter_timer.stop()

    def _on_apply_profiles_clicked(self) -> None:
        """Apply the currently-ticked profiles to the loaded events, IN PLACE.

        Fully manual: profiles do NOT auto-apply on toggle.  The user ticks the
        profiles they want and clicks Apply once — so selecting several profiles
        no longer fires a filter pass per tick.  Works in BOTH modes WITHOUT
        re-parsing:
          • Juggernaut: apply_filter() on the in-memory Arrow model.
          • Normal:     set_advanced_filter() on the view proxy.
        This is the fix for "some systems re-parse on every profile" — those
        systems run normal mode, which previously applied profiles only at parse
        time (so changing a profile meant a full re-parse).  Profiles are stacked
        ON TOP of any active Advanced Filter cfg (same slot), so applying a
        profile never wipes the advanced filter and vice-versa.
        """
        _names = self._get_checked_profiles() if hasattr(self, "_get_checked_profiles") else []
        self._say_after(("Profile applied: " if len(_names) == 1 else "Profiles applied: ")
                        + ", ".join(map(str, _names)) if _names else "Profiles cleared")
        self._applied_profiles = self._get_checked_profiles()
        logger.info("Apply Profiles: %s", self._applied_profiles or "(none)")
        fc = self._build_filter_config(base=getattr(self, "_adv_filter_cfg", None))

        if self._hw_model is not None:
            # Juggernaut — filter the in-memory Arrow table (no re-parse).
            self._show_hw_loading_dialog(
                heading="Please Wait — Applying Profiles",
                detail="Filtering events…",
            )
            self._hw_model.apply_filter(fc)
            for _fp, _st in self._file_tabs.items():
                if _is_pivot_tab_key(_fp):
                    continue
                try:
                    _st.model.apply_filter(fc)
                except Exception:
                    # Log, don't swallow: a per-file-tab that fails to filter is
                    # a real problem the user should see, not hidden.
                    logger.warning(
                        "Apply Profiles: failed to filter JM tab %r", _fp, exc_info=True
                    )
        else:
            # Normal mode — apply live to the view proxy (no re-parse).
            # All Events' own proxy, whichever tab is in front; the loop below
            # covers the file tabs.  _global_proxy picked the active file tab's
            # proxy in the separate view, so All Events stayed unfiltered
            # (Codex audit-3 P1).
            _proxy = getattr(self, "_proxy_model", None)
            if _proxy is None:
                QMessageBox.information(
                    self, "No Events",
                    "Parse some logs first, then click Apply Profiles.",
                )
                return
            _proxy.set_advanced_filter(fc)
            for _fp, _st in self._file_tabs.items():
                if _is_pivot_tab_key(_fp):
                    continue
                try:
                    _st.proxy.set_advanced_filter(fc)
                except Exception:
                    logger.warning(
                        "Apply Profiles: failed to filter normal-mode tab %r", _fp, exc_info=True
                    )

        self._update_adv_filter_badge()
        self._update_count_label()

    def _on_hw_profile_filter_changed(self) -> None:
        """Re-apply the profile selection as a SQL filter in Juggernaut mode.

        Called whenever the user checks/unchecks a profile while Juggernaut
        Mode is active.  Builds the *combined* filter (active profiles stacked
        ON TOP of any Advanced Filter cfg already applied) and pushes it to
        the live model.

        Why stack rather than replace: profile and Advanced Filter share the
        same ``apply_filter()`` slot on ArrowTableModel — replacing it with a
        profile-only cfg would silently wipe whatever the user typed in the
        Advanced Filter dialog (and vice-versa in ``_on_advanced_filter_clicked``).
        """
        if self._hw_model is None:
            return
        # Stack profiles on top of the last-applied Advanced Filter cfg.
        # When neither is active, _build_filter_config returns empty_filter().
        fc = self._build_filter_config(base=getattr(self, "_adv_filter_cfg", None))
        # Show the "Please Wait" blocker immediately on a profile toggle —
        # bypassing the 150 ms busy-timer threshold used by other filter ops.
        # Profile toggles are explicit user actions and the user expects
        # immediate visual feedback (same UX as the parse-time blocker).
        # busy_finished from the model will close the dialog automatically.
        self._show_hw_loading_dialog(
            heading="Please Wait — Applying Profile",
            detail="Filtering events…",
        )
        self._hw_model.apply_filter(fc)
        # Mirror to per-file JM tabs so they stay in sync with the live filter.
        for _fp, _st in self._file_tabs.items():
            if _is_pivot_tab_key(_fp):
                continue
            try:
                _st.model.apply_filter(fc)
            except Exception:
                pass
        self._update_adv_filter_badge()
        self._update_count_label()

    # =========================================================================
    # PROFILES
    # =========================================================================

    def _refresh_profiles(self) -> None:
        """Reload profiles from disk, preserving current selections."""
        prev_checked = set()
        if hasattr(self, "_profile_combo"):
            prev_checked = set(self._profile_combo.checkedItems())

        try:
            from evtx_tool.profiles.manager import ProfileManager
            pm = ProfileManager()
            profiles = pm.list_profiles()
        except Exception:
            return

        self._profile_combo.clearItems()
        for p in profiles:
            self._profile_combo.addCheckItem(
                p["name"],
                checked=(p["name"] in prev_checked),
                tooltip=p.get("description", ""),
            )

    def _setup_profile_watcher(self) -> None:
        """Watch default and user profile directories for changes."""
        from pathlib import Path
        dirs_to_watch = []
        try:
            from evtx_tool.profiles.manager import DEFAULTS_DIR, DEFAULT_USER_DIR
            if DEFAULTS_DIR.exists():
                dirs_to_watch.append(str(DEFAULTS_DIR))
            DEFAULT_USER_DIR.mkdir(parents=True, exist_ok=True)
            dirs_to_watch.append(str(DEFAULT_USER_DIR))
        except Exception:
            fallback = Path("profiles")
            fallback.mkdir(parents=True, exist_ok=True)
            dirs_to_watch.append(str(fallback))

        if dirs_to_watch:
            self._profile_watcher.addPaths(dirs_to_watch)

    def _select_all_profiles(self) -> None:
        self._profile_combo.checkAll()

    def _select_no_profiles(self) -> None:
        self._profile_combo.uncheckAll()

    def _open_log_folder(self) -> None:
        """Help > Open Log Folder: the folder every EventHawk log is in."""
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices
        folder = _log_folder()
        logger.info("Open Log Folder: %s", folder)
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(folder)):
            QMessageBox.information(self, "Log Folder", f"EventHawk's log files are in:\n\n{folder}")

    def _get_checked_profiles(self) -> list[str]:
        return self._profile_combo.checkedItems()

    def _on_new_profile(self) -> None:
        """Open the Profile Editor to create a new custom profile."""
        from evtx_tool.gui.profile_editor import ProfileEditorDialog
        dlg = ProfileEditorDialog(profile=None, parent=self)
        if dlg.exec() == dlg.DialogCode.Accepted:
            self._refresh_profiles()

    def _on_edit_profile(self) -> None:
        """Open the Profile Editor for the currently selected profile.

        If multiple profiles are checked, opens the first one.
        If none are checked, opens a blank New Profile dialog.
        """
        from evtx_tool.gui.profile_editor import ProfileEditorDialog
        from evtx_tool.profiles.manager import ProfileManager

        checked = self._get_checked_profiles()
        if not checked:
            self._on_new_profile()
            return

        pm = ProfileManager()
        profile = pm.get(checked[0])
        dlg = ProfileEditorDialog(profile=profile, parent=self)
        if dlg.exec() == dlg.DialogCode.Accepted:
            self._refresh_profiles()

    # =========================================================================
    # COLUMN HEADER DROPDOWN FILTER
    # =========================================================================

    def _on_col_header_clicked(self, logical_index: int) -> None:
        """Open a dropdown filter popup for the clicked column."""
        col_key = self._col_key_for(logical_index)
        if not col_key:
            return

        # Juggernaut Mode: run GROUP BY on a background thread to avoid
        # blocking the main thread for large datasets.  A JM chain tab is a
        # proxy over event dicts, so it takes the Normal path below.
        if self._hw_model is not None and self._jm_col_model() is not None:
            self._start_col_value_worker(logical_index, col_key)
            return

        if not self._active_events:
            return
        # Collect the events visible through ALL active filters (advanced, text,
        # session, quick) while temporarily suspending the current column's own
        # quick filter so the popup still shows all of that column's values.
        # This is strictly more correct than the old cascade_filters approach,
        # which only considered quick filters and missed advanced/text/session.
        from evtx_tool.gui.jm_col_worker import NormalColValueWorker
        visible_events = self._active_proxy.collect_source_events_for_popup(col_key)
        if not visible_events:
            return
        # Same deal as Juggernaut: prewarmed when the last filter settled.
        # Keyed on the column plus the SIZE of the visible slice.  Note that a
        # size is not an identity: two different filters selecting the same
        # number of events produce the same key (on the reference corpus,
        # event_id 8193 and 1025 both select 402 events but span 50 dates and
        # 2).  What makes the cache safe is that every path which changes the
        # visible slice drops it -- _normal_filter_busy in its finally, and
        # _invalidate_col_value_cache everywhere else -- so only one slice is
        # ever cached at a time.  Keep that invariant if you add a filter path.
        # The tab's proxy is part of the key: two Around tabs with the same
        # number of rows shared ("normal", col, size) and the second tab's
        # popup offered the first tab's values (Codex review-1 F3).  The
        # cache is also dropped on every tab switch (_on_file_tab_changed),
        # so a proxy id reused after a tab closes cannot hit a stale entry.
        _nk = ("normal", col_key, len(visible_events), id(self._active_proxy))
        _cache = self._col_cache()
        if _nk in _cache:
            self._show_col_filter_popup(logical_index, _cache[_nk])
            return
        worker = NormalColValueWorker(visible_events, col_key, parent=self)
        def _done(vals, idx=logical_index, k=_nk):
            if not vals:
                return
            self._col_cache()[k] = vals
            self._show_col_filter_popup(idx, vals)
        worker.finished.connect(_done)
        worker.start()
        self._track_col_worker(worker)   # tracks, prunes AND frees on finish

    def _build_col_cascade_where(self, col_key: str):
        """Build the (where_sql, where_params) that scopes a JM column popup to
        the current view: active file tab + cascading quick filters (excluding
        this column) + advanced/session base filter.

        Shared by the initial popup worker and the full-dataset search worker so
        both count values against exactly the same visible slice.
        """
        from evtx_tool.gui.jm_col_worker import build_cascade_where
        # Scope GROUP BY to what the tab in front IS: its fixed pre-filter
        # (a per-file tab's "source_file = ?", an around tab's time window and
        # host names).  Keying on the tab's name gave an around tab
        # "source_file = '__around__…'", i.e. an always-empty popup.
        _jm_src = self._jm_col_model() or self._hw_model
        _fixed = getattr(_jm_src, "_fixed_where_sql", "1=1")
        if _jm_src.popup_uses_base():
            where_sql, where_params = None, None     # popup_table() is already the tab's rows
        elif _jm_src is not self._hw_model and _fixed and _fixed != "1=1":
            where_sql, where_params = _fixed, list(_jm_src._fixed_params)
        else:
            where_sql, where_params = None, None
        cascade_sql, cascade_params = build_cascade_where(
            col_key, _jm_src.get_quick_filters()
        )
        if cascade_sql and where_sql:
            where_sql    = f"({where_sql}) AND ({cascade_sql})"
            where_params = list(where_params or []) + cascade_params
        elif cascade_sql:
            where_sql, where_params = cascade_sql, cascade_params
        # Also fold in the advanced-filter and session-filter WHERE so the
        # popup counts reflect the full active view, not just quick filters.
        base_sql, base_params = _jm_src.get_cascade_base_where()
        if base_sql:
            where_sql    = f"({where_sql}) AND ({base_sql})" if where_sql else base_sql
            where_params = list(where_params or []) + base_params
        return where_sql, where_params

    def _jm_col_model(self):
        """The Arrow model of the table in front (main, per-file or around tab),
        or None when that table is a proxy over event dicts (a chain tab)."""
        from evtx_tool.gui.heavyweight_model import ArrowTableModel as _ATM
        _am = self._active_table.model()
        return _am if isinstance(_am, _ATM) else None

    def _jm_col_table(self):
        """The Arrow table the column popups of the tab in front count over.

        Not always the full table: an around tab made from a filtered snapshot
        holds only that snapshot."""
        _m = self._jm_col_model() or self._hw_model
        # With a text search or field conditions on: the rows they leave
        # (Gemini 5-03, Codex PR19-5: the popup counted every event).
        return _m.popup_table() if _m is not None else None

    @staticmethod
    def _thread_running(w) -> bool:
        """isRunning() that tolerates a worker whose C++ side is already gone.

        Column workers are deleteLater()'d when they finish (see
        _track_col_worker), so a Python reference can outlive the C++ QThread.
        Calling isRunning() on that raises RuntimeError; a reaped worker is by
        definition not running.
        """
        if w is None:
            return False
        try:
            return bool(w.isRunning())
        except RuntimeError:
            return False

    def _reap_finished_workers(self, workers) -> list:
        """Return the still-running workers, deleting the finished ones.

        Do NOT do this with ``finished.connect(worker.deleteLater)``.  Every one
        of these worker classes DECLARES ITS OWN ``finished`` signal carrying
        results (``Signal(object, bool)``, ``Signal(dict)``, ...), which SHADOWS
        ``QThread.finished``.  Python attribute lookup resolves to the custom
        one, and that one is only emitted on the SUCCESS path — a worker that
        hits an error emits ``fetch_error``/``failed`` and returns, so the
        deleteLater never fires and the thread leaks exactly when something has
        already gone wrong.  Measured: 0 of 10 deletions fired on the error
        path.

        Reaping by liveness instead is independent of which signal exists and
        of whether the run succeeded.  Cost: a finished worker survives until
        the next call for that list, so at most one per list is outstanding.
        """
        alive = []
        for w in workers or []:
            if self._thread_running(w):
                alive.append(w)
                continue
            try:
                w.deleteLater()
            except (RuntimeError, AttributeError):
                pass          # already reaped, or not a QObject
        return alive

    def _track_col_worker(self, worker) -> None:
        """Keep a reference so the worker isn't GC'd before it finishes, and
        make sure it is actually FREED once it is.

        These workers are constructed with ``parent=self``, so C++ owns them
        and dropping the Python reference does not delete them: every column
        popup, prewarm sweep and popup search left a QThread parented to the
        MainWindow for the life of the session. Measured: 12 finished workers
        still parented after 12 popups, and each one pins its input — the
        visible-events list for normal mode, the Arrow table for JM — so the
        previous dataset cannot be freed either. That is a real cost in a tool
        whose parse path is already gated on available RAM.

        deleteLater() hands them to the event loop to destroy once finished.
        """
        if not hasattr(self, "_col_value_workers"):
            self._col_value_workers = []
        self._col_value_workers = self._reap_finished_workers(self._col_value_workers)
        self._col_value_workers.append(worker)

    def _make_col_search_provider(self, col_key: str):
        """Return a ``search_provider(term, callback)`` for the popup that queries
        the FULL dataset for values matching *term*, scoped to the current view.

        JM mode reuses ``ColValueWorker`` (DuckDB LIKE over the Arrow table);
        normal mode reuses ``NormalColValueWorker`` over the popup's visible
        events.  Both cap at the top-1000 *matching* values, so a rare value
        outside the default top-1000 becomes reachable via search.
        """
        def provider(term: str, callback) -> None:
            try:
                if self._hw_model is not None and self._jm_col_model() is not None:
                    from evtx_tool.gui.jm_col_worker import ColValueWorker
                    where_sql, where_params = self._build_col_cascade_where(col_key)
                    worker = ColValueWorker(
                        self._jm_col_table(), col_key,
                        where_sql=where_sql, where_params=where_params,
                        search_term=term, parent=self,
                    )
                else:
                    from evtx_tool.gui.jm_col_worker import NormalColValueWorker
                    visible_events = self._active_proxy.collect_source_events_for_popup(col_key)
                    if not visible_events:
                        return
                    worker = NormalColValueWorker(
                        visible_events, col_key, search_term=term, parent=self,
                    )
                worker.finished.connect(lambda vals: callback(vals))
                worker.start()
                self._track_col_worker(worker)
            except Exception:
                logger.exception("column-filter search provider failed (col=%s)", col_key)
        return provider

    def _start_col_value_worker(self, logical_index: int, col_key: str) -> None:
        """Show the Juggernaut column filter popup, from cache when possible."""
        from evtx_tool.gui.jm_col_worker import ColValueWorker
        if self._hw_model is None:
            return
        # Prewarmed by _start_col_prewarm when the last filter settled: show it
        # straight away instead of making the analyst wait for a query they
        # have already paid for.
        _m = self._jm_col_model() or self._hw_model
        if _m.popup_rows_pending():
            # The filter is still running: its rows (and so the counts) are
            # not known yet.  Ask again shortly rather than count the wrong rows.
            tries = getattr(self, "_col_popup_wait", 0)
            if tries < 600:                                    # ~2 minutes
                self._col_popup_wait = tries + 1
                if tries == 0:
                    self._set_status("Column values: waiting for the filter to finish…")
                QTimer.singleShot(200, lambda i=logical_index, k=col_key: self._start_col_value_worker(i, k))
            else:
                self._col_popup_wait = 0
                self._set_status("Column values unavailable: the filter did not finish.")
            return
        self._col_popup_wait = 0
        _ck = self._col_cache_key(col_key)
        _cache = self._col_cache()
        if _ck is not None and _ck in _cache:
            self._show_col_filter_popup(logical_index, _cache[_ck])
            return
        where_sql, where_params = self._build_col_cascade_where(col_key)

        worker = ColValueWorker(
            self._jm_col_table(), col_key,
            where_sql=where_sql, where_params=where_params,
            parent=self,
        )
        worker.finished.connect(
            lambda vals, idx=logical_index: (
                self._show_col_filter_popup(idx, vals) if self._hw_model else None
            )
        )
        worker.start()
        self._track_col_worker(worker)

    def _make_hour_provider(self):
        """``day -> {"HH": count}`` for the date tree of the table in front.

        Counts the same slice as the popup's day counts: the tab's events
        through every active filter except the date column's own.
        """
        if self._hw_model is not None and self._jm_col_model() is not None:
            from evtx_tool.gui.jm_col_worker import hour_counts
            table = self._jm_col_table()
            where_sql, where_params = self._build_col_cascade_where("timestamp_date")
            return lambda day: hour_counts(table, day, where_sql, where_params)
        from evtx_tool.gui.models import display_hour
        cache: dict = {}

        def provider(day: str) -> dict:
            if not cache:
                cache["by_day"] = by_day = {}
                for ev in self._active_proxy.collect_source_events_for_popup("timestamp_date"):
                    dh = display_hour(ev.get("timestamp", ""))
                    if len(dh) == 13:
                        hrs = by_day.setdefault(dh[:10], {})
                        hrs[dh[11:13]] = hrs.get(dh[11:13], 0) + 1
            return dict(cache["by_day"].get(day, {}))
        return provider

    def _show_col_filter_popup(self, logical_index: int, values: dict) -> None:
        """Create and show the column filter popup with the given value counts."""
        if not values:
            return

        # Position popup below the header section
        hdr = self._active_table.horizontalHeader()
        section_x = hdr.sectionPosition(logical_index) - hdr.offset()
        global_pos = hdr.mapToGlobal(QPoint(section_x, hdr.height()))

        # Give the popup a full-dataset search hook so typing in its search box
        # can surface values outside the initial top-1000 (e.g. a rare
        # correlation_id) and let the user select them.
        _popup_col_key0 = self._col_key_for(logical_index)
        _search_provider = (
            self._make_col_search_provider(_popup_col_key0)
            if _popup_col_key0 else None
        )
        popup = ColumnFilterPopup(
            logical_index, values, parent=self, search_provider=_search_provider,
            hour_provider=(self._make_hour_provider()
                           if _popup_col_key0 == "timestamp_date" else None),
        )
        # Keep only the latest popup alive.  A child of the window that is
        # only hidden lived for the whole session with its value list: 100
        # open/close cycles kept 100 popups and grew memory 663 MiB Normal /
        # 2.3 GiB JM (Codex audit-5 E5-10).  Not WA_DeleteOnClose: a busy
        # dialog's nested event loop during OK closes the popup (it is a
        # popup window) and would delete it while its own OK handler still
        # runs -- accept() then raised on a deleted object.  The previous
        # popup is closed by the time a new header is clicked.
        import shiboken6
        _prev = getattr(self, "_col_popup", None)
        if _prev is not None and shiboken6.isValid(_prev):
            _prev.hide()
            _prev.deleteLater()
        self._col_popup = popup

        # Bug 7 fix: derive pre-uncheck state from the active tab's actual quick filters
        # rather than the global _col_filters (which is shared across tabs).
        #
        # Both filter modes need to be reflected back into the popup's checkbox
        # state so the user sees what's already filtering:
        #   • EXCLUDE filters → uncheck those specific values
        #   • INCLUDE filters → uncheck EVERYTHING except those values
        # The previous code only handled the exclude case, leaving include-mode
        # filters silently invisible after a re-open of the popup.
        _popup_col_key = self._col_key_for(logical_index)
        if _popup_col_key:
            _qf_src = self._jm_col_model() if self._hw_model is not None else None
            if _qf_src is not None:
                _active_qf = _qf_src.get_quick_filters()
            else:
                _active_qf = self._active_proxy.get_quick_filters()

            _col_qfs = [qf for qf in _active_qf if qf.get("key") == _popup_col_key]
            _hour_qfs = [qf for qf in _active_qf if qf.get("key") == "timestamp_hour"]
            if _popup_col_key == "timestamp_date" and _hour_qfs:
                popup.preselect_hours(bool(_hour_qfs[0].get("include", True)),
                                      [qf["value"] for qf in _hour_qfs])
            _excluded_vals = {
                qf["value"] for qf in _col_qfs if not qf.get("include", True)
            }
            _included_vals = {
                qf["value"] for qf in _col_qfs if qf.get("include", True)
            }

            if _included_vals:
                # Include-mode: only checked values are the included ones.
                for chk in popup._checkboxes:
                    val = chk.property("filter_value")
                    chk.setChecked(val in _included_vals)
            elif _excluded_vals:
                # Exclude-mode: uncheck the excluded values, leave others checked.
                for chk in popup._checkboxes:
                    if chk.property("filter_value") in _excluded_vals:
                        chk.setChecked(False)

        popup.filterApplied.connect(self._on_col_filter_applied)
        popup.sortRequested.connect(
            lambda col, order, tbl=self._active_table:
                self._on_sort_by_column(col, tbl, force_order=order)
        )
        # ── Screen-edge clamping ──────────────────────────────────────────────
        # For the rightmost columns the popup extends off the right edge of the
        # screen.  Force Qt to compute the popup's real size first, then shift
        # its x so the right edge stays within the available screen area.
        # Also guard against clipping off the bottom (e.g. table near taskbar).
        popup.adjustSize()
        p = QPoint(global_pos)
        screen = QApplication.screenAt(p) or QApplication.primaryScreen()
        if screen is not None:
            avail = screen.availableGeometry()
            pw    = popup.width()
            ph    = popup.height()
            # Right-edge clip: align popup's right edge to column's right edge
            if p.x() + pw > avail.right() + 1:
                sect_right = (hdr.sectionPosition(logical_index)
                              + hdr.sectionSize(logical_index)
                              - hdr.offset())
                global_right = hdr.mapToGlobal(QPoint(sect_right, 0)).x()
                p.setX(max(avail.left(), global_right - pw))
            # Bottom-edge clip: flip popup above the header row
            if p.y() + ph > avail.bottom() + 1:
                p.setY(max(avail.top(), global_pos.y() - hdr.height() - ph))
        popup.move(p)
        popup.show()

    def _on_col_filter_applied(self, col_index: int, mode: str, values: list) -> None:
        """Apply column filter selections by setting Quick Filters.

        *mode* is "include", "exclude", or "clear" — see ColumnFilterPopup.
        Picking the right mode at the popup means events with values outside
        the popup's top-1000 cap are handled correctly (see bug RCA in
        ColumnFilterPopup._apply).
        """
        col_key = self._col_key_for(col_index)
        if not col_key:
            return
        from evtx_tool.gui.jm_col_worker import same_filter_column
        if col_key == "timestamp_date" and values and len(str(values[0])) == 13:
            col_key = "timestamp_hour"     # the date tree's hour level ("YYYY-MM-DD HH")

        # A pivot tab (chain / around) is its own scope, as for quick filters:
        # replace this column's entries in THAT tab's quick filters and leave
        # every other tab and the shared column bookkeeping alone.
        _fp = self._active_file_tab
        if _fp and _is_pivot_tab_key(_fp) and _fp in self._file_tabs:
            _st = self._file_tabs[_fp]
            _target = _st.model if isinstance(_st.proxy, _JMProxyShim) else _st.proxy
            _qf = [q for q in _target.get_quick_filters()
                   if not same_filter_column(q.get("key", ""), col_key)]
            _qf += self._quick_entries(col_key, mode, values)
            _target.set_quick_filters(_qf)
            # The header marker, as in any tab (it was missing in pivot tabs,
            # which looked unfiltered: Codex audit-5 E5-13).
            self._sync_col_filters()
            self._update_header_indicators()
            self._invalidate_col_value_cache()
            self._update_quick_filter_badge()
            self._update_count_label()
            return

        # Only the tab in front, and only this column's entries: the tab's
        # other quick filters stay, whoever set them.  Rebuilding the list
        # from the popup record dropped "filter by this value" filters from
        # the context menu (Codex audit-5 E5-06).
        target = self._active_quick_target()
        new_qf = [q for q in target.get_quick_filters()
                  if not same_filter_column(q.get("key", ""), col_key)]
        # "clear" with non-empty values is a programmer error from the popup,
        # but we treat it the same as clear for robustness.  The popup never
        # emits ("include", []) -- "everything unchecked" arrives as
        # ("none", []).  See ColumnFilterPopup._apply.
        new_qf += self._quick_entries(col_key, mode, values)

        if self._hw_model is not None:
            target.set_quick_filters(new_qf)
        else:
            with self._normal_filter_busy("Applying quick filter…"):
                target.set_quick_filters(new_qf)
        self._sync_col_filters()
        self._invalidate_col_value_cache()
        self._update_quick_filter_badge()
        self._update_count_label()
        self._update_header_indicators()

    def _active_quick_target(self):
        """What holds the quick filters of the tab in front: its Arrow model in
        Juggernaut (the main model when no tab-specific one is in front), its
        proxy in Normal mode."""
        if self._hw_model is not None:
            m = self._jm_col_model()
            if m is not None:
                return m
            st = self._file_tabs.get(self._active_file_tab) if self._active_file_tab else None
            return self._tab_filter_target(st) if st is not None else self._hw_model
        return self._active_proxy

    def _custom_cols_model(self):
        """The model whose columns the tab in front shows (its custom columns
        live there): the Arrow model in Juggernaut, the event model otherwise."""
        if self._hw_model is not None:
            return self._jm_col_model() or self._active_model
        return self._active_model

    def _col_key_for(self, index: int) -> str:
        """Quick-filter key of column *index* in the tab in front ("" = none)."""
        key = ColumnFilterPopup.FILTERABLE.get(index, "")
        if key:
            return key
        m = self._custom_cols_model()
        cid = m.col_id_at(index) if hasattr(m, "col_id_at") else None
        return f"custom:{cid}" if cid is not None else ""

    def _remove_custom_column(self, col_id: int) -> None:
        """Remove a custom column of the tab in front, with its filter."""
        m = self._custom_cols_model()
        idx = m.custom_col_index(col_id) if hasattr(m, "custom_col_index") else None
        if idx is None:
            return
        # Its filter goes; later custom columns move one place left.
        self._drop_custom_filter(col_id, removed_index=idx)
        m.remove_custom_column(col_id)
        self._sync_col_filters()          # later custom columns moved one place left
        self._invalidate_col_value_cache()
        self._update_quick_filter_badge()
        self._update_count_label()
        self._update_header_indicators()

    def _drop_custom_filter(self, col_id: int, removed_index: "int | None" = None) -> None:
        """Drop custom column *col_id*'s filter in the tab in front.  When the
        column itself is being removed (*removed_index*), the bookkeeping of
        custom columns to its right moves one place left."""
        key = f"custom:{col_id}"
        target = self._active_quick_target()
        qf = [q for q in target.get_quick_filters() if q.get("key") != key]
        if len(qf) != len(target.get_quick_filters()):
            if self._hw_model is not None:
                target.set_quick_filters(qf)
            else:
                with self._normal_filter_busy("Updating column\u2026"):
                    target.set_quick_filters(qf)
        self._sync_col_filters()

    def _drop_custom_filter_everywhere(self, model, col_id: int) -> None:
        """Drop custom column *col_id*'s filter in every tab whose table shows
        *model*, the tab in front or not, with each tab's column-filter record."""
        key = f"custom:{col_id}"
        tabs = [("__all__", self._hw_model if self._hw_model is not None else self._proxy_model)]
        tabs += [(fp, self._tab_filter_target(st)) for fp, st in self._file_tabs.items()]
        seen: set = set()
        for tab_key, target in tabs:
            if target is None or id(target) in seen:
                continue
            src = target.sourceModel() if hasattr(target, "sourceModel") else target
            if target is not model and src is not model:
                continue
            seen.add(id(target))
            qf = target.get_quick_filters()
            keep = [q for q in qf if q.get("key") != key]
            if len(keep) != len(qf):
                if self._hw_model is not None:
                    target.set_quick_filters(keep)
                else:
                    with self._normal_filter_busy("Updating column…"):
                        target.set_quick_filters(keep)
            rec = self._col_filters.get(tab_key)
            if rec:
                self._col_filters[tab_key] = {i: v for i, v in rec.items() if v[2] != key}
        self._sync_col_filters()

    # ── Custom columns: dialog and computation ────────────────────────────────

    def _selected_event_for_picker(self) -> "dict | None":
        """The event selected in the table in front (for the field picker)."""
        tbl = self._active_table
        sm = tbl.selectionModel()
        rows = sm.selectedRows() if sm is not None else []
        index = rows[0] if rows else tbl.currentIndex()
        if not index.isValid():
            return None
        m = tbl.model()
        try:
            if hasattr(m, "get_source_event"):
                return m.get_source_event(index.row())
            if hasattr(m, "get_event"):
                return m.get_event(index.row())
        except Exception:
            logger.warning("custom column: reading the selected event failed", exc_info=True)
        return None

    def _add_custom_column_dialog(self, spec=None, col_id: "int | None" = None) -> None:
        """Add (or, with *col_id*, edit) a custom column of the tab in front."""
        from evtx_tool.gui.custom_column_dialog import CustomColumnDialog
        model = self._custom_cols_model()
        if not hasattr(model, "add_custom_column"):
            QMessageBox.information(self, "Custom column",
                                    "This tab cannot hold custom columns.")
            return
        editing = col_id is not None
        if not editing:
            self._next_custom_col_id = getattr(self, "_next_custom_col_id", 0) + 1
            col_id = self._next_custom_col_id
        sample = self._selected_event_for_picker()
        peers, peer_total = self._peer_fields_for(sample, model)
        dlg = CustomColumnDialog(col_id, sample_event=sample, spec=spec, parent=self,
                                 peer_fields=peers, peer_total=peer_total)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        self._compute_custom_column(model, dlg.compiled(), editing)

    _PEER_SCAN_LIMIT = 2000

    def _peer_fields_for(self, sample, model) -> tuple:
        """Fields other events with the sample's provider + ID carry (see
        core.custom_columns.peer_fields).  At most _PEER_SCAN_LIMIT events are
        read, so the dialog opens at once even on millions of events."""
        from evtx_tool.core.custom_columns import peer_fields
        if not sample:
            return [], 0
        try:
            eid = int(sample.get("event_id"))
        except (TypeError, ValueError):
            return [], 0
        prov = sample.get("provider") or ""
        try:
            if self._hw_model is not None:
                return peer_fields(sample, self._jm_peer_events(eid, prov), self._PEER_SCAN_LIMIT)
            events = getattr(model, "_events", None) or []
            peers = (ev for ev in events
                     if ev.get("event_id") == eid and (ev.get("provider") or "") == prov)
            return peer_fields(sample, peers, self._PEER_SCAN_LIMIT)
        except Exception:
            logger.warning("custom column: reading other events' fields failed", exc_info=True)
            return [], 0

    def _jm_peer_events(self, eid: int, prov: str):
        """Up to _PEER_SCAN_LIMIT events' data with this ID + provider, from the
        Parquet shards (Juggernaut keeps event data on disk)."""
        import json as _json
        import duckdb
        shards = self._hw_model._get_shard_paths()
        if not shards:
            return
        quoted = _sql_path_list(shards)[1:-1]
        con = duckdb.connect()
        try:
            rows = con.execute(
                f"SELECT event_data_json FROM parquet_scan([{quoted}]) "
                f"WHERE event_id = ? AND COALESCE(provider, '') = ? LIMIT {int(self._PEER_SCAN_LIMIT)}",
                [eid, prov]).fetchall()
        finally:
            con.close()
        for (js,) in rows:
            try:
                yield {"event_data": _json.loads(js or "{}")}
            except (ValueError, TypeError):
                continue

    def _edit_custom_column(self, col_id: int) -> None:
        model = self._custom_cols_model()
        cc = next((c for c in getattr(model, "custom_columns", lambda: [])()
                   if c.spec.col_id == col_id), None)
        if cc is not None:
            self._add_custom_column_dialog(spec=cc.spec, col_id=col_id)

    def _compute_custom_column(self, model, compiled, editing: bool, quiet: bool = False) -> None:
        from evtx_tool.core.custom_columns import arrow_column_values
        from evtx_tool.gui.models import compute_custom_values
        _holder: list = []            # the worker, for fn's cancel check
        if self._hw_model is not None and hasattr(model, "_full_table"):
            table = model._full_table
            shards = self._hw_model._get_shard_paths()
            fixed, fixed_params = getattr(model, "_fixed_where_sql", "1=1"), list(getattr(model, "_fixed_params", []))

            def fn():
                # A per-file tab shares the whole table: evaluate (and count
                # hits for the zero-match warning) over its own rows only.
                mask = None
                if fixed and fixed != "1=1":
                    import duckdb
                    con = duckdb.connect()
                    try:
                        con.register("events", table)
                        mask = [bool(r[0]) for r in con.execute(
                            f"SELECT COALESCE(({fixed}), false) FROM events", fixed_params).fetchall()]
                    finally:
                        con.close()
                values = arrow_column_values(compiled, table, shards, mask=mask,
                                             cancel=lambda: bool(_holder) and _holder[0].is_cancelled())
                if values is None:
                    return None             # cancelled
                # Arrays built here, in the worker: on the GUI thread this
                # froze the window for 0.9 s on 1.84 M rows (Codex E5-12).
                from evtx_tool.gui.heavyweight_model import ArrowTableModel as _ATM
                return _ATM.prepare_custom_values(compiled, values)
        else:
            events = list(model._events)
            fn = lambda: compute_custom_values(compiled, events)                 # noqa: E731
        self._set_status(f"Computing column \u2018{compiled.spec.title}\u2019\u2026")
        worker = _CustomColumnWorker(fn, parent=self)
        _holder.append(worker)
        gen = getattr(self, "_dataset_gen", 0)
        is_main = model is (self._hw_model if self._hw_model is not None else self._event_model)
        self._custom_col_workers = [w for w in getattr(self, "_custom_col_workers", [])
                                    if self._thread_running(w)] + [worker]
        worker.done.connect(lambda values, g=gen, im=is_main: self._on_custom_column_ready(model, compiled, values, editing, quiet, g, im))
        worker.failed.connect(lambda msg: self._on_custom_column_failed(compiled, msg))
        worker.start()

    @staticmethod
    def _scroll_column_into_view(tbl, col: int) -> None:
        try:
            m = tbl.model()
            row = tbl.currentIndex().row() if tbl.currentIndex().isValid() else 0
            if m is not None and m.rowCount() > 0:
                tbl.scrollTo(m.index(max(0, row), col))
            else:
                tbl.horizontalScrollBar().setValue(tbl.horizontalScrollBar().maximum())
        except RuntimeError:
            pass

    def _remember_custom_columns(self) -> None:
        """Keep the main table's custom column definitions before a new parse
        clears them, so _carry_custom_columns can rebuild them on the new events
        (they used to vanish with every parse and had to be made again)."""
        try:
            main = self._hw_model if self._hw_model is not None else self._event_model
            specs = [cc.spec for cc in getattr(main, "custom_columns", lambda: [])()]
        except RuntimeError:
            specs = []
        if specs:
            self._carry_specs = specs

    def _carry_custom_columns(self) -> None:
        specs = getattr(self, "_carry_specs", None) or []
        self._carry_specs = []
        if not specs:
            return
        from evtx_tool.core.custom_columns import compile_spec, CustomColumnError
        main = self._hw_model if self._hw_model is not None else self._event_model
        if not hasattr(main, "add_custom_column"):
            return
        have = {cc.spec.col_id for cc in getattr(main, "custom_columns", lambda: [])()}
        for spec in specs:
            if spec.col_id in have:
                continue
            try:
                compiled = compile_spec(spec)
            except CustomColumnError:
                continue
            self._compute_custom_column(main, compiled, editing=False, quiet=True)
        self.statusBar().showMessage(
            f"Custom column{'s' if len(specs) != 1 else ''} carried over from the previous "
            f"collection: " + ", ".join(f"\u2018{sp.title}\u2019" for sp in specs), 8000)

    def _on_custom_column_failed(self, compiled, msg: str) -> None:
        if getattr(self, "_close_stop_requested", False):
            # Closing: a box would hold Exit open.  The worker logged the error.
            logger.warning("custom column %r not computed during Exit: %s", compiled.spec.title, msg)
            return
        self._warn_blocking(
            "Custom column", f"The column ‘{compiled.spec.title}’ could not be computed:\n{msg}",
            icon=QMessageBox.Icon.Critical)

    def _on_custom_column_ready(self, model, compiled, values, editing: bool, quiet: bool = False,
                                gen: "int | None" = None, for_main: bool = False) -> None:
        if gen is not None and gen != getattr(self, "_dataset_gen", 0):
            # Computed for a dataset that has since been cleared or replaced.
            # Installed on the new one its values matched no event: blank
            # cells, and a filter on them hid real events (Codex PR19-6).
            # A column for the main table is computed again on the events
            # now loaded; one for a tab of the old dataset is dropped.
            main = self._hw_model if self._hw_model is not None else self._event_model
            have = {cc.spec.col_id for cc in getattr(main, "custom_columns", lambda: [])()} if main is not None else {0}
            if (for_main and main is not None and hasattr(main, "add_custom_column")
                    and compiled.spec.col_id not in have and not getattr(self, "_close_stop_requested", False)):
                self._compute_custom_column(main, compiled, editing=False, quiet=quiet)
            return
        if values is None:                   # cancelled (Exit or a new dataset)
            self._set_status(f"Column ‘{compiled.spec.title}’ not computed (cancelled)")
            return
        cid = compiled.spec.col_id
        try:
            if editing:
                # Its old filter names values the edited column no longer has:
                # dropped in every tab showing this model.  Only the tab in
                # front was checked, so switching tabs while the column was
                # computed left the edited tab filtered by the old formula's
                # values, hiding its events (Gemini audit 5-10 part 3).
                self._drop_custom_filter_everywhere(model, cid)
                model.update_custom_column(cid, compiled, values)
            else:
                idx = model.add_custom_column(compiled, values)
                for tbl in [self._table] + [st.table for st in self._file_tabs.values()]:
                    if tbl.model() is model or getattr(tbl.model(), "sourceModel", lambda: None)() is model:
                        tbl.setColumnHidden(idx, False)
                        if tbl is self._active_table and not quiet:
                            # A new column lands at the far right: bring it into view.
                            self._scroll_column_into_view(tbl, idx)
        except RuntimeError:
            return                          # the tab was closed meanwhile
        self._invalidate_col_value_cache()
        self._update_header_indicators()
        self._update_quick_filter_badge()
        self._update_count_label()
        self._set_status(f"Column \u2018{compiled.spec.title}\u2019 ready")
        missing = [t for t in compiled.tokens if not compiled.hits.get(t)]
        if quiet:
            # Carried over from the previous collection: no box per column; a
            # column with nothing to show here says so in the status bar.
            if missing:
                self._set_status(f"Column \u2018{compiled.spec.title}\u2019 carried over \u2014 "
                                 "no event here has its field")
            return
        if missing:
            box = QMessageBox(self)
            box.setIcon(QMessageBox.Icon.Warning)
            box.setWindowTitle("Custom column")
            names = ", ".join(t.strip("{}").split("[", 1)[-1].rstrip("]") if t.lower().startswith(
                ("{data[", "{userdata[", "{eventdata[")) else t for t in missing)
            box.setText(f"No event in this tab has a field named {names}"
                        + (" (within the column's Event ID / Provider filter)"
                           if compiled.eid_include or compiled.eid_exclude or compiled.providers else "")
                        + f", so the column \u2018{compiled.spec.title}\u2019 is empty"
                        + (" for that part." if len(missing) < len(compiled.tokens) else "."))
            btn_edit = box.addButton("Edit", QMessageBox.ButtonRole.AcceptRole)
            box.addButton("Keep", QMessageBox.ButtonRole.RejectRole)
            self._exec_on_top(box)      # shown when the computation ends: keep it in sight
            if box.clickedButton() is btn_edit:
                self._edit_custom_column(cid)

    # A value no event can hold (EVTX text cannot contain NUL): including only
    # this value is how a column popup's "None" says "no event".
    MATCH_NOTHING = "\x00"

    def _quick_entries(self, col_key: str, mode: str, values) -> list:
        """Quick-filter entries for one column's popup result."""
        if mode == "none":
            return [{"key": col_key, "value": self.MATCH_NOTHING, "include": True}]
        if mode == "clear" or (mode == "exclude" and not values):
            return []
        return [{"key": col_key, "value": v, "include": mode == "include"} for v in values]

    def _col_index_for_key(self, key: str) -> "int | None":
        """The column (in the tab in front) a quick-filter key belongs to."""
        if key in ("timestamp_date", "timestamp_hour"):
            key = "timestamp_date"
        if key.startswith("custom:"):
            m = self._custom_cols_model()
            try:
                return m.custom_col_index(int(key[7:])) if hasattr(m, "custom_col_index") else None
            except ValueError:
                return None
        hit = next((i for i, k in ColumnFilterPopup.FILTERABLE.items() if k == key), None)
        if hit is None:
            # Quick-filter-only columns (right-click, no dropdown) still mark
            # their header (Gemini audit 5-02).
            hit = {"processor_id": 14, "record_id": 20, "event_record_id": 22}.get(key)
        return hit

    def _sync_col_filters(self) -> None:
        """Rebuild the tab's column-filter record from its actual quick filters,
        so header markers and later edits see every filter, whichever control
        set it."""
        tab: dict = {}
        for q in self._active_quick_target().get_quick_filters():
            key = q.get("key", "")
            idx = self._col_index_for_key(key)
            if idx is None:
                continue
            mode = "include" if q.get("include", True) else "exclude"
            prev = tab.get(idx)
            vals = (prev[1] if prev else []) + [q.get("value", "")]
            tab[idx] = ("include" if mode == "include" or (prev and prev[0] == "include") else "exclude",
                        vals, key)
        self._col_filters[self._filter_tab_key()] = tab

    def _filter_tab_key(self) -> str:
        """The tab in front, as the key of its column-filter state."""
        return self._active_file_tab or "__all__"

    def _build_column_values(self, col_key: str) -> dict:
        """Build {value: count} dict from the current events for a given key."""
        counts: dict[str, int] = {}
        for ev in self._active_events:
            val = str(ev.get(col_key, ""))
            counts[val] = counts.get(val, 0) + 1
        return counts

    def _build_column_values_hw(self, col_key: str) -> dict:
        """Build {value: count} from the Arrow table for Juggernaut mode column filters.

        Synchronous fallback — async path uses ColValueWorker instead.
        """
        if self._hw_model is None:
            return {}
        # resolve_col_expr handles timestamp_date dynamically (display-TZ
        # aware) so this sync fallback shows the same date format the user
        # sees in the event table.
        from evtx_tool.gui.jm_col_worker import resolve_col_expr
        expr = resolve_col_expr(col_key)
        if not expr:
            return {}
        try:
            import duckdb as _duckdb
            _con = _duckdb.connect()
            try:
                _con.register("events", self._hw_model._full_table)
                rows = _con.execute(
                    f"SELECT {expr}, COUNT(*) FROM events "
                    f"WHERE {expr} IS NOT NULL "
                    f"GROUP BY {expr} ORDER BY COUNT(*) DESC LIMIT 1000"
                ).fetchall()
            finally:
                _con.close()
            return {(str(r[0]) if r[0] is not None else ""): r[1] for r in rows}
        except Exception:
            return {}

    def _update_header_indicators(self) -> None:
        """Add ▼ indicator to column headers that have active filters."""
        # _col_filters entries are (mode, values, key) tuples — the column is filtered
        # iff the values list is non-empty.  An "include" with empty values is
        # technically a "match nothing" filter and still counts as active.
        def _is_active(entry) -> bool:
            if not entry:
                return False
            return entry[0] in ("include", "exclude")  # "clear" entries are popped above

        if self._hw_model is not None:
            # Juggernaut mode: update HW model's _header_overrides dict
            if not hasattr(self._hw_model, "_header_overrides"):
                self._hw_model._header_overrides = {}
            tab_filters = self._col_filters.get(self._filter_tab_key(), {})
            jm_model = self._active_quick_target()
            if hasattr(jm_model, "sourceModel"):
                # A chain tab: a proxy over an in-memory event model, which
                # is where the header text comes from.
                jm_model = jm_model.sourceModel()
            _title = getattr(jm_model, "column_title", lambda c: COLUMNS[c] if c < len(COLUMNS) else "")
            jm_model._header_overrides = {
                col: f"▼ {_title(col)}" for col, entry in tab_filters.items()
                if _is_active(entry) and col < jm_model.columnCount()}
            jm_model.headerDataChanged.emit(
                Qt.Orientation.Horizontal, 0, jm_model.columnCount() - 1
            )
            return
        model = self._active_model
        if not isinstance(model, EventTableModel):
            return   # a Juggernaut tab still in front while Clear tears JM down
        model._header_overrides.clear()
        for col, entry in self._col_filters.get(self._filter_tab_key(), {}).items():
            if _is_active(entry) and col < model.columnCount():
                model._header_overrides[col] = f"▼ {model.column_title(col)}"
        model.headerDataChanged.emit(
            Qt.Orientation.Horizontal, 0, model.columnCount() - 1
        )


    # =========================================================================
    # BUILD FILTER
    # =========================================================================

    def _build_filter_config(self, base: dict | None = None) -> dict:
        """Build a filter config, optionally stacking on top of a *base* cfg.

        With ``base=None`` (the default) this returns just the profile-derived
        config.

        With ``base=<dialog cfg>`` it stacks the applied profiles ON TOP of
        the dialog cfg, so applying or clearing the Advanced Filter never
        silently wipes an applied profile (and vice-versa).

        The profiles are the APPLIED ones (``_applied_profiles``), not the
        ticked ones: ticking a box does nothing until Apply Profiles.
        """
        from evtx_tool.core.filters import empty_filter
        fc = dict(base) if base else empty_filter()

        checked_profiles = list(getattr(self, "_applied_profiles", []))
        if checked_profiles:
            try:
                from evtx_tool.profiles.manager import ProfileManager
                fc = ProfileManager().build_filter(checked_profiles, base_filter=fc)
            except Exception:
                pass

        return fc

    # ── Hayabusa path helpers ─────────────────────────────────────────────

    def _load_hayabusa_path(self) -> None:
        """Load saved Hayabusa path from QSettings, or auto-detect."""
        from PySide6.QtCore import QSettings
        settings = QSettings()
        saved = settings.value("hayabusa/binary_path", "", type=str)
        if saved and os.path.isfile(saved):
            self._hayabusa_path = saved
        else:
            # Auto-detect
            from evtx_tool.analysis.hayabusa_runner import find_hayabusa
            self._hayabusa_path = find_hayabusa()

        if self._hayabusa_path:
            name = os.path.basename(self._hayabusa_path)
            self._lbl_hayabusa_path.setText(f"✓ {name}")
            self._lbl_hayabusa_path.setToolTip(self._hayabusa_path)
            self._lbl_hayabusa_path.setStyleSheet(f"font-size: 8pt; color: {COLORS['ioc_found']};")
        else:
            self._lbl_hayabusa_path.setText("⚠ Not configured")
            self._lbl_hayabusa_path.setToolTip(
                "Hayabusa executable not found.\n"
                "Click Browse and select hayabusa.exe.\n"
                "Download from: github.com/Yamato-Security/hayabusa/releases"
            )
            self._lbl_hayabusa_path.setStyleSheet("font-size: 8pt; color: #7a4c00;")   # #c07000 was 3.1:1 (14-01)

    def _pick_hayabusa_path(self) -> None:
        """Open file dialog to select Hayabusa binary."""
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Hayabusa binary",
            "",
            "Executables (*.exe);;All Files (*)" if sys.platform == "win32" else "All Files (*)",
        )
        if path and os.path.isfile(path):
            self._hayabusa_path = path
            from PySide6.QtCore import QSettings
            settings = QSettings()
            settings.setValue("hayabusa/binary_path", path)
            name = os.path.basename(path)
            self._lbl_hayabusa_path.setText(f"✓ {name}")
            self._lbl_hayabusa_path.setToolTip(path)
            self._lbl_hayabusa_path.setStyleSheet(f"font-size: 8pt; color: {COLORS['ioc_found']};")


    # =========================================================================
    # PARSE FLOW
    # =========================================================================

    def _on_parse_clicked(self) -> None:
        files, unresolved = self._collect_files_report()

        # Never fail silently on a path that resolved to no .evtx file.  A file
        # passed directly can fail while the same file inside a folder works —
        # e.g. a WLAN/Operational name containing "%4" mangled by a shell/batch
        # layer before it reached us, or an argv artifact.  Surface the exact
        # entry so the user knows WHICH path was skipped and why.
        if unresolved:
            _hint = ""
            if any("%4" in u or "%" in u for u in unresolved):
                _hint = (
                    "\n\nA name containing '%4' (common in WLAN/*/Operational "
                    "logs) can be mangled when passed directly through a shell "
                    "or batch launcher.  Try adding the containing FOLDER "
                    "instead — that reads the real filename from disk."
                )
            QMessageBox.warning(
                self, "Some paths matched no EVTX files",
                "These entries did not resolve to any .evtx file and were "
                "skipped:\n\n"
                + "\n".join(unresolved[:15])
                + ("\n…" if len(unresolved) > 15 else "")
                + _hint,
            )

        if not files:
            if self._file_list.count() == 0:
                # Not a modal: the empty table already says what to do; point
                # at the way in instead of interrupting.
                self._set_status("Nothing to parse yet")
                self.statusBar().showMessage(
                    "Add .evtx files or a folder first — Add files (Ctrl+O) / "
                    "Add folder (Ctrl+Shift+O), or drop them on the window", 8000)
                if getattr(self, "_btn_add_files", None) is not None and self._panel_open:
                    self._btn_add_files.setFocus(Qt.FocusReason.OtherFocusReason)
            # else: the unresolved dialog above already explained why.
            return

        # Custom columns of the current table carry over to the new collection.
        self._remember_custom_columns()

        # ── Volume safety gate ───────────────────────────────────────────
        _volume_choice = self._check_volume(files)
        if _volume_choice == "cancel":
            return
        if _volume_choice == "juggernaut":
            return self._launch_juggernaut_mode(files)

        # Cleanup previous juggernaut state if any
        self._cleanup_juggernaut()

        # Cancel any running analysis from previous parse
        if self._analysis_runner is not None and self._analysis_runner.is_running():
            self._analysis_runner.request_stop()
            self._analysis_runner = None

        # Capture view mode choice before clearing
        self._view_mode = "separate" if self._radio_separate.isChecked() else "merged"
        self._last_parsed_files: list[str] = files  # saved so _on_parse_finished can populate 0-event files

        self._clear_results()
        self._parse_start_ts = time.monotonic()
        self._parse_state = None
        self._progress_bar.setValue(0)
        self._btn_parse.setEnabled(False)
        self._btn_stop.setEnabled(True)
        self._btn_export.setEnabled(False)
        self._act_export.setEnabled(False)
        self._set_status(f"Parsing {len(files)} file(s)...")
        logger.info("Parse started: %d file(s), Normal mode", len(files))

        max_threads = self._cmb_threads.currentData()  # None = Auto

        from evtx_tool.core.filters import empty_filter
        _prev_worker = self._worker
        self._worker = ParseWorker(
            files         = files,
            # Everything is parsed; ticked profiles filter the view after
            # loading (see _launch_juggernaut_mode for why).
            filter_config = empty_filter(),
            do_attack     = self._chk_attack.isChecked(),
            do_ioc        = self._chk_ioc.isChecked(),
            do_correlate  = self._chk_correlate.isChecked(),
            max_workers   = max_threads,
            # Owned by the window, so its thread checks (Exit, Parquet
            # clean-up) see it (Gemini audit 12-01).
            parent        = self,
        )
        # The previous, finished worker would otherwise stay a child of the
        # window, holding its parse engine.  Released by liveness: these
        # workers replace QThread.finished with their own signal.
        if _prev_worker is not None and not _prev_worker.isRunning():
            _prev_worker.deleteLater()
        self._worker.progress.connect(self._on_parse_progress)
        self._worker.finished.connect(self._on_parse_finished)
        self._worker.error.connect(self._on_parse_error)
        self._worker.start()

    def _on_stop_clicked(self) -> None:
        if self._worker and self._worker.isRunning():
            self._worker.request_stop()
        if self._hw_worker is not None and self._hw_worker.isRunning():  # Bug 2 fix
            self._hw_worker.request_stop()
        if self._analysis_runner is not None and self._analysis_runner.is_running():
            self._analysis_runner.request_stop()
        _psw = getattr(self, "_ps_worker", None)       # PowerShell History (9-11)
        if _psw is not None and self._thread_running(_psw):
            _psw.request_stop()
        self._set_status("Stopping...")
        self._btn_stop.setEnabled(False)

    @Slot(object)
    def _on_parse_progress(self, state: dict) -> None:
        total = state.get("total_files", 1) or 1
        done  = state.get("done_files", 0)
        matched = state.get("total_events_matched", 0)
        rps   = state.get("events_per_sec", 0)
        elapsed = state.get("elapsed_sec", 0)

        pct = int(done / total * 100)
        self._progress_bar.setValue(pct)
        self._parse_state = (done, total, matched, rps, elapsed)
        self._table.viewport().update()          # the empty table shows this progress
        self._lbl_matched.setText(f"{matched:,} events")
        self._lbl_speed.setText(f"{rps:,.0f}/s")
        self._lbl_elapsed.setText(f"{elapsed:.1f} s")
        self._set_status(
            f"Parsing...  {done}/{total} files",
            stats=f"{matched:,} events  |  {rps:,.0f} rec/s",
        )

    @Slot(object, object, object, object, object, object)
    def _on_parse_finished(
        self,
        events: list[dict],
        attack_summary,
        do_ioc: bool,
        do_correlate: bool,
        search_cache: list[str] | None = None,
    ) -> None:
        elapsed = time.monotonic() - self._parse_start_ts

        # ── Parse-integrity check (normal mode) — same standard as Juggernaut ─
        # engine.state.warnings carries per-file "N record(s) could not be
        # parsed" messages; unparsed evidence must be visible to the examiner.
        try:
            # Show every warning EXCEPT the ones the engine tagged benign.
            # This used to be a substring whitelist
            # ("could not be parsed" / "ABORTED" / "TRUNCATED") and it silently
            # dropped the two most severe findings: the engine writes
            # "parse aborted mid-file" (lowercase — the whitelist tested
            # "ABORTED") and "record(s) ... were not parsed" (the whitelist
            # tested "could not be parsed").  Both mean lost evidence and
            # neither ever reached the examiner.  A denylist fails the safe
            # way: an unrecognised warning is shown, not hidden.
            _benign = set(getattr(self._worker, "parse_benign_warnings", []) or [])
            _pw = [w for w in getattr(self._worker, "parse_warnings", [])
                   if w not in _benign]
            # Engine-level errors on a PARTIAL success (some events came through,
            # but a file/pool error also occurred) must be visible too — they
            # are strictly more severe than the integrity warnings above.  The
            # no-events case is already routed to the error dialog by ParseWorker.
            _pe = list(getattr(self._worker, "parse_errors", []))
            if _pw or _pe:
                _lines = _pe + _pw
                from evtx_tool.core.open_errors import explain_open_errors, engine_error_text
                _why = explain_open_errors(engine_error_text(x) for x in _pe)
                self._warn_blocking(
                    "Parse Integrity Warning",
                    "Some evidence did NOT fully load — results may be "
                    "incomplete:\n\n"
                    + "\n".join(_lines[:15])
                    + (f"\n…and {len(_lines) - 15:,} more (see the log)"
                       if len(_lines) > 15 else "")
                    + (f"\n\n{_why}" if _why else ""),
                )
        except Exception as _ie:
            # The integrity check failing invisibly is worse than any single
            # warning being dropped: a clean-looking parse reads as "nothing
            # wrong" when in fact nothing was checked.
            logger.warning("Parse-integrity check failed", exc_info=True)
            self._warn_blocking(
                "Parse Integrity Check Failed",
                "The parse-integrity check could not run, so this session is "
                "NOT confirmed complete.\n\n"
                f"Reason: {_ie}\n\n"
                "Verify against the application log before relying on these results.",
            )

        self._events         = events
        QTimer.singleShot(0, self._case_reattach)      # notes find their events again
        self._reset_host_identity()
        self._close_logon_sessions_dlg()   # close + invalidate session browser cache
        self._close_ra_dlg(clear_filter=True)  # M1: close + clear RA filter + kill worker
        self._close_computer_norm_dlg()    # invalidate cached aggregation
        self._attack_summary = attack_summary
        self._iocs           = None
        self._chains         = []
        self._metadata       = {}

        # Clear stale filter state
        self._active_tactic_filter = None
        self._active_technique_filter = None
        self._tactic_filter_widget.setVisible(False)
        self._col_filters.clear()
        # Clear session LogonId filter so an old filter from a previous load
        # does not silently carry into the new dataset and suppress results.
        self._set_session_filter(None, None)

        if self._view_mode == "separate" and events:
            # ── SEPARATE MODE: split by source_file → per-file tabs ──────
            self._per_file_data.clear()
            for i, ev in enumerate(events):
                sf = ev.get("source_file", "unknown")
                bucket = self._per_file_data.setdefault(sf, {"events": [], "search_cache": []})
                bucket["events"].append(ev)
                if search_cache and i < len(search_cache):
                    bucket["search_cache"].append(search_cache[i])

            # Ensure ALL parsed files appear in the tree, even those with 0 matching events
            for fp in getattr(self, "_last_parsed_files", []):
                if fp not in self._per_file_data:
                    self._per_file_data[fp] = {"events": [], "search_cache": []}

            # Populate the merged "All Events" table (same as merged mode)
            self._table.setUpdatesEnabled(False)
            self._table.setSortingEnabled(False)
            self._proxy_model.setDynamicSortFilter(False)
            _old_sel = self._table.selectionModel()
            if _old_sel is not None:
                try:
                    _old_sel.selectionChanged.disconnect(self._on_row_selected)
                except (RuntimeError, TypeError):
                    pass
            self._table.setModel(None)
            self._proxy_model.set_tactic_filter(None)
            self._proxy_model.clear_advanced_filter()
            self._proxy_model.clear_quick_filters()
            self._event_model.set_events(events, search_cache=search_cache)
            # Build the advanced-search haystack in the background NOW.
            # Left until the first text search it froze the GUI for ~30 s
            # on 1.7M events.
            self._event_model.start_adv_cache_build()
            self._table.setModel(self._proxy_model)
            self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
            self._table.selectionModel().selectionChanged.connect(self._on_row_selected)
            self._apply_default_col_widths(self._table)
            self._apply_col_visibility(self._table, self._visible_cols)
            self._proxy_model.setDynamicSortFilter(True)
            self._table.setUpdatesEnabled(True)

            # Show the "All Events" tab with a close button, show tab bar and tree
            self._events_tab_widget.setTabVisible(0, True)
            self._events_tab_widget.setBarCollapsed(False)
            self._attach_all_events_close_btn()
            self._populate_file_tree()
            self._file_tree_panel.setVisible(True)
            self._btn_tree_toggle.setEnabled(True)
            self._btn_tree_toggle.setChecked(True)
            self._events_content_splitter.setSizes([180, 800])

            # Show analysis scope toggle and reset to "This File"
            self._scope_row_widget.setVisible(True)
            self._cmb_analysis_scope.setCurrentIndex(0)   # "This File"
            self._analysis_scope = "file"

            # Switch to All Events tab and auto-open the first file's tab
            self._events_tab_widget.setCurrentIndex(0)
            self._active_file_tab = None
            first_fp = sorted(self._per_file_data.keys())[0]
            self._create_file_tab(first_fp)

        else:
            # ── MERGED MODE: single combined view (existing behaviour) ───
            self._file_tree_panel.setVisible(False)
            self._btn_tree_toggle.setEnabled(False)
            self._btn_tree_toggle.setChecked(False)
            self._scope_row_widget.setVisible(False)
            self._events_tab_widget.setTabVisible(0, True)
            self._events_tab_widget.setBarCollapsed(True)   # merged mode: no tab bar

            # Fast load: detach proxy from view to avoid 407K filterAcceptsRow calls
            self._table.setUpdatesEnabled(False)
            self._table.setSortingEnabled(False)
            self._proxy_model.setDynamicSortFilter(False)

            # Disconnect from OLD selection model BEFORE setModel(None) replaces it.
            # Disconnecting after setModel(None) operates on the new empty model which
            # never had the signal connected, causing a PySide6 RuntimeWarning.
            _old_sel = self._table.selectionModel()
            if _old_sel is not None:
                try:
                    _old_sel.selectionChanged.disconnect(self._on_row_selected)
                except (RuntimeError, TypeError):
                    pass

            self._table.setModel(None)

            self._proxy_model.set_tactic_filter(None)
            self._proxy_model.clear_advanced_filter()
            self._proxy_model.clear_quick_filters()

            self._event_model.set_events(events, search_cache=search_cache)
            # Build the advanced-search haystack in the background NOW.
            # Left until the first text search it froze the GUI for ~30 s
            # on 1.7M events.
            self._event_model.start_adv_cache_build()

            self._table.setModel(self._proxy_model)

            self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
            self._table.selectionModel().selectionChanged.connect(self._on_row_selected)

            self._apply_default_col_widths(self._table)

            # Re-apply user's column visibility — setModel() above resets all
            # hidden-column state so every column becomes visible again.
            self._apply_col_visibility(self._table, self._visible_cols)

            self._proxy_model.setDynamicSortFilter(True)
            self._table.setUpdatesEnabled(True)

            # Switch to the merged tab
            self._events_tab_widget.setCurrentIndex(0)
            self._active_file_tab = None

        self._update_header_indicators()
        self._update_count_label()
        self._progress_bar.setValue(100)

        # Profiles ticked when Parse was clicked now filter the view.
        if events and self._get_checked_profiles():
            self._on_apply_profiles_clicked()

        # ── Show events + ATT&CK tab immediately ──────────────────────
        QTimer.singleShot(0, self._refresh_attack_tab)
        if events:
            QTimer.singleShot(250, self._fold_panel_for_room)
            QTimer.singleShot(0, self._carry_custom_columns)

        self._btn_parse.setEnabled(True)
        export_ok = len(events) > 0
        self._btn_export.setEnabled(export_ok)
        self._act_export.setEnabled(export_ok)

        self._lbl_matched.setText(f"{len(events):,} events")
        logger.info("Parse finished: %d events in %.1f s, Normal mode", len(events), elapsed)
        self._lbl_elapsed.setText(f"{elapsed:.1f} s")

        parts = [f"{len(events):,} events", f"{elapsed:.1f}s"]
        if attack_summary:
            parts.append(f"ATT&CK: {attack_summary.get('total_tagged',0):,}")

        self._worker = None

        # ── Phase 2: Launch background analysis (metadata + optional IOC/Correlate)
        if events:
            self._set_status("Analysing…", stats="  |  ".join(parts))
            self._btn_stop.setEnabled(True)
            self._ioc_pivot_map = {}   # invalidate stale pivot data from previous run
            self._analysis_runner = AnalysisRunner(parent=self)
            self._analysis_runner.progress.connect(self._on_analysis_progress)
            self._analysis_runner.component_progress.connect(self._on_component_progress)
            self._analysis_runner.finished.connect(self._on_analysis_finished)
            self._analysis_runner.error.connect(self._on_analysis_error)
            do_hayabusa = self._chk_hayabusa.isChecked()
            self._analysis_runner.start(
                events=events,
                do_ioc=do_ioc,
                do_correlate=do_correlate,
                do_hayabusa=do_hayabusa,
                hayabusa_path=self._hayabusa_path if do_hayabusa else None,
                evtx_paths=getattr(self, '_last_parsed_files', None) if do_hayabusa else None,
            )
        else:
            self._btn_stop.setEnabled(False)
            self._set_status("Parsed — no events found in these files",
                             stats="  |  ".join(parts))

    # ── Analysis phase callbacks ─────────────────────────────────────────

    @Slot(str)
    def _on_analysis_progress(self, step_name: str) -> None:
        if self._stale_analysis():
            return
        self._set_status(f"Analysing…  {step_name}")

    @Slot(str, int)
    def _on_component_progress(self, component: str, pct: int) -> None:
        if self._stale_analysis():
            return
        """Update per-component progress in the status bar."""
        self._component_pcts[component] = pct
        parts = []
        for name, p in self._component_pcts.items():
            if p >= 100:
                parts.append(f"{name}: ✓")
            else:
                parts.append(f"{name}: {p}%")
        self._lbl_analysis_progress.setText("  |  ".join(parts))
        self._lbl_analysis_progress.setVisible(True)

        # If all components are 100%, auto-hide after 1.5s
        if all(v >= 100 for v in self._component_pcts.values()):
            QTimer.singleShot(1500, self._hide_component_progress)

    def _hide_component_progress(self) -> None:
        self._lbl_analysis_progress.setVisible(False)
        self._lbl_analysis_progress.setText("")
        self._component_pcts.clear()

    @Slot(object, object, object)
    def _stale_analysis(self) -> bool:
        """True when the signal comes from an analysis run that is no longer
        the current one.  A run stopped by a new parse could still deliver its
        IOCs / chains, so the previous logs' findings sat in the tabs while a
        different collection loaded."""
        src = self.sender()
        return src is not None and src is not self._analysis_runner and type(src).__name__ == "AnalysisRunner"

    def _on_analysis_finished(self, iocs, chains, metadata) -> None:
        if self._stale_analysis():
            return
        self._iocs     = iocs
        self._chains   = chains or []
        self._chains_ran = chains is not None   # 0 chains found vs correlation not run
        self._iocs_ran = iocs is not None       # likewise for IOC extraction
        for _st in self._file_tabs.values():    # per-file IOC views come from these results
            _st.iocs = None
        # In Juggernaut Mode the analysis subprocess runs with events=[] so
        # build_metadata() returns all-empty dicts.  _load_jm_metadata() has
        # already populated self._metadata from DuckDB — don't overwrite it.
        if self._hw_model is None:
            self._metadata = metadata or {}

        # Build IOC pivot map — (category_key, value) → frozenset[record_id].
        # This is the single source of truth for exact event linking at pivot time.
        # Category keys match the ioc_types list in _refresh_iocs_tab.
        self._ioc_pivot_map = {}
        _PIVOT_CATEGORIES = (
            "ipv4", "ipv6", "domains", "urls",
            "sha256", "sha1", "md5",
            "processes", "commandlines", "registry", "filepaths",
            "services", "tasks", "named_pipes", "shares", "dlls",
            "users", "computers",
        )
        for _cat in _PIVOT_CATEGORIES:
            for _entry in (iocs or {}).get(_cat) or []:
                if isinstance(_entry, dict):
                    # (source_file, record_id) pairs, never bare record ids:
                    # every EVTX numbers its own records, so on a multi-log
                    # load a bare-id pivot pulled in unrelated events from
                    # other logs (measured: 290 of 308 events for one hash).
                    _keys = _entry.get("record_keys") or []
                    if _keys:
                        self._ioc_pivot_map[(_cat, _entry["value"])] = frozenset(
                            (str(sf), int(rid)) for sf, rid in _keys)

        # Populate analysis tabs
        QTimer.singleShot(0,   self._refresh_iocs_tab)
        QTimer.singleShot(50,  self._refresh_chains_tab)

        self._btn_stop.setEnabled(False)
        self._analysis_runner = None

        # Update status with full stats
        elapsed = time.monotonic() - self._parse_start_ts
        n_events = (
            self._hw_model.total_event_count()
            if (self._hw_model is not None and not self._events)
            else len(self._events)
        )
        parts = [f"{n_events:,} events", f"{elapsed:.1f}s"]
        if self._attack_summary:
            parts.append(f"ATT&CK: {self._attack_summary.get('total_tagged',0):,}")
        if iocs:
            s = iocs.get("summary", {})
            total_iocs = sum(s.values())
            if total_iocs:
                parts.append(f"IOCs: {total_iocs}")
        if chains:
            parts.append(f"Chains: {len(chains)}")

        # A component may have failed while others succeeded.  The results that
        # DID complete are shown (that is the point of the partial-result
        # path), but a silent partial result is a forensic hazard: the analyst
        # would read empty IOCs as "no IOCs found" rather than "IOC extraction
        # crashed".  Name what broke, in the status bar and once in a dialog.
        _an_errs = (metadata or {}).get("_analysis_errors") or {}
        if _an_errs:
            parts.append("⚠ " + ", ".join(f"{k} failed" for k in _an_errs))
            self._set_status("Done (partial analysis)", stats="  |  ".join(parts))
            self._warn_blocking(
                "Analysis Partially Failed",
                "Some analysis components did not complete. Results from the "
                "others are shown, but the sections below are INCOMPLETE — do "
                "not read an empty tab as 'nothing found':\n\n"
                + "\n".join(f"  • {k}: {v}" for k, v in _an_errs.items()),
            )
            return
        _nf = len(getattr(self, "_last_parsed_files", None) or [])
        self._set_status(f"Loaded {n_events:,} events"
                         + (f" from {_nf:,} file{'s' if _nf != 1 else ''}" if _nf else ""),
                         stats="  |  ".join(parts))

    @Slot(str)
    def _on_analysis_error(self, msg: str) -> None:
        if self._stale_analysis():
            return
        self._btn_stop.setEnabled(False)
        self._analysis_runner = None
        self._set_status("Done (analysis failed)")
        logger.error("Analysis worker failed:\n%s", msg)
        self._warn_blocking(
            "Analysis Failed",
            "An analysis step failed (IOC extraction / Correlation / Metadata).\n\n"
            "Event table is still populated — parse results are unaffected.",
            detail=msg,
        )


    @Slot()
    def _on_hw_cancelled(self) -> None:
        """A Juggernaut parse ended because the analyst pressed Stop.

        Nothing is loaded from a stopped run (its shards are partial).  The UI
        goes back to ready: before, no slot ran at all, so Parse stayed
        disabled and the wait dialog stayed up for good (Codex audit-5b
        A5B-CANCEL)."""
        self._btn_parse.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self._cleanup_juggernaut()
        self._set_status("Parse stopped — nothing was loaded")

    @Slot(str)
    def _on_parse_error(self, msg: str) -> None:
        self._btn_parse.setEnabled(True)
        self._btn_stop.setEnabled(False)
        self._set_status("Error")
        # Clean up FIRST, then tell the user.  The dialog runs a nested event
        # loop and does not return until dismissed, so anything after it waits
        # on the user -- and if the dialog is never dismissed it never runs:
        # the DuckDB connection stays open, temp files stay locked, and the
        # worker references stay live, all behind a frozen window.
        self._worker = None
        self._hw_worker = None  # Bug 10 fix: clear hw_worker on error too
        # FINDING-22: clean up stale DuckDB connection and JM model on error.
        # Without this, _hw_con stays open, locking temp files or consuming RAM.
        self._cleanup_juggernaut()
        self._warn_blocking("Parse Error", f"An error occurred:\n\n{msg}",
                            icon=QMessageBox.Icon.Critical)

    # =========================================================================
    # TABLE — LIVE FILTER + SELECTION
    # =========================================================================

    # ── Filter target helper ──────────────────────────────────────────────

    def _filter_target_tabs(self) -> dict:
        """
        Build the {key: state} dict passed to _FilterTargetDialog.
        Includes a synthetic "All Events" entry when that combined tab is visible,
        since __all_events__ is never stored in _file_tabs.
        """
        from types import SimpleNamespace
        tabs: dict = {}
        if self._events_tab_widget.isTabVisible(0):
            tabs["__all_events__"] = SimpleNamespace(display_name="All Events")
        for fp, state in self._file_tabs.items():
            if not _is_pivot_tab_key(fp):
                tabs[fp] = state
        return tabs

    # ── Advanced Filter Dialog ────────────────────────────────────────────

    def _loaded_time_range(self) -> "tuple[str, str] | None":
        """First and last timestamp of the loaded events, as the table shows
        them ("YYYY-MM-DD HH:MM:SS" in the display time zone), or None."""
        try:
            if self._hw_model is not None:
                import pyarrow.compute as _pc
                col = self._hw_model._full_table["timestamp_utc"]
                col = col.filter(_pc.not_equal(col, ""))
                if len(col) == 0:
                    return None
                mm = _pc.min_max(col).as_py()
                lo, hi = (str(mm[k]).replace(" ", "T") + "Z" for k in ("min", "max"))
            else:
                stamps = [e.get("timestamp") for e in (self._events or []) if e.get("timestamp")]
                if not stamps:
                    return None
                lo, hi = min(stamps), max(stamps)
            lo, hi = apply_tz(lo)[:19], apply_tz(hi)[:19]
            return (lo, hi) if len(lo) == 19 and len(hi) == 19 else None
        except Exception:
            logger.warning("could not read the loaded time range", exc_info=True)
            return None

    def _on_advanced_filter_clicked(self) -> None:
        """Open the ELE-style advanced filter dialog."""
        # In Juggernaut Mode, guarantee metadata is populated before opening
        # the dialog.  The background thread loader (_load_jm_metadata) may
        # not have completed yet, or may have silently failed.  This fallback
        # queries the Arrow table synchronously — typically < 200ms.
        if self._hw_model is not None and not self._metadata.get("source"):
            self._metadata = self._query_jm_metadata_sync()

        dlg = FilterDialog(
            metadata=self._metadata,
            current_filter=self._adv_filter_cfg,
            parent=self,
            juggernaut_mode=(self._hw_model is not None),
            time_range=self._loaded_time_range(),
        )
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        cfg = dlg.get_filter_config()
        self._quick_search_owned_cfg = False   # the dialog owns the cfg now
        logger.info("Advanced Filter applied")
        self._say_after("Advanced filter applied")

        # ── Stack the dialog cfg ON TOP of any active profile selection ──
        # Both the profile filter and the dialog filter are applied via the same
        # slot (apply_filter in JM, set_advanced_filter in normal).  Stacking
        # them means opening the Advanced Filter never wipes a live-applied
        # profile (and vice-versa) — in EITHER mode, now that profiles are
        # applied live (see _on_apply_profiles_clicked).  ``_adv_filter_cfg``
        # still stores only the raw dialog cfg so a later profile Apply can
        # re-stack cleanly.
        cfg_effective = self._build_filter_config(base=cfg)

        # In separate-tabs mode ask which files to target before committing cfg
        if self._view_mode == "separate":
            target_tabs = self._filter_target_tabs()
            if target_tabs:
                scope_dlg = _FilterTargetDialog(target_tabs, self)
                if scope_dlg.exec() != QDialog.DialogCode.Accepted:
                    return  # cancelled — _adv_filter_cfg stays unchanged
                # Store the raw dialog cfg (not the merged one) so subsequent
                # profile toggles can re-build the combined filter cleanly.
                self._adv_filter_cfg = cfg
                is_jm = self._hw_model is not None
                # JM drives the wait dialog from its worker signals; normal mode
                # blocks this thread, so it needs the dialog wrapped around it.
                with contextlib.nullcontext() if is_jm else self._normal_filter_busy(
                        "Applying advanced filter…"):
                    for fp in scope_dlg.selected():
                        if fp == "__all_events__":
                            if is_jm:
                                self._hw_model.apply_filter(cfg_effective)
                            else:
                                self._proxy_model.set_advanced_filter(cfg_effective)
                            continue
                        state = self._file_tabs.get(fp)
                        if state is None:
                            continue
                        if is_jm:
                            state.model.apply_filter(cfg_effective)
                        else:
                            state.proxy.set_advanced_filter(cfg_effective)
                self._update_adv_filter_badge()
                self._update_count_label()
                return

        # Merged mode (or no file tabs yet) — apply to active model as before
        self._adv_filter_cfg = cfg
        if self._hw_model is not None:
            self._hw_model.apply_filter(cfg_effective)
            self._update_adv_filter_badge()
            self._update_count_label()
            return
        with self._normal_filter_busy("Applying advanced filter…"):
            self._global_proxy.set_advanced_filter(cfg_effective)
        self._update_adv_filter_badge()
        self._update_count_label()

    def _clear_advanced_filter(self) -> None:
        """Remove the advanced filter and hide the badge.

        In Juggernaut Mode the profile filter and the Advanced Filter share the
        same ``apply_filter`` slot.  Calling ``clear_filter()`` blindly would
        also wipe an active profile selection.  Instead, re-build the filter
        from the active profile state alone (with ``base=None`` so the dialog
        cfg is gone) so the profile filter survives the clear.
        """
        self._adv_filter_cfg = None
        self._reset_quick_search_box()
        logger.info("Advanced Filter cleared")
        # Bug 3 fix: in Juggernaut Mode clear via hw_model — but keep profiles.
        if self._hw_model is not None:
            # Rebuild filter from profiles only (no dialog cfg).
            # _build_filter_config with base=None == profile-only cfg.
            # When no profiles are checked this returns empty_filter(), which
            # apply_filter() treats as "no filter".
            profile_only_fc = self._build_filter_config(base=None)
            checked = self._applied_profiles
            if checked:
                self._hw_model.apply_filter(profile_only_fc)
                for _fp, _st in self._file_tabs.items():
                    if not _is_pivot_tab_key(_fp):
                        try:
                            _st.model.apply_filter(profile_only_fc)
                        except Exception:
                            pass
            else:
                # No profile active either — same as a full clear.
                self._hw_model.clear_filter()
                for _fp, _st in self._file_tabs.items():
                    if not _is_pivot_tab_key(_fp):
                        _st.model.clear_filter()
            self._update_adv_filter_badge()
            self._update_count_label()
            return
        # Normal mode: an applied profile lives in the same proxy slot as the
        # dialog cfg, so clearing the slot used to wipe the profile while its
        # box stayed ticked.  Keep the applied profiles.
        # All Events' own proxy, whichever tab is in front (the loop covers the
        # file tabs): _global_proxy is the file tab in front in the separate
        # view, so All Events kept the old Advanced Filter (audit-3 P1 remainder).
        if self._applied_profiles:
            _profile_fc = self._build_filter_config(base=None)
            self._proxy_model.set_advanced_filter(_profile_fc)
            for _fp, _st in self._file_tabs.items():
                if not _is_pivot_tab_key(_fp):
                    _st.proxy.set_advanced_filter(_profile_fc)
        else:
            self._proxy_model.clear_advanced_filter()
            # Also clear per-file tab proxies (separate-tabs mode)
            for _fp, _st in self._file_tabs.items():
                if not _is_pivot_tab_key(_fp):
                    _st.proxy.clear_advanced_filter()
        self._update_adv_filter_badge()
        self._update_count_label()

    def _clear_all_filters(self) -> None:
        """Reset every active filter layer and return to the full unfiltered view.

        Covers: text search bar, advanced filter, quick column filters,
        session LogonId filter, ATT&CK tactic filter, bookmark/IOC pivot
        (record-ID filter).  Safe to call even when no filters are active.

        **Profiles are cleared too**: unticked and no longer applied, so the
        view is every parsed event.  They used to stay ticked and be
        re-applied, which read as "Clear All does not work" -- the user
        reported exactly that.  Clearing only the Advanced Filter (its badge)
        keeps the applied profiles.
        """
        logger.info("Clear All Filters")
        self._say_after("All filters cleared")
        self._reset_quick_search_box()
        self._profile_combo.uncheckAll()
        self._applied_profiles = []
        # RA session filters are implemented on top of the bookmark/record-id
        # filter layer.  Clear the ownership flag up front so a later dataset
        # change cannot accidentally re-clear a different bookmark filter.
        self._ra_filter_active = False

        # 1. Advanced filter
        self._adv_filter_cfg = None

        # 2. Record-ID filter (IOC pivot, missing-record-ID) + bookmark filter
        #    + quick filters + text search — batch ALL resets then _invalidate() once.
        if self._hw_model is not None:
            self._hw_model._base_where_sql       = "1=1"
            self._hw_model._base_params          = []
            self._hw_model._has_advanced_filter  = False
            self._hw_model._conditions_cfg       = {}
            self._hw_model._text_search_cfg      = {}
            self._hw_model._text_where_sql       = ""
            self._hw_model._text_params          = []
            self._hw_model._record_id_where_sql  = ""
            self._hw_model._record_id_params     = []
            # Quick filters — clear in the same batch to avoid double _invalidate()
            self._hw_model._quick_filters.clear()
            self._hw_model._quick_where_sql = ""
            self._hw_model._quick_params    = []
            # Single dispatch for all resets
            self._hw_model._invalidate()
            # Also clear record-id/bookmark filters on open per-file JM tab models.
            for _fm in getattr(self, "_jm_file_models", []):
                _fm.clear_record_id_filter()
            self._active_jm_session_keys = frozenset()
            # Also clear filters on any open per-file JM tab models.
            # Use clear_all_filters() to reset everything in one _invalidate()
            # call instead of calling clear_filter() + clear_quick_filters()
            # separately (which would dispatch two redundant round-trips each).
            # Around/pivot tabs included: clear_all_filters() keeps their
            # window (fixed_where) and drops only their own filters.  Skipping
            # them left a quick filter set inside an Around tab in place
            # after Clear All (Codex review-1 F2).
            # A chain tab keeps its events in memory even in Juggernaut mode
            # (EventTableModel behind a real proxy): clear it through the
            # proxy.  Calling the model raised AttributeError and aborted the
            # rest of Clear All (Gemini audit-5 B8).
            for _fp, _st in self._file_tabs.items():
                if isinstance(_st.proxy, _JMProxyShim):
                    _st.model.clear_all_filters()
                else:
                    _st.proxy.clear_all_filters()

        else:
            # Batch: clear all filter layers in one invalidateFilter() call.
            # All Events' proxy always, not only when it is the active one:
            # with an Around tab in front, _active_proxy is that tab's proxy
            # and All Events kept its filter.
            self._proxy_model.clear_all_filters()
            # Also clear per-file tab proxies (Around tabs included: their
            # window is their event snapshot, not a filter) in one pass each.
            for state in self._file_tabs.values():
                state.proxy.clear_all_filters()
            # Normal mode: an applied profile lives in the proxy's advanced
            # slot, which clear_all_filters() has just emptied.

        # 5. Session filter — JM: cleared above (step 3 resets _hw_model + per-file models
        #    + _active_jm_session_keys).  Normal mode: cleared by clear_all_filters() above.

        # 6. ATT&CK tactic filter — always clear (badge could carry over from normal mode)
        self._active_tactic_filter    = None
        self._active_technique_filter = None
        self._tactic_filter_widget.setVisible(False)

        # 7. Column filter tracking state + header indicators.  The popup value
        # cache is keyed on the slice size, which is only safe because every
        # path that changes a filter drops it -- this one included.
        self._col_filters.clear()
        self._update_header_indicators()
        self._invalidate_col_value_cache()

        # 8. Refresh all badges and count label
        self._update_adv_filter_badge()
        self._update_quick_filter_badge()
        self._update_session_filter_badge(None, None)
        self._update_count_label()
        # Sync the open session browser's internal badge if it is still showing.
        _dlg = getattr(self, "_logon_sessions_dlg", None)
        if _dlg is not None:
            try:
                _dlg.notify_filter_cleared()
            except RuntimeError:
                pass

    # ── Quick search ─────────────────────────────────────────────────────────

    def _focus_quick_search(self) -> None:
        self._quick_search.setFocus(Qt.FocusReason.ShortcutFocusReason)
        self._quick_search.selectAll()

    def _reset_quick_search_box(self) -> None:
        if not hasattr(self, "_quick_search"):
            return
        self._quick_search.blockSignals(True)
        self._quick_search.clear()
        self._quick_search.blockSignals(False)
        self._quick_search_applied = ""
        self._quick_search_owned_cfg = False

    def _sync_quick_search_box(self) -> None:
        """Show the Advanced Filter's text term in the box (set from the dialog,
        a loaded filter file ...), unless the user is typing in it."""
        if not hasattr(self, "_quick_search") or self._quick_search.hasFocus():
            return
        cfg = getattr(self, "_adv_filter_cfg", None) or {}
        term = cfg.get("text_search")
        term = term if isinstance(term, str) else ""
        if not self._text_term_is_plain(cfg):
            # An Exclude / NOT / Regex text term is not what the box does: shown
            # here it would read as a plain search for that text.  The badge
            # shows the filter; the box stays empty and leaves the term alone.
            term = ""
        if self._quick_search.text() != term:
            self._quick_search.blockSignals(True)
            self._quick_search.setText(term)
            self._quick_search.blockSignals(False)
        self._quick_search_applied = term

    def _on_quick_search_edited(self, text: str) -> None:
        # Emptying the box (clear button, Esc, select-all + delete) removes the
        # search at once; typing waits for Enter, since every pass over a big
        # dataset is a visible wait.
        if not text.strip() and self._quick_search_applied:
            self._apply_quick_search()

    @staticmethod
    def _text_term_is_plain(cfg: dict) -> bool:
        """True when the Advanced Filter's text term is a plain include search:
        no Exclude, mode AND (or none), no Regex -- what the search box does."""
        return (not cfg.get("text_exclude")
                and str(cfg.get("search_mode") or "AND").upper() == "AND"
                and not cfg.get("text_regex"))

    def _has_loaded_events(self) -> bool:
        return bool(self._events) or self._hw_model is not None

    def _apply_quick_search(self) -> None:
        text = self._quick_search.text().strip()
        if text == self._quick_search_applied:
            return
        if not self._has_loaded_events():
            if text:
                self.statusBar().showMessage("Load events first \u2014 the search applies to parsed events", 5000)
            return
        from evtx_tool.core.filters import empty_filter
        had_cfg = self._adv_filter_cfg is not None
        if not text:
            if self._quick_search_owned_cfg or not had_cfg:
                # The Advanced Filter existed only for this search: remove it.
                self._clear_advanced_filter()
                return
            cfg = dict(self._adv_filter_cfg)
            cfg["text_search"] = ""
        else:
            cfg = dict(self._adv_filter_cfg) if had_cfg else empty_filter()
            cfg["text_search"] = text
            # The box always searches plainly: the dialog's Exclude, NOT and
            # Regex options belong to the dialog's own term.  Kept, they made
            # "svchost" show the events WITHOUT it, or a path with backslashes
            # find nothing, with no sign of it in the box (PR #19 review QS-1).
            cfg["text_exclude"] = False
            cfg["search_mode"] = "AND"
            cfg["text_regex"] = False
            if not had_cfg:
                self._quick_search_owned_cfg = True
        logger.info("Quick search %s", "applied" if text else "removed")
        self._say_after(f"Search “{text}”" if text else "Search removed")
        self._apply_adv_cfg_to_all_views(cfg, busy_text="Searching\u2026")
        self._quick_search_applied = text

    def _apply_adv_cfg_to_all_views(self, cfg: dict, busy_text: str) -> None:
        """Make *cfg* the Advanced Filter of All Events and every file tab
        (not Around / pivot tabs, whose window is fixed), stacked on the
        applied profiles -- the same views _clear_advanced_filter resets."""
        cfg_effective = self._build_filter_config(base=cfg)
        self._adv_filter_cfg = cfg
        if self._hw_model is not None:
            self._hw_model.apply_filter(cfg_effective)
            for _fp, _st in self._file_tabs.items():
                if not _is_pivot_tab_key(_fp) and getattr(_st, "model", None) is not None:
                    try:
                        _st.model.apply_filter(cfg_effective)
                    except Exception:
                        logger.exception("quick search: tab filter failed")
        else:
            with self._normal_filter_busy(busy_text):
                self._proxy_model.set_advanced_filter(cfg_effective)
                for _fp, _st in self._file_tabs.items():
                    if not _is_pivot_tab_key(_fp) and getattr(_st, "proxy", None) is not None:
                        _st.proxy.set_advanced_filter(cfg_effective)
        self._update_adv_filter_badge()
        self._update_count_label()

    def _update_adv_filter_badge(self) -> None:
        """Show/hide the 'Filter Active' badge and surface inverted/exclude modes.

        The badge represents the **Advanced Filter dialog** state, not any
        active *profile* filter.  In JM mode profiles and the Advanced Filter
        share ``ArrowTableModel.has_filter()`` — using that directly would
        keep the badge (and its X clear button) visible after the user clears
        the Advanced Filter, making the X look broken when only a profile is
        actually filtering.  Read ``_adv_filter_cfg`` directly instead so the
        badge tracks the dialog cfg exclusively.

        When any *exclude* checkbox in the FilterDialog is on, the corresponding
        clause is wrapped in ``NOT (...)`` at SQL level (or inverted at Python
        level in normal mode).  If the inverted criterion matches *no* rows
        (e.g. searching ``Exclude: 1=1`` where no event contains "1=1"), the
        result is the entire dataset — which is visually indistinguishable from
        "no filter applied".

        Fix: when any exclude mode is active, the badge text and tooltip
        explicitly name the inverted layers so the user can never confuse
        "filter not applied" with "filter is inverted on a no-match term".
        """
        # Use _adv_filter_cfg (dialog state) as the source of truth — NOT
        # hw_model.has_filter(), which is also True for profile-only filters
        # in JM mode.
        active = getattr(self, "_adv_filter_cfg", None) is not None
        # In normal mode also honour the proxy's view in case some other path
        # set an advanced filter without going through _adv_filter_cfg.
        if not active and self._hw_model is None:
            try:
                active = self._active_proxy.has_advanced_filter()
            except Exception:
                pass
        # A filter that is only the quick search is already shown (and cleared)
        # by the search box itself; the badge would say the same thing twice.
        only_search = active and getattr(self, "_quick_search_owned_cfg", False)
        # An Around / chain tab keeps its fixed window: the Advanced Filter
        # does not narrow it, so the badge would wrongly say events are hidden.
        _tab = getattr(self, "_active_file_tab", None)
        in_pivot = bool(_tab) and _is_pivot_tab_key(_tab)
        self._lbl_adv_filter_badge.setVisible(active and not only_search and not in_pivot)
        self._btn_clear_adv.setVisible(active and not only_search and not in_pivot)
        self._sync_quick_search_box()

        if not active:
            # Reset to the default appearance — important when the user clears
            # an inverted filter and applies a non-inverted one in sequence.
            self._lbl_adv_filter_badge.setText("Filter active")
            self._lbl_adv_filter_badge.setToolTip("")
            return

        # Identify every active exclude/inverted mode from the stored cfg.
        # Use the last-applied cfg (works for both merged and separate modes —
        # in separate mode the per-file proxies all share the same cfg shape).
        cfg = getattr(self, "_adv_filter_cfg", None) or {}
        excludes: list[str] = []
        # Map cfg key → human-readable label.  Only listed when the
        # corresponding *filter clause is actually applied* — an unused
        # exclude checkbox combined with an empty value field carries no
        # behavioural risk and would just produce a false positive.
        _EXCLUDE_LAYERS = [
            # Simple list/string layers — gated on the value field having content
            ("event_id_exclude",  "event_id_expr",  "Event ID(s)"),
            ("text_exclude",      "text_search",    "Text"),
            ("source_exclude",    "sources",        "Source"),
            ("category_exclude",  "categories",     "Category"),
            ("user_exclude",      "users",          "User"),
            ("computer_exclude",  "computers",      "Computer"),
        ]
        for excl_key, value_key, label in _EXCLUDE_LAYERS:
            if not cfg.get(excl_key):
                continue
            val = cfg.get(value_key)
            if val:  # non-empty string or non-empty list
                excludes.append(label)

        # Date / time exclude — only surface when the date filter is actually
        # applied (filter_sql.py line 246 gates the date clause on date_from
        # or date_to being non-empty; without either, date_exclude is dead).
        if cfg.get("date_exclude") and (cfg.get("date_from") or cfg.get("date_to")):
            excludes.append("Date / Time")

        # Relative time exclude — only surface when the relative filter is
        # actually applied (filter_sql.py line 379 gates on days OR hours > 0).
        _rel_days  = cfg.get("relative_days", 0)  or 0
        _rel_hours = cfg.get("relative_hours", 0) or 0
        try:
            _rel_active = (int(_rel_days) > 0 or int(_rel_hours) > 0)
        except (TypeError, ValueError):
            _rel_active = False
        if cfg.get("relative_exclude") and _rel_active:
            excludes.append("Relative time")

        if excludes:
            self._lbl_adv_filter_badge.setText(
                f"Filter active \u00b7 exclude \u00d7{len(excludes)}"
            )
            tip_lines = ["Filter is INVERTED on the following layer(s):"]
            tip_lines.extend(f"  • {label}" for label in excludes)
            tip_lines.append("")
            tip_lines.append(
                "Exclude inverts the match: rows that DO match the criterion "
                "are HIDDEN, and rows that do NOT match are shown.  If the "
                "search term doesn't appear in any event, exclude shows ALL "
                "rows — which can look identical to 'no filter applied'."
            )
            self._lbl_adv_filter_badge.setToolTip("\n".join(tip_lines))
        else:
            self._lbl_adv_filter_badge.setText("Filter active")
            self._lbl_adv_filter_badge.setToolTip("")

    def _update_count_label(self) -> None:
        self._update_count_label_text()
        self._refresh_view_cues()

    def _refresh_view_cues(self) -> None:
        """Make the view's state visible at a glance.

        * Filtered: the count reads "shown / total" -- also emphasised, and
          Clear All Filters looks active, so a narrowed view is never
          mistaken for the whole collection.
        * Juggernaut Mode: a chip beside the count (the window title said so,
          but nothing in the window did once the status line moved on).
        """
        try:
            filtered = "/" in self._lbl_count.text()
            for w, prop in ((self._lbl_count, "filtered"), (self._btn_clear_all_filters, "active")):
                if bool(w.property(prop)) != filtered:
                    w.setProperty(prop, filtered)
                    w.style().unpolish(w)
                    w.style().polish(w)
            self._btn_clear_all_filters.setToolTip(
                ("The view is filtered. " if filtered else "") +
                "Reset everything: text search, advanced filter, quick filters, "
                "session filter, tactic filter, bookmark/IOC pivot")
            self._lbl_mode_chip.setVisible(self._hw_model is not None)
            if getattr(self, "_last_say", None):      # count arrived after the message
                self._lbl_status.setText(f"{self._last_say}  —  {self._lbl_count.text()}")
        except (AttributeError, RuntimeError):
            pass

    def _update_count_label_text(self) -> None:
        # Bug 5 fix: in Juggernaut Mode read count from hw_model
        if self._hw_model is not None:
            # Per-file tab: show that file's filtered row count, not the global total
            active_fp = getattr(self, "_active_file_tab", None)
            file_state = self._file_tabs.get(active_fp) if active_fp else None
            if file_state:
                if isinstance(file_state.model, EventTableModel):   # a chain tab
                    total = file_state.model.event_count()
                    shown = file_state.proxy.rowCount()
                    self._lbl_count.setText(f"{total:,} events" if total == shown
                                            else f"{shown:,} / {total:,} events")
                    return
                shown = file_state.model._total_rows
                try:
                    total = file_state.model.tab_event_count()
                except Exception:
                    logger.warning("per-file tab total could not be counted", exc_info=True)
                    total = None
                if total is None:
                    self._lbl_count.setText(f"{shown:,} events (file total unavailable)")
                else:
                    self._lbl_count.setText(f"{total:,} events" if shown == total
                                            else f"{shown:,} / {total:,} events")
                return
            n = self._hw_model.total_event_count()
            # Shown / total when a filter is active, as in Normal mode.  The
            # label used to give the unfiltered total under every filter, so a
            # filtered (or un-filtered) view never showed in the count.
            shown = getattr(self._hw_model, "_total_rows", n)
            self._lbl_count.setText(f"{n:,} events" if shown == n else f"{shown:,} / {n:,} events")
            # Warn when Qt silently truncates the display.  rowCount() caps at
            # MAX_QT_SAFE_ROWS (71 M); events beyond that are invisible with no
            # error.  The flag is set by _refresh_count() after each COUNT(*).
            if getattr(self._hw_model, "_display_truncated", False):
                from evtx_tool.gui.heavyweight_model import MAX_QT_SAFE_ROWS
                self._set_status(
                    "⚠ Display truncated",
                    stats=(
                        f"Showing {MAX_QT_SAFE_ROWS:,} of {n:,} events "
                        f"(Qt 71 M row limit — export full dataset via CSV/JSON)"
                    ),
                )
            return
        if not isinstance(self._active_model, EventTableModel):
            # A Juggernaut tab still in front while Clear tears JM down
            # (_hw_model is already None).  event_count() does not exist on
            # it; raising here aborted the rest of Clear.
            n = getattr(self._active_model, "_total_rows", 0) or 0
            self._lbl_count.setText(f"{n:,} events")
            return
        total    = self._active_model.event_count()
        filtered = self._active_proxy.rowCount()
        if total == filtered:
            self._lbl_count.setText(f"{total:,} events")
        else:
            self._lbl_count.setText(f"{filtered:,} / {total:,} events")

    def _on_row_selected(self) -> None:
        table = self._active_table
        proxy = self._active_proxy
        indexes = table.selectionModel().selectedRows()
        if not indexes:
            return
        proxy_row = indexes[0].row()
        ev = proxy.get_source_event(proxy_row)
        if ev:
            self._remember_focus(ev, proxy, proxy_row)
            self._render_event_detail(ev)
            self._update_bookmark_button(ev)

    def _on_table_context_menu(self, pos) -> None:
        from PySide6.QtWidgets import QMenu
        table = self._active_table
        proxy = self._active_proxy
        index = table.indexAt(pos)
        if not index.isValid():
            return
        # Read the row from the model of the table that was clicked.  In JM a
        # chain tab is a Normal proxy over event dicts; falling back to the
        # main model there used the main table's row N -- another event.
        from evtx_tool.gui.heavyweight_model import ArrowTableModel as _ATM
        _am = self._active_table.model()
        if isinstance(_am, _ATM):
            _jm_active = _am
            ev = _jm_active.get_event(index.row())
        else:
            _jm_active = None
            ev = proxy.get_source_event(index.row())
        if not ev:
            return

        # Map proxy column to event dict key + display value
        col = index.column()
        col_key_map = {
            0:  None,                  # Row # — can't filter
            1:  'event_id',
            2:  'level_name',
            3:  'timestamp_date',  # date-only quick filter (YYYY-MM-DD)
            4:  'computer',
            5:  'channel',
            6:  'user_id',
            7:  None,                  # ATT&CK — handled separately
            8:  'source_file',
            # ── Extended columns ──────────────────────────────────────────
            9:  'keywords',
            10: 'opcode',
            11: 'log',
            12: 'process_id',
            13: 'thread_id',
            14: 'processor_id',
            15: 'session_id',
            19: 'correlation_id',
            20: 'record_id',
            21: 'provider',
            22: 'event_record_id',
        }
        col_key = col_key_map.get(col)
        cell_val = index.data() or ""
        shown_val = cell_val

        # Timestamp quick filter uses date portion only (YYYY-MM-DD) so the
        # popup groups by day and the filter is easy to read / match.
        if col_key == "timestamp_date":
            cell_val = shown_val = cell_val[:10]
        elif col_key in ("channel", "source_file") and ev.get(col_key):
            # The cell SHOWS a short form ("Microsoft-Windows-" dropped, the
            # folder dropped); the filter compares the event's own value, so
            # filtering by the short form matched nothing (Gemini 3-15/5-01).
            cell_val = str(ev.get(col_key))
        if (col_key and _jm_active is not None
                and _jm_active._quick_col_info(col_key) is None):
            # Juggernaut has no column for it (Session ID, Processor ID):
            # offering the filter would light the badge and filter nothing.
            col_key = None

        menu = QMenu(self)

        # ── Quick Filter actions (ELE-style) ──────────────────────────────
        if col_key and cell_val:
            col_name = COLUMNS[col] if col < len(COLUMNS) else str(col)
            act_include = menu.addAction(_menu_icon("filter"), f"Quick Filter: {col_name} = {shown_val}")
            act_include.triggered.connect(
                lambda checked=False, k=col_key, v=cell_val: self._apply_quick_filter(k, v, True)
            )
            act_exclude = menu.addAction(_menu_icon("filter-x"), f"Quick Filter: {col_name} ≠ {shown_val}")
            act_exclude.triggered.connect(
                lambda checked=False, k=col_key, v=cell_val: self._apply_quick_filter(k, v, False)
            )
            menu.addSeparator()

        # Bug 2 fix: in JM mode check quick filters on the correct underlying model
        if _jm_active is not None:
            _has_qf = _jm_active.has_quick_filters()
            _qf_list = _jm_active.get_quick_filters() if _has_qf else []
        else:
            _has_qf = proxy.has_quick_filters()
            _qf_list = proxy.get_quick_filters() if _has_qf else []
        if _has_qf:
            n = len(_qf_list)
            act_clear = menu.addAction(_menu_icon("x"), f"Clear Quick Filters ({n} active)")
            act_clear.triggered.connect(lambda: self._clear_quick_filters())
            menu.addSeparator()

        # Bookmark toggle
        rid = ev.get("record_id")
        if rid is not None:
            bm_key = (ev.get("source_file", ""), int(rid))
            is_bm  = bm_key in self._bookmarked_keys
            act_bm = menu.addAction(_menu_icon("star-filled" if is_bm else "star"),
                                    "Remove Bookmark" if is_bm else "Bookmark Event")
            act_bm.triggered.connect(lambda checked=False, e=ev: self._bookmark_event(e))
        act_case = menu.addAction(_menu_icon("plus"), "Add to Case")
        act_case.setToolTip("Add this event to the case, with a note")
        act_case.triggered.connect(lambda checked=False, e=ev: self._add_event_to_case(e))
        act_pd = menu.addAction(_menu_icon("search"), "Open Process Dossier")
        act_pd.setToolTip("The process this event belongs to: its tree, details and everything it did")
        act_pd.triggered.connect(lambda checked=False, e=ev: self._open_process_dossier_for(e))
        menu.addSeparator()

        self._add_around_menu(menu, ev, _jm_active if _jm_active is not None else proxy)
        menu.addSeparator()

        act_copy = menu.addAction(_menu_icon("copy"), "Copy Row as Text")
        act_copy.setShortcut(QKeySequence(QKeySequence.StandardKey.Copy))   # shown as a hint
        act_copy.triggered.connect(lambda: self._copy_event_row(ev))
        menu.addSeparator()
        act_cc = menu.addAction(_menu_icon("plus"), "Add Custom Column\u2026")
        act_cc.setToolTip("A column from any field of this event (it lists them)")
        act_cc.triggered.connect(lambda: self._add_custom_column_dialog())

        menu.exec(table.viewport().mapToGlobal(pos))

    def _apply_quick_filter(self, key: str, value: str, include: bool) -> None:
        """Add a Quick Filter and update the UI."""
        # A pivot tab (chain / around) is its own scope: filter just that tab.
        # Otherwise separate mode would offer only file tabs, and JM merged
        # mode would filter the main table instead of the tab in front.
        _fp = self._active_file_tab
        if _fp and _is_pivot_tab_key(_fp) and _fp in self._file_tabs:
            _st = self._file_tabs[_fp]
            if isinstance(_st.proxy, _JMProxyShim):
                _st.model.add_quick_filter(key, value, include)
            else:
                _st.proxy.add_quick_filter(key, value, include)
            self._sync_col_filters()
            self._update_header_indicators()
            self._invalidate_col_value_cache()
            self._update_quick_filter_badge()
            self._update_count_label()
            return

        # Only the tab in front: each tab keeps its own quick filters.
        self._active_quick_target().add_quick_filter(key, value, include)
        self._sync_col_filters()
        self._invalidate_col_value_cache()
        self._update_quick_filter_badge()
        self._update_count_label()
        self._update_header_indicators()

    @staticmethod
    def _tab_filter_target(st):
        """What holds a tab's quick filters: its Arrow model (main, per-file
        and around tabs in JM) or its proxy (Normal mode, and chain tabs in
        either mode -- a JM chain tab is a Normal model over event dicts, and
        calling Arrow-only methods on it raised half-way through a loop)."""
        from evtx_tool.gui.heavyweight_model import ArrowTableModel as _ATM
        return st.model if isinstance(st.model, _ATM) else st.proxy

    def _clear_quick_filters(self) -> None:
        """Remove the quick filters of the tab in front.

        Quick filters belong to the tab they were set in, so clearing them is
        per tab too; "Clear All Filters" (_clear_all_filters) resets every tab.
        """
        self._active_quick_target().clear_quick_filters()
        # Drop the tab's column-filter bookkeeping too.  _on_col_filter_applied
        # rebuilds the tab's WHOLE quick-filter list from it, so leaving a
        # cleared column in there means the next column the analyst filters
        # silently re-applies the one they just cleared -- they end up looking
        # at a narrower slice than they believe, with no indication.  The same
        # dict drives the header's filter marker, which otherwise keeps showing
        # a filter that is no longer applied.
        self._col_filters.pop(self._filter_tab_key(), None)
        self._update_header_indicators()
        self._invalidate_col_value_cache()
        self._update_quick_filter_badge()
        self._update_count_label()

    # ── Session filter ─────────────────────────────────────────────────────

    def _close_logon_sessions_dlg(self) -> None:
        """Close an open session browser dialog and clear the cached reference.

        Closing (not just nulling the pointer) prevents a stale dialog from
        applying old session filters against a new or different dataset.
        """
        dlg = getattr(self, "_logon_sessions_dlg", None)
        if dlg is not None:
            try:
                dlg.close()
            except RuntimeError:
                pass  # underlying C++ object already destroyed
        self._logon_sessions_dlg = None

    def _clear_ra_filter_if_active(self) -> None:
        """M1: Remove the RA session bookmark filter from all proxy/model layers.

        Only acts when _ra_filter_active is True — avoids clobbering unrelated
        filters (user bookmarks, logon-session filter) that happen to use the
        same underlying set_bookmark_filter() mechanism.
        """
        if not getattr(self, "_ra_filter_active", False):
            return
        if self._hw_model is not None:
            self._hw_model.clear_record_id_filter()
            for _fm in getattr(self, "_jm_file_models", []):
                _fm.clear_record_id_filter()
            self._active_jm_session_keys = frozenset()
        else:
            self._proxy_model.clear_bookmark_filter()
            for _state in self._file_tabs.values():
                _state.proxy.clear_bookmark_filter()
        self._ra_filter_active = False
        self._update_count_label()

    def _close_ra_dlg(self, clear_filter: bool = False) -> None:
        """Close any open Remote Assistance dialog and invalidate in-flight workers.

        Bumping ``_ra_jm_req_id`` ensures that a long-running JM fetch started
        against the *previous* dataset cannot open a stale dialog after the
        dataset has been replaced (parse, clear, tab-change, or JM teardown).

        M1: pass ``clear_filter=True`` at dataset-change call sites (parse /
        clear) so any active RA session filter is removed and does not persist
        into the new dataset.  Tab-change calls keep the default (False) because
        the underlying data did not change.
        """
        dlg = getattr(self, "_ra_dlg", None)
        if dlg is not None:
            try:
                dlg.close()
            except RuntimeError:
                pass
        self._ra_dlg = None
        # Invalidate any in-flight fetch worker — the closure checks this token.
        self._ra_jm_req_id = getattr(self, "_ra_jm_req_id", 0) + 1
        if clear_filter:
            self._clear_ra_filter_if_active()

    def _on_show_logon_sessions(self) -> None:
        """Open the Logon Session Browser dialog (non-modal)."""
        if self._hw_model is not None:
            _full = getattr(self._hw_model, "_full_table", None)
            with self._busy_wait("Please Wait — Logon Sessions",
                                 "Building logon sessions…",
                                 rows=len(_full) if _full is not None else 0,
                                 min_rows=self._LOGON_BUSY_MIN_ROWS) as busy:
                self._on_show_logon_sessions_jm(busy)
            return
        # Every loaded file, as Merged view and Juggernaut read: in Separate
        # View the active tab alone missed restarts logged in another file
        # (Gemini audit 8-11).  Rows name their host and source.
        events = self._events
        if not events:
            QMessageBox.information(self, "Logon Sessions", "No events loaded.")
            return
        # Reuse the existing dialog if it is still alive — avoids rebuilding
        # sessions (O(n) scan) every time the user reopens the browser.
        # The cache is invalidated whenever new events are loaded or cleared.
        existing = getattr(self, "_logon_sessions_dlg", None)
        if existing is not None:
            try:
                existing.show()
                existing.raise_()
                existing.activateWindow()
                return
            except RuntimeError:
                pass  # underlying C++ object was destroyed
        with self._busy_wait("Please Wait — Logon Sessions",
                             "Building logon sessions…",
                             rows=len(events), min_rows=self._LOGON_BUSY_MIN_ROWS):
            dlg = _LogonSessionDialog(
                events=events,
                on_filter_fn=self._set_session_filter,
                parent=self,
            )
        self._logon_sessions_dlg = dlg
        dlg.show()
        dlg.raise_()
        dlg.activateWindow()

    def _jm_confirm_load(self, worker_cls, tool: str, parquet_dir: str, reopen) -> bool:
        """True when *tool* may load now.  Otherwise count its events in the
        background first; above JM_LOAD_CONFIRM_ROWS ask before loading them
        (they all go into memory: there is no limit), and call *reopen()* to
        load once the count is small or the user said yes."""
        if getattr(self, "_jm_load_ok", None) == tool:
            self._jm_load_ok = None
            return True
        if not hasattr(self, "_jm_count_req"):
            self._jm_count_req = {}
        req = object()
        self._jm_count_req[tool] = req

        def _go(n: int) -> None:
            if self._jm_count_req.get(tool) is not req:
                return                       # superseded by a newer request
            if n > JM_LOAD_CONFIRM_ROWS:
                ans = QMessageBox.question(self, tool, _jm_load_question(tool, n),
                                           QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                           QMessageBox.StandardButton.No)
                if ans != QMessageBox.StandardButton.Yes:
                    self._set_status(f"{tool}: not loaded ({n:,} events).")
                    return
            self._jm_load_ok = tool
            reopen()

        cw = worker_cls(parquet_dir, parent=self, count_only=True)
        cw.counted.connect(_go)
        cw.finished.connect(lambda events, _t: _go(len(events)))   # empty dataset
        # A failed count must not hide the tool: load, and let the load report.
        cw.fetch_error.connect(lambda *_a: _go(0))
        self._set_status(f"{tool}: counting events…")
        if not hasattr(self, "_jm_count_workers"):
            self._jm_count_workers = []
        self._jm_count_workers = self._reap_finished_workers(self._jm_count_workers)
        self._jm_count_workers.append(cw)
        cw.start()
        return False

    def _on_show_wifi_history(self) -> None:
        """Open the WiFi History Browser dialog (non-modal).

        High-1 fix: the dialog is NEVER reused across calls — always close any
        existing instance and build a fresh one so stale sessions are impossible
        after a re-parse, file clear, or tab-context change.
        """
        # Always invalidate the previous dialog (don't serve stale sessions).
        existing = getattr(self, "_wifi_history_dlg", None)
        if existing is not None:
            try:
                existing.close()
            except RuntimeError:
                pass
            self._wifi_history_dlg = None

        if self._hw_model is not None:
            # JM mode: run DuckDB parquet_scan on a background thread so the
            # UI never freezes on large shard sets (Medium-4 fix).
            parquet_dir = getattr(self, "_hw_db_path", None)
            if not parquet_dir:
                QMessageBox.information(self, "WiFi History",
                                        "No Juggernaut dataset loaded.")
                return
            if not self._jm_confirm_load(_WifiJMFetchWorker, "WiFi History", parquet_dir,
                                         self._on_show_wifi_history):
                return
            self._set_status("Fetching WiFi events…")
            # Medium fix: monotonic request token.  If the user triggers multiple
            # quick fetches, results from older workers are silently dropped so
            # they cannot open a stale dialog after a newer request has finished.
            self._wifi_jm_req_id = getattr(self, "_wifi_jm_req_id", 0) + 1
            _req = self._wifi_jm_req_id

            worker = _WifiJMFetchWorker(parquet_dir, parent=self)

            def _on_ready(events, truncated, _r=_req):
                if getattr(self, "_wifi_jm_req_id", None) != _r:
                    return   # stale — a newer request already owns the slot
                self._on_wifi_jm_events_ready(events, truncated)

            def _on_err(kind, msg, _r=_req):
                if getattr(self, "_wifi_jm_req_id", None) != _r:
                    return
                self._on_wifi_jm_fetch_error(kind, msg)

            worker.finished.connect(_on_ready)
            worker.fetch_error.connect(_on_err)
            worker.start()
            # Keep a reference so the worker is not GC'd before it finishes,
            # and free it once it is: parent=self means C++ owns it, so
            # dropping the list entry alone leaves the QThread — and the event
            # list it fetched — alive for the whole session, one per opening of
            # the WiFi browser.  Same defect and same fix as the column
            # workers; see _track_col_worker.
            if not hasattr(self, "_wifi_jm_workers"):
                self._wifi_jm_workers = []
            self._wifi_jm_workers = self._reap_finished_workers(self._wifi_jm_workers)
            self._wifi_jm_workers.append(worker)
            return

        # Normal mode — events are already in memory, no cap applied.
        # Every loaded file, as Merged view and Juggernaut read: in Separate
        # View the active tab alone missed restarts logged in another file
        # (Gemini audit 8-11).  Rows name their host and source.
        events = self._events
        if not events:
            QMessageBox.information(self, "WiFi History", "No events loaded.")
            return
        self._open_wifi_history_dialog(events, truncated=False)

    def _on_wifi_jm_events_ready(self, events: list, truncated: bool) -> None:
        """Called (via closure) when _WifiJMFetchWorker finishes for the current request."""
        self._set_status("")
        if not events:
            self._warn_blocking("WiFi History",
                                "No WLAN-AutoConfig events found in the dataset.",
                                icon=QMessageBox.Icon.Information)
            return
        self._open_wifi_history_dialog(events, truncated=truncated)

    def _on_wifi_jm_fetch_error(self, kind: str, msg: str) -> None:
        """Called (via closure) when _WifiJMFetchWorker encounters a classified error.

        *kind* is a machine-readable tag emitted by the worker:
          ``manifest_missing``    — parquet_manifest.json not found
          ``manifest_read_error`` — I/O error reading the manifest
          ``manifest_parse_error``— manifest is not valid JSON
          ``duckdb_query_error``  — DuckDB parquet_scan / execute failure
        """
        self._set_status("")
        _TITLES = {
            "manifest_missing":     "Parquet Manifest Not Found",
            "manifest_read_error":  "Cannot Read Parquet Manifest",
            "manifest_parse_error": "Parquet Manifest Corrupt",
            "duckdb_query_error":   "WiFi History Query Failed",
        }
        title = _TITLES.get(kind, "WiFi History Error")
        self._warn_blocking(title, msg)

    # ── System Activity ───────────────────────────────────────────────────────

    def _on_show_system_activity(self) -> None:
        """Open the System Activity tool (a fresh dialog every time, like WiFi History)."""
        from evtx_tool.gui.system_activity_dialog import SystemActivityJMFetchWorker
        old = getattr(self, "_system_activity_dlg", None)
        if old is not None:
            try:
                old.close()
            except RuntimeError:
                pass
            self._system_activity_dlg = None
        if self._hw_model is not None:
            parquet_dir = getattr(self, "_hw_db_path", None)
            if not parquet_dir:
                QMessageBox.information(self, "System Activity", "No Juggernaut dataset loaded.")
                return
            if not self._jm_confirm_load(SystemActivityJMFetchWorker, "System Activity", parquet_dir,
                                         self._on_show_system_activity):
                return
            self._set_status("System Activity: loading power, screen and lock events…")
            self._sysact_req = getattr(self, "_sysact_req", 0) + 1
            req = self._sysact_req
            worker = SystemActivityJMFetchWorker(parquet_dir, parent=self)

            def _ready(events, _trunc, _r=req):
                if getattr(self, "_sysact_req", None) == _r:
                    self._set_status("")
                    self._open_system_activity(events)

            def _err(kind, msg, _r=req):
                if getattr(self, "_sysact_req", None) == _r:
                    self._set_status("")
                    self._warn_blocking("System Activity", msg)

            worker.finished.connect(_ready)
            worker.fetch_error.connect(_err)
            self._sysact_workers = self._reap_finished_workers(getattr(self, "_sysact_workers", []))
            self._sysact_workers.append(worker)
            worker.start()
            return
        # Every loaded file, as Merged view and Juggernaut read: in Separate
        # View the active tab alone missed restarts logged in another file
        # (Gemini audit 8-11).  Rows name their host and source.
        events = self._events
        if not events:
            QMessageBox.information(self, "System Activity", "No events loaded.")
            return
        from evtx_tool.analysis.system_activity import relevant
        self._open_system_activity([e for e in events if relevant(e)])

    # ── 2.0 views: shared plumbing ─────────────────────────────────────────

    def show_events_in_grid(self, events: list, label: str = "") -> None:
        """Filter the main table to exactly *events* (by source file and record)."""
        keys = frozenset((e.get("source_file", ""), int(e["record_id"])) for e in events
                         if e.get("record_id") is not None)
        if not keys:
            return
        self._show_main_table()
        if self._hw_model is not None:
            self._hw_model.apply_bookmark_filter(keys)
        else:
            self._proxy_model.set_bookmark_filter(keys)
        self._update_count_label()
        self._set_status(f"{label or 'Showing'}: {len(keys):,} event(s) in the grid")

    def _v2_register(self, win) -> None:
        # The banner's Details: per host and the lost inputs (FH-06).
        try:
            from evtx_tool.analysis.coverage_text import details_lines
            cache = getattr(self, "_coverage_cache", None)
            cov = cache[1] if cache is not None and cache[0] == getattr(self, "_dataset_gen", 0) else None
            feat = {"ProcessDossierWindow": "process", "NetProvenanceWindow": "network",
                    "PersistenceWindow": "persistence"}.get(type(win).__name__)
            if cov is not None and feat and getattr(win, "banner", None) is not None:
                win.banner.set_details(details_lines(cov, feat))
        except Exception:                                          # noqa: BLE001
            logger.exception("coverage details for a 2.0 view failed")
        self._v2_windows = [w for w in getattr(self, "_v2_windows", []) if _qt_alive(w)] + [win]

    def _v2_fetch(self, worker_cls, tool: str, reopen, ready) -> None:
        """Juggernaut: ask first when large, fetch with *worker_cls*, call ready(events)."""
        parquet_dir = getattr(self, "_hw_db_path", None)
        if not parquet_dir:
            QMessageBox.information(self, tool, "No Juggernaut dataset loaded.")
            return
        if not self._jm_confirm_load(worker_cls, tool, parquet_dir, reopen):
            return
        self._set_status(f"{tool}: loading events…")
        attr = f"_v2_req_{tool}"
        setattr(self, attr, getattr(self, attr, 0) + 1)
        req, gen = getattr(self, attr), getattr(self, "_dataset_gen", 0)
        worker = worker_cls(parquet_dir, parent=self)

        def _ok(events, _t):
            if getattr(self, attr, None) == req and getattr(self, "_dataset_gen", 0) == gen:
                self._set_status("")
                ready(events)

        def _err(kind, msg):
            if getattr(self, attr, None) == req:
                self._set_status("")
                self._warn_blocking(tool, msg)
        worker.finished.connect(_ok)
        worker.fetch_error.connect(_err)
        self._v2_workers = self._reap_finished_workers(getattr(self, "_v2_workers", []))
        self._v2_workers.append(worker)
        worker.start()

    def _logon_events_for(self, events: list) -> list:
        """The 4624 / 4634 / 4647 events of the LogonIds named by *events* (SubjectLogonId),
        for the network-logon hint; Juggernaut reads them with one query."""
        lids = {str((e.get("event_data") or {}).get("SubjectLogonId") or "").strip().lower() for e in events}
        lids.discard("")
        lids -= {"0x0", "0x3e7", "0x3e4", "0x3e5"}
        if not lids:
            return []
        if self._hw_model is None:
            return [e for e in (self._events or []) if e.get("event_id") in (4624, 4634, 4647)
                    and str((e.get("event_data") or {}).get("TargetLogonId") or "").strip().lower() in lids]
        from evtx_tool.analysis.process_index import _JM_COLS, _jm_query, _row_event
        ph = ", ".join("?" for _ in lids)
        try:
            rows = _jm_query(self._hw_db_path, (
                f"SELECT {_JM_COLS} FROM {{src}} WHERE event_id IN (4624, 4634, 4647) AND lower(provider) = "
                f"'microsoft-windows-security-auditing' AND lower(json_extract_string(event_data_json, "
                f"'$.TargetLogonId')) IN ({ph})"), sorted(lids))
        except Exception:                                          # noqa: BLE001
            logger.exception("logon lookup for persistence failed")
            return []
        out = []
        for r in rows:
            e = _row_event(r)
            ts = str(e.get("timestamp") or "")
            e["timestamp"] = ts.replace(" ", "T", 1) + "Z" if ts and "T" not in ts else ts
            out.append(e)
        return out

    def _with_process_index(self, callback, reopen) -> None:
        """Call *callback(index)* with the dataset's process index (built once per
        dataset generation, in the background; Juggernaut asks first when large)."""
        cache = getattr(self, "_process_index_cache", None)
        gen = getattr(self, "_dataset_gen", 0)
        if cache is not None and cache[0] == gen:
            callback(cache[1])
            return

        def _done(idx, *_a):
            if idx is None or getattr(self, "_dataset_gen", 0) != gen:
                return
            self._process_index_cache = (gen, idx)
            self._set_status("")
            callback(idx)

        if self._hw_model is not None:
            from .process_index_worker import ProcessIndexWorker
            parquet_dir = getattr(self, "_hw_db_path", None)
            if not parquet_dir:
                QMessageBox.information(self, "Process Dossier", "No Juggernaut dataset loaded.")
                return
            # Resume at this step, not at the caller: a caller that itself asked
            # first (Network Provenance's event fetch) would otherwise ask again
            # and the two confirmations would keep re-starting each other.
            if not self._jm_confirm_load(ProcessIndexWorker, "Process index", parquet_dir,
                                         lambda: self._with_process_index(callback, reopen)):
                return
            w = ProcessIndexWorker(parquet_dir, parent=self)
            w.finished.connect(_done)
            w.fetch_error.connect(lambda k, m: self._warn_blocking("Process Dossier", m))
        else:
            events = list(self._events or [])

            class _B(QThread):
                finished_idx = Signal(object)

                def run(self_b):
                    from evtx_tool.analysis.process_index import build
                    try:
                        self_b.finished_idx.emit(build(events))
                    except Exception:                              # noqa: BLE001
                        logger.exception("process index build failed")
                        self_b.finished_idx.emit(None)
            w = _B(self)
            w.finished_idx.connect(_done)
        self._set_status("Process Dossier: building the process index…")
        self._v2_workers = self._reap_finished_workers(getattr(self, "_v2_workers", []))
        self._v2_workers.append(w)
        w.start()

    def _dossier_window(self, index, cov):
        from .process_dossier import ProcessDossierWindow
        win = getattr(self, "_dossier_win", None)
        if win is not None and _qt_alive(win) and win.index is index and not win.out_of_date:
            return win
        if win is not None and _qt_alive(win):
            win.close()
        win = ProcessDossierWindow(index, cov, parent=self, fmt_ts=apply_tz)
        win.show_events = lambda evs, label="": self.show_events_in_grid(evs, label or "Process Dossier")
        win.around = lambda ev: self._open_around_tab(ev, timedelta(minutes=5), timedelta(minutes=5), "host")
        win.add_to_case = lambda ref, snap: self.add_to_case(ref, snap)
        win.ps_events = self._ps_events_for_node
        win.session_for = self._session_for_node
        self._dossier_win = win
        self._v2_register(win)
        return win

    def _jm_rows_as_events(self, where: str, params=()) -> list:
        from evtx_tool.analysis.process_index import _JM_COLS, _jm_query, _row_event
        out = []
        for r in _jm_query(self._hw_db_path, f"SELECT {_JM_COLS} FROM {{src}} WHERE {where}", list(params)):
            e = _row_event(r)
            ts = str(e.get("timestamp") or "")
            e["timestamp"] = ts.replace(" ", "T", 1) + "Z" if ts and "T" not in ts else ts
            out.append(e)
        return out

    def _ps_events_for_node(self, node) -> list:
        """PowerShell events written by *node*'s PID on its host (ps_adapter checks the lifetime)."""
        from evtx_tool.analysis.ps_adapter import is_ps
        from evtx_tool.analysis.process_index import host_of
        if node.pid is None:
            return []
        if self._hw_model is None:
            return [e for e in (self._events or []) if is_ps(e) and e.get("process_id") == node.pid
                    and host_of(e) == node.host]
        try:
            evs = self._jm_rows_as_events(
                "process_id = ? AND ((lower(provider) = 'microsoft-windows-powershell' AND event_id IN (4103, 4104)) "
                "OR (lower(provider) = 'powershell' AND event_id IN (400, 403, 600, 800)))", [int(node.pid)])
        except Exception:                                          # noqa: BLE001
            logger.exception("PowerShell lookup for the dossier failed")
            return []
        return [e for e in evs if host_of(e) == node.host]

    def _session_for_node(self, node):
        """The logon session of *node*'s Logon ID covering its start, or None."""
        from evtx_tool.analysis.logon_sessions import build_sessions, session_for
        lid = str(node.logon_id or "").strip().lower()
        if not lid or not node.start:
            return None
        if self._hw_model is None:
            evs = [e for e in (self._events or []) if e.get("event_id") in (4624, 4634, 4647)
                   and str((e.get("event_data") or {}).get("TargetLogonId") or "").strip().lower() == lid]
        else:
            try:
                evs = self._jm_rows_as_events(
                    "event_id IN (4624, 4634, 4647) AND lower(provider) = 'microsoft-windows-security-auditing' "
                    "AND lower(json_extract_string(event_data_json, '$.TargetLogonId')) = ?", [lid])
            except Exception:                                      # noqa: BLE001
                logger.exception("logon session lookup for the dossier failed")
                return None
        return session_for(build_sessions(evs), node.host, lid, node.start)

    def _open_process_dossier_for(self, ev: dict = None, search: str | None = None, logon=None) -> None:
        """Open the Process Dossier at the process an event belongs to (or a search)."""
        reopen = lambda: self._open_process_dossier_for(ev, search, logon)  # noqa: E731

        def _with_cov(cov):
            def _with_idx(idx):
                win = self._dossier_window(idx, cov)
                win.show()
                win.raise_()
                if ev is not None:
                    node = idx.node_for_event(ev)
                    if node is not None:
                        win.open_ref(node.ref)
                    else:
                        self._set_status("Process Dossier: no process in the loaded logs matches this event")
                if search:
                    win.open_search(search)
                if logon:
                    win.open_logon(*logon)
            self._with_process_index(_with_idx, reopen)
        self.current_coverage(_with_cov)

    def _on_show_process_dossier(self) -> None:
        if not self._events and self._hw_model is None:
            QMessageBox.information(self, "Process Dossier", "No events loaded.")
            return
        self._open_process_dossier_for()

    def _on_show_net_provenance(self) -> None:
        from evtx_tool.gui.jm_event_fetch import NetProvenanceJMFetchWorker
        from evtx_tool.analysis.net_provenance import relevant
        if not self._events and self._hw_model is None:
            QMessageBox.information(self, "Network Provenance", "No events loaded.")
            return

        def _with_events(events):
            def _with_cov(cov):
                def _with_idx(idx):
                    self._open_net_provenance(idx, events, cov)
                self._with_process_index(_with_idx, self._on_show_net_provenance)
            self.current_coverage(_with_cov)
        if self._hw_model is not None:
            self._v2_fetch(NetProvenanceJMFetchWorker, "Network Provenance", self._on_show_net_provenance,
                           _with_events)
        else:
            _with_events([e for e in self._events if relevant(e)])

    def _v2_build(self, label: str, fn, done) -> None:
        """Run a 2.0 view's build *fn()* off the GUI thread, then *done(result)*
        on it (FH-07: a large build froze the window, Stop and Esc included).
        A result for a dataset that has since changed is dropped."""
        gen = getattr(self, "_dataset_gen", 0)

        class _B(QThread):
            ok = Signal(object)
            bad = Signal(str)

            def run(self_b):
                try:
                    self_b.ok.emit(fn())
                except Exception as exc:                           # noqa: BLE001
                    logger.exception("%s failed", label)
                    self_b.bad.emit(f"{type(exc).__name__}: {exc}")

        def _current():
            return gen == getattr(self, "_dataset_gen", 0) and not getattr(self, "_close_stop_requested", False)

        w = _B(self)
        w.ok.connect(lambda r: (self._set_status(""), done(r)) if _current() else None)
        w.bad.connect(lambda m: self._warn_blocking(label, f"The analysis failed:\n{m}") if _current() else None)
        self._v2_builders = self._reap_finished_workers(getattr(self, "_v2_builders", []))
        self._v2_builders.append(w)
        self._set_status(f"{label}: working out the view in the background…")
        w.start()

    def _open_net_provenance(self, idx, events, cov) -> None:
        from evtx_tool.analysis.net_provenance import build, DEFAULT_WINDOW_S
        self._v2_build("Network Provenance", lambda: build(idx, events, DEFAULT_WINDOW_S, coverage=cov),
                       lambda res: self._show_net_provenance(res, idx, events, cov))

    def _show_net_provenance(self, res, idx, events, cov) -> None:
        from evtx_tool.analysis.net_provenance import build
        from evtx_tool.gui.net_provenance_window import NetProvenanceWindow
        old = getattr(self, "_net_win", None)
        if old is not None and _qt_alive(old):
            old.close()
        win = NetProvenanceWindow(res, cov, parent=self, fmt_ts=apply_tz,
                                  rebuild=lambda s: build(idx, events, s, coverage=cov))
        win.open_dossier = lambda ref: (self._dossier_window(idx, cov).show(),
                                        self._dossier_window(idx, cov).open_ref(ref))
        win.around = lambda ev: self._open_around_tab(ev, timedelta(minutes=5), timedelta(minutes=5), "host")
        win.threat_intel = self._threat_intel_for
        win.add_to_case = lambda ref, snap: self.add_to_case(ref, snap)
        self._net_win = win
        self._v2_register(win)
        win.show()
        win.raise_()

    def _threat_intel_for(self, value: str, kind: str) -> None:
        """Open Threat Intel on one value (a domain or an address from a 2.0 view)."""
        try:
            from evtx_tool.gui.threat_intel_dialog import ThreatIntelDialog
            holder = QWidget(self)
            holder.setVisible(False)
            holder._iocs = {kind: [{"value": value, "count": 1, "users": [], "computers": []}]}
            dlg = ThreatIntelDialog(parent=holder)
            dlg.exec()
            holder.deleteLater()
        except Exception as exc:                                   # noqa: BLE001
            logger.exception("Failed to open Threat Intel")
            QMessageBox.critical(self, "Threat Intel Error", str(exc))

    def _on_show_persistence(self) -> None:
        from evtx_tool.gui.jm_event_fetch import PersistenceJMFetchWorker
        from evtx_tool.analysis.persistence import relevant
        if self._hw_model is not None:
            self._v2_fetch(PersistenceJMFetchWorker, "Persistence", self._on_show_persistence,
                           self._open_persistence)
            return
        if not self._events:
            QMessageBox.information(self, "Persistence", "No events loaded.")
            return
        self._open_persistence([e for e in self._events if relevant(e)])

    def _open_persistence(self, events: list) -> None:
        from evtx_tool.analysis.persistence import build
        from evtx_tool.analysis.logon_sessions import build_sessions
        from evtx_tool.gui.persistence_window import PersistenceWindow

        def _go(cov):
            logons = self._logon_events_for(events)
            self._v2_build("Persistence", lambda: build(events, sessions=build_sessions(logons), coverage=cov),
                           lambda res: _show(res, cov))

        def _show(res, cov):
            old = getattr(self, "_persistence_win", None)
            if old is not None and _qt_alive(old):
                old.close()
            win = PersistenceWindow(res, self._coverage_lines(cov)[0], parent=self, fmt_ts=apply_tz)
            win.show_events = lambda evs: self.show_events_in_grid(evs, "Persistence evidence")
            win.around = lambda ev: self._open_around_tab(ev, timedelta(minutes=5), timedelta(minutes=5), "host")
            win.add_to_case = lambda ref, snap: self.add_to_case(ref, snap)
            self._persistence_win = win
            self._v2_register(win)
            win.show()
            win.raise_()
        self.current_coverage(_go)

    def _open_system_activity(self, events: list) -> None:
        from evtx_tool.analysis.system_activity import build
        from evtx_tool.gui.system_activity_dialog import SystemActivityDialog
        try:
            res = build(events)
        except Exception as exc:                                   # noqa: BLE001
            logger.exception("System Activity analysis failed")
            self._warn_blocking("System Activity", f"The analysis failed:\n{exc}")
            return
        if not res["rows"] and not res["points"]:
            self._warn_blocking("System Activity", "No power, screen or lock events found in the loaded logs.",
                                icon=QMessageBox.Icon.Information)
            return

        def _around(ev, td, at=None):
            # Centre on the time the tool shows (at), keeping the evidence
            # record as the anchor row (Codex SA-1).
            anchor = dict(ev)
            if at is not None:
                anchor["timestamp"] = at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            self._open_around_tab(anchor, td, td, "host")

        dlg = SystemActivityDialog(res, parent=self, around=_around, digits=get_ts_precision(), events=events)
        self._system_activity_dlg = dlg
        dlg.show()
        dlg.raise_()
        dlg.activateWindow()

    def _open_wifi_history_dialog(self, events: list, truncated: bool = False) -> None:
        """Create and show a fresh _WifiHistoryDialog from *events*.

        *truncated* is forwarded into the dialog so the summary bar and CSV
        export can carry provenance even after the one-shot warning is dismissed.
        """
        dlg = _WifiHistoryDialog(events=events, truncated=truncated, parent=self)
        self._wifi_history_dlg = dlg
        dlg.show()
        dlg.raise_()
        dlg.activateWindow()

    # ── Remote Assistance session browser ─────────────────────────────────────

    def _on_show_remote_assist(self) -> None:
        """Open the Remote Assistance Session Browser dialog (non-modal).

        Always discards any previous dialog instance so the session list is
        rebuilt fresh — prevents serving stale data after a re-parse or file
        change.  Mirrors the pattern used by _on_show_wifi_history.
        """
        existing = getattr(self, "_ra_dlg", None)
        if existing is not None:
            try:
                existing.close()
            except RuntimeError:
                pass
            self._ra_dlg = None

        if self._hw_model is not None:
            # Juggernaut mode: query Parquet shards on a background thread.
            parquet_dir = getattr(self, "_hw_db_path", None)
            if not parquet_dir:
                QMessageBox.information(
                    self, "Remote Assistance", "No Juggernaut dataset loaded."
                )
                return
            if not self._jm_confirm_load(_RemoteAssistJMFetchWorker, "Remote Assistance", parquet_dir,
                                         self._on_show_remote_assist):
                return
            self._set_status("Fetching Remote Assistance events…")
            # Monotonic request token — stale results from aborted requests are
            # silently dropped so they cannot open a dialog after a newer fetch.
            self._ra_jm_req_id = getattr(self, "_ra_jm_req_id", 0) + 1
            _req = self._ra_jm_req_id

            worker = _RemoteAssistJMFetchWorker(parquet_dir, parent=self)

            def _on_ready(events, truncated, _r=_req):
                if getattr(self, "_ra_jm_req_id", None) != _r:
                    return   # stale — newer request already owns the slot
                self._on_remote_assist_jm_ready(events, truncated)

            def _on_err(kind, msg, _r=_req):
                if getattr(self, "_ra_jm_req_id", None) != _r:
                    return
                self._on_remote_assist_jm_error(kind, msg)

            worker.finished.connect(_on_ready)
            worker.fetch_error.connect(_on_err)
            worker.start()
            # Keep a strong reference so the worker is not GC'd before it
            # finishes — and free it once it has.  parent=self means C++ owns
            # it, so pruning the list does NOT delete it: measured, 10 of these
            # survive 10 dialog openings, each still holding the event list it
            # fetched.  Same defect and same fix as _track_col_worker.
            if not hasattr(self, "_ra_jm_workers"):
                self._ra_jm_workers = []
            self._ra_jm_workers = self._reap_finished_workers(self._ra_jm_workers)
            self._ra_jm_workers.append(worker)
            return

        # Normal mode — events are already in memory.
        # Every loaded file, as Merged view and Juggernaut read: in Separate
        # View the active tab alone missed restarts logged in another file
        # (Gemini audit 8-11).  Rows name their host and source.
        events = self._events
        if not events:
            QMessageBox.information(self, "Remote Assistance", "No events loaded.")
            return
        self._open_remote_assist_dialog(events, truncated=False)

    def _on_remote_assist_jm_ready(self, events: list, truncated: bool) -> None:
        """Called (via closure) when _RemoteAssistJMFetchWorker succeeds."""
        self._set_status("")
        if not events:
            self._warn_blocking(
                "Remote Assistance",
                "No Remote Assistance / RDP / Quick Assist events found in the dataset.\n\n"
                "Channels checked:\n"
                "  • Microsoft-Windows-RemoteAssistance/Operational\n"
                "  • Microsoft-Windows-RemoteHelp/Operational\n"
                "  • Microsoft-Windows-TerminalServices-LocalSessionManager/Operational\n"
                "  • Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational\n"
                "  • Security (EIDs 4624/4634/4688/4778/4779)",
                icon=QMessageBox.Icon.Information,
            )
            return
        self._open_remote_assist_dialog(events, truncated=truncated)

    def _on_remote_assist_jm_error(self, kind: str, msg: str) -> None:
        """Show a targeted error dialog based on the classified error kind."""
        self._set_status("")
        _TITLES = {
            "manifest_missing":     "Parquet Manifest Not Found",
            "manifest_read_error":  "Cannot Read Parquet Manifest",
            "manifest_parse_error": "Parquet Manifest Corrupt",
            "duckdb_query_error":   "Remote Assistance Query Failed",
        }
        title = _TITLES.get(kind, "Remote Assistance Error")
        self._warn_blocking(title, msg)

    def _open_remote_assist_dialog(
        self, events: list, truncated: bool = False
    ) -> None:
        """Instantiate and show a fresh _RemoteAssistanceDialog from *events*."""
        dlg = _RemoteAssistanceDialog(
            events=events,
            on_filter_fn=self._set_ra_session_filter,
            truncated=truncated,
            parent=self,
        )
        self._ra_dlg = dlg
        dlg.show()
        dlg.raise_()
        dlg.activateWindow()

    def _set_ra_session_filter(
        self, related_keys: frozenset, session_info: dict
    ) -> None:
        """Apply a bookmark filter for the chosen Remote Assistance session.

        Works identically to _filter_to_bookmarks but targets the RA session's
        composite (source_file, record_id) key set rather than user bookmarks.

        Normal mode:  proxy.set_bookmark_filter(related_keys)
        JM mode:      hw_model.apply_bookmark_filter(related_keys) + all file models

        M1: sets _ra_filter_active = True so _close_ra_dlg(clear_filter=True)
        can clean up the filter on dataset change without touching unrelated filters.
        """
        if not related_keys:
            self._set_status("No events associated with this Remote Assistance session.")
            return
        if self._hw_model is not None:
            self._hw_model.apply_bookmark_filter(related_keys)
            for _fm in self._global_filter_models():
                _fm.apply_bookmark_filter(related_keys)
            # Remember active keys so tabs opened later inherit this filter.
            self._active_jm_session_keys = related_keys
        else:
            # Apply to the merged main proxy AND every file-tab proxy.
            # Use _proxy_model (not _active_proxy) as the merged-proxy target:
            # when a file tab is active, _active_proxy IS a file-tab proxy, so
            # calling it here AND in the loop below would double-invalidate that proxy.
            self._proxy_model.set_bookmark_filter(related_keys)
            for _state in self._global_filter_tabs():
                _state.proxy.set_bookmark_filter(related_keys)
        self._ra_filter_active = True   # M1: track that RA applied a filter
        self._update_count_label()
        n   = len(related_keys)
        typ = session_info.get("type", "RA")
        ts  = session_info.get("start_ts", "")
        self._set_status(
            f"Filtered to {n} event{'s' if n != 1 else ''} "
            f"for {typ} session"
            + (f" starting {ts}" if ts else "")
        )

    # ── Computer Normalisation browser ─────────────────────────────────────────

    def _host_identity(self):
        """The loaded dataset's HostIdentity, built on first use and cached.

        Which Computer names are one machine (renames, domain suffix,
        confirmed suggestions).  Computer Normalisation and the "Around this
        event" pivot both read it, so the same machine means the same names
        everywhere.  Raises if a Juggernaut dataset cannot be read.
        """
        cached = getattr(self, "_host_identity_cache", None)
        if cached is not None:
            return cached
        from evtx_tool.core.host_identity import HostIdentity, inputs_from_events
        if self._hw_model is not None:
            from evtx_tool.core.heavyweight.host_inputs import inputs_from_jm
            table = getattr(self._hw_model, "_full_table", None)
            with self._busy_wait("Please Wait — Host Names", "Working out host names…",
                                 rows=len(table) if table is not None else 0,
                                 min_rows=self._LOGON_BUSY_MIN_ROWS):
                inputs = inputs_from_jm(table, self._hw_db_path)
        else:
            events = self._events or []
            with self._busy_wait("Please Wait — Host Names", "Working out host names…",
                                 rows=len(events), min_rows=self._LOGON_BUSY_MIN_ROWS):
                inputs = inputs_from_events(events)
        self._host_identity_cache = HostIdentity.build(*inputs)
        return self._host_identity_cache

    def _reset_host_identity(self) -> None:
        """Forget the cached HostIdentity (a new dataset, or none)."""
        self._host_identity_cache = None

    # ── 2.0 data coverage ─────────────────────────────────────────────────────

    def _coverage_inventory(self):
        """The input files and their parse outcomes, for data coverage."""
        from evtx_tool.analysis.coverage import inventory_from_jm_stats, inventory_from_outcomes
        if self._hw_model is not None:
            return inventory_from_jm_stats(getattr(getattr(self, "_hw_worker", None), "parse_stats", {}) or {})
        return inventory_from_outcomes(getattr(getattr(self, "_worker", None), "parse_file_outcomes", []) or [])

    def current_coverage(self, callback) -> None:
        """Call *callback(Coverage)* with the loaded dataset's coverage.

        Computed once per dataset generation in a background worker (Normal: the
        event dicts; Juggernaut: one aggregate query) and cached; a result that
        arrives after the dataset changed is dropped, never delivered.
        """
        from .coverage_worker import CoverageWorker
        gen = getattr(self, "_dataset_gen", 0)
        cache = getattr(self, "_coverage_cache", None)
        if cache is not None and cache[0] == gen:
            callback(cache[1])
            return
        waiting = getattr(self, "_coverage_waiting", None)
        if waiting is None or waiting[0] != gen:
            waiting = self._coverage_waiting = (gen, [])
            jm_dir = getattr(self, "_hw_db_path", None) if self._hw_model is not None else None
            w = CoverageWorker(gen, events=None if jm_dir else list(self._events or []), parquet_dir=jm_dir,
                               inventory=self._coverage_inventory(),
                               hosts=getattr(self, "_host_identity_cache", None), parent=self)
            w.done.connect(self._on_coverage_done)
            w.failed.connect(lambda msg: self._set_status(f"Data coverage could not be worked out: {msg}"))
            self._coverage_workers = self._reap_finished_workers(getattr(self, "_coverage_workers", []))
            self._coverage_workers.append(w)
            w.start()
        waiting[1].append(callback)

    # ── 2.0 Case Dossier ──────────────────────────────────────────────────────

    def _build_case_dock(self) -> None:
        from .case_dock import CaseDock
        self._case_dock = CaseDock(self)
        self.addDockWidget(Qt.DockWidgetArea.RightDockWidgetArea, self._case_dock)
        self._case_dock.hide()
        self._case_dock.changed.connect(self._refresh_bookmarks_tab)
        self._case_dock.opened.connect(self._case_reattach)
        self._case_dock.save_failed.connect(lambda msg: self._set_status(f"Case not saved: {msg}"))
        self._case_dock.btn_export.clicked.connect(self._on_export_case_pack)
        self._bookmark_refs: dict = {}

    def _show_case_dock(self) -> None:
        self._case_dock.show()
        self._case_dock.raise_()

    def add_to_case(self, ref, snapshot, text: str = "", tags=None, show: bool = True):
        """Add (or find) the note for *ref*; every view's "Add to case" ends here.
        A bookmark passes show=False: Ctrl+B must not open a panel every time."""
        if show:
            self._show_case_dock()
        before = len(self._case_dock.case.notes)
        note = self._case_dock.add(ref, snapshot, text, tags)
        if len(self._case_dock.case.notes) != before:
            self._case_reattach_soon()          # the new note's state (FH-12)
        return note

    def _case_reattach_soon(self) -> None:
        """One re-attach shortly after a burst of new notes (bookmarking)."""
        t = getattr(self, "_case_reattach_timer", None)
        if t is None:
            t = self._case_reattach_timer = QTimer(self)
            t.setSingleShot(True)
            t.setInterval(400)
            t.timeout.connect(self._case_reattach)
        t.start()

    def _add_event_to_case(self, ev: dict, show: bool = True):
        from evtx_tool.core.evidence_ref import ref_for_event, snapshot
        snap = snapshot("event", ev)
        if not snap.get("description"):
            try:
                from evtx_tool.analysis.event_descriptions import get_event_description
                snap["description"] = (get_event_description(ev) or "").replace("\n", " ")[:200]
            except Exception:                                      # noqa: BLE001
                pass
        return self.add_to_case(ref_for_event(ev), snap, show=show)

    def _add_ioc_to_case(self, ioc_type: str, value: str, entry=None):
        from evtx_tool.core.evidence_ref import ref_for_ioc
        snap = {"type": ioc_type, "value": value}
        if isinstance(entry, dict) and entry.get("count") is not None:
            snap["count"] = entry.get("count")
        return self.add_to_case(ref_for_ioc(ioc_type, value), snap)

    def _add_chain_to_case(self, chain: dict):
        from evtx_tool.core.evidence_ref import ref_for_chain, ref_for_event
        evs = [e for e in (chain.get("events") or []) if isinstance(e, dict)]
        ref = ref_for_chain(chain.get("rule_name") or chain.get("rule") or "", [ref_for_event(e) for e in evs])
        return self.add_to_case(ref, {"rule": chain.get("rule_name") or chain.get("rule") or "",
                                      "events": len(evs), "first": chain.get("first_ts"),
                                      "last": chain.get("last_ts")})

    def _add_session_to_case(self, sess: dict):
        from evtx_tool.core.evidence_ref import ref_for_event, ref_for_session
        lev = sess.get("logon_ev")
        ref = ref_for_session(sess.get("computer") or "", sess.get("lid") or "",
                              ref_for_event(lev) if isinstance(lev, dict) else None)
        return self.add_to_case(ref, {"account": sess.get("user") or "", "logon_id": sess.get("lid") or "",
                                      "logon_time": sess.get("start_ts") or "", "host": sess.get("computer") or ""})

    @staticmethod
    def _coverage_lines(cov) -> tuple:
        """(coverage lines for a pack, the Sysmon-presence statement) from *cov*."""
        from evtx_tool.analysis import coverage as C
        from evtx_tool.analysis.coverage_text import note, ALWAYS_PERSISTENCE, inventory_lines
        lines = []
        for feat, label in (("process", "Process Dossier"), ("network", "Network Provenance")):
            lines.append(f"{label}: {note(feat, 'overall', C.need(cov, feat, 'overall'))}")
        for mech in C.SECTIONS["persistence"]:
            n = C.need(cov, "persistence", mech)
            if n.state is not C.State.FULL:
                lines.append(f"Persistence: {note('persistence', mech, n)}")
        lines.append(f"Persistence: {ALWAYS_PERSISTENCE}")
        lines += [f"Inputs: {x}" for x in inventory_lines(cov)]        # what was lost (FH-06)
        hosts = cov.hosts()
        with_sysmon = [h for h in hosts if any(cov.has(C.SYSMON, i, h) for _p, i in cov.keys())]
        if not with_sysmon:
            sysmon = "no"
        elif len(with_sysmon) == len(hosts):
            sysmon = "yes"
        else:
            sysmon = "partly: Sysmon events for " + ", ".join(with_sysmon) + "; none for " + ", ".join(
                h for h in hosts if h not in with_sysmon)
        return lines, sysmon

    def _export_case_pack_to(self, folder: str, done=None) -> None:
        """Write the case pack (HTML, PDF, JSON) into *folder*; *done(paths or error)*."""
        from evtx_tool.output.case_sections import export_case_pack
        dock = self._case_dock

        def _go(cov):
            try:
                lines, sysmon = self._coverage_lines(cov)
                dock.case.coverage = " ".join(lines)
                from evtx_tool.gui.models import display_zone_label
                dock.case.timezone = display_zone_label()     # the zone the pack's times are in (FH-08)
                paths = export_case_pack(dock.case, self._case_context(), folder, ("html", "pdf", "json"),
                                         coverage_lines=lines, sysmon=sysmon)
                self._set_status(f"Case pack written: {len(paths)} file(s) in {folder}")
                if done:
                    done(paths)
            except Exception as exc:                               # noqa: BLE001
                logger.exception("case pack export failed")
                dock.show_message("Case pack", f"The case pack could not be written: {exc}")
                if done:
                    done(exc)
        self.current_coverage(_go)

    def _on_export_case_pack(self) -> None:
        from PySide6.QtWidgets import QFileDialog
        folder = QFileDialog.getExistingDirectory(self, "Folder for the case pack")
        if folder:
            self._export_case_pack_to(folder)

    def _case_context(self):
        from evtx_tool.core.evidence_ref import ResolveContext
        extra = {}
        if self._hw_model is not None and getattr(self, "_hw_db_path", None):
            extra["parquet_dir"] = self._hw_db_path
        idx = getattr(self, "_process_index_cache", None)
        if idx is not None and idx[0] == getattr(self, "_dataset_gen", 0):
            extra["process_index"] = idx[1]
        pw = getattr(self, "_persistence_win", None)
        if pw is not None and _qt_alive(pw) and not pw.out_of_date:
            extra["persistence"] = pw.result
        nw = getattr(self, "_net_win", None)
        if nw is not None and _qt_alive(nw) and not nw.out_of_date:
            extra["netprov"] = nw.result
        if isinstance(getattr(self, "_iocs", None), dict):
            extra["iocs"] = self._iocs
        return ResolveContext(events=[] if self._hw_model is not None else list(self._events or []), extra=extra)

    def _case_reattach(self) -> None:
        """Re-attach every note to the loaded evidence (after a parse or load)."""
        dock = getattr(self, "_case_dock", None)
        if dock is None or not dock.case.notes:
            return
        from evtx_tool.case.attach import attach
        dock.states_ready = False
        gen = getattr(self, "_dataset_gen", 0)
        ctx = self._case_context()
        case = dock.case

        class _W(QThread):
            done = Signal(object, object)

            def run(self_w):
                try:
                    res = attach(case, ctx)
                    self_w.done.emit({k: v.state for k, v in res.items()}, gen)
                except Exception:                                  # noqa: BLE001
                    logger.exception("case re-attach failed")
                    self_w.done.emit({}, gen)

        w = _W(self)
        w.done.connect(lambda states, g: dock.set_states(states) if g == getattr(self, "_dataset_gen", 0)
                       and dock.case is case else None)
        self._case_workers = self._reap_finished_workers(getattr(self, "_case_workers", []))
        self._case_workers.append(w)
        w.start()

    def _on_coverage_done(self, cov, gen) -> None:
        if gen != getattr(self, "_dataset_gen", 0):
            return                                   # an older dataset's answer
        self._coverage_cache = (gen, cov)
        waiting = getattr(self, "_coverage_waiting", None)
        self._coverage_waiting = None
        for cb in (waiting[1] if waiting and waiting[0] == gen else []):
            try:
                cb(cov)
            except Exception:                        # a closed view must not break the others
                logger.exception("coverage callback failed")

    def _close_computer_norm_dlg(self) -> None:
        """Close the Computer Normalisation dialog and invalidate in-flight workers.

        Bumping ``_computer_norm_jm_req_id`` ensures that any pending JM fetch
        from the previous dataset cannot open a stale dialog after the dataset
        has been replaced (parse-complete, clear-results, tab-change).
        """
        dlg = getattr(self, "_computer_norm_dlg", None)
        if dlg is not None:
            try:
                dlg.close()
            except RuntimeError:
                pass
        self._computer_norm_dlg = None
        self._computer_norm_jm_req_id = (
            getattr(self, "_computer_norm_jm_req_id", 0) + 1
        )

    def _on_show_computer_norm(self) -> None:
        """Open the Computer Normalisation dialog (non-modal).

        Always discards any previous dialog instance so the aggregation is
        rebuilt fresh — prevents serving stale data after a re-parse.
        Normal mode: scan in-memory events.  JM mode: background DuckDB query.
        """
        existing = getattr(self, "_computer_norm_dlg", None)
        if existing is not None:
            try:
                existing.close()
            except RuntimeError:
                pass
            self._computer_norm_dlg = None

        if self._hw_model is not None:
            parquet_dir = getattr(self, "_hw_db_path", None)
            if not parquet_dir:
                QMessageBox.information(self, "Computer Normalisation",
                                        "No Juggernaut dataset loaded.")
                return
            self._set_status("Aggregating computer field…")
            self._computer_norm_jm_req_id = (
                getattr(self, "_computer_norm_jm_req_id", 0) + 1
            )
            _req = self._computer_norm_jm_req_id

            worker = _ComputerNormJMWorker(parquet_dir, parent=self)

            def _on_ready(rows, _r=_req):
                if getattr(self, "_computer_norm_jm_req_id", None) != _r:
                    return   # stale — newer request owns the slot
                self._on_computer_norm_jm_ready(rows)

            def _on_err(kind, msg, _r=_req):
                if getattr(self, "_computer_norm_jm_req_id", None) != _r:
                    return
                self._on_computer_norm_jm_error(kind, msg)

            worker.finished.connect(_on_ready)
            worker.fetch_error.connect(_on_err)
            worker.start()
            # Keep a strong reference so the worker is not GC'd mid-flight,
            # and free it on finish — parent=self otherwise keeps every one of
            # them alive for the session.  See _track_col_worker.
            self._computer_norm_jm_workers = self._reap_finished_workers(
                self._computer_norm_jm_workers)
            self._computer_norm_jm_workers.append(worker)
            return

        # Normal mode — aggregate in-memory events.
        # Every loaded file, as Merged view and Juggernaut read: in Separate
        # View the active tab alone missed restarts logged in another file
        # (Gemini audit 8-11).  Rows name their host and source.
        events = self._events
        if not events:
            QMessageBox.information(self, "Computer Normalisation",
                                    "No events loaded.")
            return
        rows: list[dict] = []
        agg: dict[tuple[str, str], int] = {}
        for ev in events:
            key = (str(ev.get("computer") or ""),
                   str(ev.get("source_file") or ""))
            agg[key] = agg.get(key, 0) + 1
        for (comp, sf), n in agg.items():
            rows.append({"computer": comp, "source_file": sf, "n": n})
        self._open_computer_norm_dialog(rows)

    def _on_computer_norm_jm_ready(self, rows: list) -> None:
        self._set_status("")
        if not rows:
            self._warn_blocking("Computer Normalisation",
                                "No events found in the dataset.",
                                icon=QMessageBox.Icon.Information)
            return
        self._open_computer_norm_dialog(rows)

    def _on_computer_norm_jm_error(self, kind: str, msg: str) -> None:
        self._set_status("")
        _TITLES = {
            "manifest_missing":     "Parquet Manifest Not Found",
            "manifest_read_error":  "Cannot Read Parquet Manifest",
            "manifest_parse_error": "Parquet Manifest Corrupt",
            "duckdb_query_error":   "Computer Normalisation Query Failed",
        }
        title = _TITLES.get(kind, "Computer Normalisation Error")
        self._warn_blocking(title, msg)

    def _open_computer_norm_dialog(self, rows: list) -> None:
        """Instantiate and show a fresh _ComputerNormalisationDialog from *rows*."""
        try:
            identity = self._host_identity()
        except Exception as exc:
            self._warn_blocking("Computer Normalisation",
                                f"Could not work out which host names belong to "
                                f"the same machine:\n{exc}")
            return
        dlg = _ComputerNormalisationDialog(
            identity, rows,
            on_filter_fn=self._apply_computer_norm_filter,
            parent=self,
        )
        self._computer_norm_dlg = dlg
        dlg.show()
        dlg.raise_()
        dlg.activateWindow()

    def _apply_computer_norm_filter(self, variants: list[str]) -> None:
        """Apply an OR-of-variants quick filter on the computer column.

        Uses ``set_quick_filters([...])`` directly (rather than repeated
        ``add_quick_filter`` calls) because add_quick_filter dedupes by key
        — the same-key replacement logic would collapse all variants down
        to the last one.  ``set_quick_filters`` preserves the full list and
        ``_rebuild_quick_where`` groups them into a single ``IN (?, ?, …)``
        clause that ORs the values together.
        """
        if not variants:
            return
        filters = [{"key": "computer", "value": v, "include": True}
                   for v in variants if v]
        if not filters:
            self._set_status("Selected host has only empty Computer values; "
                             "no filter applied.")
            return
        if self._hw_model is not None:
            self._hw_model.set_quick_filters(filters)
            # Also push to per-file JM models so the per-file tab views match.
            for _st in self._global_filter_tabs():
                self._tab_filter_target(_st).set_quick_filters(filters)
        else:
            self._proxy_model.set_quick_filters(filters)
            for _st in self._global_filter_tabs():
                _st.proxy.set_quick_filters(filters)
        self._invalidate_col_value_cache()
        self._update_quick_filter_badge()
        self._update_count_label()
        n = len(filters)
        self._set_status(
            f"Filtered to events where Computer matches "
            f"{n} variant{'s' if n != 1 else ''}."
        )

    # ── Juggernaut Mode — post-parse analysis (Hayabusa) ─────────────────────

    def _jm_ram_gate(self, n_events: int) -> bool:
        """Ask before materialising *n_events* if the RAM is not there.

        Returns True to proceed.  The estimate is measured, not guessed:
        337,558 real events cost ~548 MB of dicts, i.e. ~1.7 KB each.
        """
        need  = int(n_events * self._RAM_PER_EVENT)
        avail = self._available_ram()
        if avail and need < avail * self._RAM_BUDGET_SHARE:
            return True
        _need_h = self._human_size(need)
        if not avail:
            detail = ("Free RAM could not be read on this system, so this "
                      "cannot be checked automatically.")
        else:
            detail = (f"That is more than half of the "
                      f"<b>{self._human_size(avail)}</b> currently free.")
        box = QMessageBox(self)
        box.setWindowTitle("\u26a0  Analysis May Exhaust Memory")
        box.setIcon(QMessageBox.Icon.Warning)
        box.setText(
            f"<b>IOC extraction / Correlation</b> need every event held in "
            f"memory at once.<br><br>"
            f"This dataset has <b>{n_events:,} events</b>, needing roughly "
            f"<b>{_need_h}</b>.<br>{detail}<br><br>"
            f"Running anyway may make the tool <b>lag heavily or be killed by "
            f"the OS</b>.<br><br>"
            f"Hayabusa is unaffected — it streams the .evtx files and needs "
            f"almost no extra RAM.<br><br>"
            f"Narrowing the load (fewer files, or a filtered export) is the "
            f"reliable way to run these on a large set."
        )
        box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)
        run_btn = box.addButton("Run Anyway", QMessageBox.ButtonRole.AcceptRole)
        box.setDefaultButton(box.buttons()[0])
        box.exec()
        return box.clickedButton() is run_btn

    def _jm_start_heavy_analysis(self, parquet_dir: str, do_ioc: bool,
                                 do_corr: bool, do_hayabusa: bool) -> None:
        """Rebuild the event list from Parquet, then run IOC/Correlation on it."""
        try:
            n_events = int(self._hw_model.total_event_count())
        except Exception:
            n_events = 0
        if not self._jm_ram_gate(n_events):
            return

        self._set_status("Analysing…", stats="Preparing events…")
        self._btn_stop.setEnabled(True)
        self._show_hw_loading_dialog(
            heading="Please Wait — Preparing Analysis",
            detail=f"Rebuilding {n_events:,} events from disk…",
        )

        worker = _JMAnalysisMaterializeWorker(parquet_dir, limit=0, parent=self)
        self._jm_mat_worker = worker      # keep a reference; QThread must outlive run()

        def _on_prog(done: int, _total: int) -> None:
            if self._hw_loading_lbl is not None:
                self._hw_loading_lbl.setText(
                    f"Rebuilding events from disk… {done:,} of {n_events:,}")

        def _on_ready(events: list) -> None:
            self._close_hw_loading_dialog()
            if not events:
                self._set_status("Ready", stats="Analysis: no events")
                self._btn_stop.setEnabled(False)
                return
            self._ioc_pivot_map = {}
            self._analysis_runner = AnalysisRunner(parent=self)
            self._analysis_runner.progress.connect(self._on_analysis_progress)
            self._analysis_runner.component_progress.connect(self._on_component_progress)
            self._analysis_runner.finished.connect(self._on_analysis_finished)
            self._analysis_runner.error.connect(self._on_analysis_error)
            self._analysis_runner.start(
                events=events,
                do_ioc=do_ioc,
                do_correlate=do_corr,
                do_hayabusa=do_hayabusa and bool(self._hayabusa_path),
                hayabusa_path=self._hayabusa_path,
                evtx_paths=getattr(self, "_last_parsed_files", []) or [],
            )

        def _on_failed(msg: str) -> None:
            self._close_hw_loading_dialog()
            self._btn_stop.setEnabled(False)
            if msg == "__cancelled__":
                self._set_status("Ready", stats="Analysis cancelled")
                return
            # Loud, not silent: the tabs would otherwise just stay empty, which
            # is exactly the confusion this feature exists to remove.
            self._set_status("Ready", stats="Analysis failed")
            QMessageBox.critical(
                self, "Analysis Failed",
                f"Could not rebuild events for analysis:\n{msg}")

        worker.progress.connect(_on_prog)
        worker.finished_ok.connect(_on_ready)
        worker.failed.connect(_on_failed)
        worker.start()

    def _jm_launch_analysis(self, parquet_dir: str) -> None:
        """
        Kick off post-parse analysis in JM mode.

        Hayabusa is a subprocess over the original .evtx files and costs no
        extra RAM.  IOC/Correlation need the event list rebuilt from Parquet,
        so they are gated on available memory and run on a worker.
        """
        do_hayabusa = self._chk_hayabusa.isChecked() and bool(self._hayabusa_path)
        do_ioc      = self._chk_ioc.isChecked()
        do_corr     = self._chk_correlate.isChecked()

        if (do_ioc or do_corr) and self._hw_model is not None:
            self._jm_start_heavy_analysis(parquet_dir, do_ioc, do_corr,
                                          do_hayabusa)
            return

        if not do_hayabusa:
            return   # nothing to do

        evtx_files = getattr(self, "_last_parsed_files", []) or []

        if do_hayabusa and evtx_files:
            self._set_status("Analysing…", stats="Hayabusa: queued")
            self._btn_stop.setEnabled(True)
            self._ioc_pivot_map = {}
            self._analysis_runner = AnalysisRunner(parent=self)
            self._analysis_runner.progress.connect(self._on_analysis_progress)
            self._analysis_runner.component_progress.connect(self._on_component_progress)
            self._analysis_runner.finished.connect(self._on_analysis_finished)
            self._analysis_runner.error.connect(self._on_analysis_error)
            # Pass empty events list — Hayabusa only needs evtx_paths
            self._analysis_runner.start(
                events=[],
                do_ioc=False,
                do_correlate=False,
                do_hayabusa=True,
                hayabusa_path=self._hayabusa_path,
                evtx_paths=evtx_files,
            )

    def _on_show_logon_sessions_jm(self, busy=None) -> None:
        """Juggernaut Mode implementation of the Logon Session Browser."""
        import json as _json
        import duckdb as _duckdb

        parquet_dir = getattr(self, "_hw_db_path", None)
        if not parquet_dir:
            if busy:
                busy.dismiss()
            QMessageBox.information(self, "Logon Sessions", "No events loaded.")
            return

        manifest_path = os.path.join(parquet_dir, "parquet_manifest.json")
        try:
            with open(manifest_path, "r", encoding="utf-8") as _f:
                shards = _json.load(_f)
        except Exception as exc:
            # Not "No events loaded": the data IS loaded, it could not be read.
            if busy:
                busy.dismiss()
            QMessageBox.warning(self, "Logon Sessions",
                                f"Could not read the Juggernaut dataset manifest:\n{exc}")
            return

        if not shards:
            if busy:
                busy.dismiss()
            QMessageBox.information(self, "Logon Sessions", "No events loaded.")
            return

        # Escape shard paths for DuckDB list literal
        shard_list = _sql_path_list(shards)

        # Query only the 4 logon-related event types (fast — column-pruned Parquet scan).
        # source_file is selected so we can build composite (source_file, record_id) keys
        # that are unique across multi-file loads (record_id alone is not unique per file).
        # The starts too (Security 4608, Kernel-General 12), with channel and
        # provider: a logon ID is unique only within a boot, and the
        # builder's boot boundary needs them (Codex C3-1: Juggernaut
        # sessions ran across reboots).
        _logon_sql = (
            f"SELECT source_file, record_id, event_id, computer, timestamp_utc, event_data_json, "
            f"       channel, provider "
            f"FROM parquet_scan({shard_list}) "
            f"WHERE event_id IN (4624, 4634, 4647, 4672, 4688) "
            f"   OR (event_id = 4608 AND lower(channel) = 'security') "
            f"   OR (event_id = 12 AND provider = 'Microsoft-Windows-Kernel-General') "
            f"ORDER BY timestamp_utc"
        )

        def _fetch_logon_rows():
            _con = _duckdb.connect()
            try:
                return _con.execute(_logon_sql).fetchall()
            finally:
                _con.close()
        try:
            # Off the window's thread, which stays responsive meanwhile: every
            # 4688 of the dataset can be millions of rows (Gemini audit 12-04).
            _rows = _CallWorker.run_waiting(_fetch_logon_rows, parent=self)
        except Exception as exc:
            if busy:
                busy.dismiss()
            QMessageBox.warning(self, "Logon Sessions",
                                f"Failed to query Parquet shards:\n{exc}")
            return
        if getattr(self, "_close_stop_requested", False):
            if busy:                                 # the window closed meanwhile
                busy.dismiss()
            return

        if not any(r[2] in (4624, 4634, 4647, 4672, 4688) for r in _rows):
            if busy:
                busy.dismiss()
            QMessageBox.information(
                self, "Logon Sessions",
                "No logon events (4624 / 4634 / 4672 / 4688) found in the loaded files."
            )
            return

        # Build event dicts in the format _LogonSessionDialog._build_sessions() expects.
        # Also accumulate logon_id → set[(source_file, record_id)] composite keys for
        # fast filter pre-seeding.  Composite keys prevent false matches when different
        # files happen to share the same record_id value.
        _LOGON_ID_SKIP = _LogonSessionDialog._SKIP_IDS
        events: list[dict] = []
        _lid_to_keys: dict[tuple[str, str], set] = {}   # (computer, lid) → set of (source_file, record_id)

        for src_file, rec_id, ev_id, computer, ts_utc, ed_json, channel, provider in _rows:
            try:
                ed = _json.loads(ed_json) if ed_json else {}
            except Exception:
                ed = {}
            events.append({
                "event_id":    ev_id,
                "computer":    computer or "",
                "timestamp":   str(ts_utc or ""),
                "event_data":  ed,
                "channel":     channel or "",
                "provider":    provider or "",
                "_record_id":  rec_id,
                "_source_file": src_file or "",
            })
            if ev_id not in (4624, 4634, 4647, 4672, 4688):
                continue                     # a start: a boundary, not a session event
            # Collect logon_id → composite key mapping
            if ev_id in (4624, 4634, 4647):
                lid = str(ed.get("TargetLogonId", "")).strip()
            else:
                lid = str(ed.get("SubjectLogonId", "")).strip()
            if lid and lid not in _LOGON_ID_SKIP:
                _lid_to_keys.setdefault((computer or "", lid), set()).add((src_file or "", rec_id))

        # Capture for closure
        _shard_list_captured = shard_list
        _hw_model = self._hw_model

        def _jm_session_filter(logon_id: str | None, session_info: dict | None):
            import logging as _log
            try:
                return _jm_session_filter_impl(logon_id, session_info)
            except Exception:
                _log.getLogger("eventhawk.session").exception(
                    "JM session filter raised an unhandled exception for LogonId=%s", logon_id
                )
                raise  # propagate so _on_filter_clicked can show the error dialog

        def _jm_session_filter_impl(logon_id: str | None, session_info: dict | None) -> None:
            if logon_id is None:
                _hw_model.clear_record_id_filter()
                for _fm in self._jm_file_models:
                    _fm.clear_record_id_filter()
                self._active_jm_session_keys = frozenset()
                self._update_session_filter_badge(None, None)
                self._update_count_label()
                return

            # Query ALL events from Parquet whose event_data references this
            # concrete session instance. Scope by host + time window so later
            # same-host LogonId reuse does not leak into the selected session.
            _computer = (session_info or {}).get("computer", "")
            _start_ts = (session_info or {}).get("scope_start_ts", "")
            _end_ts = (session_info or {}).get("scope_end_ts", "")
            _end_inclusive = bool((session_info or {}).get("scope_end_inclusive"))
            _linked_lid = (session_info or {}).get("linked_lid", "") or ""
            if _linked_lid:
                # Widen to union of both sibling windows.
                _ls = (session_info or {}).get("linked_scope_start_ts") or ""
                _le = (session_info or {}).get("linked_scope_end_ts") or ""
                _lei = bool((session_info or {}).get("linked_scope_end_inclusive"))
                if _ls and (not _start_ts or _ls < _start_ts):
                    _start_ts = _ls
                if "linked_scope_end_ts" in (session_info or {}) and not _le:
                    _end_ts = ""             # a sibling still open: so is the union (8-07)
                elif _le:
                    if not _end_ts or _le > _end_ts:
                        _end_ts = _le
                        _end_inclusive = _lei
                    elif _le == _end_ts:
                        _end_inclusive = _end_inclusive or _lei
            # ── Build WHERE clause ────────────────────────────────────────
            _JM_SESSION_ROW_WARN  = 100_000   # ask before continuing
            _JM_SESSION_ROW_LIMIT = None      # every event (it stopped at 500,000)

            if _linked_lid:
                _where_parts: list[str] = [
                    "("
                    "json_extract_string(event_data_json, '$.TargetLogonId') IN (?, ?) "
                    "OR json_extract_string(event_data_json, '$.SubjectLogonId') IN (?, ?)"
                    ")"
                ]
                _params: list[object] = [logon_id, _linked_lid, logon_id, _linked_lid]
            else:
                _where_parts = [
                    "("
                    "json_extract_string(event_data_json, '$.TargetLogonId') = ? "
                    "OR json_extract_string(event_data_json, '$.SubjectLogonId') = ?"
                    ")"
                ]
                _params = [logon_id, logon_id]
            if "computer" in (session_info or {}):
                # A blank Computer is a host too (8-10): match it, NULL included.
                _where_parts.append("coalesce(computer, '') = ?")
                _params.append(_computer or "")
            # timestamp_utc is stored as TEXT in the shards.  Comparing it with
            # a TIMESTAMP made DuckDB refuse the query ("Cannot compare values
            # of type VARCHAR and type TIMESTAMP") on every session with a time
            # scope, and the view silently fell back to a subset (audit-2 A1).
            #
            # The scope bounds are whole seconds (the session browser pairs on
            # second precision, as Normal mode compares); the shards keep the
            # fraction.  Compared as they were, an event at 12:00:05.4 fell
            # outside an inclusive end of 12:00:05, and a session inside one
            # second matched nothing at all (Codex audit-5b B1: 0 events where
            # the raw log has 3).  Truncate the event time to the second.
            _ts_sec = "date_trunc('second', TRY_CAST(timestamp_utc AS TIMESTAMP))"
            if _start_ts:
                _where_parts.append(f"{_ts_sec} >= CAST(? AS TIMESTAMP)")
                _params.append(_start_ts)
            if _end_ts:
                _where_parts.append(
                    f"{_ts_sec} {'<=' if _end_inclusive else '<'} CAST(? AS TIMESTAMP)"
                )
                _params.append(_end_ts)
            _where_sql = " AND ".join(_where_parts)
            _scan_sql  = f"parquet_scan({_shard_list_captured})"

            # ── Both phases run on the worker thread — main thread never blocks ──
            # Phase 1 (COUNT) emits count_ready; main thread slot decides whether
            # to proceed.  Phase 2 (row fetch) runs after proceed(True) is called.
            # A single QEventLoop drives both phases so the Qt event loop stays
            # alive (and the UI stays responsive) throughout.
            from PySide6.QtWidgets import QApplication as _QApp, QProgressDialog as _QPD
            from PySide6.QtCore import Qt as _Qt2, QEventLoop as _QEL

            _query_result: list = [None, None]   # [frozenset | None, error_str | None]
            _query_loop   = _QEL()
            _canceled     = [False]

            _worker = _JMSessionFetchWorker(
                _duckdb, _scan_sql, _where_sql, _params, _JM_SESSION_ROW_LIMIT,
                parent=self,
            )

            _progress = _QPD("Counting session events\u2026", "", 0, 0, self)
            _progress.setWindowTitle("Session Filter")
            _progress.setWindowModality(_Qt2.WindowModality.WindowModal)
            _progress.setMinimumDuration(0)
            _progress.setValue(0)
            _progress.setCancelButton(None)   # hide cancel — we manage this ourselves

            def _on_count(n: int) -> None:
                if n > _JM_SESSION_ROW_WARN:
                    _progress.hide()
                    _ans = QMessageBox.question(
                        self,
                        "Large Session",
                        f"This session matches {n:,} events.\n"
                        "Applying the filter may take several seconds and uses more "
                        f"memory (about {max(1, n * JM_LOAD_KB_PER_EVENT // 1024):,} MB); "
                        "nothing is left out.\n\n"
                        "Continue?",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                        QMessageBox.StandardButton.No,
                    )
                    if _ans != QMessageBox.StandardButton.Yes:
                        _canceled[0] = True
                        _worker.proceed(False)
                        _query_loop.quit()
                        return
                    _progress.setLabelText("Retrieving session events\u2026")
                    _progress.show()
                else:
                    _progress.setLabelText("Retrieving session events\u2026")
                _worker.proceed(True)

            def _on_rows(keys) -> None:
                _query_result[0] = keys
                _progress.close()
                _query_loop.quit()

            def _on_failed(msg: str) -> None:
                _query_result[1] = msg
                _progress.close()
                _query_loop.quit()

            _worker.count_ready.connect(_on_count)
            _worker.rows_ready.connect(_on_rows)
            _worker.query_failed.connect(_on_failed)
            # Show progress BEFORE starting the worker so the dialog is
            # visible by the time count_ready arrives on the main thread.
            _progress.show()
            _worker.start()
            _query_loop.exec()    # nested event loop — UI stays alive
            _worker.wait()        # ensure thread fully joined before touching results

            if _canceled[0]:
                return False      # user clicked No on large-session dialog

            if _query_result[1]:
                # Worker raised — fall back to precomputed keys
                import logging as _log
                _log.getLogger("eventhawk.session").error(
                    "JM session filter query failed for LogonId=%s (%s); "
                    "falling back to precomputed keys.", logon_id, _query_result[1],
                )
                composite_keys = frozenset(
                    (session_info or {}).get("linked_related_keys")
                    or (session_info or {}).get("related_keys", ())
                )
                # The fallback keys are only the events the session browser
                # used to build the row, not every event of the session.  A log
                # line alone left the analyst reading a subset as the whole.
                import html as _html
                QMessageBox.warning(
                    self, "Session Filter Incomplete",
                    f"The query for every event of this logon session failed:<br>"
                    f"<i>{_html.escape(str(_query_result[1]))[:300]}</i><br><br>"
                    f"The filtered view below shows only the <b>{len(composite_keys):,}</b> "
                    f"event(s) the Logon Sessions browser used for this row, and is "
                    f"<b>INCOMPLETE</b>: other events of the session are not shown. "
                    f"Do not read an absence here as evidence that something did "
                    f"not happen.",
                )
            else:
                # Every event of the session: there is no cap any more (the
                # large-session question above names the count and memory).
                composite_keys = _query_result[0] or frozenset()

            if not composite_keys:
                # Show the empty result.  This used to return without filtering,
                # leaving every event of the dataset on screen under the
                # analyst's session selection (Codex audit-5b B1: 1,977,889
                # rows instead of 3), and any filter added next ran over all of
                # them (10,800 instead of 1).
                QMessageBox.information(self, "Logon Sessions",
                                        f"No events found for LogonId {logon_id}.")

            # Apply composite-key filter to merged model and all open per-file JM tabs.
            _hw_model.apply_bookmark_filter(composite_keys, empty_shows_nothing=True)
            for _fm in self._global_filter_models():
                _fm.apply_bookmark_filter(composite_keys, empty_shows_nothing=True)
            # Remember active keys so tabs opened later can inherit this filter.
            self._active_jm_session_keys = composite_keys
            self._update_session_filter_badge(logon_id, session_info)
            self._update_count_label()
            return True  # filter successfully applied

        # Close any existing session browser (normal or JM) before opening a new one.
        self._close_logon_sessions_dlg()
        dlg = _LogonSessionDialog(
            events=events,
            on_filter_fn=_jm_session_filter,
            parent=self,
        )
        self._logon_sessions_dlg = dlg
        if busy:
            busy.dismiss()
        dlg.show()
        dlg.raise_()
        dlg.activateWindow()

    def _set_session_filter(self, logon_id: str | None, session_info: dict | None) -> None:
        """Apply or clear the session LogonId filter on all proxy models."""
        import logging as _log
        try:
            self._set_session_filter_impl(logon_id, session_info)
        except Exception:
            _log.getLogger("eventhawk.session").exception(
                "set_session_filter raised an exception for LogonId=%s", logon_id
            )
            raise  # propagate so _on_filter_clicked can show the error dialog

    def _set_session_filter_impl(self, logon_id: str | None, session_info: dict | None) -> None:
        """Apply or clear the session LogonId filter on all proxy models."""
        # Extract host + time scope so the filter doesn't match same-LUID
        # sessions from other hosts or later reuse on the same host.
        computer = (session_info or {}).get("computer", "") if logon_id else None
        scope_start_ts = (session_info or {}).get("scope_start_ts") if logon_id else None
        scope_end_ts = (session_info or {}).get("scope_end_ts") if logon_id else None
        scope_end_inclusive = bool((session_info or {}).get("scope_end_inclusive")) if logon_id else False
        linked_lid = (session_info or {}).get("linked_lid", "") or None if logon_id else None
        if linked_lid and logon_id:
            # Widen to union of both sibling windows so events belonging to
            # the linked session that fall outside the primary window are kept.
            _ls = (session_info or {}).get("linked_scope_start_ts") or ""
            _le = (session_info or {}).get("linked_scope_end_ts") or ""
            _lei = bool((session_info or {}).get("linked_scope_end_inclusive"))
            if _ls and (not scope_start_ts or _ls < scope_start_ts):
                scope_start_ts = _ls
            if "linked_scope_end_ts" in (session_info or {}) and not _le:
                scope_end_ts = None          # a sibling still open: so is the union (8-07)
            elif _le:
                if not scope_end_ts or _le > scope_end_ts:
                    scope_end_ts = _le
                    scope_end_inclusive = _lei
                elif _le == scope_end_ts:
                    scope_end_inclusive = scope_end_inclusive or _lei
        # Pass linked_lid into set_session_filter() so all fields are committed
        # atomically before the single invalidateFilter() call — avoids the
        # double-invalidation that occurred when set_session_linked_lid() was
        # called as a separate step.
        self._proxy_model.set_session_filter(
            logon_id, computer, scope_start_ts, scope_end_ts, scope_end_inclusive,
            linked_lid=linked_lid,
        )
        for state in self._global_filter_tabs():
            state.proxy.set_session_filter(
                logon_id, computer, scope_start_ts, scope_end_ts, scope_end_inclusive,
                linked_lid=linked_lid,
            )
        self._invalidate_col_value_cache()
        self._update_session_filter_badge(logon_id, session_info)
        self._update_count_label()

    def _clear_session_filter(self) -> None:
        """Clear the session filter from all proxies and hide the badge."""
        if self._hw_model is not None:
            # Juggernaut mode — filter lives on ArrowTableModels (merged + per-file tabs)
            self._hw_model.clear_record_id_filter()
            for _fm in getattr(self, "_jm_file_models", []):
                _fm.clear_record_id_filter()
            self._active_jm_session_keys = frozenset()
            self._update_session_filter_badge(None, None)
            self._update_count_label()
        else:
            self._set_session_filter(None, None)
        # Sync the dialog's internal badge so it doesn't claim a filter is
        # active after it was cleared from outside the dialog.
        _dlg = getattr(self, "_logon_sessions_dlg", None)
        if _dlg is not None:
            try:
                _dlg.notify_filter_cleared()
            except RuntimeError:
                pass

    def _update_session_filter_badge(self, logon_id: str | None, session_info: dict | None) -> None:
        """Show or hide the session filter indicator bar."""
        if logon_id and session_info:
            user       = session_info.get("user") or "?"
            type_label = session_info.get("logon_type_label") or "?"
            start      = (session_info.get("start_ts") or "").replace("T", " ")[:19]
            duration   = session_info.get("duration") or ""
            dur_part   = f"  duration {duration}" if duration else ""
            self._lbl_session_filter.setText(
                f"\U0001f510 Session filter:  {user}  \u2022  {type_label}"
                f"  \u2022  LogonId {logon_id}  \u2022  started {start}{dur_part}"
            )
            self._session_filter_widget.setVisible(True)
        else:
            self._session_filter_widget.setVisible(False)

    def _update_quick_filter_badge(self) -> None:
        """Show/hide the Quick Filter indicator bar."""
        if self._hw_model is not None:
            # The tab in front only: quick filters belong to the tab they were
            # set in, and the badge's clear button clears just that tab.
            self._quick_filter_widget.setVisible(
                bool(self._active_quick_target().has_quick_filters()))
            return
        active = self._active_proxy.has_quick_filters()
        self._quick_filter_widget.setVisible(active)

    def _copy_event_row(self, ev: dict) -> None:
        text = (
            f"{ev.get('timestamp','')}  "
            f"EID:{ev.get('event_id','')}  "
            f"{ev.get('level_name','')}  "
            f"{ev.get('computer','')}  "
            f"{ev.get('channel','')}"
        )
        QApplication.clipboard().setText(text)

    # =========================================================================
    # EVENT DETAIL
    # =========================================================================

    @staticmethod
    def _flatten_ev_val(v) -> str | None:
        """
        Flatten a complex event_data value to a plain display string.
        Returns None when the value should be skipped (None / empty).

        Handles the shapes pyevtx-rs produces for un-named <Data> elements:
          {'#text': ['v1','v2']}  →  'v1\nv2'
          {'#text': 'v'}          →  'v'
          ['v1', 'v2']            →  'v1\nv2'
          None                    →  None  (skip)
          'plain string'          →  'plain string'

        and structured UserData (e.g. Setup / CBS servicing events), one
        ``Name: value`` line per field, deeper levels as dotted names -- the
        same text the CSV / HTML exports write (event_data_text):
          {'#attributes': {...}, 'Client': 'X', 'ErrorCode': '0x0'}
                                  →  'Client: X\nErrorCode: 0x0'
        It used to be str(dict), a Python printout.  At every level, XML
        attributes such as xmlns and other '#' keys stay hidden and empty
        values are skipped, as for top-level fields.  A single value is
        trimmed, as before; unnamed items keep their own spacing.
        """
        def _clean(x):
            if isinstance(x, dict):
                out = {}
                for k2, x2 in x.items():
                    if k2 == "#attributes" and isinstance(x2, dict):
                        # Attribute values are data (a certificate's
                        # Thumbprint, AccountName, ProcessName...): they were
                        # hidden here while every export showed them.  Only
                        # namespace declarations are left out; the rest are
                        # shown as "@name: value", as in the CSV / HTML text.
                        a = {ak: av for ak, av in x2.items()
                             if not str(ak).startswith("xmlns")
                             and av is not None and str(av).strip()}
                        if a:
                            out[k2] = a
                        continue
                    if k2 != "#text" and str(k2).startswith("#"):
                        continue
                    x2 = _clean(x2)
                    if x2 is not None:
                        out[k2] = x2
                return out or None
            if isinstance(x, (list, tuple)):
                out = [y for y in (_clean(x2) for x2 in x) if y is not None]
                return out or None
            if x is None or not str(x).strip():
                return None
            return x

        v = _clean(v)
        if isinstance(v, dict) and list(v) == ["#text"]:
            v = v["#text"]
        if v is None:
            return None
        if not isinstance(v, (dict, list, tuple)):
            return str(v).strip()
        s = _event_data_text(v)
        return s if s.strip() else None

    def _render_event_detail(self, ev: dict) -> None:
        # Skip re-render when the same event + display mode is already shown.
        detail_key = (ev.get("record_id"), ev.get("source_file"), self._detail_full_mode)
        if detail_key == self._last_detail_key:
            return
        self._last_detail_key = detail_key

        C = COLORS
        ts  = apply_tz(ev.get("timestamp", ""))
        eid = ev.get("event_id", "")
        lvl = ev.get("level_name", "")
        lvl_colors = {
            "Critical": C["level_critical"], "Error": C["level_error"],
            "Warning": C["level_warning"], "Information": C["level_info"],
            "Verbose": C["level_verbose"],
        }
        lvl_color = lvl_colors.get(lvl, C["text_dim"])

        def _kv(label: str, value, color=None) -> str:
            """
            Render one 'Label: value' line.
            Skips only when value is None or truly empty string.
            0, '0', False etc. are shown — they are meaningful field values.
            """
            if value is None:
                return ""
            v = str(value).strip()
            if v == "":
                return ""
            vc = color or C["text"]
            return (
                f"<span style='color:{C['text_dim']}'>{_escape_html(label)}: </span>"
                f"<span style='color:{vc}'>{_escape_html(v)}</span>"
            )

        def _hr() -> str:
            # A blank line between sections.  Qt's rich text draws <hr> as a
            # dark rule whatever its CSS says, and the rules made the pane
            # read as a stack of boxes; space and the heading do the job.
            return ""

        def _section(title: str) -> str:
            return (f"<span style='color:{C['text_dim']};font-size:8pt;"
                    f"font-weight:bold;letter-spacing:1px'>{title}</span>")

        # ── Header (always shown in both Brief and Full modes) ─────────────────
        lines: list[str] = [
            f"<span style='color:{C['accent_hover']};font-weight:bold'>EventID: {eid}</span>"
            f"&nbsp;&nbsp;&nbsp;"
            f"<span style='color:{lvl_color}'>{_escape_html(lvl)}</span>"
            f"&nbsp;&nbsp;&nbsp;"
            f"<span style='color:{C['text_dim']}'>{_escape_html(ts)}</span>",

            f"<span style='color:{C['text_dim']}'>Computer: </span>"
            f"<span style='color:{C['text']}'>{_escape_html(ev.get('computer',''))}</span>"
            f"&nbsp;&nbsp;"
            f"<span style='color:{C['text_dim']}'>Channel: </span>"
            f"<span style='color:{C['text']}'>{_escape_html(ev.get('channel',''))}</span>",

            f"<span style='color:{C['text_dim']}'>Provider: </span>"
            f"<span style='color:{C['text']}'>{_escape_html(ev.get('provider',''))}</span>"
            f"&nbsp;&nbsp;"
            f"<span style='color:{C['text_dim']}'>Record Number: </span>"
            f"<span style='color:{C['text']}'>{ev.get('record_id','')}</span>"
            f"&nbsp;&nbsp;"
            f"<span style='color:{C['text_dim']}'>Event Record ID: </span>"
            f"<span style='color:{C['text']}'>"
            f"{'' if ev.get('event_record_id') is None else ev.get('event_record_id')}</span>",

            f"<span style='color:{C['text_dim']}'>Source: </span>"
            f"<span style='color:{C['text_muted']}'>"
            f"{_escape_html(os.path.basename(ev.get('source_file','')))}</span>",
        ]

        # ── Description: what the event means, in both modes ──────────────────
        # Full mode used to leave it out, so the default view showed raw
        # fields with no plain-language reading of the event.
        try:
            from evtx_tool.analysis.event_descriptions import get_event_description
            desc = get_event_description(ev)
        except Exception:
            desc = None
        if desc:
            lines.append(_hr())
            lines.append(_section("DESCRIPTION"))
            lines.append(
                f"<span style='color:{C['text']}'>{_escape_html(desc)}</span>"
            )

        # ── Brief mode stops here ──────────────────────────────────────────────
        if not self._detail_full_mode:
            html = (
                f"<div style='font-family:Consolas,monospace;font-size:9pt;"
                f"padding:8px;color:{C['text']};background:{C['bg_main']};'>"
                + "<br>".join(lines)
                + "</div>"
            )
            self._detail_browser.setHtml(html)
            return

        # ── SYSTEM METADATA ───────────────────────────────────────────────────
        meta_lines: list[str] = []

        # Identity / security
        for row in [
            _kv("User ID",       ev.get("user_id")),
            _kv("Provider GUID", ev.get("provider_guid")),
            _kv("Qualifiers",    ev.get("qualifiers")),
            _kv("Correlation ID",ev.get("correlation_id")),
        ]:
            if row:
                meta_lines.append(row)

        # Execution context
        exec_info = ev.get("execution") or {}
        pid = ev.get("process_id") if ev.get("process_id") is not None else exec_info.get("process_id")
        tid = ev.get("thread_id")  if ev.get("thread_id")  is not None else exec_info.get("thread_id")
        for row in [
            _kv("Process ID",    pid),
            _kv("Thread ID",     tid),
            _kv("Processor ID",  ev.get("processor_id")),
            _kv("Session ID",    ev.get("session_id")),
        ]:
            if row:
                meta_lines.append(row)

        # Timing
        for row in [
            _kv("Kernel Time",    ev.get("kernel_time")),
            _kv("User Time",      ev.get("user_time")),
            _kv("Processor Time", ev.get("processor_time")),
        ]:
            if row:
                meta_lines.append(row)

        # Event classification
        kw_raw  = ev.get("keywords")
        kw_desc = ev.get("keywords_desc")
        kw_disp = (
            f"{kw_raw}  [{kw_desc}]" if kw_raw is not None and kw_desc
            else kw_raw
        )
        for row in [
            _kv("Version",  ev.get("version")),
            _kv("Task",     ev.get("task")),
            _kv("Opcode",   ev.get("opcode")),
            _kv("Keywords", kw_disp),
            _kv("Log",      ev.get("log")),
        ]:
            if row:
                meta_lines.append(row)

        lines.append(_hr())
        lines.append(_section("SYSTEM METADATA"))
        if meta_lines:
            lines.extend(meta_lines)
        else:
            lines.append(f"<span style='color:{C['text_muted']}'>(no metadata)</span>")

        # ── EVENT DATA ────────────────────────────────────────────────────────
        lines.append(_hr())
        lines.append(_section("EVENT DATA"))
        edata = ev.get("event_data") or {}

        # Load semantic field→desc_key mapping (non-fatal if normalizer absent)
        try:
            from evtx_tool.analysis.normalizer import ED_FIELD_TO_DESC as _ed_to_desc
        except ImportError:
            _ed_to_desc = {}

        if edata:
            for k, raw_v in edata.items():
                flat = self._flatten_ev_val(raw_v)
                if flat is None:
                    continue          # skip None / empty values (e.g. <Binary/>)

                # Look up whether this field has a semantic description
                desc_key = _ed_to_desc.get(str(k).strip().lower())
                desc_val = str(ev.get(desc_key, "")).strip() if desc_key else ""

                key_html = f"<span style='color:{C['text_dim']}'>{_escape_html(str(k))}</span>"
                sep_html = f"<span style='color:{C['border']}'> : </span>"

                if "\n" in flat:
                    # Multi-value / PrivilegeList — show one sub-line per entry.
                    # If a translated desc exists (e.g. privilege_list_desc already
                    # embeds "(Description)" per line), use it directly so users see
                    # the human-readable version; otherwise fall back to raw lines.
                    lines.append(key_html + sep_html)
                    display_lines = desc_val.split("\n") if desc_val else flat.split("\n")
                    for part in display_lines:
                        lines.append(
                            f"&nbsp;&nbsp;&nbsp;"
                            f"<span style='color:{C['text']}'>{_escape_html(part)}</span>"
                        )
                else:
                    val_html = f"<span style='color:{C['text']}'>{_escape_html(flat)}</span>"
                    if desc_val:
                        # Append semantic annotation inline: rawval  →  [Description]
                        anno_html = (
                            f"&nbsp;&nbsp;"
                            f"<span style='color:{C['border']}'>→</span>&nbsp;"
                            f"<span style='color:{C['accent_hover']}'>"
                            f"{_escape_html(desc_val)}</span>"
                        )
                        lines.append(key_html + sep_html + val_html + anno_html)
                    else:
                        lines.append(key_html + sep_html + val_html)
        else:
            lines.append(f"<span style='color:{C['text_muted']}'>(no event data)</span>")

        # ── ATT&CK TAGS ───────────────────────────────────────────────────────
        tags = ev.get("attack_tags") or []
        if tags:
            lines.append(_hr())
            lines.append(_section("ATT&CK TAGS"))
            for tag in tags:
                conf = tag.get("attack_confidence", "")
                conf_color = {
                    "high":   C.get("chain_high",   "#e74c3c"),
                    "medium": C.get("chain_medium",  "#e67e22"),
                    "low":    C.get("chain_low",     "#7f8c8d"),
                }.get(conf, C["text_dim"])
                conf_badge = (
                    f" <span style='color:{conf_color};font-size:8pt'>"
                    f"[{_escape_html(conf)}]</span>"
                ) if conf else ""
                lines.append(
                    f"<span style='color:{C['attack_badge']};font-weight:bold'>"
                    f"[{_escape_html(tag.get('tid',''))}]</span>"
                    f" <span style='color:{C['text']}'>{_escape_html(tag.get('name',''))}</span>"
                    f" <span style='color:{C['text_dim']}'>→ {_escape_html(tag.get('tactic',''))}</span>"
                    f"{conf_badge}"
                )

        html = (
            f"<div style='font-family:Consolas,monospace;font-size:9pt;"
            f"padding:8px;color:{C['text']};background:{C['bg_main']};'>"
            + "<br>".join(lines)
            + "</div>"
        )
        self._detail_browser.setHtml(html)

    def _on_theme_changed(self, name: str) -> None:
        """Switch the colour theme live and remember it for the next launch."""
        from .theme import apply_theme, save_theme
        apply_theme(QApplication.instance(), name)
        try:
            save_theme(name)
        except Exception:
            pass

    def _on_theme_applied(self, _name: str) -> None:
        """Rebuild the event detail pane from the event itself.

        The pane's HTML is generated from the selected event with the live
        COLORS, so re-rendering gives the new theme's colours from the
        original, unchanged values -- nothing in the old text is edited.
        """
        try:
            # The pane skips redrawing the event it already shows, so after a
            # theme switch it kept the old theme's colours (dark values on the
            # dark pane) until another event was selected (audit UX-1).
            self._last_detail_key = None
            if self._btn_detail_mode is not None:
                self._on_detail_mode_toggled(not self._detail_full_mode)
            # The ATT&CK tab's tactic colours are set when it is filled.
            QTimer.singleShot(0, self._refresh_attack_tab)
        except RuntimeError:
            pass          # window being torn down

    def _on_detail_mode_toggled(self, brief: bool) -> None:
        """Called when the Brief/Full toggle button is clicked."""
        self._detail_full_mode = not brief
        # The label stays "Brief"; the button is highlighted (checked) while
        # Brief is on.  It used to switch to "Full" while Brief was on, so the
        # highlighted button named the mode that was NOT shown.
        # Re-render the currently selected event (if any)
        try:
            sel = self._active_table.selectionModel().selectedRows()
            if sel:
                if self._hw_model is not None:
                    # JM mode — use active tab's ArrowTableModel or merged hw_model
                    from evtx_tool.gui.heavyweight_model import ArrowTableModel as _ATM
                    active_model = self._active_table.model()
                    model = active_model if isinstance(active_model, _ATM) else self._hw_model
                    ev = model.get_event(sel[0].row())
                else:
                    ev = self._active_proxy.get_source_event(sel[0].row())
                if ev:
                    self._render_event_detail(ev)
        except Exception:
            pass

    # =========================================================================
    # ANALYSIS TABS — POPULATE
    # =========================================================================

    # ── Analysis scope toggle ─────────────────────────────────────────────────

    def _on_analysis_scope_changed(self, text: str) -> None:
        """Called when the user switches 'This File' / 'All Files' scope."""
        self._analysis_scope = "file" if text == "This File" else "all"
        QTimer.singleShot(0,  self._refresh_attack_tab)
        QTimer.singleShot(50, self._refresh_iocs_tab)

    @staticmethod
    def _derive_attack_summary(events: list[dict]) -> dict | None:
        """
        Compute a lightweight ATT&CK summary dict from an event list.
        Returns None if no events have attack_tags.
        """
        # The same summary attack_mapping.enrich_and_summarize builds at parse
        # time: tactic names as MITRE writes them (the HTML/PDF reports look
        # them up so; lowercasing left the reports without tactic cards) and
        # total_tagged = events with a tag, not tags (Gemini audit 6-13 / 7-06).
        by_tactic: dict[str, int] = {}
        by_technique: dict[str, dict] = {}
        total = 0
        for ev in events:
            tags = ev.get("attack_tags") or []
            if tags:
                total += 1
            for tag in tags:
                tactic = tag.get("tactic", "") or ""
                tid    = tag.get("tid", "")
                name   = tag.get("name", "") or tag.get("technique_name", "") or tid
                if tactic:
                    by_tactic[tactic] = by_tactic.get(tactic, 0) + 1
                if tid:
                    if tid not in by_technique:
                        by_technique[tid] = {"name": name, "tactic": tactic, "count": 0}
                    by_technique[tid]["count"] += 1
        if total == 0:
            return None
        return {"total_tagged": total, "by_tactic": by_tactic, "by_technique": by_technique}

    # ── ATT&CK tab populate ───────────────────────────────────────────────────

    def _refresh_attack_tab(self) -> None:
        # Resolve which attack summary to show based on view mode + scope
        if (self._view_mode == "separate"
                and self._analysis_scope == "file"
                and self._active_file_tab):
            state = self._file_tabs.get(self._active_file_tab)
            if state:
                # Lazy-cache: compute once per file tab, reuse on subsequent switches
                if state.attack_summary is None:
                    state.attack_summary = self._derive_attack_summary(state.events)
                atk = state.attack_summary
            else:
                atk = None
        else:
            atk = self._attack_summary
        self._tbl_attack.setRowCount(0)
        if not atk:
            if self._hw_model is not None:
                # The ATT&CK option is disabled in this mode by design (it tags
                # in-memory events); "run with it enabled" asked the impossible.
                self._lbl_attack_summary.setText(
                    "ATT&CK mapping is not available in Juggernaut Mode — it tags events "
                    "held in memory, which this mode does not keep. Parse in Normal Mode "
                    "to map ATT&CK.")
            elif atk is not None:
                self._lbl_attack_summary.setText("No events matched an ATT&CK technique.")
            elif self._analysis_running() and self._chk_attack.isChecked():
                # Mid-parse it said "was not run. Tick ATT&CK Mapping", with
                # the box ticked: the IOC and Chains tabs already said "appear".
                self._lbl_attack_summary.setText(
                    "ATT&CK techniques appear here when parsing and mapping finish.")
            else:
                self._lbl_attack_summary.setText(
                    "ATT&CK mapping was not run. Tick ATT&CK Mapping in the side panel and parse again.")
            return

        total = atk.get("total_tagged", 0)
        by_tactic = atk.get("by_tactic", {})
        by_technique = atk.get("by_technique", {})
        self._lbl_attack_summary.setText(
            f"{total:,} events tagged  |  "
            f"{len(by_tactic)} tactics  |  {len(by_technique)} techniques"
        )

        # Sort tactics by event count descending
        tactic_order = sorted(by_tactic.items(), key=lambda x: -x[1])
        self._tbl_attack.setRowCount(len(tactic_order))

        tactic_colors = {
            "initial access": COLORS["ta_initial"], "execution": COLORS["ta_exec"],
            "persistence": COLORS["ta_persist"], "privilege escalation": COLORS["ta_privesc"],
            "defense evasion": COLORS["ta_defense"], "credential access": COLORS["ta_cred"],
            "discovery": COLORS["ta_discovery"], "lateral movement": COLORS["ta_lateral"],
            "collection": COLORS["ta_collect"], "command and control": COLORS["ta_c2"],
            "exfiltration": COLORS["ta_exfil"], "impact": COLORS["ta_impact"],
            "reconnaissance": COLORS["ta_recon"], "resource development": COLORS["ta_resource"],
        }

        for row, (tactic, count) in enumerate(tactic_order):
            color = tactic_colors.get(tactic.lower(), COLORS["text_dim"])

            # Top technique for this tactic
            top_tech = max(
                [(tid, info) for tid, info in by_technique.items() if info.get("tactic","").lower() == tactic.lower()],
                key=lambda x: x[1].get("count", 0),
                default=(None, {}),
            )

            tactic_item = QTableWidgetItem(tactic.title())
            tactic_item.setForeground(QColor(color))
            self._tbl_attack.setItem(row, 0, tactic_item)
            self._tbl_attack.setItem(row, 1, QTableWidgetItem(f"{count:,}"))
            if top_tech[0]:
                self._tbl_attack.setItem(row, 2, QTableWidgetItem(top_tech[1].get("name", "")))
                tid_item = QTableWidgetItem(top_tech[0])
                tid_item.setForeground(QColor(COLORS["attack_badge"]))
                self._tbl_attack.setItem(row, 3, tid_item)

        self._tbl_attack.resizeColumnToContents(1)
        self._tbl_attack.resizeColumnToContents(3)

    def _refresh_iocs_tab(self) -> None:
        from PySide6.QtGui import QColor, QFont

        # Clear existing sub-tabs
        while self._ioc_tabs.count():
            self._ioc_tabs.removeTab(0)

        iocs = self._iocs
        # "This File" in the separate view: the IOCs of that tab's own events
        # (it showed the collection's: Codex DOC-5), extracted once per tab;
        # scores and threat-intel verdicts are taken from the collection's
        # entry of the same value.  A tab without its events in memory
        # (Juggernaut) keeps the collection's IOCs.
        if (iocs and self._view_mode == "separate" and self._analysis_scope == "file"
                and self._active_file_tab):
            _st = self._file_tabs.get(self._active_file_tab)
            if _st is not None and _st.events:
                if _st.iocs is None:
                    from evtx_tool.analysis.ioc_extractor import extract_iocs
                    from evtx_tool.analysis.analysis_worker_proc import score_and_correlate_iocs
                    _mine = extract_iocs(_st.events)
                    # Scored, sorted and correlated like the collection's
                    # (Gemini audit 7-15); threat-intel verdicts copied below.
                    score_and_correlate_iocs(_mine)
                    for _cat, _lst in _mine.items():
                        if not isinstance(_lst, list):
                            continue
                        _glob = {e.get("value"): e for e in (iocs.get(_cat) or []) if isinstance(e, dict)}
                        for _en in _lst:
                            _g = _glob.get(_en.get("value"))
                            if _g is not None:
                                for _k in ("score", "score_reasons", "threat_intel"):
                                    if _k in _g:
                                        _en[_k] = _g[_k]
                        _lst.sort(key=lambda e: (-(e.get("score", 0) or 0), -(e.get("count", 0) or 0))
                                  if isinstance(e, dict) else (0, 0))
                    _st.iocs = _mine
                iocs = _st.iocs
        if not iocs:
            if getattr(self, "_iocs_ran", False) and self._iocs is not None:
                _m = "No IOCs found in these events."
            elif self._analysis_running() and self._chk_ioc.isChecked():
                _m = "IOCs appear here when parsing and extraction finish."
            else:
                _m = "IOC extraction was not run. Tick IOC Extraction in the side panel and parse again."
            self._lbl_ioc_summary.setText(_m)
            self._btn_export_iocs.setEnabled(False)
            self._btn_threat_intel.setEnabled(False)
            self._fill_ioc_cat_combo()
            return

        # Ordered display list (label, ioc_type_key)
        ioc_types = [
            ("IPv4",        "ipv4"),
            ("IPv6",        "ipv6"),
            ("Domains",     "domains"),
            ("URLs",        "urls"),
            ("SHA-256",     "sha256"),
            ("SHA-1",       "sha1"),
            ("MD5",         "md5"),
            ("Processes",   "processes"),
            ("CmdLines",    "commandlines"),
            ("Registry",    "registry"),
            ("Paths",       "filepaths"),
            ("Services",    "services"),
            ("Tasks",       "tasks"),
            ("Named Pipes", "named_pipes"),
            ("Shares",      "shares"),
            ("DLLs",        "dlls"),
            ("Users",       "users"),
            ("Computers",   "computers"),
        ]

        total = sum(len(iocs.get(k) or []) for _, k in ioc_types)
        self._lbl_ioc_summary.setText(
            f"{total:,} unique IOC values  —  "
            "double-click to pivot  |  right-click to copy  |  Export for full list"
        )
        has_data = total > 0
        self._btn_export_iocs.setEnabled(has_data)
        self._btn_threat_intel.setEnabled(has_data)

        # Score-based row tints.  They were near-black (#2a1010 / #2a2200)
        # whatever the theme, so on the light theme the highest-scoring IOCs
        # -- the ones that matter -- were dark text on a dark row.  Pale tints
        # of the palette now (qc() gives the dark theme its own value).
        _COL_MED    = qc("#fdf5dc")       # pale amber  — score 31-60
        _COL_HIGH   = qc("#fde8e0")       # pale red    — score 61-100
        _COL_NORMAL = QColor(0, 0, 0, 0)  # transparent (alternating handled by widget)
        _FG_HIGH    = QColor(COLORS["level_critical"])
        _FG_MED     = QColor(COLORS["level_warning"])

        _bold = QFont()
        _bold.setBold(True)

        for label, key in ioc_types:
            entries = iocs.get(key) or []
            if not entries:
                continue

            cols = ["Value", "Count", "First Seen", "Last Seen", "Score"]
            tbl = QTableWidget(len(entries), len(cols))
            tbl.setHorizontalHeaderLabels(cols)
            tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            tbl.setAlternatingRowColors(True)
            _ioc_hdr = tbl.horizontalHeader()
            _ioc_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)  # all cols user-draggable
            _ioc_hdr.setStretchLastSection(False)
            for _ci, _cw in enumerate([280, 60, 140, 140, 55]):
                tbl.setColumnWidth(_ci, _cw)
            # The value is what matters; it takes the width left over, so the
            # Score column is no longer pushed off a laptop-width pane.
            _ioc_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            _ioc_hdr.setMinimumSectionSize(48)
            _IocColumnFitter.install(tbl)
            tbl.verticalHeader().setVisible(False)
            tbl.setShowGrid(False)
            tbl.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
            tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            tbl.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            tbl.customContextMenuRequested.connect(
                lambda pos, t=tbl, k=key: self._ioc_table_context_menu(pos, t, k)
            )
            tbl.cellDoubleClicked.connect(
                lambda row, col, t=tbl, k=key: self._ioc_pivot_from_table(t, row, k)
            )

            for r, entry in enumerate(entries):
                if isinstance(entry, dict):
                    value    = entry.get("value", "")
                    count    = entry.get("count", 1)
                    first    = entry.get("first_seen") or ""
                    last     = entry.get("last_seen")  or ""
                    score    = entry.get("score", 0)
                    reasons  = entry.get("score_reasons") or []
                    ti       = entry.get("threat_intel")
                else:
                    value = str(entry)
                    count, first, last, score, reasons, ti = 1, "", "", 0, [], None

                # Threat intel prefix on value
                display_val = value
                ti_tooltip  = ""
                if ti:
                    verdict = ti.get("verdict", "")
                    if verdict in ("malicious",):
                        display_val = "⚠ " + value
                    elif verdict in ("suspicious", "potentially_malicious"):
                        display_val = "⚠ " + value
                    elif verdict == "clean":
                        display_val = "✓ " + value
                    pos_str = ""
                    if ti.get("positives") is not None:
                        pos_str = f" ({ti.get('positives', '?')}/{ti.get('total', '?')} engines)"
                    ti_tooltip = f"[{ti.get('source','?')}] {verdict}{pos_str}"
                    if ti.get("permalink"):
                        ti_tooltip += f"\n{ti.get('permalink', '')}"

                # Value item
                val_item = QTableWidgetItem(display_val)
                val_item.setData(Qt.ItemDataRole.UserRole, value)  # raw value for pivot
                if ti_tooltip:
                    val_item.setToolTip(ti_tooltip)
                if ti and ti.get("verdict") in ("malicious", "suspicious", "potentially_malicious"):
                    val_item.setForeground(_FG_HIGH)
                    val_item.setFont(_bold)
                tbl.setItem(r, 0, val_item)

                # Count
                cnt_item = QTableWidgetItem(str(count))
                cnt_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                tbl.setItem(r, 1, cnt_item)

                # First/Last seen: in the display zone and precision like the
                # event table (they were raw UTC ISO strings); exact on hover.
                for _ci, _raw in ((2, first), (3, last)):
                    _it = QTableWidgetItem(apply_tz(_raw) if _raw else "")
                    if _raw:
                        _it.setToolTip(f"UTC {_raw}")
                    tbl.setItem(r, _ci, _it)

                # Score
                score_item = QTableWidgetItem(str(score))
                score_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                if reasons:
                    score_item.setToolTip("\n".join(reasons))
                if score >= 61:
                    score_item.setForeground(_FG_HIGH)
                    score_item.setFont(_bold)
                    row_color = _COL_HIGH
                elif score >= 31:
                    score_item.setForeground(_FG_MED)
                    score_item.setFont(_bold)
                    row_color = _COL_MED
                else:
                    row_color = _COL_NORMAL
                tbl.setItem(r, 4, score_item)

                # Row background tint for high/medium score
                if row_color != _COL_NORMAL:
                    for ci in range(len(cols)):
                        item = tbl.item(r, ci)
                        if item:
                            item.setBackground(row_color)

            self._ioc_tabs.addTab(tbl, f"{label} ({len(entries):,})")

        # ── Correlation tab ────────────────────────────────────────────────
        corr = iocs.get("correlation", {})
        pairs = corr.get("pairs", []) if isinstance(corr, dict) else []
        if pairs:
            corr_cols = ["IOC A Value", "Type A", "IOC B Value", "Type B", "Shared Context"]
            corr_tbl = QTableWidget(len(pairs), len(corr_cols))
            corr_tbl.setHorizontalHeaderLabels(corr_cols)
            corr_tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
            corr_tbl.setAlternatingRowColors(True)
            _corr_hdr = corr_tbl.horizontalHeader()
            _corr_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)  # all cols user-draggable
            _corr_hdr.setStretchLastSection(False)
            for _ci, _cw in enumerate([200, 80, 200, 80, 160]):
                corr_tbl.setColumnWidth(_ci, _cw)
            corr_tbl.verticalHeader().setVisible(False)
            corr_tbl.setShowGrid(False)
            corr_tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            corr_tbl.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
            corr_tbl.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            corr_tbl.customContextMenuRequested.connect(
                lambda pos, t=corr_tbl: self._corr_table_context_menu(pos, t)
            )

            # Theme colours that read on every row background (the flat
            # reds / greys were 2.6-3.6:1, under WCAG's 4.5:1).
            _CONF_COLOR = {
                "high":   QColor(COLORS["level_critical"]),
                "medium": QColor(COLORS["level_warning"]),
                "low":    QColor(COLORS["text_dim"]),
            }
            for r, pair in enumerate(pairs):
                corr_tbl.setItem(r, 0, QTableWidgetItem(str(pair.get("value_a", ""))))
                corr_tbl.setItem(r, 1, QTableWidgetItem(str(pair.get("type_a",  ""))))
                corr_tbl.setItem(r, 2, QTableWidgetItem(str(pair.get("value_b", ""))))
                corr_tbl.setItem(r, 3, QTableWidgetItem(str(pair.get("type_b",  ""))))
                shared_item = QTableWidgetItem(
                    f"{pair.get('shared_context', 0)}  [{pair.get('confidence', '')}]"
                )
                shared_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                conf_col = _CONF_COLOR.get(pair.get("confidence", ""), QColor(COLORS["text_dim"]))
                shared_item.setForeground(conf_col)
                corr_tbl.setItem(r, 4, shared_item)

            from .icons import icon as _icon
            self._ioc_tabs.addTab(corr_tbl, _icon("link", "text_dim", 14), f"Correlation ({len(pairs):,})")
        self._fill_ioc_cat_combo()

    # ── IOC pivot / threat intel ──────────────────────────────────────────────

    def _ioc_pivot_from_table(self, tbl: QTableWidget, row: int, ioc_type: str) -> None:
        """Double-click handler: pivot main event table to show events for this IOC."""
        item = tbl.item(row, 0)
        if not item:
            return
        # Prefer the stored raw value (UserRole) over display text (which may have ⚠ prefix)
        raw = item.data(Qt.ItemDataRole.UserRole) or item.text()
        if raw.startswith(("⚠ ", "✓ ")):
            raw = raw[2:]
        self._ioc_pivot_to_events(ioc_type, raw.strip())

    def _ioc_pivot_to_events(self, ioc_type: str, value: str) -> None:
        """Filter the main event table to the exact events that produced this IOC.

        Looks up the frozenset of record_ids from self._ioc_pivot_map, which is
        built at analysis completion from the extractor's record_ids field.
        The event count shown will always match the IOC count exactly.

        If the map has no entry for this IOC (analysis not yet run, or run with
        code that predates record_id tracking), shows a status message and returns
        without changing the filter — never falls back to text search.
        """
        if not value:
            return

        id_set = self._ioc_pivot_map.get((ioc_type, value))
        if not id_set:
            self._set_status(
                "IOC pivot: no event links available — "
                "re-run IOC Analysis to enable exact event filtering"
            )
            return

        self._show_main_table()
        if self._hw_model is not None:
            # Composite (source_file, record_id) filter -- same SQL slot as
            # the record-id filter.
            self._hw_model.apply_bookmark_filter(id_set)
        else:
            self._proxy_model.set_record_id_filter(id_set)

        self._update_count_label()
        n = len(id_set)
        self._set_status(
            f"IOC pivot: {ioc_type}={value!r}  "
            f"({n} exact event{'s' if n != 1 else ''})"
        )

    def _on_threat_intel_clicked(self) -> None:
        """Open the Threat Intelligence enrichment dialog."""
        if not self._iocs:
            return
        try:
            from evtx_tool.gui.threat_intel_dialog import ThreatIntelDialog
            dlg = ThreatIntelDialog(parent=self)
            dlg.exec()
        except Exception as exc:
            logger.exception("Failed to open Threat Intel dialog")
            QMessageBox.critical(self, "Threat Intel Error", str(exc))

    # ── IOC right-click context menu ──────────────────────────────────────────

    def _ioc_table_context_menu(self, pos, tbl: QTableWidget, ioc_type: str = "") -> None:
        from PySide6.QtWidgets import QMenu
        menu = QMenu(self)

        # Get current row's value
        cur_row = tbl.currentRow()
        cur_item = tbl.item(cur_row, 0) if cur_row >= 0 else None
        cur_val = ""
        if cur_item:
            cur_val = cur_item.data(Qt.ItemDataRole.UserRole) or cur_item.text()
            if cur_val.startswith(("⚠ ", "✓ ")):
                cur_val = cur_val[2:]

        act_pivot    = menu.addAction(_menu_icon("search"), "Pivot to Events")
        act_pivot.setEnabled(bool(cur_val))
        act_copy_tv  = menu.addAction(_menu_icon("copy"), "Copy as type:value")
        act_copy_tv.setEnabled(bool(cur_val and ioc_type))
        act_case     = menu.addAction(_menu_icon("plus"), "Add to Case")
        act_case.setEnabled(bool(cur_val and ioc_type))
        act_pd       = menu.addAction(_menu_icon("search"), "Open in Process Dossier")
        act_pd.setVisible(ioc_type in ("processes", "commandlines", "sha256", "sha1", "md5"))
        act_pd.setEnabled(bool(cur_val))
        menu.addSeparator()
        act_copy     = menu.addAction("Copy Selected")
        act_copy_all = menu.addAction("Copy All in This Tab")
        action = menu.exec(tbl.mapToGlobal(pos))

        if action == act_pivot and cur_val:
            self._ioc_pivot_to_events(ioc_type, cur_val)

        elif action == act_case and cur_val:
            self._add_ioc_to_case(ioc_type, cur_val)

        elif action == act_pd and cur_val:
            self._open_process_dossier_for(search=cur_val)

        elif action == act_copy_tv and cur_val:
            from evtx_tool.output.ioc_formats import _BULK_TYPE_PREFIX
            prefix = _BULK_TYPE_PREFIX.get(ioc_type, ioc_type)
            QApplication.clipboard().setText(f"{prefix}:{cur_val}")

        elif action == act_copy:
            rows = sorted({idx.row() for idx in tbl.selectedIndexes()})
            lines = []
            for r in rows:
                it = tbl.item(r, 0)
                if it:
                    v = it.data(Qt.ItemDataRole.UserRole) or it.text()
                    if v.startswith(("⚠ ", "✓ ")):
                        v = v[2:]
                    lines.append(v)
            if lines:
                QApplication.clipboard().setText("\n".join(lines))

        elif action == act_copy_all:
            lines = []
            for r in range(tbl.rowCount()):
                it = tbl.item(r, 0)
                if it:
                    v = it.data(Qt.ItemDataRole.UserRole) or it.text()
                    if v.startswith(("⚠ ", "✓ ")):
                        v = v[2:]
                    lines.append(v)
            if lines:
                QApplication.clipboard().setText("\n".join(lines))

    def _corr_table_context_menu(self, pos, tbl: QTableWidget) -> None:
        """Right-click context menu for the Correlation table (tab-separated multi-column copy)."""
        from PySide6.QtWidgets import QMenu
        menu = QMenu(self)
        act_copy     = menu.addAction("Copy Selected Rows")
        act_copy_all = menu.addAction("Copy All Rows")
        action = menu.exec(tbl.mapToGlobal(pos))

        def _row_text(r: int) -> str:
            return "\t".join(
                tbl.item(r, c).text() if tbl.item(r, c) else ""
                for c in range(tbl.columnCount())
            )

        if action == act_copy:
            rows = sorted({idx.row() for idx in tbl.selectedIndexes()})
            lines = [_row_text(r) for r in rows]
            if lines:
                QApplication.clipboard().setText("\n".join(lines))
        elif action == act_copy_all:
            lines = [_row_text(r) for r in range(tbl.rowCount())]
            if lines:
                QApplication.clipboard().setText("\n".join(lines))

    # ── ATT&CK table interactivity ────────────────────────────────────────────

    def _get_attack_row_tactic(self, row: int) -> str | None:
        """Return the lowercase tactic name from the given ATT&CK table row."""
        item = self._tbl_attack.item(row, 0)
        return item.text().lower() if item else None

    def _get_attack_row_techniques(self, tactic: str) -> list[tuple[str, str]]:
        """
        Return sorted list of (TID, technique_name) for the given tactic,
        derived from the current events dataset.
        """
        seen: dict[str, str] = {}
        tactic_lower = tactic.lower()
        for ev in self._events:
            for tag in (ev.get("attack_tags") or []):
                if tag.get("tactic", "").lower() == tactic_lower:
                    tid  = tag.get("tid", "")
                    name = tag.get("name", "") or tag.get("technique_name", "") or tid
                    if tid and tid not in seen:
                        seen[tid] = name
        return sorted(seen.items())

    def _on_attack_row_clicked(self, row: int, col: int) -> None:
        """
        Left-click on ATT&CK table row.
        If clicking the row whose tactic is already the active filter → clear filter.
        Otherwise show the context menu at the current cursor position.
        """
        from PySide6.QtGui import QCursor
        tactic = self._get_attack_row_tactic(row)
        if not tactic:
            return
        if tactic == self._active_tactic_filter:
            self._clear_tactic_filter()
            return
        self._show_attack_context_menu(QCursor.pos(), tactic)

    def _on_attack_context_menu_requested(self, pos) -> None:
        """Right-click context menu on ATT&CK table."""
        index = self._tbl_attack.indexAt(pos)
        if not index.isValid():
            return
        tactic = self._get_attack_row_tactic(index.row())
        if not tactic:
            return
        self._show_attack_context_menu(self._tbl_attack.mapToGlobal(pos), tactic)

    def _show_attack_context_menu(self, global_pos, tactic: str) -> None:
        """Build and display the two-option ATT&CK context menu."""
        from PySide6.QtWidgets import QMenu
        menu = QMenu(self)
        act_export = menu.addAction(f"Export '{tactic.title()}' Events as CSV")
        act_filter = menu.addAction(f"Filter Table to '{tactic.title()}'")
        if self._active_tactic_filter:
            menu.addSeparator()
            act_clear = menu.addAction("Clear Tactic Filter")
            act_clear.triggered.connect(self._clear_tactic_filter)

        action = menu.exec(global_pos)
        if action == act_export:
            self._export_tactic_csv(tactic)
        elif action == act_filter:
            self._filter_by_tactic_dialog(tactic)

    def _scoped_file_state(self):
        """The file tab whose analysis the ATT&CK / IOC tabs show, when the
        separate view's Analysis scope is "This File"; else None."""
        if self._view_mode == "separate" and self._analysis_scope == "file" and self._active_file_tab:
            _st = self._file_tabs.get(self._active_file_tab)
            if _st is not None and _st.events:
                return _st
        return None

    def _scoped_events(self) -> list:
        """The events the analysis tabs show (Gemini audit 6-06: the exports
        took every file's events while the tab showed one file's)."""
        _st = self._scoped_file_state()
        return _st.events if _st is not None else self._events

    def _scoped_iocs(self):
        """The IOCs the IOC tab shows (see _scoped_events)."""
        _st = self._scoped_file_state()
        if _st is None:
            return self._iocs
        if _st.iocs is None:
            from evtx_tool.analysis.ioc_extractor import extract_iocs
            from evtx_tool.analysis.analysis_worker_proc import score_and_correlate_iocs
            _st.iocs = extract_iocs(_st.events)
            score_and_correlate_iocs(_st.iocs)
        return _st.iocs

    def _export_tactic_csv(self, tactic: str) -> None:
        """Export all events matching the given tactic to a CSV file."""
        import csv
        import os as _os

        tactic_lower = tactic.lower()
        filtered = [
            ev for ev in self._scoped_events()
            if any(t.get("tactic", "").lower() == tactic_lower
                   for t in (ev.get("attack_tags") or []))
        ]
        if not filtered:
            QMessageBox.information(
                self, "No Events",
                f"No events found for tactic '{tactic.title()}'."
            )
            return

        default_name = f"tactic_{tactic_lower.replace(' ', '_')}.csv"
        path, _ = QFileDialog.getSaveFileName(
            self,
            f"Export '{tactic.title()}' Events",
            default_name,
            "CSV Files (*.csv);;All Files (*)",
        )
        if not path:
            return

        try:
            headers = [
                "Event ID", "Level", "Timestamp", "Computer",
                "Channel", "User", "ATT&CK", "Source File",
            ]
            with _export_open(path, newline="", encoding="utf-8-sig") as f:   # BOM: Excel reads it as UTF-8 (Gemini 6-10)
                writer = _safe_csv_writer(f)
                writer.writerow(headers)
                for ev in filtered:
                    tags = ev.get("attack_tags") or []
                    tids = ";".join(t.get("tid", "") for t in tags)
                    writer.writerow([
                        ev.get("event_id", ""),
                        ev.get("level_name", ""),
                        ev.get("timestamp", ""),
                        ev.get("computer", ""),
                        ev.get("channel", ""),
                        ev.get("user_id", ""),
                        tids,
                        _os.path.basename(ev.get("source_file", "")),
                    ])
            QMessageBox.information(
                self, "Export Complete",
                f"Exported {len(filtered):,} events to:\n{path}"
            )
        except Exception as exc:
            logger.exception("ATT&CK tactic CSV export failed: %s", path)
            QMessageBox.critical(self, "Export Failed", str(exc))

    def _filter_by_tactic_dialog(self, tactic: str) -> None:
        """
        Show a dialog letting the user choose between filtering all events
        under this tactic or a specific technique within it.
        """
        techniques = self._get_attack_row_techniques(tactic)
        all_label = f"All events under '{tactic.title()}'"
        items = [all_label] + [f"{tid}  —  {name}" for tid, name in techniques]

        choice, ok = QInputDialog.getItem(
            self,
            "Filter by Tactic",
            f"Select scope for tactic '{tactic.title()}':",
            items,
            0,
            False,
        )
        if not ok:
            return

        if choice == all_label:
            self._apply_tactic_filter(tactic, None)
        else:
            idx = items.index(choice) - 1  # -1 to skip the "All events" entry
            if 0 <= idx < len(techniques):
                tid, _name = techniques[idx]
                self._apply_tactic_filter(tactic, tid)

    def _apply_tactic_filter(self, tactic: str, technique: str | None) -> None:
        """Apply a tactic (and optionally technique) filter to the events table."""
        self._active_tactic_filter    = tactic.lower()
        self._active_technique_filter = technique.lower() if technique else None
        self._active_proxy.set_tactic_filter(tactic, technique)
        self._update_count_label()

        if technique:
            label_text = (
                f"\u25b6  Tactic filter: {tactic.title()}  /  {technique}"
            )
        else:
            label_text = f"\u25b6  Tactic filter: {tactic.title()}"
        self._lbl_tactic_active.setText(label_text)
        self._tactic_filter_widget.setVisible(True)

        # Switch to the ATT&CK tab in the analysis panel for visual context
        self._analysis_tabs.setCurrentWidget(self._tab_attack)

    def _clear_tactic_filter(self) -> None:
        """Remove the active tactic filter and restore the full events table."""
        self._active_tactic_filter    = None
        self._active_technique_filter = None
        self._active_proxy.set_tactic_filter(None)
        self._update_count_label()
        self._tactic_filter_widget.setVisible(False)
        self._tbl_attack.clearSelection()

    # ── Export all IOCs to CSV / TXT ──────────────────────────────────────────

    def _on_export_iocs_clicked(self) -> None:
        _iocs = self._scoped_iocs()    # what the IOC tab shows (Gemini 6-06)
        if not _iocs:
            return

        path, selected_filter = QFileDialog.getSaveFileName(
            self, "Export IOCs", "",
            "CSV — type + value + score (*.csv);;"
            "Text — one value per line (*.txt);;"
            "STIX 2.1 Bundle (*.json);;"
            "MISP Event JSON (*.json);;"
            "YARA Rule (*.yar);;"
            "Bulk Clipboard — type:value (*.txt)",
        )
        if not path:
            return

        # Determine format from extension + selected filter
        pl = path.lower()
        is_misp  = pl.endswith(".json") and "MISP" in selected_filter
        # A .json name is JSON: STIX unless MISP was chosen.  It got the plain
        # text export when the filter was not one of the two (Gemini 6-10).
        is_stix  = pl.endswith(".json") and not is_misp
        is_yara  = pl.endswith(".yar")
        is_bulk  = "Bulk" in selected_filter
        is_csv   = pl.endswith(".csv")

        try:
            from evtx_tool.output.ioc_formats import (
                export_stix, export_misp, export_yara, format_bulk_clipboard,
            )

            if is_stix:
                _skipped: dict = {}
                count = export_stix(_iocs, path, skipped=_skipped)
                msg   = f"Exported {count:,} STIX indicator objects to:\n{path}"
                if _skipped:
                    # No standard STIX 2.1 object for these: say so (Codex C4-4).
                    msg += ("\n\nNot in the STIX file (STIX 2.1 has no standard object for them): "
                            + ", ".join(f"{k.replace('_', ' ')} {v:,}" for k, v in sorted(_skipped.items()))
                            + ". The CSV export and the bulk copy contain every value.")

            elif is_misp:
                count = export_misp(_iocs, path)
                msg   = f"Exported {count:,} MISP attributes to:\n{path}"

            elif is_yara:
                count = export_yara(_iocs, path)
                msg   = f"Exported {count:,} YARA strings to:\n{path}"

            elif is_bulk:
                text = format_bulk_clipboard(_iocs)
                QApplication.clipboard().setText(text)
                count = text.count("\n") + 1 if text else 0
                QMessageBox.information(
                    self, "IOCs Copied",
                    f"Copied {count:,} IOC lines (type:value format) to clipboard."
                )
                return

            elif is_csv:
                import csv as _csv
                _ioc_keys = [
                    ("IPv4", "ipv4"), ("IPv6", "ipv6"), ("Domains", "domains"),
                    ("URLs", "urls"), ("SHA-256", "sha256"), ("SHA-1", "sha1"),
                    ("MD5", "md5"), ("Processes", "processes"),
                    ("CmdLines", "commandlines"), ("Registry", "registry"),
                    ("Paths", "filepaths"), ("Services", "services"),
                    ("Tasks", "tasks"), ("Named Pipes", "named_pipes"),
                    ("Shares", "shares"), ("DLLs", "dlls"),
                    ("Users", "users"), ("Computers", "computers"),
                ]
                count = 0
                with _export_open(path, encoding="utf-8-sig", newline="") as fh:
                    writer = _safe_csv_writer(fh)
                    writer.writerow(["type", "value", "count", "first_seen",
                                     "last_seen", "score"])
                    for label, key in _ioc_keys:
                        for entry in (_iocs.get(key) or []):
                            if isinstance(entry, dict):
                                writer.writerow([
                                    label,
                                    entry.get("value", ""),
                                    entry.get("count", 1),
                                    # Exact, as analysed: slicing to 19 chars
                                    # dropped the fraction and the UTC "Z"
                                    # (Codex FO-5).
                                    entry.get("first_seen") or "",
                                    entry.get("last_seen")  or "",
                                    entry.get("score", 0),
                                ])
                            else:
                                writer.writerow([label, str(entry), 1, "", "", 0])
                            count += 1
                msg = f"Exported {count:,} IOC values to:\n{path}"

            else:
                # Plain TXT
                _ioc_keys = [
                    ("IPv4", "ipv4"), ("IPv6", "ipv6"), ("Domains", "domains"),
                    ("URLs", "urls"), ("SHA-256", "sha256"), ("SHA-1", "sha1"),
                    ("MD5", "md5"), ("Processes", "processes"),
                    ("CmdLines", "commandlines"), ("Registry", "registry"),
                    ("Paths", "filepaths"), ("Services", "services"),
                    ("Tasks", "tasks"), ("Named Pipes", "named_pipes"),
                    ("Shares", "shares"), ("DLLs", "dlls"),
                    ("Users", "users"), ("Computers", "computers"),
                ]
                count = 0
                with _export_open(path, encoding="utf-8", newline="") as fh:
                    for label, key in _ioc_keys:
                        items = _iocs.get(key) or []
                        if items:
                            fh.write(f"# {label}\n")
                            for entry in items:
                                val = entry.get("value", "") if isinstance(entry, dict) else str(entry)
                                fh.write(f"{val}\n")
                                count += 1
                            fh.write("\n")
                msg = f"Exported {count:,} IOC values to:\n{path}"

            QMessageBox.information(self, "IOCs Exported", msg)
        except Exception as exc:
            logger.exception("IOC export failed: %s", path)
            QMessageBox.critical(self, "Export Failed", str(exc))

    def _analysis_running(self) -> bool:
        """An analysis is running, or will once the parse in progress ends."""
        r = getattr(self, "_analysis_runner", None)
        try:
            if r is not None and r.is_running():
                return True
            for wk in (getattr(self, "_worker", None), getattr(self, "_hw_worker", None)):
                if wk is not None and wk.isRunning():
                    return True
        except RuntimeError:
            pass
        return False

    def _refresh_chains_tab(self) -> None:
        self._tree_chains.clear()
        chains = self._chains
        if not chains:
            # Say what actually happened: "run with Correlation Engine enabled"
            # showed after it had run and simply found nothing.
            if getattr(self, "_chains_ran", False):
                msg = "No attack chains found in these events."
            elif self._analysis_running() and self._chk_correlate.isChecked():
                msg = "Chains appear here when parsing and correlation finish."
            else:
                msg = "Correlation was not run. Tick Correlation Engine in the side panel and parse again."
            self._lbl_chains_summary.setText(msg)
            return

        crit = sum(1 for c in chains if c.get("severity") == "critical")
        high = sum(1 for c in chains if c.get("severity") == "high")
        self._lbl_chains_summary.setText(
            f"{len(chains)} chains  |  {crit} critical  |  {high} high"
        )

        # Defined once (not inside the loop) — a single class is shared by all
        # chain wrappers.  Defining it inside the loop created a distinct class
        # object per iteration, wasting memory and breaking any isinstance() checks.
        class _ChainWrapper:
            def __init__(self, data):
                self.data = data

        sev_colors = {
            "critical": COLORS["chain_critical"], "high": COLORS["chain_high"],
            "medium": COLORS["chain_medium"],     "low":  COLORS["chain_low"],
        }
        for chain in chains:
            sev   = chain.get("severity", "low")
            color = sev_colors.get(sev, COLORS["text_dim"])
            top = QTreeWidgetItem([
                sev.upper(),
                chain.get("rule_name", ""),
                ", ".join(chain.get("computers", [])) or "?",
                str(len(chain.get("events", []))),
                # Display zone and precision, as in the event table (raw ISO before).
                apply_tz(chain.get("first_event_ts") or chain.get("first_ts", "") or ""),
            ])
            _raw_first = chain.get("first_event_ts") or chain.get("first_ts", "")
            if _raw_first:
                top.setToolTip(4, f"UTC {_raw_first}")
            top.setTextAlignment(3, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            top.setForeground(0, QColor(color))
            top.setForeground(1, QColor(color))
            top.setData(0, Qt.ItemDataRole.UserRole, _ChainWrapper(chain))

            desc = chain.get("description", "")
            if desc:
                # The description runs across the whole row (it was squeezed
                # into the narrow Severity column).
                desc_item = QTreeWidgetItem([desc, "", "", "", ""])
                desc_item.setForeground(0, QColor(COLORS["text_dim"]))
                desc_item.setToolTip(0, desc)
                top.addChild(desc_item)

            if chain.get("events"):
                top.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
            top.setData(1, Qt.ItemDataRole.UserRole, False)      # event rows not built yet

            self._tree_chains.addTopLevelItem(top)
            if desc:
                top.child(0).setFirstColumnSpanned(True)   # needs the row in the tree

        for _c in (0, 2, 3, 4):
            self._tree_chains.resizeColumnToContents(_c)

    def _fill_chain_events(self, top: QTreeWidgetItem) -> None:
        """Build a chain's event rows the first time it is expanded."""
        if top.parent() is not None or top.data(1, Qt.ItemDataRole.UserRole) is not False:
            return
        top.setData(1, Qt.ItemDataRole.UserRole, True)
        wrap = top.data(0, Qt.ItemDataRole.UserRole)
        chain = getattr(wrap, "data", None) or {}
        for ev in (chain.get("events") or []):   # every event (it showed 10)
            # events are full event dicts, not plain IDs
            if isinstance(ev, dict):
                eid = ev.get("event_id", "?")
                raw_ts = str(ev.get("timestamp", "") or "")
                comp = ev.get("computer", "")
                rec = ev.get("event_record_id") or ev.get("record_id")
            else:
                eid, raw_ts, comp, rec = ev, "", "", None
            # Each value under its own heading: the time used to sit under
            # Events and the event ID under Severity.
            ev_item = QTreeWidgetItem([
                "", f"Event {eid}" + (f"  ·  record {rec}" if rec not in (None, "") else ""),
                comp, "", apply_tz(raw_ts) if raw_ts else "",
            ])
            for _c in (1, 2, 4):
                ev_item.setForeground(_c, QColor(COLORS["text_dim"]))
            if raw_ts:
                ev_item.setToolTip(4, f"UTC {raw_ts}")
            top.addChild(ev_item)

    def _on_chain_double_click(self, item: QTreeWidgetItem, col: int) -> None:
        """Open the chain's events in a tab, as "View Chain Events in New Tab".

        It built a list of event IDs and did nothing with it: double-clicking
        a chain had no effect (Gemini audit 14-02 / 5-12 / 7-15)."""
        chain_wrap = item.data(0, Qt.ItemDataRole.UserRole)
        chain = chain_wrap.data if hasattr(chain_wrap, 'data') else None
        if not chain:
            item = item.parent()
            if item:
                chain_wrap = item.data(0, Qt.ItemDataRole.UserRole)
                chain = chain_wrap.data if hasattr(chain_wrap, 'data') else None
        if not chain or item is None:
            return
        self._open_chain_events_tab([item])

    def _on_chains_context_menu(self, pos) -> None:
        """Right-click menu on the correlation chains tree."""
        from PySide6.QtWidgets import QMenu

        # Collect selected *top-level* items (child items represent individual events/descriptions)
        selected = [
            item for item in self._tree_chains.selectedItems()
            if item.parent() is None
        ]

        # If nothing is selected but user right-clicked a specific item, use that one
        if not selected:
            item = self._tree_chains.itemAt(pos)
            if item:
                if item.parent() is not None:
                    item = item.parent()
                if item:
                    selected = [item]

        if not selected:
            return

        menu = QMenu(self)
        n = len(selected)
        view_label = (
            "View Chain Events in New Tab"
            if n == 1
            else f"View Events from {n} Chains in New Tab"
        )
        from .icons import icon as _icon
        act_view = menu.addAction(_icon("link"), view_label)
        act_view.triggered.connect(lambda: self._open_chain_events_tab(selected))

        def _chains_to_case():
            for it in selected:
                cw = it.data(0, Qt.ItemDataRole.UserRole)
                ch = cw.data if hasattr(cw, "data") else None
                if isinstance(ch, dict):
                    self._add_chain_to_case(ch)
        act_case = menu.addAction(_icon("plus"), "Add to Case" if n == 1 else f"Add {n} Chains to Case")
        act_case.triggered.connect(_chains_to_case)

        menu.exec(self._tree_chains.viewport().mapToGlobal(pos))

    def _open_chain_events_tab(self, chain_items: list) -> None:
        """Open a new events tab containing all events from the selected chain(s)."""
        import uuid as _uuid

        # Extract chain dicts from the QTreeWidgetItems
        chains: list[dict] = []
        for item in chain_items:
            cw = item.data(0, Qt.ItemDataRole.UserRole)
            ch = cw.data if hasattr(cw, 'data') else None
            if isinstance(ch, dict):
                chains.append(ch)
        if not chains:
            return

        # ── Collect + deduplicate events ──────────────────────────────────────
        # Dedup key: (timestamp, event_id, computer, record_id)
        seen: set = set()
        events: list[dict] = []
        for ch in chains:
            for ev in ch.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                key = (
                    ev.get("timestamp", ""),
                    ev.get("event_id", 0),
                    ev.get("computer", ""),
                    ev.get("record_id", ""),
                )
                if key not in seen:
                    seen.add(key)
                    events.append(ev)

        if not events:
            QMessageBox.information(
                self, "No Events", "No events found in the selected chain(s)."
            )
            return

        # Sort chronologically
        from evtx_tool.core.time_window import ts_sort_key
        events.sort(key=lambda e: ts_sort_key(e.get("timestamp")))   # by instant (Gemini 4-10)

        # ── Tab label ─────────────────────────────────────────────────────────
        if len(chains) == 1:
            rule = chains[0].get("rule_name") or "Chain"
            short = rule if len(rule) <= 28 else rule[:26] + "\u2026"
            tab_label = f"\u26d3 {short}"
        else:
            tab_label = f"\u26d3 {len(chains)} Chains"

        # Unique synthetic key stored in _file_tabs (never matches a real filepath)
        tab_key = f"__chain__{_uuid.uuid4().hex}"

        # ── Build model + proxy + table ───────────────────────────────────────
        search_cache = [EventTableModel._build_search_str(ev) for ev in events]

        model = EventTableModel()
        proxy = EventFilterProxyModel()
        proxy.filter_failed.connect(self._on_jm_filter_failed)   # Gemini 3-07
        self._wire_filter_feedback(proxy)
        proxy.setSourceModel(model)

        table = self._create_configured_table(proxy)

        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        proxy.setDynamicSortFilter(False)
        table.setModel(None)

        model.set_events(events, search_cache=search_cache)
        # Build the advanced-search haystack in the background NOW.
        # Left until the first text search it froze the GUI for ~30 s
        # on 1.7M events.
        model.start_adv_cache_build()

        proxy.setDynamicSortFilter(False)
        table.setModel(proxy)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.selectionModel().selectionChanged.connect(self._on_row_selected)

        self._apply_default_col_widths(table)       # the model swap reset the header
        self._apply_col_visibility(table, self._visible_cols)

        proxy.setDynamicSortFilter(True)
        table.setUpdatesEnabled(True)

        # ── Add the tab ───────────────────────────────────────────────────────
        tab_idx = self._events_tab_widget.addTab(table, tab_label)

        # Tooltip: one line per chain + total count
        tooltip_parts: list[str] = []
        for ch in chains:
            sev = (ch.get("severity") or "?").upper()
            rn  = ch.get("rule_name") or "?"
            ec  = ch.get("event_count") or len(ch.get("events") or [])
            tooltip_parts.append(f"[{sev}] {rn}  ({ec} events)")
        tooltip_parts.append(f"\nTotal unique events: {len(events)}")
        self._events_tab_widget.setTabToolTip(tab_idx, "\n".join(tooltip_parts))

        # Close button — identical style to file-tab close buttons
        _btn_close = QPushButton("\u00d7")
        _btn_close.setFixedSize(16, 16)
        _btn_close.setStyleSheet(
            "QPushButton { color: #73571c; font-size: 12pt; font-weight: bold;"
            " border: none; background: transparent; padding: 0; margin: 0; }"
            "QPushButton:hover { color: #a01800; background: #f5e0dc; border-radius: 2px; }"
        )
        _btn_close.clicked.connect(
            lambda _=False, t=table: self._on_file_tab_close_requested(
                self._events_tab_widget.indexOf(t)
            )
        )
        self._events_tab_widget.tabBar().setTabButton(
            tab_idx,
            self._events_tab_widget.tabBar().ButtonPosition.RightSide,
            _btn_close,
        )

        # ── Store in _file_tabs so tab-change / close logic work normally ─────
        state = FileTabState(
            filepath=tab_key,
            display_name=tab_label,
            events=events,
            search_cache=search_cache,
            model=model,
            proxy=proxy,
            table=table,
        )
        self._file_tabs[tab_key] = state

        # Propagate any active session filter to this new proxy
        if self._proxy_model.has_session_filter():
            lid            = self._proxy_model.get_session_filter()
            computer       = self._proxy_model.get_session_filter_computer()
            scope_start_ts = self._proxy_model.get_session_filter_start_ts()
            scope_end_ts   = self._proxy_model.get_session_filter_end_ts()
            scope_end_incl = self._proxy_model.get_session_filter_end_inclusive()
            linked_lid     = self._proxy_model.get_session_linked_lid()
            if lid:
                # Use the atomic form so the new proxy's filter is fully
                # committed before its single invalidateFilter() call — avoids
                # the extra invalidation that the old two-step path caused.
                proxy.set_session_filter(
                    lid,
                    computer,
                    scope_start_ts,
                    scope_end_ts,
                    scope_end_incl,
                    linked_lid=linked_lid,
                )

        # ── Tab bar: must be visible so user can navigate between tabs ────────
        # In merged mode the bar is collapsed to save space; un-collapse it now.
        self._events_tab_widget.setBarCollapsed(False)

        # ── File tree: add an entry so the user can navigate back ─────────────
        tree_item = QTreeWidgetItem([tab_label])
        tree_item.setData(0, Qt.ItemDataRole.UserRole, tab_key)
        tree_item.setToolTip(0, "\n".join(tooltip_parts))
        _tf = tree_item.font(0)
        _tf.setBold(True)
        tree_item.setFont(0, _tf)
        self._add_tree_entry(tree_item)

        # Show the file-tree panel if it is hidden (e.g. merged mode)
        if not self._file_tree_panel.isVisible():
            self._file_tree_panel.setVisible(True)
            self._btn_tree_toggle.setEnabled(True)
            self._btn_tree_toggle.setChecked(True)
            self._events_content_splitter.setSizes([180, 800])

        # Switch to the new tab
        self._events_tab_widget.setCurrentIndex(tab_idx)

    # ── "Around this event" ───────────────────────────────────────────────────

    def _around_hosts(self, anchor: dict, scope: str):
        """(Computer names in scope or None for all hosts, display name, tooltip lines)."""
        from evtx_tool.core.host_identity import link_reason
        if scope == "all":
            return None, "All hosts", ["Hosts: all"]
        identity = self._host_identity()
        comp = str(anchor.get("computer") or "")
        group = identity.group_of(comp)
        names = set(group.members) | {comp}
        lines = [f"Hosts: {', '.join(repr(n) if not n.strip() else n for n in sorted(names))}"]
        for ln in group.links:
            lines.append(f"  {ln.a} = {ln.b}: "
                         + ("confirmed, " if ln.state == "confirmed" else "")
                         + link_reason(ln, apply_tz))
        if scope == "host+suggested":
            for ln in identity.suggestions_for(comp):
                # Only names on events: a suggested rename can point at a setup
                # name that no event carries, which would add nothing but a count.
                for end in (ln.a, ln.b):
                    if identity.knows(end):
                        names |= set(identity.group_of(end).members)
                lines.append(f"  {ln.a} = {ln.b}: suggested, {link_reason(ln, apply_tz)}")
            lines[0] = f"Hosts: {', '.join(repr(n) if not n.strip() else n for n in sorted(names))}"
        bad = getattr(identity, "unreadable_renames", 0)
        if bad:
            lines.append(f"  {bad} rename event{'s' if bad != 1 else ''} (EID 6011) could not "
                         f"be read or do not rename the computer that logged them, so names {'they' if bad != 1 else 'it'} would link may be missing")
        return names, group.display_name.strip() or "(unknown)", lines

    def _add_around_menu(self, menu, ev: dict, source) -> None:
        """Add "Around this event" to a table's context menu.

        *source* is the clicked table's proxy (Normal) or ArrowTableModel (JM):
        what "only events that pass the current filters" snapshots.
        """
        from evtx_tool.core.time_window import PRESETS, parse_event_ts
        menu.setToolTipsVisible(True)
        sub = menu.addMenu(_menu_icon("clock"), "Around this event")
        if parse_event_ts(ev.get("timestamp")) is None:
            sub.menuAction().setEnabled(False)
            sub.menuAction().setToolTip("This event has no readable timestamp.")
            return
        sub.setToolTipsVisible(True)
        scopes: list[tuple[str, str, str]] = []
        try:
            names, _d, lines = self._around_hosts(ev, "host")
            n = len(names)
            scopes.append(("host", f"On this host ({n} name{'s' if n != 1 else ''})",
                           "\n".join(lines)))
            s_names, _d, s_lines = self._around_hosts(ev, "host+suggested")
            k = len(s_names - names)
            if k:
                scopes.append(("host+suggested",
                               f"On this host + {k} suggested name{'s' if k != 1 else ''}",
                               "\n".join(s_lines)))
        except Exception as exc:
            _na = sub.addAction("On this host")
            _na.setEnabled(False)
            _na.setToolTip(f"This event's host names could not be worked out:\n{exc}")
        scopes.append(("all", "On all hosts", "Every host in the loaded events"))
        for scope, text, tip in scopes:
            sm = sub.addMenu(text)
            sm.menuAction().setToolTip(tip)
            for lbl, td in PRESETS:
                a = sm.addAction(lbl)
                a.triggered.connect(
                    lambda _=False, s=scope, d=td: self._around_from_menu(ev, d, d, s, source))
            c = sm.addAction("Custom…")
            c.triggered.connect(lambda _=False, s=scope: self._around_custom(ev, s, source))

    def _around_custom(self, ev: dict, scope: str, source) -> None:
        dlg = _AroundCustomDialog(self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        before, after = dlg.values()
        self._around_from_menu(ev, before, after, scope, source)

    def _around_from_menu(self, ev: dict, before, after, scope: str, source) -> None:
        choice = self._ask_around_filter_scope(source)
        if choice is None:
            return
        self._open_around_tab(ev, before, after, scope,
                              source if choice == "filtered" else None)

    def _ask_around_filter_scope(self, source) -> "str | None":
        """"all", "filtered" or None (cancelled).  Asked only when the clicked
        table has a filter on; otherwise the two answers are the same."""
        # A source that cannot say whether it is filtered gets the question:
        # answering "all" for it silently would ignore filters the analyst set.
        _probe = getattr(source, "has_any_filter_active", None)
        active = source is not None and (_probe is None or bool(_probe()))
        if not active:
            return "all"
        box = QMessageBox(self)
        box.setWindowTitle("Around This Event")
        box.setIcon(QMessageBox.Icon.Question)
        box.setText("This table has filters on. Which events should the new tab draw from?")
        b_all = box.addButton("Include all loaded events", QMessageBox.ButtonRole.AcceptRole)
        b_flt = box.addButton("Only events that pass the current filters",
                              QMessageBox.ButtonRole.AcceptRole)
        b_cancel = box.addButton(QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(b_all)
        box.setEscapeButton(b_cancel)
        box.raise_()
        box.activateWindow()
        box.exec()
        clicked = box.clickedButton()
        if clicked is b_all:
            return "all"
        if clicked is b_flt:
            return "filtered"
        return None

    def _global_filter_tabs(self) -> list:
        """Tabs a filter applied elsewhere (session, Remote Assistance, "filter
        to this computer") is pushed into.  Not around tabs: what they hold
        was fixed by the filter question when they were opened."""
        return [st for k, st in self._file_tabs.items() if not k.startswith("__around__")]

    def _global_filter_models(self) -> list:
        """JM per-file models a global filter is pushed into (not around tabs)."""
        return [m for m in getattr(self, "_jm_file_models", None) or []
                if not getattr(m, "_around_tab", False)]

    @staticmethod
    def _fmt_span(td) -> str:
        s = int(td.total_seconds())
        for unit, size in (("day", 86400), ("hour", 3600), ("min", 60)):
            if s and s % size == 0:
                n = s // size
                return f"{n} {unit}" + ("s" if n != 1 and unit != "min" else "")
        return f"{td.total_seconds():g} s"

    def _around_window_label(self, before, after) -> str:
        from evtx_tool.core.time_window import PRESETS
        if before == after:
            for lbl, td in PRESETS:
                if td == before:
                    return lbl
            return f"±{self._fmt_span(before)}"
        return f"-{self._fmt_span(before)}/+{self._fmt_span(after)}"

    def _open_around_tab(self, anchor: dict, before, after, scope: str,
                         filtered_from=None) -> None:
        """Open a tab of the events within [anchor - before, anchor + after].

        *scope*: "host" (every name of the anchor's machine), "host+suggested"
        (plus names only suggested to be the same machine) or "all".
        *filtered_from*: None for all loaded events, or the clicked table's
        proxy (Normal) / ArrowTableModel (JM), whose current rows are used.
        """
        import uuid as _uuid
        from evtx_tool.core.time_window import parse_event_ts, window_bounds
        a_dt = parse_event_ts(anchor.get("timestamp"))
        if a_dt is None:
            self._set_status("This event has no timestamp, so there is no window around it.")
            return
        try:
            start, end = window_bounds(a_dt, before, after)
        except OverflowError:
            # An event stamped near year 1 or 9999 (unusual, or tampered): the
            # window cannot be represented.  Say so; never clamp it silently
            # (Codex review-1 F5: the error used to escape the action).
            self._warn_blocking(
                "Around This Event",
                f"This event is stamped {anchor.get('timestamp')}. A window of "
                f"{before} before and {after} after it falls outside the dates "
                f"EventHawk can represent (years 1 to 9999), so no tab was opened.\n\n"
                f"A timestamp this close to the limit is unusual and may be worth "
                f"checking. A smaller window may still work.")
            return
        try:
            names, host_label, host_lines = self._around_hosts(anchor, scope)
        except Exception as exc:
            self._warn_blocking("Around This Event",
                                f"Could not work out this event's host names:\n{exc}")
            return
        _rid = anchor.get("record_id")
        try:
            _rid = int(_rid) if _rid is not None else None
        except (TypeError, ValueError):
            _rid = None
        anchor_key = (str(anchor.get("source_file") or ""), _rid)
        a_disp = apply_tz(anchor.get("timestamp"))
        # The anchor's date too: a collection spans months, and "17:53:08" alone
        # named no day (the table's own format, so it reads the same).
        label = (f"⏱ {host_label} {self._around_window_label(before, after)} "
                 f"{a_disp[:19]}")
        if filtered_from is None:
            source_line = "All loaded events"
        else:
            src_name = "All Events"
            for _st in self._file_tabs.values():
                if filtered_from is _st.proxy or filtered_from is _st.model:
                    src_name = _st.display_name
                    break
            source_line = (f"Filtered snapshot of '{src_name}'"
                           " (only events that passed its filters)")
        head = [
            f"Anchor: {apply_tz_exact(anchor.get('timestamp'))}  Event {anchor.get('event_id', '?')}"
            f"  {anchor.get('computer') or '(no computer)'}",
            f"  {anchor.get('source_file') or '?'}  record {_rid if _rid is not None else '?'}",
            f"Window: {apply_tz_exact(start.strftime('%Y-%m-%dT%H:%M:%S.%fZ'))}"
            f"  to  {apply_tz_exact(end.strftime('%Y-%m-%dT%H:%M:%S.%fZ'))}",
            *host_lines,
            source_line,
        ]
        tab_key = f"__around__{_uuid.uuid4().hex}"
        # A snapshot of a proxy over event dicts (Normal mode, or a chain tab
        # in JM) is built from those dicts; only Arrow sources go the JM way.
        _status_before = getattr(self, "_status_seq", 0)
        if self._hw_model is not None and not isinstance(filtered_from, EventFilterProxyModel):
            self._open_around_tab_jm(tab_key, label, head, anchor_key, a_dt, start, end,
                                     names, filtered_from)
        else:
            self._open_around_tab_normal(tab_key, label, head, anchor_key, a_dt, start, end,
                                         names, filtered_from)
        # Unless opening it said something that matters more ("Anchor event
        # is not in this tab; nearest event selected").
        if getattr(self, "_status_seq", 0) == _status_before:
            self._say_after(f"Around this event: {self._around_window_label(before, after)} "
                            f"of {a_disp[:19]} on {host_label}")

    @staticmethod
    def _around_counts_lines(n: int, no_ts: int, snapshot: bool) -> list[str]:
        lines = [f"{n:,} event{'s' if n != 1 else ''}"]
        if n == 0 and snapshot:
            lines[0] += (" (no event that passed the source tab's filters falls in"
                         " this window on these hosts)")
        lines.append(f"{no_ts:,} event{'s' if no_ts != 1 else ''} without a timestamp not included")
        return lines

    def _add_pivot_tab(self, tab_key: str, label: str, tooltip: str, table, state) -> int:
        """Add a pivot tab (with close button and file-tree entry) and show it."""
        # Its model was swapped in while loading, which reset the header: the
        # Around tab showed every column at 100 px (Timestamp cut to "17:4…").
        self._apply_default_col_widths(table)
        tab_idx = self._events_tab_widget.addTab(table, label)
        self._events_tab_widget.setTabToolTip(tab_idx, tooltip)
        _btn_close = self._make_tab_close_button(
            lambda _=False, t=table: self._on_file_tab_close_requested(
                self._events_tab_widget.indexOf(t)
            )
        )
        self._events_tab_widget.tabBar().setTabButton(
            tab_idx, self._events_tab_widget.tabBar().ButtonPosition.RightSide, _btn_close,
        )
        self._file_tabs[tab_key] = state
        self._events_tab_widget.setBarCollapsed(False)
        tree_item = QTreeWidgetItem([label])
        tree_item.setData(0, Qt.ItemDataRole.UserRole, tab_key)
        tree_item.setToolTip(0, tooltip)
        _tf = tree_item.font(0)
        _tf.setBold(True)
        tree_item.setFont(0, _tf)
        self._add_tree_entry(tree_item)
        if not self._file_tree_panel.isVisible():
            self._file_tree_panel.setVisible(True)
            self._btn_tree_toggle.setEnabled(True)
            self._btn_tree_toggle.setChecked(True)
            self._events_content_splitter.setSizes([180, 800])
        self._events_tab_widget.setCurrentIndex(tab_idx)
        return tab_idx

    @staticmethod
    def _select_and_centre(table, row: int) -> None:
        idx = table.model().index(row, 0)
        table.selectRow(row)
        table.scrollTo(idx, QAbstractItemView.ScrollHint.PositionAtCenter)

    def _open_around_tab_normal(self, tab_key, label, head, anchor_key, a_dt, start, end,
                                names, filtered_from) -> None:
        from evtx_tool.core.time_window import parse_event_ts, window_test
        test = window_test(start, end)
        if filtered_from is None:
            src = self._event_model
            if len(src._events) == len(self._events) and len(src._search_cache) == len(src._events):
                pairs = zip(src._events, src._search_cache)
            else:
                pairs = ((e, None) for e in self._events)
        else:
            _src = filtered_from.sourceModel()
            pairs = []
            for r in range(filtered_from.rowCount()):
                sr = filtered_from.mapToSource(filtered_from.index(r, 0)).row()
                pairs.append((_src.get_event(sr), _src.get_search_str(sr)))
        matched: list[dict] = []
        cache: list = []
        no_ts = 0
        for e, sc in pairs:
            if e is None:
                continue
            if names is not None and str(e.get("computer") or "") not in names:
                continue
            ok = test(e.get("timestamp"))
            if ok is None:
                no_ts += 1
            elif ok:
                matched.append(e)
                cache.append(sc)
        from evtx_tool.core.time_window import ts_sort_key
        order = sorted(range(len(matched)), key=lambda i: ts_sort_key(matched[i].get("timestamp")))
        if order != list(range(len(matched))):
            matched = [matched[i] for i in order]
            cache = [cache[i] for i in order]
        search_cache = ([c if c is not None else EventTableModel._build_search_str(e)
                         for e, c in zip(matched, cache)])

        model = EventTableModel()
        proxy = EventFilterProxyModel()
        proxy.filter_failed.connect(self._on_jm_filter_failed)   # Gemini 3-07
        self._wire_filter_feedback(proxy)
        proxy.setSourceModel(model)
        table = self._create_configured_table(proxy)
        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        proxy.setDynamicSortFilter(False)
        table.setModel(None)
        model.set_events(matched, search_cache=search_cache)
        model.start_adv_cache_build()
        table.setModel(proxy)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.selectionModel().selectionChanged.connect(self._on_row_selected)
        self._apply_col_visibility(table, self._visible_cols)
        proxy.setDynamicSortFilter(True)
        table.setUpdatesEnabled(True)

        tooltip = "\n".join(head + self._around_counts_lines(
            len(matched), no_ts, filtered_from is not None))
        state = FileTabState(filepath=tab_key, display_name=label, events=matched,
                             search_cache=search_cache, model=model, proxy=proxy, table=table)
        self._add_pivot_tab(tab_key, label, tooltip, table, state)

        if not matched:
            return
        row = next((i for i, e in enumerate(matched)
                    if (str(e.get("source_file") or ""), e.get("record_id")) == anchor_key), None)
        nearest = row is None
        if nearest:
            row = min(range(len(matched)), key=lambda i: (
                abs((parse_event_ts(matched[i].get("timestamp")) or a_dt) - a_dt)))
        self._select_and_centre(table, proxy.mapFromSource(model.index(row, 0)).row())
        if nearest:
            self._set_status("Anchor event is not in this tab; nearest event selected.")

    def _open_around_tab_jm(self, tab_key, label, head, anchor_key, a_dt, start, end,
                            names, filtered_from) -> None:
        import duckdb
        from evtx_tool.core.time_window import jm_bound
        from evtx_tool.gui.heavyweight_model import ArrowTableModel
        src_table = (self._hw_model._full_table if filtered_from is None
                     else getattr(filtered_from, "_display_table", None))
        if src_table is None:
            self._warn_blocking("Around This Event", "The source table is no longer loaded.")
            return
        if filtered_from is not None and "row_id" in src_table.schema.names:
            # The filter thread take()s rows by row_id, which numbers the FULL
            # table.  A snapshot is a subset in another order, so its own rows
            # must be renumbered or the tab shows other events entirely.
            import pyarrow as pa
            src_table = src_table.set_column(
                src_table.schema.get_field_index("row_id"), "row_id",
                pa.array(range(len(src_table)), type=pa.uint32()))
        win_sql = "timestamp_utc BETWEEN ? AND ?"
        win_params = [jm_bound(start), jm_bound(end)]
        host_sql, host_params = "", []
        if names is not None:
            ordered = sorted(names)
            host_sql = f"computer IN ({', '.join('?' * len(ordered))})"
            host_params = ordered
            if "" in names or any(not n.strip() for n in names):
                host_sql = f"({host_sql} OR computer IS NULL)"
        # Count first, on a connection of our own: the model's filter thread
        # falls back to showing EVERY row on a query error, which here would
        # look like a window full of unrelated events.
        con = duckdb.connect()
        try:
            con.register("around_src", src_table)
            n_in, no_ts = con.execute(
                f"SELECT count(*) FILTER (WHERE {win_sql}), "
                f"count(*) FILTER (WHERE timestamp_utc IS NULL) FROM around_src"
                + (f" WHERE {host_sql}" if host_sql else ""),
                win_params + host_params,
            ).fetchone()
        except Exception as exc:
            self._warn_blocking("Around This Event",
                                f"Could not select the events around this event:\n{exc}")
            return
        finally:
            con.close()

        model = ArrowTableModel(
            src_table,
            parquet_dir=self._hw_db_path or "",
            fixed_where=win_sql + (f" AND {host_sql}" if host_sql else ""),
            fixed_params=win_params + host_params,
            parent=self,
        )
        model._around_tab = True     # global filters are not pushed into it
        if getattr(self, "_jm_file_models", None) is None:
            self._jm_file_models = []
        self._jm_file_models.append(model)
        self._around_anchor_pending[tab_key] = (anchor_key, jm_bound(a_dt))
        model.busy_finished.connect(lambda k=tab_key: self._select_around_anchor_jm(k))

        view = self._create_configured_table(model)
        view.horizontalHeader().setSortIndicatorShown(False)
        self._apply_col_visibility(view, self._visible_cols)
        view.selectionModel().selectionChanged.connect(self._on_hw_row_selected)
        model.busy_started.connect(self._on_hw_filter_busy_started)
        model.busy_finished.connect(self._on_hw_filter_busy_finished)
        self._connect_jm_model_signals(model)

        tooltip = "\n".join(head + self._around_counts_lines(
            int(n_in), int(no_ts), filtered_from is not None))
        state = FileTabState(filepath=tab_key, display_name=label, events=[], search_cache=[],
                             model=model, proxy=_JMProxyShim(model), table=view)
        self._add_pivot_tab(tab_key, label, tooltip, view, state)

    def _select_around_anchor_jm(self, tab_key: str) -> None:
        """First load of a JM around tab: select and centre the anchor row."""
        pend = self._around_anchor_pending.pop(tab_key, None)
        st = self._file_tabs.get(tab_key)
        if pend is None or st is None or st.model._display_table is None:
            return
        (sf, rid), ts_jm = pend
        row = st.model.find_row(sf, rid) if rid is not None else None
        nearest = row is None
        if nearest:
            row = st.model.nearest_row(ts_jm)
        if row is not None:
            self._select_and_centre(st.table, row)
            if nearest:
                self._set_status("Anchor event is not in this tab; nearest event selected.")

    # =========================================================================
    # EXPORT
    # =========================================================================

    def _on_export_clicked(self) -> None:
        """Show the export scope chooser and drive the appropriate export path."""
        # Juggernaut Mode: delegate immediately (its own scope dialog)
        if self._hw_model is not None:
            return self._export_juggernaut()
        if not self._events:
            QMessageBox.information(self, "Nothing to Export", "Parse some events first.")
            return

        # Build the list of available source files for "Specific files" option
        _groups = self._export_source_groups()
        all_file_paths = list(_groups.keys())

        dlg = _ExportScopeDialog(
            all_file_paths=all_file_paths,
            active_file=self._active_file_tab,
            view_mode=self._view_mode,
            total_events=len(self._events),
            parent=self,
            view_filtered=self._active_proxy.rowCount() < self._active_proxy.sourceModel().rowCount(),
        )
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        scope = dlg.selected_scope()   # "view" | "combined" | "separate" | "specific"
        specific_files = dlg.selected_files()  # set[str] — only used when scope="specific"
        fmt = dlg.selected_format()    # chosen in the dialog, valid for this scope

        # ── Export All Separate ────────────────────────────────────────────
        if scope == "separate":
            self._export_separate(all_file_paths, _groups, fmt=fmt)
            return
        if scope == "specific" and dlg.specific_separate():
            self._export_separate(sorted(specific_files), _groups, fmt=fmt)
            return

        # ── Resolve events for the other scopes ───────────────────────────
        if scope == "view":
            # Collect only the rows currently visible through the proxy filter
            _proxy = self._active_proxy
            export_events = [
                ev for i in range(_proxy.rowCount())
                if (ev := _proxy.get_source_event(i)) is not None
            ]
            export_label  = (
                os.path.basename(self._active_file_tab)
                if self._active_file_tab else "Current View"
            )
            export_attack = self._derive_attack_summary(export_events)
            export_iocs   = None
            export_chains = None          # not correlated for this subset: the PDF says n/a
        elif scope == "specific":
            export_events = []
            for fp in specific_files:
                data = _groups.get(fp)
                if data:
                    export_events.extend(data["events"])
            # One time line, as "All files combined" is: concatenating file by
            # file left the files' events in blocks (Gemini audit 6-16).
            from evtx_tool.core.time_window import ts_sort_key
            export_events.sort(key=lambda e: (ts_sort_key(e.get("timestamp")), e.get("source_file") or "",
                                              e.get("record_id") or 0))
            names = ", ".join(os.path.basename(fp) for fp in sorted(specific_files))
            export_label  = f"Selected Files ({len(specific_files)})"
            export_attack = self._derive_attack_summary(export_events)
            export_iocs   = None
            export_chains = None
        else:  # combined
            export_events = self._events
            export_label  = f"All Files ({len(self._events):,} events)"
            export_attack = self._attack_summary
            export_iocs   = self._iocs
            export_chains = self._chains if getattr(self, "_chains_ran", False) else None

        if not export_events:
            QMessageBox.information(self, "Nothing to Export",
                                    "No events found for the selected scope.")
            return
        _cc = self._export_custom_columns()
        if _cc:
            # The custom columns of the tab the export was started from, in
            # every scope (spec R-7); events outside a column's filter get "".
            from evtx_tool.core.custom_columns import with_custom_columns
            export_events = with_custom_columns(export_events, _cc)

        path, fmt = _export_save_path(self, f"Export Events — {export_label}", fmt,
                                      dlg.available_formats())
        if not path:
            return

        try:
            from evtx_tool.output.exporters import export
            count = export(
                export_events, path, None,
                attack_summary=export_attack,
                iocs=export_iocs,
                chains=export_chains,
            )
            QMessageBox.information(
                self, "Exported",
                f"Exported {count:,} events to:\n{path}"
            )
        except Exception as exc:
            logger.exception("Event export failed: %s", path)
            QMessageBox.critical(self, "Export Failed", str(exc))

    def _export_source_groups(self) -> dict:
        """{source file: {"events": [...]}} for the export scopes, in any view.

        The per-file map is filled only when the view is Separate; in the
        merged view it is empty, so "All files separate" wrote 0 files and
        "Specific files" had nothing to offer (Codex audit-5b
        A5B-MERGED-EXPORT: 0 of 36 files, 0 of 130,889 events).  Group the
        loaded events by their source instead, in load order, and list every
        parsed file, as the Separate view does."""
        if self._per_file_data:
            return self._per_file_data
        groups: dict = {}
        for ev in self._events or []:
            groups.setdefault(ev.get("source_file", "unknown"), {"events": []})["events"].append(ev)
        for fp in getattr(self, "_last_parsed_files", None) or []:
            groups.setdefault(fp, {"events": []})
        return groups

    def _export_separate(self, file_paths: list[str], groups: dict | None = None,
                         fmt: str | None = None) -> None:
        """Export each source file to its own output file (user picks the output folder).

        *fmt* is the format chosen in the Export dialog; called without one
        (an older caller) it asks, from the same list as before.
        """
        if groups is None:
            groups = self._per_file_data
        out_dir = QFileDialog.getExistingDirectory(
            self, "Select Output Folder for Separate Exports"
        )
        if not out_dir:
            return

        if fmt is None:
            from PySide6.QtWidgets import QInputDialog
            fmt, ok = QInputDialog.getItem(
                self, "Export Format", "Choose output format:",
                ["CSV", "JSON", "HTML", "XML"], 0, False
            )
            if not ok:
                return
        ext = fmt.lower()

        try:
            from evtx_tool.output.exporters import export
            exported_files = 0
            total_events = 0
            sources = [fp for fp in file_paths
                       if (groups.get(fp) or {}).get("events")]
            out_paths = _separate_export_paths(sources, out_dir, ext)
            _cc = self._export_custom_columns()
            from evtx_tool.core.custom_columns import with_custom_columns
            written: list = []
            for fp in sources:
                out_path = out_paths[fp]
                _evs = groups[fp]["events"]
                count = export(with_custom_columns(_evs, _cc) if _cc else _evs, out_path, None)
                total_events += count
                exported_files += 1
                written.append((fp, count))
                logger.info("Separate export: %d event(s) from %s -> %s", count, fp, out_path)

            renamed = [os.path.basename(p) for fp, p in out_paths.items()
                       if os.path.splitext(os.path.basename(p))[0]
                       != os.path.splitext(os.path.basename(fp))[0]]
            _listing = _written_files_list(written, out_paths)
            _inline = len(written) <= _SUMMARY_INLINE_FILES
            _text = (
                f"Exported {total_events:,} events across {exported_files} files to:\n{out_dir}"
                + (f"\n\nFiles written:\n{_listing}" if _inline else
                   f"\n\nFiles written: {len(written)} -- every one is listed under Show Details.")
                + ("\n\nNamed differently from their source (the same file name in two "
                   "folders, or a file already in the output folder): " + ", ".join(renamed)
                   if renamed else "")
                + ("\n\nNo events, so no file written: "
                   + ", ".join(fp for fp in file_paths if fp not in out_paths)
                   if any(fp not in out_paths for fp in file_paths) else "")
            )
            if _inline:
                QMessageBox.information(self, "Exported", _text)
            else:
                self._warn_blocking("Exported", _text, icon=QMessageBox.Icon.Information,
                                    detail=_listing)
        except Exception as exc:
            logger.exception("Per-file export failed: %s", out_dir)
            QMessageBox.critical(self, "Export Failed", str(exc))

    def _export_juggernaut(self) -> None:
        """Export from the Arrow table in Juggernaut Mode.

        Same scope chooser as Normal mode: the current view, all files
        combined, one file per source, or specific files as one file or one
        file per EVTX.  It used to write only the active tab's view, so
        "Specific files" existed in Normal mode only.
        """
        if self._hw_model is None:
            QMessageBox.information(self, "Nothing to Export", "No Juggernaut data loaded.")
            return
        # Use the active per-file model if a per-file tab is open, so the view
        # export is scoped to that file's events (including its fixed filter).
        _active_fp   = getattr(self, "_active_file_tab", None)
        _file_state  = self._file_tabs.get(_active_fp) if _active_fp else None
        _export_model = _file_state.model if _file_state else self._hw_model
        full = self._hw_model._full_table
        import pyarrow.compute as _pc
        counts = {str(r["values"]): int(r["counts"])
                  for r in _pc.value_counts(full["source_file"]).to_pylist()
                  if r["values"] is not None}
        all_files = sorted(counts)
        scope_dlg = _ExportScopeDialog(
            all_file_paths=all_files, active_file=_active_fp,
            view_mode=self._view_mode, total_events=len(full), parent=self,
            backend="jm",
            view_filtered=bool(getattr(_export_model, "has_filter", lambda: False)()),
        )
        if scope_dlg.exec() != QDialog.DialogCode.Accepted:
            return
        scope = scope_dlg.selected_scope()
        chosen = sorted(scope_dlg.selected_files())
        fmt = scope_dlg.selected_format()
        if scope == "separate" or (scope == "specific" and scope_dlg.specific_separate()):
            self._export_juggernaut_separate(all_files if scope == "separate" else chosen,
                                             counts, fmt=fmt)
            return

        from evtx_tool.gui.heavyweight_model import ArrowTableModel as _ATM
        if scope == "view":
            if not isinstance(_export_model, _ATM):
                QMessageBox.information(
                    self, "Export",
                    "This tab holds events copied from a chain (a chain tab, or an "
                    "Around tab made from one), which Juggernaut export cannot read. "
                    "Export from the All Events tab, a file tab or another Around tab "
                    "instead.")
                return
            # Export exactly the rows the view shows: the model's own filtered
            # result.  Re-running only its SQL WHERE missed the full-text and
            # field-condition phases, which run over the Parquet shards: with a
            # text search, CSV/JSON wrote every event and HTML/XML the right
            # number of the wrong ones (Codex FO-9).
            if _export_model.filter_pending() or _export_model._display_table is None:
                QMessageBox.information(
                    self, "Export",
                    "The filter is still being applied. Export again when the view "
                    "has finished updating.")
                return
            table = _export_model._display_table
            where_sql, params = "1=1", []
            total = len(table)
            order_model = _export_model
        elif scope == "specific":
            table = full
            where_sql = f"source_file IN ({', '.join('?' for _ in chosen)})"
            params = list(chosen)
            total = sum(counts.get(f, 0) for f in chosen)
            order_model = self._hw_model
        else:  # combined
            table, where_sql, params, total = full, "1=1", [], len(full)
            order_model = self._hw_model
        if total == 0:
            QMessageBox.information(self, "Nothing to Export",
                                    "No events match the current filters.")
            return
        path, ext = _export_save_path(
            self, f"Export Events — ⚡ Juggernaut ({total:,} events)", fmt,
            scope_dlg.available_formats())
        if not path:
            return
        row_limit = self._jm_export_row_limit(total, ext)
        if row_limit is None:
            return

        def _done(result) -> None:
            kind = result[0]
            if kind == "ok":
                self._warn_blocking("Exported", f"Exported {result[1]:,} events to:\n{result[2]}",
                                    icon=QMessageBox.Icon.Information)
            elif kind == "cancelled":
                self._warn_blocking(
                    "Export Cancelled",
                    "Export was cancelled and the partial file was deleted.\n\n"
                    "A truncated export is not written, so it can never be "
                    "mistaken for the complete set.",
                    icon=QMessageBox.Icon.Information,
                )
            else:
                self._warn_blocking("Export Failed", result[1], icon=QMessageBox.Icon.Critical)
        self._run_jm_export(table, where_sql, params, self._jm_export_order(order_model),
                            path, ext, row_limit, total, _done)

    @staticmethod
    def _jm_export_order(model) -> str:
        # ALWAYS append a unique (source_file, record_id) tiebreaker:
        #  1. same-timestamp rows export in deterministic, reproducible order;
        #  2. the HTML/XML path paginates with LIMIT/OFFSET — without a
        #     total order, ties spanning a batch boundary can be DUPLICATED
        #     or SKIPPED between batches (rows silently lost from exports).
        direction = "ASC" if model._sort_asc else "DESC"
        return (f"{model._sort_col} {direction}, "
                f"source_file {direction}, record_id {direction}")

    def _export_custom_columns(self) -> list:
        """The custom columns of the tab in front, for an export started there."""
        return list(getattr(self._custom_cols_model(), "custom_columns", lambda: [])())

    def _jm_export_row_limit(self, total: int, ext: str) -> "int | None":
        """Rows to write, or None if the user declined the HTML/XML cap.

        The row-cap prompt must be answered before a worker starts — it is the
        last thing on the export path that needs the user."""
        if ext in ("csv", "json"):
            return total
        _HTML_XML_MAX = 100_000
        if total <= _HTML_XML_MAX:
            return total
        reply = QMessageBox.question(
            self, "Large Export — Memory Safety Cap",
            f"<b>{total:,} events</b> matched the current filter.<br><br>"
            f"HTML/XML export is capped at <b>{_HTML_XML_MAX:,} rows</b> "
            f"to prevent out-of-memory crashes<br>"
            f"(browsers/editors cannot handle millions of rows either).<br><br>"
            f"Export the first <b>{_HTML_XML_MAX:,} rows</b>?<br>"
            f"<i>Use CSV or JSON for the full dataset — no row limit.</i>",
            QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel,
        )
        if reply != QMessageBox.StandardButton.Ok:
            return None
        return _HTML_XML_MAX

    def _run_jm_export(self, table, where_sql, params, order_sql, path, ext,
                       row_limit, total, on_done) -> None:
        """Run one Juggernaut export on a worker with a cancellable progress
        dialog; *on_done* gets ("ok", count, path), ("cancelled",) or
        ("failed", message)."""
        try:
            _shard_paths = self._hw_model._get_shard_paths()
        except Exception:
            _shard_paths = []
        # Cancellable progress instead of a frozen window.  The export reads a
        # shared immutable Arrow table, so running it on a worker is safe.
        dlg = QProgressDialog(
            f"Exporting {total:,} events…", "Cancel", 0,
            max(1, min(total, row_limit)), self,
        )
        dlg.setWindowTitle("Exporting")
        dlg.setWindowModality(Qt.WindowModality.WindowModal)
        dlg.setMinimumDuration(400)   # don't flash for small exports
        dlg.setAutoClose(False)
        dlg.setAutoReset(False)
        worker = _JMExportWorker(
            table, _shard_paths, where_sql, params,
            order_sql, path, ext, row_limit, parent=self,
            custom_columns=self._export_custom_columns(),
        )
        self._jm_export_worker = worker   # keep a reference; QThread must outlive run()

        def _on_progress(n: int) -> None:
            dlg.setValue(min(n, dlg.maximum()))
            dlg.setLabelText(f"Exporting… {n:,} of {total:,} events")

        def _on_ok(count: int, out_path: str) -> None:
            dlg.close()
            on_done(("ok", count, out_path))

        def _on_failed(msg: str) -> None:
            dlg.close()
            on_done(("cancelled",) if msg == "__cancelled__" else ("failed", msg))
        worker.progress.connect(_on_progress)
        worker.finished_ok.connect(_on_ok)
        worker.failed.connect(_on_failed)
        dlg.canceled.connect(worker.cancel)
        worker.start()

    def _export_juggernaut_separate(self, files: list, counts: dict,
                                    fmt: str | None = None) -> None:
        """One output per source file, written one after another.

        Files with no events are named in the summary instead of being written
        empty; if one export fails or is cancelled the rest are not started
        and the summary says exactly which files were and were not written.
        """
        out_dir = QFileDialog.getExistingDirectory(
            self, "Select Output Folder for Separate Exports"
        )
        if not out_dir:
            return
        if fmt is None:
            from PySide6.QtWidgets import QInputDialog
            fmt, ok = QInputDialog.getItem(
                self, "Export Format", "Choose output format:",
                ["CSV", "JSON", "HTML", "XML"], 0, False
            )
            if not ok:
                return
        ext = fmt.lower()
        sources = [f for f in files if counts.get(f, 0) > 0]
        empty = [f for f in files if counts.get(f, 0) == 0]
        biggest = max((counts[f] for f in sources), default=0)
        cap = self._jm_export_row_limit(biggest, ext)
        if cap is None:
            return
        out_paths = _separate_export_paths(sources, out_dir, ext)
        order_sql = self._jm_export_order(self._hw_model)
        full = self._hw_model._full_table
        written: list = []

        def _summary(stop: "tuple | None") -> None:
            renamed = [os.path.basename(p) for fp, p in out_paths.items()
                       if os.path.splitext(os.path.basename(p))[0]
                       != os.path.splitext(os.path.basename(fp))[0]]
            total_events = sum(c for _f, c in written)
            text = f"Exported {total_events:,} events across {len(written)} files to:\n{out_dir}"
            _listing = _written_files_list(written, out_paths)
            _inline = len(written) <= _SUMMARY_INLINE_FILES
            if written:
                text += (f"\n\nFiles written:\n{_listing}" if _inline else
                         f"\n\nFiles written: {len(written)} -- every one is listed under Show Details.")
            if renamed:
                text += ("\n\nNamed differently from their source (the same file name in two "
                         "folders, or a file already in the output folder): " + ", ".join(renamed))
            if empty:
                text += "\n\nNo events, so no file written: " + ", ".join(empty)
            if stop is not None:
                done = {f for f, _c in written}
                text += (f"\n\nStopped ({'cancelled' if stop[0] == 'cancelled' else stop[1]}). "
                         "Not written: " + ", ".join(f for f in sources if f not in done))
            self._warn_blocking("Exported" if stop is None else "Export Stopped", text,
                                icon=(QMessageBox.Icon.Information if stop is None
                                      else QMessageBox.Icon.Warning),
                                detail=None if _inline else _listing)

        def _step(i: int) -> None:
            if i == len(sources):
                _summary(None)
                return
            fp = sources[i]

            def _done(result, fp=fp) -> None:
                if result[0] == "ok":
                    written.append((fp, result[1]))
                    logger.info("Separate export: %d event(s) from %s -> %s",
                                result[1], fp, result[2])
                    _step(i + 1)
                else:
                    _summary(result)
            self._run_jm_export(full, "source_file = ?", [fp], order_sql, out_paths[fp],
                                ext, min(cap, counts[fp]), counts[fp], _done)
        _step(0)

    # =========================================================================
    # CLEAR
    # =========================================================================
    # LEFT PANEL COLLAPSE / EXPAND
    # =========================================================================

    # Below this window width the side panel folds away once events are
    # loaded: on a laptop screen the table needs the room more than the
    # set-up controls, which are done with by then.  The fold is not saved.
    # Fold after a parse only when the events really need the room: 1500 folded
    # it on every non-maximised window of a 1536 px laptop screen.
    _FOLD_PANEL_BELOW_WIDTH = 1240
    _RAIL_WIDTH = 24                # the toggle strip; all that shows when folded
    _PANEL_OPEN_MIN_WIDTH = 276 + _RAIL_WIDTH

    def _fold_panel_for_room(self) -> None:
        if self._panel_open and self.width() < self._FOLD_PANEL_BELOW_WIDTH:
            self._toggle_left_panel(persist=False)
            self.statusBar().showMessage(
                "Side panel folded to give the events more room \u2014 "
                "the arrow at the left edge brings it back", 8000)

    def _sync_panel_toggle_icon(self) -> None:
        from .icons import set_icon
        set_icon(self._btn_panel_toggle,
                 "chevron-left" if self._panel_open else "chevron-right",
                 "text_dim" if self._panel_open else "accent", size=12 if self._panel_open else 16)
        self._btn_panel_toggle.setToolTip(
            "Hide the side panel" if self._panel_open
            else "Show the side panel (files, profiles, Parse)")

    def _toggle_left_panel(self, persist: bool = True) -> None:
        """
        Animate the WRAPPER's maximumWidth so the QSplitter redistributes
        freed space to the right panel automatically.
        Collapse target = 16 px (button only). Expand target = stored width.
        State is persisted via QSettings so it survives app restarts, unless
        *persist* is False (the automatic fold, see _fold_panel_for_room).
        """
        wrapper = self._left_panel_wrapper

        if self._panel_open:
            # ── Collapsing ────────────────────────────────────────────────
            # Snapshot the full wrapper width so we can restore it later
            self._panel_stored_width = max(wrapper.width(), self._PANEL_OPEN_MIN_WIDTH)
            start_val = self._panel_stored_width
            end_val   = self._RAIL_WIDTH   # collapse to the toggle strip
            wrapper.setMinimumWidth(self._RAIL_WIDTH)
        else:
            # ── Expanding ─────────────────────────────────────────────────
            start_val = self._RAIL_WIDTH
            end_val   = self._panel_stored_width
            self._left_panel_scroll.setVisible(True)    # contents back before it slides open

        self._panel_open = not self._panel_open
        self._sync_panel_toggle_icon()

        anim = QPropertyAnimation(wrapper, b"maximumWidth")
        anim.setDuration(220)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.setStartValue(start_val)
        anim.setEndValue(end_val)

        if self._panel_open:
            # After expanding, lift the hard cap so the splitter handle
            # remains freely draggable to resize the panel
            def _opened(w=wrapper):
                w.setMaximumWidth(16_777_215)
                w.setMinimumWidth(self._PANEL_OPEN_MIN_WIDTH)
            anim.finished.connect(_opened)
        else:
            # Folded, the strip belongs to the arrow alone: the panel's own
            # controls were squeezed into it, poked through at the edge and
            # pushed the arrow half out of sight.
            def _folded():
                if not self._panel_open:
                    self._left_panel_scroll.setVisible(False)
            anim.finished.connect(_folded)

        anim.start()
        self._panel_anim = anim  # keep reference alive (prevent GC)

        if persist:
            QSettings("EventHawk", "GUI").setValue(
                "left_panel_open", self._panel_open
            )

    def _restore_panel_state(self) -> None:
        """
        Called once, ~50 ms after the window is shown, to restore the
        panel's open/collapsed state that was saved in the last session.
        Applies instantly (no animation) so the user doesn't see a flash.
        Also sizes the detail / analysis strip to the window: 300 px of a
        short laptop screen left the events table about a dozen rows.
        """
        rs = getattr(self, "_right_splitter", None)
        if rs is not None and rs.height() > 0 and not getattr(self, "_right_split_restored", False):
            total = sum(rs.sizes()) or rs.height()
            bottom = min(320, max(200, int(total * 0.38)))
            rs.setSizes([total - bottom, bottom])
        was_open = QSettings("EventHawk", "GUI").value(
            "left_panel_open", True, type=bool
        )
        if not was_open:
            wrapper = self._left_panel_wrapper
            # Snapshot the settled geometry before collapsing
            self._panel_stored_width = max(wrapper.width(), self._PANEL_OPEN_MIN_WIDTH)
            wrapper.setMinimumWidth(self._RAIL_WIDTH)
            wrapper.setMaximumWidth(self._RAIL_WIDTH)   # collapse to the toggle strip instantly
            self._left_panel_scroll.setVisible(False)
            self._panel_open = False
            self._sync_panel_toggle_icon()

    # =========================================================================
    # POWERSHELL FORENSIC EXTRACTION
    # =========================================================================

    def _on_ps_extract(self) -> None:
        """Launch PowerShell forensic artifact extraction in a background thread."""
        from .ps_worker import PSWorker

        # Guard: don't launch if already running
        if getattr(self, "_ps_worker", None) is not None and self._ps_worker.isRunning():
            return

        evtx_files, _unresolved = self._collect_files_report()
        if _unresolved:
            # Same never-silent handling as the main parse: name any entry that
            # matched no .evtx rather than just saying "No Files".
            QMessageBox.warning(
                self, "Some paths matched no EVTX files",
                "These entries did not resolve to any .evtx file and were "
                "skipped:\n\n" + "\n".join(_unresolved[:15])
                + ("\n…" if len(_unresolved) > 15 else ""),
            )
        if not evtx_files:
            if self._file_list.count() == 0:
                QMessageBox.information(
                    self, "No Files",
                    "Add EVTX files to the file list first, then click PowerShell History."
                )
            return

        output_dir = QFileDialog.getExistingDirectory(
            self, "Choose Output Directory for PowerShell History", ""
        )
        if not output_dir:
            return

        # Build progress dialog with cancel support
        self._ps_dlg = _PSProgressDialog(parent=self)
        self._ps_dlg.cancel_requested.connect(self._on_ps_cancel)
        self._ps_dlg.show()

        self._ps_worker = PSWorker(evtx_files, output_dir, parent=self)
        self._ps_worker.progress.connect(self._on_ps_progress)
        self._ps_worker.extraction_done.connect(self._on_ps_finished)
        self._ps_worker.extraction_error.connect(self._on_ps_error)
        self._act_ps_extract.setEnabled(False)
        self._ps_worker.start()
        self._ps_output_dir = output_dir

    def _on_ps_cancel(self) -> None:
        """Handle cancel request from progress dialog."""
        worker = getattr(self, "_ps_worker", None)
        if worker is not None and worker.isRunning():
            worker.request_cancel()

    @Slot(str, float)
    def _on_ps_progress(self, step: str, pct: float) -> None:
        dlg = getattr(self, "_ps_dlg", None)
        if dlg is None:
            return
        dlg.set_step(step)
        if pct < 0:
            dlg.set_indeterminate(True)
        else:
            dlg.set_indeterminate(False)
            dlg.set_value(int(pct * 100))

    def _cleanup_ps_worker(self) -> None:
        """Wait for PS worker thread to finish and schedule its deletion."""
        worker = getattr(self, "_ps_worker", None)
        if worker is not None:
            worker.wait()
            worker.deleteLater()
            self._ps_worker = None

    @Slot(dict)
    def _on_ps_finished(self, summary: dict) -> None:
        dlg = getattr(self, "_ps_dlg", None)
        if dlg:
            dlg.force_close()
            self._ps_dlg = None

        self._act_ps_extract.setEnabled(True)
        self._cleanup_ps_worker()

        # If extraction was cancelled, show a brief message
        if summary.get("cancelled"):
            _rm = summary.get("partial_files_removed", 0)
            self._warn_blocking("PowerShell History", "Extraction cancelled."
                                + (f"\n\nThe {_rm} file(s) it had written so far were removed, so no "
                                   "partial extraction is left." if _rm else ""),
                                icon=QMessageBox.Icon.Information)
            return

        # The extractor may have written into a new subfolder (the chosen one
        # held an earlier extraction; Gemini audit 9-12).
        output_dir = summary.get("output_dir") or getattr(self, "_ps_output_dir", "")

        ps_events  = summary.get("total_ps_events", 0)
        blocks     = summary.get("script_blocks", 0)
        sessions   = summary.get("sessions", 0)
        ghosts     = summary.get("sessions_without_metadata", 0)
        partial    = summary.get("partial_blocks", 0)
        safety_net = summary.get("safety_net", 0)
        errors     = summary.get("parse_errors", 0)

        msg = (
            "PowerShell extraction complete.\n\n"
            f"PS events found   : {ps_events:,}\n"
            f"Script blocks     : {blocks:,}"
            + (f"  ({partial} incomplete)" if partial else "") + "\n"
            f"Safety-net blocks : {safety_net:,}\n"
            f"Sessions (400/403): {sessions:,}"
            # Left out of the timelines, so say how many (Gemini audit 9-08).
            + (f"  ({ghosts:,} without metadata, not in the timelines)" if ghosts else "") + "\n"
            "\nOutput files:\n"
            "  ps_commands.txt\n"
            "  ps_extraction_summary.txt\n"
            "  ps_extraction.json\n"
            "  ps_timeline.xlsx\n"
            f"  scriptblock_<GUID>.txt × {blocks:,}\n"
        )
        if errors:
            msg += (f"\nErrors: {errors} — see Show Details, and "
                    "ps_extraction_summary.txt\n")
        msg += f"\nDirectory:\n{output_dir}"
        if summary.get("new_subfolder"):
            msg += ("\n(The chosen folder already held an extraction, so this one is in a new "
                    "subfolder; nothing there was changed.)")

        result_dlg = QMessageBox(self)
        result_dlg.setWindowTitle("PowerShell History — Complete")
        result_dlg.setText(msg)
        # Unreadable files and skipped records make the result incomplete:
        # say so with a warning icon, not a plain "complete".
        result_dlg.setIcon(QMessageBox.Icon.Warning if errors
                           else QMessageBox.Icon.Information)
        error_messages = summary.get("error_messages") or []
        if error_messages:
            result_dlg.setDetailedText("\n".join(error_messages))
        open_btn = result_dlg.addButton("Open Folder", QMessageBox.ButtonRole.ActionRole)
        result_dlg.addButton(QMessageBox.StandardButton.Ok)
        # Raised at the end of a background job, possibly after the user
        # switched away: must not open hidden behind the window (issue #4).
        self._exec_on_top(result_dlg)
        if result_dlg.clickedButton() is open_btn and output_dir:
            try:
                os.startfile(output_dir)
            except Exception:
                logger.warning("Failed to open output folder: %s", output_dir, exc_info=True)

    @Slot(str)
    def _on_ps_error(self, tb: str) -> None:
        dlg = getattr(self, "_ps_dlg", None)
        if dlg:
            dlg.force_close()
            self._ps_dlg = None

        self._act_ps_extract.setEnabled(True)
        self._cleanup_ps_worker()

        err_dlg = QMessageBox(self)
        err_dlg.setWindowTitle("PowerShell History — Failed")
        err_dlg.setIcon(QMessageBox.Icon.Critical)
        err_dlg.setText("PowerShell extraction encountered an error.")
        err_dlg.setDetailedText(tb)
        self._exec_on_top(err_dlg)

    def _on_clear_files(self) -> None:
        """✕ button — clear the file/directory list AND discard parsed results."""
        self._file_list.clear()
        self._carry_specs = []        # a deliberate clear: nothing carries over
        self._stop_background_work()
        self._clear_results()

    def _stop_background_work(self) -> None:
        """Stop a running parse, analysis and PowerShell extraction, so none of
        their results lands on the cleared window (Gemini audit 12-06; the
        Juggernaut worker is handled by _cleanup_juggernaut).  A stopped thread
        is kept referenced until it ends: Qt aborts on a thread destroyed
        while running."""
        w = self._worker
        if w is not None and self._thread_running(w):
            for sig, slot in ((getattr(w, "finished", None), self._on_parse_finished),
                              (getattr(w, "error", None), self._on_parse_error)):
                import warnings as _warnings
                with _warnings.catch_warnings():
                    _warnings.simplefilter("ignore", RuntimeWarning)   # not connected: fine
                    try:
                        sig.disconnect(slot)
                    except Exception:
                        pass
            try:
                w.request_stop()
            except Exception:
                pass
            self._orphan_workers = [x for x in getattr(self, "_orphan_workers", []) if self._thread_running(x)]
            self._orphan_workers.append(w)
            self._worker = None
            self._btn_parse.setEnabled(True)
        ar = self._analysis_runner
        if ar is not None and ar.is_running():
            ar.request_stop()          # its result is discarded once cancelled (12-03)
            self._analysis_runner = None
        psw = getattr(self, "_ps_worker", None)
        if psw is not None and self._thread_running(psw):
            psw.request_stop()

    def _clear_results(self) -> None:
        # Every computation started before this belongs to the old dataset
        # (custom columns: Codex PR19-6).
        self._dataset_gen = getattr(self, "_dataset_gen", 0) + 1
        # 2.0 views built on the old dataset say so instead of passing as current.
        for _v in getattr(self, "_v2_windows", []):
            try:
                _v.mark_out_of_date()
            except RuntimeError:
                pass
        # Fix E: cleanup Juggernaut (DuckDB) state and reset table model.
        # Checked on the table itself, not on _hw_model: the normal parse path
        # runs _cleanup_juggernaut() first, which drops _hw_model but left the
        # table showing the released Juggernaut model -- numbered blank rows
        # under "0 events" for the whole re-parse.
        if self._table.model() is not self._proxy_model:
            self._table.setModel(self._proxy_model)
            self._table.selectionModel().selectionChanged.connect(self._on_row_selected)
        self._cleanup_juggernaut()

        # Clear normal-mode session filter so a stale LogonId does not carry
        # over to a subsequent load.  JM session state is reset by cleanup above.
        self._set_session_filter(None, None)

        self._events             = []
        self._reset_host_identity()
        self._close_logon_sessions_dlg()   # close + invalidate session browser cache
        self._close_ra_dlg(clear_filter=True)  # M1: close + clear RA filter + kill worker
        self._close_computer_norm_dlg()    # invalidate cached aggregation
        self._attack_summary     = None
        self._iocs               = None
        self._chains             = []
        self._chains_ran = self._iocs_ran = False

        # ── Per-file state cleanup ────────────────────────────────────────
        # Close and destroy all open file tabs
        for fp, state in list(self._file_tabs.items()):
            idx = self._events_tab_widget.indexOf(state.table)
            if idx >= 0:
                self._events_tab_widget.removeTab(idx)
            state.proxy.setSourceModel(None)
            state.model.set_events([])
        self._file_tabs.clear()
        # The tabs' column filters go with them.  Normal mode also cleared this
        # when a parse finished, Juggernaut never did: a reopened file tab then
        # brought the previous load's filter back with its next column filter
        # (Codex audit-5 E5-02).
        self._col_filters.clear()
        self._around_anchor_pending.clear()
        self._per_file_data.clear()
        self._active_file_tab = None

        # Clear file tree
        self._file_tree.clear()

        # Hide tree panel and reset toggle button
        self._file_tree_panel.setVisible(False)
        self._btn_tree_toggle.setEnabled(False)
        self._btn_tree_toggle.setChecked(False)
        self._events_content_splitter.setSizes([0, 1])

        # Show the "All Events" merged tab again, hide tab bar, switch to it
        self._events_tab_widget.setTabVisible(0, True)
        self._events_tab_widget.setBarCollapsed(True)
        self._events_tab_widget.setCurrentIndex(0)
        # Remove close button from All Events tab (not closeable in merged mode)
        bar = self._events_tab_widget.tabBar()
        existing = bar.tabButton(0, bar.ButtonPosition.RightSide)
        if existing is not None:
            existing.deleteLater()
            bar.setTabButton(0, bar.ButtonPosition.RightSide, None)

        # Hide analysis scope row (only shown in separate mode)
        if hasattr(self, "_scope_row_widget"):
            self._scope_row_widget.setVisible(False)
        # ─────────────────────────────────────────────────────────────────

        self._event_model.set_events([])
        # Drop the cached Advanced Filter cfg.  Without this it would carry
        # across to the next parse, and — combined with the profile-stacking
        # fix in _on_hw_profile_filter_changed — toggling a profile on the
        # newly loaded dataset would silently re-apply the previous session's
        # advanced filter to it.  Also refresh the badge so it hides cleanly.
        self._adv_filter_cfg = None
        self._reset_quick_search_box()
        self._applied_profiles = []
        # Clear bookmarks — events no longer exist after a reset
        self._bookmarks.clear()
        self._bookmarked_keys.clear()
        self._refresh_bookmarks_tab()
        self._btn_bookmark_event.setText("Bookmark")
        self._btn_bookmark_event.setChecked(False)
        self._update_bookmark_highlights()
        self._clear_tactic_filter()
        self._detail_browser.clear()
        self._last_detail_key = None  # invalidate render cache on parse reset
        self._lbl_count.setText("0 events")
        self._progress_bar.setValue(0)
        self._lbl_matched.setText("")
        self._lbl_speed.setText("")
        self._lbl_elapsed.setText("")
        self._btn_export.setEnabled(False)
        self._act_export.setEnabled(False)
        if self._file_list.count() == 0:
            self._act_ps_extract.setEnabled(False)
        self._refresh_attack_tab()
        self._refresh_iocs_tab()
        self._refresh_chains_tab()
        self._set_status("Ready")

    # =========================================================================
    # ABOUT
    # =========================================================================

    # =========================================================================
    # SENTINEL BASELINE ENGINE LAUNCH
    # =========================================================================

    def _launch_sentinel(self) -> None:
        """Launch the Sentinel Baseline Engine as a standalone child dialog."""
        try:
            from sentinel.gui.window import SentinelWindow
        except ImportError:
            QMessageBox.information(
                self,
                "Sentinel Not Installed",
                "Sentinel Baseline Engine is not installed.\n\n"
                "Run: pip install -r sentinel/requirements.txt",
            )
            return
        # One Sentinel window: each click opened another (Gemini audit 12-02).
        win = getattr(self, "_sentinel_win", None)
        if win is None:
            win = SentinelWindow(parent=self)
            self._sentinel_win = win
        win.show()
        win.raise_()
        win.activateWindow()

    def _on_about(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("About EventHawk")
        dlg.setMinimumWidth(560)
        dlg.setStyleSheet(f"""
            QDialog {{
                background: {COLORS['bg_main']};
                color: {COLORS['text']};
            }}
            QLabel {{
                color: {COLORS['text']};
            }}
        """)

        layout = QVBoxLayout(dlg)
        layout.setSpacing(12)
        layout.setContentsMargins(24, 24, 24, 24)

        # Logo
        logo_path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)), "resources", "images", "eventhawk_logo.png"
        )
        if os.path.isfile(logo_path):
            logo_label = QLabel()
            pixmap = QPixmap(logo_path)
            # Scale to fixed width; height follows aspect ratio
            _logo_w = dlg.minimumWidth() - 48  # dialog width minus margins
            scaled_pixmap = pixmap.scaledToWidth(_logo_w, Qt.TransformationMode.SmoothTransformation)
            logo_label.setPixmap(scaled_pixmap)
            logo_label.setFixedSize(scaled_pixmap.width(), scaled_pixmap.height())
            logo_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            logo_label.setStyleSheet("background: transparent; border: none;")
            layout.addWidget(logo_label, alignment=Qt.AlignmentFlag.AlignCenter)

        # Title and description
        title = QLabel("<b>EventHawk v2.0</b>")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(f"font-size: 14pt; color: {COLORS['text']};")
        layout.addWidget(title)

        desc = QLabel(
            "High-performance Windows Event Log (EVTX) parser for DFIR professionals.<br><br>"
            "<b>Features:</b> MITRE ATT&CK mapping, IOC extraction, correlation engine, "
            "timeline investigation, HTML/PDF/CSV/JSON/XML export.<br><br>"
            "<b>Backend:</b> pyevtx-rs (Rust)  |  <b>GUI:</b> PySide6 (Qt 6)"
        )
        desc.setAlignment(Qt.AlignmentFlag.AlignCenter)
        desc.setWordWrap(True)
        layout.addWidget(desc)

        layout.addStretch()

        btn = QPushButton("OK")
        btn.setFixedWidth(80)
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        btn_layout.addWidget(btn)
        btn_layout.addStretch()
        layout.addLayout(btn_layout)

        btn.clicked.connect(dlg.accept)
        dlg.exec()

    # =========================================================================
    # TIME ZONE SETTING
    # =========================================================================

    def _on_timezone_action(self) -> None:
        """Open the Event Time Zone dialog; apply the new setting on OK."""
        dlg = EventTimeZoneDialog(
            current_mode=self._tz_mode,
            current_specific=self._tz_specific,
            current_custom_offset_min=self._tz_custom_offset_min,
            parent=self,
        )
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return

        # Persist selected values
        self._tz_mode              = dlg.selected_mode()
        self._tz_specific          = dlg.selected_specific_iana()
        self._tz_custom_offset_min = dlg.selected_custom_offset_min()

        # Push config into the shared models module and refresh all views
        self._apply_tz_to_all_models()

    def _apply_tz_to_all_models(self) -> None:
        """
        1. Update the module-level tz config (affects apply_tz() everywhere).
        2. Re-apply any active advanced filter so date bounds are recomputed in
           the new timezone (set_advanced_filter reads _tz_state at call time).
        3. Emit layoutChanged on every live EventTableModel so the table cells
           re-read COL_TS and re-render in the new timezone.
        4. Re-render the detail panel for the currently selected row (if any).
        """
        _tz_unavailable = None
        if self._tz_mode == "specific":
            # Without tzdata (a frozen build) ZoneInfo cannot load the zone and
            # every time would silently stay UTC while the status bar named the
            # zone (Gemini audit 4-06).  Say so and show UTC, labelled UTC.
            try:
                from zoneinfo import ZoneInfo
                ZoneInfo(self._tz_specific)
            except Exception as _zexc:
                _tz_unavailable = self._tz_specific
                self._warn_blocking(
                    "Time zone not available",
                    f"The time zone {self._tz_specific!r} cannot be loaded on this "
                    f"computer ({_zexc}).\n\nTimes are shown in UTC.")
                self._tz_mode = "utc"
        set_tz_config(
            self._tz_mode,
            self._tz_specific,
            self._tz_custom_offset_min,
        )
        self._refresh_bookmarks_tab()       # its times follow the display zone too
        self._refresh_iocs_tab()            # First / Last Seen too

        # Drop the cached column-popup values.  "timestamp_date" is the one
        # column whose values depend on the display timezone, and neither cache
        # key carries the timezone -- normal mode keys on
        # ("normal", col_key, len(visible_events), id(proxy)) and Juggernaut on
        # (col_key, where_sql, where_params).  Neither changes when the analyst
        # switches zone, so the popup was served the PREVIOUS zone's dates:
        # measured on 12,000 real events, a UTC -> UTC+14 switch left every one
        # of the 23 dates with a wrong count, offered 2 dates that no longer
        # existed (0 rows) and hid 2 that did.  The prewarm recomputes in the
        # new zone on the next settle.
        self._col_value_cache = {}

        # Re-apply the active advanced filter now that _tz_state is updated.
        # This recomputes _adv_date_from / _adv_date_to in the new timezone so
        # a specific-day or date-range filter continues to match the dates the
        # user sees in the table rather than drifting by a timezone offset.
        #
        # In JM mode we must rebuild the *combined* filter (profiles stacked on
        # top of the dialog cfg) — applying the dialog cfg alone would silently
        # wipe an active profile selection.  In normal mode the proxy holds
        # only the dialog cfg, so passing it through unchanged is correct.
        _cfg = getattr(self, "_adv_filter_cfg", None)
        if _cfg is not None or (
            self._hw_model is not None and self._applied_profiles
        ):
            if self._hw_model is not None:
                try:
                    _effective = self._build_filter_config(base=_cfg)
                    self._hw_model.apply_filter(_effective)
                    for _fp, _st in self._file_tabs.items():
                        if _is_pivot_tab_key(_fp):
                            continue
                        try:
                            _st.model.apply_filter(_effective)
                        except Exception:
                            pass
                except Exception:
                    pass
            elif _cfg is not None:
                # Merged-mode proxy
                # The proxy holds the dialog cfg AND any applied profile;
                # re-setting the dialog cfg alone would drop the profile.
                _effective = self._build_filter_config(base=_cfg)
                try:
                    if self._proxy_model.has_advanced_filter():
                        self._proxy_model.set_advanced_filter(_effective)
                except Exception:
                    pass
                # Per-file tab proxies (separate mode)
                for _state in self._file_tabs.values():
                    try:
                        if _state.proxy.has_advanced_filter():
                            _state.proxy.set_advanced_filter(_effective)
                    except Exception:
                        pass

        # Refresh merged model
        _relayout(self._event_model)

        # Refresh every per-file tab model
        for _state in self._file_tabs.values():
            try:
                _relayout(_state.model)
            except Exception:
                pass

        # Refresh Juggernaut Mode model if active
        if getattr(self, "_hw_model", None) is not None:
            try:
                _relayout(self._hw_model)
            except Exception:
                pass
            # A Timestamp quick filter is a DISPLAYED date: its SQL is built
            # for the zone in force when it was set, so rebuild it for the new
            # zone (Gemini audit 4-04: the view kept the old zone's rows).
            _jm_models = [self._hw_model] + list(getattr(self, "_jm_file_models", []))
            _jm_models += [st.model for st in self._file_tabs.values()
                           if hasattr(getattr(st, "model", None), "_rebuild_quick_where")]
            for _m in dict.fromkeys(_jm_models):
                try:
                    if _m.has_quick_filters() and any(
                            qf.get("key") in ("timestamp_date", "timestamp_hour")
                            for qf in _m.get_quick_filters()):
                        _m._rebuild_quick_where()
                        _m._invalidate()
                except Exception:
                    logger.exception("time zone change: quick filter rebuild failed")

        # Re-render detail panel if a row is currently selected
        self._refresh_detail_for_selection()

        # Update status bar to show active timezone
        _labels = {
            "local":    "Local",
            "utc":      "UTC",
            "specific": self._tz_specific,
            # Sign, then whole hours and minutes of the magnitude: floor
            # division labelled -30 min "UTC-1:30" (Gemini audit 4-07).
            "custom": (
                f"UTC{'+' if self._tz_custom_offset_min >= 0 else '-'}"
                f"{abs(self._tz_custom_offset_min) // 60:02d}:"
                f"{abs(self._tz_custom_offset_min) % 60:02d}"
            ),
        }
        self._set_status(f"Timezone: {_labels.get(self._tz_mode, self._tz_mode)}"
                         + (f" ({_tz_unavailable} not available)" if _tz_unavailable else ""))
        self._refresh_v2_times()

    def _refresh_detail_for_selection(self) -> None:
        """Re-render the Event Detail pane for the selected row after a
        display-only change (time zone, precision).

        The pane caches the event it shows (_last_detail_key), so it kept the
        old timestamp while the grid changed; and in Juggernaut mode the row
        must be read from the table's ArrowTableModel, not a proxy (Gemini
        audit 5-06)."""
        try:
            self._last_detail_key = None
            _sel = self._active_table.selectionModel().selectedRows()
            if not _sel:
                return
            from evtx_tool.gui.heavyweight_model import ArrowTableModel as _ATM
            _m = self._active_table.model()
            if isinstance(_m, _ATM):
                _ev = _m.get_event(_sel[0].row())
            else:
                _ev = self._active_proxy.get_source_event(_sel[0].row())
            if _ev:
                self._render_event_detail(_ev)
        except Exception:
            logger.exception("Event Detail refresh failed")

    def _refresh_v2_times(self) -> None:
        """Re-render the open 2.0 views in the current zone / precision (FH-08:
        their cells kept the old times while new pages used the new ones)."""
        for _v in [x for x in getattr(self, "_v2_windows", []) if _qt_alive(x)]:
            try:
                _v.refresh_times()
            except Exception:                                      # noqa: BLE001
                logger.exception("refreshing a 2.0 view's times failed")

    def _on_ts_precision_changed(self, digits: int) -> None:
        """Apply a new timestamp display precision (0/3/6) and refresh all views.

        Display-only: unlike the timezone change this does not touch filters or
        date bounds (precision never shifts which events match), so it just
        updates the shared module state, persists it, and re-renders the live
        models.  The WiFi History dialog reads the precision when it repopulates.
        """
        set_ts_precision(digits)
        try:
            QSettings("EventHawk", "GUI").setValue("ts_precision_digits", int(digits))
        except Exception:
            pass
        self._refresh_bookmarks_tab()
        self._refresh_v2_times()

        # Refresh merged model
        try:
            _relayout(self._event_model)
        except Exception:
            pass

        # Refresh every per-file tab model
        for _state in self._file_tabs.values():
            try:
                _relayout(_state.model)
            except Exception:
                pass

        # Refresh Juggernaut Mode model if active
        if getattr(self, "_hw_model", None) is not None:
            try:
                _relayout(self._hw_model)
            except Exception:
                pass

        # Re-render detail panel if a row is currently selected
        self._refresh_detail_for_selection()

        _plabels = {0: "Seconds", 3: "Milliseconds", 6: "Microseconds"}
        self._set_status(f"Timestamp precision: {_plabels.get(digits, 'Seconds')}")



    # =========================================================================
    # COLUMN VISIBILITY / HEADER CONTEXT MENU
    # =========================================================================

    def _apply_col_visibility(self, table: QTableView, visible_cols: list[int]) -> None:
        """
        Show/hide columns on *table* according to *visible_cols* (ordered list of
        column indices that should be visible).  All other columns are hidden.
        Visible columns are then moved into the display order specified by the list.
        """
        total = len(COLUMNS)
        # Hide/show each logical column
        for col in range(total):
            table.setColumnHidden(col, col not in visible_cols)

        # Reorder visible columns to match the requested display order
        hdr = table.horizontalHeader()
        for display_pos, col_idx in enumerate(visible_cols):
            current_visual = hdr.visualIndex(col_idx)
            if current_visual != display_pos:
                hdr.moveSection(current_visual, display_pos)

    def _apply_col_visibility_all(self, visible_cols: list[int]) -> None:
        """Apply *visible_cols* to every open table (merged + per-file tabs)."""
        self._visible_cols = visible_cols
        # Merged "All Events" table
        self._apply_col_visibility(self._table, visible_cols)
        # Every open per-file tab
        for _state in self._file_tabs.values():
            try:
                self._apply_col_visibility(_state.table, visible_cols)
            except Exception:
                pass

    def _on_header_context_menu(self, pos: QPoint, table: QTableView) -> None:
        """Right-click on a column header — show the 3-item context menu."""
        from PySide6.QtWidgets import QMenu
        hdr = table.horizontalHeader()
        # Logical column index under the cursor
        visual_col = hdr.logicalIndexAt(pos)
        if visual_col < 0:
            return

        menu = QMenu(self)
        menu.setStyleSheet(
            "QMenu { background:#ede8df; color:#1e1a14; border:1px solid #c4bba8; }"
            "QMenu::item:selected { background:#73571c; color:#fffdf8; }"
            "QMenu::separator { height:1px; background:#c4bba8; margin:2px 8px; }"
        )

        act_add_remove = menu.addAction("Add / Remove Columns\u2026")
        act_add_custom = menu.addAction("Add Custom Column\u2026")
        custom_id = table.model().col_id_at(visual_col) if hasattr(table.model(), "col_id_at") else (
            table.model().sourceModel().col_id_at(visual_col)
            if hasattr(table.model(), "sourceModel") and hasattr(table.model().sourceModel(), "col_id_at")
            else None)
        act_edit_custom = act_remove_custom = None
        if custom_id is not None:
            act_edit_custom = menu.addAction("Edit Custom Column\u2026")
            act_remove_custom = menu.addAction("Remove Custom Column")
        menu.addSeparator()
        _title = (COLUMNS[visual_col] if visual_col < len(COLUMNS) else
                  getattr(self._custom_cols_model(), "column_title", lambda c: "")(visual_col))
        act_sort = menu.addAction(f"Sort events by \u2018{_title}\u2019")
        act_group = (menu.addAction(f"Group events by \u2018{_title}\u2019")
                     if visual_col < len(COLUMNS) else None)

        # Record ID-only option
        act_missing = None
        # Both IDs can be checked for gaps: a gap in Record Number means
        # records missing from this file; a gap in Event Record ID means events
        # missing from Windows' numbering (cleared, deleted, or a saved part).
        if visual_col in (COL_RECORD_ID, COL_EVENT_RECORD_ID):
            menu.addSeparator()
            act_missing = menu.addAction(
                "Identify Missing Record Numbers\u2026" if visual_col == COL_RECORD_ID
                else "Identify Missing Event Record IDs\u2026")

        chosen = menu.exec(hdr.mapToGlobal(pos))
        if chosen is None:
            return
        if chosen == act_add_remove:
            self._on_add_remove_columns_dialog()
        elif chosen == act_add_custom:
            self._add_custom_column_dialog()
        elif act_edit_custom is not None and chosen == act_edit_custom:
            self._edit_custom_column(custom_id)
        elif act_remove_custom is not None and chosen == act_remove_custom:
            self._remove_custom_column(custom_id)
        elif chosen == act_sort:
            self._on_sort_by_column(visual_col, table)
        elif act_group is not None and chosen == act_group:
            self._on_group_by_column(visual_col)
        elif act_missing and chosen == act_missing:
            self._on_identify_missing_record_ids(
                "record_id" if visual_col == COL_RECORD_ID else "event_record_id")

    def _on_sort_by_column(
        self,
        col_idx: int,
        table: QTableView,
        force_order: "Qt.SortOrder | None" = None,
    ) -> None:
        """Sort the table by *col_idx* (ascending first, then toggle).

        Parameters
        ----------
        col_idx : int
            Column to sort by (logical index).
        table : QTableView
            The table to sort.
        force_order : Qt.SortOrder | None
            If supplied, use this order instead of toggling.  Used by the
            sort buttons inside the column-filter popup.
        """
        hdr = table.horizontalHeader()
        if force_order is not None:
            new_order = force_order
        elif hdr.sortIndicatorSection() == col_idx:
            # Toggle direction
            new_order = (
                Qt.SortOrder.DescendingOrder
                if hdr.sortIndicatorOrder() == Qt.SortOrder.AscendingOrder
                else Qt.SortOrder.AscendingOrder
            )
        else:
            new_order = Qt.SortOrder.AscendingOrder
        # Show the sort arrow only when an explicit sort is performed.
        hdr.setSortIndicatorShown(True)
        hdr.setSortIndicator(col_idx, new_order)
        model = table.model()
        if model is None:
            return
        self._sort_with_feedback(model, col_idx, new_order)

    def _sort_with_feedback(self, model, col_idx: int, order) -> None:
        """Sort *model*, showing a wait dialog when the sort blocks this thread.

        Juggernaut's ArrowTableModel sorts on its filter thread and drives the
        overlay from busy_started/busy_finished, so it must NOT be wrapped --
        doing so would show a dialog and close it before the work even began.
        A QSortFilterProxyModel sorts inline on the GUI thread, which on a large
        set is exactly the "it just hangs" the analyst sees.
        """
        if hasattr(model, "busy_started"):
            model.sort(col_idx, order)
            return
        try:
            _rows = model.rowCount()
        except Exception:
            _rows = 0
        with self._normal_filter_busy("Sorting events…", rows=_rows,
                                      heading="Please Wait — Sorting"):
            model.sort(col_idx, order)

    def _on_group_by_column(self, col_idx: int) -> None:
        """
        'Group by column' — bring all equal values together by sorting on
        that column, then show a friendly status-bar message.
        """
        # Grouping = sort + visual feedback in the status bar
        table = self._active_table
        hdr = table.horizontalHeader()
        hdr.setSortIndicatorShown(True)
        hdr.setSortIndicator(col_idx, Qt.SortOrder.AscendingOrder)
        model = table.model()
        if model is not None:
            self._sort_with_feedback(model, col_idx, Qt.SortOrder.AscendingOrder)
        col_name = COLUMNS[col_idx] if col_idx < len(COLUMNS) else str(col_idx)
        self._set_status(f"Grouped by \u2018{col_name}\u2019 (sorted ascending)")

    # ── Missing Record ID analysis ─────────────────────────────────────────────

    def _on_identify_missing_record_ids(self, field: str = "record_id") -> None:
        """
        Scan the currently loaded events for gaps in the EventRecordID sequence
        and display the results in a dialog.

        Operates on the unfiltered source events so that active filters don't
        mask gaps.  Analyses each source file independently so that multi-file
        merges don't produce false positives (each EVTX has its own ID space).
        """
        from collections import defaultdict
        by_file: dict[str, list[int]] = defaultdict(list)

        # Juggernaut mode: read directly from Arrow table (full unfiltered table)
        # -- unless the tab in front holds event dicts (a chain tab): then its
        # own events, as in Normal mode (Codex C3-R2: it read the global table).
        _front = None
        try:
            _front = self._active_table.model()
        except Exception:
            _front = None
        _arrow_tab = (_front is None or _front is self._hw_model
                      or getattr(_front, "_full_table", None) is not None)
        if self._hw_model is not None and _arrow_tab:
            full_table = getattr(self._hw_model, "_full_table", None)
            if full_table is None or len(full_table) == 0:
                QMessageBox.information(self, "Missing Record IDs", "No events loaded.")
                return
            # The tab in front is the scope, as in Normal mode (which reads the
            # tab's own events): a file tab or an Around tab is the table under
            # that tab's fixed filter (source file; time window and hosts),
            # unaffected by its view filters, so they cannot hide gaps.  All
            # Events is every loaded file.  Juggernaut read every file from any
            # tab (Codex C3-2, C3-R1).
            _where, _params, _tbl = None, [], full_table
            try:
                _m = self._active_table.model()
                if _m is not None and _m is not self._hw_model and getattr(_m, "_full_table", None) is not None:
                    _tbl = _m._full_table
                    if getattr(_m, "_fixed_where_sql", "1=1") not in ("", "1=1"):
                        _where, _params = _m._fixed_where_sql, list(getattr(_m, "_fixed_params", []) or [])
            except Exception:
                _where, _params, _tbl = None, [], full_table
            try:
                if _where:
                    import duckdb as _duckdb
                    _con = _duckdb.connect()
                    try:
                        _con.register("mid_scope", _tbl)
                        _pairs = _con.execute(f"SELECT {field}, source_file FROM mid_scope WHERE {_where}",
                                              _params).fetchall()
                    finally:
                        _con.close()
                else:
                    _pairs = zip(_tbl.column(field).to_pylist(), _tbl.column("source_file").to_pylist(),
                                 strict=True)   # equal-length by construction
                for rid, src in _pairs:
                    if rid is not None:
                        by_file[src or "<unknown>"].append(int(rid))
            except Exception as exc:
                QMessageBox.warning(self, "Missing Record IDs",
                                    f"Failed to read record IDs from Arrow table:\n{exc}")
                return
        else:
            events = self._active_events
            if not events:
                QMessageBox.information(self, "Missing Record IDs", "No events loaded.")
                return
            for ev in events:
                rid = ev.get(field)
                if rid is not None:
                    src = ev.get("source_file") or "<unknown>"
                    by_file[src].append(int(rid))

        if not by_file:
            QMessageBox.information(self, "Missing Record IDs",
                                    "No Record ID data found in the loaded events.")
            return

        # Build report
        report_sections: list[str] = []
        total_missing = 0

        # One label per log, told apart when two folders hold the same file
        # name (two hosts' Security.evtx), and escaped: the text is HTML, so
        # "<unknown>" or a "&" in a name was eaten (Gemini audit 5-05).
        import html as _html
        _labels = unique_display_names(list(by_file))
        for src, ids in sorted(by_file.items()):
            ids_sorted = sorted(set(ids))
            lo, hi = ids_sorted[0], ids_sorted[-1]

            # Gaps between consecutive IDs, as ranges (e.g. 5-8 instead of
            # 5,6,7,8).  This used to build set(range(lo, hi + 1)): one
            # damaged record carrying a huge ID made that billions of
            # integers -- measured, an ID of 10**8 froze the window for 18 s
            # and 10**15 never returned.  The arithmetic is O(events).
            ranges: list[str] = []
            n_missing = 0
            for a, b in zip(ids_sorted, ids_sorted[1:]):
                if b - a > 1:
                    start, end = a + 1, b - 1
                    ranges.append(str(start) if start == end else f"{start}\u2013{end}")
                    n_missing += end - start + 1
            total_missing += n_missing

            fname = _html.escape(_labels.get(src, src))
            section = (
                f"<b>{fname}</b><br>"
                f"&nbsp;&nbsp;Range: {lo:,} \u2013 {hi:,} &nbsp;|&nbsp; "
                f"Events: {len(ids_sorted):,} &nbsp;|&nbsp; "
                f"Expected: {hi - lo + 1:,}<br>"
            )
            if n_missing:
                section += (
                    f"&nbsp;&nbsp;<span style='color:{tc('#a01800')};font-weight:bold;'>"
                    f"Missing ({n_missing:,}):</span> "
                    + ", ".join(ranges[:200])
                )
                if len(ranges) > 200:
                    section += f" <i>… and {len(ranges) - 200:,} more ranges</i>"
            else:
                section += (
                    f"&nbsp;&nbsp;<span style='color:{tc('#2e6820')};font-weight:bold;'>"
                    f"No gaps — sequence is complete.</span>"
                )
            report_sections.append(section)

        dlg = _MissingRecordIdDialog(
            total_missing=total_missing,
            file_count=len(by_file),
            sections=report_sections,
            parent=self,
            id_label="Record Number" if field == "record_id" else "Event Record ID",
        )
        dlg.exec()

    def _on_add_remove_columns_dialog(self) -> None:
        """Open the Add/Remove Columns dialog and apply the result."""
        dlg = AddRemoveColumnsDialog(
            visible_cols=list(self._visible_cols),
            parent=self,
        )
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        new_cols = dlg.get_visible_cols()
        if not new_cols:
            # Guard: never hide everything
            return
        self._apply_col_visibility_all(new_cols)

    # =========================================================================
    # CLOSE
    # =========================================================================

    def _on_grid_lines(self, on: bool) -> None:
        set_grid_lines(QApplication.instance(), on)
        if self._persist_layout_enabled():
            QSettings("EventHawk", "GUI").setValue("grid_lines", bool(on))

    @staticmethod
    def _persist_layout_enabled() -> bool:
        # Not on the headless test platforms: test windows must neither read
        # nor overwrite the user's saved layout and recent list.
        return QApplication.platformName() not in ("offscreen", "minimal")

    def _save_layout(self) -> None:
        if not self._persist_layout_enabled():
            return
        st = QSettings("EventHawk", "GUI")
        st.setValue("main_geometry", self.saveGeometry())
        rs = getattr(self, "_right_splitter", None)
        if rs is not None:
            st.setValue("main_right_split", rs.saveState())
        bs = getattr(self, "_bottom_split", None)
        if bs is not None:
            st.setValue("main_bottom_split", bs.saveState())

    def _restore_layout(self) -> bool:
        """Window geometry and the table/detail split from the last session.
        True when a saved geometry was applied."""
        if not self._persist_layout_enabled():
            return False
        st = QSettings("EventHawk", "GUI")

        def _saved(key):
            # Only what Qt itself saved (bytes).  A value of another type (a
            # hand-edited registry entry, another version) raised TypeError
            # out of the constructor: EventHawk could not start until the
            # setting was removed by hand (Codex PR19-3).  It is ignored and
            # the default layout is used.
            v = st.value(key)
            if isinstance(v, (QByteArray, bytes, bytearray)) and len(v):
                return QByteArray(v) if not isinstance(v, QByteArray) else v
            if v not in (None, ""):
                logger.warning("saved layout %s is not a Qt layout (%s); default layout used",
                               key, type(v).__name__)
            return None
        geo = _saved("main_geometry")
        ok = geo is not None and bool(self.restoreGeometry(geo))
        split = _saved("main_right_split")
        rs = getattr(self, "_right_splitter", None)
        if split is not None and rs is not None:
            self._right_split_restored = bool(rs.restoreState(split))
        bsplit = _saved("main_bottom_split")
        bs = getattr(self, "_bottom_split", None)
        if bsplit is not None and bs is not None:
            bs.restoreState(bsplit)
        return ok

    def closeEvent(self, event) -> None:
        self._save_layout()
        # The case first: an edit made just before closing must reach the file.
        # An unsaved case that cannot be written is never thrown away silently
        # (FH-01): the analyst chooses; "keep" cancels the close.
        _cd = getattr(self, "_case_dock", None)
        if _cd is not None:
            try:
                _keep_open = not _cd.leave_current()
            except Exception:                                   # noqa: BLE001
                logger.exception("case save on close failed")
                try:
                    _keep_open = bool(_cd.dirty) and not _cd.ask_discard()
                except Exception:                               # noqa: BLE001
                    _keep_open = False
            if _keep_open:
                event.ignore()
                return
        # Stop the export worker FIRST: it writes to a file, so it must be told
        # to stop (and discard its partial output) before anything it reads is
        # torn down.  Without this, closing mid-export destroys a running
        # QThread.
        for _b in getattr(self, "_v2_builders", []):
            try:
                if _b.isRunning():
                    _b.wait(60000)
            except RuntimeError:
                pass
        for _attr in ("_jm_export_worker", "_jm_mat_worker"):
            _w = getattr(self, _attr, None)
            if _w is not None and _w.isRunning():
                _w.cancel()
                _w.wait(5000)
        if not getattr(self, "_close_stop_requested", False):
            self._close_stop_requested = True
            self._cleanup_juggernaut()
            if self._worker and self._worker.isRunning():
                self._worker.request_stop()
                self._worker.wait(3000)
            for _ow in getattr(self, "_orphan_workers", []):      # stopped by Clear Files
                if self._thread_running(_ow):
                    _ow.request_stop()
                    _ow.wait(3000)
            if self._analysis_runner is not None and self._analysis_runner.is_running():
                self._analysis_runner.request_stop()
        # Never let the window be destroyed while one of its threads runs: Qt
        # aborts the process ("QThread destroyed while running", 0xC0000409),
        # which is what File > Exit did during a Juggernaut parse and after an
        # IOC pivot's column prewarm (Codex audit-5b A5B-PARSE-EXIT /
        # A5B-PREWARM-EXIT).  Ask every running thread to stop, wait a little,
        # and if any is still busy keep the window open, say why, and close as
        # soon as the last one ends.
        running = self._stop_running_threads()
        _deadline = time.monotonic() + 5.0
        for _t in running:
            _t.wait(max(0, int((_deadline - time.monotonic()) * 1000)))
        running = [t for t in running if self._thread_running(t)]
        if running:
            event.ignore()
            self._set_status(
                f"Closing — waiting for {len(running)} background task(s) to stop…")
            if getattr(self, "_close_wait_timer", None) is None:
                self._close_wait_timer = QTimer(self)
                self._close_wait_timer.setInterval(200)
                self._close_wait_timer.timeout.connect(self._close_when_threads_done)
            self._close_wait_timer.start()
            return
        self._remove_pending_parquet_dirs()          # every thread has ended
        event.accept()

    def _remove_pending_parquet_dirs(self) -> None:
        """Delete released Parquet folders once no thread of this window runs;
        until then retry every 500 ms."""
        pending = getattr(self, "_pending_parquet_dirs", [])
        if not pending:
            return
        if any(self._thread_running(t) for t in self.findChildren(QThread)):
            if getattr(self, "_parquet_rm_timer", None) is None:
                self._parquet_rm_timer = QTimer(self)
                self._parquet_rm_timer.setInterval(500)
                self._parquet_rm_timer.timeout.connect(self._remove_pending_parquet_dirs)
            self._parquet_rm_timer.start()
            return
        import shutil as _shutil
        for _d in pending:
            try:
                if os.path.isdir(_d):
                    _shutil.rmtree(_d, ignore_errors=True)
            except Exception:
                logger.warning("could not remove %s", _d, exc_info=True)
        self._pending_parquet_dirs = []
        if getattr(self, "_parquet_rm_timer", None) is not None:
            self._parquet_rm_timer.stop()

    def _stop_running_threads(self) -> list:
        """Ask every running thread the window owns to stop; return them."""
        running = [t for t in self.findChildren(QThread) if self._thread_running(t)]
        for _t in running:
            for _name in ("request_stop", "cancel"):
                _fn = getattr(_t, _name, None)
                if callable(_fn):
                    try:
                        _fn()
                    except Exception:
                        pass
                    break
            else:
                if callable(getattr(_t, "stop", None)):   # _FilterThread
                    try:
                        _t.stop()
                    except Exception:
                        pass
        return running

    def _close_when_threads_done(self) -> None:
        if any(self._thread_running(t) for t in self.findChildren(QThread)):
            return
        self._close_wait_timer.stop()
        self.close()

    # ── BOOKMARKS ─────────────────────────────────────────────────────────────

    def _build_bookmarks_tab(self) -> QWidget:
        """Build the Bookmarks tab — a table of bookmarked events with controls."""
        from PySide6.QtWidgets import QTableWidget, QTableWidgetItem, QHeaderView
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(4)

        btn_row = QHBoxLayout()
        from .icons import set_icon as _set_icon
        self._btn_filter_bookmarks = QPushButton("Filter to Bookmarks")
        _set_icon(self._btn_filter_bookmarks, "filter")
        self._btn_filter_bookmarks.setToolTip(
            "Filter the main event table to show only bookmarked events"
        )
        self._btn_filter_bookmarks.setEnabled(False)
        self._btn_filter_bookmarks.clicked.connect(self._filter_to_bookmarks)

        self._btn_clear_bookmarks = QPushButton("Clear All")
        _set_icon(self._btn_clear_bookmarks, "x")
        self._btn_clear_bookmarks.setToolTip("Remove all bookmarks")
        self._btn_clear_bookmarks.setEnabled(False)
        self._btn_clear_bookmarks.clicked.connect(self._clear_all_bookmarks)

        self._btn_export_bookmarks = QPushButton("Export")
        _set_icon(self._btn_export_bookmarks, "download")
        self._btn_export_bookmarks.setToolTip("Export bookmarks to CSV or JSON")
        self._btn_export_bookmarks.setEnabled(False)
        self._btn_export_bookmarks.clicked.connect(self._export_bookmarks)

        self._lbl_bm_count = QLabel("No bookmarks")
        self._lbl_bm_count.setObjectName("statsLabel")

        btn_row.addWidget(self._btn_filter_bookmarks)
        btn_row.addWidget(self._btn_clear_bookmarks)
        btn_row.addWidget(self._btn_export_bookmarks)
        btn_row.addStretch()
        btn_row.addWidget(self._lbl_bm_count)
        layout.addLayout(btn_row)

        # In time order, in the display time zone like the event table (it
        # showed raw UTC ISO strings beside the table's local times), with what
        # each event is and a short log name (full path as tooltip).
        self._tbl_bookmarks = QTableWidget(0, len(self._BM_COLS))
        self._tbl_bookmarks.setHorizontalHeaderLabels(list(self._BM_COLS))
        _bm_hdr = self._tbl_bookmarks.horizontalHeader()
        _bm_hdr.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        _bm_hdr.setStretchLastSection(False)
        for _ci, _cw in enumerate([132, 60, 300, 80, 130, 64, 220]):
            self._tbl_bookmarks.setColumnWidth(_ci, _cw)
        _bm_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._tbl_bookmarks.verticalHeader().setVisible(False)
        self._tbl_bookmarks.verticalHeader().setDefaultSectionSize(24)
        self._tbl_bookmarks.setWordWrap(False)
        self._tbl_bookmarks.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self._tbl_bookmarks.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self._tbl_bookmarks.setAlternatingRowColors(True)
        self._tbl_bookmarks.doubleClicked.connect(self._on_bookmark_double_click)
        layout.addWidget(self._tbl_bookmarks)
        return w

    _BM_COLS = ("Time", "Event ID", "Event", "Computer", "Log", "Record", "Note")
    _BM_KEY_ROLE = Qt.ItemDataRole.UserRole + 7

    def _refresh_bookmarks_tab(self) -> None:
        """Repopulate the bookmarks table from self._bookmarks (time order)."""
        from PySide6.QtWidgets import QTableWidgetItem
        tbl = self._tbl_bookmarks
        tbl.setRowCount(0)
        info = getattr(self, "_bookmark_info", {})
        for bm in sorted(self._bookmarks, key=lambda b: str(b.get("timestamp", ""))):
            row = tbl.rowCount()
            tbl.insertRow(row)
            sf = str(bm.get("source_file", ""))
            key = (sf, bm.get("record_id"))
            extra = info.get(key, {})
            ts = apply_tz(bm.get("timestamp", "")) if bm.get("timestamp") else ""
            _bref = getattr(self, "_bookmark_refs", {}).get(key)
            _dock = getattr(self, "_case_dock", None)
            _note = _dock.note_text_for(_bref) if (_bref is not None and _dock is not None) else ""
            cells = [ts, str(bm.get("event_id", "")), extra.get("summary", ""),
                     str(bm.get("computer", "")), _short_log_name(sf) if sf else "",
                     str(bm.get("record_id", "")), _note.replace("\n", " ")]
            for c, text in enumerate(cells):
                it = QTableWidgetItem(text)
                if c in (1, 5):
                    it.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                tbl.setItem(row, c, it)
            tbl.item(row, 0).setData(self._BM_KEY_ROLE, key)
            tbl.item(row, 0).setToolTip(str(bm.get("timestamp", "")) + "  (as recorded, UTC)")
            tbl.item(row, 2).setToolTip(extra.get("summary", ""))
            tbl.item(row, 4).setToolTip(sf)
        n = len(self._bookmarks)
        self._lbl_bm_count.setText(
            f"{n} bookmark{'s' if n != 1 else ''}" if n else "No bookmarks"
        )
        has = n > 0
        self._btn_filter_bookmarks.setEnabled(has)
        self._btn_clear_bookmarks.setEnabled(has)
        self._btn_export_bookmarks.setEnabled(has)

    def _bookmark_event(self, ev: dict) -> None:
        """Toggle bookmark for an event. Adds if not bookmarked, removes if already bookmarked."""
        rid = ev.get("record_id")
        if rid is None:
            return
        rid = int(rid)
        sf  = ev.get("source_file", "")
        key = (sf, rid)
        if key in self._bookmarked_keys:
            self._bookmarked_keys.discard(key)
            self._bookmarks = [
                b for b in self._bookmarks
                if not (int(b.get("record_id", -1)) == rid
                        and b.get("source_file", "") == sf)
            ]
            _bref = getattr(self, "_bookmark_refs", {}).pop(key, None)
            if _bref is not None and getattr(self, "_case_dock", None) is not None:
                self._case_dock.remove_bookmark_note(_bref)
        else:
            self._bookmarked_keys.add(key)
            # A bookmark is a case note (tag "bookmark"): it is saved with the case.
            if getattr(self, "_case_dock", None) is not None:
                try:
                    _n = self._add_event_to_case(ev, show=False)
                    if "bookmark" not in _n.tags:
                        _n.tags.append("bookmark")
                    self._bookmark_refs[key] = _n.ref
                except Exception:                                   # noqa: BLE001
                    logger.exception("bookmark could not be added to the case")
            try:
                from evtx_tool.analysis.event_descriptions import get_event_description
                _summary = get_event_description(ev) or ""
            except Exception:
                _summary = ""
            if not _summary:
                _summary = f"{ev.get('provider', '')} {ev.get('channel', '')}".strip()
            if not hasattr(self, "_bookmark_info"):
                self._bookmark_info = {}
            self._bookmark_info[key] = {"summary": _summary.replace("\n", " ")}
            self._bookmarks.append({
                "record_id":   rid,
                "event_id":    ev.get("event_id", ""),
                "timestamp":   ev.get("timestamp", ""),
                "computer":    ev.get("computer", ""),
                "source_file": sf,
            })
        self._refresh_bookmarks_tab()
        self._update_bookmark_button(ev)
        self._update_bookmark_highlights()

    def _update_bookmark_highlights(self) -> None:
        """Push current bookmarked keys to all models so rows are visually highlighted."""
        keys = frozenset(self._bookmarked_keys)
        if self._hw_model is not None:
            self._hw_model.set_bookmark_highlights(keys)
            for _fm in getattr(self, "_jm_file_models", []):
                _fm.set_bookmark_highlights(keys)
        else:
            self._event_model.set_bookmark_highlights(keys)
            for _state in self._file_tabs.values():
                _state.model.set_bookmark_highlights(keys)

    def _update_bookmark_button(self, ev: dict) -> None:
        """Reflect this event's bookmark status in the detail-pane bookmark button."""
        rid = ev.get("record_id")
        self._btn_bookmark_event.setEnabled(True)
        if rid is not None:
            key = (ev.get("source_file", ""), int(rid))
            if key in self._bookmarked_keys:
                self._btn_bookmark_event.setText("Bookmarked")
                self._btn_bookmark_event.setChecked(True)
                return
        self._btn_bookmark_event.setText("Bookmark")
        self._btn_bookmark_event.setChecked(False)

    def _selected_event(self) -> dict | None:
        """The event selected in the tab in front, or None."""
        try:
            indexes = self._active_table.selectionModel().selectedRows()
        except (AttributeError, RuntimeError):
            return None
        if not indexes:
            return None
        # The row index belongs to the tab in front: its own Arrow model (main,
        # per-file or around tab), or a proxy over event dicts (Normal mode,
        # and chain tabs in either mode).  Reading it from the merged model
        # bookmarked a different event.
        from evtx_tool.gui.heavyweight_model import ArrowTableModel as _ATM
        _am = self._active_table.model()
        if isinstance(_am, _ATM):
            return _am.get_event(indexes[0].row())
        return self._active_proxy.get_source_event(indexes[0].row())

    def _on_bookmark_toggle(self) -> None:
        """Clicked handler for _btn_bookmark_event — toggle bookmark on the selected event."""
        ev = self._selected_event()
        if ev:
            self._bookmark_event(ev)

    def _copy_selected_event(self) -> None:
        """Ctrl+C in an event table: the selected event's row as text."""
        ev = self._selected_event()
        if ev:
            self._copy_event_row(ev)
            self.statusBar().showMessage("Event copied to the clipboard", 3000)

    def _filter_to_bookmarks(self) -> None:
        """Filter the main event table to show only bookmarked events."""
        if not self._bookmarked_keys:
            self._set_status("No bookmarks to filter to")
            return
        keys = frozenset(self._bookmarked_keys)
        self._show_main_table()
        if self._hw_model is not None:
            self._hw_model.apply_bookmark_filter(keys)
        else:
            self._proxy_model.set_bookmark_filter(keys)
        self._update_count_label()
        n = len(keys)
        self._set_status(f"Showing {n} bookmarked event{'s' if n != 1 else ''}")

    def _export_bookmarks(self) -> None:
        """Export the bookmark list to CSV or JSON chosen by the user."""
        import csv
        import json as _json
        if not self._bookmarks:
            return
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Bookmarks",
            "bookmarks",
            "CSV (*.csv);;JSON (*.json)",
        )
        if not path:
            return
        try:
            ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
            fields = ["record_id", "event_id", "timestamp", "computer", "source_file"]
            if ext == "csv":
                with _export_open(path, newline="", encoding="utf-8-sig") as fh:   # BOM: Excel reads it as UTF-8 (Gemini 6-10)
                    writer = _SafeDictWriter(fh, fieldnames=fields, extrasaction="ignore")
                    writer.writeheader()
                    writer.writerows(self._bookmarks)
            else:
                # Default to JSON if extension unrecognised or .json
                if not path.lower().endswith(".json"):
                    path += ".json"
                with _export_open(path, encoding="utf-8") as fh:
                    _json.dump(self._bookmarks, fh, indent=2, default=str)
            n = len(self._bookmarks)
            QMessageBox.information(
                self, "Exported",
                f"Exported {n} bookmark{'s' if n != 1 else ''} to:\n{path}"
            )
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", str(exc))

    def _clear_all_bookmarks(self) -> None:
        """Remove all bookmarks after user confirmation."""
        from PySide6.QtWidgets import QMessageBox
        if not self._bookmarks:
            return
        reply = QMessageBox.question(
            self, "Clear Bookmarks",
            f"Remove all {len(self._bookmarks)} bookmark(s)?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self._bookmarks.clear()
        self._bookmarked_keys.clear()
        self._refresh_bookmarks_tab()
        self._btn_bookmark_event.setText("Bookmark")
        self._btn_bookmark_event.setChecked(False)
        # Clear any active bookmark filter so the table shows all events again
        if self._hw_model is not None:
            self._hw_model.clear_record_id_filter()
            for _fm in getattr(self, "_jm_file_models", []):
                _fm.clear_record_id_filter()
        else:
            self._proxy_model.clear_bookmark_filter()
            for _state in self._file_tabs.values():
                _state.proxy.clear_bookmark_filter()
        # Remove amber highlight from all rows
        self._update_bookmark_highlights()

    def _on_bookmark_double_click(self, index) -> None:
        """Double-click a bookmark row — pivot the main table to that single event."""
        row = index.row()
        item = self._tbl_bookmarks.item(row, 0)
        if not item:
            return
        key = item.data(self._BM_KEY_ROLE)
        if key:
            sf, rid = key[0], key[1]
        else:
            # A row written without the key: record id in column 0, source
            # file in column 4 (the table's older layout).
            try:
                rid = int(item.text())
            except ValueError:
                return
            sf_item = self._tbl_bookmarks.item(row, 4)
            sf = sf_item.text() if sf_item else ""
        try:
            rid = int(rid)
        except (TypeError, ValueError):
            return
        # (source_file, record_id): a bare id also matched the event with the
        # same number in every other log loaded.
        key_set = frozenset([(sf, rid)])
        self._show_main_table()
        if self._hw_model is not None:
            self._hw_model.apply_bookmark_filter(key_set)
        else:
            # The bookmark slot, which "Clear all bookmarks" clears: the
            # record-id slot used here stayed on after it (Gemini audit 5-14).
            self._proxy_model.set_bookmark_filter(key_set)
        self._update_count_label()
        self._set_status(f"Pivot to bookmarked event (record_id={rid})")

    def _show_main_table(self) -> None:
        """Bring the All Events table to the front.

        Pivots (IOC, bookmark) filter the main table to exactly their events.
        Applied to whatever tab was in front, they narrowed a file or Around
        tab to the pivot's events inside it while the status quoted the full
        count, or (JM) filtered a main table the analyst could not see.
        """
        self._events_tab_widget.setTabVisible(0, True)
        self._events_tab_widget.setCurrentIndex(0)
        self._active_file_tab = None


# ── PS Extract Progress Dialog ────────────────────────────────────────────────

class _PSProgressDialog(QDialog):
    """Modal progress dialog shown during PowerShell forensic extraction."""

    cancel_requested = Signal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("PowerShell History — Running")
        self.setModal(True)
        self.setMinimumWidth(420)
        self.setWindowFlags(
            self.windowFlags()
            & ~Qt.WindowType.WindowContextHelpButtonHint
            & ~Qt.WindowType.WindowCloseButtonHint
        )
        # Set to True by force_close() so closeEvent knows extraction is done
        # and should allow the close rather than intercepting it as a cancel.
        self._extraction_done = False

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(16, 16, 16, 16)

        self._lbl = QLabel("Initialising...")
        self._lbl.setWordWrap(True)
        layout.addWidget(self._lbl)

        self._bar = QProgressBar()
        self._bar.setRange(0, 100)
        self._bar.setValue(0)
        layout.addWidget(self._bar)

        self._btn_cancel = QPushButton("Cancel")
        self._btn_cancel.setFixedWidth(90)
        self._btn_cancel.clicked.connect(self._on_cancel_clicked)
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        btn_row.addWidget(self._btn_cancel)
        layout.addLayout(btn_row)

    def force_close(self) -> None:
        """Close the dialog after extraction has finished (not a cancel)."""
        self._extraction_done = True
        self.close()

    def _on_cancel_clicked(self) -> None:
        self._btn_cancel.setEnabled(False)
        self._btn_cancel.setText("Cancelling\u2026")
        self._lbl.setText("Cancelling \u2014 please wait\u2026")
        self.cancel_requested.emit()

    def set_step(self, text: str) -> None:
        if self._btn_cancel.isEnabled():
            self._lbl.setText(text)

    def set_value(self, pct: int) -> None:
        self._bar.setValue(pct)

    def set_indeterminate(self, on: bool) -> None:
        if on:
            self._bar.setRange(0, 0)
        else:
            self._bar.setRange(0, 100)

    def closeEvent(self, event) -> None:
        """Intercept X-button close — trigger cancel instead of hiding.
        When force_close() is called (extraction complete/error), allow normally."""
        if self._extraction_done:
            event.accept()
        else:
            if self._btn_cancel.isEnabled():
                self._on_cancel_clicked()
            event.ignore()

    def reject(self) -> None:
        """Esc: the same as the close button -- cancel, never just hide the
        dialog while the extraction runs on (Gemini audit 12-05)."""
        if self._extraction_done:
            super().reject()
        elif self._btn_cancel.isEnabled():
            self._on_cancel_clicked()
