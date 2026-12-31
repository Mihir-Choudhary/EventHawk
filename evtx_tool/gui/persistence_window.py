"""Persistence window: one browsable list of what was set up to survive a reboot or logon.

Layout P2 (user 2026-11-23, "I pick P2" with the per-mechanism note):

* Top: the coverage banner.  With "All" chosen it says what every list here
  can and cannot show (changes inside the period the logs cover).  With one
  mechanism chosen it says that mechanism's coverage: covered, partly covered
  or not covered, which logs it needs and which hosts have them.
* Below it, one chip per mechanism with its item count and its coverage
  ("partly covered" / "not covered" are written on the chip, never only on
  hover).  Clicking a chip shows only its items.  The counts never change with
  the search or the filters.
* The item list gets the window's width; the selected item's details (every
  field in full, the review hints with their reasons) and its evidence are on
  the right, with Open in grid, Around this event and Add to Case.  Every
  divider drags.

"No items found in the loaded logs" (covered, nothing found) reads differently
from "Not covered" (the needed events are not in the loaded logs).  All text is
plain (event data is hostile input); times follow the display time zone; a
change of the loaded data marks the window out of date instead of showing stale
results as current.
"""
from __future__ import annotations

from PySide6.QtCore import QPoint, QRect, QSize, QTimer, Qt
from PySide6.QtGui import QTextOption
from PySide6.QtWidgets import (QAbstractItemView, QButtonGroup, QCheckBox, QFileDialog, QHBoxLayout, QHeaderView,
                               QLabel, QLayout, QLineEdit, QPlainTextEdit, QPushButton, QSizePolicy, QSplitter, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from evtx_tool.analysis.coverage import State
from evtx_tool.analysis.persistence import LABELS, MECHANISMS
from evtx_tool.gui.coverage_banner import CoverageBanner

_ITEM_COLS = ["Type", "Name", "What runs", "Account", "First created", "Last changed", "Deleted", "Host", "Status",
              "Hints"]
_DETAIL_ROWS = ["Type", "Name", "What runs", "Account", "First created", "Last changed", "Deleted", "Host", "Status",
                "Review hints"]


class _FlowLayout(QLayout):
    """Lays its widgets out left to right and wraps them onto the next line."""

    def __init__(self, parent=None, spacing=6):
        super().__init__(parent)
        self._items = []
        self._sp = spacing
        self.setContentsMargins(6, 6, 6, 6)

    def addItem(self, item):                      # noqa: N802 (Qt API)
        self._items.append(item)

    def count(self):
        return len(self._items)

    def itemAt(self, i):                          # noqa: N802
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):                          # noqa: N802
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def expandingDirections(self):                # noqa: N802
        return Qt.Orientation(0)

    def hasHeightForWidth(self):                  # noqa: N802
        return True

    def heightForWidth(self, w):                  # noqa: N802
        return self._place(QRect(0, 0, w, 0), True)

    def setGeometry(self, rect):                  # noqa: N802
        super().setGeometry(rect)
        self._place(rect, False)

    def sizeHint(self):                           # noqa: N802
        return self.minimumSize()

    def minimumSize(self):                        # noqa: N802
        s = QSize()
        for it in self._items:
            s = s.expandedTo(it.minimumSize())
        m = self.contentsMargins()
        return s + QSize(m.left() + m.right(), m.top() + m.bottom())

    def _place(self, rect, test) -> int:
        m = self.contentsMargins()
        r = rect.adjusted(m.left(), m.top(), -m.right(), -m.bottom())
        x, y, line = r.x(), r.y(), 0
        for it in self._items:
            hint = it.sizeHint()
            if x + hint.width() > r.right() + 1 and line > 0:
                x, y, line = r.x(), y + line + self._sp, 0
            if not test:
                it.setGeometry(QRect(QPoint(x, y), hint))
            x += hint.width() + self._sp
            line = max(line, hint.height())
        return y + line - rect.y() + m.bottom()


def _cov_word(state) -> str:
    return {"full": "covered", "partial": "partly covered", "unavailable": "not covered"}.get(state, "not worked out")


class PersistenceWindow(QWidget):
    def __init__(self, result, coverage_lines, parent=None, fmt_ts=None):
        super().__init__(parent, Qt.WindowType.Window)
        self.setWindowTitle("Persistence")
        self.setAccessibleName("Persistence")
        self.resize(1200, 760)
        self.result = result
        self.coverage_lines = list(coverage_lines or [])
        self.fmt_ts = fmt_ts or (lambda t: t or "")
        self.show_events = lambda evs: None
        self.around = lambda ev: None
        self.add_to_case = lambda ref, snap: None
        self.out_of_date = False
        self.ready = False
        self._rows = []
        self._mech_key = ""
        lay = QVBoxLayout(self)
        self._stale = QLabel("The loaded data changed after this view was built: reopen it to see the current data.",
                             self)
        self._stale.setTextFormat(Qt.TextFormat.PlainText)
        self._stale.setVisible(False)
        lay.addWidget(self._stale)
        self.banner = CoverageBanner(self)
        lay.addWidget(self.banner)

        # ── coverage chips ────────────────────────────────────────────────
        chips_box = QWidget(self)
        chips_box.setObjectName("persistenceChips")
        chips_box.setAccessibleName("Coverage per mechanism")
        self._chip_flow = _FlowLayout(chips_box)
        sp = QSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        sp.setHeightForWidth(True)
        chips_box.setSizePolicy(sp)
        self._chip_group = QButtonGroup(self)
        self._chip_group.setExclusive(True)
        self._chips: dict = {}
        for key in [""] + list(MECHANISMS):
            b = QPushButton(chips_box)
            b.setCheckable(True)
            b.setProperty("mechanism", key)
            b.clicked.connect(lambda _c=False, k=key: self.set_mechanism(k))
            self._chip_group.addButton(b)
            self._chip_flow.addWidget(b)
            self._chips[key] = b
        cap = QHBoxLayout()
        cap_l = QLabel("Coverage per mechanism: click one to show only its items. Its coverage is shown above. "
                       "Review priorities, not verdicts.", self)
        cap_l.setWordWrap(True)
        cap.addWidget(cap_l, 1)
        lay.addLayout(cap)
        # The chips sit above a divider: in a small window the analyst drags
        # it to give the list the height (audit 2.0i I-4).
        from PySide6.QtWidgets import QScrollArea
        self._chips_scroll = QScrollArea(self)
        self._chips_scroll.setAccessibleName("Mechanisms")
        self._chips_scroll.setWidgetResizable(True)
        self._chips_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self._chips_scroll.setWidget(chips_box)
        self._chips_scroll.setMinimumHeight(28)       # it scrolls; the divider can shrink it
        self._chips_box = chips_box
        self._outer = QSplitter(Qt.Orientation.Vertical, self)
        self._outer.setChildrenCollapsible(False)
        self._outer.addWidget(self._chips_scroll)
        lower = QWidget(self._outer)
        lower_l = QVBoxLayout(lower)
        lower_l.setContentsMargins(0, 0, 0, 0)

        frow = QHBoxLayout()
        self._search = QLineEdit(self)
        self._search.setPlaceholderText("Search name, what runs, account, host")
        self._search.setAccessibleName("Search persistence items")
        self._search.textChanged.connect(self._fill_items)
        self._hints_only = QCheckBox("With review hints only", self)
        self._hints_only.toggled.connect(self._fill_items)
        frow.addWidget(self._search, 1)
        frow.addWidget(self._hints_only)
        for fmt in ("csv", "json", "html"):
            b = QPushButton(f"Export {fmt.upper()}…", self)
            b.setAccessibleName(f"Export as {fmt.upper()}")
            b.clicked.connect(lambda _c=False, f=fmt: self._on_export(f))
            frow.addWidget(b)
        from evtx_tool.gui.tool_help import help_button
        frow.addWidget(help_button(self, "persistence"))
        lower_l.addLayout(frow)

        # ── items | details + evidence ───────────────────────────────────
        self._hsplit = QSplitter(Qt.Orientation.Horizontal, self)
        self._hsplit.setChildrenCollapsible(False)
        left = QWidget(self._hsplit)
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        self._items_cap = QLabel(left)
        self._items_cap.setTextFormat(Qt.TextFormat.PlainText)
        ll.addWidget(self._items_cap)
        self._empty = QLabel(left)
        self._empty.setTextFormat(Qt.TextFormat.PlainText)
        self._empty.setWordWrap(True)
        self._empty.setVisible(False)
        ll.addWidget(self._empty)
        self._items = QTableWidget(0, len(_ITEM_COLS), left)
        self._items.setHorizontalHeaderLabels(_ITEM_COLS)
        self._items.setAccessibleName("Persistence items")
        self._items.verticalHeader().setVisible(False)     # no unnamed select-all corner button
        self._items.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._items.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        self._items.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._items.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        for c, w in enumerate((110, 190, 260, 130, 150, 150, 150, 140, 110, 220)):
            self._items.setColumnWidth(c, w)                 # bounded: the full value is in the details
        self._items.itemSelectionChanged.connect(self._fill_evidence)
        ll.addWidget(self._items, 1)
        from evtx_tool.gui.tool_filters import attach
        attach(self._items, "items")               # quick column filters (user 2026-11-23)

        right = QWidget(self._hsplit)
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        self._detail_cap = QLabel("Item details", right)
        self._detail_cap.setTextFormat(Qt.TextFormat.PlainText)
        self._detail_cap.setWordWrap(True)
        rl.addWidget(self._detail_cap)
        self._vsplit = QSplitter(Qt.Orientation.Vertical, right)
        self._vsplit.setChildrenCollapsible(False)
        # Plain text that wraps anywhere: a long path or registry key is
        # shown in full (a table cell cut it to "...CurrentVersio...").
        self._detail = QPlainTextEdit(self._vsplit)
        self._detail.setReadOnly(True)
        self._detail.setAccessibleName("Selected item details")
        self._detail.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self._detail_vals: dict = {}
        ev_box = QWidget(self._vsplit)
        el = QVBoxLayout(ev_box)
        el.setContentsMargins(0, 0, 0, 0)
        el.addWidget(QLabel("Evidence for the selected item:", ev_box))
        self._ev = QTableWidget(0, 5, ev_box)
        self._ev.setHorizontalHeaderLabels(["Time", "Event", "Action", "Log", "Record"])
        self._ev.setAccessibleName("Evidence events")
        self._ev.verticalHeader().setVisible(False)
        self._ev.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self._ev.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        el.addWidget(self._ev, 1)
        attach(self._ev, "evidence events")
        brow = QHBoxLayout()
        for text, slot, name in (("Open in grid", self.open_evidence_in_grid, "Open the evidence in the event grid"),
                                 ("Around this event", self.around_selected, "Open an Around tab at the evidence"),
                                 ("Add to Case", self.add_selected_to_case, "Add the selected item to the case")):
            b = QPushButton(text, ev_box)
            b.setAccessibleName(name)
            b.clicked.connect(slot)
            brow.addWidget(b)
        brow.addStretch()
        el.addLayout(brow)
        rl.addWidget(self._vsplit, 1)
        self._hsplit.setSizes([790, 390])
        self._vsplit.setSizes([300, 260])
        lower_l.addWidget(self._hsplit, 1)
        self._outer.addWidget(lower)
        self._outer.setStretchFactor(1, 1)
        lay.addWidget(self._outer, 1)
        self._items._col_filters.applied.connect(self._update_caption)
        self._user_sized = False                      # the analyst moved the divider: keep it
        self._outer.splitterMoved.connect(lambda *_a: setattr(self, "_user_sized", True))
        self._fill_coverage()
        self.set_mechanism("")
        self.ready = True

    def showEvent(self, ev) -> None:
        super().showEvent(ev)
        QTimer.singleShot(0, self._fit_chips)          # after the layout has given the strip its width

    def resizeEvent(self, ev) -> None:
        super().resizeEvent(ev)
        if self.isVisible():
            QTimer.singleShot(0, self._fit_chips)

    def _fit_chips(self) -> None:
        """The buttons get the height they need at the strip's real width (its
        own scrollbar not counted); the list the rest (audit 2.0j J-3)."""
        if self._user_sized or not self.isVisible():
            return
        need = self._chips_box.layout().heightForWidth(max(200, self._chips_scroll.width())) + 4
        sizes = self._outer.sizes()
        total = sum(sizes) or self.height()
        if sizes and sizes[0] == need:
            return
        self._outer.setSizes([need, max(100, total - need)])

    # ── content ──────────────────────────────────────────────────────────────

    def _count(self, mech) -> int:
        return sum(1 for i in self.result.items if i.mechanism == mech)

    def coverage_rows(self) -> dict:
        from evtx_tool.analysis.coverage_text import note
        out = {}
        for m in MECHANISMS:
            n = self.result.coverage.get(m)
            c = self._count(m)
            if n is None:
                st, txt = None, "Coverage not worked out"
            else:
                st, txt = n.state, note("persistence", m, n)
            if c:
                items = f"{c} item{'s' if c != 1 else ''}"
            elif st is State.UNAVAILABLE:
                items = "Not covered (Unavailable)"
            elif st is None:
                items = "Unavailable"
            else:
                items = "No items found in the loaded logs"
            out[m] = {"state": st.value if st else None, "note": txt, "items": items}
        return out

    def _overall_state(self, rows) -> State:
        states = {d["state"] for d in rows.values()}
        return (State.FULL if states == {"full"} else State.UNAVAILABLE if states <= {"unavailable", None}
                else State.PARTIAL)

    def _fill_coverage(self) -> None:
        rows = self.coverage_rows()
        self._cov_rows = rows
        total = len(self.result.items)
        nc = sum(1 for d in rows.values() if d["state"] in ("unavailable", None))
        pc = sum(1 for d in rows.values() if d["state"] == "partial")
        all_b = self._chips[""]
        all_b.setText(f"All  {total:,}")
        all_b.setToolTip(f"Every mechanism: {total:,} item(s); {nc} not covered, {pc} partly covered")
        all_b.setAccessibleName(f"All mechanisms, {total:,} items, {nc} not covered, {pc} partly covered")
        for m, d in rows.items():
            b = self._chips[m]
            c = self._count(m)
            st = d["state"]
            n = f"{c:,}" if c or st not in ("unavailable", None) else "Unavailable"
            extra = "" if st == "full" else f" · {_cov_word(st)}"
            b.setText(f"{LABELS[m]}  {n}{extra}")
            b.setToolTip(d["note"])
            b.setAccessibleName(f"{LABELS[m]}: {d['items']}, {_cov_word(st)}")
            b.setProperty("coverage", st or "unavailable")
            # A whole border, dashed: "border-style" alone drew none, so the
            # chip read as loose text (Claude audit 4, L4-08).
            from evtx_tool.gui.theme import COLORS
            b.setStyleSheet(f"QPushButton {{ border: 1px dashed {COLORS['text_dim']}; border-radius: 3px; "
                            "padding: 2px 6px; }" if st in ("unavailable", None) else "")

    def mechanism_note(self, key: str) -> tuple:
        """(banner text, state) for the mechanism chosen; "" = all."""
        from evtx_tool.analysis.coverage_text import ALWAYS_PERSISTENCE, persistence_mechanism_note
        rows = getattr(self, "_cov_rows", None) or self.coverage_rows()
        if not key:
            st = self._overall_state(rows)
            nc = [LABELS[m] for m, d in rows.items() if d["state"] in ("unavailable", None)]
            pc = [LABELS[m] for m, d in rows.items() if d["state"] == "partial"]
            parts = [ALWAYS_PERSISTENCE]
            if nc:
                parts.append(f"Not covered by the loaded logs: {', '.join(nc)}.")
            if pc:
                parts.append(f"Partly covered: {', '.join(pc)}.")
            if nc or pc:
                parts.append("Click a mechanism below for what it needs and which hosts have it.")
            if self.unread_note():
                parts.append(self.unread_note())
            return " ".join(parts), st
        n = self.result.coverage.get(key)
        if n is None:
            return f"{LABELS[key]}: coverage not worked out, so nothing can be said either way.", State.UNAVAILABLE
        return persistence_mechanism_note(key, n, self._count(key)), n.state

    def unread_note(self) -> str:
        """Relevant events that gave no item: counted, but shown nowhere, so a
        short list read as a clean one (Claude audit 4, L4-03)."""
        n = int(getattr(self.result, "unread", 0) or 0)
        if not n:
            return ""
        return (f"{n:,} relevant event{'s' if n != 1 else ''} could not be read (no service, task, job or "
                "account name, or an unreadable record): not in these lists.")

    def set_mechanism(self, key: str) -> None:
        """Show only *key*'s items ("" = every mechanism); the banner says its coverage."""
        key = key or ""
        self._mech_key = key
        b = self._chips.get(key)
        if b is not None and not b.isChecked():
            b.setChecked(True)
        text, st = self.mechanism_note(key)
        self.banner.set_note(text, st)
        self._fill_items()

    def mechanism(self) -> str:
        return self._mech_key

    def _visible(self):
        mech, q, ho = self._mech_key, self._search.text().strip().lower(), self._hints_only.isChecked()
        for it in self.result.items:
            if mech and it.mechanism != mech:
                continue
            if ho and not it.hints:
                continue
            if q and q not in " ".join((it.name, it.runs, it.account, it.host, it.host_shown)).lower():
                continue
            yield it

    def _fill_items(self) -> None:
        keep = self._selected() if self._rows else None
        self._rows = list(self._visible())
        t = self._items
        t.blockSignals(True)
        t.setRowCount(len(self._rows))
        for r, it in enumerate(self._rows):
            vals = [LABELS.get(it.mechanism, it.mechanism), it.name, it.runs, it.account,
                    self.fmt_ts(it.first_created) if it.first_created else "Unavailable",
                    self.fmt_ts(it.last_changed) if it.last_changed else
                    (f"loaded {self.fmt_ts(it.loaded_last)}" if it.loaded_last else ""),     # L4-07
                    self.fmt_ts(it.deleted) if it.deleted else "", it.host_shown or it.host, it.status,
                    " | ".join(it.hints)]          # the recorded Computer (L4-06)
            for c, v in enumerate(vals):
                cell = QTableWidgetItem(str(v))
                cell.setToolTip(str(v))
                if c == 0:
                    cell.setData(Qt.ItemDataRole.UserRole, r)      # the item, wherever a sort puts the row
                t.setItem(r, c, cell)
        t.blockSignals(False)
        self._update_caption()
        if keep is not None and keep in self._rows:
            self._select_row_of(keep)
        self._fill_evidence()

    def _update_caption(self) -> None:
        key = self._mech_key
        found = self._count(key) if key else len(self.result.items)
        what = LABELS[key] if key else "all mechanisms"
        shown = sum(1 for r in range(self._items.rowCount()) if not self._items.isRowHidden(r))
        self._items_cap.setText(f"Items ({what}): {shown:,} shown of {found:,} found")
        msg = ""
        if self._rows and not shown:
            msg = "No items match the column filters (Clear filters above the list shows them again)."
        elif not self._rows:
            d = (getattr(self, "_cov_rows", None) or {}).get(key) if key else None
            if found:
                msg = "No items match the search or the filters (the counts above are unchanged)."
            elif d is not None and d["state"] in ("unavailable", None):
                msg = (f"{LABELS[key]}: not covered. The events this needs are not in the loaded logs, so nothing "
                       "can be said either way.")
            elif key:
                msg = (f"{LABELS[key]}: no items found in the loaded logs."
                       + (" Partly covered: see the note above." if d is not None and d["state"] == "partial" else ""))
            else:
                msg = "No items found in the loaded logs."
        self._empty.setText(msg)
        self._empty.setVisible(bool(msg))

    def _index_at(self, view_row):
        cell = self._items.item(view_row, 0) if view_row >= 0 else None
        i = cell.data(Qt.ItemDataRole.UserRole) if cell is not None else None
        return i if isinstance(i, int) and 0 <= i < len(self._rows) else None

    def _view_row_of(self, item):
        for vr in range(self._items.rowCount()):
            i = self._index_at(vr)
            if i is not None and self._rows[i] is item:
                return vr
        return -1

    def _select_row_of(self, item) -> None:
        vr = self._view_row_of(item)
        if vr >= 0:
            self._items.selectRow(vr)

    def _selected(self):
        i = self._index_at(self._items.currentRow())
        return self._rows[i] if i is not None else None

    def _fill_detail(self, it) -> None:
        if it is None:
            vals = [""] * len(_DETAIL_ROWS)
            self._detail_cap.setText("Item details: select an item in the list to see what it runs, its times, "
                                     "its review hints and the events that prove it.")
        else:
            typ = LABELS.get(it.mechanism, it.mechanism)
            if it.mechanism in ("services", "driver_services"):
                from evtx_tool.analysis.persistence import logged_types
                lt = logged_types(it)
                if lt:                                # as the install events logged it (Codex 2.0j J-01)
                    typ += " (logged type: " + ", ".join(t or "none logged" for t in lt) + ")"
            vals = [typ, it.name, it.runs or "Unavailable",
                    it.account or "Unavailable",
                    self.fmt_ts(it.first_created) if it.first_created
                    else "Unavailable (no creation event in the loaded logs)",
                    self.fmt_ts(it.last_changed) if it.last_changed else "",
                    self.fmt_ts(it.deleted) if it.deleted else "No deletion logged",
                    it.host_shown or it.host, it.status, "\n".join(it.hints) or "None"]
            n = len(it.evidence)
            self._detail_cap.setText(f"{it.name}  ({n} evidence event{'s' if n != 1 else ''})")
        self._detail_vals = dict(zip(_DETAIL_ROWS, (str(v) for v in vals)))
        lines = []
        for k, v in self._detail_vals.items():
            v = v.replace("\n", "\n    ")                 # hints, one per line, indented
            lines.append(f"{k}:  {v}" if v else f"{k}:")
        self._detail.setPlainText("\n".join(lines) if it is not None else "")

    def _fill_evidence(self) -> None:
        import os
        it = self._selected()
        self._fill_detail(it)
        evs = it.evidence if it else []
        self._ev.setRowCount(len(evs))
        for r, e in enumerate(evs):
            vals = [self.fmt_ts(e.ts), f"{e.ev.get('provider', '')} {e.ev.get('event_id', '')}", e.action,
                    os.path.basename(str(e.ev.get("source_file") or "")), str(e.ev.get("record_id", ""))]
            for c, v in enumerate(vals):
                cell = QTableWidgetItem(v)
                cell.setToolTip(v)
                if c == 0:
                    cell.setData(Qt.ItemDataRole.UserRole, r)      # the evidence event, whatever the sort
                self._ev.setItem(r, c, cell)
        if evs:
            self._ev.selectRow(0)

    def detail_values(self) -> dict:
        return dict(self._detail_vals)

    def refresh_times(self) -> None:
        self._fill_items()                          # keeps the selected item selected

    def mark_out_of_date(self) -> None:
        self.out_of_date = True
        self._stale.setVisible(True)

    # ── test / automation helpers and actions ────────────────────────────────

    def item_names(self) -> list:
        return [it.name for it in self._rows]

    def item_hints(self, name) -> list:
        return next((it.hints for it in self.result.items if it.name == name), [])

    def select_item(self, name) -> None:
        for it in self._rows:
            if it.name == name:
                self._select_row_of(it)
                return

    def time_text(self, name) -> str:
        for it in self._rows:
            if it.name == name:
                vr = self._view_row_of(it)
                return self._items.item(vr, 4).text() if vr >= 0 else ""
        return ""

    def _selected_evidence(self):
        it = self._selected()
        if it is None or not it.evidence:
            return None
        row = self._ev.currentRow()
        if row < 0 or self._ev.isRowHidden(row):
            # No row chosen: the first one on screen; none when the column
            # filters hide every row (it acted on a hidden one, Codex H-06).
            row = next((k for k in range(self._ev.rowCount()) if not self._ev.isRowHidden(k)), -1)
            if row < 0:
                return None
        cell = self._ev.item(row, 0)
        r = cell.data(Qt.ItemDataRole.UserRole) if cell is not None else None
        return it.evidence[r if isinstance(r, int) and 0 <= r < len(it.evidence) else 0]

    def open_evidence_in_grid(self) -> None:
        it = self._selected()
        if it is not None:
            self.show_events([e.ev for e in it.evidence])

    def around_selected(self) -> None:
        e = self._selected_evidence()
        if e is not None:
            self.around(e.ev)

    def add_selected_to_case(self) -> None:
        it = self._selected()
        if it is not None:
            self.add_to_case(it.ref, {"mechanism": LABELS.get(it.mechanism, it.mechanism), "name": it.name,
                                      "status": it.status, "host": it.host})

    def export(self, path: str, fmt: str, only_shown: bool = False) -> str:
        from evtx_tool.output.persistence_export import export
        lines = [f"{LABELS[m]}: {d['note']}" for m, d in self.coverage_rows().items()]
        lines += [x for x in (self.coverage_lines or []) if x.startswith("Inputs: ")]   # lost inputs (FH-06)
        if self.unread_note():
            lines.append("Not read: " + self.unread_note())                          # L4-03
        from evtx_tool.gui.models import display_zone_label
        q = self._search.text().strip()
        cf = self._items._col_filters
        items = list(self._visible())
        col = ""
        if only_shown and cf.filters:
            items = [it for it in items if it in self._rows and cf.shown(self._view_row_of(it))]
            col = "column filters " + ", ".join(f"{cf.column_title(c)}" for c in sorted(cf.filters))
        filters = ", ".join(x for x in (f"type {LABELS[self._mech_key]}" if self._mech_key else "",
                                        f"search '{q}'" if q else "",
                                        "with hints only" if self._hints_only.isChecked() else "", col) if x)
        return export(self.result, lines, path, fmt, self.fmt_ts, zone=display_zone_label(),
                      items=items, filters=filters)

    def _on_export(self, fmt) -> None:
        scope = self._items._col_filters.export_scope(self)
        if scope == "cancel":
            return
        p, _ = QFileDialog.getSaveFileName(self, "Export persistence", f"persistence.{fmt}",
                                           f"{fmt.upper()} (*.{fmt})")
        if p:
            try:
                self.export(p, fmt, only_shown=scope is True)
            except Exception as exc:                               # noqa: BLE001
                from PySide6.QtWidgets import QMessageBox
                QMessageBox.warning(self, "Persistence", f"The export failed: {exc}")
