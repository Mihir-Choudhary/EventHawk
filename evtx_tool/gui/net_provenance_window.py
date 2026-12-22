"""Network Provenance window: which process looked up which name, then connected where.

Non-modal.  Banner with the network coverage; the time window of the join
(seconds, adjustable: TTL is not logged); a mode switch (chains / by process /
by domain) that only regroups; filters whose tooltips say why each can be a
false alarm; search and a column filter; the table; actions on the selected
row (Process Dossier, Around this event, Threat Intel, Add to Case) and CSV /
JSON / HTML exports.  All text is plain; times follow the display time zone.
"""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QPushButton, QSpinBox,
                               QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from evtx_tool.analysis.coverage import State
from evtx_tool.analysis.coverage_text import note
from evtx_tool.analysis.net_provenance import first_seen
from evtx_tool.gui.coverage_banner import CoverageBanner
from evtx_tool.output.net_provenance_export import COLUMNS, row_values

FILTERS = {
    "All": ("", lambda r, fs: True),
    "Resolved and connected": ("The full chain: a lookup, then a connection by the same process to an address it "
                               "returned. Still only a lead.", lambda r, fs: r.match.startswith("same-process")),
    "Resolved, no observed connection": (
        "A lookup with no matching connection event. It can be a false alarm: the connection was blocked, not "
        "logged by the Sysmon config, not TCP, after the log ended, or the process only looked up the name.",
        # Only where both event types cover the time: elsewhere "no connection
        # observed" is Unavailable, not a finding (FH-14).
        lambda r, fs: r.match == "dns-only" and not r.failed and not r.no_observed),
    "Connected, no prior lookup observed": (
        "A connection with no matching lookup before it. It can be a false alarm: a hardcoded IP, an answer cached "
        "from before the log began, the hosts file, DNS over HTTPS, another process resolved it, or DNS events are "
        "not logged.", lambda r, fs: r.match == "connection-only" and not r.no_observed),
    "Failed lookups": ("Lookups whose QueryStatus is not 0. Some still logged addresses (a cached or partial "
                       "answer): their links say so.", lambda r, fs: r.failed),
    "First seen per host": ("The first lookup of each domain on each host in the loaded logs.",
                            lambda r, fs: id(r) in fs),
    "Matched another process's lookup": ("A connection to an address only another process's lookup returned: a "
                                         "weaker association.", lambda r, fs: r.match == "other-process"),
    "Process not identified": ("A lookup answer then a connection to it, where the lookup's or the connection's "
                               "process has no start in the loaded logs: which process it was is not known.",
                               lambda r, fs: r.match == "process-unknown"),
    "Inbound": ("Inbound connections: listed, never linked to lookups.", lambda r, fs: r.match == "inbound"),
}


class NetProvenanceWindow(QWidget):
    def __init__(self, result, coverage=None, parent=None, fmt_ts=None, rebuild=None):
        super().__init__(parent, Qt.WindowType.Window)
        self.setWindowTitle("Network Provenance")
        self.setAccessibleName("Network Provenance")
        self.resize(1300, 760)
        self.result, self.coverage = result, coverage
        self.fmt_ts = fmt_ts or (lambda t: t or "")
        self.rebuild = rebuild or (lambda window_s: None)
        self.open_dossier = lambda ref: None
        self.around = lambda ev: None
        self.threat_intel = lambda value, kind: None
        self.add_to_case = lambda ref, snap: None
        self.out_of_date = False
        self.ready = False
        self._mode = "chains"
        self._rows = []
        lay = QVBoxLayout(self)
        self._stale = QLabel("The loaded data changed after this view was built: reopen it to see the current data.",
                             self)
        self._stale.setVisible(False)
        lay.addWidget(self._stale)
        self.banner = CoverageBanner(self)
        lay.addWidget(self.banner)
        self._spans = QLabel(self)
        self._spans.setTextFormat(Qt.TextFormat.PlainText)
        self._spans.setWordWrap(True)
        lay.addWidget(self._spans)
        # One host per row, each span in its own column: the old lines ran
        # host, both kinds and the overlap together (user 2026-11-23).
        from PySide6.QtWidgets import QTableWidget
        self._spans_table = QTableWidget(0, 4, self)
        self._spans_table.setHorizontalHeaderLabels(["Host", "Connections seen (Sysmon 3)",
                                                     "DNS lookups seen (Sysmon 22)", "Both seen"])
        self._spans_table.setAccessibleName("Observed times on each host")
        self._spans_table.verticalHeader().setVisible(False)
        self._spans_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._spans_table.horizontalHeader().setStretchLastSection(True)
        lay.addWidget(self._spans_table)
        row = QHBoxLayout()
        row.addWidget(QLabel("Window (s):", self))
        self._win = QSpinBox(self)
        self._win.setRange(1, 86400)
        self._win.setValue(int(result.window_s))
        self._win.setAccessibleName("Time window after each lookup, in seconds")
        self._win.setToolTip("How long after a lookup a connection to an address it resolved to still counts as linked. "
                             "DNS TTL is not logged, so this is a choice, not a measured rule.")
        self._win.editingFinished.connect(lambda: self.set_window_s(self._win.value()))
        # An arrow click or key press changes the number at once: the rows and
        # exports kept the old window until Enter or focus loss (Claude audit
        # 4, L3-05).  A short pause first, so holding an arrow rebuilds once.
        from PySide6.QtCore import QTimer
        self._win_timer = QTimer(self)
        self._win_timer.setSingleShot(True)
        self._win_timer.setInterval(400)
        self._win_timer.timeout.connect(lambda: self.set_window_s(self._win.value()))
        self._win.valueChanged.connect(lambda _v: self._win_timer.start())
        row.addWidget(self._win)
        self._modebox = QComboBox(self)
        self._modebox.setAccessibleName("Group rows")
        for label, key in (("Chains", "chains"), ("By process", "process"), ("By domain", "domain")):
            self._modebox.addItem(label, key)
        self._modebox.currentIndexChanged.connect(lambda i: self.set_mode(self._modebox.itemData(i)))
        row.addWidget(self._modebox)
        self._filter = QComboBox(self)
        self._filter.setAccessibleName("Filter")
        for i, (name, (tip, _f)) in enumerate(FILTERS.items()):
            self._filter.addItem(name)
            self._filter.setItemData(i, tip, Qt.ItemDataRole.ToolTipRole)
        self._filter.currentIndexChanged.connect(self._fill)
        row.addWidget(self._filter)
        self._search = QLineEdit(self)
        self._search.setPlaceholderText("Search domain, address, process, user, host")
        self._search.setAccessibleName("Search rows")
        self._search.textChanged.connect(self._fill)
        row.addWidget(self._search, 1)
        self._colbox = QComboBox(self)
        self._colbox.setAccessibleName("Column to filter")
        self._colbox.addItem("(any column)", "")
        for c in COLUMNS:
            self._colbox.addItem(c, c)
        self._colval = QLineEdit(self)
        self._colval.setPlaceholderText("column contains…")
        self._colval.setAccessibleName("Column filter text")
        self._colbox.currentIndexChanged.connect(self._fill)
        self._colval.textChanged.connect(self._fill)
        row.addWidget(self._colbox)
        row.addWidget(self._colval)
        from evtx_tool.gui.tool_help import help_button
        row.addWidget(help_button(self, "net"))
        lay.addLayout(row)
        self._tree = QTreeWidget(self)
        self._tree.setHeaderLabels(COLUMNS)
        # Widths for what each column holds, and Match / Delay (what kind of
        # link the row is) beside Domain: every column was ~100 px, Time was
        # cut and Match and Delay were off to the right (Claude audit 4,
        # L3-04).  Only the view's order changes; exports keep COLUMNS.
        _w = {"Time": 160, "Host": 120, "Process": 200, "User": 120, "Domain": 200, "Status": 90,
              "Resolved to": 160, "Connections": 170, "First": 160, "Last": 160, "Count": 60,
              "Delay (s)": 70, "Match": 170, "No-observed filters": 130, "Priority": 70, "Reasons": 320}
        for _i, _c in enumerate(COLUMNS):
            self._tree.setColumnWidth(_i, _w.get(_c, 120))
        _hdr = self._tree.header()
        for _c in ("Delay (s)", "Match"):
            _hdr.moveSection(_hdr.visualIndex(COLUMNS.index(_c)), _hdr.visualIndex(COLUMNS.index("Domain")) + 1)
        self._tree.headerItem().setToolTip(
            COLUMNS.index("Resolved to"),
            "What the DNS lookup returned: addresses and aliases (CNAMEs), from Sysmon 22 QueryResults. "
            "A connection to one of these addresses is what links the lookup to it.")
        self._tree.setAccessibleName("Network provenance rows")
        self._tree.setRootIsDecorated(False)
        lay.addWidget(self._tree, 1)
        from evtx_tool.gui.tool_filters import attach
        attach(self._tree, "rows")                 # quick column filters (user 2026-11-23)
        self._empty = QLabel(self)
        self._empty.setTextFormat(Qt.TextFormat.PlainText)
        self._empty.setWordWrap(True)
        lay.addWidget(self._empty)
        brow = QHBoxLayout()
        for text, slot, name in (("Process Dossier", self.open_process_dossier, "Open the row's process dossier"),
                                 ("Around this event", self.around_selected, "Open an Around tab at the row"),
                                 ("Threat Intel", self.send_to_threat_intel, "Send the domain or address to Threat "
                                                                             "Intel"),
                                 ("Add to Case", self.add_selected_to_case, "Add the row to the case")):
            b = QPushButton(text, self)
            b.setAccessibleName(name)
            b.clicked.connect(slot)
            brow.addWidget(b)
        brow.addStretch()
        for fmt in ("csv", "json", "html"):
            b = QPushButton(f"Export {fmt.upper()}…", self)
            b.setAccessibleName(f"Export as {fmt.upper()}")
            b.clicked.connect(lambda _c=False, f=fmt: self._on_export(f))
            brow.addWidget(b)
        lay.addLayout(brow)
        self.set_result(result)
        self.ready = True

    # ── content ──────────────────────────────────────────────────────────────

    def set_result(self, result) -> None:
        self.result = result
        self._first = first_seen(result.rows)
        st = result.coverage.state if result.coverage is not None else None
        if result.coverage is not None:
            self.banner.set_note(note("network", "overall", result.coverage), st)
        from PySide6.QtWidgets import QTableWidgetItem
        rows = sorted(result.spans.items())
        f = lambda p: f"{self.fmt_ts(p[0])}  to  {self.fmt_ts(p[1])}" if p else "none"  # noqa: E731
        t = self._spans_table
        t.setRowCount(len(rows))
        for r, (h, sp) in enumerate(rows):
            for c, v in enumerate((h, f(sp['3']), f(sp['22']), f(sp['overlap']))):
                t.setItem(r, c, QTableWidgetItem(v))
        t.resizeColumnsToContents()
        t.setFixedHeight(t.horizontalHeader().height() + sum(t.rowHeight(r) for r in range(min(len(rows), 6)))
                         + 2 * t.frameWidth() + 2)
        t.setVisible(bool(rows))
        self._spans.setText("Observed on each host (activity outside these times is not visible):" if rows else "")
        self._spans.setVisible(bool(rows))
        self._fill()

    def table_visible(self) -> bool:
        return self._tree.isVisibleTo(self)

    def visible_rows(self) -> list:
        return list(self._rows)

    def _passes(self, r) -> bool:
        _tip, f = FILTERS[self._filter.currentText()]
        if not f(r, self._first):
            return False
        vals = row_values(r, self.fmt_ts)
        q = self._search.text().strip().lower()
        if q and q not in " ".join(vals).lower():
            return False
        col, cv = self._colbox.currentData(), self._colval.text().strip().lower()
        if col and cv and cv not in vals[COLUMNS.index(col)].lower():
            return False
        return True

    def _fill(self) -> None:
        self._rows = [r for r in self.result.rows if self._passes(r)]
        t = self._tree
        t.setCurrentItem(None)          # no selection pointing into the items cleared next
        t.clear()
        no_data = self.result.coverage is not None and self.result.coverage.state is State.UNAVAILABLE
        t.setVisible(not no_data)
        self._empty.setText("" if self._rows or no_data else "No rows in the loaded logs match the filters.")
        if no_data:
            return
        if self._mode == "chains":
            t.setRootIsDecorated(False)
            for r in self._rows:
                it = QTreeWidgetItem(t, row_values(r, self.fmt_ts))
                it.setData(0, Qt.ItemDataRole.UserRole, id(r))
            return
        t.setRootIsDecorated(True)
        groups: dict = {}
        for r in self._rows:
            k = (r.proc_image or "Unavailable") if self._mode == "process" else (r.domain or "(no lookup)")
            # One program, one group, whatever the case its path is written
            # in: Normal split 3 programs Juggernaut did not (Claude audit 4,
            # L3-10).  Shown in the first spelling seen.
            groups.setdefault(k.lower(), [k, []])[1].append(r)
        for k, rs in sorted(((v[0], v[1]) for v in groups.values()), key=lambda kv: (-len(kv[1]), kv[0].lower())):
            top = QTreeWidgetItem(t, [k] + [""] * (len(COLUMNS) - 2) + [f"{len(rs)} row(s)"])
            for r in rs:
                it = QTreeWidgetItem(top, row_values(r, self.fmt_ts))
                it.setData(0, Qt.ItemDataRole.UserRole, id(r))
        # The rows shown, not folded under their group (Gemini audit 4,
        # GEM4-113); a very large result stays folded.
        if len(self._rows) <= 500:
            t.expandAll()

    def row_count(self) -> int:
        return len(self._rows)

    def group_count(self) -> int:
        return self._tree.topLevelItemCount() if self._mode != "chains" else 0

    def set_mode(self, mode: str) -> None:
        self._mode = mode or "chains"
        i = self._modebox.findData(self._mode)
        if i >= 0 and i != self._modebox.currentIndex():
            # Its signal calls set_mode again, which fills the tree: filling
            # here too rebuilt it twice in a row (on CI that crashed, 0xC0000005).
            self._modebox.setCurrentIndex(i)
            return
        self._fill()

    def set_search(self, text: str) -> None:
        self._search.setText(text)

    def set_filter(self, name: str) -> None:
        self._filter.setCurrentText(name)
        self._fill()

    def set_column_filter(self, column: str, text: str) -> None:
        i = self._colbox.findData(column or "")
        self._colbox.setCurrentIndex(max(0, i))
        self._colval.setText(text)

    def filter_tooltips(self) -> dict:
        return {self._filter.itemText(i): self._filter.itemData(i, Qt.ItemDataRole.ToolTipRole) or ""
                for i in range(self._filter.count())}

    def set_window_s(self, seconds: int) -> None:
        if int(seconds) == int(self.result.window_s):
            return
        self._win.setValue(int(seconds))
        res = self.rebuild(int(seconds))
        if res is not None:
            self.set_result(res)

    def refresh_times(self) -> None:
        self.set_result(self.result)

    def mark_out_of_date(self) -> None:
        self.out_of_date = True
        self._stale.setVisible(True)

    # ── actions ──────────────────────────────────────────────────────────────

    def _selected(self):
        it = self._tree.currentItem()
        # A group row (By process / By domain) acts on its first row: it
        # selected nothing, so every action did nothing (GEM4-113).
        if it is not None and it.data(0, Qt.ItemDataRole.UserRole) is None and it.childCount():
            it = it.child(0)
        rid = it.data(0, Qt.ItemDataRole.UserRole) if it is not None else None
        return next((r for r in self._rows if id(r) == rid), None)

    def select_domain(self, domain: str) -> None:
        # Every row, the grouped ones too: only top-level rows were searched,
        # so it found nothing in By process / By domain (GEM4-113).
        from PySide6.QtWidgets import QTreeWidgetItemIterator
        by_id = {id(x): x for x in self._rows}
        itr = QTreeWidgetItemIterator(self._tree)
        while itr.value() is not None:
            it = itr.value()
            r = by_id.get(it.data(0, Qt.ItemDataRole.UserRole))
            if r is not None and r.domain == domain and r.match.startswith("same-process"):
                self._tree.setCurrentItem(it)
                self._tree.scrollToItem(it)
                return
            itr += 1

    def open_process_dossier(self) -> None:
        r = self._selected()
        if r is not None and r.proc_ref is not None:
            self.open_dossier(r.proc_ref)

    def around_selected(self) -> None:
        r = self._selected()
        if r is not None:
            ev = r.query_ev or (r.conn_evs[0] if r.conn_evs else None)
            if ev is not None:
                self.around(ev)

    def send_to_threat_intel(self) -> None:
        r = self._selected()
        if r is None:
            return
        if r.domain and r.domain != "Unavailable":
            self.threat_intel(r.domain, "domains")
        elif r.ip_hit:
            self.threat_intel(r.ip_hit, "ipv6" if ":" in r.ip_hit else "ipv4")

    def add_selected_to_case(self) -> None:
        r = self._selected()
        if r is not None:
            self.add_to_case(r.ref, {"domain": r.domain, "ip": r.ip_hit, "process": r.proc_image,
                                     "first": r.first or r.ts, "last": r.last, "host": r.host})

    def coverage_lines(self) -> list:
        if self.result.coverage is None:
            return []
        from evtx_tool.analysis.coverage_text import inventory_lines
        return [note("network", "overall", self.result.coverage)] + (
            inventory_lines(self.coverage) if self.coverage is not None else [])

    def shown_rows(self) -> list:
        """The rows the column filters leave (all when none is set)."""
        cf = self._tree._col_filters
        if not cf.filters:
            return list(self._rows)
        ids = set()

        def walk(it):
            if it.childCount() == 0 and cf.shown(it):
                ids.add(it.data(0, Qt.ItemDataRole.UserRole))
            for i in range(it.childCount()):
                walk(it.child(i))
        for i in range(self._tree.topLevelItemCount()):
            walk(self._tree.topLevelItem(i))
        return [r for r in self._rows if id(r) in ids]

    def export(self, path: str, fmt: str, only_shown: bool = False) -> str:
        from evtx_tool.output.net_provenance_export import export
        from evtx_tool.gui.models import display_zone_label
        return export(self.result, self.coverage_lines(), path, fmt, self.fmt_ts,
                      rows=self.shown_rows() if only_shown else self._rows, zone=display_zone_label())

    def _on_export(self, fmt) -> None:
        scope = self._tree._col_filters.export_scope(self)
        if scope == "cancel":
            return
        p, _ = QFileDialog.getSaveFileName(self, "Export network provenance", f"network-provenance.{fmt}",
                                           f"{fmt.upper()} (*.{fmt})")
        if p:
            try:
                self.export(p, fmt, only_shown=scope is True)
            except Exception as exc:                               # noqa: BLE001
                from PySide6.QtWidgets import QMessageBox
                QMessageBox.warning(self, "Network Provenance", f"The export failed: {exc}")
