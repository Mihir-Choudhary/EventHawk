"""Process Dossier: the process tree and the full details of one process, in one window.

One non-modal window per main window (layout D11, 2026-11-23): the programs
and their instances across the top, the program summary on the left, and one
process at a time on the right (Back / Forward over the last 30).  A process
shows a header that stays (parent chain, key facts, the command line), then a
menu of its pages with their counts and the chosen page in the rest: the tree
(ancestors to the root, then the process and all its descendants, in time
order), fully keyboard driven, every node named for screen readers, a parent
whose start is not loaded shown as "parent not in loaded logs"; all its
details (Field / Value, an -EncodedCommand decoded beside the original); and
each activity section with its true count, 200 rows per page, newest first,
"Show all in grid", "Open event" and "Around this event".
A section whose inputs are not in the loaded logs shows its coverage line
instead of a table.  Search finds processes by image, path, command line, hash,
PID or GUID.  Nothing from the logs is ever rendered as markup.
"""
from __future__ import annotations

import logging
import os

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import (QApplication, QDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QListWidget,
                               QListWidgetItem, QPlainTextEdit, QPushButton, QSplitter, QStackedWidget, QTextEdit,
                               QToolButton, QTableWidget, QTableWidgetItem, QTabWidget, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from evtx_tool.analysis import process_index as P
from evtx_tool.analysis.coverage import State, need
from evtx_tool.analysis.coverage_text import note
from evtx_tool.gui.coverage_banner import CoverageBanner
from evtx_tool.output.dossier_export import SECTION_TITLES, entry_text, export_dossier, identity_pairs

logger = logging.getLogger(__name__)

PAGE = 200
GRID_ASK = 50_000           # "Show all in grid" asks first above this many events (FH-07)


def unattributed_lines(index) -> list:
    """What the index counted but could not tie to one process, in words (FH-18).
    Those events stay in the main grid; this view does not show them."""
    out = []
    ua = getattr(index, "unattributed", None) or {}
    total = sum(ua.values())
    if total:
        why = "; ".join(f"{r}: {n:,}" for r, n in sorted(ua.items(), key=lambda kv: -kv[1]))
        out.append(f"{total:,} event(s) in the loaded logs are not attributed to any process in this view ({why}). "
                   "They are in the main grid.")
    else:
        out.append("Every process event in the loaded logs was attributed to a process (0 not attributed).")
    if getattr(index, "cycles", 0):
        out.append(f"{index.cycles:,} parent link(s) formed a loop and were cut; those parents are not shown.")
    return out
_WMI_NOTE = "Sysmon WMI events (19, 20, 21) do not name a process; see the Persistence view for WMI subscriptions."


_READ_FAIL = ("Could not be read: {err}. This is a read failure, not an absence of events: the events of this "
              "section are not shown.")


def _view_rows(view, only_selected: bool) -> list:
    """Rows of a QTableWidget / QTreeWidget as lists of cell text (a tree's
    rows in display order, children included)."""
    from PySide6.QtWidgets import QTreeWidget, QTreeWidgetItemIterator
    if isinstance(view, QTreeWidget):
        cols = view.columnCount()
        items = []
        it = QTreeWidgetItemIterator(view)
        while it.value():
            items.append(it.value())
            it += 1
        if only_selected:
            sel = set(id(i) for i in view.selectedItems())
            items = [i for i in items if id(i) in sel]
        return [[i.text(c) for c in range(cols)] for i in items]
    cols = view.columnCount()
    rows = sorted({ix.row() for ix in view.selectedIndexes()}) if only_selected else range(view.rowCount())
    return [[(view.item(r, c).text() if view.item(r, c) else "") for c in range(cols)] for r in rows]


def _headers(view) -> list:
    from PySide6.QtWidgets import QTreeWidget
    if isinstance(view, QTreeWidget):
        h = view.headerItem()
        return [h.text(c) for c in range(view.columnCount())]
    return [(view.horizontalHeaderItem(c).text() if view.horizontalHeaderItem(c) else "")
            for c in range(view.columnCount())]


def add_copy_menu(view) -> None:
    """Right-click: Copy cell, Copy selected rows, Copy all rows (tab-separated,
    with the header); Ctrl+C copies the selected rows.  The Dossier had no copy
    menu at all (Gemini audit 4, GEM4-109)."""
    from PySide6.QtGui import QKeySequence, QShortcut
    from PySide6.QtWidgets import QMenu

    def text(rows, header=True):
        lines = (["\t".join(_headers(view))] if header else []) + ["\t".join(r) for r in rows]
        return "\n".join(lines)

    def copy(t):
        QApplication.clipboard().setText(t)

    def menu(pos):
        m = QMenu(view)
        ix = view.indexAt(pos)
        cell = ix.data() if ix.isValid() else None
        a_cell = m.addAction("Copy cell")
        a_cell.setEnabled(cell is not None)
        a_sel = m.addAction("Copy selected rows")
        a_all = m.addAction("Copy all rows")
        chosen = m.exec(view.viewport().mapToGlobal(pos))
        if chosen is a_cell and cell is not None:
            copy(str(cell))
        elif chosen is a_sel:
            copy(text(_view_rows(view, True)))
        elif chosen is a_all:
            copy(text(_view_rows(view, False)))
    view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
    view.customContextMenuRequested.connect(menu)
    sc = QShortcut(QKeySequence.StandardKey.Copy, view)
    sc.setContext(Qt.ShortcutContext.WidgetShortcut)
    sc.activated.connect(lambda: copy(text(_view_rows(view, True), header=False)))
    view._copy_rows_text = lambda only_selected=False: text(_view_rows(view, only_selected))


def kv_table(parent, name: str) -> "QTableWidget":
    """A read-only Field / Value table: one value per line inside a cell, rows
    as tall as their text, scrolled by pixel (a tall value is reachable)."""
    t = QTableWidget(0, 2, parent)
    t.setHorizontalHeaderLabels(["Field", "Value"])
    t.setAccessibleName(name)
    t.verticalHeader().setVisible(False)
    t.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
    t.setWordWrap(True)
    t.setVerticalScrollMode(QTableWidget.ScrollMode.ScrollPerPixel)
    hh = t.horizontalHeader()
    hh.setSectionResizeMode(0, hh.ResizeMode.ResizeToContents)
    hh.setStretchLastSection(True)
    hh.sectionResized.connect(lambda *_a: t.resizeRowsToContents())
    t.setMinimumHeight(60)
    add_copy_menu(t)                                       # GEM4-109
    return t


def fill_kv(t, rows) -> None:
    t.setRowCount(0)
    t.setRowCount(len(rows))
    top = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop
    for r, (k, v) in enumerate(rows):
        for c, text in enumerate((k, v)):
            it = QTableWidgetItem(str(text))
            it.setTextAlignment(top)
            t.setItem(r, c, it)
    t.resizeRowsToContents()


class Panel(QFrame):
    """A titled box that can be collapsed to its title bar or hidden."""
    hidden_by_user = Signal()

    def __init__(self, title: str, body, parent=None, collapsible: bool = True, hideable: bool = True):
        super().__init__(parent)
        self.body = body
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.header = QFrame(self)
        self.header.setObjectName("dossierPanelHeader")
        # A theme hex, which a live theme switch translates (theme.
        # _retheme_existing); palette(button) was resolved once and stayed the
        # old theme's: "Process Summary" unreadable after Light <-> Dark
        # (Gemini audit 5, GEM5-20).
        from evtx_tool.gui.theme import tc
        self.header.setStyleSheet(f"QFrame#dossierPanelHeader {{ background: {tc('#e4ddd3')}; }}")
        hl = QHBoxLayout(self.header)
        hl.setContentsMargins(4, 2, 4, 2)
        self.btn_collapse = QToolButton(self.header)
        self.btn_collapse.setArrowType(Qt.ArrowType.DownArrow)
        self.btn_collapse.setAutoRaise(True)
        self.btn_collapse.clicked.connect(lambda: self.set_collapsed(not self.collapsed))
        hl.addWidget(self.btn_collapse)
        self.title = QLabel(title, self.header)
        self.title.setTextFormat(Qt.TextFormat.PlainText)
        f = self.title.font()
        f.setBold(True)
        self.title.setFont(f)
        hl.addWidget(self.title, 1)
        self.extra = QHBoxLayout()
        hl.addLayout(self.extra)
        self.btn_hide = QPushButton("Hide", self.header)
        self.btn_hide.clicked.connect(self._hide_clicked)
        hl.addWidget(self.btn_hide)
        lay.addWidget(self.header)
        body.setParent(self)
        lay.addWidget(body, 1)
        self.btn_collapse.setVisible(collapsible)
        self.btn_hide.setVisible(hideable)
        self.collapsed = False
        self._name = title
        self._names()

    def _names(self) -> None:
        self.btn_collapse.setAccessibleName(("Expand " if self.collapsed else "Collapse ") + self._name)
        self.btn_collapse.setToolTip(("Expand " if self.collapsed else "Collapse ") + self._name.lower())
        self.btn_hide.setAccessibleName("Hide " + self._name)

    def set_title(self, text: str) -> None:
        self.title.setText(text)
        # A narrow panel cuts the title: all of it in the tooltip (L3-11).
        self.title.setToolTip(text)
        from PySide6.QtWidgets import QSizePolicy
        self.title.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)

    def set_collapsed(self, on: bool) -> None:
        self.collapsed = bool(on)
        self.body.setVisible(not self.collapsed)
        self.btn_collapse.setArrowType(Qt.ArrowType.RightArrow if self.collapsed else Qt.ArrowType.DownArrow)
        self.setMaximumHeight(self.header.sizeHint().height() if self.collapsed else 16777215)
        self._names()

    def _hide_clicked(self) -> None:
        self.hide()
        self.hidden_by_user.emit()


_LIVE_LOADERS: set = set()      # loaders without a parent, kept until they end


def _alive(obj) -> bool:
    try:
        import shiboken6
        return obj is not None and shiboken6.isValid(obj)
    except Exception:                                              # noqa: BLE001
        return obj is not None


def _reap_loader(ld) -> None:
    _LIVE_LOADERS.discard(ld)
    if _alive(ld):
        ld.deleteLater()


class _PageLoader(QThread):
    done = Signal(object, object, object, object)       # (section, offset, entries, error or None)

    def __init__(self, index, ref, section, offset, parent=None):
        super().__init__(parent)
        self._a = (index, ref, section, offset)

    def run(self):
        index, ref, section, offset = self._a
        try:
            rows, err = index.section_page(ref, section, offset, PAGE), None
        except Exception as exc:                                   # noqa: BLE001
            # It was 0 rows, "page 1 of 1" and an enabled Next (Codex B-05).
            rows, err = [], f"{type(exc).__name__}: {exc}"
        self.done.emit(section, offset, rows, err)


class DossierTab(QWidget):
    def __init__(self, win, node, parent=None):
        super().__init__(parent)
        self.win, self.index, self.node = win, win.index, node
        self._pages: dict = {}          # section -> (offset, entries)
        self._extra: dict = {}          # powershell / session: summary line
        self._errors: dict = {}         # section -> read failure (shown, exported)
        self._loaders: dict = {}
        # Layout D11 (user 2026-11-23, with Codex): the tree, the details and
        # ten activity sections shared one small box.  Now a header that stays
        # (parent chain, key facts, the command line), a menu of every page
        # with its count, and the chosen page in all the remaining space.
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.header = QFrame(self)
        self.header.setObjectName("dossierProcHeader")
        hl = QVBoxLayout(self.header)
        hl.setContentsMargins(8, 4, 8, 6)
        hl.setSpacing(3)
        self.chain = QLabel(self.header)            # names are escaped: nothing from the logs is markup
        self.chain.setTextFormat(Qt.TextFormat.RichText)
        self.chain.setWordWrap(True)
        self.chain.setAccessibleName("Parent chain")
        self.chain.linkActivated.connect(self._chain_link)
        hl.addWidget(self.chain)
        self.facts = QLabel(self.header)
        self.facts.setTextFormat(Qt.TextFormat.PlainText)
        self.facts.setWordWrap(True)
        self.facts.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.facts.setAccessibleName("Key facts of this process")
        hl.addWidget(self.facts)
        crow = QHBoxLayout()
        crow.addWidget(QLabel("Command", self.header), 0, Qt.AlignmentFlag.AlignTop)
        self.cmd = QTextEdit(self.header)          # plain text only: nothing from the logs is markup
        self.cmd.setAcceptRichText(False)
        self.cmd.setReadOnly(True)
        self.cmd.setAccessibleName("Command line")
        self.cmd.setFixedHeight(self.cmd.fontMetrics().lineSpacing() * 2 + 16)    # two lines; it scrolls
        crow.addWidget(self.cmd, 1)
        self.btn_full_cmd = QPushButton("Full command", self.header)
        self.btn_full_cmd.setAccessibleName("Show the full command line")
        self.btn_full_cmd.clicked.connect(self._full_command)
        crow.addWidget(self.btn_full_cmd, 0, Qt.AlignmentFlag.AlignTop)
        hl.addLayout(crow)
        lay.addWidget(self.header)
        self.body_split = QSplitter(Qt.Orientation.Horizontal, self)
        self.body_split.setChildrenCollapsible(False)
        self.nav = QListWidget(self.body_split)
        self.nav.setAccessibleName("Process pages")
        self.nav.setMinimumWidth(150)
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.nav.setTextElideMode(Qt.TextElideMode.ElideRight)     # the full title is the tooltip
        self.sections = QStackedWidget(self.body_split)     # the chosen page
        self.sections.setAccessibleName("Process page")
        self._page_of: dict = {}                    # key -> page widget
        tp = QWidget(self.sections)
        tl = QVBoxLayout(tp)
        tl.addWidget(QLabel("Ancestors in the loaded logs, this process and its children. Enter or "
                            "\"Open this process\" opens the selected one.", tp))
        self.tree = QTreeWidget(tp)
        add_copy_menu(self.tree)                                   # GEM4-109
        self.tree.setHeaderLabels(["Process tree"])
        self.tree.setAccessibleName("Process tree")
        self.tree.currentItemChanged.connect(self._on_tree_select)
        self.tree.itemActivated.connect(lambda *_a: self._open_selected())
        tl.addWidget(self.tree, 1)
        orow = QHBoxLayout()
        b = QPushButton("Open this process", tp)
        b.setAccessibleName("Open the selected process")
        b.clicked.connect(self._open_selected)
        orow.addWidget(b)
        orow.addStretch()
        tl.addLayout(orow)
        self.ident = kv_table(self.sections, "Process details")    # Field / Value, like the summary
        self._ident_rows: list = []
        self._nav_group("Process")
        self._add_page("tree", "Process tree", tp)
        self._add_page("details", "All process details", self.ident)
        self._nav_group("Activity")
        self._sec_widgets: dict = {}
        for s in P.SECTIONS + ("wmi", "powershell", "session"):
            self._add_section(s)
        self.nav.currentItemChanged.connect(self._on_nav)
        self.body_split.setStretchFactor(0, 0)
        self.body_split.setStretchFactor(1, 1)
        self.body_split.setSizes([200, 800])
        lay.addWidget(self.body_split, 1)
        self._build_tree()
        self._render_identity()
        self.show_page("tree")                     # a process opens on its tree (user 2026-11-23)

    # ── pages ────────────────────────────────────────────────────────────────

    _SHORT = {"files": "Files", "registry": "Registry", "network": "Network", "dns": "DNS",
              "images": "DLL / image loads", "injection": "Injection / access", "pipes": "Named pipes",
              "wmi": "WMI", "powershell": "PowerShell", "session": "Same logon"}

    def _nav_group(self, text: str) -> None:
        it = QListWidgetItem(text.upper(), self.nav)
        it.setFlags(Qt.ItemFlag.NoItemFlags)
        f = it.font()
        f.setPointSizeF(max(6.0, f.pointSizeF() * 0.85))
        it.setFont(f)
        it.setSizeHint(self._nav_row_size())

    def _nav_row_size(self):
        from PySide6.QtCore import QSize
        return QSize(0, self.nav.fontMetrics().height() + 6)      # every page in view, no scrolling

    def _add_page(self, key: str, title: str, widget, count_text: str = "", tip: str = "") -> None:
        self.sections.addWidget(widget)
        self._page_of[key] = widget
        it = QListWidgetItem(self.nav)
        it.setData(Qt.ItemDataRole.UserRole, key)
        it.setToolTip(tip or title)
        it.setSizeHint(self._nav_row_size())
        self._nav_items = getattr(self, "_nav_items", {})
        self._nav_items[key] = it
        self._set_nav(key, title, count_text)

    def _set_nav(self, key: str, title: str, count_text: str) -> None:
        it = self._nav_items[key]
        it.setText(f"{title}  ({count_text})" if count_text != "" else title)
        it.setData(Qt.ItemDataRole.AccessibleTextRole, it.text())

    def _nav_count(self, s) -> str:
        if s == "wmi":
            return "not attributable"
        if s in ("powershell", "session"):
            if s in self._errors:
                return "read failed"
            if s not in self._pages:
                return "open to load"
            return f"{len(self._pages[s][1]):,}"
        if s in self._errors:
            return "read failed"
        n = self.index.section_count(self.node.ref, s)
        if not n and self._section_unavailable(s):
            # "(0)" read as "no activity" where the page's log is not loaded
            # at all; the page says so (Claude audit 4, L3-06).
            return "not loaded"
        return f"{n:,}"

    def _section_unavailable(self, s) -> bool:
        """True when this section's inputs are not loaded for this process's host."""
        cov = self.win.coverage
        if cov is None:
            return False
        try:
            hm = getattr(self.index, "hostmap", None)
            hs = cov.hosts_for(hm.key, self.node.host) if hm is not None and hasattr(cov, "hosts_for") else []
            return need(cov, "process", s, hosts=hs or [self.node.host]).state is State.UNAVAILABLE
        except Exception:                                          # noqa: BLE001
            return False

    def _refresh_nav(self, s) -> None:
        if getattr(self, "_nav_items", {}).get(s) is not None:
            self._set_nav(s, self._SHORT.get(s, s), self._nav_count(s))

    def current_page(self) -> str:
        it = self.nav.currentItem()
        return it.data(Qt.ItemDataRole.UserRole) if it is not None else ""

    def show_page(self, key: str) -> None:
        it = self._nav_items.get(key)
        if it is not None:
            self.nav.setCurrentItem(it)

    def _on_nav(self, cur, _prev) -> None:
        key = cur.data(Qt.ItemDataRole.UserRole) if cur is not None else None
        if key not in self._page_of:
            return
        self.sections.setCurrentWidget(self._page_of[key])
        if key in self._sec_widgets:
            self._ensure(key)

    def page_titles(self) -> list:
        return [self.nav.item(i).text() for i in range(self.nav.count())
                if self.nav.item(i).data(Qt.ItemDataRole.UserRole)]

    # ── header ───────────────────────────────────────────────────────────────

    def _render_header(self) -> None:
        import html
        n = self.node
        chain = list(reversed(self.index.ancestors(n.ref)))
        self._chain_refs = [a.ref for a in chain]

        def name(x):
            return html.escape(f"{os.path.basename((x.image or '?').replace(chr(92), '/'))} ({x.pid})")
        parts = []
        for i, a in enumerate(chain):
            if a.placeholder:
                parts.append(html.escape(f"parent not in loaded logs (PID {a.pid if a.pid is not None else '?'})"))
            else:
                parts.append(f'<a href="#{i}">{name(a)}</a>')
        parts.append(f"<b>{name(n)}</b>")
        self.chain.setText("Parent chain: " + " &rarr; ".join(parts)
                           + ("" if chain else html.escape("   (no parent process in the loaded logs)")))
        d = {}
        for k, v in self._ident_rows:
            d.setdefault(k, v)
        facts = [f"{k} {d[k]}" for k in ("User", "Start", "End", "Lifetime", "Integrity level", "Logon ID")
                 if k in d]
        self.facts.setText("     ".join(facts))
        cmd = d.get("Command line", "")
        dec = d.get("Decoded -EncodedCommand")
        self.cmd.setPlainText(cmd + (f"\ndecoded: {dec}" if dec else ""))

    def _chain_link(self, href: str) -> None:
        try:
            ref = self._chain_refs[int(href.lstrip("#"))]
        except (ValueError, IndexError):
            return
        self.win.open_ref(ref)

    def command_text(self) -> str:
        return self.cmd.toPlainText()

    def _full_command(self) -> None:
        dlg = QDialog(self)
        dlg.setWindowTitle("Full command line")
        dl = QVBoxLayout(dlg)
        t = QPlainTextEdit(dlg)
        t.setReadOnly(True)
        t.setAccessibleName("Full command line")
        t.setPlainText("\n\n".join(f"{k}:\n{v}" for k, v in self._ident_rows
                                    if k in ("Command line", "Decoded -EncodedCommand", "Parent command line")))
        dl.addWidget(t)
        b = QPushButton("Close", dlg)
        b.clicked.connect(dlg.accept)
        dl.addWidget(b, 0, Qt.AlignmentFlag.AlignRight)
        dlg.resize(720, 360)
        dlg.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)    # one per click, gone when closed (G-5)
        self._cmd_dialog = dlg                      # tests read it
        dlg.open()

    # ── tree ─────────────────────────────────────────────────────────────────

    def _label(self, n) -> str:
        fmt = self.win.fmt_ts
        if n.placeholder:
            return f"parent not in loaded logs: {n.image or '?'} (PID {n.pid if n.pid is not None else '?'})"
        badges = [b for s, b in (("network", "network"), ("injection", "injection"), ("files", "files"))
                  if self.index.section_count(n.ref, s)]
        inf = "  (inferred)" if n.inferred else ""
        start = fmt(n.start) if n.start else "start not in loaded logs"
        return (f"{os.path.basename((n.image or '?').replace(chr(92), '/'))}  PID {n.pid}  {start}{inf}"
                + (f"  [{', '.join(badges)}]" if badges else ""))

    def _item(self, parent, n) -> QTreeWidgetItem:
        it = QTreeWidgetItem(parent, [self._label(n)])
        it.setData(0, Qt.ItemDataRole.UserRole, n.ref)
        kids = len(self.index.children(n.ref))
        it.setData(0, Qt.ItemDataRole.AccessibleTextRole, f"{self._label(n)}, {kids} children")
        return it

    def _build_tree(self) -> None:
        self.tree.clear()
        chain = list(reversed(self.index.ancestors(self.node.ref)))
        parent = self.tree
        for a in chain:
            parent = self._item(parent, a)
            parent.setExpanded(True)
        me = self._item(parent, self.node)
        self._fill_children(me, self.node, set())
        me.setExpanded(True)
        self.tree.setCurrentItem(me)

    def _fill_children(self, item, n, seen) -> None:
        if n.ref in seen:
            return
        seen.add(n.ref)
        for c in self.index.children(n.ref):
            ci = self._item(item, c)
            self._fill_children(ci, c, seen)

    def tree_names(self) -> list:
        out = []

        def walk(it):
            out.append(it.text(0))
            for i in range(it.childCount()):
                walk(it.child(i))
        for i in range(self.tree.topLevelItemCount()):
            walk(self.tree.topLevelItem(i))
        return out

    def tree_accessible_names_ok(self) -> bool:
        ok = True

        def walk(it):
            nonlocal ok
            if not it.data(0, Qt.ItemDataRole.AccessibleTextRole):
                ok = False
            for i in range(it.childCount()):
                walk(it.child(i))
        for i in range(self.tree.topLevelItemCount()):
            walk(self.tree.topLevelItem(i))
        return ok and bool(self.tree.accessibleName())

    def selected_name(self) -> str:
        it = self.tree.currentItem()
        return it.text(0) if it else ""

    def tree_has_focus_item(self) -> bool:
        return self.tree.currentItem() is not None

    def key(self, name: str) -> None:
        k = {"Down": Qt.Key.Key_Down, "Up": Qt.Key.Key_Up, "Left": Qt.Key.Key_Left, "Right": Qt.Key.Key_Right}[name]
        self.tree.setFocus()
        for t in (QKeyEvent.Type.KeyPress, QKeyEvent.Type.KeyRelease):
            QApplication.sendEvent(self.tree, QKeyEvent(t, k, Qt.KeyboardModifier.NoModifier))

    def _on_tree_select(self, cur, _prev) -> None:
        pass                      # details follow "Open this process" (or a double-click), not every arrow key

    def _open_selected(self) -> None:
        it = self.tree.currentItem()
        if it is not None:
            self.win.open_ref(it.data(0, Qt.ItemDataRole.UserRole))

    # ── identity ─────────────────────────────────────────────────────────────

    def _render_identity(self) -> None:
        rows = identity_pairs(self.node, self.index, self.win.fmt_ts)
        self._ident_rows = list(rows)
        fill_kv(self.ident, self._ident_rows)
        self._render_header()

    def identity_text(self) -> str:
        return "\n".join(f"{k}: {v}" for k, v in self._ident_rows)

    # ── sections ─────────────────────────────────────────────────────────────

    def _sec_at(self, i):
        w = self.sections.widget(i)
        return next((s for s, d in self._sec_widgets.items() if d["w"] is w), None)

    def section_shown(self):
        """The activity section on screen, or None (tree / details page)."""
        return self._sec_at(self.sections.currentIndex())

    def _add_section(self, s) -> None:
        w = QWidget(self.sections)
        lay = QVBoxLayout(w)
        info = QLabel(w)
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setWordWrap(True)
        lay.addWidget(info)
        tbl = QTableWidget(0, 4, w)
        add_copy_menu(tbl)                                   # GEM4-109
        tbl.setHorizontalHeaderLabels(["Time", "Side", "Link", "What"])
        tbl.setAccessibleName(f"{SECTION_TITLES.get(s, s)} events")
        tbl.verticalHeader().setVisible(False)
        tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        tbl.horizontalHeader().setStretchLastSection(True)
        # Rows as tall as the text needs: the native style's 30 px rows left
        # 7 visible at 1300 x 820 (Codex G-04).
        tbl.verticalHeader().setDefaultSectionSize(tbl.fontMetrics().height() + 8)
        lay.addWidget(tbl)
        row = QHBoxLayout()
        btns = {}
        for key, text in (("prev", "Previous page"), ("next", "Next page"), ("grid", "Show all in grid"),
                          ("open", "Open event"), ("around", "Around this event")):
            b = QPushButton(text, w)
            b.setAccessibleName(f"{text} ({SECTION_TITLES.get(s, s)})")
            row.addWidget(b)
            btns[key] = b
        row.addStretch()
        lay.addLayout(row)
        btns["prev"].clicked.connect(lambda: self._page(s, -1))
        btns["next"].clicked.connect(lambda: self._page(s, +1))
        btns["grid"].clicked.connect(lambda: self.show_section_in_grid(s))
        btns["open"].clicked.connect(lambda: self._open_row(s))
        btns["around"].clicked.connect(lambda: self._around_row(s))
        self._sec_widgets[s] = {"w": w, "info": info, "table": tbl, "btns": btns}
        self._add_page(s, self._SHORT.get(s, s), w, self._nav_count(s), tip=SECTION_TITLES.get(s, s))
        self._set_info(s)

    def _note_for(self, s) -> str:
        if s == "wmi":
            return _WMI_NOTE
        cov = self.win.coverage
        if cov is None:
            return ""
        # The process's own host, found through the index's host map; never
        # every host (a miss used to describe the whole dataset, A-3).
        hm = getattr(self.index, "hostmap", None)
        hs = cov.hosts_for(hm.key, self.node.host) if hm is not None and hasattr(cov, "hosts_for") else []
        n = need(cov, "process", s, hosts=hs or [self.node.host])
        return note("process", s, n) if n.state is not State.FULL else ""

    def section_notes(self) -> dict:
        out = {}
        for s in P.SECTIONS:
            parts = [x for x in (self._note_for(s),
                                 _READ_FAIL.format(err=self._errors[s]) if s in self._errors else "") if x]
            out[s] = "\n".join(parts)
        return out

    def _set_info(self, s) -> None:
        self._refresh_nav(s)
        d = self._sec_widgets[s]
        nt = self._note_for(s)
        if s in ("powershell", "session"):
            rows = self._pages.get(s, (0, []))[1]
            d["table"].setVisible(bool(rows))
            for k in ("prev", "next"):
                d["btns"][k].setEnabled(False)
            extra = self._extra.get(s, "")
            d["info"].setText((extra or ("Loading…" if s not in self._pages else
                                         "No events of this kind for this process in the loaded logs."))
                              + (f"\n{nt}" if nt else ""))
            return
        if s in self._errors:
            d["info"].setText(_READ_FAIL.format(err=self._errors[s]) + (f"\n{nt}" if nt else ""))
            d["table"].setVisible(False)
            for b in d["btns"].values():
                b.setEnabled(False)
            return
        total = self.index.section_count(self.node.ref, s) if s != "wmi" else 0
        if s == "wmi" or (nt and not total):
            d["info"].setText(nt)
            d["table"].setVisible(False)
            for b in d["btns"].values():
                b.setEnabled(False)
            return
        off = self._pages.get(s, (0, []))[0]
        pages = max(1, -(-total // PAGE))
        shown = len(self._pages.get(s, (0, []))[1])
        txt = (f"{total:,} event(s), newest first; page {off // PAGE + 1} of {pages}"
               if total else "No events of this kind for this process in the loaded logs.")
        d["info"].setText(txt + (f"\n{nt}" if nt else ""))
        d["table"].setVisible(bool(total))
        d["btns"]["prev"].setEnabled(off > 0)
        d["btns"]["next"].setEnabled(off + shown < total)

    def _ensure(self, s, offset=0, wait=False) -> None:
        if s is None or s == "wmi":
            return
        if s in ("powershell", "session"):
            if s not in self._pages:
                self._load_extra(s)
            return
        if s in self._pages and self._pages[s][0] == offset:
            return
        if self.index._jm_dir is None:
            try:
                rows, err = self.index.section_page(self.node.ref, s, offset, PAGE), None
            except Exception as exc:                               # noqa: BLE001
                rows, err = [], f"{type(exc).__name__}: {exc}"
            self._on_page(s, offset, rows, err)
            return
        run = self._loaders.get(s)
        if _alive(run) and run.isRunning():
            if wait:
                run.wait()
                QApplication.processEvents()
            return
        # Not a child of this tab: the Dossier window is deleted when closed,
        # and Qt aborts EventHawk when a running thread is deleted with its
        # owner (audit 2.0h H-1).  The main window owns it (its close waits for
        # its threads); its result is dropped when this tab is gone.
        owner = self.win.parent() if self.win is not None else None
        ld = _PageLoader(self.index, self.node.ref, s, offset, owner)
        if owner is None:
            _LIVE_LOADERS.add(ld)
        ld.done.connect(self._on_page)
        ld.finished.connect(lambda ld=ld: _reap_loader(ld))
        self._loaders[s] = ld
        ld.start()
        if wait:
            ld.wait()
            QApplication.processEvents()

    def _load_extra(self, s) -> None:
        """PowerShell and logon-session sections come from the window's providers."""
        from evtx_tool.core.evidence_ref import ref_for_event
        fmt = self.win.fmt_ts
        rows = []
        self._errors.pop(s, None)        # this read decides; an earlier failure is not carried on
        if s == "powershell":
            from evtx_tool.analysis.ps_adapter import ps_sections
            try:
                sec = ps_sections(self.index, self.win.ps_events(self.node)).get(self.node.ref)
            except Exception as exc:                               # noqa: BLE001
                # A failed read is not "no events" (Codex B-05).
                sec = None
                self._errors[s] = f"{type(exc).__name__}: {exc}"
                self._extra[s] = "PowerShell events " + _READ_FAIL.format(err=self._errors[s])[0].lower() \
                    + _READ_FAIL.format(err=self._errors[s])[1:]
            if sec is not None:
                for e in sec.events:
                    ed = e.get("event_data") or {}
                    what = str(ed.get("ScriptBlockText") or ed.get("Payload") or "")[:300].replace("\n", " ")
                    rows.append(P.Entry(e, P.iso_z(e.get("timestamp")), "as_actor", True))
                    rows[-1].what = f"{e.get('event_id')}: {what}"
                done = sum(1 for b in sec.blocks if b.complete)
                clash = sum(1 for b in sec.blocks if b.conflicts)
                self._extra[s] = (f"{len(sec.events):,} PowerShell event(s) by this process (matched by host, PID "
                                  f"and lifetime: inferred); {len(sec.blocks)} script block(s), {done} complete"
                                  + (f"; {clash} with a fragment logged twice with different text (first shown)"
                                     if clash else ""))
        else:
            sess, failed = None, None
            try:
                sess = self.win.session_for(self.node)
            except Exception as exc:                               # noqa: BLE001
                failed = f"{type(exc).__name__}: {exc}"
            if failed:
                self._errors[s] = failed
                self._extra[s] = "The logon session " + _READ_FAIL.format(err=failed)[0].lower() \
                    + _READ_FAIL.format(err=failed)[1:]
            elif sess:
                self._extra[s] = (f"Logon ID {sess.get('lid')} of {sess.get('user') or '?'}, logon type "
                                  f"{sess.get('logon_type') or '?'} {sess.get('logon_type_label') or ''}, from "
                                  f"{fmt(sess.get('start_ts'))}; duration {sess.get('duration')}")
                if isinstance(sess.get("logon_ev"), dict):
                    e = sess["logon_ev"]
                    rows.append(P.Entry(e, P.iso_z(e.get("timestamp")), "as_actor", False))
                    rows[-1].what = "logon (4624)"
            else:
                self._extra[s] = ("Unavailable: no logon session for this process's Logon ID in the loaded logs"
                                  if self.node.logon_id else "Unavailable: the process event names no Logon ID")
        self._on_page(s, 0, rows)

    def _on_page(self, s, offset, rows, error=None) -> None:
        if not _alive(self):              # a page that ended after its tab closed
            return
        if error:
            self._errors[s] = error
        elif s not in ("powershell", "session"):
            self._errors.pop(s, None)
        self._pages[s] = (offset, rows)
        self._refresh_nav(s)
        t = self._sec_widgets[s]["table"]
        fmt = self.win.fmt_ts
        t.setRowCount(len(rows))
        for r, e in enumerate(rows):
            vals = [fmt(e.ts), "this process acts" if e.direction == "as_actor" else "done to this process",
                    "inferred (PID)" if e.inferred else "GUID", getattr(e, "what", None) or entry_text(s, e)]
            for c, v in enumerate(vals):
                t.setItem(r, c, QTableWidgetItem(v))
        self._set_info(s)

    def _page(self, s, step) -> None:
        off = self._pages.get(s, (0, []))[0] + step * PAGE
        self._ensure(s, max(0, off))

    def extra_info(self, s) -> str:
        """The summary line of the PowerShell or logon-session section (loads it)."""
        self._ensure(s)
        return self._extra.get(s, "")

    def page_info(self, s) -> tuple:
        """(rows shown, page number, pages, total) for section *s*."""
        self._ensure(s, self._pages.get(s, (0, []))[0], wait=True)
        total = self.index.section_count(self.node.ref, s)
        off, rows = self._pages.get(s, (0, []))
        return len(rows), off // PAGE + 1, max(1, -(-total // PAGE)), total

    def _row_entry(self, s):
        t = self._sec_widgets[s]["table"]
        rows = self._pages.get(s, (0, []))[1]
        r = t.currentRow()
        return rows[r] if 0 <= r < len(rows) else (rows[0] if rows else None)

    def show_section_in_grid(self, s) -> None:
        if s in ("powershell", "session"):
            # These sections live in the tab, not in the index (FH-16).
            self._ensure(s)
            entries = self._pages.get(s, (0, []))[1]
        else:
            try:
                total = self.index.section_count(self.node.ref, s)
                if total > GRID_ASK and not self.win.confirm(
                        f"Show all {total:,} {SECTION_TITLES.get(s, s)} events of this process in the grid? Loading "
                        f"them can take a while and a lot of memory."):
                    return
                entries = self.index.section_page(self.node.ref, s, 0, total)
            except Exception as exc:                               # noqa: BLE001
                # Said, not raised out of the button: the click did nothing and
                # the failure went to the console only (Codex D-03).
                logger.exception("dossier: full section read failed")
                self._errors[s] = f"{type(exc).__name__}: {exc}"
                self._set_info(s)
                self.win.warn(f"The {SECTION_TITLES.get(s, s)} events of this process could not be read, so "
                              f"they were not shown in the grid: {self._errors[s]}. This is a read failure, not "
                              "an absence of events.")
                return
        self.win.show_events([e.ev for e in entries], f"Process Dossier: {SECTION_TITLES.get(s, s)}")

    def page_errors(self) -> dict:
        """{section: read failure} -- the export says a section could not be read."""
        return dict(self._errors)

    def extra_sections(self) -> list:
        """[(section, summary line, entries)] of the PowerShell and session sections, for the export."""
        out = []
        for s in ("powershell", "session"):
            self._ensure(s)
            out.append((s, self._extra.get(s, ""), self._pages.get(s, (0, []))[1]))
        return out

    def _open_row(self, s) -> None:
        e = self._row_entry(s)
        if e is not None:
            self.win.show_events([e.ev], "Process Dossier event")

    def _around_row(self, s) -> None:
        e = self._row_entry(s)
        if e is not None:
            self.win.around(e.ev)

    def _around_start(self) -> None:
        if self.node.start_ev is not None:
            self.win.around(self.node.start_ev)

    def _add_to_case(self) -> None:
        self.win.add_to_case(self.node.ref, {"image": self.node.image, "pid": self.node.pid,
                                             "start": self.node.start, "host": self.node.host})

    def refresh(self) -> None:
        self._build_tree()
        self._render_identity()
        for s, (off, rows) in list(self._pages.items()):
            if s in ("powershell", "session"):
                self._pages.pop(s)
                self._load_extra(s)
            else:
                self._on_page(s, off, rows)


class ProcessDossierWindow(QWidget):
    def __init__(self, index, coverage=None, parent=None, fmt_ts=None):
        super().__init__(parent, Qt.WindowType.Window)
        self.setWindowTitle("Process Dossier")
        self.setAccessibleName("Process Dossier")
        self.resize(1300, 820)
        scr = QApplication.primaryScreen()          # a bigger screen gives the process more rows (90 % of it)
        if scr is not None:
            av = scr.availableGeometry()
            self.resize(max(1300, min(int(av.width() * 0.9), av.width())),
                        max(820, min(int(av.height() * 0.9), av.height())))
        self.index, self.coverage = index, coverage
        self.fmt_ts = fmt_ts or (lambda t: t or "")
        self.show_events = lambda evs, label="": None
        self.around = lambda ev: None
        self.add_to_case = lambda ref, snap: None
        self.ps_events = lambda node: []          # PowerShell events on the node's host and PID
        self.confirm = self._ask_yes_no            # ask before a large load (tests replace it)
        self.warn = self._warn_box                 # a failure the analyst must see (tests replace it)
        self.session_for = lambda node: None      # the logon session of the node's Logon ID
        self.out_of_date = False
        lay = QVBoxLayout(self)
        self._stale = QLabel("The loaded data changed after this view was built: reopen it to see the current data.",
                             self)
        self._stale.setVisible(False)
        lay.addWidget(self._stale)
        self._notice = QLabel(self)                 # why the window shows what it shows (F-2)
        self._notice.setTextFormat(Qt.TextFormat.PlainText)
        self._notice.setWordWrap(True)
        self._notice.setAccessibleName("Process Dossier notice")
        self._notice.setVisible(False)
        lay.addWidget(self._notice)
        self.banner = CoverageBanner(self)
        if coverage is not None:
            self.banner.set_need("process", "overall", need(coverage, "process", "overall"))
        lay.addWidget(self.banner)
        self._unattr = QLabel("\n".join(unattributed_lines(index)), self)
        self._unattr.setTextFormat(Qt.TextFormat.PlainText)
        self._unattr.setWordWrap(True)
        self._unattr.setAccessibleName("Events not attributed to a process")
        self._unattr.setVisible(bool(self._unattr.text()))
        lay.addWidget(self._unattr)
        srow = QHBoxLayout()
        self._q = QLineEdit(self)
        self._q.setPlaceholderText("Find a process: image name or path, command-line text, hash, PID or GUID")
        self._q.setAccessibleName("Find a process")
        self._q.returnPressed.connect(lambda: self.open_search(self._q.text()))
        b = QPushButton("Find", self)
        b.setAccessibleName("Find processes")
        b.clicked.connect(lambda: self.open_search(self._q.text()))
        srow.addWidget(self._q, 1)
        srow.addWidget(b)
        for fmt in ("html", "json"):
            e = QPushButton(f"Export {fmt.upper()}…", self)
            self._export_btns = getattr(self, "_export_btns", []) + [e]
            e.setAccessibleName(f"Export this dossier as {fmt.upper()}")
            e.clicked.connect(lambda _c=False, f=fmt: self._on_export(f))
            srow.addWidget(e)
        from evtx_tool.gui.tool_help import help_button
        srow.addWidget(help_button(self, "dossier"))
        lay.addLayout(srow)
        self._btn_show_prog = QPushButton("Programs", self)
        self._btn_show_sum = QPushButton("Summary", self)
        self._btn_focus = QPushButton("Focus", self)
        for btn, name, key in ((self._btn_show_prog, "Show the programs list", "Ctrl+Shift+P"),
                               (self._btn_show_sum, "Show the program summary", "Ctrl+Shift+S"),
                               (self._btn_focus, "Give the whole window to the process", "F11")):
            btn.setCheckable(True)
            btn.setChecked(btn is not self._btn_focus)
            btn.setAccessibleName(name)
            btn.setToolTip(f"{name} ({key})")
        for i, btn in enumerate((self._btn_show_prog, self._btn_show_sum, self._btn_focus)):
            srow.insertWidget(2 + i, btn)
        self._btn_show_prog.toggled.connect(lambda _on: self._update_panels())
        self._btn_show_sum.toggled.connect(lambda _on: self._update_panels())
        self._btn_focus.toggled.connect(self._set_focus)
        self._hidden_note = QLabel(self)            # what is hidden, and how to bring it back
        self._hidden_note.setTextFormat(Qt.TextFormat.PlainText)
        self._hidden_note.setAccessibleName("Hidden parts of the Process Dossier")
        self._btn_restore = QPushButton("Show again", self)
        self._btn_restore.setAccessibleName("Show the hidden parts again")
        self._btn_restore.clicked.connect(self._restore_all)
        hrow = QHBoxLayout()
        hrow.addWidget(self._hidden_note)
        hrow.addWidget(self._btn_restore)
        hrow.addStretch()
        lay.addLayout(hrow)
        # Layout D11 (user 2026-11-23, designed with Codex): the programs and
        # instances across the full width (every column in view); below, the
        # program summary on the left (drag its edge to widen it) and the
        # process on the right with most of the room.
        self._vsplit = QSplitter(Qt.Orientation.Vertical, self)
        self._vsplit.setChildrenCollapsible(False)
        self._results = QTreeWidget()
        add_copy_menu(self._results)                                   # GEM4-109
        self._results.setHeaderLabels(["Program", "Instances", "First seen", "Last seen", "Hosts", "Command line"])
        self._results.setAccessibleName("Search results")
        for c, wd in ((0, 330), (1, 70), (2, 170), (3, 170), (4, 150)):
            self._results.setColumnWidth(c, wd)
        self._results.itemActivated.connect(self._on_result)
        self._results.itemClicked.connect(self._on_result)     # one click shows it
        self._results.itemExpanded.connect(self._fill_program)
        self._programs: dict = {}                  # open_all: program key -> its instances
        self._shelf = Panel("Programs and instances", self._results, self._vsplit, collapsible=False)
        from evtx_tool.gui.tool_filters import attach
        # Quick column filters (user 2026-11-23): a program row stands for its
        # instances, so its Command line values are their real command lines
        # (not "N different command lines"), its hosts and start dates theirs.
        attach(self._results, "programs", values_for=self._list_values)
        self._shelf.setVisible(False)
        self._hsplit = QSplitter(Qt.Orientation.Horizontal, self._vsplit)
        self._hsplit.setChildrenCollapsible(False)
        self._summary = kv_table(None, "Program summary")
        self._summary_lines: list = []
        self._sum_panel = Panel("Program summary", self._summary, self._hsplit, collapsible=False)
        self._sum_panel.setMinimumWidth(220)
        box = QWidget()
        bl = QVBoxLayout(box)
        bl.setContentsMargins(0, 0, 0, 0)
        self._hint = QLabel(box)
        self._hint.setTextFormat(Qt.TextFormat.PlainText)
        self._hint.setWordWrap(True)
        self._hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._hint.setAccessibleName("Process Dossier hint")
        bl.addWidget(self._hint, 1)
        self.tabs = QTabWidget(box)                 # the processes viewed (history); its tab bar is hidden
        self.tabs.tabBar().hide()
        self.tabs.setDocumentMode(True)
        self.tabs.tabCloseRequested.connect(self._close_tab)
        self.tabs.currentChanged.connect(lambda _i: self._update_panels())
        bl.addWidget(self.tabs, 1)
        self._proc_panel = Panel("Process", box, self._hsplit, collapsible=False, hideable=False)
        self._btn_back = QPushButton("◀ Back", self._proc_panel.header)
        self._btn_fwd = QPushButton("Forward ▶", self._proc_panel.header)
        self._btn_close = QPushButton("Close", self._proc_panel.header)
        self._btn_case = QPushButton("Add to Case", self._proc_panel.header)
        self._btn_around = QPushButton("Around its start", self._proc_panel.header)
        for btn, name, slot in ((self._btn_back, "Back to the process viewed before (Alt+Left)", lambda: self._step(-1)),
                                (self._btn_fwd, "Forward to the next process viewed (Alt+Right)", lambda: self._step(1)),
                                (self._btn_close, "Close this process",
                                 lambda: self._close_tab(self.tabs.currentIndex())),
                                (self._btn_case, "Add this process to the case",
                                 lambda: self.current() and self.current()._add_to_case()),
                                (self._btn_around, "Open an Around tab at the start",
                                 lambda: self.current() and self.current()._around_start())):
            btn.setAccessibleName(name)
            btn.setToolTip(name)
            btn.clicked.connect(slot)
            self._proc_panel.extra.addWidget(btn)
        self._shelf.hidden_by_user.connect(lambda: self._btn_show_prog.setChecked(False))
        self._sum_panel.hidden_by_user.connect(lambda: self._btn_show_sum.setChecked(False))
        self._hsplit.setStretchFactor(0, 0)
        self._hsplit.setStretchFactor(1, 1)
        self._hsplit.setSizes([330, 950])           # the summary's width; drag the edge to change it
        self._vsplit.setStretchFactor(0, 0)
        self._vsplit.setStretchFactor(1, 1)
        self._vsplit.setSizes([420, 330])           # browsing: the list has the room
        self._shelf_set = False                     # the analyst moved the divider: keep their sizes
        self._vsplit.splitterMoved.connect(lambda *_a: setattr(self, "_shelf_set", True))
        lay.addWidget(self._vsplit, 1)
        self._pending_program = None                # a program chosen while another program's process is shown
        self._focus_saved = None
        from PySide6.QtGui import QKeySequence, QShortcut
        for key, slot in (("Ctrl+Shift+P", self._btn_show_prog.toggle), ("Ctrl+Shift+S", self._btn_show_sum.toggle),
                          ("F11", self._btn_focus.toggle), ("Alt+Left", lambda: self._step(-1)),
                          ("Alt+Right", lambda: self._step(1)), ("Ctrl+L", self._q.setFocus)):
            QShortcut(QKeySequence(key), self, activated=slot)
        self._update_panels()

    HISTORY = 30                                    # processes kept for Back / Forward
    SHELF_WITH_PROCESS = 150                        # list height once a process is shown (rows of the list)

    def _set_focus(self, on: bool) -> None:
        """Focus: the whole window for the process; Restore puts back what was shown."""
        if on:
            self._focus_saved = (self._btn_show_prog.isChecked(), self._btn_show_sum.isChecked())
            for btn in (self._btn_show_prog, self._btn_show_sum):
                btn.blockSignals(True)
                btn.setChecked(False)
                btn.blockSignals(False)
        elif self._focus_saved is not None:
            for btn, was in zip((self._btn_show_prog, self._btn_show_sum), self._focus_saved):
                btn.blockSignals(True)
                btn.setChecked(was)
                btn.blockSignals(False)
            self._focus_saved = None
        self._btn_focus.setText("Restore" if on else "Focus")
        self._update_panels()

    def _restore_all(self) -> None:
        if self._btn_focus.isChecked():
            self._btn_focus.setChecked(False)
        self._btn_show_prog.setChecked(True)
        self._btn_show_sum.setChecked(True)

    def _update_panels(self) -> None:
        """Show each part the analyst has not hidden; an empty process area says
        what to do (never a blank area); a hidden part says how to get it back."""
        has_list = bool(getattr(self, "_last_list", None))
        has_proc = self.tabs.count() > 0
        if self._btn_focus.isChecked() and (self._btn_show_prog.isChecked() or self._btn_show_sum.isChecked()):
            self._btn_focus.blockSignals(True)      # showing a part again ends Focus
            self._btn_focus.setChecked(False)
            self._btn_focus.setText("Focus")
            self._focus_saved = None
            self._btn_focus.blockSignals(False)
        self._shelf.setVisible(has_list and self._btn_show_prog.isChecked())
        self._sum_panel.setVisible(self._btn_show_sum.isChecked())
        hidden = []
        if self._btn_focus.isChecked():
            hidden.append("Focus is on: the programs list and the program summary are hidden")
        else:
            if has_list and not self._btn_show_prog.isChecked():
                hidden.append("Programs (hidden)")
            if not self._btn_show_sum.isChecked():
                hidden.append("Summary (hidden)")
        self._hidden_note.setText("   ·   ".join(hidden))
        self._hidden_note.setVisible(bool(hidden))
        self._btn_restore.setText("Restore" if self._btn_focus.isChecked() else "Show again")
        self._btn_restore.setVisible(bool(hidden))
        pend = self._pending_program
        show_proc = has_proc and pend is None
        self.tabs.setVisible(show_proc)
        self._hint.setVisible(not show_proc)
        if pend is not None:
            pl = pend.lower()                        # one program whatever the case (G-1), as list and summary
            n = len([x for x in self.index.nodes.values() if not x.placeholder and (x.image or "").lower() == pl])
            self._hint.setText(f"Choose one of {os.path.basename(pend.replace(chr(92), '/'))}'s {n:,} instance"
                               f"{'s' if n != 1 else ''} (PID rows) in the list above to see that process. "
                               "Back returns to the process shown before.")
        else:
            self._hint.setText("Select one of a program's instances (PID) in the list above for the process: its "
                               "parent chain, details, tree and activity. A program row shows its summary.")
        i, n = self.tabs.currentIndex(), self.tabs.count()
        self._btn_back.setEnabled(i > 0 or (pend is not None and has_proc))
        self._btn_fwd.setEnabled(pend is None and 0 <= i < n - 1)
        for btn in (self._btn_close, self._btn_case, self._btn_around, *getattr(self, "_export_btns", [])):
            btn.setEnabled(show_proc)               # nothing acts on a process that is not on screen (G-4)
        t = self.current()
        # "Around its start" needs the start record: on a process whose start
        # is not loaded it was enabled and did nothing (Claude audit 4, L3-07).
        _has_start = bool(t is not None and getattr(t.node, "start_ev", None))
        self._btn_around.setEnabled(show_proc and _has_start)
        self._btn_around.setToolTip(
            "This process's start is not in the loaded logs: no start to open the events around."
            if show_proc and not _has_start else "Open an Around tab at the start")
        if show_proc and t is not None:
            nd = t.node
            name = os.path.basename((nd.image or "?").replace("\\", "/"))
            self._proc_panel.set_title(f"{name}   PID {nd.pid}   on {nd.host or 'Unavailable'}"
                                       + (f"   ({i + 1} of {n} viewed)" if n > 1 else ""))
        else:
            self._proc_panel.set_title("Process")

    _fit_results = _update_panels                  # older name used by the list builders

    def _shelf_for_process(self) -> None:
        """The first process shown: the list gets a few rows, the process the
        rest -- unless the analyst has set the divider themselves."""
        if self._shelf_set:
            return
        total = sum(self._vsplit.sizes()) or self._vsplit.height()
        if total > 0:
            self._vsplit.setSizes([self.SHELF_WITH_PROCESS, max(total - self.SHELF_WITH_PROCESS, 200)])
        self._shelf_set = True

    def _step(self, d: int) -> None:
        if self._pending_program is not None and d > 0:
            return                                  # Forward is disabled here; Alt+Right too (G-3)
        if self._pending_program is not None and d < 0 and self.tabs.count():
            self._pending_program = None            # Back from "choose an instance": the process shown before
            t = self.current()
            if t is not None and t.node.image:
                self.show_summary(t.node.image, _from_process=True)
            self._update_panels()
            return
        i = self.tabs.currentIndex() + d
        if 0 <= i < self.tabs.count():
            self.tabs.setCurrentIndex(i)
            t = self.current()
            if t is not None:
                self._context_summary(t.node)

    def _close_tab(self, i: int) -> None:
        if not 0 <= i < self.tabs.count():
            return
        w = self.tabs.widget(i)
        self.tabs.removeTab(i)
        if w is not None:
            w.deleteLater()
        if self.tabs.count() == 0 and not getattr(self, "_last_list", None):
            self.open_all()                        # never leave the window blank
        t = self.current()
        if t is not None:
            self._context_summary(t.node)
        self._update_panels()

    def open_all(self) -> None:
        """Every program in the loaded logs, most instances first; its instances
        are listed when expanded.  The menu opens here: with no event, search
        or logon session the window showed an empty area (user report)."""
        self._last_list = ("all",)
        progs: dict = {}
        for n in self.index.nodes.values():
            if not n.placeholder:
                progs.setdefault((n.image or "").lower(), []).append(n)
        self._results.clear()
        self._programs = {}
        if not progs:
            QTreeWidgetItem(self._results, ["No process start in the loaded logs.", "", "", "", "", ""])
        for key, nodes in sorted(progs.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            nodes.sort(key=lambda n: n.start or "")
            starts = [n.start for n in nodes if n.start]
            cmds = {n.cmdline for n in nodes if n.cmdline}
            cmd = (next(iter(cmds)) if len(cmds) == 1 else f"{len(cmds):,} different command lines" if cmds
                   else "Unavailable (not recorded)")
            it = QTreeWidgetItem(self._results, [nodes[0].image or "Unavailable (image not recorded)",
                                                 str(len(nodes)), self.fmt_ts(min(starts)) if starts else "",
                                                 self.fmt_ts(max(starts)) if starts else "",
                                                 ", ".join(sorted({n.host for n in nodes if n.host})), cmd])
            if nodes[0].image:
                it.setData(0, Qt.ItemDataRole.UserRole + 1, nodes[0].image)    # the program summary
            it.setData(0, Qt.ItemDataRole.UserRole + 2, key)
            it.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
            self._programs[key] = nodes
        self._fit_results()

    def _list_values(self, item, col):
        """The values a list row has in a column, for the column filters."""
        role = Qt.ItemDataRole.UserRole
        parent = item.parent()
        if parent is None and item.data(0, role + 2) in self._programs:
            nodes = self._programs[item.data(0, role + 2)]
            if col in (2, 3):
                return [self.fmt_ts(n.start) for n in nodes if n.start] or [""]
            if col == 4:
                return [n.host or "" for n in nodes]
            if col == 5:
                return [n.cmdline or "Unavailable (not recorded)" for n in nodes]
            return [item.text(col)]
        if parent is not None and parent.data(0, role + 2) in self._programs:
            n = self.index.nodes.get(item.data(0, role))
            if col in (0, 1):
                return [parent.text(col)]
            if n is None:
                return [item.text(col)]
            if col in (2, 3):
                return [self.fmt_ts(n.start) if n.start else ""]
            if col == 4:
                return [n.host or ""]
            if col == 5:
                return [n.cmdline or "Unavailable (not recorded)"]
        return None

    def _fill_program(self, item) -> None:
        key = item.data(0, Qt.ItemDataRole.UserRole + 2)
        if key is None or item.childCount() or key not in self._programs:
            return
        for n in self._programs[key]:
            c = QTreeWidgetItem(item, [f"PID {n.pid}", "", self.fmt_ts(n.start), "", n.host,
                                       n.cmdline or "Unavailable (not recorded)"])
            c.setData(0, Qt.ItemDataRole.UserRole, n.ref)

    def current(self):
        w = self.tabs.currentWidget()
        return w if isinstance(w, DossierTab) else None

    def open_ref(self, ref) -> None:
        n = self.index.nodes.get(ref)
        if n is None:
            return
        if not getattr(self, "_last_list", None):
            self.open_all()                         # opened for an event: the programs are listed too (G-2)
        self._notice.setVisible(False)
        self._pending_program = None
        cur = self.current()
        if cur is not None and cur.node.ref == ref:
            self._context_summary(n)
            self._update_panels()
            self._select_in_list(ref)
            return
        # Viewing a process drops the ones ahead of it (as a browser does).
        while self.tabs.count() > self.tabs.currentIndex() + 1:
            self._close_quiet(self.tabs.count() - 1)
        # One viewed before stays one tab, moved to the end: the newest step.
        # Jumping back to its old place made A -> B -> C -> A leave Back
        # disabled and Forward enabled, and Back never reached C (Gemini
        # audit 4, GEM4-62).
        for i in range(self.tabs.count()):
            t = self.tabs.widget(i)
            if isinstance(t, DossierTab) and t.node.ref == ref:
                self.tabs.tabBar().moveTab(i, self.tabs.count() - 1)
                self.tabs.setCurrentWidget(t)
                self._context_summary(n)
                self._update_panels()
                self._select_in_list(ref)
                return
        while self.tabs.count() >= self.HISTORY:
            self._close_quiet(0)
        tab = DossierTab(self, n, self.tabs)
        name = os.path.basename((n.image or "?").replace("\\", "/"))
        self.tabs.addTab(tab, f"{name} ({n.pid})")
        self.tabs.setCurrentWidget(tab)
        self._context_summary(n)
        self._update_panels()
        self._shelf_for_process()
        self._select_in_list(ref)

    def _select_in_list(self, ref) -> None:
        """Select (and scroll to) the list row of the process shown."""
        r = self._results
        for i in range(r.topLevelItemCount()):
            top = r.topLevelItem(i)
            if top.data(0, Qt.ItemDataRole.UserRole) == ref:
                r.setCurrentItem(top)
                r.scrollToItem(top)
                return
            key = top.data(0, Qt.ItemDataRole.UserRole + 2)
            n = self.index.nodes.get(ref)
            if key is not None and n is not None and key != (n.image or "").lower():
                continue
            if key is not None:
                top.setExpanded(True)               # its instances are listed on expand
            for j in range(top.childCount()):
                c = top.child(j)
                if c.data(0, Qt.ItemDataRole.UserRole) == ref:
                    r.setCurrentItem(c)
                    r.scrollToItem(c)
                    return

    def _close_quiet(self, i: int) -> None:
        w = self.tabs.widget(i)
        self.tabs.removeTab(i)
        if w is not None:
            w.deleteLater()

    def _context_summary(self, node) -> None:
        """The program of the process shown, above it (unless hidden)."""
        if node.image and (getattr(self, "_summary_image", None) or "").lower() != node.image.lower():
            self.show_summary(node.image, _from_process=True)

    def open_search(self, text: str, _auto_open: bool = True) -> None:
        self._last_list = ("search", text)
        groups = P.search(self.index, text)
        self._results.clear()
        self._notice.setVisible(False)
        self._fit_results()
        if not groups:
            QTreeWidgetItem(self._results, ["No process in the loaded logs matches that.", "", "", "", "", ""])
            return
        for g in groups:
            it = QTreeWidgetItem(self._results, [g.image, str(len(g.instances)), self.fmt_ts(g.first),
                                                 self.fmt_ts(g.last), ", ".join(g.hosts),
                                                 g.cmdline or "Unavailable (not recorded)"])
            it.setData(0, Qt.ItemDataRole.UserRole + 1, g.image)       # the program summary (FH-19)
            for n in g.instances:
                c = QTreeWidgetItem(it, [f"PID {n.pid}", "", self.fmt_ts(n.start), "", n.host, n.cmdline or ""])
                c.setData(0, Qt.ItemDataRole.UserRole, n.ref)
        # The matching instances (PIDs) shown, not folded away under their
        # program (Gemini audit 4, GEM4-111); a very broad search stays folded.
        if sum(len(g.instances) for g in groups) <= 500:
            for i in range(self._results.topLevelItemCount()):
                self._results.topLevelItem(i).setExpanded(True)
        if _auto_open and len(groups) == 1 and len(groups[0].instances) == 1:
            self.open_ref(groups[0].instances[0].ref)

    def open_logon(self, host: str, logon_id: str, session: dict | None = None) -> list:
        """List the processes of one logon session (host + Logon ID); returns them.

        *session* (a logon_sessions session) limits the list to its time scope
        and keys a blank Computer by its file: a Logon ID is unique only within
        a boot, and every session that reused it was listed (Gemini audit 4,
        GEM4-20).  A process whose start time is unknown cannot be placed in
        or out of the scope and stays listed."""
        from evtx_tool.core.host_identity import name_key
        from evtx_tool.analysis.logon_sessions import session_covers, session_host_key
        self._last_list = ("logon", host, logon_id, session)
        h, lid = name_key(host)[0], str(logon_id or "").strip().lower()
        if session is not None:
            h = session_host_key(session)
        # The session's Computer may be the short name of the index's key
        # (Claude audit 4, L3-02): one machine, as the index's host map says.
        from evtx_tool.analysis.process_index import hosts_compatible
        hm = getattr(self.index, "hostmap", None)
        nodes = sorted((n for n in self.index.nodes.values() if not n.placeholder
                        and str(n.logon_id or "").strip().lower() == lid
                        and hosts_compatible(n.host, h, hm)
                        and (session is None or not n.start or session_covers(session, n.start))),
                       key=lambda n: n.start or "")
        self._results.clear()
        self._notice.setVisible(False)
        self._fit_results()
        top = QTreeWidgetItem(self._results, [f"Processes of logon session {logon_id} on {host}",
                                              str(len(nodes)), "", "", "", ""])
        if not nodes:
            QTreeWidgetItem(top, ["No process start in the loaded logs names this Logon ID.", "", "", "", "", ""])
        for n in nodes:
            c = QTreeWidgetItem(top, [n.image, "", self.fmt_ts(n.start), "", n.host, n.cmdline or ""])
            c.setData(0, Qt.ItemDataRole.UserRole, n.ref)
        top.setExpanded(True)
        return nodes

    def _on_result(self, item, _col) -> None:
        ref = item.data(0, Qt.ItemDataRole.UserRole)
        if ref is not None:
            self.open_ref(ref)
            return
        image = item.data(0, Qt.ItemDataRole.UserRole + 1)
        if image:
            self.show_summary(image)

    def show_summary(self, image: str, _from_process: bool = False) -> None:
        """Everything one program did, over all its instances (P.aggregate).
        Chosen from the list while another program's process is shown, the
        process area asks for one of this program's instances: the summary
        and the process never describe two different programs."""
        self._summary_image = image
        cur = self.current()
        if not _from_process:
            same = cur is not None and (cur.node.image or "").lower() == (image or "").lower()
            self._pending_program = image if cur is not None and not same else None
        a = P.aggregate(self.index, image)
        first, last = self.fmt_ts(a.first) or "Unavailable", self.fmt_ts(a.last) or "Unavailable"
        parents = [x for x in a.parents if x]
        users = [x for x in a.users if x]
        acts = [f"{SECTION_TITLES.get(s, s)} {n:,}" for s, n in a.section_totals.items()]
        # How many have no start in the logs: they were counted with the rest
        # unmarked (Claude audit 4, L3-11).
        _unk = (f" ({a.start_unknown:,} with no start in the loaded logs)"
                if getattr(a, "start_unknown", 0) else "")
        lines = [f"Program: {a.image}", f"Instances: {a.instances}{_unk}",
                 f"First start: {first}; last start: {last}",
                 "Command lines: " + (" | ".join(a.cmdlines) or "Unavailable (not recorded)"),
                 "Parents: " + (" | ".join(parents) or "Unavailable (not in the loaded logs)"),
                 "Users: " + (" | ".join(users) or "Unavailable"),
                 "Hosts: " + ", ".join(a.hosts),
                 "Activity: " + (", ".join(acts) or "none in the loaded logs")]
        rows = [("Program", a.image), ("Instances", f"{a.instances:,}{_unk}"), ("First start", first),
                ("Last start", last),
                ("Command lines", "\n".join(a.cmdlines) or "Unavailable (not recorded)"),
                ("Parents", "\n".join(parents) or "Unavailable (not in the loaded logs)"),
                ("Users", "\n".join(users) or "Unavailable"),
                ("Hosts", "\n".join(a.hosts) or "Unavailable"),
                ("Activity", "\n".join(acts) or "none in the loaded logs")]
        fill_kv(self._summary, rows)
        self._summary_lines = lines
        self._sum_panel.set_title(f"Program summary: {os.path.basename((a.image or '?').replace(chr(92), '/'))}"
                                  f"  ({a.instances:,} instance{'s' if a.instances != 1 else ''})")
        self._update_panels()

    def show_notice(self, text: str) -> None:
        self._notice.setText(text)
        self._notice.setVisible(bool(text))

    def summary_text(self) -> str:
        return "\n".join(self._summary_lines)

    def unattributed_text(self) -> str:
        return self._unattr.text()

    def _warn_box(self, text: str) -> None:
        from PySide6.QtWidgets import QMessageBox
        QMessageBox.warning(self, "Process Dossier", text)

    def _ask_yes_no(self, text: str) -> bool:
        from PySide6.QtWidgets import QMessageBox
        return QMessageBox.question(self, "Process Dossier", text, QMessageBox.StandardButton.Yes
                                    | QMessageBox.StandardButton.No,
                                    QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes

    def refresh_times(self) -> None:
        # The search / logon list and the program summary too: they kept the
        # old zone while the tabs changed (Codex B-09).
        last = getattr(self, "_last_list", None)
        if last is not None:
            if last[0] == "search":
                self.open_search(last[1], _auto_open=False)
            elif last[0] == "all":
                r = self._results
                opened = {r.topLevelItem(i).data(0, Qt.ItemDataRole.UserRole + 2)
                          for i in range(r.topLevelItemCount()) if r.topLevelItem(i).isExpanded()}
                self.open_all()
                for i in range(r.topLevelItemCount()):          # expanded programs stay expanded (F-3)
                    if r.topLevelItem(i).data(0, Qt.ItemDataRole.UserRole + 2) in opened:
                        r.topLevelItem(i).setExpanded(True)
            else:
                self.open_logon(last[1], last[2], last[3] if len(last) > 3 else None)
        if getattr(self, "_summary_image", None):
            pend = self._pending_program
            self.show_summary(self._summary_image, _from_process=True)
            self._pending_program = pend
            self._update_panels()
        for i in range(self.tabs.count()):
            t = self.tabs.widget(i)
            if isinstance(t, DossierTab):
                t.refresh()

    def mark_out_of_date(self) -> None:
        self.out_of_date = True
        self._stale.setVisible(True)

    def coverage_lines(self) -> list:
        if self.coverage is None:
            return []
        from evtx_tool.analysis.coverage_text import inventory_lines
        return ([note("process", "overall", need(self.coverage, "process", "overall"))]
                + inventory_lines(self.coverage) + unattributed_lines(self.index))

    def export_current(self, path: str, fmt: str = "html") -> str:
        t = self.current()
        if t is None:
            raise ValueError("no process is open")
        from evtx_tool.gui.models import display_zone_label
        return export_dossier(t.node, self.index, self.coverage_lines(), path, fmt, self.fmt_ts,
                              extra=t.extra_sections(), section_notes=t.section_notes(),
                              zone=display_zone_label(), page_error=t.page_errors())

    def _on_export(self, fmt) -> None:
        from PySide6.QtWidgets import QFileDialog, QMessageBox
        if self.current() is None or self._pending_program is not None:
            return                                  # the process is not on screen: nothing to export (G-4)
        p, _ = QFileDialog.getSaveFileName(self, "Export dossier", f"process-dossier.{fmt}", f"{fmt.upper()} (*.{fmt})")
        if p:
            try:
                self.export_current(p, fmt)
            except Exception as exc:                               # noqa: BLE001
                QMessageBox.warning(self, "Process Dossier", f"The export failed: {exc}")
