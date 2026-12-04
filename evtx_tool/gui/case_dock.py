"""The Case dock: the analyst's notes on evidence, kept in a case file.

A dock in the main window (it can float beside the other tool windows).
Notes are grouped by what they point at; each shows its evidence snapshot,
whether that evidence is loaded, its tags and the analyst's text, all as plain
text.  The case autosaves 2 s after the last change: an untitled case to the
per-user case folder until "Save as" moves it.  Saves never overlap and an
older one never replaces a newer one; a failed save is shown, the edits stay in
memory and the previous file stays whole.  New and Open save first, and ask
when that save fails.  Bookmarks are notes with the tag "bookmark".
"""
from __future__ import annotations

import os
from datetime import datetime, timezone

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (QDockWidget, QFileDialog, QHBoxLayout, QLabel, QLineEdit,
                               QMessageBox, QPlainTextEdit, QPushButton, QSplitter, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from evtx_tool.case import store as S
from evtx_tool.case.model import Case, now_utc

AUTOSAVE_MS = 2000
_UNSEEN_DESTINATION = object()
_KIND_LABEL = {"event": "Events", "event-file": "Events", "process": "Processes", "process-inferred": "Processes",
               "ioc": "IOCs", "chain": "Chains", "session": "Logon sessions", "persistence": "Persistence items",
               "netrow": "Network rows"}
_STATE_LABEL = {"loaded": "loaded", "not-loaded": "not loaded", "ambiguous": "ambiguous",
                "unresolved": "unresolved", "read-error": "Unavailable (evidence read failed)", None: "—"}


def cases_dir() -> str:
    d = os.environ.get("EVENTHAWK_CASE_DIR")
    if d:
        return d
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "EventHawk", "cases")


def _snapshot_text(kind: str, snap: dict) -> str:
    if not snap:
        return "(no snapshot)"
    if kind in ("event", "event-file"):
        return f"{snap.get('time', '')}  {snap.get('host', '')}  Event {snap.get('event_id', '')}  " \
               f"{snap.get('description') or snap.get('provider') or ''}  [{snap.get('file', '')}]"
    return "  ".join(f"{k}: {v}" for k, v in snap.items())


class CaseDock(QDockWidget):
    changed = Signal()
    opened = Signal()           # another case was opened: its notes need attaching (FH-12)
    save_failed = Signal(str)

    def __init__(self, parent=None):
        super().__init__("Case", parent)
        self.setObjectName("caseDock")
        self.setFeatures(QDockWidget.DockWidgetFeature.DockWidgetMovable
                         | QDockWidget.DockWidgetFeature.DockWidgetFloatable
                         | QDockWidget.DockWidgetFeature.DockWidgetClosable)
        self.case = Case.new()
        self.path: str | None = None
        self.dirty = False
        self.revision = 0
        self.save_count = 0
        self.states_ready = False
        self._states: dict = {}
        self._error = ""
        self._loading = False
        # Hooks the window (and tests) may replace.
        self.ask_analyst = self._ask_analyst
        self.show_message = lambda title, text: QMessageBox.warning(self, title, text)
        self.ask_discard = self._ask_discard
        # Autosave/flush run on the GUI thread. A busy destination must report
        # a conflict immediately, keeping the edit for retry or Save As.
        self._saver = S.CaseSaver(on_saved=self._on_saved, on_failed=self._on_failed, lock_wait_s=0.0)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(AUTOSAVE_MS)
        self._timer.timeout.connect(self._autosave)
        self._build()
        self._render()

    # ── UI ───────────────────────────────────────────────────────────────────

    def _build(self) -> None:
        w = QWidget(self)
        lay = QVBoxLayout(w)
        lay.setContentsMargins(6, 6, 6, 6)
        self._lbl_case = QLabel(w)
        self._lbl_case.setTextFormat(Qt.TextFormat.PlainText)
        self._lbl_status = QLabel(w)
        self._lbl_status.setTextFormat(Qt.TextFormat.PlainText)
        self._lbl_status.setAccessibleName("Case save status")
        lay.addWidget(self._lbl_case)
        lay.addWidget(self._lbl_status)
        arow = QHBoxLayout()
        arow.addWidget(QLabel("Analyst:", w))
        self._ed_analyst = QLineEdit(w)
        self._ed_analyst.setPlaceholderText("Your name, shown in the case pack (set once per case)")
        self._ed_analyst.setAccessibleName("Analyst name")
        self._ed_analyst.editingFinished.connect(self._on_analyst_edited)
        arow.addWidget(self._ed_analyst, 1)
        lay.addLayout(arow)
        row = QHBoxLayout()
        for text, slot, name in (("New", self.new_case, "New case"), ("Open…", self._on_open, "Open case"),
                                 ("Save as…", self._on_save_as, "Save case as")):
            b = QPushButton(text, w)
            b.setAccessibleName(name)
            b.clicked.connect(slot)
            row.addWidget(b)
        self.btn_export = QPushButton("Export pack…", w)
        self.btn_export.setAccessibleName("Export the case pack")
        row.addWidget(self.btn_export)
        row.addStretch()
        lay.addLayout(row)
        split = QSplitter(Qt.Orientation.Vertical, w)
        self._tree = QTreeWidget(split)
        self._tree.setHeaderLabels(["Evidence", "State", "Tags", "Note"])
        # Evidence wide enough to tell notes apart (it read "2022-0..."), the
        # whole text in its tooltip (Claude audit 4, L6-09).
        _fm = self._tree.fontMetrics()
        self._tree.setColumnWidth(0, _fm.horizontalAdvance("2022-01-01T00:00:00.000000Z  HOST-NAME-01  Event 4624") + 16)
        self._tree.setColumnWidth(1, _fm.horizontalAdvance("not loaded") + 16)
        self._tree.setAccessibleName("Case notes")
        self._tree.currentItemChanged.connect(self._on_select)
        ed = QWidget(split)
        el = QVBoxLayout(ed)
        el.setContentsMargins(0, 0, 0, 0)
        lbl = QLabel("Analyst's note (selected item):", ed)
        el.addWidget(lbl)
        self._ed_note = QPlainTextEdit(ed)
        self._ed_note.setAccessibleName("Note text")
        self._ed_note.textChanged.connect(self._on_note_edited)
        el.addWidget(self._ed_note)
        self._ed_tags = QLineEdit(ed)
        self._ed_tags.setPlaceholderText("Tags, comma separated: suspicious, benign, confirmed, follow-up")
        self._ed_tags.setAccessibleName("Note tags")
        self._ed_tags.editingFinished.connect(self._on_tags_edited)
        el.addWidget(self._ed_tags)
        el.addWidget(QLabel("Summary (analyst's words):", ed))
        self._ed_summary = QPlainTextEdit(ed)
        self._ed_summary.setAccessibleName("Case summary")
        self._ed_summary.textChanged.connect(lambda: self._on_case_text("summary", self._ed_summary))
        el.addWidget(self._ed_summary)
        el.addWidget(QLabel("Conclusions (analyst's words):", ed))
        self._ed_concl = QPlainTextEdit(ed)
        self._ed_concl.setAccessibleName("Case conclusions")
        self._ed_concl.textChanged.connect(lambda: self._on_case_text("conclusions", self._ed_concl))
        el.addWidget(self._ed_concl)
        self.btn_remove = QPushButton("Remove note", ed)
        self.btn_remove.setAccessibleName("Remove the selected note")
        self.btn_remove.clicked.connect(self._on_remove)
        el.addWidget(self.btn_remove)
        lay.addWidget(split, 1)
        self.setWidget(w)

    def commit_pending(self) -> None:
        """Typed Analyst and Tags text that has not been committed yet (the
        field still has the focus) goes into the case: closing the window, a
        save, a new note, a state refresh and a case pack export dropped it
        (Gemini audit 5, GEM5-15)."""
        if self._loading:
            return
        self._commit_typed_tags(self._current_id())
        if self._ed_analyst.isModified():
            self._ed_analyst.setModified(False)
            self._on_analyst_edited()

    def _render(self) -> None:
        if self._ed_analyst.isModified() and not self._loading:
            self._ed_analyst.setModified(False)
            self._on_analyst_edited()               # GEM5-15: not overwritten below
        # Tags being typed reach the note first: a background state refresh
        # rebuilt the tree and reset the editor, dropping them (Codex B-11).
        if self._ed_tags.isModified() and not self._loading:
            self._ed_tags.setModified(False)
            nid = self._current_id()
            n = self._note(nid)
            typed = [t.strip() for t in self._ed_tags.text().split(",") if t.strip()]
            if n is not None and typed != n.tags:
                n.tags, n.edited = typed, now_utc()
                self._mark_dirty()
        self._loading = True
        try:
            who = f"  —  analyst: {self.case.analyst}" if self.case.analyst else ""
            self._lbl_case.setText(f"{self.case.name}{who}")
            self._lbl_status.setText(self.status_text())
            cur = self._current_id()
            self._tree.clear()
            groups: dict = {}
            for n in self.case.notes:
                label = _KIND_LABEL.get(n.ref.kind, n.ref.kind)
                g = groups.get(label)
                if g is None:
                    g = groups[label] = QTreeWidgetItem(self._tree, [label, "", "", ""])
                    g.setExpanded(True)
                inf = " (inferred)" if n.ref.kind == "process-inferred" else ""
                it = QTreeWidgetItem(g, [_snapshot_text(n.ref.kind, n.snapshot) + inf,
                                         _STATE_LABEL.get(self._states.get(n.id)), ", ".join(n.tags),
                                         n.text.replace("\n", " ")])
                it.setData(0, Qt.ItemDataRole.UserRole, n.id)
                it.setToolTip(0, it.text(0))                 # L6-09
                it.setToolTip(3, "")
                if n.id == cur:
                    self._tree.setCurrentItem(it)
            if self._ed_analyst.text() != self.case.analyst:
                self._ed_analyst.setText(self.case.analyst)
            if self._ed_summary.toPlainText() != self.case.summary:
                self._ed_summary.setPlainText(self.case.summary)
            if self._ed_concl.toPlainText() != self.case.conclusions:
                self._ed_concl.setPlainText(self.case.conclusions)
        finally:
            self._loading = False

    def status_text(self) -> str:
        where = self.path or "not saved yet"
        if self._error:
            return f"Save failed: {self._error} (your edits are kept)"
        if self.dirty:
            return f"Unsaved changes — {where}"
        return f"Saved — {where}"

    def _current_id(self):
        it = self._tree.currentItem() if hasattr(self, "_tree") else None
        return it.data(0, Qt.ItemDataRole.UserRole) if it is not None else None

    def item_text(self, note_id: str) -> str:
        it = self._find_item(note_id)
        return " | ".join(it.text(c) for c in range(4)) if it is not None else ""

    def _find_item(self, note_id):
        for i in range(self._tree.topLevelItemCount()):
            g = self._tree.topLevelItem(i)
            for j in range(g.childCount()):
                if g.child(j).data(0, Qt.ItemDataRole.UserRole) == note_id:
                    return g.child(j)
        return None

    # ── notes ────────────────────────────────────────────────────────────────

    def _note(self, note_id):
        return next((n for n in self.case.notes if n.id == note_id), None)

    def add(self, ref, snapshot=None, text: str = "", tags=None):
        self.commit_pending()                                  # GEM5-15
        if not self.case.notes and not self.case.analyst:
            name = self.ask_analyst()
            if name:
                self.case.analyst = str(name)
        n = self.case.note_for(ref)
        if n is None:
            n = self.case.add_note(ref, snapshot or {}, text, list(tags or []))
        else:
            for t in tags or []:
                if t not in n.tags:
                    n.tags.append(t)
        self._mark_dirty()
        self._render()
        it = self._find_item(n.id)
        if it is not None:
            self._tree.setCurrentItem(it)
        return n

    def note_text_for(self, ref) -> str:
        n = self.case.note_for(ref)
        return n.text if n is not None else ""

    def set_note_text(self, note_id: str, text: str) -> None:
        n = self._note(note_id)
        if n is None or n.text == text:
            return
        n.text, n.edited = text, now_utc()
        self._mark_dirty()
        self._render()

    def set_note_tags(self, note_id: str, tags) -> None:
        n = self._note(note_id)
        if n is not None:
            n.tags, n.edited = [t for t in tags if t], now_utc()
            self._mark_dirty()
            self._render()

    def remove_note(self, note_id: str) -> None:
        self.case.notes = [n for n in self.case.notes if n.id != note_id]
        self._mark_dirty()
        self._render()

    def remove_bookmark_note(self, ref) -> None:
        """A bookmark removed: drop its note unless the analyst wrote something or tagged it."""
        n = self.case.note_for(ref)
        if n is None:
            return
        if n.text.strip() or [t for t in n.tags if t != "bookmark"]:
            n.tags = [t for t in n.tags if t != "bookmark"]
            self._mark_dirty()
            self._render()
        else:
            self.remove_note(n.id)

    def states(self) -> dict:
        return dict(self._states)

    def set_states(self, states: dict) -> None:
        self._states = dict(states)
        self.states_ready = True
        self._render()

    def _commit_typed_tags(self, note_id) -> None:
        """Tags typed but not yet committed (no editingFinished) go to *note_id*:
        picking another note, or a save on close, dropped them (Gemini audit 4,
        GEM4-75)."""
        if self._loading or not self._ed_tags.isModified():
            return
        self._ed_tags.setModified(False)
        n = self._note(note_id)
        typed = [t.strip() for t in self._ed_tags.text().split(",") if t.strip()]
        if n is not None and typed != n.tags:
            n.tags, n.edited = typed, now_utc()
            self._mark_dirty()

    def _on_select(self, cur, _prev) -> None:
        if _prev is not None:
            self._commit_typed_tags(_prev.data(0, Qt.ItemDataRole.UserRole))
        nid = cur.data(0, Qt.ItemDataRole.UserRole) if cur is not None else None
        n = self._note(nid)
        self._loading = True
        try:
            self._ed_note.setPlainText(n.text if n else "")
            self._ed_tags.setText(", ".join(n.tags) if n else "")
        finally:
            self._loading = False

    def _on_note_edited(self) -> None:
        if self._loading:
            return
        nid = self._current_id()
        n = self._note(nid)
        if n is not None and n.text != self._ed_note.toPlainText():
            n.text, n.edited = self._ed_note.toPlainText(), now_utc()
            it = self._find_item(nid)
            if it is not None:
                it.setText(3, n.text.replace("\n", " "))
            self._mark_dirty()

    def _on_tags_edited(self) -> None:
        nid = self._current_id()
        if nid is not None:
            self.set_note_tags(nid, [t.strip() for t in self._ed_tags.text().split(",")])

    def _on_case_text(self, attr: str, widget) -> None:
        if self._loading:
            return
        if getattr(self.case, attr) != widget.toPlainText():
            setattr(self.case, attr, widget.toPlainText())
            self._mark_dirty()

    def _on_remove(self) -> None:
        nid = self._current_id()
        if nid is not None:
            self.remove_note(nid)

    # ── saving ───────────────────────────────────────────────────────────────

    def _mark_dirty(self) -> None:
        self.dirty = True
        self.case.updated = now_utc()
        self.revision += 1
        self._lbl_status.setText(self.status_text())
        self._timer.start()
        self.changed.emit()

    def _untitled_path(self) -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        return os.path.join(cases_dir(), f"untitled-{stamp}-{id(self.case) & 0xffff:04x}.ehcase")

    def _autosave(self) -> bool:
        if not self.dirty:
            return True
        if self.path is None:
            self.path = self._untitled_path()
        return self._saver.save_now(self.case, self.path, self.revision)

    def _on_saved(self, revision: int) -> None:
        self.save_count += 1
        self._error = ""
        if revision >= self.revision:
            self.dirty = False
        self._lbl_status.setText(self.status_text())

    def _on_failed(self, message: str) -> None:
        self._error = message
        self._lbl_status.setText(self.status_text())
        self.save_failed.emit(message)

    def flush(self) -> bool:
        """Save now if there are unsaved changes (closing, New, Open)."""
        self.commit_pending()                                 # GEM4-75, GEM5-15
        self._timer.stop()
        return self._autosave()

    def save_as(self, path: str, *, expected_signature=_UNSEEN_DESTINATION) -> bool:
        self.commit_pending()                                 # GEM4-75, GEM5-15
        if expected_signature is not _UNSEEN_DESTINATION:
            self._saver.adopt(path, expected_signature)
        elif self.path is None or os.path.normcase(os.path.abspath(path)) != os.path.normcase(os.path.abspath(self.path)):
            # An unconfirmed new destination must still be absent when the
            # lock is acquired, even if another first save has already ended.
            self._saver.adopt(path, None)
        old, self.path = self.path, path
        # Nothing set a case's name: every dock title and pack read "Untitled
        # case" (Claude audit 4, L6-05).  An untitled case takes its file's.
        old_name = self.case.name
        if (self.case.name or "").strip() in ("", "Untitled case"):
            self.case.name = os.path.splitext(os.path.basename(path))[0] or self.case.name
        self.dirty = True
        self.revision += 1
        ok = self._autosave()
        if not ok:
            self.path, self.case.name = old, old_name
        else:
            self._render()
        return ok

    def _ask_discard(self) -> bool:
        ans = QMessageBox.question(self, "Case", "The current case could not be saved. Discard its unsaved "
                                   "changes and continue?", QMessageBox.StandardButton.Yes
                                   | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        return ans == QMessageBox.StandardButton.Yes

    def leave_current(self) -> bool:
        """Save, or have the analyst choose to discard; False keeps the case
        open (closing the window asks this too, FH-01)."""
        return self._leave_current()

    def _leave_current(self) -> bool:
        self.commit_pending()        # typed only, not yet dirty (GEM5-15)
        if not self.dirty:
            return True
        if self.flush():
            return True
        return bool(self.ask_discard())

    def new_case(self) -> None:
        if not self._leave_current():
            return
        self.case, self.path, self.dirty, self._states, self._error = Case.new(), None, False, {}, ""
        self.revision = 0
        self._saver = S.CaseSaver(on_saved=self._on_saved, on_failed=self._on_failed, lock_wait_s=0.0)
        self._render()
        self.changed.emit()

    def open_case(self, path: str) -> bool:
        # Save (or discard) the current case first, then read: opening the case
        # already open read the file before the pending save and rolled the
        # latest edit back (Codex B-01).
        if not self._leave_current():
            return False
        try:
            case, sig = S.load_with_signature(path)
        except S.CaseFileError as exc:
            self.show_message("Case", str(exc))
            return False
        self.case, self.path, self.dirty, self._states, self._error = case, path, False, {}, ""
        self.revision = 0
        self._saver = S.CaseSaver(on_saved=self._on_saved, on_failed=self._on_failed, lock_wait_s=0.0)
        self._saver.adopt(path, sig)
        self.states_ready = False
        self._render()
        self.changed.emit()
        self.opened.emit()
        return True

    def _on_open(self) -> None:
        p, _ = QFileDialog.getOpenFileName(self, "Open case", cases_dir(), "EventHawk case (*.ehcase);;All files (*)")
        if p:
            self.open_case(p)

    def _on_save_as(self) -> None:
        p, _ = QFileDialog.getSaveFileName(self, "Save case as", self.path or cases_dir(),
                                           "EventHawk case (*.ehcase)",
                                           options=QFileDialog.Option.DontConfirmOverwrite)
        if p:
            # Tie the overwrite approval to the exact bytes seen before the
            # question. A later writer cannot inherit that approval.
            sig = S.signature(p)
            if sig is not None:
                ans = QMessageBox.question(self, "Replace case file?",
                                           "This case file already exists. Replace it with the current case?",
                                           QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                           QMessageBox.StandardButton.No)
                if ans != QMessageBox.StandardButton.Yes:
                    return
            if not self.save_as(p, expected_signature=sig):
                self.show_message("Case", self._error or "The case could not be saved.")

    def _ask_analyst(self):
        """Not a modal prompt (it blocked the first bookmark): point at the
        Analyst field instead; the name is whatever the analyst types there."""
        self._ed_analyst.setFocus()
        self._lbl_status.setText("Add your name in the Analyst field; it is shown in the case pack.")
        return ""

    def _on_analyst_edited(self) -> None:
        if self._loading:
            return
        name = self._ed_analyst.text().strip()
        if name != self.case.analyst:
            self.case.analyst = name
            self._mark_dirty()
            self._lbl_case.setText(self.case.name + (f"  —  analyst: {name}" if name else ""))
