"""The Export button of the tool windows: one menu, the same formats everywhere."""
from __future__ import annotations

import logging
import os

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QTextDocumentFragment
from PySide6.QtWidgets import QApplication, QFileDialog, QMenu, QMessageBox, QProgressDialog, QPushButton

logger = logging.getLogger(__name__)
WAIT_ROWS = 5_000                      # Excel, the slowest, takes about a third of a second for these

FORMATS = (("html", "HTML report…", "One file for any web browser: search, sort, filter, print"),
           ("xlsx", "Excel…", "A workbook with a sheet per table"),
           ("csv", "CSV…", "Plain rows for a spreadsheet or a script"),
           ("json", "JSON…", "Structured rows for a script"))
_FILTERS = {"html": "HTML report (*.html)", "xlsx": "Excel workbook (*.xlsx)", "csv": "CSV (*.csv)", "json": "JSON (*.json)"}


def export_button(win, slot, formats=FORMATS) -> QPushButton:
    """An "Export…" button whose menu calls slot(format)."""
    b = QPushButton("Export…", win)
    b.setAccessibleName("Export")
    b.setToolTip("Save what this window shows as an HTML report, Excel, CSV or JSON")
    m = QMenu(b)
    m.setToolTipsVisible(True)
    for fmt, text, tip in formats:
        a = m.addAction(text)
        a.setData(fmt)
        a.setToolTip(tip)
        a.triggered.connect(lambda _c=False, f=fmt: slot(f))
    b.setMenu(m)
    return b


def ask_path(win, title: str, name: str, fmt: str, allowed=tuple(_FILTERS)) -> tuple:
    """(path, format), or ("", fmt) when cancelled.  A name typed with another
    format's extension is taken at its word; one without gets *fmt*'s."""
    while True:
        path, _ = QFileDialog.getSaveFileName(win, title, f"{name}.{fmt}", _FILTERS[fmt])
        if not path:
            return "", fmt
        typed = os.path.splitext(path)[1].lstrip(".").lower()
        if typed in allowed:
            return path, typed
        path += "." + fmt
        # The Save window never saw this name, so it could not ask.
        if not os.path.exists(path) or QMessageBox.question(
                win, "Replace File?", f"{os.path.basename(path)} already exists. Replace it?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes:
            return path, fmt


def saved_box(win, path: str, text: str) -> None:
    """Say what was saved and where, and offer to open it."""
    box = QMessageBox(win)
    box.setWindowTitle("Export Complete")
    box.setIcon(QMessageBox.Icon.Information)
    box.setText(f"{text}\n{path}")
    open_btn = box.addButton("Open", QMessageBox.ButtonRole.AcceptRole)
    box.addButton("Close", QMessageBox.ButtonRole.RejectRole)
    box.exec()
    if box.clickedButton() is open_btn:
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))


def _wait_box(win, rows: int):
    """A "Please Wait" for an export long enough to notice; None for a short one."""
    if rows < WAIT_ROWS:
        return None
    d = QProgressDialog(f"Writing the file…  ({rows:,} rows)", "", 0, 0, win)
    d.setCancelButton(None)
    d.setWindowTitle("Please Wait — Exporting")
    d.setWindowModality(Qt.WindowModality.WindowModal)
    d.setMinimumDuration(0)
    d.show()
    QApplication.processEvents()                 # painted before the thread that paints it is busy
    return d


def save(win, title: str, name: str, fmt: str, prepare, noun: str = "row(s)", allowed=tuple(_FILTERS), rows: int = 0) -> str:
    """Ask where, write the file, say what happened.

    prepare(format) reads the window and returns (number of rows, job); job(path)
    writes the file and touches no widget: from WAIT_ROWS *rows* on it runs on a
    thread behind a "Please Wait", so the window keeps painting."""
    path, fmt = ask_path(win, title, name, fmt, allowed)
    if not path:
        return ""
    wait = _wait_box(win, rows)
    try:
        n, job = prepare(fmt)
        if wait is None:
            job(path)
        else:
            from evtx_tool.gui.main_window import _CallWorker
            _CallWorker.run_waiting(lambda: job(path), parent=win)
        failed = ""
    except Exception as exc:                                       # noqa: BLE001
        logger.exception("Export failed: %s", path)
        failed = str(exc) or type(exc).__name__
    finally:
        if wait is not None:
            wait.close()
            wait.deleteLater()
    if failed:
        QMessageBox.critical(win, "Export Failed", f"Could not write the file:\n{failed}")
        return ""
    saved_box(win, path, f"Saved {n:,} {noun} to:" if n is not None else "Saved to:")
    return path


def label_lines(label) -> list:
    """A window's summary line(s) as plain sentences for the report's notes."""
    text = QTextDocumentFragment.fromHtml(label.text()).toPlainText().replace("\u2002", " ").replace("\u00a0", " ")
    return [" ".join(ln.split()) for ln in text.splitlines() if ln.strip()]


def shown_note(shown: int, total: int, noun: str) -> list:
    """The sentence a partial export needs; none when every row is there."""
    return [] if shown == total else [f"Rows in this file: {shown:,} of {total:,} {noun}. The window's filters hide the others."]
