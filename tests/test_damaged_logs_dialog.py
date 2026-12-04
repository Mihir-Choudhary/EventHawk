"""Logs that did not fully load are shown as a table, titled for the logs, with a link to the log file.

User, 2026-12-04: the "Parse Integrity Warning" was a wall of text that read
as a fault of the parser, though the faults are in the logs.  Now: titled
"Damaged or Unreadable Logs", one row per log (Log | Not recovered | What
happened), a Copy table button, and the "see the log" note is a link that
opens the log file.

Synthetic findings through the real window.
Run: QT_QPA_PLATFORM=offscreen python tests/test_damaged_logs_dialog.py
"""
import os
import sys
import tempfile
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_dmg_")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []
BS = chr(92)


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


class _Worker:
    parse_warnings = ["Backup.evtx: 3 record(s) declared in chunk headers were not parsed (...)"]
    parse_benign_warnings = []
    parse_errors = []
    parse_file_problems = [("C:" + BS + "logs" + BS + "Backup.evtx", "3 record(s)",
                            "damaged records: the log declares them but they cannot be read")]

    def isRunning(self):
        return False


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    import evtx_tool.gui.main_window as mw
    title = getattr(mw, "DAMAGED_LOGS_TITLE", None)
    check("the title names the logs, not the parser", title and "Parse" not in title and "Log" in title, title)
    seen = []
    w = mw.MainWindow()
    orig = mw.MainWindow._warn_blocking
    try:
        w._warn_blocking = lambda t, text, **k: seen.append((t, text, k))
        w._worker = _Worker()
        w._parse_start_ts = time.monotonic()
        w._on_parse_finished([], None, False, False)
        got = [s for s in seen if s[0] == title]
        rows = got[0][2].get("rows") if got else None
        check("the window sends one row per log", rows and len(rows) == 1, rows)
        check("...with the log, what was not recovered and what happened",
              rows and rows[0][0] == "Backup.evtx" and rows[0][1] == "3 record(s)" and "damaged" in rows[0][2], rows)
        if getattr(mw, "_DamagedLogsDialog", None) is not None and rows:
            log = os.path.join(tempfile.mkdtemp(prefix="eh_dmglog_"), "eventhawk_gui.log")
            with open(log, "w", encoding="utf-8") as fh:
                fh.write("synthetic")
            dlg = mw._DamagedLogsDialog(w, title, rows, "", log)
            t = dlg.table
            check("the dialog is a table: Log | Not recovered | What happened",
                  [t.horizontalHeaderItem(c).text() for c in range(3)] == ["Log", "Not recovered", "What happened"]
                  and t.rowCount() == 1, t.rowCount())
            check("the log file is a link", "<a href=" in dlg.link.text() and "eventhawk_gui.log" in dlg.link.text(),
                  dlg.link.text()[:120])
            opened = []
            import PySide6.QtGui as G
            real = G.QDesktopServices.openUrl
            G.QDesktopServices.openUrl = staticmethod(lambda url: opened.append(url.toLocalFile()))
            try:
                dlg.link.linkActivated.emit("x")
            finally:
                G.QDesktopServices.openUrl = real
            check("clicking it opens the log file", opened and os.path.normcase(opened[0]) == os.path.normcase(log),
                  opened)
            check("Copy table gives the rows, tab-separated", dlg.table_text().splitlines()[1].startswith("Backup.evtx\t3"),
                  dlg.table_text())
            dlg.close()
        else:
            check("the damaged-logs dialog exists", False)
    finally:
        mw.MainWindow._warn_blocking = orig
        w.close()
        app.processEvents()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
