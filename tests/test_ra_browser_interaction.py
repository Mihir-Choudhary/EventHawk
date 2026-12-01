"""Remote Assistance browser: double-click filters, the filter shows a badge, the boxes act at once.

Claude audit 4, L1-09 (reproduced): "Filter to Session Events" was only in
the right-click menu; once applied, no badge said the grid was filtered (only
the status line and the count); the Type and Status boxes did nothing until
Apply was pressed.  Now a double-click filters, the session-filter badge
shows the remote-access filter (its Clear button removes it), and the boxes
act when changed.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ra_browser_interaction.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_rabrowse_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import test_ra_local_console_display as R
    import evtx_tool.gui.main_window as mw
    events = [R.ev(21, 0, "2", "LOCAL"), R.ev(23, 600, "2", "LOCAL"),
              R.ev(21, 1000, "3", "10.0.0.5"), R.ev(23, 1600, "3", "10.0.0.5")]
    w = mw.MainWindow()
    try:
        w.show()
        T.Mode(mw, False).load(w, events)
        T.pump(50)
        w._open_remote_assist_dialog(w._events)
        dlg = w._ra_dlg
        tbl = dlg._tbl
        n0 = tbl.rowCount()
        check("sessions are listed (not vacuous)", n0 >= 2, n0)
        dlg._cmb_type.setCurrentIndex(max(1, dlg._cmb_type.findText("Console (local)")))
        T.pump(20)
        check("changing the Type box filters at once", tbl.rowCount() != n0, (n0, tbl.rowCount()))
        dlg._cmb_type.setCurrentIndex(0)
        T.pump(20)
        tbl.doubleClicked.emit(tbl.model().index(0, 0))
        T.pump(50)
        check("a double-click filters the grid to the session", getattr(w, "_ra_filter_active", False))
        check("the filter badge shows it", w._session_filter_widget.isVisibleTo(w)
              and "Remote access" in w._lbl_session_filter.text(), w._lbl_session_filter.text())
        w._btn_clear_session.click()
        T.pump(50)
        check("its Clear button removes the filter and the badge",
              not getattr(w, "_ra_filter_active", False) and not w._session_filter_widget.isVisibleTo(w))
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
