"""Logon Sessions: Search matches the times the table shows.

Claude audit 4, L1-08 (reproduced): the docs say Search narrows by "user,
computer, type, session ID or time"; searching a date or time shown in the
Start column found 0 rows.  Times match now, as displayed.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_logon_search_time.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_lsearch_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T                                   # noqa: F401  (QApplication)
    import test_session_boot_6005 as S
    from evtx_tool.gui.main_window import _LogonSessionDialog
    evs = [S.logon("2026-02-11T16:44:00Z", "0x77"), S.logoff("2026-02-11T17:00:00Z", "0x77"),
           S.logon("2026-03-01T09:00:00Z", "0x88"), S.logoff("2026-03-01T09:30:00Z", "0x88")]
    d = _LogonSessionDialog(events=evs, on_filter_fn=lambda *a: None)
    try:
        tbl = d._tbl
        start_col = next(c for c in range(tbl.columnCount()) if tbl.horizontalHeaderItem(c).text().startswith("Start"))
        shown = tbl.item(next(r for r in range(tbl.rowCount())
                              if "02-11" in tbl.item(r, start_col).text()), start_col).text()
        for q in (shown[:10], shown[:16]):
            d._search_edit.setText(q)
            check(f"searching '{q}' finds that session only", tbl.rowCount() == 1, tbl.rowCount())
        d._search_edit.setText("user1")
        check("a user search still finds both (not vacuous)", tbl.rowCount() == 2, tbl.rowCount())
    finally:
        d.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
