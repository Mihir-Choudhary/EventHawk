"""Logon Sessions: every row that reads "Not logged" has the "No logoff recorded" tint.

Claude audit 4, L1-07 (reproduced): the tint followed scope_end_ts, which a
later boot or logon fills in, so a session with no logoff that a reboot
bounded read "Not logged" with no tint (88 of 1,143 rows on one corpus) while
the summary counted it as "no logoff recorded".  It follows the logoff now.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_logon_no_logoff_tint.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_tint_set_")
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
    evs = [S.logon("2026-01-01T10:00:00Z", "0x77"),
           S.ev(4608, "2026-01-02T08:00:00Z")]                    # a boot bounds it; no logoff
    d = _LogonSessionDialog(events=evs, on_filter_fn=lambda *a: None)
    try:
        tbl = d._tbl
        end_col = next(c for c in range(tbl.columnCount()) if tbl.horizontalHeaderItem(c).text().startswith("End"))
        row = next((r for r in range(tbl.rowCount()) if tbl.item(r, end_col).text() == "Not logged"), None)
        check("a 'Not logged' row exists (not vacuous)", row is not None)
        bg = tbl.item(row, 0).background().color().name() if row is not None else ""
        check("it has the 'No logoff recorded' tint", bg.lower() == "#fdf5dc", bg)
    finally:
        d.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
