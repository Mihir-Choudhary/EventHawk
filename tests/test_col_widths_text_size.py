"""Default grid column widths follow View > Text Size.

Gemini audit 4, GEM4-101 (the column part; reproduced by Claude): at 200%
text the default widths stayed the 100% ones, cutting the Timestamp
("2018-11-07 0...") and Level ("Infor...").  They scale with the text size
now; at 100% they are unchanged.

Run: QT_QPA_PLATFORM=offscreen python tests/test_col_widths_text_size.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_colw_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T                                   # noqa: F401  (QApplication)
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui import text_size
    from evtx_tool.gui.models import COL_TS
    from PySide6.QtWidgets import QApplication
    w = mw.MainWindow()
    try:
        base = mw.MainWindow._DEFAULT_COL_WIDTHS[COL_TS]
        text_size.apply(QApplication.instance(), 100)
        w._apply_default_col_widths(w._table)
        check("at 100% the Timestamp width is the default", w._table.columnWidth(COL_TS) == base,
              (w._table.columnWidth(COL_TS), base))
        text_size.apply(QApplication.instance(), 200)
        w._apply_default_col_widths(w._table)
        check("at 200% it is twice the default", w._table.columnWidth(COL_TS) == 2 * base,
              (w._table.columnWidth(COL_TS), base))
    finally:
        text_size.apply(QApplication.instance(), 100)
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
