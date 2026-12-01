"""Bookmarks tab: the buttons and the count are not cut off at 150% text.

Gemini audit 4, GEM4-119 (reproduced by Claude): at 150% text with the Case
dock open, "Filter to Bookmarks", "Clear All" and "1 bookmark" were cut
("ter to Book", "Clear Al", "1 bookmar"): one row squeezed them below their
text.  The buttons keep their text width and the count has its own line.

Run: QT_QPA_PLATFORM=offscreen python tests/test_bookmarks_toolbar_fits.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["QT_QPA_FONTDIR"] = os.environ.get("QT_QPA_FONTDIR", r"C:\Windows\Fonts")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_bmbar_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    from evtx_tool.gui import text_size
    from PySide6.QtWidgets import QApplication
    w = mw.MainWindow()
    try:
        text_size.apply(QApplication.instance(), 150)
        w.resize(1440, 880)                         # the reported layout: 150% text, Case dock open
        w.show()
        w._case_dock.show()
        tabs = w._analysis_tabs
        for i in range(tabs.count()):
            if "Bookmark" in tabs.tabText(i):
                tabs.setCurrentIndex(i)
        w._lbl_bm_count.setText("1 bookmark")
        T.pump(300)
        for b in (w._btn_filter_bookmarks, w._btn_clear_bookmarks, w._btn_export_bookmarks):
            check(f"'{b.text()}' is not narrower than its text", b.width() >= b.sizeHint().width(),
                  (b.width(), b.sizeHint().width()))
        lbl = w._lbl_bm_count
        check("the count is not narrower than its text", lbl.width() >= lbl.sizeHint().width(),
              (lbl.width(), lbl.sizeHint().width()))
        bar = [w._btn_filter_bookmarks, w._btn_clear_bookmarks, w._btn_export_bookmarks, lbl]
        pane = lbl.parentWidget()
        check("every one lies inside the pane", all(x.geometry().right() <= pane.width() for x in bar),
              [(x.geometry().right(), pane.width()) for x in bar])
        tbl_top = w._tbl_bookmarks.mapTo(pane, w._tbl_bookmarks.rect().topLeft()).y()
        check("the table starts below the last line of the bar",
              all(x.geometry().bottom() < tbl_top for x in bar), (tbl_top, [x.geometry().bottom() for x in bar]))
    finally:
        text_size.apply(QApplication.instance(), 100)
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
