"""Juggernaut: "Filter to Bookmarks" and a bookmark double-click show the bookmarks.

Gemini audit 4, GEM4-74 (reproduced by Claude): with a quick search active,
Juggernaut ANDed the bookmark pivot with the search: "Filter to Bookmarks"
showed 1 of 2 bookmarks and a double-click on the other showed an empty grid
while the status said "Pivot to bookmarked event".  Normal mode lets the
pivot take precedence (all bookmarks, the one event).  Juggernaut now does
the same: the pivot keeps only the tab's own scope.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_bookmark_pivot_overrides_search.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_bmpiv_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    try:
        w._case_dock.ask_analyst = lambda: "a"
        evs = T.dataset()
        T.Mode(mw, True).load(w, evs)
        m = w._hw_model

        def settled():
            T.wait_for(lambda: m._generation == m._done_generation, 30)
            T.pump(30)

        a, b = dict(evs[8]), dict(evs[9])          # HOSTX and OTHER
        w._bookmark_event(a)
        w._bookmark_event(b)
        m.apply_text_filter("HOSTX")
        settled()
        check("the search alone shows 1 row", m.rowCount() == 1, m.rowCount())
        w._filter_to_bookmarks()
        settled()
        check("Filter to Bookmarks shows both bookmarks", m.rowCount() == 2, m.rowCount())
        row = next(r for r in range(w._tbl_bookmarks.rowCount())
                   if w._tbl_bookmarks.item(r, 0).data(w._BM_KEY_ROLE) == (b["source_file"], b["record_id"]))
        w._on_bookmark_double_click(w._tbl_bookmarks.model().index(row, 0))
        settled()
        check("double-clicking the bookmark the search hides shows that event", m.rowCount() == 1, m.rowCount())
        m.clear_record_id_filter()
        settled()
        check("clearing the pivot brings the search back (1 row)", m.rowCount() == 1, m.rowCount())
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
