"""Removing or untagging a bookmark note in the Case dock removes the bookmark.

Gemini audit 4, GEM4-76 (reproduced by Claude; open after L6-02 / L6-03): a
bookmark is a case note tagged "bookmark".  Deleting that note in the Case
dock, or taking the tag off, left the bookmark in the window (Bookmarks tab,
star, the bookmarked set), and Ctrl+B on that event then REMOVED the ghost
instead of bookmarking it.  The window now drops a bookmark whose note is
gone or untagged.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_case_dock_bookmark_sync.py
"""
import os
import sys
import tempfile
from datetime import datetime, timezone

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_bmsync_set_")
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
        evs = [T.ev(r"C:\c\a.evtx", i + 1, "H", datetime(2026, 3, 1, 10, i, tzinfo=timezone.utc)) for i in range(2)]
        T.Mode(mw, False).load(w, evs)
        for e in evs:
            w._bookmark_event(e)
        check("two bookmarks to start", len(w._bookmarks) == 2, len(w._bookmarks))
        dock = w._case_dock
        n0 = dock.case.note_for(w._bookmark_refs[(evs[0]["source_file"], 1)])
        dock.remove_note(n0.id)
        T.pump(20)
        check("the deleted note's bookmark is gone", len(w._bookmarks) == 1 and (evs[0]["source_file"], 1)
              not in w._bookmarked_keys, len(w._bookmarks))
        n1 = dock.case.note_for(w._bookmark_refs[(evs[1]["source_file"], 2)])
        dock.set_note_tags(n1.id, [t for t in n1.tags if t != "bookmark"])
        T.pump(20)
        check("the untagged note's bookmark is gone", not w._bookmarks and not w._bookmarked_keys,
              (len(w._bookmarks), len(w._bookmarked_keys)))
        check("the untagged note itself stays in the case", dock.case.note_for(n1.ref) is not None)
        w._bookmark_event(evs[0])
        check("Ctrl+B on that event bookmarks it again (no ghost to remove)",
              (evs[0]["source_file"], 1) in w._bookmarked_keys, sorted(w._bookmarked_keys))
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
