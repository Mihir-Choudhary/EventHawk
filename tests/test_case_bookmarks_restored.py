"""Bookmarks saved in a case come back when the case is opened or the logs are re-parsed.

Claude audit 4, L6-02 (Medium): a bookmark is a case note tagged
"bookmark".  Opening a case with the same logs loaded re-attached the note
("loaded") but the Bookmarks tab read "No bookmarks", the row was not
highlighted and the button read "Bookmark"; after a re-parse the same.  The
docs say a bookmark is saved with the case and survives a re-parse.  The
window now rebuilds its bookmarks from the loaded bookmark notes.

Synthetic events through the real MainWindow.
Run: QT_QPA_PLATFORM=offscreen python tests/test_case_bookmarks_restored.py
"""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_cbm_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox
    app = QApplication.instance() or QApplication([])
    for n in ("warning", "critical", "information", "question"):
        setattr(QMessageBox, n, staticmethod(lambda *a, **k: QMessageBox.StandardButton.Ok))
    from evtx_tool.gui.main_window import MainWindow
    MainWindow._warn_blocking = lambda self, *a, **k: None

    def pump(sec):
        end = time.time() + sec
        while time.time() < end:
            app.processEvents(); time.sleep(0.02)

    evs = [{"event_id": 4624, "channel": "Security", "computer": "H", "record_id": i, "source_file": r"C:\l\a.evtx",
            "timestamp": f"2024-01-01T00:00:0{i}.000000Z", "level_name": "Information",
            "event_data": {"TargetUserName": f"u{i}"}} for i in range(1, 4)]
    w = MainWindow()
    w._on_parse_finished([dict(e) for e in evs], None, False, False, None)
    pump(0.6)
    # A case holding a bookmark note, as opened from disk: the note exists but
    # the window's bookmark list is empty.
    n = w._add_event_to_case(w._events[1], show=False)
    n.tags.append("bookmark")
    w._bookmarks.clear()
    w._bookmarked_keys.clear()
    w._case_reattach()
    for _ in range(100):
        pump(0.05)
        if w._case_dock.states_ready:
            break
    pump(0.3)
    key = (r"C:\l\a.evtx", 2)
    check("the case's bookmark is a window bookmark again", key in w._bookmarked_keys, w._bookmarked_keys)
    check("…and listed in the Bookmarks tab", len(w._bookmarks) == 1, len(w._bookmarks))
    # A re-parse resets the list; the re-attach after it restores it.
    w._on_parse_finished([dict(e) for e in evs], None, False, False, None)
    for _ in range(100):
        pump(0.05)
        if key in w._bookmarked_keys:
            break
    check("after a re-parse the bookmark is back", key in w._bookmarked_keys and len(w._bookmarks) == 1,
          (w._bookmarked_keys, len(w._bookmarks)))
    w.close()
    pump(0.3)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
