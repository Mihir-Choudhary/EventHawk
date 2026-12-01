"""Normal separate view: a parse of an empty log keeps the file tree and tab bar.

Gemini audit 4, GEM4-95 (second half; reproduced by Claude): with "Tab per
file" chosen, a valid log holding no records fell into the merged layout:
tab bar collapsed and file tree hidden, so the file that was read was not
listed (Juggernaut lists it).  It stays the separate view, the file listed.

Synthetic outcome.  Run: QT_QPA_PLATFORM=offscreen python tests/test_separate_view_empty_log.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_sepempty_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    try:
        w.show()
        w._radio_separate.setChecked(True)
        w._view_mode = "separate"
        w._last_parsed_files = [r"C:\c\Empty.evtx"]
        w._on_parse_finished([], {}, False, False, None)
        T.pump(300)
        check("the file tree is shown", w._file_tree_panel.isVisible())
        check("the empty log is listed", any("Empty.evtx" in str(k) for k in w._per_file_data), list(w._per_file_data))
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
