"""Around tabs, Remove File and a time zone change do not crash the log list.

2.0.0 walked the Tab-per-file list through ``invisibleRootItem().child(i)``.
PySide ties the returned rows to that temporary object and frees them with
it, while the list still holds them: opening an Around tab, then Remove File
and Clear, ended EventHawk with an access violation (6 of 6 runs of this
sequence).  A crash ends this test before its last line.

Run: python tests/test_file_tree_items_owned.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
from test_around_pivot import check, CHECKS                         # noqa: E402

LOGS = [rf"C:\case\{n}.evtx" for n in "ABCDEF"]
EMPTY = [r"C:\case\Empty1.evtx", r"C:\case\Empty2.evtx"]


def names(w):
    t = w._file_tree
    return [t.topLevelItem(i).text(0) for i in range(t.topLevelItemCount())]


def main() -> int:
    import evtx_tool.gui.main_window as mw
    evs = [T.ev(f, i + 1, "HOST", T.T0) for i, f in enumerate(LOGS)]
    w = mw.MainWindow()
    w.show()
    for k in range(12):
        w._view_mode = "separate"
        T.Mode(mw, False).load(w, evs)
        for f in LOGS + EMPTY:
            w._per_file_data[f] = {"events": [e for e in evs if e["source_file"] == f], "search_cache": [""]}
        w._populate_file_tree()
        w._file_tree_panel.setVisible(True)
        T.pump(20)
        w._open_around_tab(evs[0], mw.timedelta(minutes=5), mw.timedelta(minutes=5), "host")
        T.pump(60)
        if k == 0:
            n = names(w)
            check("the Around tab's row is above the empty logs", len(n) == 9 and "HOST" in n[-2] and n[-1] == "Empty logs", str(n))
        w._apply_tz_to_all_models()                # walks the whole list
        w._remove_loaded_file(LOGS[2])
        if k == 0:
            check("the removed log's row is gone, no other", "C" not in names(w) and len(names(w)) == 8, str(names(w)))
        w._remove_loaded_file(EMPTY[0])
        if k == 0:
            grp = w._file_tree.topLevelItem(w._file_tree.topLevelItemCount() - 1)
            check("a removed empty log leaves its group, counted", grp.childCount() == 1 and grp.text(1) == "1", grp.text(1))
        w._remove_loaded_file(EMPTY[1])
        if k == 0:
            check("the last empty log takes the group with it", "Empty logs" not in names(w), str(names(w)))
        around = next(f for f in w._file_tabs if f.startswith("__around__"))
        w._close_file_tab(around)
        if k == 0:
            check("closing the Around tab removes its row", not any("HOST" in x for x in names(w)), str(names(w)))
        w._clear_all_inputs(ask=False)
        T.pump(20)
    check("12 rounds without a crash", True)

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    os._exit(rc)                     # Qt teardown after the checks is not what is tested
