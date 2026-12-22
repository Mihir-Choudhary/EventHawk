"""A search box above both file lists: the inputs on the left, and the log list of Tab per file.

A collection holds hundreds of logs and neither list could be searched.
Expected: typing narrows the list at once (every word, any case, short or real
file name, its folder); the box says how many match; Enter opens the first
log; Esc or the x shows all again.  Hiding only: nothing is unselected from
parsing, "Remove" never removes a row that is not on screen, and a file added
meanwhile is not hidden by an old search.

Run: python tests/test_file_search_box.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_around_pivot as T                                       # noqa: E402
from test_around_pivot import check, CHECKS                         # noqa: E402

from PySide6.QtCore import QPoint, Qt                               # noqa: E402
from PySide6.QtTest import QTest                                    # noqa: E402

LOGS = [r"C:\case\HOST-A\Security.evtx", r"C:\case\HOST-A\System.evtx",
        r"C:\case\HOST-A\Microsoft-Windows-PowerShell%4Operational.evtx",
        r"C:\case\HOST-B\Security.evtx", r"C:\case\HOST-B\Windows PowerShell.evtx",
        r"C:\case\HOST-B\Microsoft-Windows-TaskScheduler%4Operational.evtx"]
EMPTY = [r"C:\case\HOST-B\Microsoft-Windows-AppLocker%4EXE and DLL.evtx", r"C:\case\HOST-A\Internet Explorer.evtx"]


def shown_tree(w):
    t, out = w._file_tree, []
    for i in range(t.topLevelItemCount()):
        it = t.topLevelItem(i)
        if it.isHidden():
            continue
        out.append(it.text(0))
        if it.isExpanded():
            out += [it.child(j).text(0) for j in range(it.childCount()) if not it.child(j).isHidden()]
    return out


def shown_list(w):
    ls = w._file_list
    return [os.path.basename(ls.item(i).data(Qt.ItemDataRole.UserRole) or "") for i in range(ls.count())
            if not ls.item(i).isHidden()]


def main() -> int:
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    w.resize(1300, 850)
    w.show()
    w._view_mode = "separate"
    evs = []
    for f in LOGS:
        evs.append(T.ev(f, len(evs) + 1, "HOST", T.T0))
    T.Mode(mw, False).load(w, evs)
    for f in LOGS + EMPTY:
        es = [e for e in evs if e["source_file"] == f]
        w._per_file_data[f] = {"events": es, "search_cache": ["" for _ in es]}
    w._populate_file_tree()
    w._file_tree_panel.setVisible(True)
    w._events_content_splitter.setSizes([220, 700])
    T.pump(80)
    full = shown_tree(w)

    # ── Tab per file ─────────────────────────────────────────────────────────
    s = w._file_tree_search
    check("tree: the box is above the list", s.isVisible()
          and s.mapTo(w, QPoint(0, s.height())).y() <= w._file_tree.mapTo(w, QPoint(0, 0)).y())
    s.setFocus()
    QTest.keyClicks(s, "powershell")
    check("tree: narrows as you type, short and real names", shown_tree(w) == ["All Events", "PowerShell / Operational", "Windows PowerShell"],
          str(shown_tree(w)))
    check("tree: says how many match", w._file_tree_search.count_text() == "2 of 8", w._file_tree_search.count_text())
    s.setText("security host-b")
    check("tree: every word counts, the folder too", shown_tree(w) == ["All Events", "Security"], str(shown_tree(w)))
    QTest.keyClick(s, Qt.Key.Key_Return)
    T.pump(50)
    check("tree: Enter opens the first match", w._active_file_tab == LOGS[3], str(w._active_file_tab))
    s.setText("Microsoft-Windows-Task")
    check("tree: the file's own name matches", shown_tree(w) == ["All Events", "TaskScheduler / Operational"], str(shown_tree(w)))
    s.setText("applocker")
    check("tree: a match among the empty logs opens that group", shown_tree(w) == ["All Events", "Empty logs", "AppLocker / EXE and DLL"],
          str(shown_tree(w)))
    s.setText("nothing-like-this")
    check("tree: no match says so", shown_tree(w) == ["All Events"] and s.count_text() == "0 of 8", s.count_text())
    before = w._active_file_tab
    QTest.keyClick(s, Qt.Key.Key_Return)
    check("tree: Enter with no match does nothing", w._active_file_tab == before)
    QTest.keyClick(s, Qt.Key.Key_Escape)
    check("tree: Esc shows the list as it was", s.text() == "" and shown_tree(w) == full and s.count_text() == "", str(shown_tree(w)))
    s.setText("powershell")
    w._open_around_tab(evs[0], mw.timedelta(minutes=5), mw.timedelta(minutes=5), "host")
    T.pump(200)
    check("tree: opening an Around tab keeps the search, and shows its row", s.text() == "powershell" and s.count_text() == "2 of 8"
          and len(shown_tree(w)) == 4, f"{s.text()} {shown_tree(w)}")
    w._remove_loaded_file(LOGS[4])
    check("tree: the count follows a removed log", s.count_text() == "1 of 7", s.count_text())
    w._per_file_data[LOGS[4]] = {"events": [evs[4]], "search_cache": [""]}
    s.setText("system")
    w._populate_file_tree()
    check("tree: a new list starts unfiltered", s.text() == "" and shown_tree(w) == full)

    # ── the inputs ───────────────────────────────────────────────────────────
    d = tempfile.mkdtemp(prefix="eh_fs_")
    paths = []
    for n in ("Security.evtx", "System.evtx", "Application.evtx", "Security-old.evtx"):
        p = os.path.join(d, n)
        open(p, "wb").close()
        paths.append(p)
    w._file_list.clear()
    for p in paths:
        w._add_path(p)
    T.pump(30)
    q = w._file_list_search
    check("inputs: the box is above the list", q.isVisible()
          and q.mapTo(w, QPoint(0, q.height())).y() <= w._file_list.mapTo(w, QPoint(0, 0)).y())
    w._file_list.selectAll()
    q.setText("security")
    check("inputs: narrowed", shown_list(w) == ["Security.evtx", "Security-old.evtx"] and q.count_text() == "2 of 4", str(shown_list(w)))
    check("inputs: a hidden row is not selected", [os.path.basename(i.data(Qt.ItemDataRole.UserRole)) for i in w._file_list.selectedItems()]
          == ["Security.evtx", "Security-old.evtx"])
    w._remove_selected_inputs()
    T.pump(30)
    check("inputs: Remove removed only what was on screen", w._file_list.count() == 2)
    check("inputs: the count follows", q.count_text() == "0 of 2", q.count_text())
    q.setText("")
    check("inputs: the others are still there", shown_list(w) == ["System.evtx", "Application.evtx"], str(shown_list(w)))
    q.setText("system")
    w._file_list.selectAll()
    check("inputs: Select all selects only the rows shown", len(w._file_list.selectedItems()) == 1)
    w._file_list.clearSelection()
    p = os.path.join(d, "Setup.evtx")
    open(p, "wb").close()
    w._add_path(p)
    T.pump(30)
    check("inputs: a file added now is shown, not hidden by the search", "Setup.evtx" in shown_list(w) and q.text() == "", str(shown_list(w)))
    q.setText("system")
    every = [w._file_list.item(i).data(Qt.ItemDataRole.UserRole) for i in range(w._file_list.count())]
    check("inputs: a search does not change what is parsed", len(every) == 3)
    w._file_list.clearSelection()
    w._on_clear_files()
    check("inputs: x with a search on and nothing selected ends the search only", w._file_list.count() == 3 and q.text() == "")
    q.setText("system")
    w._clear_all_inputs(ask=False)
    T.pump(50)
    check("inputs: clearing all clears the search", q.text() == "" and w._file_list.count() == 0)
    w.close()

    ok = sum(1 for _n, c, _d in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    rc = main()
    sys.stdout.flush()
    os._exit(rc)                     # Qt teardown after the checks is not what is tested
