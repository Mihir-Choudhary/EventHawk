"""Files list: remove one input, not all (user, 2026-11-22).

"When I select something and then click on cross, then only that single thing
should go away."  Checks: x removes the selected input(s) only; Delete does
the same; the right-click menu has Remove selected / Remove all; with nothing
selected x clears everything (asking first when results are loaded); removing
an input whose events are in the loaded results asks to parse again, and
"Later" leaves a notice -- the results are never left silently including an
input the list no longer names; an input not parsed yet goes without a question.

Run: QT_QPA_PLATFORM=offscreen python tests/test_remove_input_gui.py
"""
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def listed(w):
    from PySide6.QtCore import Qt
    return [w._file_list.item(i).data(Qt.ItemDataRole.UserRole) for i in range(w._file_list.count())]


def select(w, paths):
    from PySide6.QtCore import Qt
    w._file_list.clearSelection()
    for i in range(w._file_list.count()):
        it = w._file_list.item(i)
        it.setSelected(it.data(Qt.ItemDataRole.UserRole) in paths)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QMessageBox
    import evtx_tool.gui.main_window as mw
    tmp = tempfile.mkdtemp(prefix="rm_input_")
    paths = []
    for name in ("a.evtx", "b.evtx", "c.evtx"):
        p = os.path.join(tmp, name)
        open(p, "wb").close()
        paths.append(p)
    folder = os.path.join(tmp, "dir")
    os.makedirs(folder)
    open(os.path.join(folder, "d.evtx"), "wb").close()
    asked = []
    answer = {"v": QMessageBox.StandardButton.No}
    real_q = QMessageBox.question
    QMessageBox.question = staticmethod(lambda *a, **k: (asked.append(str(a[2])), answer["v"])[1])
    w = mw.MainWindow()
    parses = []
    w._on_parse_clicked = lambda *a, **k: parses.append(listed(w))
    try:
        def fill():
            w._file_list.clear()
            for p in paths + [folder]:
                w._add_path(p)
        fill()
        print("x with a selection")
        select(w, [paths[1]])
        w._on_clear_files()
        check("x removes only the selected file", listed(w) == [paths[0], paths[2], folder], listed(w))
        check("... without a question (nothing parsed)", not asked, asked)
        select(w, [paths[0], folder])
        w._on_clear_files()
        check("x removes several selected inputs, a folder included", listed(w) == [paths[2]], listed(w))
        check("several can be selected at once",
              w._file_list.selectionMode() == w._file_list.SelectionMode.ExtendedSelection)

        print("Delete key and the right-click menu")
        fill()
        select(w, [paths[2]])
        w._file_list.setFocus()
        QTest.keyClick(w._file_list, Qt.Key.Key_Delete)
        check("Delete removes the selected input", listed(w) == [paths[0], paths[1], folder], listed(w))
        menu = w._file_list_menu() if hasattr(w, "_file_list_menu") else None
        texts = [a.text() for a in menu.actions()] if menu is not None else []
        check("the right-click menu has Remove selected and Remove all",
              any("Remove selected" in t for t in texts) and any("Remove all" in t for t in texts), texts)

        print("x with nothing selected")
        w._file_list.clearSelection()
        w._on_clear_files()
        check("no results loaded: x clears every input, no question", listed(w) == [] and not asked, (listed(w), asked))

        print("an input whose events are loaded")
        fill()
        evs = [{"provider": "p", "event_id": 1, "timestamp": "2026-01-05T10:00:00.000000Z", "computer": "h",
                "channel": "c", "source_file": paths[0], "record_id": 1, "event_record_id": 1, "event_data": {}},
               {"provider": "p", "event_id": 1, "timestamp": "2026-01-05T10:00:01.000000Z", "computer": "h",
                "channel": "c", "source_file": os.path.join(folder, "d.evtx"), "record_id": 2,
                "event_record_id": 2, "event_data": {}}]
        T.Mode(mw, False).load(w, evs)
        T.pump(50)
        asked.clear()
        answer["v"] = QMessageBox.StandardButton.No
        select(w, [paths[0]])
        w._on_clear_files()
        check("removing a parsed input asks to parse again", asked and "parse" in asked[0].lower(), asked)
        check("... 'Later': the input is gone from the list", paths[0] not in listed(w), listed(w))
        check("... and the status says the results still include its events",
              "parse again" in w._lbl_status.text().lower(), w._lbl_status.text())
        asked.clear()
        select(w, [paths[1]])                            # listed but not parsed
        w._on_clear_files()
        check("an input with no loaded events goes without a question", not asked and paths[1] not in listed(w),
              asked)
        asked.clear()
        answer["v"] = QMessageBox.StandardButton.Yes
        select(w, [folder])                              # a folder: its file's events are loaded
        w._on_clear_files()
        check("a folder whose files are loaded asks too", bool(asked), asked)
        check("'Parse again' parses the remaining inputs", parses and parses[-1] == [paths[2]], parses)

        check("the notice under the list stays (the status bar alone is overwritten)",
              w._lbl_inputs_stale.isVisibleTo(w) or bool(w._lbl_inputs_stale.text()), w._lbl_inputs_stale.text())

        print("audit R-3: a file also inside a listed folder")
        fill()
        w._add_path(os.path.join(folder, "d.evtx"))       # listed itself and inside the folder
        asked.clear()
        select(w, [os.path.join(folder, "d.evtx")])
        w._on_clear_files()
        check("no question: the folder still covers its events", not asked, asked)

        print("audit R-1: no removal while a parse runs")
        real_running = w._parse_running
        w._parse_running = lambda: True
        before = listed(w)
        select(w, [paths[0]])
        w._on_clear_files()
        check("the input stays and the status says why", listed(w) == before and "parse is running"
              in w._lbl_status.text().lower(), w._lbl_status.text())
        w._parse_running = real_running
        w._file_list.clear()
        w._add_path(paths[2])

        print("x with nothing selected, results loaded")
        asked.clear()
        answer["v"] = QMessageBox.StandardButton.No
        w._file_list.clearSelection()
        w._on_clear_files()
        check("it asks before clearing the inputs and the results", bool(asked), asked)
        check("... and 'No' keeps everything", listed(w) == [paths[2]] and bool(w._events), (listed(w), len(w._events)))
        answer["v"] = QMessageBox.StandardButton.Yes
        w._on_clear_files()
        check("'Yes' clears the inputs and the results", listed(w) == [] and not w._events)
    finally:
        QMessageBox.question = real_q
        w.close()
        T.pump(50)
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
