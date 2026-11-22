"""Case notes are never lost (Codex half-B audit B-01, B-02, B-07, B-11, B-12).

* B-01: Open on the case already open keeps the edit made since the last save.
* B-02: two windows on one case file: the second writer is refused (its edits
  kept, Save As offered), never a silent overwrite of the first's note.
* B-11: a background state refresh keeps the tags being typed.
* B-07: building a 2.0 view refreshes the notes' states.
* B-12: a case file with a malformed input entry is a "damaged" error on Open.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_case_conflicts_gui.py
"""
import json
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402
import test_case_gui as CG             # noqa: E402
import test_v2_busy_gui as VB          # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def window(mw, evs, msgs):
    w = mw.MainWindow()
    w._case_dock.ask_analyst = lambda: "Analyst A"
    w._case_dock.show_message = lambda title, text: msgs.append(text)
    T.Mode(mw, False).load(w, evs)
    T.pump(100)
    return w


def disk_texts(path):
    with open(path, encoding="utf-8") as fh:
        return sorted(n.get("text", "") for n in json.load(fh).get("notes", []))


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from evtx_tool.case import store as S
    tmp = tempfile.mkdtemp(prefix="case_conf_")
    os.environ["EVENTHAWK_CASE_DIR"] = tmp
    evs = CG.events()
    msgs = []
    w1 = window(mw, evs, msgs)
    w2 = None
    try:
        d1 = w1._case_dock
        print("B-01: Open on the open case")
        w1._add_event_to_case(evs[0])
        n = d1.case.notes[0]
        d1.set_note_text(n.id, "first")
        path = os.path.join(tmp, "one.ehcase")
        check("saved", d1.save_as(path), d1._error)
        d1.set_note_text(n.id, "latest")             # not saved yet
        d1.open_case(path)
        check("the edit made before Open is in memory", [x.text for x in d1.case.notes] == ["latest"],
              [x.text for x in d1.case.notes])
        check("... and on disk", disk_texts(path) == ["latest"], disk_texts(path))

        print("B-02: two windows on one case file")
        w2 = window(mw, evs, msgs)
        d2 = w2._case_dock
        d2.open_case(path)
        w1._add_event_to_case(evs[1])
        d1.set_note_text(d1.case.notes[-1].id, "from window 1")
        ok1 = d1.flush()
        w2._add_event_to_case(evs[2])
        d2.set_note_text(d2.case.notes[-1].id, "from window 2")
        ok2 = d2.flush()
        check("the first window's save succeeds", ok1)
        check("the second window's save is refused", not ok2, d2.status_text())
        check("... the first window's note is on disk", "from window 1" in disk_texts(path), disk_texts(path))
        check("... the second window keeps its edit, unsaved", d2.dirty and any(x.text == "from window 2"
                                                                               for x in d2.case.notes))
        check("... and says the file changed elsewhere", "another" in (d2._error or "").lower(), d2._error)
        p2 = os.path.join(tmp, "two.ehcase")
        check("Save As to another file still works", d2.save_as(p2) and "from window 2" in disk_texts(p2))
        check("after Save As, window 2 saves there normally",
              (d2.set_note_text(d2.case.notes[-1].id, "again") or True) and d2.flush() and "again" in disk_texts(p2))

        print("B-11: a refresh keeps the tags being typed")
        from PySide6.QtTest import QTest
        nid = d1.case.notes[0].id
        it = d1._find_item(nid)
        d1._tree.setCurrentItem(it)
        T.pump(20)
        d1._ed_tags.setFocus()
        d1._ed_tags.selectAll()
        QTest.keyClicks(d1._ed_tags, "typed-tag")
        d1.set_states(dict(d1.states()))                 # what a background re-attach ends with
        T.pump(20)
        note = next(x for x in d1.case.notes if x.id == nid)
        check("the typed tag survives the refresh", "typed-tag" in note.tags or d1._ed_tags.text() == "typed-tag",
              (note.tags, d1._ed_tags.text()))

        print("B-07: building a 2.0 view refreshes note states")
        w3 = window(mw, VB.events(), msgs)
        try:
            d3 = w3._case_dock
            w3._on_show_persistence()
            T.wait_for(lambda: getattr(w3, "_persistence_win", None) is not None, 20)
            item = w3._persistence_win.result.items[0]
            w3.add_to_case(item.ref, {"mechanism": item.mechanism, "name": item.name, "status": item.status,
                                      "host": item.host})
            nid3 = d3.case.notes[-1].id
            T.wait_for(lambda: d3.states().get(nid3) == "loaded", 10)
            w3._clear_results()                              # a re-parse of the same data
            T.Mode(mw, False).load(w3, VB.events())
            w3._case_reattach()
            T.wait_for(lambda: d3.states_ready, 10)
            before = d3.states().get(nid3)
            w3._persistence_win = None
            w3._on_show_persistence()                        # the view built again
            T.wait_for(lambda: getattr(w3, "_persistence_win", None) is not None, 20)
            T.wait_for(lambda: d3.states().get(nid3) == "loaded", 5)
            check("a persistence note reads loaded again once its view is rebuilt",
                  d3.states().get(nid3) == "loaded", (before, d3.states().get(nid3)))
        finally:
            w3.close()
            T.pump(50)

        print("B-12: a malformed input entry")
        bad = os.path.join(tmp, "bad.ehcase")
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        data["inputs"] = [1]
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        try:
            S.load(bad)
            err = None
        except S.CaseFileError as exc:
            err = str(exc)
        check("Open says the file is damaged", err is not None and "damaged" in err, err)
    finally:
        for w in (w1, w2):
            if w is not None:
                w.close()
        T.pump(100)
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
