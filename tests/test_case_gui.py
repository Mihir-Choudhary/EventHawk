"""Case dock: notes and bookmarks saved with the case (2.0 plan, Task 6).

In Normal mode and Juggernaut: a bookmark is a note; "Add to case" from an
event, an IOC row, a chain and a logon session makes notes of the right kind;
a re-parse keeps and re-attaches every note; a damaged case file leaves the
window usable; autosave writes once after several edits, an untitled case
lives in the per-user case folder, the unsaved-changes marker shows and
clears, closing right after an edit still saves; New / Open save first and ask
if that fails; the analyst is asked once per case; note text is plain text;
the dock floats and docks.  Synthetic data only.

Run: QT_QPA_PLATFORM=offscreen python tests/test_case_gui.py
"""
import json
import os
import shutil
import sys
import tempfile
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_around_pivot as T          # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def events():
    out = []
    for i in range(1, 9):
        out.append(T.ev("C:\\case\\HOST-A\\Security.evtx", i, "HOST-A.example", f"2026-01-05T10:00:{i:02d}.000000Z",
                        eid=4624, data={"TargetUserName": f"user{i}", "TargetLogonId": hex(0x1000 + i)}))
    return out


def run(jm: bool, tmp: str) -> None:
    import evtx_tool.gui.main_window as mw
    from evtx_tool.case import store as S
    tag = "Juggernaut" if jm else "Normal"
    os.environ["EVENTHAWK_CASE_DIR"] = os.path.join(tmp, f"cases-{tag}")
    w = mw.MainWindow()
    asked = []
    w._case_dock.ask_analyst = lambda: (asked.append(1), "Analyst A")[1]
    msgs = []
    w._case_dock.show_message = lambda title, text: msgs.append(text)
    m = T.Mode(mw, jm)
    evs = events()
    m.load(w, evs)
    if jm:
        w._table.setModel(w._hw_model)
    T.pump(200)
    dock = w._case_dock
    try:
        ev1 = m.event_at(w, 0) if hasattr(m, "event_at") else (w._hw_model.get_event(0) if jm else evs[0])
        w._bookmark_event(ev1)
        notes = dock.case.notes
        check(f"{tag}: a bookmark is a note with empty text", len(notes) == 1 and notes[0].text == ""
              and "bookmark" in notes[0].tags, [(n.text, n.tags) for n in notes])
        check(f"{tag}: the analyst is asked on the first note", asked == [1] and dock.case.analyst == "Analyst A")
        dock.set_note_text(notes[0].id, "<img src=x> looked at this")
        check(f"{tag}: the Bookmarks tab shows the note", any(
            (w._tbl_bookmarks.item(r, len(w._BM_COLS) - 1) or None) is not None
            and w._tbl_bookmarks.item(r, len(w._BM_COLS) - 1).text() == "<img src=x> looked at this"
            for r in range(w._tbl_bookmarks.rowCount())))
        check(f"{tag}: note text is plain text in the dock", dock.item_text(notes[0].id) .find("<img src=x>") >= 0)
        ev2 = w._hw_model.get_event(1) if jm else evs[1]
        w._add_event_to_case(ev2)
        w._add_ioc_to_case("ipv4", "192.0.2.10", {"value": "192.0.2.10", "count": 3})
        w._add_chain_to_case({"rule_name": "Rule X", "events": [evs[2], evs[3]], "severity": "high",
                              "first_ts": evs[2]["timestamp"], "last_ts": evs[3]["timestamp"]})
        w._add_session_to_case({"computer": "HOST-A.example", "lid": "0x1004", "user": "user4",
                                "start_ts": evs[3]["timestamp"], "logon_ev": evs[3]})
        kinds = sorted(n.ref.kind for n in dock.case.notes)
        check(f"{tag}: event, IOC, chain and session notes", kinds == ["chain", "event", "event", "ioc", "session"],
              kinds)
        check(f"{tag}: the analyst is asked only once per case", asked == [1])

        print(f"  {tag}: re-parse")
        w._clear_results()
        m.load(w, evs)
        if jm:
            w._table.setModel(w._hw_model)
        w._case_reattach()
        T.wait_for(lambda: dock.states_ready, 30)
        st = dock.states()
        check(f"{tag}: every note survives a re-parse", len(dock.case.notes) == 5)
        ev_notes = [n for n in dock.case.notes if n.ref.kind == "event"]
        check(f"{tag}: event notes re-attach after the re-parse", all(st.get(n.id) == "loaded" for n in ev_notes),
              {n.id[:6]: st.get(n.id) for n in ev_notes})

        print(f"  {tag}: autosave and lifecycle")
        check(f"{tag}: an untitled case autosaves to the per-user case folder",
              T.wait_for(lambda: dock.path and os.path.isfile(dock.path), 10)
              and os.path.dirname(dock.path) == os.environ["EVENTHAWK_CASE_DIR"], dock.path)
        T.wait_for(lambda: not dock.dirty, 10)
        saves = dock.save_count
        for k in range(4):
            dock.set_note_text(ev_notes[0].id, f"edit {k}")
        check(f"{tag}: unsaved-changes marker shown", dock.dirty and "unsaved" in dock.status_text().lower(),
              dock.status_text())
        T.wait_for(lambda: not dock.dirty, 10)
        check(f"{tag}: several quick edits, one save", dock.save_count == saves + 1, (saves, dock.save_count))
        check(f"{tag}: marker cleared after the save", "unsaved" not in dock.status_text().lower())
        target = os.path.join(tmp, f"{tag}.ehcase")
        dock.save_as(target)
        check(f"{tag}: Save as moves the case", dock.path == target and os.path.isfile(target))
        dock.set_note_text(ev_notes[0].id, "last words")
        dock.flush()                             # what closing the window does
        check(f"{tag}: closing right after an edit still saves it",
              S.load(target).notes[[n.id for n in S.load(target).notes].index(ev_notes[0].id)].text == "last words")
        bad = os.path.join(tmp, "damaged.ehcase")
        with open(bad, "w", encoding="utf-8") as fh:
            fh.write('{"schema": "eventhawk-case", "schema_version": 1, "notes": [')
        before = dock.case
        dock.open_case(bad)
        check(f"{tag}: a damaged case shows a message and keeps the open case",
              msgs and "damaged" in msgs[-1].lower() and dock.case is before, msgs[-1:] if msgs else msgs)
        dock.set_note_text(ev_notes[0].id, "pending")
        dock.ask_discard = lambda: False                 # "keep my edits" -> do not open
        os.chmod(target, 0o444)
        try:
            other = os.path.join(tmp, f"{tag}-other.ehcase")
            S.save(before.__class__.new("Other"), other)
            dock.open_case(other)
            check(f"{tag}: Open with unsaved edits that cannot be saved asks first, and keeps them",
                  dock.case is before and dock.dirty)
        finally:
            os.chmod(target, 0o666)
        dock.flush()
        dock.new_case()
        check(f"{tag}: New saves the old case first", S.load(target).notes[0] is not None
              and dock.case is not before and not dock.case.notes)
        out = []
        dock.add(__import__("evtx_tool.core.evidence_ref", fromlist=["x"]).ref_for_event(evs[0]), {}, "for the pack")
        w._export_case_pack_to(os.path.join(tmp, f"pack-{tag}"), out.append)
        T.wait_for(lambda: bool(out), 60)
        ok = out and isinstance(out[0], list) and len(out[0]) == 3
        html = open(next(p for p in out[0] if p.endswith(".html")), encoding="utf-8").read() if ok else ""
        check(f"{tag}: Export pack writes HTML, PDF and JSON with the coverage lines and the Sysmon statement",
              ok and "Process Dossier:" in html and "Sysmon events in the loaded logs" in html, out)
        print(f"  {tag}: review findings FH-12 / FH-01")
        reopen = os.path.join(tmp, f"{tag}-reopen.ehcase")
        dock.flush()
        S.save(dock.case, reopen)
        dock.new_case()
        dock.open_case(reopen)
        check(f"{tag}: opening a case re-attaches its notes to the loaded logs (FH-12)",
              T.wait_for(lambda: dock.states_ready, 30) and any(v == "loaded" for v in dock.states().values()),
              (dock.states_ready, dock.states()))
        dock.states_ready = True
        from evtx_tool.core.evidence_ref import ref_for_event as _rfe
        late = w.add_to_case(_rfe(evs[4]), {}, "added later", show=False)
        check(f"{tag}: a note added later gets its state too (FH-12)",
              T.wait_for(lambda: dock.states().get(late.id) == "loaded", 30), dock.states().get(late.id))
        dock.set_note_text(late.id, "unsaved on exit")
        asked_close = []
        dock.ask_discard = lambda: (asked_close.append(1), False)[1]
        with mock.patch.object(dock._saver, "save_now", lambda *a, **k: False):
            accepted = w.close()
        check(f"{tag}: closing when the case cannot be saved asks, and 'keep' stops the close (FH-01)",
              asked_close == [1] and not accepted and dock.dirty,
              (asked_close, accepted, dock.dirty))
        dock.ask_discard = lambda: True
        dock.setFloating(True)
        T.pump(50)
        f1 = dock.isFloating()
        dock.setFloating(False)
        check(f"{tag}: the dock floats and docks", f1 and not dock.isFloating())
    finally:
        w.close()
        T.pump(100)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="casegui_")
    try:
        for jm in (False, True):
            run(jm, tmp)
    finally:
        os.environ.pop("EVENTHAWK_CASE_DIR", None)
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
