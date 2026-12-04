"""Tags typed in the Case dock are kept when another note is picked or the case saved.

Gemini audit 4, GEM4-75 (reproduced by Claude): the tags box committed only
on editingFinished.  Typing tags and clicking another note (or closing the
window, which saves) lost them: the selection loaded the other note into the
box, and flush() / save_as() did not take them.  Typed tags now go to their
note on a selection change, a flush and a Save As.

Synthetic case.  Run: QT_QPA_PLATFORM=offscreen python tests/test_case_dock_tags_commit.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_tags_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T                                   # noqa: F401  (QApplication)
    from evtx_tool.case.model import Case
    from evtx_tool.core.evidence_ref import ref_for_event, snapshot
    from evtx_tool.gui.case_dock import CaseDock
    evs = [{"event_id": 4624, "timestamp": f"2024-01-01T10:00:0{i}.000000Z", "computer": "H", "channel": "Security",
            "record_id": i, "event_record_id": i, "source_file": "s.evtx", "event_data": {"N": str(i)}} for i in (1, 2)]
    dock = CaseDock()
    dock.case = Case.new("Synthetic case")
    dock.case.analyst = "a"
    n1 = dock.add(ref_for_event(evs[0]), snapshot("event", evs[0]), "first")
    n2 = dock.add(ref_for_event(evs[1]), snapshot("event", evs[1]), "second")
    dock._tree.setCurrentItem(dock._find_item(n1.id))
    dock._ed_tags.setText("suspicious, follow-up")
    dock._ed_tags.setModified(True)                  # typed, not yet committed (no editingFinished)
    dock._tree.setCurrentItem(dock._find_item(n2.id))
    check("picking another note keeps the typed tags on the first", "suspicious" in n1.tags, n1.tags)
    dock._ed_tags.setText("confirmed")
    dock._ed_tags.setModified(True)
    dock.path = os.path.join(tempfile.mkdtemp(prefix="eh_tags_"), "c.ehcase")
    dock.flush()
    check("a save (as on close) keeps the typed tags", "confirmed" in n2.tags, n2.tags)
    # Gemini audit 5, GEM5-15: a clean (just saved) case left on close, a
    # typed analyst name, and a background state refresh
    dock.dirty = False
    dock._ed_tags.setText("benign")
    dock._ed_tags.setModified(True)
    dock.leave_current()
    check("closing a clean case keeps tags still being typed (and saves them)",
          "benign" in n2.tags and not dock.dirty, (n2.tags, dock.dirty))
    dock._ed_analyst.setText("Analyst Two")
    dock._ed_analyst.setModified(True)
    dock.set_states({})                               # a background refresh re-renders the dock
    check("a background refresh keeps the analyst name being typed", dock.case.analyst == "Analyst Two",
          dock.case.analyst)
    dock._ed_analyst.setText("Analyst Three")
    dock._ed_analyst.setModified(True)
    dock.flush()
    check("a save keeps the analyst name being typed", dock.case.analyst == "Analyst Three", dock.case.analyst)
    dock.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
