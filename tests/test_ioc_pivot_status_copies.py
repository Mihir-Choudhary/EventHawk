"""IOC pivot status: when the grid holds copies of a record, it says why it differs from the IOC Count.

Claude audit 4, L5-17 (reproduced: a sha256 with Count 7 pivoted to "14 exact
events"): the Count counts a record once, the pivot reaches every copy of a
log loaded twice, and the status gave only the second number.  It now says
why the two differ.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_ioc_pivot_status_copies.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_pivstat_set_")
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
        evs = [T.ev(r"C:\a\Security.evtx", 1, "H", T.T0), T.ev(r"C:\b\Security.evtx", 1, "H", T.T0)]
        T.Mode(mw, False).load(w, evs)
        T.pump(50)
        w._iocs = {"users": [{"value": "synth", "count": 1, "score": 0}]}
        w._ioc_pivot_map = {("users", "synth"): frozenset({(evs[0]["source_file"], 1), (evs[1]["source_file"], 1)})}
        w._ioc_pivot_to_events("users", "synth")
        T.pump(50)
        msg = w._lbl_status.text() if hasattr(w, "_lbl_status") else w.statusBar().currentMessage()
        check("the status gives the grid's 2 events", "2 exact events" in msg, msg)
        check("...and says the IOC Count of 1 counts the record once", "IOC Count of 1" in msg, msg)
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
