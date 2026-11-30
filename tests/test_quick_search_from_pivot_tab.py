"""A quick search typed while a Chain or Around tab is in front shows where it applied.

Gemini audit 4, GEM4-60 (reproduced by Claude): with a Chain tab in front,
the quick search left that tab unchanged and filtered the hidden All Events
tab (in one probe 12,812 -> 0 rows) with nothing to say so.  Pivot tabs keep
their fixed events by design; the search now brings All Events, where it
applied, to the front and says that the pivot tab keeps its events.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_quick_search_from_pivot_tab.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_qspiv_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402
from test_around_review_fixes import _Item                          # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    for jm in (False, True):
        tag = "JM" if jm else "Normal"
        w = mw.MainWindow()
        try:
            evs = T.dataset()
            T.Mode(mw, jm).load(w, evs)
            T.pump(50)
            w._open_chain_events_tab([_Item({"rule_name": "probe", "severity": "high",
                                             "events": [dict(evs[5]), dict(evs[9])]})])
            T.pump(50)
            check(f"{tag}: the Chain tab is in front (not vacuous)",
                  str(w._active_file_tab or "").startswith("__chain__"), w._active_file_tab)
            w._quick_search.setText("WS01")
            w._apply_quick_search()
            T.wait_for(lambda: "Chain" in w._lbl_status.text() or "pivot" in w._lbl_status.text(), 10)
            check(f"{tag}: All Events, where the search applied, is in front",
                  w._active_file_tab is None and w._events_tab_widget.currentIndex() == 0, w._active_file_tab)
            check(f"{tag}: the status says the Chain/Around tab keeps its events",
                  "keep" in w._lbl_status.text(), w._lbl_status.text()[:140])
        finally:
            w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
