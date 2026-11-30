"""Around and Chain tabs mark the bookmarked events, in both modes.

Gemini audit 4, GEM4-77 (reproduced by Claude): a new Around tab or Chain tab
(Normal and Juggernaut) did not mark events bookmarked before it opened, and
in Juggernaut a bookmark made while a Chain tab was open never reached that
tab (the update skipped the open tabs in Juggernaut mode).  Each new tab now
gets the bookmarked set, and the update reaches every open tab in both modes.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_bookmark_highlight_pivot_tabs.py
"""
import os
import sys
import tempfile
from datetime import timedelta

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_bmhl_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402
from test_around_review_fixes import _Item                          # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def run(mw, jm):
    tag = "JM" if jm else "Normal"
    w = mw.MainWindow()
    try:
        w._case_dock.ask_analyst = lambda: "a"
        evs = T.dataset()
        T.Mode(mw, jm).load(w, evs)
        T.pump(50)
        e5 = dict(evs[5])
        w._bookmark_event(e5)
        k5 = (e5["source_file"], int(e5["record_id"]))
        check(f"{tag}: the bookmark is recorded", k5 in w._bookmarked_keys)

        key, st = T.open_tab(w, dict(evs[6]), timedelta(days=365), timedelta(days=365), "all", jm)
        check(f"{tag}: a new Around tab knows the bookmark",
              st is not None and k5 in getattr(st.model, "_bookmarked_keys", ()), key)

        w._open_chain_events_tab([_Item({"rule_name": "probe", "severity": "high",
                                         "events": [dict(evs[5]), dict(evs[9])]})])
        T.pump(50)
        ck = [k for k in w._file_tabs if k.startswith("__chain__")][-1]
        cm = w._file_tabs[ck].model
        check(f"{tag}: a new Chain tab knows the bookmark", k5 in getattr(cm, "_bookmarked_keys", ()))
        e9 = dict(evs[9])
        w._bookmark_event(e9)
        k9 = (e9["source_file"], int(e9["record_id"]))
        check(f"{tag}: a bookmark made with the Chain tab open reaches it",
              k9 in getattr(cm, "_bookmarked_keys", ()))
    finally:
        w.close()


def main() -> int:
    import evtx_tool.gui.main_window as mw
    for jm in (False, True):
        run(mw, jm)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
