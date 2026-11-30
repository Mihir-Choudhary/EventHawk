"""Separate view: an Advanced Filter aimed at one file tab stays that tab's.

Gemini audit 4, GEM4-31 (reproduced by Claude): applying the Advanced
Filter to one file tab only (the "which tabs" dialog) left the unfiltered
All Events tab showing the "Filter active" badge and the filter's text in
the quick search box, and a file tab opened afterwards inherited that filter
(0 rows).  The badge and the box now show the filter only on the tabs it was
applied to, and a new tab inherits it only when it was applied to every tab.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_targeted_filter_scope.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_tgt_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(sf, rid, comp):
    return {"event_id": 4624, "record_id": rid, "event_record_id": rid, "source_file": sf,
            "timestamp": f"2026-01-01T00:00:{rid:02d}.000000Z", "computer": comp, "channel": "Security",
            "provider": "Microsoft-Windows-Security-Auditing", "level": 4, "level_name": "Information",
            "event_data": {"TargetUserName": "u"}}


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from PySide6.QtWidgets import QDialog
    from evtx_tool.core.filters import empty_filter
    A, B = r"C:\c\FileA.evtx", r"C:\c\FileB.evtx"
    evs = [ev(A, 1, "HOSTA"), ev(A, 2, "HOSTA"), ev(B, 3, "HOSTB"), ev(B, 4, "HOSTB")]
    cfg = dict(empty_filter(), text_search="HOSTA")
    keys = {}

    class FakeFilterDialog:
        def __init__(self, *a, **k): pass
        def exec(self): return QDialog.DialogCode.Accepted
        def get_filter_config(self): return dict(cfg)

    class FakeTarget:
        def __init__(self, *a, **k): pass
        def exec(self): return QDialog.DialogCode.Accepted
        def selected(self): return [keys["A"]]

    mw.FilterDialog, mw._FilterTargetDialog = FakeFilterDialog, FakeTarget
    w = mw.MainWindow()
    try:
        w._radio_separate.setChecked(True)
        w._view_mode = "separate"
        w._on_parse_finished(evs, {}, False, False, None)
        T.pump(300)
        w._view_mode = "separate"
        for tag, sf in (("A", A), ("B", B)):
            keys[tag] = next(k for k in w._per_file_data if k.endswith(os.path.basename(sf)))
        w._create_file_tab(keys["A"])
        T.pump(50)
        w._on_advanced_filter_clicked()                 # aimed at FileA only
        T.pump(100)
        stA = w._file_tabs[keys["A"]]
        check("FileA is filtered (not vacuous)", stA.proxy.rowCount() == 2, stA.proxy.rowCount())
        w._events_tab_widget.setCurrentIndex(0)         # All Events, unfiltered
        T.pump(50)
        check("All Events (unfiltered): no Filter-active badge", not w._lbl_adv_filter_badge.isVisibleTo(w))
        check("All Events (unfiltered): the search box is empty", w._quick_search.text() == "",
              w._quick_search.text())
        w._create_file_tab(keys["B"])                   # opened after the targeted filter
        T.pump(100)
        stB = w._file_tabs[keys["B"]]
        check("a file tab opened afterwards does not inherit FileA's filter", stB.proxy.rowCount() == 2,
              stB.proxy.rowCount())
        w._events_tab_widget.setCurrentWidget(stA.table)
        T.pump(50)
        check("FileA (filtered): the badge is shown", w._lbl_adv_filter_badge.isVisibleTo(w))
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
