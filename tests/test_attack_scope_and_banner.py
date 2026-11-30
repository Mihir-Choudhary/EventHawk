"""Separate view, "This File": ATT&CK techniques are the file's; the tactic banner follows the tab.

Gemini audit 4, GEM4-52 (reproduced by Claude): with "This File" scope the
technique list for a tactic came from every file's events (FileB's
techniques offered on FileA), and a tactic filter set on FileA's tab left its
banner up over FileB's unfiltered tab.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_attack_scope_and_banner.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_attsc_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def ev(sf, rid, tid):
    return {"event_id": 4104, "record_id": rid, "event_record_id": rid, "source_file": sf,
            "timestamp": f"2026-01-01T00:00:{rid:02d}.000000Z", "computer": "WS01",
            "channel": "Microsoft-Windows-PowerShell/Operational", "provider": "Microsoft-Windows-PowerShell",
            "level": 4, "level_name": "Information", "event_data": {"ScriptBlockText": "x"},
            "attack_tags": [{"tactic": "Execution", "tid": tid, "name": tid}]}


def main() -> int:
    import evtx_tool.gui.main_window as mw
    A, B = r"C:\c\FileA.evtx", r"C:\c\FileB.evtx"
    evs = [ev(A, 1, "T1059.001"), ev(B, 2, "T1059.003")]
    w = mw.MainWindow()
    try:
        w._chk_attack.setChecked(True)
        w._radio_separate.setChecked(True)
        w._view_mode = "separate"
        w._on_parse_finished(evs, mw.MainWindow._derive_attack_summary(evs), False, False, None)
        T.pump(300)
        w._view_mode, w._analysis_scope = "separate", "file"
        keys = {}
        for sf in (A, B):
            k = next((k for k in w._per_file_data if k.endswith(os.path.basename(sf))), None)
            if k is not None:
                w._create_file_tab(k)
                keys[sf] = k
        T.pump(50)
        tabs = {sf: w._file_tabs[k] for sf, k in keys.items() if k in w._file_tabs}
        check("both file tabs are open (not vacuous)", len(tabs) == 2, list(w._file_tabs))
        w._events_tab_widget.setCurrentWidget(tabs[A].table)
        T.pump(20)
        tids = [t for t, _ in w._get_attack_row_techniques("Execution")]
        check("FileA's tactic lists FileA's technique only", tids == ["T1059.001"], tids)
        w._apply_tactic_filter("Execution", None)
        check("the banner is up on FileA", w._tactic_filter_widget.isVisibleTo(w))
        w._events_tab_widget.setCurrentWidget(tabs[B].table)
        T.pump(20)
        check("switching to FileB (unfiltered) hides the banner", not w._tactic_filter_widget.isVisibleTo(w))
        w._events_tab_widget.setCurrentWidget(tabs[A].table)
        T.pump(20)
        check("back on FileA (still filtered) the banner is up again", w._tactic_filter_widget.isVisibleTo(w))
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
