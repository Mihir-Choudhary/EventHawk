"""Gemini audit 5, GEM5-22 (Lows, reproduced by Claude).

- Sentinel's Tier 3 table could not be sorted, and a Tier 4 command line was
  cut to 200 characters with no way to read the rest.
- _stale_analysis (a plain check) carried the @Slot of _on_analysis_finished.
- Logon Sessions with no logon events: Normal mode opened an empty browser,
  Juggernaut said so in a message that left out 4647.

Synthetic data.  Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_lows_gem5_22.py
"""
import inspect
import os
import sys
import tempfile
from datetime import datetime
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_a5l22_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def scored(tier, score, cmd="synth.exe /x"):
    return SimpleNamespace(tier=tier, composite=score, justification_text="synthetic", surprisal_cmdline=1.0,
                           surprisal_lineage=1.0, trie_depth_score=1.0,
                           normalized=SimpleNamespace(proc_norm="synth.exe", parent_norm="parent.exe",
                                                      cmdline_norm="synth.exe /x", ancestry_chain=["parent.exe"]),
                           raw=SimpleNamespace(user="u", timestamp=datetime(2026, 1, 1), cmdline=cmd,
                                               attck_tags=["T1059"], host="H", flags=[]))


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QMessageBox
    QApplication.instance() or QApplication([])
    from sentinel.gui.results_tab import ResultsTab
    long_cmd = "synth.exe " + "A" * 300 + " TAIL-END"
    tab = ResultsTab()
    tab.populate([scored(3, 9.5), scored(3, 10.2), scored(3, 2.0), scored(4, 50.0, long_cmd)])
    t3 = tab._t3_table
    check("Tier 3 can be sorted", t3.isSortingEnabled())
    t3.sortItems(0, Qt.SortOrder.AscendingOrder)
    order = [t3.item(r, 0).text() for r in range(t3.rowCount())]
    check("its Score sorts as a number", order == ["2.0", "9.5", "10.2"], order)
    detail = tab._t4_tree.topLevelItem(0).child(0).child(0)
    check("the Tier 4 detail row's tooltip holds the whole command line", "TAIL-END" in (detail.toolTip(0) or ""),
          (detail.toolTip(0) or "")[-40:])
    import evtx_tool.gui.main_window as mw
    src = inspect.getsource(mw.MainWindow)
    check("the @Slot is on _on_analysis_finished, not _stale_analysis",
          "@Slot(object, object, object)       # it was on _stale_analysis" in src
          and "@Slot(object, object, object)\n    def _stale_analysis" not in src.replace("\r\n", "\n"))
    said = []
    QMessageBox.information = staticmethod(lambda p, t, m, *a, **k: said.append(m))
    w = mw.MainWindow()
    try:
        w._events = [{"event_id": 1, "computer": "H", "timestamp": "2024-01-01T00:00:00Z", "record_id": 1,
                      "source_file": "s.evtx", "channel": "System", "event_data": {}}]
        w._on_show_logon_sessions()
        check("Normal, no logon events: said, with 4647 among them",
              said and "4647" in said[-1] and getattr(w, "_logon_sessions_dlg", None) is None, said)
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
