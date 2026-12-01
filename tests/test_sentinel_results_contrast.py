"""Sentinel: Tier 4 rows are coral on dark red in every column; Suppression Analytics shows every row.

Gemini audit 4, GEM4-121 (reproduced by Claude): a Tier 4 event row set its
coral text and dark red background in column 0 only, so its other cells
were coral-free and column 0's coral sat next to the light theme's
background (~2.6:1); the Suppression Analytics table was capped at 200 px,
hiding rows 6-8 behind a scrollbar.

Synthetic results.  Run: QT_QPA_PLATFORM=offscreen python tests/test_sentinel_results_contrast.py
"""
import os
import sys
from datetime import datetime
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])          # noqa: F841
    from sentinel.gui.results_tab import ResultsTab, _TIER4_BG, _TIER4_FG
    from sentinel.gui.metrics_tab import MetricsTab
    ev = SimpleNamespace(tier=4, composite=9.5, justification_text="synthetic", surprisal_cmdline=1.0,
                         surprisal_lineage=1.0, trie_depth_score=1.0,
                         normalized=SimpleNamespace(proc_norm="synth.exe", parent_norm="parent.exe",
                                                    cmdline_norm="synth.exe /x", ancestry_chain=["parent.exe"]),
                         raw=SimpleNamespace(user="u", timestamp=datetime(2026, 1, 1), cmdline="synth.exe /x",
                                             attck_tags=["T1059"], host="H", flags=[]))
    tab = ResultsTab()
    try:
        tab.populate([ev])
    except Exception as e:                                       # noqa: BLE001
        check("the results populate", False, repr(e))
        return 1
    tree = tab._t4_tree if hasattr(tab, "_t4_tree") else None
    if tree is None:
        from PySide6.QtWidgets import QTreeWidget
        tree = tab.findChildren(QTreeWidget)[0]
    child = tree.topLevelItem(0).child(0)
    check("the event row exists (not vacuous)", child is not None and child.text(0) == "synth.exe")
    cols = [(child.foreground(c).color().name(), child.background(c).color().name()) for c in range(5)]
    want = (_TIER4_FG.name(), _TIER4_BG.name())
    check("coral on dark red in every column", all(c == want for c in cols), cols)
    m = MetricsTab()
    check("Suppression Analytics has no 200 px cap", m._suppression_table.maximumHeight() > 200,
          m._suppression_table.maximumHeight())
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
