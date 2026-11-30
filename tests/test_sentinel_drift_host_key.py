"""Sentinel's Metrics tab shows one drift row per machine, as the engine counts it.

Gemini audit 4, GEM4-80 (reproduced by Claude): the engine keys host drift by
lineage.host_key (one key for "WORKSTATION1" and "workstation1"); the
Metrics tab grouped by the raw name, so one machine showed as two rows, one
"None" and one "Significant".  It now groups by the engine's key and names
each spelling seen.

Synthetic scored events; QT offscreen.
Run: QT_QPA_PLATFORM=offscreen python tests/test_sentinel_drift_host_key.py
"""
import os
import sys
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from sentinel.gui.metrics_tab import MetricsTab
    tab = MetricsTab()
    evs = [SimpleNamespace(raw=SimpleNamespace(host="WORKSTATION1"), host_drift=0.02),
           SimpleNamespace(raw=SimpleNamespace(host="workstation1"), host_drift=0.42),
           SimpleNamespace(raw=SimpleNamespace(host="SERVER2"), host_drift=0.10)]
    tab._populate_drift(evs, 0.15, 0.35)
    t = tab._drift_table
    rows = [[t.item(r, c).text() if t.item(r, c) else "" for c in range(t.columnCount())] for r in range(t.rowCount())]
    check("two machines, two rows", len(rows) == 2, rows)
    ws = [r for r in rows if "workstation1" in r[0].lower()]
    check("the workstation's row carries its highest drift (Significant)",
          len(ws) == 1 and "Significant" in " ".join(ws[0]), ws)
    check("both spellings are named", len(ws) == 1 and "WORKSTATION1" in ws[0][0] and "workstation1" in ws[0][0],
          ws)
    tab.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
