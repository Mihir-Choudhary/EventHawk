"""The grid's ATT&CK cell lists every technique of the event, named on hover.

Gemini audit 4, GEM4-107 (reproduced by Claude): the cell showed only the
first tag's ID ("T1078" for an event mapped to T1078 and T1550.002) and had
no tooltip.  It shows each technique ID once now, and the tooltip names each
technique and its tactic.  The HTML export looked at the first three tags
only, so a fourth tactic got no badge.

Synthetic event.  Run: QT_QPA_PLATFORM=offscreen python tests/test_grid_attack_all_tags.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])          # noqa: F841
    from evtx_tool.gui.models import EventTableModel, COL_ATTACK
    tags = [{"tactic": "Initial Access", "tid": "T1078", "name": "Valid Accounts"},
            {"tactic": "Lateral Movement", "tid": "T1550.002", "name": "Pass the Hash"},
            {"tactic": "Persistence", "tid": "T1078", "name": "Valid Accounts"}]
    m = EventTableModel()
    m.set_events([{"event_id": 4648, "record_id": 1, "timestamp": "2026-01-01T00:00:00Z", "source_file": "s.evtx",
                   "attack_tags": tags}])
    ix = m.index(0, COL_ATTACK)
    text = m.data(ix, Qt.ItemDataRole.DisplayRole)
    tip = m.data(ix, Qt.ItemDataRole.ToolTipRole) or ""
    check("the cell lists both techniques, each once", text == "T1078, T1550.002", text)
    check("the tooltip names each technique", "Valid Accounts" in tip and "Pass the Hash" in tip, tip)
    check("...with its tactics", "Lateral Movement" in tip and "Persistence" in tip, tip)
    # The HTML export: a badge for each tactic, not only the first three tags'.
    import tempfile
    from evtx_tool.output.exporters import export_html
    four = [{"tactic": tc, "tid": f"T90{i}", "name": f"Synth {i}"}
            for i, tc in enumerate(("Execution", "Persistence", "Discovery", "Collection"))]
    p = os.path.join(tempfile.mkdtemp(prefix="eh_atk_html_"), "r.html")
    export_html([{"event_id": 1, "record_id": 1, "timestamp": "2026-01-01T00:00:00Z", "source_file": "s.evtx",
                  "computer": "H", "channel": "System", "attack_tags": four}], p)
    html = open(p, encoding="utf-8").read()
    check("HTML: one badge for each of the four tactics", html.count("class='atk-badge'") == 4,
          html.count("class='atk-badge'"))
    # Mapping ran and tagged nothing: the ATT&CK tab says so.
    os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_atk0_set_")
    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    try:
        w._attack_summary = {"total_tagged": 0, "by_tactic": {}, "by_technique": {}}
        w._refresh_attack_tab()
        lbl = w._lbl_attack_summary.text()
    finally:
        w.close()
    check("0 tagged: the ATT&CK tab says no event matched", "No events matched" in lbl, lbl)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
