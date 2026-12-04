"""The last known gaps (user, batch 16: "fix the rest").

- GEM4-108: the Chains tab had no severity / text filter and no CSV / JSON
  export of its own; double-clicking an event row of an expanded chain opened
  the whole chain instead of going to that event.
- GEM4-109: the Process Dossier's tables and trees had no copy menu.
- L7-11: with every tab closed (Separate View) the grid was blank while the
  count still gave the whole dataset.

Synthetic data through the real windows.
Run: QT_QPA_PLATFORM=offscreen python tests/test_known_gaps_b16.py
"""
import csv
import json
import os
import shutil
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_gaps16_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.stdout.reconfigure(errors="backslashreplace")

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import evtx_tool.gui.main_window as mw
    from PySide6.QtWidgets import QApplication
    w = mw.MainWindow()
    tmp = tempfile.mkdtemp(prefix="eh_gaps16x_")
    try:
        T.Mode(mw, False).load(w, T.dataset())
        T.pump(300)
        evs = w._events
        e1, e2 = evs[1], evs[2]
        mk = lambda name, sev, ev: {"rule_name": name, "severity": sev, "tactic": "Execution",          # noqa: E731
                                    "description": f"synthetic {name}", "events": [ev], "computers": ["WS01"],
                                    "users": ["u"], "first_ts": ev["timestamp"], "last_ts": ev["timestamp"],
                                    "event_count": 1}
        w._chains = [mk("Alpha Rule", "critical", e1), mk("Beta Rule", "medium", e2)]
        w._chains_ran = True
        w._refresh_chains_tab()
        tree = w._tree_chains
        shown = lambda: [tree.topLevelItem(i).text(1) for i in range(tree.topLevelItemCount())    # noqa: E731
                         if not tree.topLevelItem(i).isHidden()]
        check("GEM4-108: two chains listed (not vacuous)", len(shown()) == 2, shown())
        if hasattr(w, "_cmb_chain_sev"):
            w._cmb_chain_sev.setCurrentText("Critical")
            check("GEM4-108: the severity filter shows the critical chain only", shown() == ["Alpha Rule"], shown())
            w._cmb_chain_sev.setCurrentText("All severities")
            w._txt_chain_filter.setText("beta")
            check("GEM4-108: the text filter shows the matching chain only", shown() == ["Beta Rule"], shown())
            p = os.path.join(tmp, "chains.csv")
            n = w.write_chains(p, w._shown_chains())
            with open(p, encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.DictReader(fh))
            check("GEM4-108: CSV export writes the chains shown", n == 1 and rows and rows[0]["rule"] == "Beta Rule",
                  rows)
            pj = os.path.join(tmp, "chains.json")
            w.write_chains(pj, w._shown_chains())
            with open(pj, encoding="utf-8") as fh:
                data = json.load(fh)
            check("GEM4-108: JSON export too, with its evidence", data and "record" in data[0]["evidence"], data)
            w._txt_chain_filter.setText("")
        else:
            check("GEM4-108: the Chains tab has a filter and an export", False)
        top = next(tree.topLevelItem(i) for i in range(tree.topLevelItemCount())
                   if tree.topLevelItem(i).text(1) == "Beta Rule")
        top.setExpanded(True)
        T.pump(100)
        child = next((top.child(i) for i in range(top.childCount()) if top.child(i).text(1).startswith("Event")), None)
        tabs_before = w._events_tab_widget.count()
        w._on_chain_double_click(child, 1)
        T.pump(200)
        sel = w._table.selectionModel().selectedRows()
        got = w._proxy_model.get_source_event(sel[0].row()) if sel else None
        check("GEM4-108: double-clicking a chain's event row selects that event in the grid",
              got is not None and (got["source_file"], got["record_id"]) == (e2["source_file"], e2["record_id"])
              and w._events_tab_widget.count() == tabs_before,
              (got and got.get("record_id"), e2["record_id"], w._events_tab_widget.count(), tabs_before))

        from evtx_tool.gui.process_dossier import kv_table, fill_kv
        t = kv_table(None, "x")
        fill_kv(t, [("Program", "synth.exe"), ("PID", "42")])
        has = t.contextMenuPolicy().name == "CustomContextMenu" and hasattr(t, "_copy_rows_text")
        check("GEM4-109: Dossier tables have a copy menu", has)
        if has:
            txt = t._copy_rows_text(False)
            check("GEM4-109: Copy all rows gives the header and every row, tab-separated",
                  txt.splitlines() == ["Field\tValue", "Program\tsynth.exe", "PID\t42"], txt)
            t.selectRow(1)
            check("GEM4-109: Copy selected rows gives the selected row",
                  t._copy_rows_text(True).splitlines()[-1] == "PID\t42", t._copy_rows_text(True))
        t.deleteLater()

        w._view_mode = "separate"
        for i in range(w._events_tab_widget.count() - 1, -1, -1):
            w._on_file_tab_close_requested(i)
        T.pump(100)
        check("L7-11: every tab closed: the count says no tab is open", w._lbl_count.text() == "No tab open",
              w._lbl_count.text())
    finally:
        w.close()
        T.pump(200)
        shutil.rmtree(tmp, ignore_errors=True)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
