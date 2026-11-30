"""A broad search in a flat column popup is drawn quickly.

Gemini audit 4, GEM4-34 (reproduced by Claude): a one-character search over a
high-cardinality column (record number, PID) merged up to 5,000 matches,
each a QCheckBox inserted one by one into a visible layout: ~10 s of frozen
GUI.  At most 1,000 matches (the size of the list the popup opens with) are
added now, with the layout's updates paused; the notice still says how many
matched and asks for more letters.

Synthetic values.  Run: QT_QPA_PLATFORM=offscreen python tests/test_popup_broad_search_fast.py
"""
import os
import sys
import tempfile
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_popfast_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    import test_around_pivot as T
    from evtx_tool.gui.main_window import ColumnFilterPopup
    from evtx_tool.gui.models import COL_RECORD_ID
    loaded = {str(i): 1 for i in range(1000)}
    p = ColumnFilterPopup(COL_RECORD_ID, dict(loaded))
    p.show()
    T.pump(50)
    allv = {str(i): 1 for i in range(200_000)}
    hits = {k: v for k, v in allv.items() if "1" in k}
    p._inp_search.blockSignals(True)
    p._inp_search.setText("1")
    p._inp_search.blockSignals(False)
    t0 = time.perf_counter()
    p._merge_search_results("1", hits)
    T.pump(20)
    dt = time.perf_counter() - t0
    shown = sum(1 for c in p._checkboxes if not c.isHidden())
    print(f"{len(hits):,} matches; {shown:,} shown; {dt:.2f} s")
    check("the broad search is drawn in under 2 s", dt < 2.0, f"{dt:.2f} s")
    check("the notice says how many matched", f"{len(hits):,}" in p._lbl_partial.text(), p._lbl_partial.text())
    check("the exact value typed is among those shown",
          any(c.property("filter_value") == "1" and not c.isHidden() for c in p._checkboxes))
    p.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
