"""Network Provenance grouped views: open on their rows, a group row acts, select_domain finds grouped rows.

Gemini audit 4, GEM4-113 (reproduced by Claude): "By process" and "By domain"
opened folded; selecting a group row selected nothing (every action did
nothing); select_domain() searched top-level rows only, so it found nothing
in a grouped view.

Synthetic events (the Network Provenance GUI test's dataset).
Run: QT_QPA_PLATFORM=offscreen python tests/test_netprov_grouped_views.py
"""
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    import test_net_provenance_gui as NG
    from evtx_tool.analysis import process_index as P
    from evtx_tool.analysis import net_provenance as NP
    from evtx_tool.gui.net_provenance_window import NetProvenanceWindow
    evs = NG.dataset()
    res = NP.build(P.build(evs), evs, NP.DEFAULT_WINDOW_S)
    w = NetProvenanceWindow(res, None)
    w.show()
    app.processEvents()
    dom = next((r.domain for r in w._rows if r.domain and r.match.startswith("same-process")), None)
    check("a same-process row with a domain exists (not vacuous)", dom is not None)
    top = cur = None
    for mode in ("process", "domain"):
        top = cur = None             # no reference into the tree the mode change rebuilds
        w.set_mode(mode)
        top = w._tree.topLevelItem(0)
        check(f"{mode}: groups open on their rows", top is not None and top.childCount() and top.isExpanded())
        w._tree.setCurrentItem(top)
        check(f"{mode}: a group row selects its first row", w._selected() is not None)
        w._tree.setCurrentItem(None)
        w.select_domain(dom)
        cur = w._tree.currentItem()
        check(f"{mode}: select_domain finds the grouped row", cur is not None and w._selected() is not None
              and w._selected().domain == dom)
    w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
