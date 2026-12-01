"""Network Provenance: columns sized and Match/Delay in view; "By process" ignores the case of paths.

Claude audit 4 (reproduced):
  L3-04: every column opened ~100 px wide: Time cut, Match and Delay off to
         the right at the default window size.
  L3-10: "By process" grouped by the exact image string: one program written
         in two cases was two groups (Normal 33, Juggernaut 32 on one set).

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_netprov_layout_and_groups.py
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
    from evtx_tool.output.net_provenance_export import COLUMNS
    evs = NG.dataset()
    res = NP.build(P.build(evs), evs, NP.DEFAULT_WINDOW_S)
    imgs = [r.proc_image for r in res.rows if r.proc_image]
    if imgs:                                             # the same program, written in another case
        res.rows[-1].proc_image = imgs[0].upper() if imgs[0] != imgs[0].upper() else imgs[0].lower()
        res.rows[0].proc_image = imgs[0]
    w = NetProvenanceWindow(res, None)
    w.show()
    app.processEvents()
    hdr = w._tree.header()
    check("Time is wide enough for a date and time", w._tree.columnWidth(COLUMNS.index("Time")) >= 150)
    vis = sorted((hdr.visualIndex(i), c) for i, c in enumerate(COLUMNS))
    order = [c for _v, c in vis]
    check("Match and Delay are shown next to Domain", order.index("Match") <= order.index("Domain") + 2
          and order.index("Delay (s)") <= order.index("Domain") + 2, order[:9])
    w.set_mode("process")
    names = [w._tree.topLevelItem(i).text(0).lower() for i in range(w._tree.topLevelItemCount())]
    check("one group per program whatever the case", len(names) == len(set(names)), names)
    w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
