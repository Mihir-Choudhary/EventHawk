"""Persistence: a "not covered" mechanism chip has a visible dashed border.

Claude audit 4, L4-08 (offscreen render): the chip set only
"border-style: dashed", with no width or colour, so no border was drawn and
the chip read as a loose label; the docs promise a dashed border.  It gets a
1 px dashed border in the theme's dim colour.

Run: QT_QPA_PLATFORM=offscreen python tests/test_persistence_chip_border.py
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
    import test_around_pivot as T                                   # noqa: F401  (QApplication)
    from evtx_tool.analysis import persistence as PE
    from evtx_tool.analysis.coverage import Coverage
    from evtx_tool.gui.persistence_window import PersistenceWindow
    evs = [T.ev(r"C:\c\Security.evtx", 1, "H", T.T0, 4624)]          # no persistence source at all
    pw = PersistenceWindow(PE.build(evs, coverage=Coverage.from_events(evs)), [], fmt_ts=lambda x: x or "")
    try:
        dashed = [m for m, b in pw._chips.items() if "dashed" in b.styleSheet()]
        check("uncovered chips are styled (not vacuous)", bool(dashed), list(pw._chips))
        css = pw._chips[dashed[0]].styleSheet() if dashed else ""
        check("with a width and a colour, so the border is drawn", "1px dashed" in css, css)
    finally:
        pw.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
