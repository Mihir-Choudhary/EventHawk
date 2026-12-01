"""Network Provenance: the Window (s) value in use is the one shown, without Enter.

Claude audit 4, L3-05 (reproduced): an arrow click set the box to 301 while
the rows and exports still used 300 until Enter or focus loss.  A change now
rebuilds after a short pause.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_netprov_window_spin_live.py
"""
import os
import sys
import time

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
    idx = P.build(evs)
    res = NP.build(idx, evs, NP.DEFAULT_WINDOW_S)
    w = NetProvenanceWindow(res, None, rebuild=lambda s: NP.build(idx, evs, s))
    w.show()
    w._win.stepUp()                                   # as an arrow click
    end = time.time() + 1.5
    while time.time() < end:
        app.processEvents()
        time.sleep(0.02)
    check("after an arrow click the window in use follows the box",
          int(w.result.window_s) == w._win.value() == NP.DEFAULT_WINDOW_S + 1,
          (int(w.result.window_s), w._win.value()))
    w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
