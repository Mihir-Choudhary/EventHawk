"""Process Dossier: "Around its start" is off for a process whose start is not loaded.

Claude audit 4, L3-07 (reproduced): on a start-unknown process (seen only by
its activity) the button was enabled, and clicking it opened nothing and
said nothing.  It is disabled there, and its tooltip says why.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_dossier_around_needs_start.py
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
    import test_process_index as TP
    from evtx_tool.analysis import process_index as P
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    evs = [TP.s1(TP.T(1), 10, 100, r"C:\x\started.exe"),
           TP.act(11, TP.T(2), 20, 200, TargetFilename=r"C:\x\f.txt", Image=r"C:\x\orphan.exe")]
    idx = P.build(evs)
    win = ProcessDossierWindow(idx, None, fmt_ts=lambda t: t or "")
    try:
        nodes = {n.ref: n for n in idx.nodes.values() if not n.placeholder}
        started = next(r for r, n in nodes.items() if n.start_ev)
        orphan = next((r for r, n in nodes.items() if not n.start_ev), None)
        check("a process with no loaded start exists (not vacuous)", orphan is not None)
        win.open_ref(started)
        check("with a start: enabled", win._btn_around.isEnabled())
        win.open_ref(orphan)
        check("without a start: disabled", not win._btn_around.isEnabled())
        check("...and the tooltip says why", "not in the loaded logs" in win._btn_around.toolTip())
        win.open_ref(started)
        check("back on the started one: enabled, usual tooltip", win._btn_around.isEnabled()
              and "not in the loaded logs" not in win._btn_around.toolTip())
    finally:
        win.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
