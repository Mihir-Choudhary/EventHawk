"""Process Dossier Back/Forward: revisiting a process is a new step, as in a browser.

Gemini audit 4, GEM4-62 (reproduced by Claude): viewing A, B, C and then A
again jumped back to A's existing tab: Back was disabled, Forward enabled,
and Back could not return to C.  Revisiting a process now drops the steps
ahead and moves its tab to the end: Back returns to C.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_dossier_history_revisit.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_dhist_set_")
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
    evs = [TP.s1(TP.T(1, i), 10 + i, 100 + i, rf"C:\Windows\System32\prog{i}.exe") for i in range(3)]
    idx = P.build(evs)
    refs = [r for r, n in idx.nodes.items() if not n.placeholder][:3]
    check("three processes to visit (not vacuous)", len(refs) == 3, len(refs))
    win = ProcessDossierWindow(idx, None, fmt_ts=lambda t: t or "")
    try:
        a, b, c = refs
        for r in (a, b, c, a):
            win.open_ref(r)
        check("A again is the process shown", win.current().node.ref == a)
        check("Back is enabled at A", win._btn_back.isEnabled())
        check("Forward is disabled at the newest step", not win._btn_fwd.isEnabled())
        win._step(-1)
        check("Back returns to C", win.current().node.ref == c, win.current().node.ref)
        win._step(-1)
        check("Back again returns to B", win.current().node.ref == b, win.current().node.ref)
    finally:
        win.close()
    ok = sum(1 for _, ch in CHECKS if ch)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
