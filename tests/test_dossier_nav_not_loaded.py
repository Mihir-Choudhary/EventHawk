"""Process Dossier: a Sysmon page reads "not loaded", not "(0)", when Sysmon is not in the logs.

Claude audit 4, L3-06 (reproduced): with a Security-only dataset the page
list read "Files (0)", "Network (0)", "DNS (0)"..., which reads as "no
activity", while each page said "Needs Sysmon Event ID 3, not in the loaded
logs".  The list says "not loaded" for those now.

Synthetic events.  Run: QT_QPA_PLATFORM=offscreen python tests/test_dossier_nav_not_loaded.py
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
    from evtx_tool.analysis.coverage import Coverage
    from evtx_tool.gui.process_dossier import ProcessDossierWindow
    evs = [TP.p4688(TP.T(1), 0x100, 0x4, r"C:\Windows\System32\cmd.exe")]
    idx = P.build(evs)
    win = ProcessDossierWindow(idx, Coverage.from_events(evs), fmt_ts=lambda t: t or "")
    try:
        ref = next(r for r, n in idx.nodes.items() if not n.placeholder)
        win.open_ref(ref)
        tab = win.current()
        labels = {s: it.text() for s, it in getattr(tab, "_nav_items", {}).items()}
        check("the page list exists (not vacuous)", bool(labels), labels)
        net = next((t for s, t in labels.items() if s == "network"), "")
        check("Network reads 'not loaded', not '(0)'", "not loaded" in net and "(0)" not in net, net)
    finally:
        win.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
