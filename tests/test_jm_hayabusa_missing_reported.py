"""Juggernaut passes a requested Hayabusa run on even when the program is missing, so it is reported.

Codex audit 4, C8-01 (Medium): with Hayabusa Rules ticked and no Hayabusa
program, Normal mode showed "Analysis Partially Failed ... Sigma rules were
NOT run"; Juggernaut showed nothing: it turned the request into "ticked and
a program is set", so the analysis was never asked for and the worker's
"Hayabusa was not found" error never came.  Juggernaut now passes the
request on, both alone and with IOC / Correlation.

Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_hayabusa_missing_reported.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_jmhay_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui import main_window as MW
    calls = []

    class _Runner:
        def __init__(self, *a, **k):
            for s in ("progress", "component_progress", "finished", "error"):
                setattr(self, s, type("S", (), {"connect": lambda *_: None})())

        def start(self, **kw):
            calls.append(kw)

        def is_running(self):
            return False
    MW.AnalysisRunner = _Runner
    w = MW.MainWindow()
    w._hayabusa_path = ""
    w._chk_hayabusa.setChecked(True)
    w._chk_ioc.setChecked(False)
    w._chk_correlate.setChecked(False)
    w._last_parsed_files = [r"C:\l\a.evtx"]
    w._jm_launch_analysis(tempfile.mkdtemp())
    check("Hayabusa alone, program missing: the analysis is still asked for", len(calls) == 1, calls)
    check("…with Hayabusa requested (so its 'not found' error is reported)",
          bool(calls) and calls[0].get("do_hayabusa") is True, calls)
    heavy = []
    w._jm_start_heavy_analysis = lambda pq, ioc, corr, hay: heavy.append(hay)
    w._hw_model = object()
    w._chk_ioc.setChecked(True)
    w._jm_launch_analysis(tempfile.mkdtemp())
    check("with IOC extraction too, the Hayabusa request is kept", heavy == [True], heavy)
    w._hw_model = None
    w.close()
    app.processEvents()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
