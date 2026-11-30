"""Stop during the analysis phase: the window learns it stopped.

Gemini audit 4, GEM4-29 (reproduced by Claude): Stop during Phase 2
(AnalysisRunner) set "Stopping..." and disabled Stop; the cancelled worker
exited cleanly and the runner emitted nothing, so the status stayed
"Stopping..." for good and _analysis_runner stayed set.  The runner (and the
in-process fallback worker) now emit `stopped`, and the window goes back to
ready with "Analysis stopped".

Run: QT_QPA_PLATFORM=offscreen python tests/test_analysis_stop_clears_status.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_astop_set_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


class _DeadProc:
    exitcode = 0

    def is_alive(self):
        return False


def main() -> int:
    from evtx_tool.analysis.analysis_runner import AnalysisRunner
    from evtx_tool.gui.worker import AnalysisWorker
    r = AnalysisRunner()
    got = []
    sig = getattr(r, "stopped", None)
    if sig is not None:
        sig.connect(lambda: got.append("stopped"))
    r.error.connect(lambda m: got.append("error"))
    r.finished.connect(lambda *a: got.append("finished"))
    r._process = _DeadProc()
    r._cleanup = lambda: None
    r.request_stop()
    r._poll()
    check("the runner says it stopped when the cancelled worker exits", got == ["stopped"], got)

    aw = AnalysisWorker([], do_ioc=False, do_correlate=False)
    got2 = []
    if getattr(aw, "stopped", None) is not None:
        aw.stopped.connect(lambda: got2.append("stopped"))
    aw.request_stop()
    aw.run()
    T.pump(20)
    check("the in-process fallback worker says it stopped too", got2 == ["stopped"], got2)

    import evtx_tool.gui.main_window as mw
    w = mw.MainWindow()
    try:
        fake = AnalysisRunner(parent=w)
        fake.is_running = lambda: True
        fake.request_stop = lambda: None
        w._analysis_runner = fake
        if hasattr(w, "_wire_analysis_runner"):       # the wiring every launch site uses
            w._wire_analysis_runner(fake)
        w._on_stop_clicked()
        check("Stop shows Stopping...", "Stopping" in w._lbl_status.text(), w._lbl_status.text())
        if getattr(fake, "stopped", None) is not None:
            fake.stopped.emit()
        T.pump(20)
        check("then the status leaves Stopping...", "Stopping" not in w._lbl_status.text(), w._lbl_status.text())
        check("and the runner is released", w._analysis_runner is None)
    finally:
        w.close()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed", flush=True)
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
