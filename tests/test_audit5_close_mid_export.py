"""Closing the window during a Juggernaut export cancels it without an "Export Cancelled" box.

Gemini audit 5, GEM5-33 (reproduced by Claude): closing the main window
mid-export cancelled the worker cleanly, but its cancel was reported like an
analyst's Cancel: an "Export Cancelled" box opened over the closing window.
An analyst's own Cancel is still reported.

A stand-in worker (the real one's signals, no file written).
Run: QT_QPA_PLATFORM=offscreen python tests/test_audit5_close_mid_export.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_a5cx_")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import test_around_pivot as T                                       # noqa: E402

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import QObject, Signal
    import evtx_tool.gui.main_window as mw

    class StandIn(QObject):
        progress = Signal(int)
        finished_ok = Signal(int, str)
        failed = Signal(str)

        def __init__(self, *a, parent=None, **k):
            super().__init__(parent)
            self.running = False

        def start(self):
            self.running = True

        def isRunning(self):
            return self.running

        def cancel(self):                   # as the real one: a second cancel is a no-op
            if self.running:
                self.running = False
                self.failed.emit("__cancelled__")

        def wait(self, *_):
            return True
    real = mw._JMExportWorker
    mw._JMExportWorker = StandIn
    try:
        done = []
        w = mw.MainWindow()
        w._run_jm_export(None, "1=1", [], "", "out.csv", "csv", 10, 10, done.append)
        w._jm_export_worker.cancel()                    # the analyst's own Cancel
        check("an analyst's Cancel is reported", done == [("cancelled",)], done)
        done.clear()
        w._run_jm_export(None, "1=1", [], "", "out.csv", "csv", 10, 10, done.append)
        w.close()
        T.pump(200)
        check("closing the window mid-export: cancelled, no report (no box)", done == [], done)
    finally:
        mw._JMExportWorker = real
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
