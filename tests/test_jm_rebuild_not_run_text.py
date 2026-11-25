"""While Juggernaut rebuilds events for analysis, the IOC and Chains tabs do not say "not run".

Claude audit 4, L5-13 (Medium): on a 1.71M-event Juggernaut run the IOC and
Chains tabs read "IOC extraction was not run. Tick IOC Extraction in the side
panel and parse again" / "Correlation was not run ..." for the whole
analysis, with both boxes ticked: the rebuild thread was not counted as a
running analysis, and the tabs were not re-worded when it started.

Run: QT_QPA_PLATFORM=offscreen python tests/test_jm_rebuild_not_run_text.py
"""
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["EVENTHAWK_SETTINGS_DIR"] = tempfile.mkdtemp(prefix="eh_jmrb_")
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from PySide6.QtCore import QThread
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication([])
    from evtx_tool.gui.main_window import MainWindow

    gate = threading.Event()

    class _Rebuild(QThread):
        def run(self):
            gate.wait(30)

    w = MainWindow()
    w._chk_ioc.setChecked(True)
    w._chk_correlate.setChecked(True)
    rb = _Rebuild()
    w._jm_mat_worker = rb
    rb.start()
    for _ in range(50):
        if rb.isRunning():
            break
        time.sleep(0.02)
    try:
        w._refresh_iocs_tab()
        w._refresh_chains_tab()
        ioc, ch = w._lbl_ioc_summary.text(), w._lbl_chains_summary.text()
        check("the IOC tab does not say 'not run' during the rebuild", "not run" not in ioc, ioc)
        check("the Chains tab does not say 'not run' during the rebuild", "not run" not in ch, ch)
    finally:
        gate.set()
        rb.wait(5000)
    w._refresh_iocs_tab()
    check("after the rebuild ends with nothing run, it says 'not run' again",
          "not run" in w._lbl_ioc_summary.text(), w._lbl_ioc_summary.text())
    w.close()
    app.processEvents()
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
